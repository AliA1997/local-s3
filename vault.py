"""Deduplicated, write-once snapshots on an S3 server with Object Lock.

Layout in the bucket:
    chunks/<sha256 of plaintext>                 zlib-compressed file chunk
    snapshots/<UTC time>-<sha256 of plaintext>   zlib-compressed JSON manifest

Every key contains the hash of its content, and every version is locked in
COMPLIANCE mode. Two rules follow:

  * Read by version, never by "latest". Someone with the credentials can still
    add delete markers or junk versions on top of the real one. Readers try
    every version and keep the one whose hash matches the key.
  * A chunk's lock must never end before the lock of a snapshot that uses it.
    Reusing a chunk therefore extends its lock before the manifest is written,
    which is also why prune needs no reference counting.
"""
import hashlib
import json
import os
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

CHUNK_SIZE = 4 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024 * 1024
WORKERS = 8


class VaultError(Exception):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_target(dest: Path, name: str) -> Path:
    """Resolve a manifest path under dest, refusing anything that escapes it."""
    parts = PurePosixPath(name).parts
    bad = not parts or name.startswith("/") or ".." in parts
    if os.name == "nt":
        bad = bad or "\\" in name or ":" in name
    if bad:
        raise VaultError(f"unsafe path in snapshot: {name!r}")
    return dest.joinpath(*parts)


def scan(root: Path):
    """Yield (relative posix path, Path, kind); links are reported, not followed."""
    def fail(err):
        raise err

    for folder, dirs, files in os.walk(root, onerror=fail):
        here = Path(folder)
        for d in sorted(dirs):
            p = here / d
            if p.is_symlink() or p.is_junction():
                dirs.remove(d)
                yield p.relative_to(root).as_posix(), p, "link"
            else:
                yield p.relative_to(root).as_posix(), p, "dir"
        dirs.sort()
        for f in sorted(files):
            p = here / f
            kind = "link" if p.is_symlink() else "file" if p.is_file() else "special"
            yield p.relative_to(root).as_posix(), p, kind


def connect(config: dict):
    """An ordinary boto3 S3 client pointed at the local server."""
    return boto3.client(
        "s3",
        endpoint_url=config["endpoint"],
        aws_access_key_id=config["access_key"],
        aws_secret_access_key=config["secret_key"],
        region_name="us-east-1",
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            max_pool_connections=WORKERS * 2,
            retries={"mode": "standard", "max_attempts": 4},
        ),
    )


class Vault:
    def __init__(self, config: dict, bucket: str = "backups"):
        self.bucket = bucket
        self.s3 = connect(config)

    def init(self) -> None:
        """Create the bucket if needed. Object Lock can't be turned off later."""
        try:
            self.s3.create_bucket(Bucket=self.bucket, ObjectLockEnabledForBucket=True)
        except ClientError as e:
            if e.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise
        lock = self.s3.get_object_lock_configuration(Bucket=self.bucket)
        if lock["ObjectLockConfiguration"].get("ObjectLockEnabled") != "Enabled":
            raise VaultError(f"bucket {self.bucket} exists without Object Lock")

    # -- versions -----------------------------------------------------------

    def _versions(self, prefix: str) -> dict[str, list[dict]]:
        """All real versions under prefix, oldest first. Ignores delete markers."""
        found: dict[str, list[dict]] = {}
        for page in self.s3.get_paginator("list_object_versions").paginate(Bucket=self.bucket, Prefix=prefix):
            for v in page.get("Versions", []):
                found.setdefault(v["Key"], []).append(v)
        for versions in found.values():
            versions.sort(key=lambda v: v["LastModified"])
        return found

    def _read(self, key: str, digest: str, versions: list[dict], limit: int) -> bytes:
        """Return the first version whose content matches digest."""
        problems = []
        for v in versions:
            try:
                body = self.s3.get_object(Bucket=self.bucket, Key=key, VersionId=v["VersionId"])["Body"].read()
                # Bounded, because a junk version may be a zip bomb.
                data = zlib.decompressobj().decompress(body, limit + 1)
                if sha256(data) == digest:
                    return data
                problems.append("hash mismatch")
            except (ClientError, BotoCoreError, zlib.error) as e:
                problems.append(str(e))
        raise VaultError(f"no intact copy of {key} ({'; '.join(problems) or 'missing'})")

    # -- backup -------------------------------------------------------------

    def _put(self, key: str, blob: bytes, until: datetime) -> None:
        self.s3.put_object(
            Bucket=self.bucket, Key=key, Body=blob,
            ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until,
        )

    def _locked_until(self, key: str, version_id: str) -> datetime | None:
        head = self.s3.head_object(Bucket=self.bucket, Key=key, VersionId=version_id)
        if head.get("ObjectLockMode") != "COMPLIANCE":
            return None
        return head.get("ObjectLockRetainUntilDate")

    def _extend(self, key: str, version_id: str, until: datetime) -> None:
        current = self._locked_until(key, version_id)
        if current and current >= until:
            return
        try:
            self.s3.put_object_retention(
                Bucket=self.bucket, Key=key, VersionId=version_id,
                Retention={"Mode": "COMPLIANCE", "RetainUntilDate": until},
            )
        except ClientError:
            # A concurrent backup may have extended it further; that is fine.
            current = self._locked_until(key, version_id)
            if not current or current < until:
                raise

    def _store_chunk(self, data: bytes, digest: str, versions: list[dict], until: datetime) -> int:
        """Store or reuse a chunk; return the number of bytes uploaded."""
        key, blob = f"chunks/{digest}", zlib.compress(data, 1)
        # The server computes the ETag (MD5 for a simple PUT), so a match means
        # this version really holds our bytes and is not junk under our key.
        etag = f'"{hashlib.md5(blob, usedforsecurity=False).hexdigest()}"'
        for v in versions:
            if v["ETag"] == etag:
                try:
                    self._extend(key, v["VersionId"], until)
                    return 0
                except ClientError as e:
                    # Pruned since we listed it: upload again.
                    if e.response["Error"]["Code"] not in ("404", "NoSuchVersion", "NoSuchKey"):
                        raise
        self._put(key, blob, until)
        return len(blob)

    def backup(self, source: Path, keep: timedelta) -> dict:
        source = source.resolve()
        if not source.is_dir():
            raise VaultError(f"not a folder: {source}")
        now = datetime.now(timezone.utc)
        # Lock times may be kept at one-second resolution, so round up.
        until = (now + keep).replace(microsecond=0) + timedelta(seconds=1)
        existing = self._versions("chunks/")
        seen: set[str] = set()
        pending = []
        files, dirs, skipped = [], [], []
        total = uploaded = 0

        def drain(down_to: int) -> int:
            done = 0
            while len(pending) > down_to:
                done += pending.pop(0).result()
            return done

        with ThreadPoolExecutor(WORKERS) as pool:
            for name, path, kind in scan(source):
                if kind == "dir":
                    dirs.append(name)
                    continue
                if kind != "file":
                    skipped.append({"path": name, "reason": kind})
                    continue
                chunks, size = [], 0
                try:
                    f = open(path, "rb")
                except OSError as e:
                    skipped.append({"path": name, "reason": str(e)})
                    continue
                with f:
                    mtime = os.fstat(f.fileno()).st_mtime_ns
                    while True:
                        try:
                            data = f.read(CHUNK_SIZE)
                        except OSError as e:
                            skipped.append({"path": name, "reason": str(e)})
                            chunks = None
                            break
                        if not data:
                            break
                        digest = sha256(data)
                        chunks.append(digest)
                        size += len(data)
                        if digest not in seen:
                            seen.add(digest)
                            versions = existing.get(f"chunks/{digest}", [])
                            pending.append(pool.submit(self._store_chunk, data, digest, versions, until))
                            uploaded += drain(WORKERS * 2)  # bounds memory use
                if chunks is not None:
                    files.append({"path": name, "size": size, "mtime_ns": mtime, "chunks": chunks})
                    total += size
            uploaded += drain(0)

        # Written last: a snapshot that exists always has all of its chunks.
        manifest = {
            "version": 1, "created": now.isoformat(), "source": str(source),
            "dirs": dirs, "files": files, "skipped": skipped,
        }
        raw = json.dumps(manifest, separators=(",", ":")).encode()
        if len(raw) > MAX_MANIFEST:
            raise VaultError("too many files for one snapshot")
        digest = sha256(raw)
        self._put(f"snapshots/{now:%Y%m%dT%H%M%S%fZ}-{digest}", zlib.compress(raw), until)
        return {
            "id": digest[:12], "files": len(files), "bytes": total,
            "uploaded": uploaded, "skipped": skipped, "until": until,
        }

    # -- read ---------------------------------------------------------------

    def snapshots(self) -> list[dict]:
        """Snapshots, oldest first, including ones hidden by delete markers."""
        out = []
        for key, versions in sorted(self._versions("snapshots/").items()):
            stamp, _, digest = key.removeprefix("snapshots/").partition("-")
            out.append({"id": digest[:12], "time": stamp, "key": key, "digest": digest, "versions": versions})
        return out

    def load(self, snapshot_id: str) -> dict:
        found = self.snapshots()
        if snapshot_id != "latest":
            found = [s for s in found if s["digest"].startswith(snapshot_id)]
            if len(found) > 1:
                raise VaultError(f"snapshot id {snapshot_id} is ambiguous")
        if not found:
            raise VaultError(f"no such snapshot: {snapshot_id}")
        s = found[-1]
        return json.loads(self._read(s["key"], s["digest"], s["versions"], MAX_MANIFEST))

    def _chunk(self, digest: str, versions: dict[str, list[dict]]) -> bytes:
        key = f"chunks/{digest}"
        return self._read(key, digest, versions.get(key, []), CHUNK_SIZE)

    def verify(self, snapshot_id: str) -> int:
        """Download and hash every chunk of a snapshot; return the chunk count."""
        manifest = self.load(snapshot_id)
        versions = self._versions("chunks/")
        digests = sorted({c for f in manifest["files"] for c in f["chunks"]})
        with ThreadPoolExecutor(WORKERS) as pool:
            for _ in pool.map(lambda d: len(self._chunk(d, versions)), digests):
                pass
        return len(digests)

    def restore(self, snapshot_id: str, dest: Path) -> int:
        """Restore into a new or empty folder; return the number of files."""
        if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
            raise VaultError(f"destination is not an empty folder: {dest}")
        manifest = self.load(snapshot_id)
        # Check every path before writing anything.
        dirs = [safe_target(dest, d) for d in manifest["dirs"]]
        files = [(safe_target(dest, f["path"]), f) for f in manifest["files"]]
        versions = self._versions("chunks/")
        dest.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)

        def write(item):
            target, f = item
            target.parent.mkdir(parents=True, exist_ok=True)
            partial = target.with_name(target.name + ".locals3-partial")
            try:
                with open(partial, "xb") as out:
                    for digest in f["chunks"]:
                        out.write(self._chunk(digest, versions))
                os.utime(partial, ns=(f["mtime_ns"], f["mtime_ns"]))
                partial.replace(target)
            finally:
                partial.unlink(missing_ok=True)

        with ThreadPoolExecutor(WORKERS) as pool:
            for _ in pool.map(write, files):
                pass
        return len(files)

    # -- prune --------------------------------------------------------------

    def prune(self) -> int:
        """Delete versions whose lock has expired; return how many.

        Uses one cutoff for the whole run and deletes snapshots before chunks,
        so an interrupted prune never leaves a snapshot without its chunks. The
        server still enforces every lock, whatever this code decides.
        """
        cutoff = datetime.now(timezone.utc)

        def drop(item) -> int:
            key, version_id = item
            until = self._locked_until(key, version_id)
            if until and until >= cutoff:
                return 0
            try:
                self.s3.delete_object(Bucket=self.bucket, Key=key, VersionId=version_id)
                return 1
            except ClientError as e:
                if e.response["Error"]["Code"] == "AccessDenied":
                    return 0  # extended by a concurrent backup
                raise

        removed = 0
        for prefix in ("snapshots/", "chunks/"):
            items = [(k, v["VersionId"]) for k, vs in self._versions(prefix).items() for v in vs]
            with ThreadPoolExecutor(WORKERS) as pool:
                removed += sum(pool.map(drop, items))
        return removed
