"""S3 buckets and objects kept in one SQLite file.

Object data is split into 1 MiB rows, because SQLite caps a single value at about
1 GB and so that uploads and downloads never hold a whole object in memory. Data is
written first, in small transactions, as a "blob" that nothing refers to yet. One
final transaction then makes it visible as an object version. An upload that dies
half way therefore leaves only an unreferenced blob, removed at the next start.
"""
import hashlib
import json
import secrets
import sqlite3
import threading
import time
import uuid
import zlib
from contextlib import contextmanager
from pathlib import Path

CHUNK = 1 << 20
MIN_PART = 5 << 20

SCHEMA = """
CREATE TABLE IF NOT EXISTS buckets(
    name TEXT PRIMARY KEY, created REAL NOT NULL,
    versioning TEXT NOT NULL DEFAULT '',       -- '', 'Enabled' or 'Suspended'
    object_lock INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS versions(           -- the highest seq of a key is its latest version
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket TEXT NOT NULL, key TEXT NOT NULL, version_id TEXT NOT NULL,
    delete_marker INTEGER NOT NULL DEFAULT 0,
    size INTEGER NOT NULL DEFAULT 0, etag TEXT NOT NULL DEFAULT '',
    modified REAL NOT NULL, headers TEXT NOT NULL DEFAULT '{}',
    lock_mode TEXT, lock_until REAL, legal_hold INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS versions_by_key ON versions(bucket, key, seq DESC);
CREATE UNIQUE INDEX IF NOT EXISTS versions_by_id ON versions(bucket, key, version_id);
CREATE TABLE IF NOT EXISTS blobs(id INTEGER PRIMARY KEY AUTOINCREMENT, size INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS chunks(
    id INTEGER PRIMARY KEY, blob INTEGER NOT NULL, n INTEGER NOT NULL,
    crc INTEGER NOT NULL, data BLOB NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS chunks_by_blob ON chunks(blob, n);
CREATE TABLE IF NOT EXISTS contents(           -- a version's data: its blobs, in order
    seq INTEGER NOT NULL, n INTEGER NOT NULL, blob INTEGER NOT NULL,
    PRIMARY KEY(seq, n)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS contents_by_blob ON contents(blob);
CREATE TABLE IF NOT EXISTS uploads(
    id TEXT PRIMARY KEY, bucket TEXT NOT NULL, key TEXT NOT NULL,
    created REAL NOT NULL, headers TEXT NOT NULL, lock TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS parts(
    upload TEXT NOT NULL, number INTEGER NOT NULL, blob INTEGER NOT NULL,
    size INTEGER NOT NULL, etag TEXT NOT NULL, modified REAL NOT NULL,
    PRIMARY KEY(upload, number)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS parts_by_blob ON parts(blob);
CREATE TABLE IF NOT EXISTS tokens(             -- console sign-ins; only a hash of each is kept
    hash TEXT PRIMARY KEY, kind TEXT NOT NULL, expires REAL NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS links(              -- the one console link that works for each object
    bucket TEXT NOT NULL, key TEXT NOT NULL, id TEXT NOT NULL,
    PRIMARY KEY(bucket, key)) WITHOUT ROWID;
"""


class S3Error(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


class CorruptData(Exception):
    pass


NO_LOCK = {"mode": None, "until": None, "hold": False}


class Store:
    """Shared by all threads; each thread passes in its own connection."""

    def __init__(self, path: Path):
        self.path = path
        self._writer = threading.Lock()  # SQLite allows one writer; queue here instead of polling
        db = self.connect()
        try:
            db.execute("PRAGMA auto_vacuum=INCREMENTAL")  # must come before the first table
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            with self.write(db):
                dead = [r["id"] for r in db.execute(
                    "SELECT id FROM blobs WHERE id NOT IN (SELECT blob FROM contents) "
                    "AND id NOT IN (SELECT blob FROM parts)")]
                self._drop_blobs(db, dead)
            db.execute("PRAGMA incremental_vacuum").fetchall()  # give freed space back to the disk
        finally:
            db.close()

    def connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=60, isolation_level=None, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")  # an acknowledged upload survives a power cut
        db.execute("PRAGMA journal_size_limit=67108864")
        return db

    def checkpoint(self) -> None:
        """Fold the write-ahead log into the main file, so s3.db is complete by itself."""
        db = self.connect()
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        db.close()

    @contextmanager
    def write(self, db):
        with self._writer:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @contextmanager
    def snapshot(self, db):
        """A consistent view, so an object being downloaded can be deleted meanwhile."""
        db.execute("BEGIN")
        try:
            yield
        finally:
            db.execute("COMMIT")

    # -- blobs ----------------------------------------------------------------

    def write_blob(self, db, pieces) -> tuple[int, int, str]:
        """Store an iterable of bytes; return (blob id, size, md5 hex)."""
        md5 = hashlib.md5(usedforsecurity=False)
        with self.write(db):
            blob = db.execute("INSERT INTO blobs DEFAULT VALUES").lastrowid
        size = n = 0
        buffer = bytearray()

        def flush(data: bytes) -> None:
            with self.write(db):
                db.execute("INSERT INTO chunks(blob, n, crc, data) VALUES(?,?,?,?)",
                           (blob, n, zlib.crc32(data), data))

        try:
            for piece in pieces:
                md5.update(piece)
                size += len(piece)
                buffer += piece
                while len(buffer) >= CHUNK:
                    flush(bytes(buffer[:CHUNK]))
                    del buffer[:CHUNK]
                    n += 1
            if buffer:
                flush(bytes(buffer))
            with self.write(db):
                db.execute("UPDATE blobs SET size=? WHERE id=?", (size, blob))
        except BaseException:
            self.discard_blob(db, blob)
            raise
        return blob, size, md5.hexdigest()

    def discard_blob(self, db, blob: int) -> None:
        with self.write(db):
            self._drop_blobs(db, [blob])

    @staticmethod
    def _drop_blobs(db, blobs) -> None:
        for b in blobs:
            db.execute("DELETE FROM chunks WHERE blob=?", (b,))
            db.execute("DELETE FROM blobs WHERE id=?", (b,))

    def read(self, db, seq: int, start: int, length: int):
        """Yield a byte range of a version, checking every chunk's checksum."""
        blobs = db.execute("SELECT b.id, b.size FROM contents c JOIN blobs b ON b.id=c.blob "
                           "WHERE c.seq=? ORDER BY c.n", (seq,)).fetchall()
        for blob, size in blobs:
            if length <= 0:
                return
            if start >= size:
                start -= size
                continue
            n, skip = divmod(start, CHUNK)
            left = min(length, size - start)
            length -= left
            start = 0
            while left > 0:
                row = db.execute("SELECT crc, data FROM chunks WHERE blob=? AND n=?", (blob, n)).fetchone()
                if row is None or zlib.crc32(row["data"]) != row["crc"]:
                    raise CorruptData(f"chunk {n} of blob {blob} is damaged")
                data = row["data"][skip:skip + left]
                if not data:
                    raise CorruptData(f"chunk {n} of blob {blob} is too short")
                yield data
                left -= len(data)
                n, skip = n + 1, 0

    # -- buckets --------------------------------------------------------------

    def buckets(self, db) -> list[sqlite3.Row]:
        return db.execute("SELECT * FROM buckets ORDER BY name").fetchall()

    def bucket(self, db, name: str) -> sqlite3.Row:
        row = db.execute("SELECT * FROM buckets WHERE name=?", (name,)).fetchone()
        if row is None:
            raise S3Error(404, "NoSuchBucket", "The specified bucket does not exist")
        return row

    def create_bucket(self, db, name: str, object_lock: bool = False) -> None:
        with self.write(db):
            if db.execute("SELECT 1 FROM buckets WHERE name=?", (name,)).fetchone():
                raise S3Error(409, "BucketAlreadyOwnedByYou", "You already own this bucket")
            db.execute("INSERT INTO buckets VALUES(?,?,?,?)",
                       (name, time.time(), "Enabled" if object_lock else "", int(object_lock)))

    def delete_bucket(self, db, name: str) -> None:
        with self.write(db):
            self.bucket(db, name)
            if db.execute("SELECT 1 FROM versions WHERE bucket=? LIMIT 1", (name,)).fetchone():
                raise S3Error(409, "BucketNotEmpty", "The bucket still has objects or object versions")
            for u in db.execute("SELECT id FROM uploads WHERE bucket=?", (name,)).fetchall():
                self._drop_upload(db, u["id"])
            db.execute("DELETE FROM buckets WHERE name=?", (name,))

    def set_versioning(self, db, name: str, status: str) -> None:
        with self.write(db):
            if self.bucket(db, name)["object_lock"] and status != "Enabled":
                raise S3Error(409, "InvalidBucketState", "Object Lock needs versioning to stay enabled")
            db.execute("UPDATE buckets SET versioning=? WHERE name=?", (status, name))

    # -- objects --------------------------------------------------------------

    @staticmethod
    def _latest(db, bucket: str, key: str):
        return db.execute("SELECT * FROM versions WHERE bucket=? AND key=? ORDER BY seq DESC LIMIT 1",
                          (bucket, key)).fetchone()

    def find(self, db, bucket: str, key: str, version_id: str | None = None) -> sqlite3.Row:
        self.bucket(db, bucket)
        if version_id is None:
            row = self._latest(db, bucket, key)
            if row is None or row["delete_marker"]:
                raise S3Error(404, "NoSuchKey", "The specified key does not exist",
                              {"x-amz-delete-marker": "true"} if row else None)
            return row
        row = db.execute("SELECT * FROM versions WHERE bucket=? AND key=? AND version_id=?",
                         (bucket, key, version_id)).fetchone()
        if row is None:
            raise S3Error(404, "NoSuchVersion", "The specified version does not exist")
        if row["delete_marker"]:
            raise S3Error(405, "MethodNotAllowed", "That version is a delete marker",
                          {"x-amz-delete-marker": "true"})
        return row

    def _remove(self, db, row) -> None:
        blobs = [r["blob"] for r in db.execute("SELECT blob FROM contents WHERE seq=?", (row["seq"],))]
        self._drop_blobs(db, blobs)
        db.execute("DELETE FROM contents WHERE seq=?", (row["seq"],))
        db.execute("DELETE FROM versions WHERE seq=?", (row["seq"],))

    def _remove_null(self, db, bucket: str, key: str) -> None:
        row = db.execute("SELECT * FROM versions WHERE bucket=? AND key=? AND version_id='null'",
                         (bucket, key)).fetchone()
        if row:
            self._check_unlocked(row, False)
            self._remove(db, row)

    def _add(self, db, bucket, key, blobs, size, etag, headers, lock, if_match, if_none_match) -> sqlite3.Row:
        info = self.bucket(db, bucket)
        latest = self._latest(db, bucket, key)
        current = latest["etag"] if latest and not latest["delete_marker"] else None
        if if_none_match and current is not None:
            raise S3Error(412, "PreconditionFailed", "The object already exists")
        if if_match and if_match.strip('"') != current:
            raise S3Error(412, "PreconditionFailed", "The object's ETag does not match")
        if (lock["mode"] or lock["hold"]) and not info["object_lock"]:
            raise S3Error(400, "InvalidRequest", "Bucket is missing Object Lock Configuration")
        if info["versioning"] == "Enabled":
            version_id = uuid.uuid4().hex
        else:
            version_id = "null"
            self._remove_null(db, bucket, key)
        seq = db.execute(
            "INSERT INTO versions(bucket,key,version_id,size,etag,modified,headers,lock_mode,lock_until,legal_hold) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (bucket, key, version_id, size, etag, time.time(), json.dumps(headers),
             lock["mode"], lock["until"], int(lock["hold"]))).lastrowid
        db.executemany("INSERT INTO contents VALUES(?,?,?)", [(seq, n, b) for n, b in enumerate(blobs)])
        return db.execute("SELECT * FROM versions WHERE seq=?", (seq,)).fetchone()

    def put(self, db, bucket: str, key: str, pieces, headers: dict, lock: dict = NO_LOCK,
            if_match: str | None = None, if_none_match: bool = False) -> sqlite3.Row:
        self.bucket(db, bucket)
        blob, size, etag = self.write_blob(db, pieces)
        try:
            with self.write(db):
                return self._add(db, bucket, key, [blob], size, etag, headers, lock, if_match, if_none_match)
        except BaseException:
            self.discard_blob(db, blob)
            raise

    @staticmethod
    def _check_unlocked(row, bypass: bool) -> None:
        if row["legal_hold"]:
            raise S3Error(403, "AccessDenied", "Access Denied: the version is under legal hold")
        if row["lock_until"] and row["lock_until"] > time.time():
            if row["lock_mode"] == "COMPLIANCE" or not bypass:
                raise S3Error(403, "AccessDenied", f"Access Denied: the version is locked in {row['lock_mode']} mode")

    def delete(self, db, bucket: str, key: str, version_id: str | None = None,
               bypass: bool = False) -> tuple[str | None, bool]:
        """Return (version id, whether that version is a delete marker)."""
        with self.write(db):
            versioning = self.bucket(db, bucket)["versioning"]
            if version_id is not None:
                row = db.execute("SELECT * FROM versions WHERE bucket=? AND key=? AND version_id=?",
                                 (bucket, key, version_id)).fetchone()
                if row:
                    self._check_unlocked(row, bypass)
                    self._remove(db, row)
                return version_id, bool(row and row["delete_marker"])
            if versioning != "Enabled":
                self._remove_null(db, bucket, key)
                if not versioning:
                    return None, False
            marker = uuid.uuid4().hex if versioning == "Enabled" else "null"
            db.execute("INSERT INTO versions(bucket,key,version_id,delete_marker,modified) VALUES(?,?,?,1,?)",
                       (bucket, key, marker, time.time()))
            return marker, True

    def set_retention(self, db, bucket, key, version_id, mode, until, bypass: bool) -> None:
        with self.write(db):
            row = self._lockable(db, bucket, key, version_id)
            if row["lock_until"] and row["lock_until"] > time.time():
                weaker = until is None or until < row["lock_until"] or (
                    row["lock_mode"] == "COMPLIANCE" and mode != "COMPLIANCE")
                if weaker and (row["lock_mode"] == "COMPLIANCE" or not bypass):
                    raise S3Error(403, "AccessDenied",
                                  f"Access Denied: a {row['lock_mode']} lock can't be shortened or weakened")
            db.execute("UPDATE versions SET lock_mode=?, lock_until=? WHERE seq=?", (mode, until, row["seq"]))

    def set_legal_hold(self, db, bucket, key, version_id, on: bool) -> None:
        with self.write(db):
            row = self._lockable(db, bucket, key, version_id)
            db.execute("UPDATE versions SET legal_hold=? WHERE seq=?", (int(on), row["seq"]))

    def _lockable(self, db, bucket, key, version_id):
        if not self.bucket(db, bucket)["object_lock"]:
            raise S3Error(400, "InvalidRequest", "Bucket is missing Object Lock Configuration")
        return self.find(db, bucket, key, version_id)

    def list_page(self, db, bucket: str, prefix: str = "", delimiter: str = "", after: str = "", limit: int = 1000,
             versions: bool = False, after_version: str | None = None) -> dict:
        """One page of keys (or of versions, newest first within a key) in byte order."""
        self.bucket(db, bucket)
        page = {"items": [], "prefixes": [], "truncated": False, "last": "", "last_version": None}
        if limit <= 0:
            return page
        after_seq = None
        if versions and after_version:
            row = db.execute("SELECT seq FROM versions WHERE bucket=? AND key=? AND version_id=?",
                             (bucket, after, after_version)).fetchone()
            after_seq = row["seq"] if row else None
        start = max(after, prefix)
        seen = after if after_seq is not None else None  # last key whose newest version has gone by
        while start is not None:
            rows = db.execute("SELECT * FROM versions WHERE bucket=? AND key>=? ORDER BY key, seq DESC",
                              (bucket, start))
            start = None
            for row in rows:
                key = row["key"]
                if not key.startswith(prefix):
                    break
                if after and key == after and (after_seq is None or row["seq"] >= after_seq):
                    continue
                latest = key != seen
                seen = key
                if not versions and (not latest or row["delete_marker"]):
                    continue
                cut = key.find(delimiter, len(prefix)) if delimiter else -1
                group = key[:cut + len(delimiter)] if cut >= 0 else None
                if group is None or group != after:
                    if len(page["items"]) + len(page["prefixes"]) == limit:
                        page["truncated"] = True
                        break
                    if group is None:
                        page["items"].append((row, latest))
                        page["last"], page["last_version"] = key, row["version_id"]
                    else:
                        page["prefixes"].append(group)
                        page["last"], page["last_version"] = group, None
                if group is not None:  # jump past everything else in the group
                    start = group[:-1] + chr(ord(group[-1]) + 1)
                    break
            rows.close()
        return page

    # -- console sign-ins and links -------------------------------------------

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def new_token(self, db, kind: str, seconds: float) -> str:
        token = secrets.token_urlsafe(16)
        with self.write(db):
            db.execute("DELETE FROM tokens WHERE expires<=?", (time.time(),))
            db.execute("INSERT INTO tokens VALUES(?,?,?)", (self._hash(token), kind, time.time() + seconds))
        return token

    def has_token(self, db, kind: str, token: str) -> bool:
        return db.execute("SELECT 1 FROM tokens WHERE hash=? AND kind=? AND expires>?",
                          (self._hash(token), kind, time.time())).fetchone() is not None

    def take_token(self, db, kind: str, token: str) -> bool:
        """Use a token up; True only for the first caller, and only before it expires."""
        with self.write(db):
            return db.execute("DELETE FROM tokens WHERE hash=? AND kind=? AND expires>?",
                              (self._hash(token), kind, time.time())).rowcount == 1

    def new_link(self, db, bucket: str, key: str) -> str:
        """Start a new link to an object, which voids the one before it."""
        link = secrets.token_urlsafe(9)
        with self.write(db):
            self.find(db, bucket, key)
            db.execute("REPLACE INTO links VALUES(?,?,?)", (bucket, key, link))
        return link

    def is_current_link(self, db, bucket: str, key: str, link: str) -> bool:
        return db.execute("SELECT 1 FROM links WHERE bucket=? AND key=? AND id=?",
                          (bucket, key, link)).fetchone() is not None

    # -- multipart uploads ----------------------------------------------------

    def create_upload(self, db, bucket: str, key: str, headers: dict, lock: dict) -> str:
        upload = uuid.uuid4().hex
        with self.write(db):
            if (lock["mode"] or lock["hold"]) and not self.bucket(db, bucket)["object_lock"]:
                raise S3Error(400, "InvalidRequest", "Bucket is missing Object Lock Configuration")
            self.bucket(db, bucket)
            db.execute("INSERT INTO uploads VALUES(?,?,?,?,?,?)",
                       (upload, bucket, key, time.time(), json.dumps(headers), json.dumps(lock)))
        return upload

    def upload(self, db, bucket: str, key: str, upload: str) -> sqlite3.Row:
        row = db.execute("SELECT * FROM uploads WHERE id=? AND bucket=? AND key=?",
                         (upload, bucket, key)).fetchone()
        if row is None:
            raise S3Error(404, "NoSuchUpload", "The specified multipart upload does not exist")
        return row

    def uploads(self, db, bucket: str, prefix: str) -> list[sqlite3.Row]:
        self.bucket(db, bucket)
        return [r for r in db.execute("SELECT * FROM uploads WHERE bucket=? ORDER BY key, created", (bucket,))
                if r["key"].startswith(prefix)]

    def parts(self, db, upload: str) -> list[sqlite3.Row]:
        return db.execute("SELECT * FROM parts WHERE upload=? ORDER BY number", (upload,)).fetchall()

    def put_part(self, db, bucket, key, upload, number: int, pieces) -> str:
        self.upload(db, bucket, key, upload)
        blob, size, etag = self.write_blob(db, pieces)
        try:
            with self.write(db):
                self.upload(db, bucket, key, upload)
                old = db.execute("SELECT blob FROM parts WHERE upload=? AND number=?", (upload, number)).fetchone()
                if old:
                    self._drop_blobs(db, [old["blob"]])
                db.execute("REPLACE INTO parts VALUES(?,?,?,?,?,?)",
                           (upload, number, blob, size, etag, time.time()))
        except BaseException:
            self.discard_blob(db, blob)
            raise
        return etag

    def complete_upload(self, db, bucket, key, upload, wanted: list[tuple[int, str]],
                        if_match: str | None = None, if_none_match: bool = False) -> sqlite3.Row:
        with self.write(db):
            row = self.upload(db, bucket, key, upload)
            have = {p["number"]: p for p in self.parts(db, upload)}
            numbers = [n for n, _ in wanted]
            if not wanted or numbers != sorted(set(numbers)):
                raise S3Error(400, "InvalidPartOrder", "Parts must be listed once each, in ascending order")
            for n, etag in wanted:
                if n not in have or have[n]["etag"] != etag.strip('"'):
                    raise S3Error(400, "InvalidPart", f"Part {n} was not uploaded or its ETag differs")
            chosen = [have[n] for n in numbers]
            if any(p["size"] < MIN_PART for p in chosen[:-1]):
                raise S3Error(400, "EntityTooSmall", "Every part but the last must be at least 5 MiB")
            md5 = hashlib.md5(b"".join(bytes.fromhex(p["etag"]) for p in chosen), usedforsecurity=False)
            version = self._add(
                db, bucket, key, [p["blob"] for p in chosen], sum(p["size"] for p in chosen),
                f"{md5.hexdigest()}-{len(chosen)}", json.loads(row["headers"]), json.loads(row["lock"]),
                if_match, if_none_match)
            for n in numbers:  # these blobs now belong to the object
                db.execute("DELETE FROM parts WHERE upload=? AND number=?", (upload, n))
            self._drop_upload(db, upload)
            return version

    def abort_upload(self, db, bucket, key, upload) -> None:
        with self.write(db):
            self.upload(db, bucket, key, upload)
            self._drop_upload(db, upload)

    def _drop_upload(self, db, upload: str) -> None:
        self._drop_blobs(db, [p["blob"] for p in self.parts(db, upload)])
        db.execute("DELETE FROM parts WHERE upload=?", (upload,))
        db.execute("DELETE FROM uploads WHERE id=?", (upload,))
