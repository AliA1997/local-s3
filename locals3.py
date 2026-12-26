"""A local, on-premises alternative to AWS S3. Run `python locals3.py --help`."""
import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent

try:
    import cryptography  # noqa: F401
    from botocore.exceptions import BotoCoreError, ClientError
except ModuleNotFoundError:
    # Started with a Python that lacks the dependencies, usually because the virtual
    # environment isn't activated. Use it anyway if it's there.
    venv = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if __name__ == "__main__" and venv.exists() and Path(sys.prefix).resolve() != (ROOT / ".venv").resolve():
        child = subprocess.Popen([str(venv), str(Path(__file__).resolve()), *sys.argv[1:]])
        while True:
            try:
                sys.exit(child.wait())
            except KeyboardInterrupt:
                pass  # Ctrl+C reaches the child too; let it shut down
    sys.exit("error: boto3 or cryptography is not installed. Set them up with:\n"
             f'  python -m venv "{ROOT / ".venv"}"\n'
             f'  "{venv}" -m pip install -r "{ROOT / "requirements.txt"}"')

import links
import server
import sigv4
import tunnel
from lan import lan_ip
from vault import Vault, VaultError, connect, scan

HOME = Path(os.environ.get("LOCALS3_HOME", ROOT / ".data"))


class UsageError(Exception):
    pass


def size(n: float) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TiB"


def number(low: float, high: float, kind=float):
    def parse(text: str):
        value = kind(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return parse


def split_dest(text: str) -> tuple[str, str]:
    bucket, _, key = text.removeprefix("s3://").partition("/")
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
        raise UsageError(f"bad bucket name {bucket!r}: use 3-63 lowercase letters, digits, dots or hyphens")
    return bucket, key


def upload(s3, sources: list[Path], dest: str) -> tuple[int, int, list[str]]:
    """Upload files and folders; return (count, bytes, skipped links)."""
    bucket, prefix = split_dest(dest)
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    jobs, skipped = [], []
    for source in sources:
        source = source.resolve()
        if source.is_file():
            jobs.append((source, prefix + source.name))
        elif source.is_dir():
            for name, path, kind in scan(source):
                if kind == "file":
                    jobs.append((path, f"{prefix}{source.name}/{name}"))
                elif kind != "dir":
                    skipped.append(str(path))
        else:
            raise UsageError(f"no such file or folder: {source}")
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as e:
        if e.response["Error"]["Code"] != "404":
            raise
        s3.create_bucket(Bucket=bucket)

    def send(job) -> int:
        path, key = job
        s3.upload_file(str(path), bucket, key)  # switches to multipart for big files
        return path.stat().st_size

    with ThreadPoolExecutor(8) as pool:
        total = sum(pool.map(send, jobs))
    return len(jobs), total, skipped


def share(config: dict, bucket: str, key: str, hours: float, host: str = "") -> str:
    """Make a sealed link, at the given host or else at the server's public address if it has one.

    The server voids the one made before it for the same object.
    """
    here = config["endpoint"].removeprefix("http://")
    ask = sigv4.presign(config, here, bucket, key, 60, {"local-new-link": ""}, "POST")
    with urllib.request.urlopen(urllib.request.Request(ask, method="POST"), timeout=30) as r:
        made = json.load(r)
    base = made["origin"] if made["origin"] and not host else server.urls(config, host or "127.0.0.1")[1].rstrip("/")
    return base + links.seal(config, bucket, key, hours * 3600, made["link"])


def has_store() -> bool:
    return server.env_file(HOME).exists() or (HOME / "config.json").exists()


def public_address(text: str) -> str:
    """'temporary', 'tailscale', or an https address on the user's own domain."""
    text = text.rstrip("/").lower()
    if text not in ("temporary", "tailscale") and not re.fullmatch(r"https://[a-z0-9.-]{1,69}", text):  # longer won't fit the QR code
        raise argparse.ArgumentTypeError("must look like https://files.example.com, with no port or path")
    return text


def serve(a) -> int:
    first_run = not has_store()
    config = server.load_config(HOME, a.port or 9000)
    if a.port and not config["endpoint"].endswith(f":{a.port}"):
        raise UsageError(f"this store already uses {config['endpoint']}; to move it, edit {server.env_file(HOME)}")
    started, public_tunnel, origin = False, None, ""
    try:
        if a.public:
            door = int(config["endpoint"].rsplit(":", 1)[1]) + 2
            public_tunnel = (tunnel.tailscale(door) if a.public == "tailscale" else
                             tunnel.cloudflare("" if a.public == "temporary" else a.public, door,
                                               server.read_env(server.env_file(HOME)).get(tunnel.TOKEN, "")))
            origin = public_tunnel.origin
        with server.running(HOME, config, a.lan, web_port=80, origin=origin) as public:
            started = True
            api, console = server.urls(config, lan_ip() if a.lan else "127.0.0.1")
            print(f"S3 endpoint: {api}\nWeb console: {'  or  '.join([*public, console])}\n"
                  f"Data: {HOME / server.DATABASE}\nSign-in details: python locals3.py info\nPress Ctrl+C to stop.", flush=True)
            if a.lan:
                print("Open to your network over plain HTTP. Use it on trusted networks only.", flush=True)
            if origin:
                print(f"PUBLIC: anyone on the internet can reach {origin}/ and needs the keys or a link to get in.",
                      flush=True)
                if a.public == "temporary":
                    print("This address is temporary: it changes at every start, and links to it then stop working.\n"
                          "A new address can take a minute to work.", flush=True)
            while True:
                time.sleep(1)
                if public_tunnel:
                    public_tunnel.check()
    except KeyboardInterrupt:
        return 0
    finally:
        if public_tunnel:
            public_tunnel.close()
        if first_run and not started:  # don't get stuck with a port that never worked
            server.env_file(HOME).unlink(missing_ok=True)


def main() -> int:
    p = argparse.ArgumentParser(prog="locals3", description="Local S3 storage, kept in one SQLite file.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the server (Ctrl+C stops it)")
    s.add_argument("--lan", action="store_true", help="accept connections from other machines")
    s.add_argument("--public", nargs="?", const="temporary", type=public_address, metavar="ADDRESS",
                   help="accept connections from the internet over https, through Cloudflare Tunnel: at an "
                        "address on your own domain, such as https://qamar-s3.example.com, or at a temporary "
                        "one if you give none. 'tailscale' uses Tailscale Funnel instead")
    s.add_argument("--port", type=number(1, 65533, int),
                   help="first run only (default: 9000); the console uses the next port")
    sub.add_parser("info", help="show the endpoint and credentials for S3 clients")
    s = sub.add_parser("upload", help="upload files or folders, creating the bucket if needed")
    s.add_argument("source", type=Path, nargs="+")
    s.add_argument("dest", help="BUCKET or BUCKET/path")
    s = sub.add_parser("link", help="make an encrypted, temporary download link, replacing the file's earlier one")
    s.add_argument("object", help="BUCKET/path/to/file")
    s.add_argument("--hours", type=number(0.01, 168), default=0.5, help="default: 0.5 (30 minutes)")
    s.add_argument("--lan", action="store_true", help="make the link for your own network, even if the server is public")

    s = sub.add_parser("backup", help="take a locked, deduplicated snapshot of a folder")
    s.add_argument("folder", type=Path)
    s.add_argument("--keep-days", type=number(1, 3650), default=7,
                   help="lock period; CANNOT be shortened afterwards (default: 7)")
    sub.add_parser("snapshots", help="list snapshots")
    s = sub.add_parser("verify", help="download and hash-check a snapshot")
    s.add_argument("snapshot", nargs="?", default="latest")
    s = sub.add_parser("restore", help="restore a snapshot into an empty folder")
    s.add_argument("snapshot", help="snapshot id or 'latest'")
    s.add_argument("folder", type=Path)
    sub.add_parser("prune", help="delete snapshots whose lock has expired")
    a = p.parse_args()

    if a.cmd == "serve":
        return serve(a)
    if not has_store():
        raise UsageError("no store here yet; start one with: python locals3.py serve")
    config = server.load_config(HOME)

    if a.cmd == "info":
        api, console = server.urls(config, "127.0.0.1")
        print(f"AWS_ENDPOINT_URL={api}\nAWS_ACCESS_KEY_ID={config['access_key']}\n"
              f"AWS_SECRET_ACCESS_KEY={config['secret_key']}\nAWS_REGION=us-east-1\n\n"
              f"Web console: {console} (same two keys)\n"
              f"From other machines, with serve --lan: use {lan_ip()} instead of 127.0.0.1,\n"
              f"or open http://{server.NAME}/")
        return 0
    if a.cmd == "upload":
        count, total, skipped = upload(connect(config), a.source, a.dest)
        print(f"uploaded {count} files, {size(total)}")
        for path in skipped:
            print(f"  skipped link: {path}", file=sys.stderr)
        return 2 if skipped else 0
    if a.cmd == "link":
        bucket, key = split_dest(a.object)
        connect(config).head_object(Bucket=bucket, Key=key)  # fail now, not when it's opened
        print(share(config, bucket, key, a.hours, lan_ip() if a.lan else ""))
        return 0

    v = Vault(config)
    v.init()
    if a.cmd == "backup":
        r = v.backup(a.folder, timedelta(days=a.keep_days))
        print(f"snapshot {r['id']}: {r['files']} files, {size(r['bytes'])}, "
              f"uploaded {size(r['uploaded'])}, locked until {r['until']:%Y-%m-%d %H:%M} UTC")
        for item in r["skipped"]:
            print(f"  skipped {item['path']}: {item['reason']}", file=sys.stderr)
        return 2 if r["skipped"] else 0
    if a.cmd == "snapshots":
        for s in v.snapshots():
            print(s["id"], s["time"])
    elif a.cmd == "verify":
        print(f"ok: {v.verify(a.snapshot)} chunks intact")
    elif a.cmd == "restore":
        print(f"restored {v.restore(a.snapshot, a.folder)} files to {a.folder}")
    elif a.cmd == "prune":
        print(f"removed {v.prune()} expired versions")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (UsageError, VaultError, RuntimeError, OSError, sqlite3.Error, BotoCoreError, ClientError) as e:
        sys.exit(f"error: {e}")
