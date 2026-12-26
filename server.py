"""Configure and run the store: the S3 API on one port, the web console on the next.

With a public address, the port after those serves the console to the tunnel on this computer.
The S3 API itself is never offered to the internet.
"""
import contextlib
import json
import os
import re
import secrets
import threading
from pathlib import Path

from console import ConsoleHandler
from lan import Responder, lan_ip
from s3_http import S3Handler, Server
from store import Store

ROOT = Path(__file__).resolve().parent
DATABASE = "s3.db"
SETTINGS = {"endpoint": "AWS_ENDPOINT_URL", "access_key": "AWS_ACCESS_KEY_ID", "secret_key": "AWS_SECRET_ACCESS_KEY"}
NAME = "qamar-s3.local"


def env_file(home: Path) -> Path:
    """Where the settings are: next to the code for the default store, else in the store's folder."""
    return (ROOT if home.resolve() == ROOT / ".data" else home) / ".env"


def read_env(path: Path) -> dict:
    values = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        name, equals, value = line.partition("=")
        if equals and not line.lstrip().startswith("#"):
            values[name.strip()] = value.strip().strip("\"'")
    return values


def load_config(home: Path, port: int = 9000) -> dict:
    """Read the store's endpoint and credentials, generating them on first use.

    Only the file is read, never the process environment: AWS_* variables set there may
    belong to a real AWS account.
    """
    path, old = env_file(home), home / "config.json"
    if not path.exists():
        home.mkdir(parents=True, exist_ok=True)
        config = json.loads(old.read_text()) if old.exists() else {  # old: used by earlier versions
            "endpoint": f"http://127.0.0.1:{port}",
            "access_key": "local-" + secrets.token_hex(6),
            "secret_key": secrets.token_urlsafe(32),
        }
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("# Settings and keys for local-s3. Keep this file private; don't commit it.\n")
            f.writelines(f"{name}={config[field]}\n" for field, name in SETTINGS.items())
            f.write("AWS_REGION=us-east-1\n")
        old.unlink(missing_ok=True)
    values = read_env(path)
    missing = [name for name in SETTINGS.values() if not values.get(name)]
    if missing:
        raise RuntimeError(f"{path} has no value for {', '.join(missing)}")
    config = {field: values[name] for field, name in SETTINGS.items()}
    if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", config["endpoint"]):
        raise RuntimeError(f"AWS_ENDPOINT_URL in {path} must look like http://127.0.0.1:9000")
    return config


def urls(config: dict, host: str) -> tuple[str, str]:
    """(S3 endpoint, web console) as seen through the given host address."""
    port = int(config["endpoint"].rsplit(":", 1)[1])
    return f"http://{host}:{port}", f"http://{host}:{port + 1}/"


@contextlib.contextmanager
def running(home: Path, config: dict, lan: bool = False, web_port: int | None = None, origin: str = ""):
    """Serve from background threads, on loopback unless lan is set.

    origin is the public https address, if a tunnel or proxy on this computer leads from it
    to the third port.

    web_port adds a second port for the console. It and the .local name are conveniences:
    if either is unavailable, a notice is printed and the rest still runs.
    """
    if origin and len(config["secret_key"]) < 32:
        raise RuntimeError("the secret key is too short to put on the internet; use at least 32 random characters")
    port = int(config["endpoint"].rsplit(":", 1)[1])
    servers, responder, host = [], None, "0.0.0.0" if lan else "127.0.0.1"
    try:
        # Take the ports first: they also guarantee that only one server uses the database.
        wanted = [(host, port, S3Handler), (host, port + 1, ConsoleHandler)]
        if origin:
            wanted.append(("127.0.0.1", port + 2, ConsoleHandler))
        for address, p, handler in wanted:
            try:
                servers.append(Server((address, p), handler, None, config))
            except OSError as e:
                raise RuntimeError(f"can't listen on port {p}: {e.strerror or e}. If another local-s3 is "
                                   "running, use that one; otherwise stop the program on that port") from None
        if origin:
            servers[2].https = True
        public = [f"{origin}/"] if origin else []
        if web_port:
            try:
                servers.append(Server((host, web_port), ConsoleHandler, None, config))
            except OSError as e:
                print(f"Port {web_port} is not available ({e.strerror or e}); use port {port + 1}.", flush=True)
                web_port = None
        if lan:
            suffix = "/" if web_port == 80 else f":{web_port or port + 1}/"
            nearby = [f"http://{lan_ip()}{suffix}"]
            try:
                responder = Responder(NAME)
                nearby.insert(0, f"http://{NAME}{suffix}")
            except OSError as e:
                print(f"Can't announce {NAME} ({e.strerror or e}); use the IP address.", flush=True)
            public += nearby
        for s in servers:
            s.public, s.origin = public, origin
        store = Store(home / DATABASE)
        for s in servers:
            s.store = store
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        try:
            yield servers[1].public
        finally:
            for s in servers:
                s.shutdown()
            store.checkpoint()
    finally:
        if responder:
            responder.close()
        for s in servers:
            s.server_close()
