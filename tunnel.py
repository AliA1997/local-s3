"""Reach the server from the internet through a tunnel, without opening the router.

Cloudflare Tunnel is the default. HTTPS ends at Cloudflare, which can therefore see the traffic.
With Tailscale Funnel it ends in the Tailscale program on this computer instead.
"""
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

NAME = "qamar-s3"
TOKEN = "CLOUDFLARE_TUNNEL_TOKEN"  # in .env, for a tunnel made on Cloudflare's website
SETTLE = 10  # a tunnel that stops sooner than this never worked
WAIT = 45  # for a temporary address


def program(name: str, folder: str, install: str) -> str:
    """Find a program, also when it was installed after this terminal was opened."""
    places = [Path(os.environ[v]) / folder / f"{name}.exe" for v in ("ProgramFiles", "ProgramFiles(x86)")
              if v in os.environ]
    path = shutil.which(name) or next((str(p) for p in places if p.exists()), None)
    if not path:
        raise RuntimeError(f"--public needs {name}. {install}")
    return path


class Tunnel:
    """A tunnel program as a child process, so that access ends when the server does."""

    def __init__(self, origin: str, command: list[str], env: dict | None = None):
        self.origin, self.command, self.env = origin, command, {**os.environ, **(env or {})}
        self.start()

    def start(self) -> None:
        # Its messages are shown: they may hold a page to open or say what is wrong.
        self.process, self.began = subprocess.Popen(
            self.command, stdin=subprocess.DEVNULL, env=self.env), time.monotonic()

    def check(self) -> None:
        """Call now and then: restarts a tunnel that dropped, for example after an update."""
        if self.process.poll() is None:
            return
        if time.monotonic() - self.began < SETTLE:
            raise RuntimeError("the tunnel could not start; its message is above")
        print("The public tunnel stopped; starting it again.", flush=True)
        self.start()

    def close(self) -> None:
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(10)


class TemporaryTunnel(Tunnel):
    """A Cloudflare tunnel with no account, at a random address that lasts until it stops."""

    def __init__(self, command: list[str]):
        super().__init__("", command)
        self.found = threading.Event()
        threading.Thread(target=self.read, daemon=True).start()
        self.found.wait(WAIT)
        if not self.origin:
            self.close()
            raise RuntimeError("Cloudflare gave no temporary address; try again in a few minutes")

    def start(self) -> None:
        self.process = subprocess.Popen(self.command, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                        encoding="utf-8", errors="replace")

    def read(self) -> None:
        """Pick the address out of the log, and pass on only the errors."""
        for line in self.process.stderr:
            if not self.origin and (m := re.search(r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com", line)):
                self.origin = m[0]
                self.found.set()
            elif " ERR " in line:
                print(line.rstrip(), flush=True)
        self.found.set()

    def check(self) -> None:
        if self.process.poll() is not None:  # a new one would have another address
            raise RuntimeError("the tunnel stopped, and its address with it. Start the server again for a new one")


def cloudflare(origin: str, port: int, token: str = "") -> Tunnel:
    """The user's own tunnel at their address, or a temporary one if origin is empty.

    With a token it is a tunnel made on Cloudflare's website, which also holds its settings;
    otherwise it is the one that the cloudflared program made under the name qamar-s3.
    """
    exe = program("cloudflared", "cloudflared", "Install it with: winget install Cloudflare.cloudflared")
    command = [exe, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"]
    if not origin:
        return TemporaryTunnel(command)
    if token:
        # Cloudflare's page offers whole commands to copy, so find the token in whatever was pasted.
        m = re.search(r"eyJ[\w+/=-]+", token)
        if not m:
            raise RuntimeError(f"{TOKEN} in .env is not a tunnel token; it starts with eyJ")
        print(f"In Cloudflare, the tunnel's route for {origin} must lead to http://127.0.0.1:{port}", flush=True)
        # Not on the command line, where other programs could read it.
        return Tunnel(origin, [exe, "tunnel", "--no-autoupdate", "--loglevel", "warn", "run"], {"TUNNEL_TOKEN": m[0]})
    if not (Path.home() / ".cloudflared" / "cert.pem").exists():
        host = origin.removeprefix("https://")
        raise RuntimeError(f"to use a tunnel made on Cloudflare's website, put its token in .env as {TOKEN}=...\n"
                           f"Or set up {host} once with these commands, then try again:\n"
                           f"  cloudflared tunnel login\n  cloudflared tunnel create {NAME}\n"
                           f"  cloudflared tunnel route dns {NAME} {host}")
    return Tunnel(origin, [*command, "--loglevel", "warn", "run", NAME])


def tailscale(port: int) -> Tunnel:
    """Tailscale Funnel at this computer's own name, such as https://qamar-s3.tail1234.ts.net"""
    exe = program("tailscale", "Tailscale", "Install it from https://tailscale.com/download and sign in")
    try:
        r = subprocess.run([exe, "status", "--json"], capture_output=True, encoding="utf-8", timeout=20)
        status = json.loads(r.stdout)
    except (subprocess.TimeoutExpired, ValueError):
        raise RuntimeError("Tailscale is not answering. Start it, then try again") from None
    if status.get("BackendState") != "Running":
        raise RuntimeError("Tailscale is not connected. Run: tailscale up")
    name = (status.get("Self") or {}).get("DNSName", "").rstrip(".")
    if not name:
        raise RuntimeError("This computer has no Tailscale name. Turn on MagicDNS in the Tailscale admin console")
    return Tunnel(f"https://{name}", [exe, "funnel", str(port)])
