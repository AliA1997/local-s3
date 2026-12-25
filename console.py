"""The web console: one static page and a small JSON API for it. It also serves sealed links.

Sign-ins are kept in the database, so they survive restarts. The browser holds only a
random id, in a cookie that scripts can't read. Every API call must also carry a custom
header, which browsers don't let other sites send, so they can't act on the store.
"""
import hmac
import json
import time
from http.cookies import CookieError, SimpleCookie
from pathlib import Path

import links
import qr
import sigv4
from s3_http import BUCKET_NAME, Handler, S3Error, bad, iso

PAGE = Path(__file__).with_name("console.html")
POLICY = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; "
          "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
COOKIE = "local_s3_session"
SESSION = 24 * 3600
PAIRING = 2 * 60
LINK = 30 * 60


class ConsoleHandler(Handler):
    def send_error_body(self, e: S3Error) -> None:
        if self.path.startswith(links.PATH):  # opened by a person, not by the page's script
            return self.reply(e.status, e.message.encode(), {
                "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", **e.headers})
        self.json({"error": e.message}, e.status)

    def end_headers(self) -> None:
        if self.server.https:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        super().end_headers()

    def json(self, value, status: int = 200, headers: dict | None = None) -> None:
        self.reply(status, json.dumps(value).encode(),
                   {"Content-Type": "application/json", "Cache-Control": "no-store", **(headers or {})})

    def session(self) -> str:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
        except CookieError:
            return ""
        return cookie.value if cookie else ""

    def set_session(self, token: str, seconds: int) -> None:
        secure = "; Secure" if self.server.https else ""
        self.json({}, headers={
            "Set-Cookie": f"{COOKIE}={token}; Max-Age={seconds}; Path=/; HttpOnly; SameSite=Strict{secure}"})

    def form(self) -> dict:
        if self.body.left > 1 << 16:
            raise bad("The request is too large")
        try:
            value = json.loads(b"".join(self.body.pieces()))
            return {k: v for k, v in value.items() if isinstance(v, str)}
        except (ValueError, AttributeError):
            raise bad("Expected a JSON object") from None

    def route(self, path: str) -> None:
        method = "GET" if self.command == "HEAD" else self.command
        if (method, path) == ("GET", "/"):
            return self.reply(200, PAGE.read_bytes(), {
                "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": POLICY,
                "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        if method == "GET" and path.startswith(links.PATH):
            return self.shared(path)
        if path.startswith("/api/") and self.headers.get("X-Local-S3") != "1":
            raise bad("Missing header", status=403)
        if (method, path) == ("POST", "/api/login"):
            form, ok = self.form(), True
            for name in ("access_key", "secret_key"):
                ok &= hmac.compare_digest(form.get(name, "").strip().encode(), self.config[name].encode())
            if not ok:
                raise bad("Those keys are not right. Run the info command to see them.", status=403)
            return self.set_session(self.store.new_token(self.db, "session", SESSION), SESSION)
        if (method, path) == ("POST", "/api/pair"):
            if not self.store.take_token(self.db, "pair", self.form().get("code", "")):
                raise bad("That QR code has expired or was already used. Show a new one.", status=403)
            return self.set_session(self.store.new_token(self.db, "session", SESSION), SESSION)
        function = ROUTES.get((method, path))
        if function is None:
            raise bad("Not found", status=404)
        if not self.store.has_token(self.db, "session", self.session()):
            raise bad("Sign in again", status=401)
        function(self)

    def shared(self, path: str) -> None:
        """Send the object that a sealed link stands for."""
        self.bucket, self.key, link = links.unseal(self.config, path)
        if link and not self.store.is_current_link(self.db, self.bucket, self.key, link):
            raise links.refused()

        def adjust(headers: dict) -> dict:
            headers = {k: v for k, v in headers.items() if not k.startswith("x-amz-")}
            headers |= {"cache-control": "private, no-store", "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex"}
            # Files share the console's address, so a stored web page must not run scripts there.
            # Browsers won't show a sandboxed PDF, and a PDF can't act on the page's address.
            if headers["content-type"] != "application/pdf":
                headers["Content-Security-Policy"] = "sandbox"
            if not link:
                name = sigv4.enc(self.key.rsplit("/", 1)[-1])
                headers["content-disposition"] = f"attachment; filename*=UTF-8''{name}"
            return headers

        self.send_object(None, adjust)

    @staticmethod
    def target(source: dict) -> tuple[str, str]:
        bucket, key = source.get("bucket", ""), source.get("key", "")
        if not bucket or not key or len(key.encode()) > 1024:
            raise bad("Give a bucket and a key of at most 1024 bytes")
        return bucket, key

    def logout(self) -> None:
        self.store.take_token(self.db, "session", self.session())
        self.set_session("", 0)

    def new_pairing(self) -> None:
        """A one-time code per address, drawn as QR codes for a phone to scan."""
        if not self.server.public:
            raise bad("Other devices can't connect yet. Restart with: python locals3.py serve --lan", status=409)
        codes = []
        for base in self.server.public:
            # After the #, the code stays in the browser and out of any log or proxy.
            rows = qr.encode(f"{base}#pair={self.store.new_token(self.db, 'pair', PAIRING)}")
            codes.append({"address": base, "size": len(rows), "path": "".join(
                f"M{x} {y}h1v1h-1z" for y, row in enumerate(rows) for x, dark in enumerate(row) if dark)})
        self.json({"codes": codes, "seconds": PAIRING})

    def buckets(self) -> None:
        self.json([b["name"] for b in self.store.buckets(self.db)])

    def create_bucket(self) -> None:
        name = self.form().get("name", "")
        if not BUCKET_NAME.fullmatch(name):
            raise bad("Use 3-63 lowercase letters, digits, dots or hyphens")
        self.store.create_bucket(self.db, name)
        self.json({})

    def list(self) -> None:
        q = self.query
        page = self.store.list_page(self.db, q.get("bucket", ""), q.get("prefix", ""), "/", q.get("after", ""))
        self.json({"folders": page["prefixes"], "next": page["last"] if page["truncated"] else None,
                   "files": [{"key": r["key"], "size": r["size"], "modified": iso(r["modified"])}
                             for r, _ in page["items"]]})

    def upload(self) -> None:
        bucket, key = self.target(self.query)
        kind = self.headers.get("Content-Type")
        self.store.put(self.db, bucket, key, self.body.pieces(), {"content-type": kind} if kind else {})
        self.json({})

    def download(self) -> None:
        bucket, key = self.target(self.query)
        self.store.find(self.db, bucket, key)
        self.json({"url": links.seal(self.config, bucket, key, 60)})

    def new_link(self) -> None:
        bucket, key = self.target(self.form())
        expires = time.time() + LINK
        path = links.seal(self.config, bucket, key, LINK, self.store.new_link(self.db, bucket, key))
        base = self.server.origin or f"http://{self.headers.get('Host', '')}"
        self.json({"url": base + path, "expires": iso(expires)})

    def delete(self) -> None:
        self.store.delete(self.db, *self.target(self.form()))
        self.json({})


C = ConsoleHandler
ROUTES = {
    ("GET", "/api/buckets"): C.buckets, ("POST", "/api/buckets"): C.create_bucket,
    ("GET", "/api/list"): C.list, ("PUT", "/api/upload"): C.upload,
    ("GET", "/api/download"): C.download, ("POST", "/api/link"): C.new_link, ("POST", "/api/delete"): C.delete,
    ("POST", "/api/logout"): C.logout, ("POST", "/api/pairing"): C.new_pairing,
}
