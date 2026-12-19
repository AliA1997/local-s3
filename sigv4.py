"""AWS Signature Version 4: check signed requests, and make presigned links."""
import hashlib
import hmac
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, unquote

from store import S3Error

ALGORITHM = "AWS4-HMAC-SHA256"
EMPTY = hashlib.sha256(b"").hexdigest()
SKEW = timedelta(minutes=15)
MAX_EXPIRY = 7 * 24 * 3600


def denied(message: str, code: str = "AccessDenied", status: int = 403) -> S3Error:
    return S3Error(status, code, message)


def enc(text: str, safe: str = "") -> str:
    return quote(text, safe=safe + "-_.~")


def parse_query(raw: str) -> list[tuple[str, str]]:
    pairs = (p.partition("=") for p in raw.split("&") if p)
    return [(unquote(k, errors="strict"), unquote(v, errors="strict")) for k, _, v in pairs]


def _mac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode(), hashlib.sha256).digest()


class Signer:
    """The signing key for one request, reused for its signed chunks."""

    def __init__(self, secret: str, stamp: str, scope: str):
        self.stamp, self.scope = stamp, scope
        day, region, service, _ = scope.split("/")
        key = _mac(("AWS4" + secret).encode(), day)
        for part in (region, service, "aws4_request"):
            key = _mac(key, part)
        self.key = key

    def sign(self, *lines: str, algorithm: str = ALGORITHM) -> str:
        return _mac(self.key, "\n".join((algorithm, self.stamp, self.scope, *lines))).hex()

    def request(self, method, path, query, headers: list[tuple[str, str]], payload: str) -> str:
        canonical = "\n".join((
            method, enc(path, "/"),
            "&".join(f"{k}={v}" for k, v in sorted((enc(k), enc(v)) for k, v in query)),
            *(f"{k}:{v}" for k, v in headers), "",
            ";".join(k for k, _ in headers), payload))
        return self.sign(hashlib.sha256(canonical.encode("latin-1")).hexdigest())


def verify(config: dict, method: str, path: str, query: list[tuple[str, str]], headers) -> tuple[Signer, str, str]:
    """Check a request; return (signer, signature, declared payload hash) or raise."""
    params = dict(query)
    presigned = "X-Amz-Signature" in params
    if presigned:
        if params.get("X-Amz-Algorithm") != ALGORITHM:
            raise denied("Unsupported signature algorithm")
        credential, signed = params.get("X-Amz-Credential", ""), params.get("X-Amz-SignedHeaders", "")
        signature, stamp = params["X-Amz-Signature"], params.get("X-Amz-Date", "")
        query = [(k, v) for k, v in query if k != "X-Amz-Signature"]
        payload = headers.get("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
    else:
        m = re.fullmatch(ALGORITHM + r"\s+Credential=([^,\s]+),\s*SignedHeaders=([^,\s]+),\s*Signature=(\w+)",
                         headers.get("Authorization", "").strip())
        if not m:
            raise denied("Access Denied: sign the request with AWS Signature Version 4")
        credential, signed, signature = m.groups()
        stamp, payload = headers.get("x-amz-date", ""), headers.get("x-amz-content-sha256", "")
        if not payload:
            raise denied("Missing x-amz-content-sha256", "InvalidRequest", 400)

    access_key, _, scope = credential.partition("/")
    if not hmac.compare_digest(access_key.encode(), config["access_key"].encode()):
        raise denied("The access key does not exist in our records", "InvalidAccessKeyId")
    try:
        when = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise denied("Missing or bad request date") from None
    if not re.fullmatch(stamp[:8] + r"/[\w-]+/s3/aws4_request", scope):
        raise denied("Bad credential scope", "AuthorizationHeaderMalformed", 400)
    now = datetime.now(timezone.utc)
    if presigned:
        expires = params.get("X-Amz-Expires", "")
        if not re.fullmatch(r"[0-9]{1,6}", expires) or not 1 <= int(expires) <= MAX_EXPIRY:
            raise denied("X-Amz-Expires must be between 1 second and 7 days")
        if when - SKEW > now or now > when + timedelta(seconds=int(expires)):
            raise denied("Request has expired")
    elif abs(now - when) > SKEW:
        raise denied("The request time is too far from the server's time", "RequestTimeTooSkewed")

    names = signed.split(";")
    unsigned = {h.lower() for h in headers if h.lower().startswith("x-amz-")} - set(names)
    if "host" not in names or unsigned - {"x-amz-content-sha256"}:
        raise denied("The host header and every x-amz-* header must be signed")
    values = [(n, ",".join(re.sub(" +", " ", v.strip()) for v in headers.get_all(n, []))) for n in names]
    signer = Signer(config["secret_key"], stamp, scope)
    want = signer.request(method, path, query, values, payload)
    if not hmac.compare_digest(want.encode(), signature.encode()):
        raise denied("The request signature does not match; check the secret key", "SignatureDoesNotMatch")
    return signer, signature, payload


def presign(config: dict, host: str, bucket: str, key: str, seconds: int, extra: dict | None = None,
            method: str = "GET") -> str:
    """A link that works on one object at http://host without credentials."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scope = f"{stamp[:8]}/us-east-1/s3/aws4_request"
    path = f"/{bucket}/{key}"
    query = [*(extra or {}).items(), ("X-Amz-Algorithm", ALGORITHM), ("X-Amz-Date", stamp),
             ("X-Amz-Credential", f"{config['access_key']}/{scope}"),
             ("X-Amz-Expires", str(seconds)), ("X-Amz-SignedHeaders", "host")]
    signature = Signer(config["secret_key"], stamp, scope).request(
        method, path, query, [("host", host)], "UNSIGNED-PAYLOAD")
    query.append(("X-Amz-Signature", signature))
    return f"http://{host}{enc(path, '/')}?" + "&".join(f"{enc(k)}={enc(v)}" for k, v in query)
