"""The S3 REST API on top of store.Store, using only the standard library.

Anything S3 offers that isn't implemented gets a NotImplemented error rather than
being ignored, so a client never believes a setting took effect when it did not.
"""
import base64
import binascii
import hashlib
import json
import re
import socket
import sys
import traceback
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timezone
from email.utils import formatdate, parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

import sigv4
from store import CorruptData, S3Error

NS = "http://s3.amazonaws.com/doc/2006-03-01/"
READ = 1 << 18
MAX_XML = 8 << 20
DRAIN = 64 << 20
BUCKET_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
KEPT_HEADERS = ("content-type", "cache-control", "content-disposition", "content-encoding",
                "content-language", "expires")
REFUSED_HEADERS = ("x-amz-server-side-encryption", "x-amz-tagging", "x-amz-website-redirect-location")
CHECKSUMS = {"x-amz-checksum-sha1": hashlib.sha1, "x-amz-checksum-sha256": hashlib.sha256}


def bad(message: str, code: str = "InvalidRequest", status: int = 400) -> S3Error:
    return S3Error(status, code, message)


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def from_iso(text: str) -> float:
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise bad(f"bad date {text!r}", "InvalidArgument") from None
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


def xml(tag: str, *children) -> bytes:
    """Build a document from nested (tag, text or list of children) pairs."""
    def add(parent, items):
        for name, value in items:
            e = ET.SubElement(parent, name)
            if isinstance(value, list):
                add(e, value)
            else:
                e.text = str(value)

    root = ET.Element(tag, xmlns=NS)
    add(root, children)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


class Body:
    """A request body of known length; nothing is read past its end."""

    def __init__(self, handler, length: int):
        self.handler, self.left = handler, length

    def read(self, n: int) -> bytes:
        self.handler.send_continue()
        data = self.handler.rfile.read(min(n, self.left))
        self.left -= len(data)
        if not data and self.left:
            raise ConnectionError("client went away")
        return data

    def exactly(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            data = self.read(n - len(out))
            if not data:
                raise bad("The request body ended early", "IncompleteBody")
            out += data
        return bytes(out)

    def line(self) -> bytes:
        self.handler.send_continue()
        data = self.handler.rfile.readline(min(self.left, 8192))
        self.left -= len(data)
        if not data.endswith(b"\r\n"):
            raise bad("Malformed chunked body", "IncompleteBody")
        return data[:-2]

    def pieces(self):
        while self.left:
            yield self.read(READ)


class Handler(BaseHTTPRequestHandler):
    """What the S3 API and the web console have in common."""
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "local-s3", ""
    disable_nagle_algorithm = True
    timeout = 120
    db = None

    def setup(self):
        super().setup()
        self.store, self.config = self.server.store, self.server.config

    def finish(self):
        if self.db is not None:
            self.db.close()
        super().finish()

    def log_message(self, *args):
        pass

    def parse_request(self) -> bool:
        self.expects_continue = False
        return super().parse_request()

    def handle_expect_100(self) -> bool:
        self.expects_continue = True  # answered on the first read, so refused uploads send nothing
        return True

    def send_continue(self) -> None:
        if self.expects_continue:
            self.expects_continue = False
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def dispatch(self) -> None:
        self.started = False
        self.body = Body(self, 0)
        if self.db is None:
            self.db = self.store.connect()
        try:
            if "Transfer-Encoding" in self.headers:
                self.close_connection = True
                raise bad("Send a Content-Length", "MissingContentLength", 411)
            length = self.headers.get("Content-Length", "0")
            if not re.fullmatch(r"[0-9]{1,18}", length) or len(self.headers.get_all("Content-Length", [])) > 1:
                self.close_connection = True
                raise bad("Bad Content-Length")
            self.body = Body(self, int(length))
            raw_path, _, raw_query = self.path.partition("?")
            try:
                path = unquote(raw_path, errors="strict")
                self.pairs = sigv4.parse_query(raw_query)
            except UnicodeDecodeError:
                raise bad("The URL is not valid UTF-8", "InvalidURI") from None
            self.query = dict(self.pairs)
            self.route(path)
        except S3Error as e:
            self.fail(e)
        except (ConnectionError, TimeoutError):
            raise
        except Exception as e:
            print(f"error: {self.command} request failed: {e!r}", file=sys.stderr, flush=True)
            if not isinstance(e, CorruptData):
                traceback.print_exc()
            self.fail(S3Error(500, "InternalError", "Internal error; see the server's output"))
        self.finish_body()

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = dispatch

    def fail(self, e: S3Error) -> None:
        if self.started:  # part of the response is out; a cut connection is the only honest signal
            self.close_connection = True
        else:
            self.finish_body()
            self.send_error_body(e)

    def finish_body(self) -> None:
        """Leave the connection ready for the next request, or close it."""
        if self.body.left and (self.expects_continue or self.body.left > DRAIN):
            self.close_connection = True
        elif not self.close_connection:
            for _ in self.body.pieces():
                pass

    def reply(self, status: int = 200, data: bytes = b"", headers: dict | None = None,
              length: int | None = None) -> None:
        self.started = True
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if status not in (204, 304):
            self.send_header("Content-Length", str(len(data) if length is None else length))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if data and self.command != "HEAD":
            self.wfile.write(data)

    # -- sending an object ----------------------------------------------------

    @staticmethod
    def version_header(row) -> dict:
        return {} if row["version_id"] == "null" else {"x-amz-version-id": row["version_id"]}

    def send_object(self, version: str | None, adjust) -> None:
        """Send self.bucket/self.key, with its response headers passed through adjust."""
        with self.store.snapshot(self.db):
            row = self.store.find(self.db, self.bucket, self.key, version)
            etag, modified = f'"{row["etag"]}"', int(row["modified"])
            headers = {"content-type": "binary/octet-stream", **json.loads(row["headers"])}
            headers |= {"ETag": etag, "Last-Modified": formatdate(modified, usegmt=True),
                        "Accept-Ranges": "bytes", **self.version_header(row)}
            if row["lock_mode"]:
                headers |= {"x-amz-object-lock-mode": row["lock_mode"],
                            "x-amz-object-lock-retain-until-date": iso(row["lock_until"])}
            if row["legal_hold"]:
                headers["x-amz-object-lock-legal-hold"] = "ON"
            headers = adjust(headers)

            if status := self.check_conditions(etag, modified):
                return self.reply(status, headers={k: headers[k] for k in ("ETag", "Last-Modified")})
            start, length = 0, row["size"]
            if span := self.byte_range(row["size"], etag):
                start, length = span
                headers["Content-Range"] = f"bytes {start}-{start + length - 1}/{row['size']}"
            pieces = self.store.read(self.db, row["seq"], start, length)
            # Read the first piece before answering, so that damage found there is a clean error.
            first = next(pieces, b"") if self.command == "GET" else b""
            self.reply(206 if span else 200, first, headers, length)
            if self.command == "GET":
                for piece in pieces:
                    self.wfile.write(piece)

    def check_conditions(self, etag: str, modified: int) -> int | None:
        def matches(value: str) -> bool:
            return value.strip() == "*" or etag.strip('"') in [
                v.strip().removeprefix("W/").strip('"') for v in value.split(",")]

        def date(name: str):
            try:
                return parsedate_to_datetime(self.headers.get(name, "")).timestamp()
            except (TypeError, ValueError):
                return None

        if "If-Match" in self.headers:
            if not matches(self.headers["If-Match"]):
                return 412
        elif (t := date("If-Unmodified-Since")) is not None and modified > t:
            return 412
        if "If-None-Match" in self.headers:
            if matches(self.headers["If-None-Match"]):
                return 304
        elif (t := date("If-Modified-Since")) is not None and modified <= t:
            return 304
        return None

    def byte_range(self, size: int, etag: str) -> tuple[int, int] | None:
        m = re.fullmatch(r"bytes=([0-9]{0,18})-([0-9]{0,18})", self.headers.get("Range", "").strip())
        if not m or not (m[1] or m[2]) or self.headers.get("If-Range", etag) != etag:
            return None
        if m[1]:
            start = int(m[1])
            end = min(int(m[2]), size - 1) if m[2] else size - 1
            if m[2] and int(m[2]) < start:
                return None
        else:
            start, end = max(0, size - int(m[2])), size - 1
        if start > end:
            raise S3Error(416, "InvalidRange", "The requested range is not satisfiable",
                          {"Content-Range": f"bytes */{size}"})
        return start, end - start + 1


class S3Handler(Handler):
    def send_error_body(self, e: S3Error) -> None:
        root = ET.Element("Error")
        ET.SubElement(root, "Code").text = e.code
        ET.SubElement(root, "Message").text = e.message
        self.reply(e.status, ET.tostring(root, encoding="utf-8", xml_declaration=True),
                   {"Content-Type": "application/xml", **e.headers})

    def reply_xml(self, tag: str, *children) -> None:
        self.reply(200, xml(tag, *children), {"Content-Type": "application/xml"})

    # -- request bodies -------------------------------------------------------

    def data(self):
        """The decoded body in pieces. Raises at the end if any hash is wrong."""
        declared = self.payload
        streaming = declared.startswith("STREAMING-")
        sha = hashlib.sha256() if not streaming and declared != "UNSIGNED-PAYLOAD" else None
        md5 = hashlib.md5(usedforsecurity=False) if "Content-MD5" in self.headers else None
        crc, size, trailers = 0, 0, {}
        sums = {name: make() for name, make in CHECKSUMS.items()
                if name in self.headers or name in self.headers.get("x-amz-trailer", "").lower()}
        hashes = [h for h in (sha, md5, *sums.values()) if h]
        for piece in self.unchunk(trailers) if streaming else self.body.pieces():
            size += len(piece)
            crc = zlib.crc32(piece, crc)
            for h in hashes:
                h.update(piece)
            yield piece
        if sha and sha.hexdigest() != declared:
            raise bad("The body does not match x-amz-content-sha256", "XAmzContentSHA256Mismatch")
        if streaming and str(size) != self.headers.get("x-amz-decoded-content-length", str(size)):
            raise bad("The body is not as long as declared", "IncompleteBody")
        actual = {name: h.digest() for name, h in sums.items()}
        actual["x-amz-checksum-crc32"] = crc.to_bytes(4, "big")
        if md5:
            actual["content-md5"] = md5.digest()
        for name, digest in actual.items():
            want = trailers.get(name) or self.headers.get(name)
            if want and want.strip() != base64.b64encode(digest).decode():
                raise bad(f"The body does not match {name}", "BadDigest")

    def unchunk(self, trailers: dict):
        """Decode aws-chunked bodies, checking each chunk's signature if it has one."""
        signed = self.payload.startswith("STREAMING-AWS4-HMAC-SHA256-PAYLOAD")
        if not signed and self.payload != "STREAMING-UNSIGNED-PAYLOAD-TRAILER":
            raise S3Error(501, "NotImplemented", f"{self.payload} is not supported")
        previous = self.signature
        while True:
            head = self.body.line().decode("latin-1")
            m = re.fullmatch(r"([0-9a-fA-F]{1,12})(?:;chunk-signature=([0-9a-f]{64}))?", head)
            if not m or (signed and not m[2]):
                raise bad("Malformed chunked body", "IncompleteBody")
            left, digest = int(m[1], 16), hashlib.sha256()
            final = left == 0
            while left:
                piece = self.body.exactly(min(left, READ))
                left -= len(piece)
                digest.update(piece)
                yield piece
            if signed:
                want = self.signer.sign(previous, sigv4.EMPTY, digest.hexdigest(),
                                        algorithm="AWS4-HMAC-SHA256-PAYLOAD")
                if want != m[2]:
                    raise bad("A chunk signature does not match", "SignatureDoesNotMatch", 403)
                previous = want
            if final:
                break
            if self.body.line():
                raise bad("Malformed chunked body", "IncompleteBody")
        while self.body.left and (line := self.body.line().decode("latin-1")):
            name, _, value = line.partition(":")
            trailers[name.strip().lower()] = value.strip()
        signature = trailers.pop("x-amz-trailer-signature", None)
        if signed and self.payload.endswith("-TRAILER"):
            text = "".join(f"{k}:{v}\n" for k, v in trailers.items())
            want = self.signer.sign(previous, hashlib.sha256(text.encode("latin-1")).hexdigest(),
                                    algorithm="AWS4-HMAC-SHA256-TRAILER")
            if want != signature:
                raise bad("The trailer signature does not match", "SignatureDoesNotMatch", 403)

    def xml_body(self) -> ET.Element:
        if self.body.left > MAX_XML:
            raise bad("The request body is too large", "MaxMessageLengthExceeded")
        raw = b"".join(self.data())
        try:
            if b"<!DOCTYPE" in raw:
                raise ET.ParseError
            root = ET.fromstring(raw)
        except ET.ParseError:
            raise bad("The XML is not well-formed", "MalformedXML") from None
        for e in root.iter():
            e.tag = e.tag.rpartition("}")[2]
        return root

    # -- routing --------------------------------------------------------------

    def route(self, path: str) -> None:
        self.signer, self.signature, self.payload = sigv4.verify(
            self.config, self.command, path, self.pairs, self.headers)
        bucket, _, key = path.removeprefix("/").partition("/")
        for name in REFUSED_HEADERS:
            if name in self.headers:
                raise S3Error(501, "NotImplemented", f"{name} is not supported")
        method = "GET" if self.command == "HEAD" else self.command
        if not bucket:
            if method != "GET":
                raise bad("Not allowed here", "MethodNotAllowed", 405)
            return self.list_buckets()
        if len(key.encode()) > 1024:
            raise bad("The key is longer than 1024 bytes", "KeyTooLongError")
        self.bucket, self.key = bucket, key
        # Links from before sealed links (see links.py) carry a signed id, so that they can be replaced.
        if LINK_ID in self.query and not self.store.is_current_link(self.db, bucket, key, self.query[LINK_ID]):
            raise bad("This link was replaced by a newer one", "AccessDenied", 403)
        routes = OBJECT_ROUTES if key else BUCKET_ROUTES
        known = {q for _, q in routes}
        action = ""
        for q in self.query:
            if q.lower().startswith(("x-amz-", "response-")) or q in OPTIONS:
                continue
            if q not in known or action:
                raise S3Error(501, "NotImplemented", f"?{q} is not supported here")
            action = q
        function = routes.get((method, action))
        if function is None:
            raise S3Error(501, "NotImplemented", f"{self.command} ?{action} is not supported here")
        function(self)

    def number(self, name: str, default: int, low: int, high: int) -> int:
        text = self.query.get(name, str(default))
        if not re.fullmatch(r"[0-9]{1,9}", text) or int(text) < low:
            raise bad(f"bad {name}", "InvalidArgument")
        if int(text) > high and name != "max-keys":
            raise bad(f"{name} must be at most {high}", "InvalidArgument")
        return min(int(text), high)

    # -- buckets --------------------------------------------------------------

    def list_buckets(self) -> None:
        self.reply_xml(
            "ListAllMyBucketsResult", ("Owner", [("ID", "local"), ("DisplayName", "local")]),
            ("Buckets", [("Bucket", [("Name", b["name"]), ("CreationDate", iso(b["created"]))])
                         for b in self.store.buckets(self.db)]))

    def create_bucket(self) -> None:
        if not BUCKET_NAME.fullmatch(self.bucket):
            raise bad("The bucket name is not valid", "InvalidBucketName")
        self.store.create_bucket(self.db, self.bucket,
                                 self.headers.get("x-amz-bucket-object-lock-enabled", "").lower() == "true")
        self.reply(200, headers={"Location": f"/{self.bucket}"})

    def delete_bucket(self) -> None:
        self.store.delete_bucket(self.db, self.bucket)
        self.reply(204)

    def get_location(self) -> None:
        self.store.bucket(self.db, self.bucket)
        self.reply_xml("LocationConstraint")

    def get_versioning(self) -> None:
        status = self.store.bucket(self.db, self.bucket)["versioning"]
        self.reply_xml("VersioningConfiguration", *([("Status", status)] if status else []))

    def put_versioning(self) -> None:
        status = self.xml_body().findtext("Status")
        if status not in ("Enabled", "Suspended"):
            raise bad("Status must be Enabled or Suspended", "MalformedXML")
        self.store.set_versioning(self.db, self.bucket, status)
        self.reply()

    def get_lock_config(self) -> None:
        if not self.store.bucket(self.db, self.bucket)["object_lock"]:
            raise bad("Object Lock configuration does not exist for this bucket",
                      "ObjectLockConfigurationNotFoundError", 404)
        self.reply_xml("ObjectLockConfiguration", ("ObjectLockEnabled", "Enabled"))

    def encoder(self):
        kind = self.query.get("encoding-type")
        if kind not in (None, "url"):
            raise bad("encoding-type must be url", "InvalidArgument")
        return (lambda s: sigv4.enc(s, "/")) if kind else (lambda s: s)

    def list_objects(self) -> None:
        if self.command == "HEAD":
            self.store.bucket(self.db, self.bucket)
            return self.reply(200, headers={"x-amz-bucket-region": "us-east-1"})
        q, name = self.query, self.encoder()
        v2 = q.get("list-type") == "2"
        limit = self.number("max-keys", 1000, 0, 1000)
        after = q.get("start-after" if v2 else "marker", "")
        if v2 and "continuation-token" in q:
            try:
                after = base64.urlsafe_b64decode(q["continuation-token"]).decode()
            except (binascii.Error, ValueError):
                raise bad("The continuation token is not valid", "InvalidArgument") from None
        prefix, delimiter = q.get("prefix", ""), q.get("delimiter", "")
        page = self.store.list_page(self.db, self.bucket, prefix, delimiter, after, limit)
        out = [("Name", self.bucket), ("Prefix", name(prefix)), ("MaxKeys", limit),
               ("IsTruncated", str(page["truncated"]).lower())]
        if delimiter:
            out.append(("Delimiter", name(delimiter)))
        if "encoding-type" in q:
            out.append(("EncodingType", "url"))
        if v2:
            out.append(("KeyCount", len(page["items"]) + len(page["prefixes"])))
            if "start-after" in q:
                out.append(("StartAfter", name(q["start-after"])))
            if "continuation-token" in q:
                out.append(("ContinuationToken", q["continuation-token"]))
            if page["truncated"]:
                out.append(("NextContinuationToken", base64.urlsafe_b64encode(page["last"].encode()).decode()))
        else:
            out.append(("Marker", name(after)))
            if page["truncated"]:
                out.append(("NextMarker", name(page["last"])))
        for row, _ in page["items"]:
            out.append(("Contents", [
                ("Key", name(row["key"])), ("LastModified", iso(row["modified"])),
                ("ETag", f'"{row["etag"]}"'), ("Size", row["size"]), ("StorageClass", "STANDARD")]))
        out += [("CommonPrefixes", [("Prefix", name(p))]) for p in page["prefixes"]]
        self.reply_xml("ListBucketResult", *out)

    def list_versions(self) -> None:
        q, name = self.query, self.encoder()
        limit = self.number("max-keys", 1000, 0, 1000)
        prefix, delimiter, after = q.get("prefix", ""), q.get("delimiter", ""), q.get("key-marker", "")
        page = self.store.list_page(self.db, self.bucket, prefix, delimiter, after, limit,
                               versions=True, after_version=q.get("version-id-marker"))
        out = [("Name", self.bucket), ("Prefix", name(prefix)), ("KeyMarker", name(after)),
               ("VersionIdMarker", q.get("version-id-marker", "")), ("MaxKeys", limit),
               ("IsTruncated", str(page["truncated"]).lower())]
        if delimiter:
            out.append(("Delimiter", name(delimiter)))
        if "encoding-type" in q:
            out.append(("EncodingType", "url"))
        if page["truncated"]:
            out.append(("NextKeyMarker", name(page["last"])))
            if page["last_version"]:
                out.append(("NextVersionIdMarker", page["last_version"]))
        for row, latest in page["items"]:
            entry = [("Key", name(row["key"])), ("VersionId", row["version_id"]),
                     ("IsLatest", str(latest).lower()), ("LastModified", iso(row["modified"]))]
            if row["delete_marker"]:
                out.append(("DeleteMarker", entry))
            else:
                out.append(("Version", [*entry, ("ETag", f'"{row["etag"]}"'), ("Size", row["size"]),
                                        ("StorageClass", "STANDARD")]))
        out += [("CommonPrefixes", [("Prefix", name(p))]) for p in page["prefixes"]]
        self.reply_xml("ListVersionsResult", *out)

    def delete_objects(self) -> None:
        root = self.xml_body()
        objects = root.findall("Object")
        if not 1 <= len(objects) <= 1000:
            raise bad("List between 1 and 1000 objects", "MalformedXML")
        self.store.bucket(self.db, self.bucket)
        quiet, out = root.findtext("Quiet", "").lower() == "true", []
        for o in objects:
            key, version = o.findtext("Key") or "", o.findtext("VersionId") or None
            entry = [("Key", key)] + ([("VersionId", version)] if version else [])
            try:
                marker, is_marker = self.store.delete(self.db, self.bucket, key, version, self.bypass())
                if is_marker:
                    entry += [("DeleteMarker", "true"), ("DeleteMarkerVersionId", marker)]
                if not quiet:
                    out.append(("Deleted", entry))
            except S3Error as e:
                out.append(("Error", [*entry, ("Code", e.code), ("Message", e.message)]))
        self.reply_xml("DeleteResult", *out)

    def list_uploads(self) -> None:
        prefix, name = self.query.get("prefix", ""), self.encoder()
        out = [("Bucket", self.bucket), ("Prefix", name(prefix)), ("IsTruncated", "false")]
        if "encoding-type" in self.query:
            out.append(("EncodingType", "url"))
        for u in self.store.uploads(self.db, self.bucket, prefix):
            out.append(("Upload", [("Key", name(u["key"])), ("UploadId", u["id"]),
                                   ("Initiated", iso(u["created"]))]))
        self.reply_xml("ListMultipartUploadsResult", *out)

    # -- objects --------------------------------------------------------------

    def bypass(self) -> bool:
        return self.headers.get("x-amz-bypass-governance-retention", "").lower() == "true"

    def new_headers(self) -> dict:
        kept = {k.lower(): v for k, v in self.headers.items()
                if k.lower() in KEPT_HEADERS or k.lower().startswith("x-amz-meta-")}
        coding = [c for c in re.split(r"\s*,\s*", kept.pop("content-encoding", "")) if c and c != "aws-chunked"]
        if coding:
            kept["content-encoding"] = ", ".join(coding)
        return kept

    def new_lock(self) -> dict:
        get = self.headers.get
        mode, until = get("x-amz-object-lock-mode"), get("x-amz-object-lock-retain-until-date")
        hold = get("x-amz-object-lock-legal-hold", "OFF")
        if hold not in ("ON", "OFF"):
            raise bad("Legal hold must be ON or OFF", "InvalidArgument")
        when = self.lock_time(mode, until) if mode or until else None
        return {"mode": mode, "until": when, "hold": hold == "ON"}

    @staticmethod
    def lock_time(mode: str | None, until: str | None) -> float:
        if mode not in ("COMPLIANCE", "GOVERNANCE") or not until:
            raise bad("A lock needs a mode (COMPLIANCE or GOVERNANCE) and a date", "InvalidArgument")
        when = from_iso(until)
        if when <= datetime.now(timezone.utc).timestamp():
            raise bad("The retain-until date must be in the future", "InvalidArgument")
        return when

    def conditions(self) -> dict:
        none = self.headers.get("If-None-Match")
        if none not in (None, "*"):
            raise S3Error(501, "NotImplemented", "Only If-None-Match: * is supported for writes")
        return {"if_match": self.headers.get("If-Match"), "if_none_match": none == "*"}

    def put_object(self) -> None:
        if "x-amz-copy-source" in self.headers:
            return self.copy_object()
        if "Content-Length" not in self.headers:
            raise bad("Send a Content-Length", "MissingContentLength", 411)
        row = self.store.put(self.db, self.bucket, self.key, self.data(), self.new_headers(),
                             self.new_lock(), **self.conditions())
        self.reply(200, headers={"ETag": f'"{row["etag"]}"', **self.version_header(row)})

    def copy_source(self):
        for h in ("if-none-match", "if-modified-since", "if-unmodified-since"):
            if f"x-amz-copy-source-{h}" in self.headers:
                raise S3Error(501, "NotImplemented", f"x-amz-copy-source-{h} is not supported")
        text, _, version = self.headers["x-amz-copy-source"].partition("?versionId=")
        bucket, _, key = unquote(text).removeprefix("/").partition("/")
        row = self.store.find(self.db, bucket, key, version or None)
        want = self.headers.get("x-amz-copy-source-if-match")
        if want and want.strip('"') != row["etag"]:
            raise bad("The copy source has changed", "PreconditionFailed", 412)
        return row

    def copy_object(self) -> None:
        source = self.copy_source()
        replace = self.headers.get("x-amz-metadata-directive", "COPY") == "REPLACE"
        if (not replace and (source["bucket"], source["key"]) == (self.bucket, self.key)
                and "?versionId=" not in self.headers["x-amz-copy-source"]):
            raise bad("Copying an object onto itself must replace its metadata")
        headers = self.new_headers() if replace else json.loads(source["headers"])
        row = self.store.put(self.db, self.bucket, self.key,
                             self.store.read(self.db, source["seq"], 0, source["size"]),
                             headers, self.new_lock(), **self.conditions())
        self.reply(200, xml("CopyObjectResult", ("ETag", f'"{row["etag"]}"'),
                            ("LastModified", iso(row["modified"]))),
                   {"Content-Type": "application/xml", **self.version_header(row)})

    def get_object(self) -> None:
        overrides = {}
        for q, value in self.query.items():
            if q.startswith("response-"):
                name = q.removeprefix("response-")
                if name not in KEPT_HEADERS or re.search(r"[\x00-\x1f\x7f]", value):
                    raise bad(f"bad {q}", "InvalidArgument")
                overrides[name] = value.encode().decode("latin-1")
        self.send_object(self.query.get("versionId"), lambda headers: headers | overrides)

    def delete_object(self) -> None:
        version, is_marker = self.store.delete(self.db, self.bucket, self.key,
                                               self.query.get("versionId"), self.bypass())
        headers = {"x-amz-version-id": version} if version else {}
        if is_marker:
            headers["x-amz-delete-marker"] = "true"
        self.reply(204, headers=headers)

    def get_retention(self) -> None:
        row = self.store.find(self.db, self.bucket, self.key, self.query.get("versionId"))
        if not row["lock_mode"]:
            raise bad("The object has no retention", "NoSuchObjectLockConfiguration", 404)
        self.reply_xml("Retention", ("Mode", row["lock_mode"]), ("RetainUntilDate", iso(row["lock_until"])))

    def put_retention(self) -> None:
        root = self.xml_body()
        mode, until = root.findtext("Mode") or None, root.findtext("RetainUntilDate")
        when = self.lock_time(mode, until) if mode or until else None
        self.store.set_retention(self.db, self.bucket, self.key, self.query.get("versionId"),
                                 mode, when, self.bypass())
        self.reply()

    def get_legal_hold(self) -> None:
        row = self.store.find(self.db, self.bucket, self.key, self.query.get("versionId"))
        self.reply_xml("LegalHold", ("Status", "ON" if row["legal_hold"] else "OFF"))

    def put_legal_hold(self) -> None:
        status = self.xml_body().findtext("Status")
        if status not in ("ON", "OFF"):
            raise bad("Status must be ON or OFF", "MalformedXML")
        self.store.set_legal_hold(self.db, self.bucket, self.key, self.query.get("versionId"), status == "ON")
        self.reply()

    # -- multipart uploads ----------------------------------------------------

    def create_upload(self) -> None:
        upload = self.store.create_upload(self.db, self.bucket, self.key, self.new_headers(), self.new_lock())
        self.reply_xml("InitiateMultipartUploadResult", ("Bucket", self.bucket), ("Key", self.key),
                       ("UploadId", upload))

    def put_part(self) -> None:
        number, upload = self.number("partNumber", 0, 1, 10000), self.query["uploadId"]
        if "x-amz-copy-source" not in self.headers:
            etag = self.store.put_part(self.db, self.bucket, self.key, upload, number, self.data())
            return self.reply(200, headers={"ETag": f'"{etag}"'})
        source = self.copy_source()
        start, length = 0, source["size"]
        if "x-amz-copy-source-range" in self.headers:
            m = re.fullmatch(r"bytes=([0-9]{1,18})-([0-9]{1,18})", self.headers["x-amz-copy-source-range"])
            if not m or not int(m[1]) <= int(m[2]) < source["size"]:
                raise bad("The copy range is not valid", "InvalidArgument")
            start, length = int(m[1]), int(m[2]) - int(m[1]) + 1
        etag = self.store.put_part(self.db, self.bucket, self.key, upload, number,
                                   self.store.read(self.db, source["seq"], start, length))
        self.reply_xml("CopyPartResult", ("ETag", f'"{etag}"'),
                       ("LastModified", iso(datetime.now(timezone.utc).timestamp())))

    def new_link(self) -> None:
        """Not part of S3: start a new share link, voiding the object's earlier one."""
        link = self.store.new_link(self.db, self.bucket, self.key)
        self.reply(200, json.dumps({"link": link, "origin": self.server.origin}).encode(),
                   {"Content-Type": "application/json"})

    def list_parts(self) -> None:
        upload = self.query["uploadId"]
        self.store.upload(self.db, self.bucket, self.key, upload)
        self.reply_xml(
            "ListPartsResult", ("Bucket", self.bucket), ("Key", self.key), ("UploadId", upload),
            ("IsTruncated", "false"),
            *(("Part", [("PartNumber", p["number"]), ("LastModified", iso(p["modified"])),
                        ("ETag", f'"{p["etag"]}"'), ("Size", p["size"])])
              for p in self.store.parts(self.db, upload)))

    def complete_upload(self) -> None:
        try:
            wanted = [(int(p.findtext("PartNumber")), p.findtext("ETag").strip())
                      for p in self.xml_body().findall("Part")]
        except (TypeError, ValueError, AttributeError):
            raise bad("Each part needs a number and an ETag", "MalformedXML") from None
        row = self.store.complete_upload(self.db, self.bucket, self.key, self.query["uploadId"], wanted,
                                         **self.conditions())
        self.reply(200, xml("CompleteMultipartUploadResult", ("Location", f"/{self.bucket}/{self.key}"),
                            ("Bucket", self.bucket), ("Key", self.key), ("ETag", f'"{row["etag"]}"')),
                   {"Content-Type": "application/xml", **self.version_header(row)})

    def abort_upload(self) -> None:
        self.store.abort_upload(self.db, self.bucket, self.key, self.query["uploadId"])
        self.reply(204)


LINK_ID = "x-local-link"
H = S3Handler
OPTIONS = {"list-type", "prefix", "delimiter", "marker", "max-keys", "start-after", "fetch-owner",
           "continuation-token", "encoding-type", "key-marker", "version-id-marker", "versionId",
           "partNumber", "x-id", "max-uploads", "max-parts", "part-number-marker", "upload-id-marker",
           LINK_ID}
BUCKET_ROUTES = {  # (method, sub-resource in the query)
    ("GET", ""): H.list_objects, ("PUT", ""): H.create_bucket, ("DELETE", ""): H.delete_bucket,
    ("GET", "location"): H.get_location, ("GET", "versions"): H.list_versions,
    ("GET", "versioning"): H.get_versioning, ("PUT", "versioning"): H.put_versioning,
    ("GET", "object-lock"): H.get_lock_config,
    ("GET", "uploads"): H.list_uploads, ("POST", "delete"): H.delete_objects,
}
OBJECT_ROUTES = {
    ("GET", ""): H.get_object, ("PUT", ""): H.put_object, ("DELETE", ""): H.delete_object,
    ("GET", "retention"): H.get_retention, ("PUT", "retention"): H.put_retention,
    ("GET", "legal-hold"): H.get_legal_hold, ("PUT", "legal-hold"): H.put_legal_hold,
    ("POST", "local-new-link"): H.new_link,
    ("POST", "uploads"): H.create_upload, ("PUT", "uploadId"): H.put_part, ("GET", "uploadId"): H.list_parts,
    ("POST", "uploadId"): H.complete_upload, ("DELETE", "uploadId"): H.abort_upload,
}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    public = ()  # console addresses other devices can open, best first
    origin = ""  # the https address on the internet, if there is one
    https = False  # whether this server is the one behind that address
    # On Windows this option would let two servers share one port.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, address, handler, store, config):
        self.store, self.config = store, config
        super().__init__(address, handler)

    def server_bind(self):
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address):
        if not isinstance(sys.exception(), (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)
