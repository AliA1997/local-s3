import base64
import hashlib
import http.client
import json
import os
import sqlite3
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

import lan
import locals3
import qr
import server as s3_server
import sigv4
import store as store_module
from vault import connect

ROOT = Path(__file__).resolve().parent.parent
MIB = 1 << 20


@pytest.fixture
def s3(server):
    return connect(server)


@pytest.fixture
def bucket(s3):
    name = "b-" + uuid.uuid4().hex[:8]
    s3.create_bucket(Bucket=name)
    return name


def code(call, **kw):
    with pytest.raises(ClientError) as e:
        call(**kw)
    return e.value.response["Error"]["Code"]


def test_data_survives_a_killed_server(own_server):
    """Objects are in SQLite, and an unfinished upload leaves nothing behind."""
    home, config = own_server
    body = os.urandom(3 * MIB + 7)

    def spawn():
        p = subprocess.Popen([sys.executable, str(ROOT / "locals3.py"), "serve"], stdout=subprocess.PIPE,
                             text=True, env=os.environ | {"LOCALS3_HOME": str(home)})
        assert "S3 endpoint" in p.stdout.readline()
        return p

    def query(sql):
        db = sqlite3.connect(home / "s3.db")
        try:
            return db.execute(sql).fetchall()
        finally:
            db.close()

    p = spawn()
    try:
        s3 = connect(config)
        s3.create_bucket(Bucket="keep")
        s3.put_object(Bucket="keep", Key="a/b.bin", Body=body, Metadata={"who": "me"}, ContentType="x/y")
        c = http.client.HTTPConnection(config["endpoint"].removeprefix("http://"))
        c.putrequest("PUT", s3.generate_presigned_url(
            "put_object", Params={"Bucket": "keep", "Key": "half"}).removeprefix(config["endpoint"]))
        c.putheader("Content-Length", str(10 * MIB))
        c.endheaders(os.urandom(4 * MIB))
        deadline = time.monotonic() + 20
        while query("SELECT count(*) FROM blobs") != [(2,)]:
            assert time.monotonic() < deadline
            time.sleep(0.02)
    finally:
        p.kill()
        p.wait()
    p = spawn()
    try:
        got = connect(config).get_object(Bucket="keep", Key="a/b.bin")
        assert got["Body"].read() == body
        assert (got["Metadata"], got["ContentType"]) == ({"who": "me"}, "x/y")
        assert code(connect(config).head_object, Bucket="keep", Key="half") == "404"
        assert query("SELECT count(*) FROM blobs") == [(1,)]
        assert b"".join(r[0] for r in query("SELECT data FROM chunks ORDER BY n")) == body
    finally:
        p.kill()
        p.wait()


def test_listing_pages_and_folders(s3, bucket):
    keys = sorted(["a", "a/1", "a/2", "b/x/1", "b/y", "c é&<", "d", "e/1"], key=str.encode)
    for k in keys:
        s3.put_object(Bucket=bucket, Key=k, Body=b"")
    for op in ("list_objects", "list_objects_v2"):
        for size in (1, 2, 3, 100):
            def walk(**kw):
                files, folders = [], []
                for page in s3.get_paginator(op).paginate(Bucket=bucket, PaginationConfig={"PageSize": size}, **kw):
                    files += [o["Key"] for o in page.get("Contents", [])]
                    folders += [p["Prefix"] for p in page.get("CommonPrefixes", [])]
                return files, folders
            assert walk() == (keys, [])
            assert walk(Delimiter="/") == (["a", "c é&<", "d"], ["a/", "b/", "e/"])
            assert walk(Delimiter="/", Prefix="b/") == (["b/y"], ["b/x/"])


def test_versions(s3, bucket):
    s3.put_object(Bucket=bucket, Key="k", Body=b"0")
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    one = s3.put_object(Bucket=bucket, Key="k", Body=b"1")["VersionId"]
    two = s3.put_object(Bucket=bucket, Key="k", Body=b"2")["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key="k")["VersionId"]
    assert code(s3.get_object, Bucket=bucket, Key="k") == "NoSuchKey"
    for size in (1, 3, 100):
        seen = []
        for page in s3.get_paginator("list_object_versions").paginate(
                Bucket=bucket, PaginationConfig={"PageSize": size}):
            seen += [(v["VersionId"], v["IsLatest"]) for v in page.get("DeleteMarkers", []) + page.get("Versions", [])]
        assert seen == [(marker, True), (two, False), (one, False), ("null", False)]
    assert s3.get_object(Bucket=bucket, Key="k", VersionId=one)["Body"].read() == b"1"
    s3.delete_object(Bucket=bucket, Key="k", VersionId=marker)
    assert s3.get_object(Bucket=bucket, Key="k")["Body"].read() == b"2"
    assert code(s3.delete_bucket, Bucket=bucket) == "BucketNotEmpty"


def test_governance_lock_and_legal_hold(s3):
    b = "b-" + uuid.uuid4().hex[:8]
    s3.create_bucket(Bucket=b, ObjectLockEnabledForBucket=True)
    until = datetime.now(timezone.utc) + timedelta(days=1)
    v = {"Bucket": b, "Key": "k", "VersionId": s3.put_object(
        Bucket=b, Key="k", Body=b"x", ObjectLockMode="GOVERNANCE", ObjectLockRetainUntilDate=until)["VersionId"]}
    assert code(s3.delete_object, **v) == "AccessDenied"
    s3.put_object_legal_hold(**v, LegalHold={"Status": "ON"})
    assert code(s3.delete_object, **v, BypassGovernanceRetention=True) == "AccessDenied"
    s3.put_object_legal_hold(**v, LegalHold={"Status": "OFF"})
    s3.delete_object(**v, BypassGovernanceRetention=True)
    s3.delete_bucket(Bucket=b)


def test_multipart_ranges_conditions_and_copies(s3, bucket):
    body = os.urandom(12 * MIB + 5)
    step, parts = 5 * MIB + 3, []
    upload = s3.create_multipart_upload(Bucket=bucket, Key="big", ContentType="a/b")["UploadId"]
    ids = {"Bucket": bucket, "Key": "big", "UploadId": upload}
    for n, at in enumerate(range(0, len(body), step), 1):
        parts.append({"PartNumber": n, "ETag": s3.upload_part(**ids, PartNumber=n, Body=body[at:at + step])["ETag"]})
    assert code(s3.complete_multipart_upload, **ids, MultipartUpload={"Parts": parts[::-1]}) == "InvalidPartOrder"
    s3.complete_multipart_upload(**ids, MultipartUpload={"Parts": parts})
    for a, z in ((0, 0), (MIB - 1, MIB), (5 * MIB, 11 * MIB), (len(body) - 1, len(body) + 99)):
        assert s3.get_object(Bucket=bucket, Key="big", Range=f"bytes={a}-{z}")["Body"].read() == body[a:z + 1]
    assert s3.get_object(Bucket=bucket, Key="big", Range="bytes=-7")["Body"].read() == body[-7:]
    assert code(s3.get_object, Bucket=bucket, Key="big", Range=f"bytes={len(body)}-") == "InvalidRange"
    etag = s3.head_object(Bucket=bucket, Key="big")["ETag"]
    assert code(s3.get_object, Bucket=bucket, Key="big", IfNoneMatch=etag) == "304"
    assert code(s3.put_object, Bucket=bucket, Key="big", Body=b"", IfNoneMatch="*") == "PreconditionFailed"
    s3.copy_object(Bucket=bucket, Key="copy é", CopySource={"Bucket": bucket, "Key": "big"})
    s3.copy({"Bucket": bucket, "Key": "copy é"}, bucket, "copy2")  # multipart copy
    got = s3.get_object(Bucket=bucket, Key="copy2")
    assert (got["Body"].read() == body, got["ContentType"]) == (True, "a/b")
    result = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in ("big", "copy é", "copy2")]})
    assert len(result["Deleted"]) == 3
    s3.delete_bucket(Bucket=bucket)


def test_wrong_credentials_and_unsupported_calls(s3, bucket, server):
    assert code(connect(server | {"secret_key": "x"}).list_buckets) == "SignatureDoesNotMatch"
    assert code(connect(server | {"access_key": "x"}).list_buckets) == "InvalidAccessKeyId"
    assert code(s3.put_bucket_policy, Bucket=bucket, Policy="{}") == "NotImplemented"
    assert code(s3.put_object, Bucket=bucket, Key="k", Body=b"", ServerSideEncryption="AES256") == "NotImplemented"
    assert code(s3.put_object, Bucket=bucket, Key="k", Body=b"a", ChecksumCRC32="AAAAAA==") == "BadDigest"
    assert code(s3.head_object, Bucket=bucket, Key="k") == "404"
    s3.put_object(Bucket=bucket, Key="k", Body=b"a")
    host = server["endpoint"].removeprefix("http://")
    assert urllib.request.urlopen(sigv4.presign(server, host, bucket, "k", 60)).read() == b"a"
    link = sigv4.presign(server, host, bucket, "k", 1)
    time.sleep(2.1)
    with pytest.raises(urllib.error.HTTPError, match="403"):
        urllib.request.urlopen(link)


@pytest.mark.parametrize("damage", [None, "data", "trailer"])
@pytest.mark.parametrize("signed", [True, False])
def test_streaming_uploads(s3, bucket, server, signed, damage):
    """The aws-chunked format that some SDKs and the AWS CLI send."""
    host = server["endpoint"].removeprefix("http://")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scope = f"{stamp[:8]}/us-east-1/s3/aws4_request"
    signer = sigv4.Signer(server["secret_key"], stamp, scope)
    body = b"hello streaming world"
    payload = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" if signed else "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
    headers = sorted({"host": host, "x-amz-content-sha256": payload, "x-amz-date": stamp,
                      "x-amz-trailer": "x-amz-checksum-crc32", "content-encoding": "aws-chunked",
                      "x-amz-decoded-content-length": str(len(body))}.items())
    previous = signature = signer.request("PUT", f"/{bucket}/s", [], headers, payload)
    wire = b""
    for chunk in (body[:9], body[9:], b""):
        extra = ""
        if signed:
            previous = signer.sign(previous, sigv4.EMPTY, hashlib.sha256(chunk).hexdigest(),
                                   algorithm="AWS4-HMAC-SHA256-PAYLOAD")
            extra = f";chunk-signature={previous}"
        wire += f"{len(chunk):x}{extra}\r\n".encode() + (chunk + b"\r\n" if chunk else b"")
    crc = base64.b64encode(zlib.crc32(body).to_bytes(4, "big")).decode()
    wire += f"x-amz-checksum-crc32:{crc}\r\n".encode()
    if signed:
        mac = signer.sign(previous, hashlib.sha256(f"x-amz-checksum-crc32:{crc}\n".encode()).hexdigest(),
                          algorithm="AWS4-HMAC-SHA256-TRAILER")
        wire += f"x-amz-trailer-signature:{mac}\r\n".encode()
    wire += b"\r\n"
    if damage == "data":
        wire = wire.replace(b"world", b"w0rld")
    elif damage == "trailer":
        wire = wire.replace(crc.encode(), b"AAAAAA==")
    c = http.client.HTTPConnection(host)
    c.request("PUT", f"/{bucket}/s", wire, dict(headers) | {
        "Authorization": f"AWS4-HMAC-SHA256 Credential={server['access_key']}/{scope}, "
                         f"SignedHeaders={';'.join(k for k, _ in headers)}, Signature={signature}"})
    r = c.getresponse()
    text = r.read()
    if damage:
        assert r.status in (400, 403), text
        assert code(s3.head_object, Bucket=bucket, Key="s") == "404"
    else:
        assert r.status == 200, text
        got = s3.get_object(Bucket=bucket, Key="s")
        assert got["Body"].read() == body and "ContentEncoding" not in got


def browser(server):
    """A console client with its own cookies."""
    jar = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    base = s3_server.urls(server, "127.0.0.1")[1]

    def call(method, path, body=None, headers=None):
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        r = urllib.request.Request(base + "api/" + path, data, headers or {"X-Local-S3": "1"}, method=method)
        with jar.open(r) as f:
            return json.load(f)
    return call


def refused(status, call, *args, **kw):
    with pytest.raises(urllib.error.HTTPError) as e:
        call(*args, **kw)
    assert e.value.code == status


def sign_in(server):
    call = browser(server)
    call("POST", "login", {k: server[k] for k in ("access_key", "secret_key")})
    return call


def test_console(s3, bucket, server):
    call = browser(server)
    refused(401, call, "GET", "buckets")
    refused(403, call, "POST", "login", {"access_key": server["access_key"], "secret_key": "x"})
    call = sign_in(server)
    refused(403, call, "GET", "buckets", headers={"X-Other": "1"})  # what another site could send
    assert bucket in call("GET", "buckets")
    call("PUT", f"upload?bucket={bucket}&key=d/%C3%A9%20%2B.txt", b"hi")
    assert s3.get_object(Bucket=bucket, Key="d/é +.txt")["Body"].read() == b"hi"
    assert call("GET", f"list?bucket={bucket}")["folders"] == ["d/"]
    with urllib.request.urlopen(call("GET", f"download?bucket={bucket}&key=d/%C3%A9%20%2B.txt")["url"]) as f:
        assert f.read() == b"hi" and f.headers["Content-Disposition"].startswith("attachment")
    call("POST", "delete", {"bucket": bucket, "key": "d/é +.txt"})
    assert call("GET", f"list?bucket={bucket}")["folders"] == []
    refused(409, call, "POST", "pairing")  # this server isn't open to the network
    call("POST", "logout")
    refused(401, call, "GET", "buckets")


def test_new_link_voids_the_old_one(s3, bucket, server):
    call = sign_in(server)
    for key in ("a.png", "b.png"):
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())

    def new(key):
        return call("POST", "link", {"bucket": bucket, "key": key})["url"]

    def get(url):
        with urllib.request.urlopen(url) as f:
            return f.read()

    other, first = new("b.png"), new("a.png")
    assert "X-Amz-Expires=1800&" in first
    assert get(first) == get(first) == b"a.png"
    second = new("a.png")
    refused(403, get, first)
    assert (get(second), get(other)) == (b"a.png", b"b.png")
    third = locals3.share(server, bucket, "a.png", 0.5, "127.0.0.1")  # the command line replaces it too
    refused(403, get, second)
    assert get(third) == b"a.png"
    fourth = new("a.png")
    refused(403, get, third)
    assert get(fourth) == b"a.png"
    link_id = dict(sigv4.parse_query(first.partition("?")[2]))["x-local-link"]
    refused(403, get, first.replace(f"x-local-link={link_id}&", ""))  # can't be stripped off
    refused(404, call, "POST", "link", {"bucket": bucket, "key": "none"})


def test_session_lasts_a_day_and_survives_a_restart(own_server):
    home, config = own_server
    with s3_server.running(home, config):
        call = sign_in(config)
    with s3_server.running(home, config):
        assert call("GET", "buckets") == []
        db = sqlite3.connect(home / "s3.db")
        left = db.execute("SELECT expires FROM tokens WHERE kind='session'").fetchone()[0] - time.time()
        assert 86000 < left <= 86400
        db.execute("UPDATE tokens SET expires=?", (time.time() - 1,))
        db.commit()
        db.close()
        refused(401, call, "GET", "buckets")


def test_pairing_code_works_once(own_server):
    home, config = own_server
    with s3_server.running(home, config):
        store = store_module.Store(home / "s3.db")
        db = store.connect()
        code, late = store.new_token(db, "pair", 60), store.new_token(db, "pair", -1)
        db.close()
        phone, other = browser(config), browser(config)
        refused(401, phone, "GET", "buckets")
        phone("POST", "pair", {"code": code})
        assert phone("GET", "buckets") == []
        for bad in (code, late, "", "x"):
            refused(403, other, "POST", "pair", {"code": bad})


def test_name_lookup_packets():
    name = "qamar-s3.local"
    query = struct.pack("!6H", 7, 0, 1, 0, 0, 0) + lan.encode_name("Qamar-S3.local") + struct.pack("!2H", 1, 0x8001)
    assert lan.questions(query) == [(name, 1, True)]
    reply = lan.answer(name, "192.168.1.5")
    assert lan.questions(reply) == []
    found, at = lan.read_name(reply, 12)
    assert found == name and reply[at + 10:at + 14] == bytes([192, 168, 1, 5])
    with pytest.raises(ValueError):
        lan.read_name(b"\xc0\x00", 0)  # a pointer to itself


def test_qr_error_correction_is_valid():
    # Every root of the generator must divide data + check bytes.
    data = bytes(range(108))
    word, x = data + qr.check_bytes(data), 1
    for _ in range(qr.CHECK):
        total = 0
        for b in word:
            total = qr._multiply(total, x) ^ b
        assert total == 0
        x = qr._multiply(x, 2)
    assert len(qr.encode("http://qamar-s3.local/#pair=x")) == 37


def test_settings_file(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "real-aws-key")  # must not be picked up
    old = {"endpoint": "http://127.0.0.1:9100", "access_key": "a", "secret_key": "b=c"}
    (tmp_path / "config.json").write_text(json.dumps(old))
    assert s3_server.load_config(tmp_path) == s3_server.load_config(tmp_path) == old
    assert not (tmp_path / "config.json").exists()
    assert s3_server.env_file(ROOT / ".data") == ROOT / ".env"
    (tmp_path / ".env").write_text("AWS_ENDPOINT_URL=http://127.0.0.1:9100\n")
    with pytest.raises(RuntimeError, match="AWS_SECRET_ACCESS_KEY"):
        s3_server.load_config(tmp_path)


def test_second_server_is_refused(own_server):
    home, config = own_server
    with s3_server.running(home, config):
        with pytest.raises(RuntimeError, match="can't listen"):
            with s3_server.running(home, config):
                pass


def test_runs_without_activating_the_venv(tmp_path):
    """`python locals3.py` with a Python that has no boto3 switches to the project's .venv."""
    if not (ROOT / ".venv").exists():
        pytest.skip("no .venv")
    # -S hides site-packages. Use the base Python, as someone without the venv active would.
    r = subprocess.run([getattr(sys, "_base_executable", sys.executable), "-S", str(ROOT / "locals3.py"), "info"],
                       capture_output=True, text=True, env=os.environ | {"LOCALS3_HOME": str(tmp_path)})
    assert "no store here yet" in r.stderr
