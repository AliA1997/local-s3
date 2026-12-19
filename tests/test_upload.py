import os
import urllib.error
import urllib.request
import uuid

import pytest

import locals3
from vault import connect


@pytest.fixture
def s3(server):
    return connect(server)


def test_upload_file_and_folder_then_read_back(s3, tmp_path):
    bucket = "up-" + uuid.uuid4().hex[:8]
    big = os.urandom(20 * 1024 * 1024)  # large enough to go multipart
    (tmp_path / "big.bin").write_bytes(big)
    folder = tmp_path / "photos"
    (folder / "2026").mkdir(parents=True)
    (folder / "2026" / "a b+ü.txt").write_bytes(b"hi")

    count, total, skipped = locals3.upload(s3, [tmp_path / "big.bin", folder], f"{bucket}/in")
    assert (count, total, skipped) == (2, len(big) + 2, [])
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket)["Contents"]]
    assert keys == ["in/big.bin", "in/photos/2026/a b+ü.txt"]
    assert s3.get_object(Bucket=bucket, Key="in/big.bin")["Body"].read() == big

    # A share link works without credentials; the bare URL does not.
    url = s3.generate_presigned_url("get_object", Params={"Bucket": bucket, "Key": keys[1]}, ExpiresIn=60)
    assert urllib.request.urlopen(url).read() == b"hi"
    with pytest.raises(urllib.error.HTTPError, match="403"):
        urllib.request.urlopen(url.split("?")[0])


def test_missing_source_uploads_nothing(s3, tmp_path):
    bucket = "up-" + uuid.uuid4().hex[:8]
    with pytest.raises(locals3.UsageError):
        locals3.upload(s3, [tmp_path / "nope"], bucket)
    assert bucket not in [b["Name"] for b in s3.list_buckets()["Buckets"]]
