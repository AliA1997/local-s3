"""These run against the real server over HTTP, not a mock."""
import hashlib
import os
import sqlite3
import time
import uuid
import zlib
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError

import server as s3_server
from vault import CHUNK_SIZE, Vault, VaultError, connect, safe_target

DAY = timedelta(days=1)


def tree(root):
    return {
        p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns) if p.is_file() else None
        for p in root.rglob("*")
    }


@pytest.fixture
def source(tmp_path):
    src = tmp_path / "src"
    (src / "docs" / "empty").mkdir(parents=True)
    (src / "zero").write_bytes(b"")
    (src / "docs" / "naïve 文.txt").write_text("hello " * 1000, encoding="utf-8")
    (src / "big.bin").write_bytes(os.urandom(CHUNK_SIZE * 2 + 12345))
    return src


@pytest.fixture
def vault(server):
    v = Vault(server, "t-" + uuid.uuid4().hex[:12])
    v.init()
    return v


def check_restore(v, snap, source, dest):
    v.restore(snap, dest)
    assert tree(dest) == tree(source)


def test_roundtrip_and_dedup(vault, source, tmp_path):
    first = vault.backup(source, DAY)
    assert first["files"] == 3 and first["uploaded"] > CHUNK_SIZE * 2
    (source / "copy.bin").write_bytes((source / "big.bin").read_bytes())
    second = vault.backup(source, DAY)
    assert second["uploaded"] == 0
    assert vault.verify(second["id"]) == 4
    check_restore(vault, second["id"], source, tmp_path / "out")
    (source / "copy.bin").unlink()
    check_restore(vault, first["id"], source, tmp_path / "out1")
    with pytest.raises(VaultError, match="not an empty"):
        vault.restore("latest", tmp_path / "out")


def test_attacker_with_credentials_cannot_destroy_a_snapshot(vault, source, tmp_path):
    snap = vault.backup(source, DAY)
    s3, b = vault.s3, vault.bucket
    real = {**vault._versions("chunks/"), **vault._versions("snapshots/")}
    assert len(real) == 5
    for key, versions in real.items():
        vid = versions[0]["VersionId"]
        with pytest.raises(ClientError, match="COMPLIANCE"):
            s3.delete_object(Bucket=b, Key=key, VersionId=vid, BypassGovernanceRetention=True)
        with pytest.raises(ClientError, match="COMPLIANCE"):
            s3.put_object_retention(Bucket=b, Key=key, VersionId=vid, Retention={
                "Mode": "COMPLIANCE", "RetainUntilDate": datetime.now(timezone.utc) + timedelta(minutes=5)})
        s3.put_object(Bucket=b, Key=key, Body=zlib.compress(b"encrypted, pay up"))
        s3.delete_object(Bucket=b, Key=key)
        with pytest.raises(ClientError):  # looks gone to a naive reader
            s3.head_object(Bucket=b, Key=key)

    with pytest.raises(ClientError, match="BucketNotEmpty"):
        s3.delete_bucket(Bucket=b)

    check_restore(vault, snap["id"], source, tmp_path / "out")
    again = vault.backup(source, DAY)
    check_restore(vault, again["id"], source, tmp_path / "out2")


def test_junk_seeded_before_backup_is_not_reused(vault, source, tmp_path):
    data = (source / "big.bin").read_bytes()[:CHUNK_SIZE]
    vault.s3.put_object(Bucket=vault.bucket, Key="chunks/" + hashlib.sha256(data).hexdigest(), Body=b"junk")
    check_restore(vault, vault.backup(source, DAY)["id"], source, tmp_path / "out")


def test_prune_removes_expired_but_keeps_reused_chunks(vault, source, tmp_path):
    old = vault.backup(source, timedelta(seconds=3))
    (source / "docs" / "naïve 文.txt").unlink()
    new = vault.backup(source, DAY)  # must extend the lock on big.bin's chunks
    assert new["uploaded"] == 0
    while datetime.now(timezone.utc) <= old["until"]:
        time.sleep(0.1)
    assert vault.prune() == 2  # the old manifest and the chunk only it used
    assert [s["id"] for s in vault.snapshots()] == [new["id"]]
    check_restore(vault, new["id"], source, tmp_path / "out")
    assert vault.prune() == 0


WINDOWS_PATHS = ["C:/x", "a\\..\\..\\x", "f:ads"] if os.name == "nt" else []


@pytest.mark.parametrize("name", ["../x", "/abs", "a/../../x", "", *WINDOWS_PATHS])
def test_manifest_paths_cannot_escape(tmp_path, name):
    with pytest.raises(VaultError):
        safe_target(tmp_path, name)


def test_damaged_database_fails_loudly(own_server, source, tmp_path):
    home, config = own_server
    with s3_server.running(home, config):
        v = Vault(config)
        v.init()
        snap = v.backup(source, DAY)["id"]
        v.s3.put_object(Bucket="backups", Key="plain", Body=b"x" * 100)
    db = sqlite3.connect(home / "s3.db")
    for rowid, data in db.execute("SELECT id, data FROM chunks").fetchall():
        db.execute("UPDATE chunks SET data=? WHERE id=?", (bytes([data[0] ^ 0xFF]) + data[1:], rowid))
    db.commit()
    db.close()
    with s3_server.running(home, config):
        with pytest.raises(ClientError, match="Internal"):
            connect(config).get_object(Bucket="backups", Key="plain")
        with pytest.raises(VaultError, match="no intact copy"):
            Vault(config).restore(snap, tmp_path / "bad")
    assert not (tmp_path / "bad" / "big.bin").exists()
