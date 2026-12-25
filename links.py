"""Sealed share links: everything about the file is encrypted into the link itself.

A link is /s/<token>. The token is AES-256-GCM over the bucket, key, expiry and link id, so
whoever sees it learns nothing about the file or the access key, and any change to it is
detected. Its key is derived from the secret key: replacing that cancels every link.
"""
import base64
import binascii
import json
import os
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from store import S3Error

PATH = "/s/"
CONTEXT = b"local-s3 sealed link v1"
NONCE = 12
PAD = 64  # hides the exact length of the name


def _cipher(config: dict) -> AESGCM:
    return AESGCM(HKDF(SHA256(), 32, None, CONTEXT).derive(config["secret_key"].encode()))


def seal(config: dict, bucket: str, key: str, seconds: float, link: str = "") -> str:
    """The path of a link to one object. Without a link id it is a download that can't be replaced."""
    text = json.dumps([bucket, key, time.time() + seconds, link], ensure_ascii=False).encode()
    text += b" " * (-len(text) % PAD)
    nonce = os.urandom(NONCE)
    return PATH + base64.urlsafe_b64encode(nonce + _cipher(config).encrypt(nonce, text, CONTEXT)).decode().rstrip("=")


def unseal(config: dict, path: str) -> tuple[str, str, str]:
    """(bucket, key, link id) from a link's path, if it is genuine and still in time."""
    token = path.removeprefix(PATH)
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        bucket, key, expires, link = json.loads(_cipher(config).decrypt(raw[:NONCE], raw[NONCE:], CONTEXT))
    except (binascii.Error, ValueError, InvalidTag):
        raise refused() from None
    if time.time() >= expires:
        raise refused()
    return bucket, key, link


def refused() -> S3Error:
    """One answer for every bad link, so that guessing teaches nothing."""
    return S3Error(403, "AccessDenied", "This link has expired, was replaced, or is not valid.")
