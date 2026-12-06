"""Hashing module: SHA-256 digests and HMAC-SHA256 for data integrity checks.

* A plain SHA-256 digest detects accidental corruption: if one bit of the data
  changes, the digest changes completely.
* HMAC-SHA256 mixes in a secret key, so an attacker who changes the data
  cannot also recompute a valid tag. It detects deliberate tampering.
"""

import hmac

from Crypto.Hash import HMAC, SHA256

from ..utils import to_bytes

CHUNK_SIZE = 64 * 1024


def sha256(data) -> bytes:
    return SHA256.new(to_bytes(data)).digest()


def sha256_hex(data) -> str:
    return SHA256.new(to_bytes(data)).hexdigest()


def sha256_file(path) -> str:
    """Hash a file in chunks so large files don't have to fit in memory."""
    h = SHA256.new()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def _same_hex(actual: str, expected: str) -> bool:
    # Constant-time comparison avoids leaking how many characters matched.
    return hmac.compare_digest(actual, expected.strip().lower())


def verify_digest(data, expected_hex: str) -> bool:
    return _same_hex(sha256_hex(data), expected_hex)


def verify_file(path, expected_hex: str) -> bool:
    return _same_hex(sha256_file(path), expected_hex)


def hmac_sha256(key: bytes, data) -> bytes:
    return HMAC.new(key, to_bytes(data), digestmod=SHA256).digest()


def verify_hmac(key: bytes, data, tag: bytes) -> bool:
    try:
        HMAC.new(key, to_bytes(data), digestmod=SHA256).verify(tag)
        return True
    except ValueError:
        return False
