"""Block cipher module: AES in GCM mode (authenticated encryption).

AES is a 128-bit block cipher. GCM turns it into a stream of encrypted counter
blocks and adds a 16-byte authentication tag, so one operation gives both
confidentiality and integrity: decrypting with the wrong key or after any
modification fails instead of returning garbage.

Wire format of `encrypt()`:  nonce (12 bytes) || ciphertext || tag (16 bytes)
"""

import queue
import threading

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from ..utils import b64d, b64e, to_bytes

NONCE_SIZE = 12
TAG_SIZE = 16
VALID_KEY_SIZES = (16, 24, 32)  # AES-128, AES-192, AES-256
FILE_MAGIC = b"SCS-AES1"


class DecryptionError(Exception):
    """Wrong key, corrupted data, or tampering detected."""


def generate_key(size: int = 32) -> bytes:
    if size not in VALID_KEY_SIZES:
        raise ValueError("AES key size must be 16, 24 or 32 bytes")
    return get_random_bytes(size)


def _check_key(key: bytes) -> None:
    if len(key) not in VALID_KEY_SIZES:
        raise ValueError("AES key must be 16, 24 or 32 bytes long")


def encrypt_with_nonce(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with a caller-chosen nonce. The caller MUST never reuse a nonce with the same key."""
    _check_key(key)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext + tag


def decrypt_with_nonce(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    _check_key(key)
    if len(data) < TAG_SIZE:
        raise DecryptionError("Ciphertext too short")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(data[:-TAG_SIZE], data[-TAG_SIZE:])
    except ValueError as exc:
        raise DecryptionError("Authentication failed: wrong key or data was tampered with") from exc


def encrypt(key: bytes, plaintext, aad: bytes = b"") -> bytes:
    """Encrypt with a fresh random nonce. `aad` is authenticated but not encrypted."""
    nonce = get_random_bytes(NONCE_SIZE)
    return nonce + encrypt_with_nonce(key, nonce, to_bytes(plaintext), aad)


def decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise DecryptionError("Ciphertext too short")
    return decrypt_with_nonce(key, blob[:NONCE_SIZE], blob[NONCE_SIZE:], aad)


def encrypt_text(key: bytes, text: str) -> str:
    return b64e(encrypt(key, text.encode("utf-8")))


def decrypt_text(key: bytes, token: str) -> str:
    try:
        blob = b64d(token)
    except ValueError as exc:
        raise DecryptionError("Ciphertext is not valid Base64") from exc
    try:
        return decrypt(key, blob).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DecryptionError("Decrypted data is not text") from exc


def encrypt_file(key: bytes, src, dst) -> None:
    """Encrypt a file (data at rest). The header is bound to the ciphertext as AAD."""
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:
        f.write(FILE_MAGIC + encrypt(key, data, aad=FILE_MAGIC))


def decrypt_file(key: bytes, src, dst) -> None:
    with open(src, "rb") as f:
        blob = f.read()
    if not blob.startswith(FILE_MAGIC):
        raise DecryptionError("Not a file encrypted by this suite")
    data = decrypt(key, blob[len(FILE_MAGIC):], aad=FILE_MAGIC)
    with open(dst, "wb") as f:
        f.write(data)


class EncryptionWorker(threading.Thread):
    """Background encryption thread, based on the skeleton in the project specification.

    Fix over the skeleton: the skeleton built ONE AES-EAX cipher object in
    __init__ and reused it for every message. pycryptodome refuses the second
    call (TypeError), and reusing a nonce would be insecure anyway. Here every
    message gets its own nonce through `encrypt()`.

    Put bytes on `plaintext_queue`; encrypted blobs appear on `ciphertext_queue`.
    Put None to stop the worker.
    """

    def __init__(self, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue, key: bytes | None = None):
        super().__init__(daemon=True)
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.key = key if key is not None else generate_key(32)

    def run(self) -> None:
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                break
            self.ciphertext_queue.put(encrypt(self.key, plaintext))
