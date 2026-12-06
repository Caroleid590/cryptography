"""Public key cryptosystem module: RSA.

* RSA-OAEP (SHA-256) encrypts small secrets such as AES keys for a recipient.
* RSA-PSS (SHA-256) signs data, proving who sent it.
* Hybrid encryption: RSA can only encrypt a few hundred bytes, so messages of
  any size are encrypted with a fresh AES key and only that key is RSA-encrypted.
"""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

from ..utils import to_bytes
from . import block_cipher
from .block_cipher import DecryptionError

DEFAULT_BITS = 2048
MIN_BITS = 2048


def generate_keypair(bits: int = DEFAULT_BITS) -> RSA.RsaKey:
    if bits < MIN_BITS:
        raise ValueError(f"RSA keys shorter than {MIN_BITS} bits are not secure")
    return RSA.generate(bits)


def load_public_key(pem) -> RSA.RsaKey:
    """Load a PEM public key. A private key is accepted but reduced to its public half."""
    key = RSA.import_key(pem)
    return key.public_key() if key.has_private() else key


def load_private_key(pem, passphrase: str | None = None) -> RSA.RsaKey:
    key = RSA.import_key(pem, passphrase=passphrase)
    if not key.has_private():
        raise ValueError("Not a private key")
    return key


def export_public_key(key: RSA.RsaKey) -> str:
    return key.public_key().export_key("PEM").decode("ascii")


def fingerprint(key: RSA.RsaKey) -> str:
    """SHA-256 of the public key, shown so users can compare keys out of band."""
    digest = SHA256.new(key.public_key().export_key("DER")).hexdigest().upper()
    return " ".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def max_oaep_plaintext(key: RSA.RsaKey) -> int:
    return key.size_in_bytes() - 2 * SHA256.digest_size - 2


def rsa_encrypt(public: RSA.RsaKey, data: bytes) -> bytes:
    if len(data) > max_oaep_plaintext(public):
        raise ValueError("Data too long for RSA; use hybrid_encrypt")
    return PKCS1_OAEP.new(public, hashAlgo=SHA256).encrypt(data)


def rsa_decrypt(private: RSA.RsaKey, ciphertext: bytes) -> bytes:
    try:
        return PKCS1_OAEP.new(private, hashAlgo=SHA256).decrypt(ciphertext)
    except (ValueError, TypeError) as exc:
        raise DecryptionError("RSA decryption failed: wrong key or corrupted data") from exc


def sign(private: RSA.RsaKey, data) -> bytes:
    return pss.new(private).sign(SHA256.new(to_bytes(data)))


def verify(public: RSA.RsaKey, data, signature: bytes) -> bool:
    try:
        pss.new(public).verify(SHA256.new(to_bytes(data)), signature)
        return True
    except (ValueError, TypeError):
        return False


def hybrid_encrypt(public: RSA.RsaKey, plaintext) -> bytes:
    """RSA-OAEP(session key) || AES-GCM(message). The wrapped key is bound as AAD."""
    session_key = block_cipher.generate_key(32)
    wrapped = rsa_encrypt(public, session_key)
    return wrapped + block_cipher.encrypt(session_key, to_bytes(plaintext), aad=wrapped)


def hybrid_decrypt(private: RSA.RsaKey, blob: bytes) -> bytes:
    n = private.size_in_bytes()
    if len(blob) <= n:
        raise DecryptionError("Ciphertext too short")
    wrapped = blob[:n]
    session_key = rsa_decrypt(private, wrapped)
    return block_cipher.decrypt(session_key, blob[n:], aad=wrapped)
