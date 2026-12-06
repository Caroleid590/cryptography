"""Key management module: generation, encrypted storage, distribution and rotation of keys.

Storage: every secret in the keystore file is encrypted with AES-256-GCM under a
master key derived from the user's password with scrypt (a slow, memory-hard
KDF that makes password guessing expensive). The entry name is bound to each
ciphertext as AAD, so entries cannot be swapped around inside the file.

Distribution: an AES key is shared by encrypting ("wrapping") it with the
recipient's RSA public key; only the recipient's private key can unwrap it.
"""

import hmac
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

from Crypto.Protocol.KDF import scrypt
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from .crypto import block_cipher, hashing, public_key
from .crypto.block_cipher import DecryptionError
from .utils import atomic_write_json, b64d, b64e, utc_now_iso

DEFAULT_SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
NAME_RE = re.compile(r"^[A-Za-z0-9 _.@-]{1,64}$")


class KeyStoreError(Exception):
    pass


def derive_key(password: str, salt: bytes, n: int = DEFAULT_SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    if not password:
        raise KeyStoreError("Password must not be empty")
    return scrypt(password.encode("utf-8"), salt, key_len=32, N=n, r=r, p=p)


class KeyStore:
    """A password-protected file of AES keys, RSA key pairs and contacts' public keys.

    Entry types: "aes" (secret key), "rsa" (own key pair), "rsa-public" (a contact's public key).
    Use KeyStore.create(), KeyStore.open() or KeyStore.open_or_create().
    """

    VERSION = 1
    _CHECK = b"secure-suite keystore check v1"

    def __init__(self, path, master_key: bytes, data: dict):
        self.path = Path(path)
        self._mk = master_key
        self._data = data
        self._lock = threading.RLock()

    # ---------- opening ----------

    @classmethod
    def create(cls, path, password: str, n: int = DEFAULT_SCRYPT_N) -> "KeyStore":
        path = Path(path)
        if path.exists():
            raise KeyStoreError(f"Keystore already exists: {path}")
        ks = cls(path, b"", {"version": cls.VERSION, "entries": {}})
        ks._set_password(password, n)
        ks._save()
        return ks

    @classmethod
    def open(cls, path, password: str) -> "KeyStore":
        path = Path(path)
        try:
            data = json.loads(path.read_text("utf-8"))
            kdf = data["kdf"]
            salt = b64d(kdf["salt"])
        except FileNotFoundError:
            raise KeyStoreError(f"No keystore at {path}") from None
        except (ValueError, KeyError) as exc:
            raise KeyStoreError("Keystore file is corrupted") from exc
        mk = derive_key(password, salt, kdf["n"], kdf["r"], kdf["p"])
        try:
            ok = block_cipher.decrypt(mk, b64d(data["check"]), aad=b"check") == cls._CHECK
        except (DecryptionError, ValueError):
            ok = False
        if not ok:
            raise KeyStoreError("Wrong password, or the keystore was tampered with")
        return cls(path, mk, data)

    @classmethod
    def open_or_create(cls, path, password: str, n: int = DEFAULT_SCRYPT_N) -> "KeyStore":
        return cls.open(path, password) if Path(path).exists() else cls.create(path, password, n)

    # ---------- internals ----------

    def _set_password(self, password: str, n: int) -> None:
        salt = get_random_bytes(16)
        self._mk = derive_key(password, salt, n)
        self._data["kdf"] = {"name": "scrypt", "salt": b64e(salt), "n": n, "r": SCRYPT_R, "p": SCRYPT_P}
        self._data["check"] = b64e(block_cipher.encrypt(self._mk, self._CHECK, aad=b"check"))

    def _save(self) -> None:
        atomic_write_json(self.path, self._data)

    def _seal(self, name: str, secret: bytes) -> str:
        return b64e(block_cipher.encrypt(self._mk, secret, aad=b"entry:" + name.encode()))

    def _unseal(self, name: str, token: str) -> bytes:
        try:
            return block_cipher.decrypt(self._mk, b64d(token), aad=b"entry:" + name.encode())
        except (DecryptionError, ValueError) as exc:
            raise KeyStoreError(f"Key '{name}' failed its integrity check") from exc

    def _entry(self, name: str, *types: str) -> dict:
        entry = self._data["entries"].get(name)
        if entry is None:
            raise KeyStoreError(f"No key named '{name}'")
        if types and entry["type"] not in types:
            raise KeyStoreError(f"'{name}' is a {entry['type']} key, expected {' or '.join(types)}")
        return entry

    def _add(self, name: str, entry: dict, overwrite: bool = False) -> None:
        if not NAME_RE.match(name):
            raise KeyStoreError("Key name must be 1-64 characters: letters, digits, space, _ . @ -")
        with self._lock:
            if name in self._data["entries"] and not overwrite:
                raise KeyStoreError(f"A key named '{name}' already exists")
            entry["created"] = utc_now_iso()
            self._data["entries"][name] = entry
            self._save()

    def _aes_entry(self, name: str, key: bytes) -> dict:
        # Key check value: lets users compare keys without revealing them.
        kcv = hashing.sha256_hex(b"kcv" + key)[:16].upper()
        return {"type": "aes", "size": len(key) * 8, "secret": self._seal(name, key), "fingerprint": kcv}

    def _rsa_entry(self, name: str, key: RSA.RsaKey) -> dict:
        return {
            "type": "rsa",
            "size": key.size_in_bits(),
            "secret": self._seal(name, key.export_key(format="DER", pkcs=8)),
            "public": public_key.export_public_key(key),
            "fingerprint": public_key.fingerprint(key),
        }

    # ---------- queries ----------

    def names(self, *types: str) -> list[str]:
        return sorted(n for n, e in self._data["entries"].items() if not types or e["type"] in types)

    def __contains__(self, name: str) -> bool:
        return name in self._data["entries"]

    def list_entries(self) -> list[dict]:
        return [
            {"name": n, "type": e["type"], "size": e["size"], "created": e["created"],
             "fingerprint": e.get("fingerprint", ""), "archived": e.get("archived", False)}
            for n, e in sorted(self._data["entries"].items())
        ]

    # ---------- generation / import ----------

    def generate_aes_key(self, name: str, size: int = 32) -> bytes:
        key = block_cipher.generate_key(size)
        self._add(name, self._aes_entry(name, key))
        return key

    def import_aes_key(self, name: str, key: bytes) -> None:
        if len(key) not in block_cipher.VALID_KEY_SIZES:
            raise KeyStoreError("Not a valid AES key")
        self._add(name, self._aes_entry(name, key))

    def generate_rsa_keypair(self, name: str, bits: int = public_key.DEFAULT_BITS) -> RSA.RsaKey:
        key = public_key.generate_keypair(bits)
        self._add(name, self._rsa_entry(name, key))
        return key

    def import_public_key(self, name: str, pem: str) -> str:
        """Store a contact's public key. Returns its fingerprint, which the user should check with the contact."""
        try:
            key = public_key.load_public_key(pem)
        except (ValueError, IndexError, TypeError) as exc:
            raise KeyStoreError("Not a valid RSA public key") from exc
        fp = public_key.fingerprint(key)
        self._add(name, {"type": "rsa-public", "size": key.size_in_bits(),
                         "public": public_key.export_public_key(key), "fingerprint": fp})
        return fp

    # ---------- retrieval ----------

    def get_aes_key(self, name: str) -> bytes:
        return self._unseal(name, self._entry(name, "aes")["secret"])

    def get_private_key(self, name: str) -> RSA.RsaKey:
        return RSA.import_key(self._unseal(name, self._entry(name, "rsa")["secret"]))

    def get_public_key(self, name: str) -> RSA.RsaKey:
        return public_key.load_public_key(self._entry(name, "rsa", "rsa-public")["public"])

    def export_public_key(self, name: str) -> str:
        return self._entry(name, "rsa", "rsa-public")["public"]

    # ---------- lifecycle ----------

    def delete(self, name: str) -> None:
        with self._lock:
            self._entry(name)
            del self._data["entries"][name]
            self._save()

    def rotate(self, name: str) -> str:
        """Replace a key with a new one. The old key is kept (archived) so old data can still be decrypted.
        Returns the archived entry's name."""
        with self._lock:
            entry = self._entry(name, "aes", "rsa")
            old_secret = self._unseal(name, entry["secret"])
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
            archived, i = f"{name}.old-{stamp}", 1
            while archived in self._data["entries"]:
                i += 1
                archived = f"{name}.old-{stamp}-{i}"
            self._data["entries"][archived] = dict(entry, secret=self._seal(archived, old_secret), archived=True)
            if entry["type"] == "aes":
                new_entry = self._aes_entry(name, block_cipher.generate_key(entry["size"] // 8))
            else:
                new_entry = self._rsa_entry(name, public_key.generate_keypair(entry["size"]))
            self._add(name, new_entry, overwrite=True)  # also saves
            return archived

    def change_password(self, old_password: str, new_password: str, n: int | None = None) -> None:
        """Re-encrypt every secret under a key derived from the new password."""
        with self._lock:
            kdf = self._data["kdf"]
            if not hmac.compare_digest(derive_key(old_password, b64d(kdf["salt"]), kdf["n"], kdf["r"], kdf["p"]), self._mk):
                raise KeyStoreError("Current password is wrong")
            secrets = {name: self._unseal(name, e["secret"])
                       for name, e in self._data["entries"].items() if "secret" in e}
            self._set_password(new_password, n or kdf["n"])
            for name, secret in secrets.items():
                self._data["entries"][name]["secret"] = self._seal(name, secret)
            self._save()

    # ---------- distribution ----------

    def wrap_key_for(self, aes_name: str, recipient: str) -> bytes:
        """Encrypt one of our AES keys with a recipient's RSA public key so it can be sent to them."""
        return public_key.rsa_encrypt(self.get_public_key(recipient), self.get_aes_key(aes_name))

    def unwrap_key(self, wrapped: bytes, private_name: str, new_name: str) -> bytes:
        """Decrypt an AES key someone wrapped for us, and store it under `new_name`."""
        key = public_key.rsa_decrypt(self.get_private_key(private_name), wrapped)
        self.import_aes_key(new_name, key)
        return key
