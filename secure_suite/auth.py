"""Authentication module.

1. Password-based authentication (users log in to the suite and to the chat server):
   * passwords are never stored; only a salted scrypt hash is,
   * hashes are compared in constant time,
   * unknown usernames take as long as wrong passwords (no username probing),
   * 5 failed attempts lock the account for 60 seconds (slows online guessing),
   * a minimum password policy is enforced at registration.

2. Key-based challenge-response (used by the chat server to prove its identity):
   the verifier sends a random challenge; the prover signs it with its RSA
   private key; the verifier checks the signature with the known public key.
   A fresh challenge each time means old responses cannot be replayed.
"""

import hmac
import json
import re
import threading
import time
from pathlib import Path

from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

from .crypto import public_key
from .utils import atomic_write_json, b64d, b64e, utc_now_iso

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
DEFAULT_SCRYPT_N = 2 ** 14
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60
GENERIC_FAILURE = "Invalid username or password"


class AuthError(Exception):
    pass


class AccountLockedError(AuthError):
    pass


# ---------- password hashing ----------

def password_problems(password: str) -> list[str]:
    problems = []
    if len(password) < 8:
        problems.append("at least 8 characters")
    if not re.search(r"[A-Za-z]", password):
        problems.append("at least one letter")
    if not re.search(r"\d", password):
        problems.append("at least one digit")
    return problems


def hash_password(password: str, n: int = DEFAULT_SCRYPT_N) -> dict:
    salt = get_random_bytes(16)
    digest = scrypt(password.encode("utf-8"), salt, key_len=32, N=n, r=8, p=1)
    return {"algorithm": "scrypt", "salt": b64e(salt), "hash": b64e(digest), "n": n, "r": 8, "p": 1}


def verify_password(password: str, record: dict) -> bool:
    digest = scrypt(password.encode("utf-8"), b64d(record["salt"]), key_len=32,
                    N=record["n"], r=record["r"], p=record["p"])
    return hmac.compare_digest(digest, b64d(record["hash"]))


class UserStore:
    """Thread-safe user database kept in a JSON file."""

    def __init__(self, path, scrypt_n: int = DEFAULT_SCRYPT_N, clock=time.time):
        self.path = Path(path)
        self.scrypt_n = scrypt_n
        self._clock = clock
        self._lock = threading.Lock()
        self._users: dict = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}
        self._dummy = hash_password("not-a-real-password-1", scrypt_n)

    def _save(self) -> None:
        atomic_write_json(self.path, self._users)

    def exists(self, username: str) -> bool:
        return username in self._users

    def register(self, username: str, password: str) -> None:
        if not USERNAME_RE.match(username):
            raise AuthError("Username must be 3-32 characters: letters, digits, _ . -")
        problems = password_problems(password)
        if problems:
            raise AuthError("Password needs " + ", ".join(problems))
        record = hash_password(password, self.scrypt_n)
        with self._lock:
            if username in self._users:
                raise AuthError("Username is already taken")
            self._users[username] = {"password": record, "created": utc_now_iso(),
                                     "failed_attempts": 0, "locked_until": 0}
            self._save()

    def authenticate(self, username: str, password: str) -> None:
        """Return normally on success; raise AuthError / AccountLockedError otherwise."""
        with self._lock:
            user = self._users.get(username)
            if user is None:
                verify_password(password, self._dummy)  # same cost as a real check
                raise AuthError(GENERIC_FAILURE)
            now = self._clock()
            if user["locked_until"] > now:
                raise AccountLockedError(f"Account locked. Try again in {int(user['locked_until'] - now) + 1} s")
            if verify_password(password, user["password"]):
                user.update(failed_attempts=0, locked_until=0, last_login=utc_now_iso())
                self._save()
                return
            user["failed_attempts"] += 1
            if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                user.update(failed_attempts=0, locked_until=now + LOCKOUT_SECONDS)
                self._save()
                raise AccountLockedError(f"Too many failed attempts. Account locked for {LOCKOUT_SECONDS} s")
            self._save()
            raise AuthError(GENERIC_FAILURE)

    def set_password(self, username: str, new_password: str) -> None:
        """Set a new password without checking the old one (caller must have authenticated)."""
        problems = password_problems(new_password)
        if problems:
            raise AuthError("Password needs " + ", ".join(problems))
        record = hash_password(new_password, self.scrypt_n)
        with self._lock:
            if username not in self._users:
                raise AuthError("No such user")
            self._users[username]["password"] = record
            self._save()

    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        self.authenticate(username, old_password)
        self.set_password(username, new_password)


# ---------- key-based challenge-response ----------

def new_challenge() -> bytes:
    return get_random_bytes(32)


def sign_challenge(private_key, challenge: bytes, context: bytes = b"") -> bytes:
    return public_key.sign(private_key, context + challenge)


def verify_challenge(public, challenge: bytes, signature: bytes, context: bytes = b"") -> bool:
    return public_key.verify(public, context + challenge, signature)
