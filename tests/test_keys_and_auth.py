"""Phase 3 tests: key management and authentication modules."""

import json
import tempfile
import unittest
from pathlib import Path

from secure_suite import auth
from secure_suite.auth import AccountLockedError, AuthError, UserStore
from secure_suite.crypto import block_cipher, public_key
from secure_suite.key_management import KeyStore, KeyStoreError

FAST_N = 2 ** 10  # small scrypt cost so tests run quickly


class TestKeyStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "ks.json"
        self.ks = KeyStore.create(self.path, "correct horse 1", n=FAST_N)

    def tearDown(self):
        self.tmp.cleanup()

    def test_secrets_not_stored_in_plaintext(self):
        key = self.ks.generate_aes_key("k1")
        priv = self.ks.generate_rsa_keypair("me")
        raw = self.path.read_bytes()
        self.assertNotIn(key.hex().encode(), raw)
        self.assertNotIn(b"PRIVATE KEY", raw)
        self.assertNotIn(str(priv.d).encode(), raw)

    def test_reopen_with_password(self):
        key = self.ks.generate_aes_key("k1")
        reopened = KeyStore.open(self.path, "correct horse 1")
        self.assertEqual(reopened.get_aes_key("k1"), key)

    def test_wrong_password(self):
        with self.assertRaises(KeyStoreError):
            KeyStore.open(self.path, "wrong password 1")

    def test_tampered_entry_detected(self):
        self.ks.generate_aes_key("k1")
        data = json.loads(self.path.read_text())
        blob = bytearray(block_cipher.b64d(data["entries"]["k1"]["secret"]))
        blob[20] ^= 1
        data["entries"]["k1"]["secret"] = block_cipher.b64e(bytes(blob))
        self.path.write_text(json.dumps(data))
        with self.assertRaises(KeyStoreError):
            KeyStore.open(self.path, "correct horse 1").get_aes_key("k1")

    def test_swapped_entries_detected(self):
        self.ks.generate_aes_key("a")
        self.ks.generate_aes_key("b")
        data = json.loads(self.path.read_text())
        e = data["entries"]
        e["a"]["secret"], e["b"]["secret"] = e["b"]["secret"], e["a"]["secret"]
        self.path.write_text(json.dumps(data))
        with self.assertRaises(KeyStoreError):
            KeyStore.open(self.path, "correct horse 1").get_aes_key("a")

    def test_rsa_store_and_load(self):
        priv = self.ks.generate_rsa_keypair("me")
        self.assertEqual(self.ks.get_private_key("me").n, priv.n)
        self.assertEqual(self.ks.get_public_key("me").n, priv.n)

    def test_duplicate_and_invalid_names(self):
        self.ks.generate_aes_key("k1")
        with self.assertRaises(KeyStoreError):
            self.ks.generate_aes_key("k1")
        with self.assertRaises(KeyStoreError):
            self.ks.generate_aes_key("../evil")

    def test_type_checks(self):
        self.ks.generate_aes_key("k1")
        with self.assertRaises(KeyStoreError):
            self.ks.get_private_key("k1")

    def test_key_distribution_between_two_users(self):
        bob_ks = KeyStore.create(Path(self.tmp.name) / "bob.json", "bob password 1", n=FAST_N)
        bob_ks.generate_rsa_keypair("bob-id")
        # Bob sends Alice his public key; Alice wraps a shared AES key for him.
        self.ks.import_public_key("bob", bob_ks.export_public_key("bob-id"))
        shared = self.ks.generate_aes_key("team-key")
        wrapped = self.ks.wrap_key_for("team-key", "bob")
        self.assertEqual(bob_ks.unwrap_key(wrapped, "bob-id", "from-alice"), shared)
        # Now both can exchange AES-encrypted messages.
        ct = block_cipher.encrypt(self.ks.get_aes_key("team-key"), b"hi bob")
        self.assertEqual(block_cipher.decrypt(bob_ks.get_aes_key("from-alice"), ct), b"hi bob")

    def test_import_rejects_garbage(self):
        with self.assertRaises(KeyStoreError):
            self.ks.import_public_key("x", "not a key")

    def test_rotation_keeps_old_key(self):
        old = self.ks.generate_aes_key("k1")
        archived = self.ks.rotate("k1")
        self.assertNotEqual(self.ks.get_aes_key("k1"), old)
        self.assertEqual(self.ks.get_aes_key(archived), old)

    def test_change_password(self):
        key = self.ks.generate_aes_key("k1")
        with self.assertRaises(KeyStoreError):
            self.ks.change_password("bad", "new password 2")
        self.ks.change_password("correct horse 1", "new password 2")
        with self.assertRaises(KeyStoreError):
            KeyStore.open(self.path, "correct horse 1")
        self.assertEqual(KeyStore.open(self.path, "new password 2").get_aes_key("k1"), key)


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class TestUserStore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "users.json"
        self.clock = FakeClock()
        self.users = UserStore(self.path, scrypt_n=FAST_N, clock=self.clock)
        self.users.register("alice", "alicepass1")

    def tearDown(self):
        self.tmp.cleanup()

    def test_login_success(self):
        self.users.authenticate("alice", "alicepass1")

    def test_password_not_stored(self):
        raw = self.path.read_text()
        self.assertNotIn("alicepass1", raw)
        self.assertIn("scrypt", raw)

    def test_same_password_different_hashes(self):
        self.users.register("bob", "alicepass1")
        data = json.loads(self.path.read_text())
        self.assertNotEqual(data["alice"]["password"]["hash"], data["bob"]["password"]["hash"])

    def test_wrong_password_and_unknown_user_same_message(self):
        with self.assertRaises(AuthError) as wrong:
            self.users.authenticate("alice", "nope12345")
        with self.assertRaises(AuthError) as unknown:
            self.users.authenticate("mallory", "nope12345")
        self.assertEqual(str(wrong.exception), str(unknown.exception))

    def test_password_policy(self):
        for weak in ("short1", "lettersonly", "12345678"):
            with self.assertRaises(AuthError):
                self.users.register("user" + str(len(weak)), weak)

    def test_username_rules(self):
        for bad in ("ab", "../../x", "a b c"):
            with self.assertRaises(AuthError):
                self.users.register(bad, "goodpass1")
        with self.assertRaises(AuthError):
            self.users.register("alice", "otherpass1")

    def test_lockout_after_failed_attempts(self):
        for _ in range(auth.MAX_FAILED_ATTEMPTS - 1):
            with self.assertRaises(AuthError):
                self.users.authenticate("alice", "wrongpass1")
        with self.assertRaises(AccountLockedError):
            self.users.authenticate("alice", "wrongpass1")
        with self.assertRaises(AccountLockedError):  # even the right password is refused while locked
            self.users.authenticate("alice", "alicepass1")
        self.clock.now += auth.LOCKOUT_SECONDS + 1
        self.users.authenticate("alice", "alicepass1")

    def test_state_persists(self):
        reloaded = UserStore(self.path, scrypt_n=FAST_N)
        reloaded.authenticate("alice", "alicepass1")

    def test_change_password(self):
        self.users.change_password("alice", "alicepass1", "newpass22")
        self.users.authenticate("alice", "newpass22")
        with self.assertRaises(AuthError):
            self.users.authenticate("alice", "alicepass1")


class TestChallengeResponse(unittest.TestCase):
    def test_challenge_response(self):
        key = public_key.generate_keypair(2048)
        challenge = auth.new_challenge()
        response = auth.sign_challenge(key, challenge, b"ctx")
        self.assertTrue(auth.verify_challenge(key.public_key(), challenge, response, b"ctx"))
        # A response to an old challenge is useless for a new one (no replay).
        self.assertFalse(auth.verify_challenge(key.public_key(), auth.new_challenge(), response, b"ctx"))
        self.assertFalse(auth.verify_challenge(key.public_key(), challenge, response, b"other"))


if __name__ == "__main__":
    unittest.main()
