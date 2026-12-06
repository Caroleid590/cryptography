"""Phase 2 tests: block cipher, public key and hashing modules."""

import os
import queue
import tempfile
import unittest

from secure_suite.crypto import block_cipher, hashing, public_key
from secure_suite.crypto.block_cipher import DecryptionError

RSA_KEY = public_key.generate_keypair(2048)
OTHER_RSA_KEY = public_key.generate_keypair(2048)


class TestHashing(unittest.TestCase):
    def test_known_answer(self):
        # NIST FIPS 180-2 test vector
        self.assertEqual(hashing.sha256_hex("abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_avalanche_one_char_changes_digest(self):
        a, b = hashing.sha256_hex("transfer 100"), hashing.sha256_hex("transfer 900")
        differing_bits = bin(int(a, 16) ^ int(b, 16)).count("1")
        self.assertGreater(differing_bits, 80)  # ~128 of 256 bits expected

    def test_verify_digest(self):
        digest = hashing.sha256_hex("hello")
        self.assertTrue(hashing.verify_digest("hello", digest.upper()))
        self.assertFalse(hashing.verify_digest("hello!", digest))

    def test_file_hash_matches_bytes_hash(self):
        data = os.urandom(200_000)  # bigger than one chunk
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
        try:
            self.assertEqual(hashing.sha256_file(f.name), hashing.sha256_hex(data))
            self.assertTrue(hashing.verify_file(f.name, hashing.sha256_hex(data)))
        finally:
            os.unlink(f.name)

    def test_hmac(self):
        key = os.urandom(32)
        tag = hashing.hmac_sha256(key, "msg")
        self.assertTrue(hashing.verify_hmac(key, "msg", tag))
        self.assertFalse(hashing.verify_hmac(key, "msg2", tag))
        self.assertFalse(hashing.verify_hmac(os.urandom(32), "msg", tag))


class TestBlockCipher(unittest.TestCase):
    def setUp(self):
        self.key = block_cipher.generate_key(32)

    def test_round_trip_all_key_sizes(self):
        for size in (16, 24, 32):
            key = block_cipher.generate_key(size)
            self.assertEqual(block_cipher.decrypt(key, block_cipher.encrypt(key, b"secret")), b"secret")

    def test_invalid_key_size(self):
        with self.assertRaises(ValueError):
            block_cipher.generate_key(20)
        with self.assertRaises(ValueError):
            block_cipher.encrypt(b"short", b"x")

    def test_same_plaintext_gives_different_ciphertext(self):
        self.assertNotEqual(block_cipher.encrypt(self.key, b"same"), block_cipher.encrypt(self.key, b"same"))

    def test_tampering_detected(self):
        blob = bytearray(block_cipher.encrypt(self.key, b"pay Bob 10 EGP"))
        blob[15] ^= 0x01
        with self.assertRaises(DecryptionError):
            block_cipher.decrypt(self.key, bytes(blob))

    def test_wrong_key_detected(self):
        blob = block_cipher.encrypt(self.key, b"x")
        with self.assertRaises(DecryptionError):
            block_cipher.decrypt(block_cipher.generate_key(32), blob)

    def test_aad_is_authenticated(self):
        blob = block_cipher.encrypt(self.key, b"x", aad=b"header-A")
        with self.assertRaises(DecryptionError):
            block_cipher.decrypt(self.key, blob, aad=b"header-B")

    def test_text_round_trip_unicode(self):
        token = block_cipher.encrypt_text(self.key, "مرحبا — hello ✓")
        self.assertEqual(block_cipher.decrypt_text(self.key, token), "مرحبا — hello ✓")

    def test_bad_base64(self):
        with self.assertRaises(DecryptionError):
            block_cipher.decrypt_text(self.key, "not base64!!")

    def test_file_round_trip_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            src, enc, out = (os.path.join(d, n) for n in ("a.bin", "a.enc", "a.out"))
            data = os.urandom(50_000)
            with open(src, "wb") as f:
                f.write(data)
            block_cipher.encrypt_file(self.key, src, enc)
            block_cipher.decrypt_file(self.key, enc, out)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), data)
            with open(enc, "r+b") as f:
                f.seek(100)
                byte = f.read(1)
                f.seek(100)
                f.write(bytes([byte[0] ^ 0xFF]))
            with self.assertRaises(DecryptionError):
                block_cipher.decrypt_file(self.key, enc, out)

    def test_encryption_worker_handles_many_messages(self):
        # The specification's skeleton failed on the second message; ours must not.
        pq, cq = queue.Queue(), queue.Queue()
        worker = block_cipher.EncryptionWorker(pq, cq)
        worker.start()
        messages = [f"message {i}".encode() for i in range(5)]
        for m in messages:
            pq.put(m)
        pq.put(None)
        worker.join(timeout=5)
        results = [block_cipher.decrypt(worker.key, cq.get_nowait()) for _ in messages]
        self.assertEqual(results, messages)


class TestPublicKey(unittest.TestCase):
    def test_rejects_weak_key_size(self):
        with self.assertRaises(ValueError):
            public_key.generate_keypair(1024)

    def test_oaep_round_trip(self):
        ct = public_key.rsa_encrypt(RSA_KEY.public_key(), b"session key")
        self.assertEqual(public_key.rsa_decrypt(RSA_KEY, ct), b"session key")

    def test_oaep_is_randomized(self):
        pub = RSA_KEY.public_key()
        self.assertNotEqual(public_key.rsa_encrypt(pub, b"x"), public_key.rsa_encrypt(pub, b"x"))

    def test_oaep_wrong_key(self):
        ct = public_key.rsa_encrypt(RSA_KEY.public_key(), b"x")
        with self.assertRaises(DecryptionError):
            public_key.rsa_decrypt(OTHER_RSA_KEY, ct)

    def test_oaep_too_long(self):
        with self.assertRaises(ValueError):
            public_key.rsa_encrypt(RSA_KEY.public_key(), b"x" * 300)

    def test_hybrid_large_message(self):
        message = os.urandom(100_000)
        blob = public_key.hybrid_encrypt(RSA_KEY.public_key(), message)
        self.assertEqual(public_key.hybrid_decrypt(RSA_KEY, blob), message)
        with self.assertRaises(DecryptionError):
            public_key.hybrid_decrypt(OTHER_RSA_KEY, blob)

    def test_sign_verify(self):
        sig = public_key.sign(RSA_KEY, "I owe Alice 5 EGP")
        self.assertTrue(public_key.verify(RSA_KEY.public_key(), "I owe Alice 5 EGP", sig))
        self.assertFalse(public_key.verify(RSA_KEY.public_key(), "I owe Alice 500 EGP", sig))
        self.assertFalse(public_key.verify(OTHER_RSA_KEY.public_key(), "I owe Alice 5 EGP", sig))

    def test_pem_round_trip_and_fingerprint(self):
        pem = public_key.export_public_key(RSA_KEY)
        loaded = public_key.load_public_key(pem)
        self.assertFalse(loaded.has_private())
        self.assertEqual(public_key.fingerprint(loaded), public_key.fingerprint(RSA_KEY))
        self.assertNotEqual(public_key.fingerprint(RSA_KEY), public_key.fingerprint(OTHER_RSA_KEY))


if __name__ == "__main__":
    unittest.main()
