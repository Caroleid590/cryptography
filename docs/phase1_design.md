# Phase 1: Design and Planning

**Project:** Secure Communication Suite, CSE461 Cryptography and Security
**Language / libraries:** Python 3, pycryptodome (cryptography), Tkinter (GUI), socket and threading (networking)

---

## 1. Project plan

| Phase | Deliverables | Status |
|---|---|---|
| 1. Design and planning | Requirements (Section 2), architecture and module design (Sections 3–5) | Done |
| 2. Cryptographic modules | `block_cipher.py`, `public_key.py`, `hashing.py` and their tests | Done |
| 3. Key management and authentication | `key_management.py`, `auth.py` and their tests | Done |
| 4. Integration and testing | Secure channel, chat server/client, GUI, integration tests, test report | Done; report pending |
| Final | Report (Word + PDF), presentation, code zip | Due 18 Dec 2026 |

Engineering practices: Git version control, one feature branch per module, review before merging, and the full test suite run before each phase demo.

---

## 2. Software requirements specification

### 2.1 Functional requirements (mapped to the user stories)

| ID | Requirement | User story |
|---|---|---|
| FR1 | Encrypt and decrypt text and files with AES (128/192/256-bit keys) | Encrypt messages with a block cipher |
| FR2 | Generate RSA key pairs; encrypt to a recipient's public key; sign and verify | Use public-key crypto to share keys |
| FR3 | Wrap an AES key with a recipient's RSA public key and unwrap received keys | Securely share keys with a partner |
| FR4 | Compute SHA-256 digests and HMACs of text and files, and verify them against expected values | Verify message integrity |
| FR5 | Store keys in a password-protected keystore; import, export, rotate and delete keys; change the password | Manage keys securely |
| FR6 | Register and log in with a username and password; lock the account after repeated failures | Authenticate to the system |
| FR7 | A chat service whose traffic is encrypted, integrity-checked, replay-protected and server-authenticated | Secure internet services |

### 2.2 Non-functional requirements

* **Security:** only modern, standard algorithms (no DES, MD5 or ECB mode); random nonces from a CSPRNG; constant-time comparisons; no plaintext secrets on disk.
* **Usability:** a GUI with one tab per module and clear success or failure messages.
* **Reliability:** atomic file writes, so a crash cannot corrupt the keystore.
* **Testability:** every module has automated tests, including attack scenarios (tampering, replay, wrong key, man-in-the-middle).

### 2.3 Threat model

The attacker controls the network: they can read, modify, drop, replay and inject traffic, and they can impersonate the server. They may also steal the data files from disk. The attacker does not control the user's running machine (no malware or keylogger).

---

## 3. Key components (Phase 1, Question 1)

```
               ┌──────────────────── GUI (Tkinter) ────────────────────┐
               │  AES tab │ RSA tab │ Hash tab │ Key Manager │ Chat tab │
               └────┬─────────┬─────────┬───────────┬──────────┬───────┘
                    │         │         │           │          │
  Authentication ◄──┼─────────┼─────────┼───────────┤   Internet Services
  (auth.py)         │         │         │           │   (net/secure_channel,
                    ▼         ▼         ▼           ▼    server, client)
             Block cipher  Public key  Hashing   Key management
             (AES-GCM)     (RSA)       (SHA-256) (encrypted keystore)
                    └──────────┴──── pycryptodome ────┘
```

The bottom layer holds the three cryptographic primitives. Key management and authentication are built on top of them. The internet services layer (the chat) combines all five modules.

---

## 4. Cryptographic techniques (Phase 1, Question 2)

| Purpose | Technique | Why this choice |
|---|---|---|
| Symmetric encryption | **AES-256-GCM** | AES is the current standard (DES's 56-bit key can be brute-forced). GCM gives confidentiality and integrity in one step. |
| Asymmetric encryption | **RSA-2048/3072 with OAEP (SHA-256)** | OAEP is randomized and resists the padding-oracle attacks that break PKCS#1 v1.5. |
| Digital signatures | **RSA-PSS (SHA-256)** | Provably secure padding for signatures. |
| Hashing | **SHA-256** | MD5 is broken (practical collisions); SHA-256 is not. |
| Message authentication | **HMAC-SHA256** | A keyed integrity check that an attacker cannot forge. |
| Password storage and key derivation | **scrypt** with a random 16-byte salt | Slow and memory-hard, so offline guessing is expensive even with GPUs. |
| Session key derivation | **HKDF-SHA256** | Derives independent keys for each direction from one shared secret. |
| Randomness | `Crypto.Random.get_random_bytes` (OS CSPRNG) | Unpredictable keys and nonces. |

---

## 5. Main functions of each module (Phase 1, Question 3)

**Block cipher (`crypto/block_cipher.py`):** `generate_key`, `encrypt`/`decrypt` (output is nonce ‖ ciphertext ‖ tag), `encrypt_text`/`decrypt_text` (Base64), `encrypt_file`/`decrypt_file` (data at rest), and `EncryptionWorker` (the specification's threaded skeleton, corrected; see Note 1).

**Public key (`crypto/public_key.py`):** `generate_keypair`, `rsa_encrypt`/`rsa_decrypt` (OAEP), `sign`/`verify` (PSS), `hybrid_encrypt`/`hybrid_decrypt` (RSA wraps a one-time AES key, so messages of any length can be encrypted), and `fingerprint` (SHA-256 of the public key, for checking keys out of band).

**Hashing (`crypto/hashing.py`):** `sha256_hex`, `sha256_file` (streamed in chunks), `verify_digest`/`verify_file` (constant-time comparison), and `hmac_sha256`/`verify_hmac`.

**Key management (`key_management.py`):** `KeyStore.create`/`open` (master key = scrypt(password, salt); a check value detects a wrong password), `generate_aes_key`, `generate_rsa_keypair`, `import_public_key`, `export_public_key`, `wrap_key_for`/`unwrap_key` (key distribution), `rotate` (the old key is archived so old data stays readable), `change_password` (re-encrypts every secret), and `delete`. Each secret is AES-GCM encrypted with its entry name as AAD, so entries cannot be swapped inside the file.

**Authentication (`auth.py`):**
* Password-based: `UserStore.register` (username rules and password policy), `authenticate` (scrypt hash check with constant-time compare, the same error and the same cost for unknown users, and a 60-second lockout after 5 failures), and `change_password`.
* Key-based: `new_challenge`, `sign_challenge` and `verify_challenge` (RSA challenge-response). The server uses these to prove its identity.

**Internet services (`net/`):** a TLS-like protocol over TCP.
1. The client sends a random nonce. The server replies with its RSA public key, its own nonce, and an RSA-PSS signature over both nonces and the key. This is challenge-response authentication of the server.
2. The client checks the signature and the key fingerprint. The fingerprint is pinned on first use, so a changed key raises a man-in-the-middle warning.
3. The client sends a random session key encrypted with RSA-OAEP. HKDF then derives one AES-256 key per direction.
4. Every record is AES-GCM encrypted under a counter-based nonce. The receiver accepts only the next expected counter, which blocks replay and reordering attacks.
5. Inside the channel, users log in with a password. Each chat message also carries its SHA-256 digest, which the server and the recipients verify.

---

## Notes for the report

1. **A bug in the specification's skeleton code.** The skeleton creates one `AES.new(key, AES.MODE_EAX)` object in `__init__` and calls `encrypt_and_digest` on it for every message. pycryptodome raises `TypeError` on the second message, and reusing a nonce would be insecure in any case. Our `EncryptionWorker` uses a fresh nonce for each message, and the test `test_encryption_worker_handles_many_messages` covers this.
2. **Known limitation: no forward secrecy.** Session keys are transported with RSA, so if the server's private key leaks, recorded sessions can be decrypted. Ephemeral ECDH (as in TLS 1.3) is listed as future work.
