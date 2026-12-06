# Secure Communication Suite

CSE461 Cryptography and Security project (Ain Shams University, Fall 2026).

A Python desktop application that brings together symmetric encryption (AES-GCM), public-key
cryptography (RSA-OAEP / RSA-PSS), hashing (SHA-256 / HMAC), encrypted key storage, password
and key-based authentication, and an encrypted client/server chat service.

## Setup

```
pip install -r requirements.txt
```

Python 3.10 or newer. Tkinter ships with the standard Windows and macOS Python installers.

## Run

| Command | What it does |
|---|---|
| `python main.py` | Desktop app: create an account, then use the AES, RSA, Hashing, Key Manager and Secure Chat tabs |
| `python main.py server` | Chat server on 127.0.0.1:5050. Asks for a keystore password and prints its key fingerprint |
| `python main.py server --host 0.0.0.0 --port 6000` | Server reachable from other machines |
| `python -m unittest discover -s tests -v` | Run the test suite |

**Chat demo:** start the server, then open two app windows (two accounts). In each one, go to
Secure Chat → Connect, check the fingerprint against the one the server printed, then
Register on server → Log in. Type a name in "To" to send a private message.

Runtime data (user database, keystores, known hosts) is stored in `data/`. Set `SCS_DATA_DIR` to use another folder.

## Project layout

```
secure_suite/
  crypto/block_cipher.py   Block cipher module      AES-128/192/256-GCM, text & file encryption, EncryptionWorker
  crypto/public_key.py     Public key module        RSA keygen, OAEP encryption, PSS signatures, hybrid encryption
  crypto/hashing.py        Hashing module           SHA-256 (data/file), HMAC-SHA256, constant-time verification
  key_management.py        Key management module    scrypt-protected keystore, key wrapping, rotation, import/export
  auth.py                  Authentication module    scrypt password hashing, lockout, policy, challenge-response
  net/secure_channel.py    Internet services        TLS-like handshake + encrypted, replay-protected records
  net/server.py            Chat server              multi-client, authenticated, broadcast & private messages
  net/client.py            Chat client              certificate pinning (trust on first use)
  gui/app.py               Tkinter GUI
tests/                     58 unit + integration tests
docs/                      Design documents
```
