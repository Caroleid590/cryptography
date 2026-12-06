"""Secure channel over TCP: the suite's own small TLS-like protocol.

Handshake (all frames are 4-byte length + payload):

  1. C -> S  hello        { client_nonce }
  2. S -> C  server_hello { server RSA public key, server_nonce,
                            signature = RSA-PSS(PROTOCOL || client_nonce || server_nonce || key) }
     The client checks the signature (the server owns the private key: challenge-
     response authentication), then checks the key's fingerprint against its
     pinned copy (trust on first use) to stop man-in-the-middle attacks.
  3. C -> S  key_exchange { RSA-OAEP(server public key, random 32-byte session key) }
  4. Both sides run HKDF-SHA256(session key, salt = both nonces) to get one AES-256
     key per direction. The server then sends an encrypted "ready" message,
     confirming both sides hold the same keys.

Records after the handshake:  counter (8 bytes) || AES-256-GCM(JSON message)
  * the nonce is built from the counter, so it never repeats for a key,
  * the receiver only accepts the next expected counter, so replayed, dropped
    or reordered records are detected,
  * the GCM tag detects any modification.

Limitation (stated for the report): RSA key transport has no forward secrecy:
if the server's private key leaks, recorded sessions can be decrypted.
Ephemeral (EC)DH would fix this.
"""

import json
import socket
import struct
import threading
from typing import Callable

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.Random import get_random_bytes

from .. import auth
from ..crypto import block_cipher, public_key
from ..crypto.block_cipher import DecryptionError
from ..utils import b64d, b64e

PROTOCOL = b"SCS-CHAT-1"
MAX_FRAME = 1 << 20
HANDSHAKE_TIMEOUT = 10


class ProtocolError(Exception):
    pass


class HandshakeError(ProtocolError):
    pass


# ---------- framing ----------

def send_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by peer")
        buf += chunk
    return bytes(buf)


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ProtocolError("Frame too large")
    return _recv_exact(sock, length)


def _send_json(sock, obj: dict) -> None:
    send_frame(sock, json.dumps(obj).encode("utf-8"))


def _recv_json(sock, expected_type: str) -> dict:
    try:
        msg = json.loads(recv_frame(sock))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HandshakeError("Malformed handshake message") from exc
    if not isinstance(msg, dict) or msg.get("type") != expected_type:
        raise HandshakeError(f"Expected '{expected_type}' during handshake")
    return msg


def _derive_keys(session_key: bytes, client_nonce: bytes, server_nonce: bytes) -> tuple[bytes, bytes]:
    material = HKDF(session_key, 64, client_nonce + server_nonce, SHA256, context=PROTOCOL)
    return material[:32], material[32:]  # client->server, server->client


# ---------- channel ----------

class SecureChannel:
    """Encrypted, integrity-protected, replay-protected JSON message channel."""

    def __init__(self, sock: socket.socket, send_key: bytes, recv_key: bytes, peer_fingerprint: str | None = None):
        self.sock = sock
        self.peer_fingerprint = peer_fingerprint
        self._send_key = send_key
        self._recv_key = recv_key
        self._send_ctr = 0
        self._recv_ctr = 0
        self._send_lock = threading.Lock()

    @staticmethod
    def _nonce(counter: int) -> bytes:
        return b"\x00" * 4 + counter.to_bytes(8, "big")

    def send(self, message: dict) -> None:
        data = json.dumps(message).encode("utf-8")
        with self._send_lock:
            ctr = self._send_ctr
            self._send_ctr += 1
            header = ctr.to_bytes(8, "big")
            sealed = block_cipher.encrypt_with_nonce(self._send_key, self._nonce(ctr), data, aad=PROTOCOL + header)
            send_frame(self.sock, header + sealed)

    def recv(self) -> dict:
        frame = recv_frame(self.sock)
        if len(frame) < 8 + block_cipher.TAG_SIZE:
            raise ProtocolError("Record too short")
        header, sealed = frame[:8], frame[8:]
        ctr = int.from_bytes(header, "big")
        if ctr != self._recv_ctr:
            raise ProtocolError(f"Replayed or out-of-order record (got #{ctr}, expected #{self._recv_ctr})")
        try:
            data = block_cipher.decrypt_with_nonce(self._recv_key, self._nonce(ctr), sealed, aad=PROTOCOL + header)
        except DecryptionError as exc:
            raise ProtocolError("Record failed its integrity check (tampered or corrupted)") from exc
        self._recv_ctr += 1
        try:
            message = json.loads(data)
        except ValueError as exc:
            raise ProtocolError("Malformed message") from exc
        if not isinstance(message, dict):
            raise ProtocolError("Malformed message")
        return message

    def close(self) -> None:
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


# ---------- handshakes ----------

def _transcript(client_nonce: bytes, server_nonce: bytes, pem: str) -> bytes:
    return client_nonce + server_nonce + pem.encode("ascii")


def client_handshake(sock: socket.socket, verify_server: Callable[[str, object], bool]) -> SecureChannel:
    """Run the client side. `verify_server(fingerprint, key)` decides whether to trust the server key."""
    sock.settimeout(HANDSHAKE_TIMEOUT)
    client_nonce = auth.new_challenge()
    _send_json(sock, {"type": "hello", "version": 1, "nonce": b64e(client_nonce)})

    reply = _recv_json(sock, "server_hello")
    try:
        pem = reply["public_key"]
        server_key = public_key.load_public_key(pem)
        server_nonce = b64d(reply["nonce"])
        signature = b64d(reply["signature"])
    except (KeyError, ValueError, TypeError, IndexError) as exc:
        raise HandshakeError("Malformed server_hello") from exc
    if len(server_nonce) != 32:
        raise HandshakeError("Bad server nonce")
    if not auth.verify_challenge(server_key, _transcript(client_nonce, server_nonce, pem), signature, PROTOCOL):
        raise HandshakeError("Server failed to prove it owns its private key")
    fp = public_key.fingerprint(server_key)
    if not verify_server(fp, server_key):
        raise HandshakeError("Server identity was not trusted")

    session_key = get_random_bytes(32)
    _send_json(sock, {"type": "key_exchange", "key": b64e(public_key.rsa_encrypt(server_key, session_key))})
    c2s, s2c = _derive_keys(session_key, client_nonce, server_nonce)
    channel = SecureChannel(sock, c2s, s2c, fp)
    if channel.recv().get("type") != "ready":
        raise HandshakeError("Key confirmation failed")
    return channel


def server_handshake(sock: socket.socket, private_key) -> SecureChannel:
    sock.settimeout(HANDSHAKE_TIMEOUT)
    hello = _recv_json(sock, "hello")
    try:
        client_nonce = b64d(hello["nonce"])
    except (KeyError, ValueError, TypeError) as exc:
        raise HandshakeError("Malformed hello") from exc
    if len(client_nonce) != 32:
        raise HandshakeError("Bad client nonce")

    server_nonce = get_random_bytes(32)
    pem = public_key.export_public_key(private_key)
    signature = auth.sign_challenge(private_key, _transcript(client_nonce, server_nonce, pem), PROTOCOL)
    _send_json(sock, {"type": "server_hello", "public_key": pem,
                      "nonce": b64e(server_nonce), "signature": b64e(signature)})

    kx = _recv_json(sock, "key_exchange")
    try:
        session_key = public_key.rsa_decrypt(private_key, b64d(kx["key"]))
    except (KeyError, ValueError, TypeError, DecryptionError) as exc:
        raise HandshakeError("Key exchange failed") from exc
    if len(session_key) != 32:
        raise HandshakeError("Bad session key")
    c2s, s2c = _derive_keys(session_key, client_nonce, server_nonce)
    channel = SecureChannel(sock, s2c, c2s)
    channel.send({"type": "ready"})
    return channel
