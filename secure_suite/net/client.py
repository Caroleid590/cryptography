"""Secure chat client, used by the GUI (and the tests)."""

import hmac
import json
import socket
import threading
from pathlib import Path
from typing import Callable

from ..crypto import hashing
from ..utils import atomic_write_json
from .secure_channel import HandshakeError, ProtocolError, SecureChannel, client_handshake


class KnownHosts:
    """Pinned server fingerprints ("trust on first use", like SSH's known_hosts)."""

    def __init__(self, path):
        self.path = Path(path)
        self._hosts: dict[str, str] = json.loads(self.path.read_text("utf-8")) if self.path.exists() else {}

    def get(self, host_id: str) -> str | None:
        return self._hosts.get(host_id)

    def trust(self, host_id: str, fingerprint: str) -> None:
        self._hosts[host_id] = fingerprint
        atomic_write_json(self.path, self._hosts)


class ChatClient:
    """Connect, register/log in, then send chat messages. Incoming messages go to `on_event`
    (called from a background thread)."""

    def __init__(self, on_event: Callable[[dict], None], known_hosts: KnownHosts,
                 confirm_new_host: Callable[[str, str], bool], timeout: float = 10):
        self.on_event = on_event
        self.known_hosts = known_hosts
        self.confirm_new_host = confirm_new_host
        self.timeout = timeout
        self.username: str | None = None
        self._channel: SecureChannel | None = None
        self._closing = False

    @property
    def connected(self) -> bool:
        return self._channel is not None

    @property
    def server_fingerprint(self) -> str | None:
        return self._channel.peer_fingerprint if self._channel else None

    def connect(self, host: str, port: int) -> str:
        if self._channel:
            raise ProtocolError("Already connected")
        host_id = f"{host}:{port}"

        def verify(fingerprint: str, _key) -> bool:
            known = self.known_hosts.get(host_id)
            if known is None:
                if not self.confirm_new_host(host_id, fingerprint):
                    return False
                self.known_hosts.trust(host_id, fingerprint)
                return True
            if not hmac.compare_digest(known, fingerprint):
                raise HandshakeError(
                    f"WARNING: the server key for {host_id} has CHANGED.\n"
                    f"Pinned:   {known}\nReceived: {fingerprint}\n"
                    "This could be a man-in-the-middle attack. Connection refused.")
            return True

        sock = socket.create_connection((host, port), timeout=self.timeout)
        try:
            self._channel = client_handshake(sock, verify)
        except BaseException:
            sock.close()
            raise
        sock.settimeout(self.timeout)
        self._closing = False
        return self._channel.peer_fingerprint

    def _request(self, message: dict, ok_type: str) -> tuple[bool, str]:
        if not self._channel:
            raise ProtocolError("Not connected")
        self._channel.send(message)
        reply = self._channel.recv()
        if reply.get("type") == ok_type:
            return True, reply.get("text", "")
        return False, reply.get("reason") or reply.get("text") or "Request failed"

    def register(self, username: str, password: str) -> tuple[bool, str]:
        return self._request({"type": "register", "username": username, "password": password}, "register_ok")

    def login(self, username: str, password: str) -> tuple[bool, str]:
        ok, info = self._request({"type": "login", "username": username, "password": password}, "login_ok")
        if ok:
            self.username = username
            self._channel.sock.settimeout(None)
            threading.Thread(target=self._listen, args=(self._channel,), daemon=True).start()
        return ok, info

    def send_chat(self, text: str, to: str | None = None) -> None:
        if not self._channel or not self.username:
            raise ProtocolError("Log in first")
        message = {"type": "chat", "text": text, "sha256": hashing.sha256_hex(text)}
        if to:
            message["to"] = to
        self._channel.send(message)

    def close(self) -> None:
        channel, self._channel = self._channel, None
        self.username = None
        if channel is None:
            return
        self._closing = True
        try:
            channel.send({"type": "logout"})
        except OSError:
            pass
        channel.close()

    def _listen(self, channel: SecureChannel) -> None:
        try:
            while True:
                self.on_event(channel.recv())
        except (ProtocolError, ConnectionError, OSError) as exc:
            if not self._closing:
                self._channel = None
                self.username = None
                self.on_event({"type": "disconnected", "reason": str(exc)})
