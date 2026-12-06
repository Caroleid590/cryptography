"""Secure chat server.

Run:  python main.py server [--host 127.0.0.1] [--port 5050]

The server's RSA identity key lives in an encrypted keystore (password asked at
start-up, or taken from $SCS_SERVER_PASSWORD). Accounts live in a scrypt-hashed
user store. Each client gets its own thread and SecureChannel.
"""

import argparse
import getpass
import os
import socket
import threading
import time
from pathlib import Path

from ..auth import AuthError, UserStore
from ..config import data_dir
from ..crypto import hashing, public_key
from ..key_management import KeyStore
from .secure_channel import ProtocolError, SecureChannel, server_handshake

MAX_MESSAGE_CHARS = 4000
IDENTITY_KEY = "server-identity"


class ChatServer:
    def __init__(self, private_key, users: UserStore, host: str = "127.0.0.1", port: int = 5050, log=print):
        self.private_key = private_key
        self.users = users
        self.host = host
        self.port = port
        self.log = log
        self._clients: dict[str, SecureChannel] = {}
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._running = False

    def start(self) -> int:
        """Start listening in a background thread. Returns the port (useful when port=0)."""
        self._sock = socket.create_server((self.host, self.port))
        self.port = self._sock.getsockname()[1]
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        self.log(f"Listening on {self.host}:{self.port}")
        return self.port

    def stop(self) -> None:
        self._running = False
        if self._sock:
            self._sock.close()
        with self._lock:
            channels = list(self._clients.values())
            self._clients.clear()
        for ch in channels:
            ch.close()

    def _accept_loop(self) -> None:
        while self._running:
            try:
                conn, addr = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, f"{addr[0]}:{addr[1]}"), daemon=True).start()

    def _broadcast(self, message: dict) -> None:
        with self._lock:
            targets = list(self._clients.values())
        for ch in targets:
            try:
                ch.send(message)
            except OSError:
                pass

    def _handle(self, conn: socket.socket, peer: str) -> None:
        try:
            channel = server_handshake(conn, self.private_key)
        except (ProtocolError, ConnectionError, OSError) as exc:
            self.log(f"[{peer}] handshake failed: {exc}")
            conn.close()
            return
        conn.settimeout(None)
        self.log(f"[{peer}] secure channel established")
        user = None
        try:
            while True:
                msg = channel.recv()
                kind = msg.get("type")
                if user is None:
                    user = self._handle_unauthenticated(channel, msg, peer)
                elif kind == "chat":
                    self._handle_chat(channel, user, msg)
                elif kind == "logout":
                    break
                else:
                    channel.send({"type": "error", "text": f"Unknown request '{kind}'"})
        except (ProtocolError, ConnectionError, OSError) as exc:
            self.log(f"[{peer}] connection ended: {exc}")
        finally:
            if user:
                with self._lock:
                    if self._clients.get(user) is channel:
                        del self._clients[user]
                self._broadcast({"type": "system", "text": f"{user} left the chat"})
                self.log(f"[{peer}] {user} logged out")
            channel.close()

    def _handle_unauthenticated(self, channel: SecureChannel, msg: dict, peer: str) -> str | None:
        kind = msg.get("type")
        username = str(msg.get("username", ""))
        password = str(msg.get("password", ""))
        if kind == "register":
            try:
                self.users.register(username, password)
            except AuthError as exc:
                channel.send({"type": "register_fail", "reason": str(exc)})
                return None
            self.log(f"[{peer}] registered account '{username}'")
            channel.send({"type": "register_ok", "text": "Account created. You can now log in."})
            return None
        if kind == "login":
            try:
                self.users.authenticate(username, password)
            except AuthError as exc:
                self.log(f"[{peer}] failed login for '{username}': {exc}")
                channel.send({"type": "login_fail", "reason": str(exc)})
                return None
            with self._lock:
                if username in self._clients:
                    channel.send({"type": "login_fail", "reason": "This account is already logged in"})
                    return None
                online = sorted([*self._clients, username])
                # Reply before joining the broadcast list so login_ok is the first message the client reads.
                channel.send({"type": "login_ok", "text": "Online: " + ", ".join(online), "online": online})
                self._clients[username] = channel
            self.log(f"[{peer}] '{username}' logged in")
            self._broadcast({"type": "system", "text": f"{username} joined the chat"})
            return username
        channel.send({"type": "error", "text": "Please log in first"})
        return None

    def _handle_chat(self, channel: SecureChannel, user: str, msg: dict) -> None:
        text, digest, to = msg.get("text"), msg.get("sha256"), msg.get("to")
        if not isinstance(text, str) or not text or len(text) > MAX_MESSAGE_CHARS:
            channel.send({"type": "error", "text": "Message is empty or too long"})
            return
        # End-to-end integrity check: the sender's SHA-256 must match the received text.
        if not isinstance(digest, str) or not hashing.verify_digest(text, digest):
            channel.send({"type": "error", "text": "Message rejected: SHA-256 integrity check failed"})
            return
        out = {"type": "chat", "from": user, "text": text, "sha256": hashing.sha256_hex(text), "ts": time.time()}
        if not to:
            self._broadcast(out)
            return
        with self._lock:
            target = self._clients.get(to)
        if target is None:
            channel.send({"type": "error", "text": f"'{to}' is not online"})
            return
        out["to"] = to
        target.send(out)
        if target is not channel:
            channel.send(out)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Secure Communication Suite - chat server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--data-dir", help="folder for the server keystore and user database")
    args = parser.parse_args(argv)

    folder = Path(args.data_dir) if args.data_dir else data_dir() / "server"
    folder.mkdir(parents=True, exist_ok=True)
    password = os.environ.get("SCS_SERVER_PASSWORD") or getpass.getpass("Server keystore password: ")
    keystore = KeyStore.open_or_create(folder / "server_keystore.json", password)
    if IDENTITY_KEY not in keystore.names("rsa"):
        print("Generating server RSA identity key...")
        keystore.generate_rsa_keypair(IDENTITY_KEY, 3072)
    private_key = keystore.get_private_key(IDENTITY_KEY)
    print(f"Server key fingerprint: {public_key.fingerprint(private_key)}")
    print("Clients should check this fingerprint the first time they connect.")

    server = ChatServer(private_key, UserStore(folder / "users.json"), args.host, args.port)
    server.start()
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("Stopping server.")
        server.stop()


if __name__ == "__main__":
    main()
