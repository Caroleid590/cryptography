"""Phase 4 tests: secure channel and the integrated chat service over real TCP sockets."""

import queue
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from secure_suite.auth import UserStore
from secure_suite.crypto import public_key
from secure_suite.net.client import ChatClient, KnownHosts
from secure_suite.net.secure_channel import (
    HandshakeError, ProtocolError, SecureChannel, client_handshake, recv_frame, send_frame, server_handshake)
from secure_suite.net.server import ChatServer

SERVER_KEY = public_key.generate_keypair(2048)
IMPOSTOR_KEY = public_key.generate_keypair(2048)


_OPEN_SOCKETS = []


def socketpair():
    a, b = socket.socketpair()
    _OPEN_SOCKETS.extend((a, b))
    return a, b


def channel_pair():
    a, b = socketpair()
    k1, k2 = b"\x01" * 32, b"\x02" * 32
    return SecureChannel(a, k1, k2), SecureChannel(b, k2, k1), a, b


class TestSecureChannel(unittest.TestCase):
    def tearDown(self):
        while _OPEN_SOCKETS:
            _OPEN_SOCKETS.pop().close()
    def test_round_trip(self):
        ca, cb, *_ = channel_pair()
        ca.send({"type": "chat", "text": "hello"})
        ca.send({"type": "chat", "text": "again"})
        self.assertEqual(cb.recv()["text"], "hello")
        self.assertEqual(cb.recv()["text"], "again")

    def test_ciphertext_on_the_wire(self):
        a, b = socketpair()
        SecureChannel(a, b"\x01" * 32, b"\x02" * 32).send({"text": "top secret plan"})
        self.assertNotIn(b"top secret", recv_frame(b))

    def _deliver(self, frame: bytes) -> SecureChannel:
        """Feed a raw frame to a fresh receiving channel with the right keys."""
        c, d = socketpair()
        send_frame(c, frame)
        return SecureChannel(d, b"\x02" * 32, b"\x01" * 32)

    def test_tampering_detected(self):
        ca, _, _, b = channel_pair()
        ca.send({"text": "pay 10"})
        frame = bytearray(recv_frame(b))
        frame[12] ^= 0x01
        with self.assertRaises(ProtocolError):
            self._deliver(bytes(frame)).recv()

    def test_replay_detected(self):
        ca, _, _, b = channel_pair()
        ca.send({"text": "first"})
        ca.send({"text": "second"})
        first, second = recv_frame(b), recv_frame(b)
        c, d = socketpair()
        receiver = SecureChannel(d, b"\x02" * 32, b"\x01" * 32)
        send_frame(c, first)
        send_frame(c, first)  # attacker replays the first record
        self.assertEqual(receiver.recv()["text"], "first")
        with self.assertRaises(ProtocolError):
            receiver.recv()

    def test_reordering_detected(self):
        ca, _, _, b = channel_pair()
        ca.send({"text": "first"})
        ca.send({"text": "second"})
        recv_frame(b)
        with self.assertRaises(ProtocolError):
            self._deliver(recv_frame(b)).recv()  # record #1 arrives where #0 was expected

    def test_handshake_rejects_untrusted_server(self):
        a, b = socketpair()
        threading.Thread(target=lambda: self._swallow(server_handshake, b, SERVER_KEY), daemon=True).start()
        with self.assertRaises(HandshakeError):
            client_handshake(a, lambda fp, key: False)

    @staticmethod
    def _swallow(fn, *args):
        try:
            fn(*args)
        except Exception:
            pass

    def test_handshake_agrees_on_keys(self):
        a, b = socketpair()
        result = {}
        t = threading.Thread(target=lambda: result.setdefault("s", server_handshake(b, SERVER_KEY)))
        t.start()
        client = client_handshake(a, lambda fp, key: True)
        t.join(5)
        self.assertEqual(client.peer_fingerprint, public_key.fingerprint(SERVER_KEY))
        client.send({"type": "ping"})
        self.assertEqual(result["s"].recv()["type"], "ping")
        result["s"].send({"type": "pong"})
        self.assertEqual(client.recv()["type"], "pong")


class TestChatService(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.users = UserStore(self.dir / "users.json", scrypt_n=2 ** 10)
        self.server = ChatServer(SERVER_KEY, self.users, port=0, log=lambda *_: None)
        self.port = self.server.start()
        self.clients = []

    def tearDown(self):
        for c in self.clients:
            c.close()
        self.server.stop()
        self.tmp.cleanup()

    def make_client(self, name: str, trust=True):
        events = queue.Queue()
        client = ChatClient(events.put, KnownHosts(self.dir / f"{name}_hosts.json"), lambda h, fp: trust, timeout=5)
        self.clients.append(client)
        return client, events

    def login(self, name: str, password: str = "password123"):
        client, events = self.make_client(name)
        client.connect("127.0.0.1", self.port)
        ok, info = client.register(name, password)
        self.assertTrue(ok, info)
        ok, info = client.login(name, password)
        self.assertTrue(ok, info)
        return client, events

    @staticmethod
    def next_event(events, kind):
        while True:
            evt = events.get(timeout=5)
            if evt["type"] == kind:
                return evt

    def test_broadcast_between_two_users(self):
        alice, alice_events = self.login("alice")
        bob, bob_events = self.login("bob")
        alice.send_chat("hello bob")
        msg = self.next_event(bob_events, "chat")
        self.assertEqual((msg["from"], msg["text"]), ("alice", "hello bob"))
        self.assertEqual(self.next_event(alice_events, "chat")["text"], "hello bob")

    def test_private_message(self):
        alice, _ = self.login("alice")
        bob, bob_events = self.login("bob")
        carol, carol_events = self.login("carol")
        alice.send_chat("just for bob", to="bob")
        self.assertEqual(self.next_event(bob_events, "chat")["text"], "just for bob")
        alice.send_chat("everyone")
        self.assertEqual(self.next_event(carol_events, "chat")["text"], "everyone")  # never saw the private one

    def test_wrong_password_rejected(self):
        client, _ = self.make_client("eve")
        client.connect("127.0.0.1", self.port)
        client.register("eve", "password123")
        ok, reason = client.login("eve", "password999")
        self.assertFalse(ok)
        self.assertIn("Invalid", reason)

    def test_must_log_in_before_chatting(self):
        client, _ = self.make_client("x")
        client.connect("127.0.0.1", self.port)
        with self.assertRaises(ProtocolError):
            client.send_chat("hi")

    def test_server_rejects_bad_digest(self):
        alice, events = self.login("alice")
        alice._channel.send({"type": "chat", "text": "real", "sha256": "0" * 64})
        self.assertIn("integrity", self.next_event(events, "error")["text"])

    def test_pinned_key_change_is_refused(self):
        client, _ = self.make_client("alice")
        client.connect("127.0.0.1", self.port)  # pins the real key
        client.close()
        # An impostor server takes over the same address (simulated MITM).
        self.server.stop()
        impostor = ChatServer(IMPOSTOR_KEY, self.users, port=self.port, log=lambda *_: None)
        impostor.start()
        try:
            with self.assertRaises(HandshakeError) as ctx:
                client.connect("127.0.0.1", self.port)
            self.assertIn("CHANGED", str(ctx.exception))
        finally:
            impostor.stop()


if __name__ == "__main__":
    unittest.main()
