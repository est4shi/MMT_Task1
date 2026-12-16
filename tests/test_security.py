"""Step 8 tests: option B. Only what carries a secret is sealed: REGISTER, AUTH
and AUTH_OK with the shared key, FILE_GO / FILE_PEER with the login's S, file
packets with F. Everything else stays readable.

Run from the project root: python -m unittest -v
"""

import json
import logging
import random
import shutil
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from app import client_tcp
from app.accounts import AccountStore
from app.server import ChatServer
from common import config, crypto, faults
from common.channel import PLAIN, PSK, SESSION, TcpChannel
from common.errors import ProtocolError
from common.framing import encode_frame
from common.messages import Channel
from transport import packet
from transport.conn import FILE_DATA, State
from tests.helpers import wait_for
from tests.test_files import Peer
from tests.test_udp import CLIENT_ADDR, FakeNetwork, chat

PW = "long-enough-pw"
KEY_A, KEY_B = bytes(range(32)), bytes(range(1, 33))


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())


class CryptoTests(unittest.TestCase):
    def test_round_trip_and_every_kind_of_change_fails(self):
        nonce = crypto.random_nonce()
        sealed = crypto.seal(KEY_A, nonce, b"secret", b"header")
        self.assertEqual(crypto.unseal(KEY_A, nonce, sealed, b"header"), b"secret")
        flipped = sealed[:-1] + bytes([sealed[-1] ^ 1])
        for key, data, aad in [(KEY_B, sealed, b"header"),      # wrong key
                               (KEY_A, flipped, b"header"),     # one bit of the tag
                               (KEY_A, sealed, b"HEADER")]:     # the readable header changed
            with self.subTest(key=key[:2], aad=aad), self.assertRaises(ProtocolError):
                crypto.unseal(key, nonce, data, aad)

    def test_counter_nonce_layout_from_the_design(self):
        # "client's 6th TCP message" and "server's 6th UDP packet"
        self.assertEqual(crypto.counter_nonce(crypto.C2S, crypto.TCP, 5).hex(),
                         "00000000" + "0000000000000005")
        self.assertEqual(crypto.counter_nonce(crypto.S2C, crypto.UDP, 5).hex(),
                         "01010000" + "0000000000000005")

    def test_shared_key_is_made_once_then_reused(self):
        folder = Path(tempfile.mkdtemp())
        try:
            first = crypto.shared_key(folder / "shared.key")
            self.assertEqual(len(first), 32)
            self.assertEqual(crypto.shared_key(folder / "shared.key"), first)
            (folder / "short.key").write_bytes(b"too short")
            with self.assertRaises(ValueError):
                crypto.shared_key(folder / "short.key")
        finally:
            shutil.rmtree(folder)


class TcpSealingTests(unittest.TestCase):
    """A client channel and a server channel on a socket pair."""

    def setUp(self):
        a, b = socket.socketpair()
        self.client = TcpChannel(a, psk=KEY_A)
        self.server = TcpChannel(b, psk=KEY_A, is_server=True)

    def tearDown(self):
        self.client.close()
        self.server.close()

    def sniff(self, send):
        """What a sniffer on the wire sees when `send()` runs: the raw bytes."""
        raw_a, raw_b = socket.socketpair()
        self.client.sock, saved = raw_a, self.client.sock
        try:
            send()
            return raw_b.recv(65536)
        finally:
            self.client.sock = saved
            raw_a.close()
            raw_b.close()

    def test_a_sniffer_sees_no_password_but_does_see_a_logout(self):
        auth = self.sniff(lambda: self.client.send({"type": "AUTH", "user": "alice", "pw": "hunter2-pw"}))
        self.assertEqual(auth[4], PSK)
        self.assertNotIn(b"hunter2", auth)
        self.assertNotIn(b"alice", auth)  # the whole message is sealed, name included
        logout = self.sniff(lambda: self.client.send({"type": "LOGOUT"}))
        self.assertEqual(logout[4], PLAIN)
        self.assertIn(b'"LOGOUT"', logout)  # option B: no secret, not sealed

    def test_login_messages_round_trip(self):
        self.client.send({"type": "AUTH", "user": "alice", "pw": "hunter2-pw"})
        self.assertEqual(self.server.recv(timeout=2)["pw"], "hunter2-pw")

    def test_wrong_shared_key_is_a_clear_protocol_error(self):
        self.server._psk = KEY_B
        self.client.send({"type": "AUTH", "user": "alice", "pw": "x" * 10})
        with self.assertRaisesRegex(ProtocolError, "shared.key"):
            self.server.recv(timeout=2)

    def test_file_keys_need_the_session_key(self):
        go = {"type": "FILE_GO", "file_id": "f1", "T": "00" * 8, "B_addr": ["127.0.0.3", 5], "F": "ab" * 32}
        with self.assertRaises(ValueError):
            self.server.send(go)  # no S yet: refusing to send F in the clear
        for channel in (self.client, self.server):
            channel.use_session_key(KEY_B)
        self.server.send(go)
        self.assertEqual(self.client.recv(timeout=2)["F"], "ab" * 32)

    def test_a_replayed_session_frame_is_caught(self):
        for channel in (self.client, self.server):
            channel.use_session_key(KEY_B)
        go = {"type": "FILE_GO", "file_id": "f1", "T": "00" * 8, "B_addr": ["127.0.0.3", 5], "F": "ab" * 32}
        with mock.patch.object(faults, "REPLAY_SESSION_FRAMES", True):
            self.server.send(go)
        self.client.recv(timeout=2)  # the real one
        with self.assertRaisesRegex(ProtocolError, "replayed"):
            self.client.recv(timeout=2)  # the copy: its counter is used up

    def test_fault_tampered_frame_is_caught(self):
        with mock.patch.object(faults, "TAMPER_SEALED_TCP", True):
            self.client.send({"type": "AUTH", "user": "alice", "pw": "x" * 10})
        with self.assertRaises(ProtocolError):
            self.server.recv(timeout=2)

    def test_a_secret_carrying_message_sent_plain_is_refused(self):
        plain_auth = bytes([PLAIN]) + json.dumps({"type": "AUTH", "user": "a", "pw": "p" * 8}).encode()
        self.client.sock.sendall(encode_frame(plain_auth))
        with self.assertRaisesRegex(ProtocolError, "arrived plain"):
            self.server.recv(timeout=2)

    def test_a_plain_message_sent_sealed_is_refused(self):
        nonce = crypto.random_nonce()
        header = bytes([PSK]) + nonce
        body = header + crypto.seal(KEY_A, nonce, b'{"type":"LOGOUT"}', header)
        self.client.sock.sendall(encode_frame(body))
        with self.assertRaisesRegex(ProtocolError, "arrived sealed"):
            self.server.recv(timeout=2)


class UdpSealingTests(unittest.TestCase):
    def test_file_packets_are_unreadable_and_still_arrive(self):
        data = b"TOP-SECRET-CONTENT " * 3000  # about 57 KB
        net = FakeNetwork(key=KEY_A, channel=Channel.PEER_STREAM)
        net.handshake()
        net.write_file(data)
        net.run_until(lambda: net.fins("server"))
        self.assertEqual(net.file_bytes("server"), data)
        self.assertFalse(any(b"TOP-SECRET" in d for d in net.sent["client"]))

    def test_chat_packets_stay_readable(self):
        net = FakeNetwork()  # a chat connection: no key (option B)
        net.handshake()
        net.send("client", net.client.send(chat(1, "hello everyone"), net.now))
        self.assertTrue(any(b"hello everyone" in d for d in net.sent["client"]))

    def test_a_wrong_file_key_never_connects(self):
        net = FakeNetwork(key=KEY_A, server_key=KEY_B, channel=Channel.PEER_STREAM)
        net.send("client", net.client.start(net.now))
        net.run_until(lambda: net.now > 5)
        self.assertEqual(net.server.state, State.WAITING)  # every HANDSHAKE failed to decrypt

    def test_a_changed_header_bit_is_caught(self):
        net = FakeNetwork(key=KEY_A, channel=Channel.PEER_STREAM)
        net.handshake()
        datagram = net.client.write(FILE_DATA, b"abc", False, net.now)[0]
        forged = bytearray(datagram)
        forged[16] ^= 1  # the last byte of pkt_num: readable, but authenticated (AAD)
        self.assertEqual(net.server.on_packet(packet.parse_packet(bytes(forged)), CLIENT_ADDR, net.now),
                         ([], []))
        _, events = net.server.on_packet(packet.parse_packet(datagram), CLIENT_ADDR, net.now)
        self.assertEqual(events[0].data, b"abc")  # the genuine packet still gets in


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        accounts = AccountStore(self.tmp / "users.json")
        for name in ["alice", "bob"]:
            accounts.register(name, PW)
        self.server = ChatServer(accounts, "127.0.0.1", 0, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.peers = []

    def tearDown(self):
        for peer in self.peers:
            peer.leave()
        self.server.stop()
        self.thread.join(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_fault_wrong_shared_key_fails_the_login(self):
        with mock.patch.object(faults, "CLIENT_WRONG_SHARED_KEY", True), \
             self.assertLogs("server.tcp", "WARNING") as logs:
            channel = client_tcp.connect(self.server.address, "127.0.0.51")
            with self.assertRaises(ConnectionError):
                client_tcp.login(channel, "alice", PW)
            channel.close()
            wait_for(lambda: any("shared.key" in line for line in logs.output))

    def test_fault_mismatched_file_keys(self):
        alice = Peer(self.server, "alice", "127.0.0.51", self.tmp / "alice")
        bob = Peer(self.server, "bob", "127.0.0.52", self.tmp / "bob")
        self.peers += [alice, bob]
        path = self.tmp / "s.bin"
        path.write_bytes(random.Random(1).randbytes(10_000))
        with mock.patch.object(faults, "SERVER_MISMATCHED_FILE_KEYS", True), \
             mock.patch.object(config, "PEER_CONNECT_TIMEOUT_S", 1.0):
            sent = alice.files.offer("bob", path)
            number = bob.wait_offer()
            bob.files.accept(number)
            self.assertEqual(alice.wait_state(sent.number, "failed").reason, "no_peer")
            self.assertEqual(bob.wait_state(number, "failed").reason, "no_answer")

    def test_an_encrypted_file_transfer_works_end_to_end(self):
        alice = Peer(self.server, "alice", "127.0.0.51", self.tmp / "alice")
        bob = Peer(self.server, "bob", "127.0.0.52", self.tmp / "bob")
        self.peers += [alice, bob]
        path = self.tmp / "e.bin"
        path.write_bytes(random.Random(2).randbytes(300_000))
        alice.files.offer("bob", path)
        number = bob.wait_offer()
        bob.files.accept(number)
        got = bob.wait_state(number, "done")
        self.assertEqual(got.path.read_bytes(), path.read_bytes())
        self.assertNotIn("key", repr(got).lower().replace("key=", ""))  # F is never printed


if __name__ == "__main__":
    unittest.main()
