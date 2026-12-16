"""Step 7 tests: timeouts, broken connections and clients that misbehave or vanish,
without the server ever crashing.

The rubric: "handle socket timeouts, broken pipes, and graceful client exits
without crashing the server". The chaos test at the end does all of that at
once with 20 clients.

Run from the project root: python -m unittest -v
"""

import logging
import random
import shutil
import socket
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from app import client_tcp
from app.accounts import AccountStore
from app.client import ChatClient
from app.client_tcp import LoginRefused
from app.server import ChatServer
from common import config, faults
from common.errors import ProtocolError
from common.messages import Channel
from transport.conn import EventKind, State
from tests.helpers import in_parallel, wait_for
from tests.test_files import Peer
from tests.test_udp import FakeNetwork, carries_stream_data, chat

PW = "long-enough-pw"

# Short timers for the network tests: what takes 10 s or 30 s for real takes 1 s here.
FAST = {"IDLE_TIMEOUT_S": 1.0, "PING_INTERVAL_S": 0.2, "PENDING_SESSION_TIMEOUT_S": 1.0,
        "FILE_ACCEPT_TIMEOUT_S": 1.0, "LOGIN_TIMEOUT_S": 1.0, "PEER_CONNECT_TIMEOUT_S": 1.0,
        "FILE_STALL_S": 3.0}


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())


class LivenessTests(unittest.TestCase):
    """The heartbeat and the idle timeout, on the fake network with a fake clock."""

    def closed_reason(self, net, side):
        return [e.reason for e in net.events[side] if e.kind is EventKind.CLOSED]

    def test_an_idle_connection_stays_open_thanks_to_ping(self):
        net = FakeNetwork()
        net.handshake()
        net.run_until(lambda: net.now > 60)  # a minute with nothing to say
        self.assertEqual((net.client.state, net.server.state), (State.ESTABLISHED, State.ESTABLISHED))

    def test_a_silent_peer_times_out_after_10_s(self):
        net = FakeNetwork()
        net.handshake()
        start = net.now
        net.loss = 1.0  # the network dies: nothing gets through either way
        net.run_until(lambda: net.client.state is State.CLOSED and net.server.state is State.CLOSED)
        self.assertAlmostEqual(net.now - start, config.IDLE_TIMEOUT_S, delta=0.5)
        self.assertEqual(self.closed_reason(net, "client"), ["timeout"])
        self.assertEqual(self.closed_reason(net, "server"), ["timeout"])

    def test_fault_short_timeouts(self):
        net = FakeNetwork()
        net.handshake()
        start = net.now
        net.loss = 1.0
        with mock.patch.object(faults, "SHORT_TIMEOUTS", True):
            net.run_until(lambda: net.client.state is State.CLOSED)
        self.assertAlmostEqual(net.now - start, config.SHORT_IDLE_TIMEOUT_S, delta=0.5)

    def test_fault_no_ping_makes_a_healthy_idle_peer_look_dead(self):
        net = FakeNetwork()
        net.handshake()
        with mock.patch.object(faults, "NO_PING", True):
            net.run_until(lambda: net.client.state is State.CLOSED)
        self.assertEqual(self.closed_reason(net, "client"), ["timeout"])

    def test_time_threshold_finds_a_loss_with_only_two_packets_in_flight(self):
        # With 2 in flight the 3-later rule can never fire; the 9/8 RTT rule still does.
        first = []

        def drop_first(sender, datagram):
            if sender == "client" and carries_stream_data(datagram) and not first:
                first.append(datagram)
                return True
            return False

        net = FakeNetwork(drop=drop_first)
        net.handshake()
        start = net.now
        with mock.patch.object(faults, "CC_FIXED_WINDOW", 2):
            for i in range(2):
                net.send("client", net.client.send(chat(i), net.now))
            net.run_until(lambda: len(net.messages("server")) == 2)
        self.assertLess(net.now - start, config.MIN_RTO_S)  # the timer alone: >= 200 ms


class NetworkSilentTests(unittest.TestCase):
    def test_fault_network_silent_cuts_tcp_and_udp(self):
        from common.channel import TcpChannel
        from transport.faulty_socket import FaultySocket
        a, b = socket.socketpair()
        sender, receiver = TcpChannel(a), TcpChannel(b)
        with mock.patch.object(faults, "NETWORK_SILENT_AFTER_S", 0.001), \
             mock.patch.object(faults, "_STARTED", 0.0):  # "started" long ago: silent now
            self.assertTrue(faults.network_silent())
            self.assertTrue(FaultySocket(a).silent())  # UDP sends and receives are dropped too
            sender.send({"type": "LOGOUT"})  # the bytes go nowhere
        with self.assertRaises(TimeoutError):
            receiver.recv(timeout=0.3)
        sender.close()
        receiver.close()


class ServerTimeoutTests(unittest.TestCase):
    """The real server, with every timer shortened to about a second."""

    def setUp(self):
        self.patches = ExitStack()
        for name, value in FAST.items():
            self.patches.enter_context(mock.patch.object(config, name, value))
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
        self.patches.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def peer(self, user, ip):
        peer = Peer(self.server, user, ip, self.tmp / user)
        self.peers.append(peer)
        return peer

    def presence(self, peer, user, state, timeout=5.0):
        """Wait until peer hears that user is now `state`; return the notice."""
        while True:
            event = peer.chat.next_event(timeout=timeout)
            if event is None:
                raise AssertionError(f"no PRESENCE {user} {state}")
            msg = event.msg or {}
            if msg.get("type") == "PRESENCE" and msg["user"] == user and msg["state"] == state:
                return msg

    def test_a_client_whose_network_dies_goes_offline_and_its_session_ends(self):
        alice, bob = self.peer("alice", "127.0.0.41"), self.peer("bob", "127.0.0.42")
        self.presence(alice, "bob", "ONLINE")
        bob.chat.udp.stop()  # bob's UDP goes silent: no CLOSE, nothing
        notice = self.presence(alice, "bob", "OFFLINE")
        self.assertEqual(notice["reason"], "timeout")
        wait_for(lambda: self.server.tcp.sessions.by_user("bob") is None, 5)
        with self.assertRaises(ConnectionError):  # the server ended bob's TCP session too
            bob.channel.recv(timeout=2)

    def test_a_login_that_never_opens_udp_is_ended(self):
        channel = client_tcp.connect(self.server.address, "127.0.0.43")
        client_tcp.login(channel, "alice", PW)  # ... and no UDP handshake
        with self.assertRaises(ConnectionError):
            channel.recv(timeout=5)
        wait_for(lambda: self.server.tcp.sessions.online() == [], 5)
        channel.close()

    def test_fault_client_skips_the_udp_handshake(self):
        channel = client_tcp.connect(self.server.address, "127.0.0.44")
        chat_client = ChatClient(client_tcp.login(channel, "alice", PW), "127.0.0.44", "127.0.0.1")
        with mock.patch.object(faults, "CLIENT_SKIP_UDP_HANDSHAKE", True):
            with self.assertRaises(TimeoutError):
                chat_client.connect()
        chat_client.close()
        wait_for(lambda: self.server.tcp.sessions.online() == [], 5)
        channel.close()

    def test_an_unanswered_offer_expires_for_both(self):
        alice, bob = self.peer("alice", "127.0.0.41"), self.peer("bob", "127.0.0.42")
        path = self.tmp / "x.txt"
        path.write_text("hello")
        sent = alice.files.offer("bob", path)
        number = bob.wait_offer()  # bob never answers
        self.assertEqual(alice.wait_state(sent.number, "failed").reason, "no_answer")
        self.assertEqual(bob.wait_state(number, "failed").reason, "no_answer")
        self.assertTrue(any("nobody answered" in n for n in bob.news))
        self.assertEqual(self.server.files.active(), 0)

    def test_a_transfer_fails_when_the_receivers_network_dies(self):
        alice, bob = self.peer("alice", "127.0.0.41"), self.peer("bob", "127.0.0.42")
        path = self.tmp / "slow.bin"
        path.write_bytes(random.Random(1).randbytes(500_000))
        with mock.patch.object(faults, "CC_FIXED_WINDOW", 1), \
             mock.patch.object(faults, "UDP_DELAY_S", 0.01):
            sent = alice.files.offer("bob", path)
            bob.files.accept(bob.wait_offer())
            wait_for(lambda: bob.transfer(1).done > 0, 10)
            bob.chat.udp.stop()  # bob's network dies mid-transfer
            got = alice.wait_state(sent.number, "failed", timeout=10)
        self.assertIn(got.reason, ("offline", "timeout", "connection lost"))
        wait_for(lambda: self.server.files.active() == 0, 5)

    def test_losing_the_server_stops_every_transfer(self):
        alice, bob = self.peer("alice", "127.0.0.41"), self.peer("bob", "127.0.0.42")
        path = self.tmp / "y.txt"
        path.write_text("hello")
        sent = alice.files.offer("bob", path)
        bob.wait_offer()
        alice.files.server_lost()
        self.assertEqual(alice.transfer(sent.number).state, "failed")
        self.assertTrue(any("lost the server" in n for n in alice.news))

    def test_the_client_hears_when_the_server_stops(self):
        alice = self.peer("alice", "127.0.0.41")
        self.server.stop()
        self.thread.join(timeout=5)
        while (event := alice.chat.next_event(timeout=5)) is not None:
            if event.kind is EventKind.CLOSED:
                break
        self.assertIsNotNone(event)  # the chat connection ended (CLOSE, or the idle timeout)


class ErrorLog(logging.Handler):
    """Collects ERROR records: log.exception writes one for every unexpected bug."""

    def __init__(self):
        super().__init__(logging.ERROR)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class ChaosTest(unittest.TestCase):
    """20 clients at once: polite, crashing, silent, half-logged-in, sending garbage,
    offering files and vanishing. The server must stay up and end up clean."""

    USERS = [f"user{i:02d}" for i in range(20)]

    def setUp(self):
        self.patches = ExitStack()
        for name, value in FAST.items():
            self.patches.enter_context(mock.patch.object(config, name, value))
        self.tmp = Path(tempfile.mkdtemp())
        accounts = AccountStore(self.tmp / "users.json")
        for name in self.USERS + ["alice", "bob"]:
            accounts.register(name, PW)
        self.errors = ErrorLog()
        logging.getLogger().addHandler(self.errors)
        self.server = ChatServer(accounts, "127.0.0.1", 0, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.cleanup = []  # how to close what the misbehaving clients leave open

    def tearDown(self):
        for close in self.cleanup:
            close()
        self.server.stop()
        self.thread.join(timeout=5)
        logging.getLogger().removeHandler(self.errors)
        self.patches.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    # --- what each client does ---------------------------------------------------

    def polite(self, i, peer):
        peer.chat.say(f"hello from {self.USERS[i]}")
        peer.chat.tell(self.USERS[(i + 1) % 20], "psst")
        peer.leave()

    def crash(self, i, peer):
        peer.chat.say("about to crash")
        peer.chat.udp.stop()     # no UDP CLOSE ...
        peer.channel.sock.close()  # ... and no LOGOUT: the process "died"

    def go_silent(self, i, peer):
        peer.chat.udp.stop()  # network gone; TCP left open and unread: the server must notice

    def offer_and_vanish(self, i, peer):
        path = self.tmp / f"f{i}.bin"
        path.write_bytes(random.Random(i).randbytes(50_000))
        peer.files.offer(self.USERS[(i + 3) % 20], path)
        self.crash(i, peer)

    def logged_in(self, action):
        def run(i):
            peer = Peer(self.server, self.USERS[i], f"127.0.5.{i + 1}", self.tmp / str(i))
            self.cleanup += [peer.chat.udp.stop, peer.channel.close]
            action(i, peer)
        return run

    def tcp_only(self, i):
        channel = client_tcp.connect(self.server.address, f"127.0.5.{i + 1}")
        self.cleanup.append(channel.close)
        client_tcp.login(channel, self.USERS[i], PW)  # never opens UDP

    def half_handshake(self, i):
        client_tcp.connect(self.server.address, f"127.0.5.{i + 1}").close()

    def tcp_garbage(self, i):
        with socket.create_connection(self.server.address) as raw:
            raw.sendall(random.Random(i).randbytes(300))

    def udp_garbage(self, i):
        r = random.Random(i)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as raw:
            for size in (5, 33, 200, 1200, 3000):
                raw.sendto(r.randbytes(size), self.server.udp_address)
            raw.sendto(b"\x03" + r.randbytes(60), self.server.udp_address)  # a DATA header

    def wrong_password(self, i):
        channel = client_tcp.connect(self.server.address, f"127.0.5.{i + 1}")
        try:
            client_tcp.login(channel, self.USERS[i], "not the password")
        except LoginRefused:
            pass
        channel.close()

    # --- the test ------------------------------------------------------------------

    def test_twenty_misbehaving_clients_never_crash_the_server(self):
        behaviours = [self.logged_in(self.polite), self.logged_in(self.crash),
                      self.logged_in(self.go_silent), self.logged_in(self.offer_and_vanish),
                      self.tcp_only, self.half_handshake, self.tcp_garbage, self.udp_garbage,
                      self.wrong_password, self.logged_in(self.polite)]
        expected = (OSError, ProtocolError, LoginRefused)  # what a client may run into in a storm

        def client(i):
            try:
                behaviours[i % len(behaviours)](i)
            except expected:
                pass

        results = in_parallel(20, client)
        self.assertEqual([r for r in results if isinstance(r, Exception)], [])

        # Everything the 20 left behind is cleaned up by the timers ...
        wait_for(lambda: self.server.tcp.sessions.online() == []
                 and self.server.tcp.client_count() == 0
                 and self.server.files.active() == 0
                 and self.server.router.presence.users() == [], 15)
        self.assertTrue(self.thread.is_alive())
        # ... and the server still works for new people.
        alice = Peer(self.server, "alice", "127.0.6.1", self.tmp / "alice")
        bob = Peer(self.server, "bob", "127.0.6.2", self.tmp / "bob")
        alice.chat.say("anyone left?")
        while (event := bob.chat.next_event(timeout=5)) is not None:  # skips the replayed history
            if event.msg and event.msg["type"] == "CHAT" and event.msg["text"] == "anyone left?":
                break
        self.assertIsNotNone(event, "bob never got alice's message")
        alice.leave()
        bob.leave()
        server_bugs = [r for r in self.errors.records if r.name.startswith(("server", "udp"))]
        self.assertEqual(server_bugs, [], "the server logged unexpected errors")


if __name__ == "__main__":
    unittest.main()
