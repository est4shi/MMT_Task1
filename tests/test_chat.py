"""Step 5 end-to-end tests: a real ChatServer and real ChatClients on loopback,
TCP login then UDP chat, with and without packet loss.

Run from the project root: python -m unittest -v
"""

import logging
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from app import client_tcp
from app.accounts import AccountStore
from app.client import ChatClient
from app.server import ChatServer
from common import faults
from transport.conn import EventKind
from tests.helpers import wait_for

PW = "long-enough-pw"


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())


class ChatTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        accounts = AccountStore(Path(self._tmp.name) / "users.json")
        for name in ["alice", "bob", "carol"]:
            accounts.register(name, PW)
        self.server = ChatServer(accounts, "127.0.0.1", 0, 0)  # free TCP and UDP ports
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.clients = []

    def tearDown(self):
        for chat, channel in self.clients:
            chat.close()
            channel.close()
        self.server.stop()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def join(self, user, ip):
        """Log in over TCP, then open the UDP chat connection."""
        channel = client_tcp.connect(self.server.address, ip)
        chat = ChatClient(client_tcp.login(channel, user, PW), ip, "127.0.0.1")
        chat.connect(timeout=30)  # as long as the real client waits: tests run with 30 % loss
        self.clients.append((chat, channel))
        return chat

    def wait_msg(self, chat, match, timeout=10.0):
        """The next message from the server for which match(msg) is true."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            event = chat.next_event(timeout=max(0.0, end - time.monotonic()))
            if event is not None and event.kind is EventKind.MESSAGE and match(event.msg):
                return event.msg
        raise AssertionError("expected message did not arrive")

    def test_broadcast_and_private_end_to_end(self):
        alice = self.join("alice", "127.0.0.21")
        bob = self.join("bob", "127.0.0.22")
        self.wait_msg(alice, lambda m: m["type"] == "PRESENCE" and m["user"] == "bob")

        cid = alice.say("hello everyone")
        got = self.wait_msg(bob, lambda m: m["type"] == "CHAT")
        self.assertEqual((got["from"], got["to"], got["text"]), ("alice", "ALL", "hello everyone"))
        echo = self.wait_msg(alice, lambda m: m["type"] == "CHAT")
        self.assertEqual(echo["cid"], cid)
        self.assertIsNotNone(alice.confirm(cid))  # delivery time measured

        bob.tell("alice", "just you")
        got = self.wait_msg(alice, lambda m: m["type"] == "CHAT")
        self.assertEqual((got["from"], got["to"]), ("bob", "alice"))

        alice.tell("carol", "are you there?")  # carol has an account but is not online
        fail = self.wait_msg(alice, lambda m: m["type"] == "MSG_FAIL")
        self.assertEqual((fail["to"], fail["reason"]), ("carol", "offline"))

    def test_server_tracks_the_udp_port_and_presence(self):
        alice = self.join("alice", "127.0.0.21")
        wait_for(lambda: self.server.tcp.sessions.by_user("alice").udp_port is not None, 5)
        self.assertEqual(self.server.tcp.sessions.by_user("alice").udp_port, alice.udp.address[1])
        self.join("bob", "127.0.0.22")
        self.wait_msg(alice, lambda m: m["type"] == "PRESENCE" and m["state"] == "ONLINE")
        self.assertEqual(alice.online, ["alice", "bob"])

    def test_logout_tells_the_others(self):
        alice = self.join("alice", "127.0.0.21")
        bob = self.join("bob", "127.0.0.22")
        self.wait_msg(alice, lambda m: m["type"] == "PRESENCE")
        chat, channel = self.clients.pop()
        chat.close()
        client_tcp.logout(channel)
        notice = self.wait_msg(alice, lambda m: m["type"] == "PRESENCE")
        self.assertEqual((notice["user"], notice["state"]), ("bob", "OFFLINE"))
        self.assertEqual(alice.online, ["alice"])

    def test_late_joiner_gets_history(self):
        alice = self.join("alice", "127.0.0.21")
        for i in range(3):
            alice.say(f"m{i}")
        self.wait_msg(alice, lambda m: m.get("text") == "m2")
        carol = self.join("carol", "127.0.0.23")
        texts = [self.wait_msg(carol, lambda m: m["type"] == "CHAT")["text"] for _ in range(3)]
        self.assertEqual(texts, ["m0", "m1", "m2"])

    def test_chat_under_30_percent_loss_arrives_complete_and_in_order(self):
        with mock.patch.object(faults, "UDP_LOSS_RATE", 0.3), \
             mock.patch.object(faults, "UDP_JITTER_S", 0.01):
            alice = self.join("alice", "127.0.0.21")
            bob = self.join("bob", "127.0.0.22")
            self.wait_msg(alice, lambda m: m["type"] == "PRESENCE", timeout=20)
            for i in range(50):
                alice.say(f"n{i}")
            texts = [self.wait_msg(bob, lambda m: m["type"] == "CHAT", timeout=30)["text"]
                     for _ in range(50)]
        self.assertEqual(texts, [f"n{i}" for i in range(50)])

    def test_fault_no_echo_shows_up_as_unconfirmed(self):
        alice = self.join("alice", "127.0.0.21")
        with mock.patch.object(faults, "SERVER_NO_ECHO", True):
            alice.say("anyone?")
            time.sleep(0.5)
        self.assertEqual(alice.overdue(after=0.2), ["anyone?"])


if __name__ == "__main__":
    unittest.main()
