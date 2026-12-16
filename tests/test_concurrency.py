"""Step 4 tests: many clients at the same time, each served by its own thread.

Run from the project root: python -m unittest -v
"""

import logging
import socket
import threading
import time
import unittest
from unittest import mock

from app import client_tcp
from app.client_tcp import ClientSession, LoginRefused
from app.sessions import SessionTable
from common import config, faults
from common.channel import TcpChannel
from tests.helpers import ServerTestCase, in_parallel, wait_for

PW = "alice-password"


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())  # see test_handshake.py


class ConcurrentClientTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        self.accounts.register("alice", PW)

    def test_twenty_users_online_at_the_same_time(self):
        names = [f"user{i:02d}" for i in range(20)]
        for name in names:
            self.accounts.register(name, PW)
        channels = in_parallel(20, lambda i: self.connect(f"127.0.1.{i + 1}"))
        sessions = in_parallel(20, lambda i: client_tcp.login(channels[i], names[i], PW))
        self.assertEqual([s.user for s in sessions], names)  # an exception would show here

        online = self.server.sessions.online()
        self.assertEqual([s.user for s in online], names)
        self.assertEqual({s.ip for s in online}, {f"127.0.1.{i + 1}" for i in range(20)})
        self.assertEqual(self.server.client_count(), 20)

        in_parallel(20, lambda i: client_tcp.logout(channels[i]))
        wait_for(lambda: self.server.sessions.online() == [] and self.server.client_count() == 0)

    def test_a_silent_client_does_not_hold_up_the_others(self):
        silent = socket.create_connection(self.server.address)  # never says HELLO
        start = time.monotonic()
        channel = self.connect()
        client_tcp.login(channel, "alice", PW)
        self.assertLess(time.monotonic() - start, 1.0)  # not 10 s (the silent one's login timer)
        client_tcp.logout(channel)
        silent.close()

    def test_ten_logins_of_the_same_user_at_once_let_exactly_one_in(self):
        channels = in_parallel(10, lambda i: self.connect(f"127.0.2.{i + 1}"))
        results = in_parallel(10, lambda i: client_tcp.login(channels[i], "alice", PW))
        self.assertEqual(sum(isinstance(r, ClientSession) for r in results), 1)
        self.assertEqual([r.reason for r in results if isinstance(r, LoginRefused)],
                         ["already_online"] * 9)
        for channel in channels:
            channel.close()

    def test_stop_closes_every_connection(self):
        channels = [self.connect(f"127.0.3.{i + 1}") for i in range(3)]
        client_tcp.login(channels[0], "alice", PW)
        self.server.stop()
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive())
        for channel in channels:
            with self.assertRaises(ConnectionError):  # a clean close, not a hang
                channel.recv(timeout=2)
            channel.close()
        self.assertEqual(self.server.sessions.online(), [])
        self.assertEqual(self.server.client_count(), 0)

    def test_connection_limit(self):
        with mock.patch.object(config, "MAX_CLIENTS", 2):
            first, second = self.connect("127.0.0.11"), self.connect("127.0.0.12")
            with self.assertRaises(ConnectionError):
                self.connect("127.0.0.13")  # the third is closed at once
            first.close()
            wait_for(lambda: self.server.client_count() == 1)
            self.connect("127.0.0.14").close()  # room again
            second.close()

    # --- fault switches -------------------------------------------------------

    def test_fault_single_threaded_makes_the_next_client_wait(self):
        with mock.patch.object(faults, "SERVER_SINGLE_THREADED", True), \
             mock.patch.object(config, "REPLY_TIMEOUT_S", 0.5):
            alice = self.connect("127.0.0.11")
            client_tcp.login(alice, "alice", PW)
            with self.assertRaises(TimeoutError):
                self.connect("127.0.0.12")  # no HELLO_OK while alice is being served
            client_tcp.logout(alice)

    def test_fault_bug_in_one_client_thread_leaves_the_others_alone(self):
        self.accounts.register("bob", PW)
        with mock.patch.object(faults, "SERVER_BUG_AFTER_LOGIN", True), \
             self.assertLogs("server.tcp", "ERROR") as logs:
            alice = self.connect("127.0.0.11")
            client_tcp.login(alice, "alice", PW)  # AUTH_OK arrives, then the thread hits the bug
            with self.assertRaises(ConnectionError):
                alice.recv(timeout=2)
            alice.close()
            wait_for(lambda: self.server.sessions.online() == [])
        self.assertIs(logs.records[0].exc_info[0], RuntimeError)  # the traceback is in the log
        bob = self.connect("127.0.0.12")
        client_tcp.login(bob, "bob", PW)  # the server is still fine
        client_tcp.logout(bob)


class SessionTableRaceTests(unittest.TestCase):
    def test_fault_table_without_lock_lets_a_user_in_twice(self):
        table = SessionTable()
        with mock.patch.object(faults, "SERVER_TABLE_RACE_GAP_S", 0.05):
            results = in_parallel(10, lambda i: table.add("alice", f"127.0.0.{i + 2}", 50000))
        self.assertGreater(sum(r is not None for r in results), 1)  # the race the lock prevents


class ChannelTests(unittest.TestCase):
    def test_threads_sending_at_once_never_mix_their_frames(self):
        a, b = socket.socketpair()
        sender, receiver = TcpChannel(a), TcpChannel(b)
        big = "x" * 30_000  # several send() calls per frame

        def send_many(i):
            for j in range(50):
                sender.send({"type": "FILE_REJECT", "file_id": f"{i}-{j}", "reason": big})

        threads = [threading.Thread(target=send_many, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        received = [receiver.recv(timeout=5) for _ in range(8 * 50)]
        for thread in threads:
            thread.join()
        self.assertEqual(len({m["file_id"] for m in received}), 400)
        self.assertTrue(all(m["reason"] == big for m in received))
        sender.close()
        receiver.close()


if __name__ == "__main__":
    unittest.main()
