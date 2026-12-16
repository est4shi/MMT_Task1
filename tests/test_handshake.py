"""Step 2 tests: a real server and real clients talking over loopback TCP.

Run from the project root: python -m unittest -v
Each test starts its own server (tests/helpers.py). Fault switches and
timeouts are changed only inside a test, with mock.patch, and restored
afterwards.
"""

import logging
import socket
import time
import unittest
from unittest import mock

from app import client_tcp
from common import config, faults
from tests.helpers import ServerTestCase, wait_for


def setUpModule():
    # Without any handler, Python prints WARNING logs to the console, which
    # would clutter the test output. assertLogs still sees them.
    logging.getLogger().addHandler(logging.NullHandler())


class HandshakeTests(ServerTestCase):
    def test_client_gets_hello_ok(self):
        channel = self.connect("127.0.0.5")
        self.assertEqual(channel.sock.getsockname()[0], "127.0.0.5")  # really bound
        channel.close()

    def test_server_sees_the_clients_made_up_ip(self):
        with self.assertLogs("server.tcp", "INFO") as logs:
            self.connect("127.33.44.55").close()
            wait_for(lambda: any("disconnected" in line for line in logs.output))
        self.assertTrue(any("127.33.44.55" in line and "handshake done" in line
                            for line in logs.output))

    def test_clients_are_served_one_after_another(self):
        for i in range(3):
            self.connect(f"127.0.0.{10 + i}").close()

    def test_random_ip_is_never_the_servers(self):
        for _ in range(1000):
            ip = client_tcp.random_loopback_ip()
            self.assertTrue(ip.startswith("127.") and ip != "127.0.0.1")

    def test_wrong_version_is_refused_and_server_keeps_going(self):
        with mock.patch.object(faults, "CLIENT_WRONG_VERSION", True):
            with self.assertRaises(ConnectionError):
                self.connect()
        self.connect().close()  # the next client is still served

    def test_garbage_is_refused_and_server_keeps_going(self):
        with mock.patch.object(faults, "CLIENT_SEND_GARBAGE", True):
            with self.assertRaises(ConnectionError):
                self.connect()
        self.connect().close()

    def test_silent_client_is_dropped_after_the_login_timeout(self):
        with mock.patch.object(config, "LOGIN_TIMEOUT_S", 0.3), \
             mock.patch.object(faults, "CLIENT_SILENT", True):
            start = time.monotonic()
            with self.assertRaises(ConnectionError):
                self.connect()
        self.assertLess(time.monotonic() - start, 2.0)

    def test_slow_server_makes_the_client_time_out(self):
        with mock.patch.object(config, "REPLY_TIMEOUT_S", 0.3), \
             mock.patch.object(faults, "SERVER_HELLO_DELAY_S", 0.6):
            with self.assertRaises(TimeoutError):
                self.connect()

    def test_server_dropping_the_connection(self):
        with mock.patch.object(faults, "SERVER_DROP_AFTER_ACCEPT", True):
            with self.assertRaises(ConnectionError):
                self.connect()


class NoServerTests(unittest.TestCase):
    def test_connecting_to_a_port_with_no_server_is_refused(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()  # now nothing listens on that port
        with self.assertRaises(ConnectionRefusedError):
            client_tcp.connect(("127.0.0.1", port), "127.0.0.5")


if __name__ == "__main__":
    unittest.main()
