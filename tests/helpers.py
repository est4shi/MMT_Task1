"""Shared by the server tests: a real server on a free port, in a background thread.

Each test gets a fresh server with its own empty account file in a temporary
folder, so the real data/users.json is never touched, and port 0 lets the OS
pick a free port, so a server you have running on 9000 is not disturbed.
"""

import tempfile
import threading
import time
import unittest
from pathlib import Path

from app import client_tcp
from app.accounts import AccountStore
from app.server_tcp import TcpServer


def wait_for(condition, timeout=2.0):
    """Poll until condition() is true: the server works in its own thread."""
    end = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > end:
            raise AssertionError("condition not met in time")
        time.sleep(0.01)


def in_parallel(n, body):
    """Run body(0) ... body(n-1), each in its own thread, all at the same time.
    Returns their results in order; an exception is returned, not raised."""
    results = [None] * n

    def run(i):
        try:
            results[i] = body(i)
        except Exception as exc:
            results[i] = exc

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
    return results


class ServerTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.accounts = AccountStore(Path(self._tmp.name) / "users.json")
        self.server = TcpServer(self.accounts, "127.0.0.1", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.stop()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def connect(self, ip="127.0.0.5"):
        return client_tcp.connect(self.server.address, ip)
