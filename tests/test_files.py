"""Step 6 tests: file transfer end to end. A real ChatServer, two real
clients with FileManagers, files sent directly between them over UDP.

Run from the project root: python -m unittest -v
"""

import logging
import random
import shutil
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from app import client_tcp
from app.accounts import AccountStore
from app.client import ChatClient
from app.client_files import FileManager, free_path, safe_name
from app.server import ChatServer
from common import config, faults
from common.errors import ProtocolError
from transport.conn import EventKind
from tests.helpers import wait_for

PW = "long-enough-pw"


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())


class Peer:
    """One logged-in client, as client.py runs it: chat + file manager + TCP reader thread."""

    def __init__(self, server: ChatServer, user: str, ip: str, folder: Path) -> None:
        self.channel = client_tcp.connect(server.address, ip)
        self.chat = ChatClient(client_tcp.login(self.channel, user, PW), ip, "127.0.0.1")
        self.chat.connect(timeout=10)
        self.news: list[str] = []  # what the user would see
        self.files = FileManager(user, self.channel, self.chat.udp, folder=folder,
                                 notify=self.news.append)
        threading.Thread(target=self._read_tcp, daemon=True).start()

    def _read_tcp(self):
        try:
            while True:
                self.files.handle(self.channel.recv())
        except (OSError, ProtocolError):
            pass

    def transfer(self, number):
        return next(t for t in self.files.transfers() if t.number == number)

    def wait_state(self, number, *states, timeout=30):
        wait_for(lambda: self.transfer(number).state in states, timeout)
        return self.transfer(number)

    def wait_offer(self, timeout=10):
        wait_for(lambda: any(not t.sending for t in self.files.transfers()), timeout)
        return next(t.number for t in self.files.transfers() if not t.sending)

    def leave(self):
        self.chat.close()
        try:
            client_tcp.logout(self.channel)
        except OSError:
            pass


class FileTransferTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        accounts = AccountStore(self.tmp / "users.json")
        for name in ["alice", "bob", "carol"]:
            accounts.register(name, PW)
        self.server = ChatServer(accounts, "127.0.0.1", 0, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.alice = Peer(self.server, "alice", "127.0.0.31", self.tmp / "alice")
        self.bob = Peer(self.server, "bob", "127.0.0.32", self.tmp / "bob")

    def tearDown(self):
        for peer in (self.alice, self.bob):
            peer.leave()
        self.server.stop()
        self.thread.join(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_file(self, name, size, seed=1):
        path = self.tmp / name
        path.write_bytes(random.Random(seed).randbytes(size))
        return path

    def send(self, path, accept=True):
        """alice offers path to bob; bob accepts. Returns (alice's number, bob's number)."""
        sent = self.alice.files.offer("bob", path)
        number = self.bob.wait_offer()
        if accept:
            self.bob.files.accept(number)
        return sent.number, number

    def received_files(self):
        folder = self.tmp / "bob"
        return sorted(p.name for p in folder.iterdir()) if folder.exists() else []

    def test_file_arrives_identical(self):
        path = self.make_file("report.pdf", 1_000_003)  # not a multiple of 1152
        a, b = self.send(path)
        got = self.bob.wait_state(b, "done")
        self.alice.wait_state(a, "done")
        self.assertEqual(got.path.read_bytes(), path.read_bytes())
        self.assertEqual(self.received_files(), ["report.pdf"])  # no .part left over
        self.assertEqual((got.attempt, got.percent), (1, 100))
        wait_for(lambda: self.server.files.active() == 0)  # the server forgot it

    def test_arrives_identical_through_loss_duplicates_and_reordering(self):
        # 10 % loss is harsh: CUBIC settles near 4 packets in flight, like TCP would
        # (about 1.22 / sqrt(0.1)), so 1 MB takes about 15 s.
        path = self.make_file("big.bin", 1024 * 1024, seed=2)
        with mock.patch.object(faults, "UDP_LOSS_RATE", 0.1), \
             mock.patch.object(faults, "UDP_DUP_RATE", 0.05), \
             mock.patch.object(faults, "UDP_JITTER_S", 0.005):
            a, b = self.send(path)
            got = self.bob.wait_state(b, "done", "failed", timeout=90)
        self.assertEqual(got.state, "done")
        self.assertEqual(got.path.read_bytes(), path.read_bytes())

    def test_empty_file(self):
        a, b = self.send(self.make_file("empty.txt", 0))
        got = self.bob.wait_state(b, "done")
        self.assertEqual(got.path.read_bytes(), b"")
        self.alice.wait_state(a, "done")

    def test_two_files_at_once(self):
        first, second = self.make_file("one.bin", 300_000, 3), self.make_file("two.bin", 300_000, 4)
        self.alice.files.offer("bob", first)
        self.alice.files.offer("bob", second)
        wait_for(lambda: len([t for t in self.bob.files.transfers() if not t.sending]) == 2)
        for t in self.bob.files.transfers():
            self.bob.files.accept(t.number)
        for t in self.bob.files.transfers():
            self.bob.wait_state(t.number, "done")
        self.assertEqual(self.received_files(), ["one.bin", "two.bin"])

    def test_rejected_offer(self):
        a, b = self.send(self.make_file("no.txt", 10), accept=False)
        self.bob.files.reject(b)
        self.alice.wait_state(a, "rejected")
        self.assertEqual(self.received_files(), [])

    def test_offer_to_offline_unknown_or_yourself_fails(self):
        path = self.make_file("x.txt", 10)
        for to, reason in [("carol", "offline"), ("nobody", "unknown_user"), ("alice", "invalid")]:
            with self.subTest(to=to):
                t = self.alice.files.offer(to, path)
                self.assertEqual(self.alice.wait_state(t.number, "failed").reason, reason)

    def test_damaged_once_is_sent_again_and_then_arrives(self):
        path = self.make_file("retry.bin", 200_000)
        with mock.patch.object(faults, "FILE_DAMAGE_ATTEMPTS", 1):
            a, b = self.send(path)
            got = self.bob.wait_state(b, "done")
        self.assertEqual(got.attempt, 2)
        self.assertEqual(got.path.read_bytes(), path.read_bytes())
        self.assertEqual(self.alice.wait_state(a, "done").attempt, 2)

    def test_damaged_every_time_fails_after_three_attempts(self):
        with mock.patch.object(faults, "FILE_DAMAGE_ATTEMPTS", 3):
            a, b = self.send(self.make_file("bad.bin", 50_000))
            got = self.bob.wait_state(b, "failed")
        self.assertEqual((got.reason, got.attempt), ("corrupted", config.MAX_FILE_ATTEMPTS))
        self.assertEqual(self.alice.wait_state(a, "failed").reason, "corrupted")
        self.assertEqual(self.received_files(), [])  # no damaged file, no .part

    def test_sender_leaving_mid_transfer_fails_it_for_the_receiver(self):
        with mock.patch.object(faults, "CC_FIXED_WINDOW", 1), \
             mock.patch.object(faults, "UDP_DELAY_S", 0.01):  # slow, so we catch it halfway
            a, b = self.send(self.make_file("slow.bin", 500_000))
            wait_for(lambda: self.bob.transfer(b).done > 0, 10)
            self.alice.leave()
            got = self.bob.wait_state(b, "failed")
        self.assertEqual(got.reason, "offline")
        wait_for(lambda: self.received_files() == [], 5)  # the .part file is deleted

    def test_receiver_that_never_answers_the_handshake(self):
        with mock.patch.object(faults, "SERVER_SKIP_FILE_PEER", True), \
             mock.patch.object(config, "PEER_CONNECT_TIMEOUT_S", 0.5):
            a, b = self.send(self.make_file("lost.bin", 1000))
            self.assertEqual(self.alice.wait_state(a, "failed").reason, "no_peer")
            self.assertEqual(self.bob.wait_state(b, "failed").reason, "no_answer")

    def test_chat_keeps_flowing_during_a_transfer(self):
        with mock.patch.object(faults, "CC_FIXED_WINDOW", 2), \
             mock.patch.object(faults, "UDP_DELAY_S", 0.005):
            a, b = self.send(self.make_file("long.bin", 2_000_000))
            wait_for(lambda: self.bob.transfer(b).done > 0, 10)
            self.alice.chat.say("still here")
            event = self.bob.chat.next_event(timeout=2)
            while event is not None and event.kind is EventKind.MESSAGE and event.msg["type"] != "CHAT":
                event = self.bob.chat.next_event(timeout=2)
            self.assertEqual(event.msg["text"], "still here")
            self.assertEqual(self.bob.transfer(b).state, "receiving")  # the file is still going

    def test_news_tells_the_user_what_happened(self):
        a, b = self.send(self.make_file("news.txt", 5000))
        self.bob.wait_state(b, "done")
        self.alice.wait_state(a, "done")
        self.assertTrue(any("wants to send you news.txt" in n for n in self.bob.news))
        self.assertTrue(any("SHA-256 OK" in n for n in self.bob.news))
        self.assertTrue(any(n.startswith("sent news.txt to bob") for n in self.alice.news))


class FileNameTests(unittest.TestCase):
    def test_names_from_others_are_made_safe(self):
        for given, safe in [("report.pdf", "report.pdf"),
                            ("..\\..\\Windows\\evil.bat", "evil.bat"),
                            ("../etc/passwd", "passwd"),
                            ('a<b>c:d"e|f?g*h.txt', "a_b_c_d_e_f_g_h.txt"),
                            ("CON.txt", "file_CON.txt"),
                            ("lpt1", "file_lpt1"),
                            ("trailing. ", "trailing"),
                            ("", "file_")]:
            with self.subTest(given=given):
                self.assertEqual(safe_name(given), safe)

    def test_existing_names_get_a_number(self):
        folder = Path(tempfile.mkdtemp())
        try:
            (folder / "a.txt").write_text("x")
            (folder / "a (1).txt").write_text("x")
            self.assertEqual(free_path(folder, "a.txt").name, "a (2).txt")
            self.assertEqual(free_path(folder, "b.txt").name, "b.txt")
        finally:
            shutil.rmtree(folder)


if __name__ == "__main__":
    unittest.main()
