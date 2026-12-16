"""Step 9 tests: HTTP on raw TCP, and the page's API through real bridges, a
real server and two clients.

The JavaScript itself is checked by hand in a browser (see the README); here
one test makes sure it never uses innerHTML.

Run from the project root: python -m unittest -v
"""

import http.client
import io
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

from app.accounts import AccountStore
from app.client_app import ClientApp
from app.server import ChatServer
from common import faults
from tests.helpers import wait_for
from ui.http import HttpConnection, HttpError, parse_head
from ui.http_bridge import STATIC_DIR, HttpBridge

PW = "long-enough-pw"


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())


class HttpParserTests(unittest.TestCase):
    def setUp(self):
        self.browser, server_side = socket.socketpair()
        self.conn = HttpConnection(server_side)

    def tearDown(self):
        self.browser.close()
        self.conn.sock.close()

    def test_a_request_arriving_one_byte_at_a_time(self):
        raw = b"POST /api/send?x=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"
        threading.Thread(target=lambda: [self.browser.send(raw[i:i + 1]) for i in range(len(raw))]).start()
        req = self.conn.read_request()
        self.assertEqual((req.method, req.path, req.query, req.headers["host"]),
                         ("POST", "/api/send", {"x": "1"}, "h"))
        self.assertEqual(self.conn.read_body(req.length, 100), b"hello")

    def test_two_requests_on_one_connection(self):
        self.browser.sendall(b"GET /a HTTP/1.1\r\nHost: h\r\n\r\nGET /b HTTP/1.1\r\nHost: h\r\n\r\n")
        self.assertEqual(self.conn.read_request().path, "/a")
        self.assertEqual(self.conn.read_request().path, "/b")

    def test_closed_between_requests_is_the_normal_end(self):
        self.browser.close()
        self.assertIsNone(self.conn.read_request())

    def test_an_upload_is_copied_and_the_next_request_left_intact(self):
        body = random.Random(1).randbytes(200_000)
        raw = b"POST /api/files HTTP/1.1\r\nContent-Length: 200000\r\n\r\n" + body + b"GET /next HTTP/1.1\r\n\r\n"
        threading.Thread(target=self.browser.sendall, args=(raw,)).start()
        req = self.conn.read_request()
        out = io.BytesIO()
        self.conn.copy_body(req.length, out)
        self.assertEqual(out.getvalue(), body)
        self.assertEqual(self.conn.read_request().path, "/next")

    def test_bad_requests(self):
        for head, status in [("GET /", 400), ("GET / HTTP/2.0", 505),
                             ("GET / HTTP/1.1\r\nno colon here", 400),
                             ("POST / HTTP/1.1\r\nTransfer-Encoding: chunked", 411),
                             ("POST / HTTP/1.1\r\nContent-Length: lots", 400)]:
            with self.subTest(head=head), self.assertRaises(HttpError) as err:
                parse_head(head)
            self.assertEqual(err.exception.status, status)

    def test_a_huge_head_or_body_is_refused(self):
        self.browser.sendall(b"GET /" + b"x" * 20_000)
        with self.assertRaises(HttpError) as err:
            self.conn.read_request()
        self.assertEqual(err.exception.status, 431)
        with self.assertRaises(HttpError) as err:
            self.conn.read_body(1_000_000, 64 * 1024)
        self.assertEqual(err.exception.status, 413)


class Browser:
    """A stand-in for the page: the same requests app.js makes."""

    def __init__(self, bridge: HttpBridge) -> None:
        self.host, self.port = bridge.address
        self.http = http.client.HTTPConnection(self.host, self.port, timeout=10)  # keep-alive

    def call(self, method, path, body=None, headers=None, raw=False):
        all_headers = {"Host": f"{self.host}:{self.port}", "X-Bridge": "1"}
        if isinstance(body, dict):
            body = json.dumps(body)
            all_headers["Content-Type"] = "application/json"
        all_headers.update(headers or {})
        self.http.request(method, path, body=body, headers=all_headers)
        reply = self.http.getresponse()
        data = reply.read()
        if reply.getheader("Connection") == "close":
            self.http.close()
        return reply, data if raw else json.loads(data or b"{}")

    def state(self):
        return self.call("GET", "/api/state")[1]

    def all_events(self):
        return self.call("GET", "/api/state?after=0")[1]["events"]


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        accounts = AccountStore(self.tmp / "users.json")
        for name in ["alice", "bob"]:
            accounts.register(name, PW)
        self.server = ChatServer(accounts, "127.0.0.1", 0, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.apps, self.bridges, self.browsers = [], [], []
        self.alice = self.page("127.0.0.61")
        self.bob = self.page("127.0.0.62")

    def tearDown(self):
        for browser in self.browsers:
            browser.http.close()
        for bridge in self.bridges:
            bridge.stop()
        for app in self.apps:
            app.close()
        self.server.stop()
        self.thread.join(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def page(self, ip):
        app = ClientApp(self.server.address, ip, folder=self.tmp / ip)
        bridge = HttpBridge(app, (ip, 0))
        bridge.start()
        self.apps.append(app)
        self.bridges.append(bridge)
        self.browsers.append(Browser(bridge))
        return self.browsers[-1]

    def login(self, browser, user):
        reply = browser.call("POST", "/api/login", {"user": user, "pw": PW})[1]
        self.assertTrue(reply["ok"], reply)

    def test_the_page_is_served_with_its_safety_headers(self):
        reply, html = self.alice.call("GET", "/", raw=True)
        self.assertEqual(reply.status, 200)
        self.assertIn(b"<script src=\"/app.js\">", html)
        self.assertIn("default-src 'self'", reply.getheader("Content-Security-Policy"))
        reply, _ = self.alice.call("GET", "/app.js", raw=True)
        self.assertEqual(reply.getheader("Content-Type"), "text/javascript; charset=utf-8")

    def test_other_sites_are_refused(self):
        reply, data = self.alice.call("POST", "/api/send", {"text": "hi"}, headers={"X-Bridge": ""})
        self.assertEqual(reply.status, 403)   # a form or script from another site
        reply, data = self.alice.call("GET", "/api/state", headers={"Host": "evil.example:8080"})
        self.assertEqual(reply.status, 403)   # DNS rebinding: the wrong Host

    def test_login_failure_is_explained(self):
        reply = self.alice.call("POST", "/api/login", {"user": "alice", "pw": "wrong-password"})[1]
        self.assertEqual((reply["ok"], reply["reason"]), (False, "bad_credentials"))
        self.assertEqual(reply["text"], "wrong username or password")
        self.assertFalse(self.alice.state()["logged_in"])

    def test_chat_through_two_pages(self):
        self.login(self.alice, "alice")
        self.login(self.bob, "bob")
        wait_for(lambda: self.alice.state()["online"] == ["alice", "bob"], 5)
        self.alice.call("POST", "/api/send", {"text": "<script>alert(1)</script>"})
        self.alice.call("POST", "/api/send", {"to": "bob", "text": "just you"})
        wait_for(lambda: len([e for e in self.bob.all_events() if e["kind"] == "chat"]) == 2, 5)
        first, second = [e for e in self.bob.all_events() if e["kind"] == "chat"]
        self.assertEqual(first["text"], "<script>alert(1)</script>")  # raw text; the page uses textContent
        self.assertEqual((second["to"], second["text"]), ("bob", "just you"))
        wait_for(lambda: any(e["kind"] == "chat" and e["delivered_ms"] is not None
                             for e in self.alice.all_events()), 5)

    def test_sign_up_from_the_page(self):
        reply = self.alice.call("POST", "/api/register", {"user": "Carol_1", "pw": PW})[1]
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.alice.state()["user"], "carol_1")

    def test_poll_returns_only_new_events(self):
        self.login(self.alice, "alice")
        first = self.alice.call("GET", "/api/state?after=0")[1]
        later = self.alice.call("GET", f"/api/state?after={first['next']}")[1]
        self.assertEqual(later["events"], [])
        self.assertEqual(later["next"], first["next"])

    def test_upload_offer_accept_and_download(self):
        self.login(self.alice, "alice")
        self.login(self.bob, "bob")
        wait_for(lambda: len(self.alice.state()["online"]) == 2, 5)
        data = random.Random(3).randbytes(300_001)
        reply, sent = self.alice.call("POST", "/api/files?to=bob&name=r%C3%A9sum%C3%A9.pdf", data,
                                      headers={"Content-Type": "application/octet-stream"})
        self.assertTrue(sent["ok"], sent)
        wait_for(lambda: any(t["state"] == "offered" for t in self.bob.state()["transfers"]), 5)
        number = self.bob.state()["transfers"][0]["number"]
        self.assertTrue(self.bob.call("POST", f"/api/files/{number}/accept", {})[1]["ok"])
        wait_for(lambda: self.bob.state()["transfers"][0]["state"] == "done", 15)
        view = self.bob.state()["transfers"][0]
        self.assertEqual((view["name"], view["percent"], view["saved"]), ("résumé.pdf", 100, "résumé.pdf"))
        reply, body = self.bob.call("GET", f"/api/files/{number}", raw=True)
        self.assertEqual(body, data)
        self.assertIn("filename*=UTF-8''r%C3%A9sum%C3%A9.pdf", reply.getheader("Content-Disposition"))

    def test_logout_and_losing_the_server(self):
        self.login(self.alice, "alice")
        self.alice.call("POST", "/api/logout", {})
        self.assertFalse(self.alice.state()["logged_in"])
        self.login(self.alice, "alice")
        self.server.stop()
        wait_for(lambda: self.alice.state()["lost"] != "", 15)
        self.assertFalse(self.alice.state()["logged_in"])

    def test_fault_failing_polls(self):
        with mock.patch.object(faults, "BRIDGE_FAIL_POLLS", True):
            reply, _ = self.alice.call("GET", "/api/state")
        self.assertEqual(reply.status, 500)
        self.assertIn("logged_in", self.alice.state())  # works again once the fault is off


class ClientAppTests(unittest.TestCase):
    def test_no_server_is_a_reason_not_a_crash(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        app = ClientApp(("127.0.0.1", port), "127.0.0.64")
        self.assertEqual(app.login("alice", PW), (False, "no_server"))
        app.close()


class PageCodeTests(unittest.TestCase):
    def test_the_page_never_uses_innerHTML(self):
        for name in ("app.js", "index.html"):
            code = (STATIC_DIR / name).read_text(encoding="utf-8")
            self.assertNotIn("innerHTML", code.replace("never innerHTML", ""), name)


if __name__ == "__main__":
    unittest.main()
