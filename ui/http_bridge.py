"""The HTTP bridge: each client program serves its own page. Rubric step 9.

    browser ──HTTP──► HttpBridge on 127.x.y.z:8080 ──► ClientApp ──TCP/UDP──► server, peers

    GET  /  /app.js  /style.css        the page (plain HTML, CSS and JavaScript)
    GET  /api/state?after=N            the poll, every 400 ms: new events, online list, transfers
    POST /api/login | /api/register    {user, pw}
    POST /api/logout
    POST /api/send                     {text} to everyone, {to, text} privately
    POST /api/files?to=bob&name=a.pdf  the file's bytes as the body: upload, then offer
    POST /api/files/N/accept | reject
    GET  /api/files/N                  download a received file

One thread per browser connection (like the server's TCP side, step 4); a
connection carries request after request (keep-alive).

Who may use the bridge? It listens only on the client's own loopback
address, so other computers can't reach it. Two checks stop other web
pages in the same browser:
  * Host must be our own address, which defeats DNS rebinding (a site whose
    name suddenly points to 127.x.y.z);
  * every POST needs the header "X-Bridge: 1". A page from another site can
    only add such a header after asking us first (a CORS preflight), and we
    never say yes, so it can't send messages or files as you (CSRF).
"""

import json
import logging
import socket
import threading
import time
import urllib.parse
from pathlib import Path

from app.client_app import ClientApp, reason_text
from app.client_files import FileError
from common import config, faults
from ui.http import HttpConnection, HttpError, Request

log = logging.getLogger("client.http")

STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC = {"/": "index.html", "/index.html": "index.html", "/app.js": "app.js",
          "/style.css": "style.css"}
# Fixed here, not from the mimetypes module: on Windows that reads the registry,
# where .js is sometimes "text/plain", and the browser would refuse to run it.
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8"}
# The page may only load its own files and talk to its own bridge; no inline
# scripts, no frames: even injected HTML could not run anything.
PAGE_HEADERS = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
MAX_JSON = 64 * 1024
IDLE_S = 30.0  # a keep-alive connection with no request for this long is closed


class HttpBridge:
    def __init__(self, app: ClientApp, address: tuple[str, int]) -> None:
        self.app = app
        self._listener = socket.create_server(address)  # OSError 10048 if the port is taken
        self._listener.settimeout(config.ACCEPT_POLL_S)
        self.address = self._listener.getsockname()[:2]
        self.url = f"http://{self.address[0]}:{self.address[1]}/"
        self._host = f"{self.address[0]}:{self.address[1]}"
        self._stop = threading.Event()
        self._open: set[socket.socket] = set()  # browser connections, closed on stop
        self._open_lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._accept_loop, name="http-accept", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
        with self._open_lock:
            for sock in list(self._open):
                sock.close()

    # --- connections ----------------------------------------------------------------

    def _accept_loop(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    sock, _ = self._listener.accept()
                except TimeoutError:
                    continue
                with self._open_lock:
                    self._open.add(sock)
                threading.Thread(target=self._serve, args=(sock,), name="http-conn",
                                 daemon=True).start()
        finally:
            self._listener.close()

    def _serve(self, sock: socket.socket) -> None:
        """One browser connection: request after request, until it closes or idles."""
        sock.settimeout(IDLE_S)
        conn = HttpConnection(sock)
        try:
            while not self._stop.is_set():
                request = conn.read_request()
                if request is None:
                    return  # the browser closed it
                try:
                    self._handle(conn, request)
                except HttpError as exc:
                    conn.send(exc.status, json.dumps({"ok": False, "text": str(exc)}).encode(),
                              "application/json", keep_alive=False)
                    return
                if not request.keep_alive:
                    return
        except HttpError as exc:  # a broken request head
            try:
                conn.send(exc.status, str(exc).encode(), keep_alive=False)
            except OSError:
                pass
        except OSError:
            pass  # timed out, reset, or closed by stop()
        except Exception:  # a bug: log it, close this connection, keep serving others
            log.exception("error serving the page")
        finally:
            with self._open_lock:
                self._open.discard(sock)
            _linger_close(sock)

    # --- requests -------------------------------------------------------------------

    def _handle(self, conn: HttpConnection, req: Request) -> None:
        if faults.BRIDGE_DELAY_S:
            time.sleep(faults.BRIDGE_DELAY_S)  # FAULT: a slow client program
        if req.headers.get("host") != self._host:
            raise HttpError(403, "wrong Host: open the page at " + self.url)
        if req.method == "GET" and req.path in STATIC:
            return self._static(conn, STATIC[req.path])
        if not req.path.startswith("/api/"):
            raise HttpError(404, f"no such page {req.path}")
        if req.method == "POST" and req.headers.get("x-bridge") != "1":
            raise HttpError(403, "POST without the X-Bridge header (another site?)")
        parts = req.path.strip("/").split("/")  # "/api/files/3/accept" → ["api", "files", "3", "accept"]
        if req.method == "GET" and parts == ["api", "state"]:
            if faults.BRIDGE_FAIL_POLLS:
                raise HttpError(500, "FAULT: the poll fails")
            return self._json(conn, self.app.state(_int(req.query.get("after", "0"))))
        if req.method == "GET" and len(parts) == 3 and parts[:2] == ["api", "files"]:
            return self._download(conn, _int(parts[2]))
        if req.method != "POST":
            raise HttpError(405, f"{req.method} {req.path} is not supported")
        if parts == ["api", "files"]:
            return self._upload(conn, req)
        body = self._json_body(conn, req)
        if parts in (["api", "login"], ["api", "register"]):
            ok, reason = self.app.login(str(body.get("user", "")), str(body.get("pw", "")),
                                        register=parts[1] == "register")
            return self._json(conn, {"ok": ok, "reason": reason, "text": reason_text(reason)})
        if parts == ["api", "logout"]:
            self.app.logout()
            return self._json(conn, {"ok": True})
        if parts == ["api", "send"]:
            text, to = str(body.get("text", "")), body.get("to")
            ok = self.app.tell(str(to), text) if to else self.app.say(text)
            return self._json(conn, {"ok": ok})
        if len(parts) == 4 and parts[:2] == ["api", "files"] and parts[3] in ("accept", "reject"):
            answer = self.app.accept if parts[3] == "accept" else self.app.reject
            return self._file_action(conn, lambda: answer(_int(parts[2])))
        raise HttpError(404, f"no such API {req.path}")

    def _static(self, conn: HttpConnection, name: str) -> None:
        path = STATIC_DIR / name
        conn.send(200, path.read_bytes(), TYPES[path.suffix], PAGE_HEADERS)

    def _upload(self, conn: HttpConnection, req: Request) -> None:
        """The body is the file itself: copied to disk piece by piece, then offered."""
        to, name = req.query.get("to", ""), req.query.get("name", "")
        if not to or not name:
            raise HttpError(400, "upload needs ?to=USER&name=FILE")
        if req.length > config.MAX_FILE_SIZE:
            raise HttpError(413, "file too big")
        path = self.app.upload_path(name)
        with open(path, "wb") as out:
            conn.copy_body(req.length, out)
        self._file_action(conn, lambda: self.app.offer(to, path))

    def _download(self, conn: HttpConnection, number: int) -> None:
        path = self.app.received_file(number)
        if path is None or not path.exists():
            raise HttpError(404, "no such received file")
        quoted = urllib.parse.quote(path.name)
        ascii_name = path.name.encode("ascii", "replace").decode().replace('"', "_")
        conn.send_file(path, "application/octet-stream", {
            "Content-Disposition": f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quoted}"})

    def _file_action(self, conn: HttpConnection, action) -> None:
        try:
            t = action()
        except FileError as exc:
            return self._json(conn, {"ok": False, "text": str(exc)})
        self._json(conn, {"ok": True, "number": t.number})

    def _json_body(self, conn: HttpConnection, req: Request) -> dict:
        raw = conn.read_body(req.length, MAX_JSON)
        try:
            body = json.loads(raw or b"{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise HttpError(400, "the body is not JSON") from None
        if not isinstance(body, dict):
            raise HttpError(400, "the body must be a JSON object")
        return body

    @staticmethod
    def _json(conn: HttpConnection, data: dict) -> None:
        conn.send(200, json.dumps(data, ensure_ascii=False).encode("utf-8"),
                  "application/json; charset=utf-8")


def _linger_close(sock: socket.socket) -> None:
    """Close without destroying our last answer. We may answer (a 403, a 413)
    before reading the body the browser is still sending, and Windows resets a
    socket closed with unread data: the reset can reach the browser before our
    answer does. So: say we're done sending, drop what still arrives (2 s at
    most), then close."""
    try:
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(0.5)
        end = time.monotonic() + 2.0
        while time.monotonic() < end and sock.recv(65536):
            pass
    except OSError:
        pass  # already closed, reset, or nothing more came in time
    sock.close()


def _int(text: str) -> int:
    try:
        return int(text)
    except ValueError:
        raise HttpError(400, f"not a number: {text[:20]!r}") from None
