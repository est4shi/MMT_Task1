"""HTTP/1.1 on raw TCP: just enough for our page and its JSON API. Rubric step 9.

    request:   POST /api/send HTTP/1.1\\r\\n           request line
               Host: 127.4.5.6:8080\\r\\n                headers, one per line
               Content-Length: 21\\r\\n
               \\r\\n                                   a blank line ends the head
               {"text":"hello all"}                   body: exactly Content-Length bytes
    response:  HTTP/1.1 200 OK\\r\\n  Content-Type: …\\r\\n  Content-Length: …\\r\\n  \\r\\n  body

Like our own TCP channel (step 2), HTTP is a protocol on a byte stream: the
blank line tells where the head ends, Content-Length where the body ends,
and one connection carries request after request (keep-alive). A browser
always sends Content-Length for a fetch() body, so "chunked" bodies are
refused (411) rather than supported.
"""

import socket
import urllib.parse
from dataclasses import dataclass
from typing import BinaryIO

MAX_HEAD = 16 * 1024     # request line + headers
RECV_SIZE = 64 * 1024
REASONS = {200: "OK", 204: "No Content", 400: "Bad Request", 403: "Forbidden",
           404: "Not Found", 405: "Method Not Allowed", 411: "Length Required",
           413: "Content Too Large", 431: "Request Header Fields Too Large",
           500: "Internal Server Error", 505: "HTTP Version Not Supported"}


class HttpError(Exception):
    """A request we can't or won't serve. The connection is closed after the answer."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass
class Request:
    method: str
    path: str                 # decoded, without the query: "/api/files/3/accept"
    query: dict[str, str]     # ?to=bob&name=a.pdf → {"to": "bob", "name": "a.pdf"}
    headers: dict[str, str]   # names in lowercase
    length: int               # Content-Length: how many body bytes follow the head

    @property
    def keep_alive(self) -> bool:
        return self.headers.get("connection", "").lower() != "close"


class HttpConnection:
    """One browser connection: read requests, write responses, many per connection."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._buf = bytearray()  # bytes received but not used yet (the start of the next request)

    def read_request(self) -> Request | None:
        """The next request's head, or None if the browser closed the connection
        between requests (the normal end of keep-alive)."""
        while (end := self._buf.find(b"\r\n\r\n")) < 0:
            if len(self._buf) > MAX_HEAD:
                raise HttpError(431, "request head too large")
            data = self.sock.recv(RECV_SIZE)
            if not data:
                if self._buf:
                    raise HttpError(400, "connection closed in the middle of a request")
                return None
            self._buf += data
        if end > MAX_HEAD:
            raise HttpError(431, "request head too large")
        head = bytes(self._buf[:end]).decode("iso-8859-1")  # HTTP heads are Latin-1 by definition
        del self._buf[:end + 4]
        return parse_head(head)

    def read_body(self, length: int, limit: int) -> bytes:
        """The whole body (JSON requests): at most `limit` bytes."""
        if length > limit:
            raise HttpError(413, f"body over {limit} bytes")
        while len(self._buf) < length:
            data = self.sock.recv(RECV_SIZE)
            if not data:
                raise HttpError(400, "connection closed in the middle of a body")
            self._buf += data
        body = bytes(self._buf[:length])
        del self._buf[:length]
        return body

    def copy_body(self, length: int, out: BinaryIO) -> None:
        """Copy a body to a file piece by piece (uploads): never all of it in memory."""
        left = length
        while left:
            if not self._buf:
                data = self.sock.recv(min(RECV_SIZE, left))
                if not data:
                    raise HttpError(400, "connection closed in the middle of an upload")
                self._buf += data
            piece = bytes(self._buf[:left])
            del self._buf[:len(piece)]
            out.write(piece)
            left -= len(piece)

    def send(self, status: int, body: bytes = b"", content_type: str = "text/plain; charset=utf-8",
             headers: dict | None = None, keep_alive: bool = True) -> None:
        self.sock.sendall(response_head(status, len(body), content_type, headers, keep_alive) + body)

    def send_file(self, path, content_type: str, headers: dict | None = None) -> None:
        """A file as the body, read and sent in pieces."""
        size = path.stat().st_size
        self.sock.sendall(response_head(200, size, content_type, headers, True))
        with open(path, "rb") as f:
            while piece := f.read(RECV_SIZE):
                self.sock.sendall(piece)


def parse_head(head: str) -> Request:
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3:
        raise HttpError(400, f"bad request line {lines[0][:80]!r}")
    method, target, version = parts
    if not version.startswith("HTTP/1."):
        raise HttpError(505, f"{version[:20]} is not HTTP/1.x")
    headers = {}
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or not name.strip():
            raise HttpError(400, f"bad header line {line[:80]!r}")
        headers[name.strip().lower()] = value.strip()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        raise HttpError(411, "send Content-Length, not chunked")
    try:
        length = int(headers.get("content-length", "0"))
    except ValueError:
        raise HttpError(400, "bad Content-Length") from None
    if length < 0:
        raise HttpError(400, "bad Content-Length")
    url = urllib.parse.urlsplit(target)
    return Request(method.upper(), urllib.parse.unquote(url.path),
                   dict(urllib.parse.parse_qsl(url.query)), headers, length)


def response_head(status: int, length: int, content_type: str, headers: dict | None,
                  keep_alive: bool) -> bytes:
    lines = [f"HTTP/1.1 {status} {REASONS.get(status, 'Unknown')}",
             f"Content-Type: {content_type}", f"Content-Length: {length}",
             "Cache-Control: no-store",           # always fresh: this is live state
             "X-Content-Type-Options: nosniff",   # the browser trusts our Content-Type
             f"Connection: {'keep-alive' if keep_alive else 'close'}"]
    lines += [f"{name}: {value}" for name, value in (headers or {}).items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
