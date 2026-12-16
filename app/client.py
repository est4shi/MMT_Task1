"""The client's chat side, after login: one UDP connection to the server.

    ChatClient.connect()   UDP HANDSHAKE on conn_id from AUTH_OK, wait for HANDSHAKE_OK
    say(text)              MSG_BCAST            → returns its cid
    tell(user, text)       MSG_PRIV             → returns its cid
    next_event(timeout)    what the server sent: CHAT, PRESENCE, MSG_FAIL ... or CLOSED

It also keeps the client-side state: who is online (from the snapshot and
PRESENCE notices, by version) and which of our messages the server has not
confirmed yet, so the user sees "delivered in 3 ms" or a warning.
No printing here: the console (client.py) or, in step 9, the browser bridge
shows things.
"""

import itertools
import logging
import queue
import threading
import time

from app.client_tcp import ClientSession
from common import config, faults
from transport.conn import Event, EventKind
from transport.endpoint import UdpEndpoint

log = logging.getLogger("client.chat")


class ChatClient:
    def __init__(self, session: ClientSession, local_ip: str, server_host: str) -> None:
        self.user = session.user
        self.udp = UdpEndpoint((local_ip, 0))  # our made-up IP, any free port
        self._conn_id = session.conn_id
        self._server = (server_host, session.udp_port)
        self._cids = itertools.count(1)
        self._lock = threading.Lock()  # _pending: the console thread adds, the reader removes
        self._pending: dict[str, tuple[float, str]] = {}  # cid → (sent at, text)
        self.online: list[str] = []
        self._version = -1  # presence version we have; -1 = no snapshot yet

    def connect(self, timeout: float | None = None) -> None:
        """UDP handshake. Raises TimeoutError if the server never answers in
        PENDING_SESSION_TIMEOUT_S (the server gives up on us at the same time)."""
        timeout = timeout or config.PENDING_SESSION_TIMEOUT_S  # read now, so tests can shorten it
        self.udp.start()
        if faults.CLIENT_SKIP_UDP_HANDSHAKE:
            log.warning("FAULT: not opening the UDP connection")
        else:
            self.udp.connect(self._conn_id, self._server)
        try:
            event = self.udp.inbox.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError(f"no HANDSHAKE_OK within {timeout:.0f} s") from None
        if event.kind is not EventKind.OPEN:
            raise ConnectionError(f"UDP connection {event.kind.value}: {event.reason}")
        log.info("UDP connection %s:%d -> %s:%d open", *self.udp.address, *self._server)

    def say(self, text: str) -> str:
        return self._send({"type": "MSG_BCAST", "text": text})

    def tell(self, user: str, text: str) -> str:
        return self._send({"type": "MSG_PRIV", "to": user, "text": text})

    def ask_who(self) -> None:
        self.udp.send(self._conn_id, {"type": "SNAPSHOT_REQ"})

    def next_event(self, timeout: float | None = None) -> Event | None:
        """The next thing from the server, or None if nothing came in time.
        Stale PRESENCE notices are skipped; the online list is kept up to date."""
        while True:
            try:
                event = self.udp.inbox.get(timeout=timeout)
            except queue.Empty:
                return None
            if event.kind is EventKind.MESSAGE and not self._track(event.msg):
                continue
            return event

    def confirm(self, cid: str) -> float | None:
        """Our message came back from the server: ms since we sent it (None if not ours)."""
        with self._lock:
            entry = self._pending.pop(cid, None)
        return None if entry is None else (time.monotonic() - entry[0]) * 1000

    def overdue(self, after: float = config.CHAT_CONFIRM_S) -> list[str]:
        """Texts of our messages with no confirmation after `after` seconds (reported once)."""
        now = time.monotonic()
        with self._lock:
            late = [cid for cid, (sent, _) in self._pending.items() if now - sent > after]
            return [self._pending.pop(cid)[1] for cid in late]

    def close(self) -> None:
        self.udp.close(self._conn_id)  # CLOSE packet: the server hears it at once
        self.udp.stop()

    def _send(self, msg: dict) -> str:
        cid = str(next(self._cids))
        with self._lock:
            self._pending[cid] = (time.monotonic(), msg["text"])
        self.udp.send(self._conn_id, {**msg, "cid": cid})
        return cid

    def _track(self, msg: dict) -> bool:
        """Update the online list. False for a PRESENCE notice to skip."""
        if msg["type"] == "PRESENCE_SNAPSHOT":
            self.online, self._version = msg["users"], msg["version"]
        elif msg["type"] == "PRESENCE":
            if msg["version"] <= self._version:
                return False  # older than what we have
            if msg["version"] > self._version + 1:
                self.ask_who()  # we missed one: ask for the whole list again
            self._version = msg["version"]
            others = [u for u in self.online if u != msg["user"]]
            self.online = sorted(others + [msg["user"]]) if msg["state"] == "ONLINE" else others
        elif msg["type"] == "MSG_FAIL":
            self.confirm(msg["cid"])  # answered, though not delivered
        return True
