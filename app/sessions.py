"""Who is online: the server's table of logged-in users. Rubric step 3.

One Session per logged-in user. It is created when AUTH succeeds and
removed when the user logs out or the TCP connection ends, whatever the
reason. The table can find a session by username (private messages, file
offers) or by conn_id (every incoming UDP packet, from step 5).

Safe to share between threads (step 4): one lock guards both dicts, and no
method calls out of this file while holding it.
"""

import contextlib
import os
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from common import faults

if TYPE_CHECKING:  # only for the type hint: avoids importing the network code here
    from common.channel import TcpChannel

CONN_ID_SIZE = 8
KEY_SIZE = 32


@dataclass
class Session:
    user: str
    ip: str                       # the client's made-up 127.x.y.z, as accept() saw it
    tcp_port: int                 # the client's end of the control channel
    conn_id: bytes                # random; names this login's UDP connection
    key: bytes                    # S: random session key, used from step 8
    udp_port: int | None = None   # learned at the UDP handshake (step 5)
    since: float = field(default_factory=time.time)
    # The user's TCP control channel, so other threads can send to them (step 6).
    channel: "TcpChannel | None" = field(default=None, repr=False)
    kicked: str = ""  # why the server ended this session from outside (step 7), e.g. "timeout"

    def describe(self) -> str:
        """'alice 127.4.5.6 tcp:51234 udp:-' for the server log."""
        return f"{self.user} {self.ip} tcp:{self.tcp_port} udp:{self.udp_port or '-'}"


class SessionTable:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_user: dict[str, Session] = {}
        self._by_conn_id: dict[bytes, Session] = {}

    def add(self, user: str, ip: str, tcp_port: int,
            channel: "TcpChannel | None" = None) -> Session | None:
        """Log user in with a fresh conn_id and key. None if user is already online.

        Checking and adding happen under one lock, so two logins of the same
        user at the same moment, in two client threads, can't both succeed.
        """
        key = os.urandom(KEY_SIZE)
        gap = faults.SERVER_TABLE_RACE_GAP_S
        lock = contextlib.nullcontext() if gap else self._lock  # FAULT: a "lock" that does nothing
        with lock:
            if user in self._by_user:
                return None
            if gap:
                time.sleep(gap)  # FAULT: another thread checks during this gap, also sees "not online"
            conn_id = os.urandom(CONN_ID_SIZE)
            while conn_id in self._by_conn_id:  # 1 chance in 2^64, but never reuse one
                conn_id = os.urandom(CONN_ID_SIZE)
            session = Session(user, ip, tcp_port, conn_id, key, channel=channel)
            self._by_user[user] = session
            self._by_conn_id[conn_id] = session
        return session

    def remove(self, session: Session) -> bool:
        """Log this session out. False if it was already gone."""
        with self._lock:
            if self._by_user.get(session.user) is not session:
                return False
            del self._by_user[session.user]
            del self._by_conn_id[session.conn_id]
        return True

    def set_udp_port(self, session: Session, port: int) -> None:
        """Record the client's UDP port, learned at its UDP handshake (step 5)."""
        with self._lock:
            session.udp_port = port

    def by_user(self, user: str) -> Session | None:
        with self._lock:
            return self._by_user.get(user)

    def by_conn_id(self, conn_id: bytes) -> Session | None:
        with self._lock:
            return self._by_conn_id.get(conn_id)

    def online(self) -> list[Session]:
        """Everyone online now, sorted by name. A copy: the table may change after."""
        with self._lock:
            return sorted(self._by_user.values(), key=lambda s: s.user)
