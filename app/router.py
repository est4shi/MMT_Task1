"""Chat routing on the server. Rubric step 5.

One thread, the router, handles every event in the order it arrived:

    UDP handshake done     → user is ONLINE: snapshot + last 50 to them, PRESENCE to the others
    MSG_BCAST              → CHAT to everyone online (the sender's copy confirms delivery)
    MSG_PRIV               → CHAT to the receiver and the sender, or MSG_FAIL to the sender
    SNAPSHOT_REQ           → PRESENCE_SNAPSHOT to that user
    logout, TCP or UDP end → user is OFFLINE: PRESENCE to the others, close their UDP connection,
                             and end the TCP session too: TCP + UDP are one session (step 7)

Events come from the UDP endpoint's receive thread and from the TCP
threads, all through one queue.Queue. Only this thread touches the chat
room and the presence list, so they need no lock, and since only this
thread hands out chat ids, everyone sees the messages in the same order.

Sending never waits: transport.send() only queues bytes on that user's
connection, and the transport's own threads send them. One slow or lossy
client delays only its own connection, never the router or anyone else.
"""

import logging
import queue
import time

from app.accounts import AccountStore
from app.chat import ALL, ChatRoom, valid_text
from app.presence import Presence
from app.sessions import Session, SessionTable
from common import faults
from transport.conn import Event, EventKind

log = logging.getLogger("server.router")


class Router:
    def __init__(self, accounts: AccountStore, sessions: SessionTable, transport,
                 events: queue.Queue, kick=None) -> None:
        """transport: UdpEndpoint, or MockTransport in tests (send(conn_id, msg), close(conn_id)).
        kick(session, reason): ends a TCP session whose UDP side is gone (TcpServer.kick)."""
        self.accounts = accounts
        self.sessions = sessions
        self.transport = transport
        self.events = events
        self.kick = kick
        self.room = ChatRoom()
        self.presence = Presence()
        self._user_of: dict[bytes, str] = {}  # conn_id → user, for ONLINE connections

    # --- called from other threads: only put an event in the queue -----------

    def logged_out(self, session: Session, reason: str) -> None:
        """The TCP side says this session ended ("logout" or "connection_lost")."""
        self.events.put(Event(EventKind.CLOSED, session.conn_id, reason=reason))

    def stop(self) -> None:
        self.events.put(None)  # handled after every event already queued

    # --- the router thread ----------------------------------------------------

    def run(self) -> None:
        while (event := self.events.get()) is not None:
            try:
                self.handle(event)
            except Exception:  # a bug: log it, keep routing for everyone else
                log.exception("error while handling %s", event.kind.value)

    def handle(self, event: Event) -> None:
        if faults.ROUTER_DELAY_S:
            time.sleep(faults.ROUTER_DELAY_S)  # FAULT: a slow router
        if event.kind is EventKind.OPEN:
            self._join(event.conn_id, event.addr)
        elif event.kind is EventKind.MESSAGE:
            self._on_message(event.conn_id, event.msg)
        elif event.kind is EventKind.CLOSED:
            self._leave(event.conn_id, event.reason)

    def _join(self, conn_id: bytes, addr: tuple) -> None:
        session = self.sessions.by_conn_id(conn_id)
        if session is None:  # logged out before the UDP handshake finished
            self.transport.close(conn_id)
            return
        self.sessions.set_udp_port(session, addr[1])
        self._user_of[conn_id] = session.user
        notice = self.presence.join(session.user, conn_id)
        # Same stream, so the order holds: the list first, then history, then live chat.
        self.transport.send(conn_id, self.presence.snapshot())
        for chat in self.room.history():
            self.transport.send(conn_id, chat)
        self._send_to_all(notice, skip=session.user)
        log.info("%s is ONLINE (udp %s:%d); chat: %s", session.user, *addr,
                 ", ".join(self.presence.users()))

    def _leave(self, conn_id: bytes, reason: str) -> None:
        self.transport.close(conn_id)  # tells the client, if the connection is still open
        session = self.sessions.by_conn_id(conn_id)
        if session is not None and self.kick is not None and reason != "logout":
            # UDP timed out or failed while TCP may still be open: end that too.
            # (A polite UDP CLOSE comes with a TCP LOGOUT anyway; and when the event
            # came from the TCP side its channel is already closed, so kick does nothing.)
            self.kick(session, reason or "connection_lost")
        user = self._user_of.pop(conn_id, None)
        if user is None:
            return  # never got ONLINE, or already handled
        notice = self.presence.leave(user, conn_id, reason or "connection_lost")
        if notice is not None:
            self._send_to_all(notice)
            log.info("%s is OFFLINE (%s)", user, notice["reason"])

    def _on_message(self, conn_id: bytes, msg: dict) -> None:
        sender = self._user_of.get(conn_id)
        if sender is None:
            return  # not ONLINE (yet, or any more)
        kind = msg["type"]
        if kind == "MSG_BCAST":
            if not valid_text(msg["text"]):
                return self._fail(conn_id, msg, ALL, "invalid")
            pairs = self.room.broadcast(sender, msg["cid"], msg["text"], self.presence.users())
            log.info("#%d %s -> ALL", pairs[0][1]["chat_id"], sender)
            self._deliver(pairs, sender)
        elif kind == "MSG_PRIV":
            to = msg["to"].strip().lower()
            if not valid_text(msg["text"]):
                return self._fail(conn_id, msg, to, "invalid")
            if self.presence.conn_of(to) is None:
                reason = "offline" if self.accounts.exists(to) else "unknown_user"
                return self._fail(conn_id, msg, to, reason)
            pairs = self.room.private(sender, to, msg["cid"], msg["text"])
            log.info("#%d %s -> %s (private)", pairs[0][1]["chat_id"], sender, to)
            self._deliver(pairs, sender)
        elif kind == "SNAPSHOT_REQ":
            self.transport.send(conn_id, self.presence.snapshot())
        else:
            log.warning("%s sent %s, which only the server sends; ignored", sender, kind)

    def _deliver(self, pairs: list[tuple[str, dict]], sender: str) -> None:
        for user, chat in pairs:
            if user == sender and faults.SERVER_NO_ECHO:
                log.warning("FAULT: not sending %s the copy of #%d", sender, chat["chat_id"])
                continue
            conn_id = self.presence.conn_of(user)
            if conn_id is not None:
                self.transport.send(conn_id, chat)

    def _send_to_all(self, msg: dict, skip: str | None = None) -> None:
        for user in self.presence.users():
            if user != skip:
                self.transport.send(self.presence.conn_of(user), msg)

    def _fail(self, conn_id: bytes, msg: dict, to: str, reason: str) -> None:
        log.info("%s's message to %s not delivered: %s", self._user_of[conn_id], to, reason)
        self.transport.send(conn_id, {"type": "MSG_FAIL", "cid": msg["cid"], "to": to,
                                      "reason": reason})
