"""Server side of file transfers: offers, answers, introductions. Rubric step 6.

The server never touches file data. It checks an offer, passes it on, and
when the receiver accepts, introduces the two clients to each other:

    FILE_OFFER   A → S → B    S checks: B online, not A, size within MAX_FILE_SIZE
    FILE_ACCEPT  B → S        S makes T (8 bytes) and F (32 bytes): a new attempt
    FILE_PEER    S → B        {T, A's UDP address, F}   first, so B is ready
    FILE_GO      S → A        {T, B's UDP address, F}   then S forgets F
       ... A and B talk directly over UDP on connection T ...
    FILE_REPORT  B → S        the result, for the records (from A: B never answered)
    FILE_FAIL    S → A / B    the transfer can't go on: offline, corrupted, ...

After a failed attempt the receiver sends FILE_ACCEPT again to ask for the
next one; MAX_FILE_ATTEMPTS in all, then both get FILE_FAIL corrupted.
The UDP addresses come from the online table: each client's chat socket,
recorded at its UDP handshake (step 5). No new ports are needed.

Called from the TCP threads (A's thread for FILE_OFFER, B's for FILE_ACCEPT),
so one lock guards the transfer table. Messages are sent after the lock is
released, each on the receiving user's TCP channel (its send lock, step 4,
makes that safe from another thread).
"""

import logging
import os
import threading
import time
from dataclasses import dataclass, field

from app.accounts import AccountStore
from app.sessions import Session, SessionTable
from common import config, crypto, faults

log = logging.getLogger("server.files")

Outgoing = list[tuple[str, dict]]  # (user, message) pairs to send once the lock is released


@dataclass
class Transfer:
    file_id: str
    sender: str
    receiver: str
    attempts: int = 0  # attempts started (FILE_GO sent)
    offered_at: float = field(default_factory=time.monotonic)


def fail(file_id: str, reason: str) -> dict:
    return {"type": "FILE_FAIL", "file_id": file_id, "reason": reason}


class FileBroker:
    def __init__(self, sessions: SessionTable, accounts: AccountStore) -> None:
        self.sessions = sessions
        self.accounts = accounts
        self._lock = threading.Lock()
        self._transfers: dict[str, Transfer] = {}

    def handle(self, session: Session, msg: dict) -> None:
        """A FILE_* request from a logged-in client (called in that client's TCP thread)."""
        handler = {"FILE_OFFER": self._offer, "FILE_ACCEPT": self._accept,
                   "FILE_REJECT": self._reject, "FILE_REPORT": self._report}[msg["type"]]
        for user, out in handler(session.user, msg):
            self._send(user, out)

    def user_left(self, user: str) -> None:
        """user logged out or lost the connection: end their transfers, tell the other side."""
        with self._lock:
            gone = [t for t in self._transfers.values() if user in (t.sender, t.receiver)]
            for t in gone:
                del self._transfers[t.file_id]
        for t in gone:
            other = t.receiver if user == t.sender else t.sender
            log.info("file %s: %s left, telling %s", t.file_id, user, other)
            self._send(other, fail(t.file_id, "offline"))

    def expire(self, now: float) -> None:
        """Housekeeping (step 7): offers nobody answered within FILE_ACCEPT_TIMEOUT_S end."""
        with self._lock:
            old = [t for t in self._transfers.values()
                   if t.attempts == 0 and now - t.offered_at > config.FILE_ACCEPT_TIMEOUT_S]
            for t in old:
                del self._transfers[t.file_id]
        for t in old:
            log.info("file %s: no answer within %.0f s", t.file_id, config.FILE_ACCEPT_TIMEOUT_S)
            self._send(t.sender, fail(t.file_id, "no_answer"))
            self._send(t.receiver, fail(t.file_id, "no_answer"))

    def active(self) -> int:
        with self._lock:
            return len(self._transfers)

    # --- one method per request; each returns what to send ------------------------

    def _offer(self, sender: str, msg: dict) -> Outgoing:
        file_id, to = msg["file_id"], msg["to"].strip().lower()
        reason = self._check_offer(sender, to, msg)
        with self._lock:
            if reason is None and file_id in self._transfers:
                reason = "invalid"  # file_id already in use
            if reason is None:
                self._transfers[file_id] = Transfer(file_id, sender, to)
        if reason is not None:
            log.info("file %s: offer from %s to %s refused: %s", file_id, sender, to, reason)
            return [(sender, fail(file_id, reason))]
        log.info("file %s: %s offers %r (%d bytes) to %s", file_id, sender, msg["name"],
                 msg["size"], to)
        return [(to, {**msg, "to": to, "from": sender})]

    def _check_offer(self, sender: str, to: str, msg: dict) -> str | None:
        if (to == sender or not 0 <= msg["size"] <= config.MAX_FILE_SIZE
                or not 0 < len(msg["name"]) <= 255 or not 0 < len(msg["file_id"]) <= 64):
            return "invalid"
        if self._online(to) is None:
            return "offline" if self.accounts.exists(to) else "unknown_user"
        return None

    def _accept(self, user: str, msg: dict) -> Outgoing:
        file_id = msg["file_id"]
        with self._lock:
            t = self._transfers.get(file_id)
            if t is None or t.receiver != user:
                log.warning("file %s: %s accepted a transfer that isn't theirs", file_id, user)
                return []
            sender, receiver = self._online(t.sender), self._online(t.receiver)
            if sender is None or receiver is None:
                del self._transfers[file_id]
                return [(t.sender, fail(file_id, "offline")), (t.receiver, fail(file_id, "offline"))]
            if t.attempts >= config.MAX_FILE_ATTEMPTS:
                del self._transfers[file_id]
                log.info("file %s: %d attempts failed, giving up", file_id, t.attempts)
                return [(t.sender, fail(file_id, "corrupted")), (t.receiver, fail(file_id, "corrupted"))]
            t.attempts += 1
            attempt = t.attempts
        # New T and F for every attempt: packet numbers start again at 0, and a
        # nonce must never repeat under one key (step 8).
        conn_id, key = os.urandom(8).hex(), crypto.new_key().hex()
        log.info("file %s: attempt %d, %s -> %s on T %s", file_id, attempt, t.sender,
                 t.receiver, conn_id)  # never log F
        if faults.SERVER_MISMATCHED_FILE_KEYS:
            log.warning("FAULT: giving %s and %s different file keys", t.sender, t.receiver)
        peer = {"type": "FILE_PEER", "file_id": file_id, "T": conn_id,
                "A_addr": [sender.ip, sender.udp_port],
                "F": crypto.new_key().hex() if faults.SERVER_MISMATCHED_FILE_KEYS else key}
        go = {"type": "FILE_GO", "file_id": file_id, "T": conn_id,
              "B_addr": [receiver.ip, receiver.udp_port], "F": key}
        if faults.SERVER_SKIP_FILE_PEER:
            log.warning("FAULT: not sending FILE_PEER for %s", file_id)
            return [(t.sender, go)]
        return [(t.receiver, peer), (t.sender, go)]  # F leaves the server in these two only

    def _reject(self, user: str, msg: dict) -> Outgoing:
        with self._lock:
            t = self._transfers.get(msg["file_id"])
            if t is None or t.receiver != user:
                return []
            del self._transfers[t.file_id]
        log.info("file %s: %s rejected it (%s)", t.file_id, user, msg["reason"])
        return [(t.sender, msg)]

    def _report(self, user: str, msg: dict) -> Outgoing:
        with self._lock:
            t = self._transfers.get(msg["file_id"])
            if t is None or user not in (t.sender, t.receiver):
                return []
            # Only "corrupted" from the receiver keeps it: a FILE_ACCEPT for the next attempt follows.
            if msg["ok"] or user == t.sender or msg["reason"] != "corrupted":
                del self._transfers[t.file_id]
        if msg["ok"]:
            log.info("file %s: %s -> %s done (attempt %d)", t.file_id, t.sender, t.receiver, t.attempts)
            return []
        log.info("file %s: attempt %d failed, %s says: %s", t.file_id, t.attempts, user, msg["reason"])
        if user == t.sender and msg["reason"] == "no_peer":  # B never answered A's HANDSHAKE
            return [(t.receiver, fail(t.file_id, "no_answer"))]
        return []  # anything else: the other side sees its connection T end by itself

    # --- helpers --------------------------------------------------------------------

    def _online(self, user: str) -> Session | None:
        """The user's session, if they are logged in and their UDP chat connection is up."""
        session = self.sessions.by_user(user)
        return session if session is not None and session.udp_port else None

    def _send(self, user: str, msg: dict) -> None:
        session = self.sessions.by_user(user)
        if session is None or session.channel is None:
            return
        try:
            session.channel.send(msg)
        except OSError:
            pass  # that user's connection is breaking; their own thread cleans up
