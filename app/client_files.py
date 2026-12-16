"""Client side of file transfers. Rubric step 6.

    offer(to, path)       SHA-256 of the file, FILE_OFFER over TCP
    FILE_OFFER arrives    shown to the user, who answers accept(n) or reject(n)
    FILE_GO   (sender)    a sender thread: connection T to the receiver, file → stream 1, FIN,
                          then wait for FILE_DONE
    FILE_PEER (receiver)  a receiver thread: wait for T from the sender's address only,
                          stream 1 → name.part, check size + SHA-256, rename, FILE_DONE
    FILE_FAIL / REJECT    the transfer ends

Serialization: the metadata (name, size, SHA-256) travels in FILE_OFFER; the
bytes travel as stream 1, every chunk labelled with its offset, FIN on the
last. Chunking: the transport cuts the stream into ≤ 1152-byte chunks, one
per packet; the sender reads the file 64 KB at a time and never queues more
than 1 MB, so the file size doesn't matter. Reassembly: chunks are put back
by offset and written to name.part in order; the file gets its real name
only after the size and SHA-256 match. On a mismatch the receiver deletes
the .part file and asks again (FILE_ACCEPT), from zero, 3 attempts at most.

Each attempt has its own UDP connection (conn_id T) on the client's one UDP
socket, its own event queue and its own thread, so transfers run side by
side and never slow down chat. `notify(text)` is how news reaches the user.

Step 8: every packet of an attempt is encrypted with its file key F, which
arrives inside FILE_GO / FILE_PEER, themselves sealed with our login's S.
"""

import hashlib
import itertools
import logging
import os
import queue
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from common import config, faults
from common.channel import TcpChannel
from common.messages import Channel
from transport.conn import FILE_DATA, Event, EventKind
from transport.endpoint import UdpEndpoint

log = logging.getLogger("client.files")

# Characters Windows refuses in file names, and names it reserves for devices.
_FORBIDDEN = set('<>:"/\\|?*')
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
             *(f"LPT{i}" for i in range(1, 10))}


# What a FILE_FAIL reason means, for people.
FAIL_TEXT = {
    "offline": "the other side went offline",
    "unknown_user": "there is no such user",
    "invalid": "the server refused the offer (too big, or to yourself)",
    "corrupted": f"it arrived damaged {config.MAX_FILE_ATTEMPTS} times; giving up",
    "no_answer": "no answer",
}


def safe_name(name: str) -> str:
    """A name from another user, made safe to save on Windows: no folders, no
    forbidden characters, no device names. '..\\..\\evil.bat' → 'evil.bat'."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1]  # the last part only: no folders
    name = "".join("_" if c in _FORBIDDEN or ord(c) < 32 else c for c in name)
    name = name.strip(" .")  # Windows drops trailing dots and spaces itself
    if not name or name.split(".")[0].upper() in _RESERVED:
        name = "file_" + name
    return name[:200]


def free_path(folder: Path, name: str) -> Path:
    """folder/name, or 'name (1).ext', 'name (2).ext' ... if that already exists."""
    path = folder / name
    stem, suffix = path.stem, path.suffix
    n = 1
    while path.exists():
        path = folder / f"{stem} ({n}){suffix}"
        n += 1
    return path


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def human(size: float) -> str:
    for unit in ("B", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


@dataclass
class Transfer:
    """One file, as this client sees it. The UI reads copies (transfers())."""

    number: int          # what the user types: /accept 3
    file_id: str
    sending: bool        # True: we send it; False: we receive it
    peer: str            # the other user
    name: str
    size: int
    sha256: str
    path: Path | None    # sender: the file; receiver: where it was saved (when done)
    state: str = "offered"  # offered, waiting, connecting, sending, receiving, retrying,
                            # done, failed, rejected
    done: int = 0        # bytes sent or received in this attempt
    attempt: int = 0
    reason: str = ""
    seconds: float = 0.0  # how long the last attempt took
    conn_id: bytes | None = None             # T of the current attempt
    events: queue.Queue | None = None        # that connection's events
    key: bytes | None = field(default=None, repr=False)  # F of the current attempt: never printed

    @property
    def percent(self) -> int:
        return 100 if self.size == 0 else self.done * 100 // self.size


class FileError(Exception):
    """An offer that can't even be made (no such file, too big ...)."""


class FileManager:
    def __init__(self, user: str, channel: TcpChannel, udp: UdpEndpoint,
                 folder: Path | None = None, notify=print) -> None:
        self.user = user
        self._channel = channel  # TCP to the server; its send lock makes it safe from any thread
        self._udp = udp          # the client's one UDP socket, shared with chat
        self.folder = folder or config.DOWNLOADS_DIR / user
        self._notify = notify
        self._lock = threading.Lock()
        self._by_number: dict[int, Transfer] = {}
        self._by_id: dict[str, Transfer] = {}
        self._numbers = itertools.count(1)

    # --- what the user does (console thread) ---------------------------------------

    def offer(self, to: str, path: str | Path) -> Transfer:
        path = Path(path)
        if not path.is_file():
            raise FileError(f"no such file: {path}")
        size = path.stat().st_size
        if size > config.MAX_FILE_SIZE:
            raise FileError(f"{path.name} is {human(size)}; the limit is {human(config.MAX_FILE_SIZE)}")
        t = self._add(Transfer(0, os.urandom(8).hex(), True, to.strip().lower(), path.name,
                               size, sha256_of(path), path))
        self._tell_server({"type": "FILE_OFFER", "file_id": t.file_id, "to": t.peer,
                           "name": t.name, "size": t.size, "sha256": t.sha256}, t)
        return t

    def accept(self, number: int) -> Transfer:
        t = self._incoming(number)
        t.state = "waiting"
        self._tell_server({"type": "FILE_ACCEPT", "file_id": t.file_id, "resume_offset": 0}, t)
        return t

    def reject(self, number: int) -> Transfer:
        t = self._incoming(number)
        t.state = "rejected"
        self._tell_server({"type": "FILE_REJECT", "file_id": t.file_id, "reason": "declined"}, t)
        return t

    def server_lost(self, why: str = "lost the server") -> None:
        """The session is over (step 7: the server is gone; or the user logged out):
        every unfinished transfer fails, and receivers delete their .part files.
        There is no resume."""
        with self._lock:
            active = [t for t in self._by_number.values()
                      if t.state not in ("done", "failed", "rejected")]
        for t in active:
            self._stop(t, "failed", why)
        if active:
            self._notify(f"{len(active)} file transfer(s) stopped: {why}")

    def transfers(self) -> list[Transfer]:
        """Copies, so the UI can read them while the transfer threads update the originals."""
        with self._lock:
            return [replace(t) for t in self._by_number.values()]

    # --- what the server sends (TCP reader thread) ---------------------------------

    def handle(self, msg: dict) -> None:
        kind = msg["type"]
        if kind == "FILE_OFFER":
            self._offered(msg)
            return
        t = self._by_id.get(msg["file_id"])
        if t is None:
            return
        if kind == "FILE_GO" and t.sending:
            self._start(t, msg, tuple(msg["B_addr"]), self._send_attempt)
        elif kind == "FILE_PEER" and not t.sending:
            self._start(t, msg, tuple(msg["A_addr"]), self._receive_attempt)
        elif kind == "FILE_REJECT" and t.sending:
            t.state = "rejected"
            self._notify(f"{t.peer} declined {t.name}")
        elif kind == "FILE_FAIL":
            if msg["reason"] == "no_answer":  # two cases share the code: say which one
                text = ("nobody answered the offer in time" if t.state == "offered"
                        else "the sender could not reach you")
            else:
                text = FAIL_TEXT.get(msg["reason"], msg["reason"])
            self._stop(t, "failed", msg["reason"])
            self._notify(f"{t.name}: failed, {text}")

    def _offered(self, msg: dict) -> None:
        if msg["file_id"] in self._by_id:
            return
        t = self._add(Transfer(0, msg["file_id"], False, msg["from"], msg["name"],
                               msg["size"], msg["sha256"], None))
        # Worded for both front ends: the page has buttons, the console /accept N.
        self._notify(f"{t.peer} wants to send you {t.name} ({human(t.size)}): "
                     f"accept or reject file {t.number}")

    def _start(self, t: Transfer, msg: dict, peer: tuple, attempt) -> None:
        """FILE_GO / FILE_PEER arrived (sealed with our S): a new attempt on
        connection T, with file key F (step 8)."""
        self._stop(t, t.state)  # a new attempt replaces any old one
        with self._lock:
            t.conn_id, t.events = bytes.fromhex(msg["T"]), queue.Queue()
            t.key = bytes.fromhex(msg["F"])
            t.attempt += 1
            t.done, t.reason = 0, ""
        threading.Thread(target=attempt, args=(t, peer), daemon=True,
                         name=f"file {t.file_id[:6]} #{t.attempt}").start()

    def _stop(self, t: Transfer, state: str, reason: str = "", attempt: bytes | None = None) -> bool:
        """End the current attempt: set the state, close its connection, wake its thread.
        With `attempt` (a T): only if that is still the current attempt; False if not.

        Checking and changing happen in one step under the lock, together with
        _finish(): the TCP thread (FILE_FAIL) and an attempt's own thread (FILE_DONE)
        can act at the same moment, and TCP can overtake UDP."""
        with self._lock:
            if attempt is not None and t.conn_id != attempt:
                return False
            conn_id, events = t.conn_id, t.events
            t.state, t.conn_id = state, None
            t.reason = reason or t.reason
        if conn_id is not None:  # I/O outside the lock
            self._udp.close(conn_id)
            events.put(Event(EventKind.CLOSED, conn_id, reason=reason or "stopped"))
        return True

    def _finish(self, t: Transfer, conn_id: bytes, state: str) -> bool:
        """This attempt ended by itself: set its final state, unless _stop() got there
        first (FILE_FAIL, a new attempt, logout). False if it did."""
        with self._lock:
            if t.conn_id != conn_id:
                return False
            t.state, t.conn_id = state, None
            return True

    # --- the sender's thread ----------------------------------------------------------

    def _send_attempt(self, t: Transfer, peer: tuple) -> None:
        conn_id, events = t.conn_id, t.events
        t.state = "connecting"
        self._udp.connect(conn_id, peer, channel=Channel.PEER_STREAM, inbox=events, key=t.key)
        if not self._wait_for(events, EventKind.OPEN, config.PEER_CONNECT_TIMEOUT_S):
            if self._stop(t, "failed", "no_peer", attempt=conn_id):  # the receiver never answered
                self._tell_server({"type": "FILE_REPORT", "file_id": t.file_id, "ok": False,
                                   "reason": "no_peer"})
                self._notify(f"{t.name}: {t.peer} never answered, giving up")
            return
        t.state, started = "sending", time.monotonic()
        written = 0
        with open(t.path, "rb") as f:
            while True:
                block = f.read(config.FILE_BLOCK)
                last = written + len(block) >= t.size
                if not self._write(t, conn_id, block, last):
                    return  # stopped, or nothing moved for FILE_STALL_S
                written += len(block)
                self._progress(t, written - self._unsent(conn_id))
                if last:
                    break
        ok = self._wait_done(t, conn_id, events)
        self._udp.close(conn_id)
        t.seconds = time.monotonic() - started
        if ok is None or not self._finish(t, conn_id, "done" if ok else "retrying"):
            return  # stopped, failed, or replaced meanwhile: leave t alone
        if ok:
            t.done = t.size
            self._notify(f"sent {t.name} to {t.peer}: {self._speed(t)}")
        else:  # the receiver asks for the next attempt
            self._notify(f"{t.name}: {t.peer} found it damaged (attempt {t.attempt}); sending again")

    def _write(self, t: Transfer, conn_id: bytes, block: bytes, last: bool) -> bool:
        """Queue one block on stream 1. Waits while 1 MB is still unsent, so the file is
        read only as fast as it goes out. False if the transfer was stopped, or if
        nothing moved for FILE_STALL_S (slow is fine, stuck is not)."""
        before, moved_at = self._unsent(conn_id), time.monotonic()
        while not self._udp.write(conn_id, FILE_DATA, block, fin=last, timeout=1.0):
            if t.conn_id != conn_id:
                return False  # stopped (FILE_FAIL, logout)
            if self._udp.connection(conn_id) is None:  # idle timeout, or the receiver closed it
                self._give_up(t, conn_id, "connection lost")
                return False
            now_unsent = self._unsent(conn_id)
            if now_unsent != before:
                before, moved_at = now_unsent, time.monotonic()
            elif time.monotonic() - moved_at > config.FILE_STALL_S:
                self._give_up(t, conn_id, "stalled")
                return False
        return True

    def _wait_done(self, t: Transfer, conn_id: bytes, events: queue.Queue) -> bool | None:
        """FILE_DONE's ok, or None if it never came. The last bytes drain first (as
        long as they keep moving); then FILE_DONE has max(5 s, 4·RTO) to arrive."""
        deadline, left, moved_at = None, None, time.monotonic()
        while True:
            try:
                event = events.get(timeout=0.1)
            except queue.Empty:
                event = None
            if event is not None and event.kind is EventKind.CLOSED:
                self._give_up(t, conn_id, event.reason or "connection lost")  # no-op if we stopped it
                return None
            if event is not None and event.kind is EventKind.MESSAGE and event.msg["type"] == "FILE_DONE":
                return event.msg["ok"]
            conn, now = self._udp.connection(conn_id), time.monotonic()
            if conn is None:
                continue  # closing: its CLOSED event is on the way
            if deadline is None and conn.all_acked():
                deadline = now + max(config.FILE_DONE_MIN_WAIT_S, 4 * conn.rtt.rto)
                t.done = t.size
            elif deadline is None:
                still = (conn.unsent(FILE_DATA), conn.in_flight())
                if still != left:
                    left, moved_at = still, now
                    self._progress(t, t.size - still[0])
                elif now - moved_at > config.FILE_STALL_S:
                    self._give_up(t, conn_id, "stalled")
                    return None
            elif now > deadline:
                self._give_up(t, conn_id, "no FILE_DONE")
                return None

    # --- the receiver's thread --------------------------------------------------------

    def _receive_attempt(self, t: Transfer, peer: tuple) -> None:
        conn_id, events = t.conn_id, t.events
        t.state = "receiving"
        self.folder.mkdir(parents=True, exist_ok=True)
        part = self.folder / f"{safe_name(t.name)}.{t.file_id[:8]}.part"
        # Only the sender the server named may use T: packets from anywhere else are dropped.
        self._udp.expect(conn_id, peer=peer, channel=Channel.PEER_STREAM, inbox=events, key=t.key)
        digest = hashlib.sha256()
        damage = t.attempt <= faults.FILE_DAMAGE_ATTEMPTS
        started = None
        with open(part, "wb") as f:
            while True:
                try:
                    event = events.get(timeout=config.FILE_STALL_S)
                except queue.Empty:
                    event = Event(EventKind.CLOSED, conn_id, reason="stalled")
                if event.kind is EventKind.CLOSED:
                    break
                if event.kind is not EventKind.DATA:
                    continue
                started = started or time.monotonic()
                data = event.data
                if damage and data:  # FAULT: damage one byte, as a bad disk or RAM would
                    log.warning("FAULT: damaging a byte of %s", t.name)
                    data, damage = bytes([data[0] ^ 0xFF]) + data[1:], False
                f.write(data)
                digest.update(data)
                t.done += len(data)
                self._progress(t, t.done)
                if event.fin or t.done > t.size:
                    break
        complete = event.fin or t.done > t.size  # too many bytes counts as a damaged attempt
        if t.conn_id != conn_id or not complete:  # stopped (FILE_FAIL), closed or stalled
            part.unlink(missing_ok=True)
            if t.conn_id == conn_id:  # not stopped by us: say why it ended
                why = event.reason if event.reason in ("timeout", "stalled") else "the sender stopped"
                self._give_up(t, conn_id, why)
            return
        t.seconds = time.monotonic() - (started or time.monotonic())
        ok = t.done == t.size and digest.hexdigest() == t.sha256
        if ok:
            t.path = free_path(self.folder, safe_name(t.name))
            os.replace(part, t.path)  # only a complete, checked file gets its real name
        else:
            part.unlink(missing_ok=True)
        self._udp.send(conn_id, {"type": "FILE_DONE", "T": conn_id.hex(), "ok": ok})
        self._tell_server({"type": "FILE_REPORT", "file_id": t.file_id, "ok": ok,
                           "reason": "" if ok else "corrupted"})
        if ok:
            self._finish(t, conn_id, "done")
            t.state = "done"  # the file is saved and checked, whatever arrived meanwhile
            self._notify(f"received {t.name} from {t.peer}: {self._speed(t)}, SHA-256 OK -> {t.path}")
        elif self._finish(t, conn_id, "retrying"):  # not if a FILE_FAIL got here first
            self._notify(f"{t.name}: SHA-256 mismatch on attempt {t.attempt}, asking {t.peer} again")
            self._tell_server({"type": "FILE_ACCEPT", "file_id": t.file_id, "resume_offset": 0})
        # This attempt is over, but T stays open until the sender closes it (or 5 s),
        # so a lost FILE_DONE is still resent.
        self._wait_for(events, EventKind.CLOSED, 5.0)
        self._udp.close(conn_id)

    # --- helpers ------------------------------------------------------------------------

    def _add(self, t: Transfer) -> Transfer:
        with self._lock:
            t.number = next(self._numbers)
            self._by_number[t.number] = t
            self._by_id[t.file_id] = t
        return t

    def _incoming(self, number: int) -> Transfer:
        t = self._by_number.get(number)
        if t is None or t.sending or t.state != "offered":
            raise FileError(f"no file offer number {number} waiting for an answer")
        return t

    def _tell_server(self, msg: dict, t: Transfer | None = None) -> None:
        """Send on TCP. If the server is gone, that's not a crash: a user action
        (t given) gets a FileError to show; a background thread just carries on,
        and server_lost() stops the transfers."""
        try:
            self._channel.send(msg)
        except OSError:
            if t is not None:
                t.state = "failed"
                raise FileError("lost the server; log in again") from None

    def _give_up(self, t: Transfer, conn_id: bytes, reason: str) -> None:
        """This side ends the transfer by itself. Closing T tells the other side; the
        report tells the server, which then forgets the transfer at once."""
        if not self._stop(t, "failed", reason, attempt=conn_id):
            return  # already stopped by someone else
        self._notify(f"{t.name}: transfer failed ({reason})")
        self._tell_server({"type": "FILE_REPORT", "file_id": t.file_id, "ok": False,
                           "reason": reason})

    def _unsent(self, conn_id: bytes) -> int:
        conn = self._udp.connection(conn_id)
        return conn.unsent(FILE_DATA) if conn is not None else 0

    def _progress(self, t: Transfer, done: int) -> None:
        """Tell the user at 25 %, 50 % and 75 %."""
        before = t.percent // 25
        t.done = max(0, done)
        if 0 < t.percent // 25 > before and t.percent < 100:
            arrow = f"to {t.peer}" if t.sending else f"from {t.peer}"
            self._notify(f"{t.name} {arrow}: {t.percent // 25 * 25} %")

    @staticmethod
    def _wait_for(events: queue.Queue, kind: EventKind, timeout: float) -> bool:
        end = time.monotonic() + timeout
        while (left := end - time.monotonic()) > 0:
            try:
                event = events.get(timeout=left)
            except queue.Empty:
                return False
            if event.kind is kind:
                return True
            if event.kind is EventKind.CLOSED:
                return False
        return False

    @staticmethod
    def _speed(t: Transfer) -> str:
        rate = t.size / t.seconds if t.seconds > 0 else 0
        return f"{human(t.size)} in {t.seconds:.1f} s ({human(rate)}/s)"
