"""One user's side of the app, behind either front end: the browser page (step 9)
or the console. It joins up the client pieces of steps 2-8.

    login(user, pw)   TCP: HELLO, (REGISTER), AUTH → the UDP chat connection → two reader threads
    say / tell / ask_who / offer / accept / reject / logout
    state(after)      everything a screen needs: the events after number `after`,
                      who is online, the file transfers, and whether we are logged in

While logged in, two threads read from the network:
    UDP: chat, presence, MSG_FAIL, delivery times → the event log
    TCP: FILE_* messages → the FileManager; if it breaks → "lost the server"

The event log is a list of dicts numbered 1, 2, 3 …, so the page, which asks
every 400 ms, only fetches what is new, and several tabs can watch at once.
A front end never touches the network itself.
"""

import logging
import shutil
import tempfile
import threading
import time
from pathlib import Path

from app import client_tcp
from app.client import ChatClient
from app.client_files import FileError, FileManager, Transfer, safe_name
from app.client_tcp import LoginRefused
from common import config
from common.errors import ProtocolError
from transport.conn import EventKind

log = logging.getLogger("client.app")

MAX_EVENTS = 2000     # the log keeps this many; older ones are dropped
MAX_PER_STATE = 200   # events in one state() answer

# What reason codes mean, for people: login refusals, other login failures,
# undelivered messages. Both front ends show these.
REASONS = {
    "bad_credentials": "wrong username or password",
    "already_online": "that user is already logged in",
    "invalid_request": "the server did not expect that message",
    "taken": "that username is taken",
    "invalid_name": (f"a username is {config.MIN_USERNAME}-{config.MAX_USERNAME} "
                     "letters, digits or _"),
    "weak_password": f"a password needs at least {config.MIN_PASSWORD} characters",
    "no_server": "no server answers at that address; is server.py running?",
    "timeout": "the server did not answer in time",
    "closed": ("the server closed the connection; if this happens at every login, "
               "is shared.key the same file as the server's?"),
    "protocol": "the server's answer broke the protocol",
    "network": "network error",
    "shared_key": "shared.key is damaged: delete it and copy the server's",
    "already_logged_in": "already logged in; log out first",
    # MSG_FAIL
    "offline": "is offline",
    "unknown_user": "has no account",
    "invalid": f"a message must be 1-{config.MAX_CHAT_TEXT} characters",
}


def reason_text(reason: str) -> str:
    return REASONS.get(reason, reason)


class ClientApp:
    def __init__(self, server: tuple[str, int], ip: str, folder: Path | None = None) -> None:
        self.server = server
        self.ip = ip                # our made-up 127.x.y.z
        self.folder = folder        # where received files go (None: downloads/<user>)
        self._lock = threading.Lock()        # guards the fields below
        self._login_lock = threading.Lock()  # one login or logout at a time (two tabs, say)
        self._events: list[dict] = []
        self._next_n = 1
        self.session = 0            # +1 per login: a page clears its chat when it changes
        self.user: str | None = None
        self.lost = ""              # why the last session ended without a logout
        self._chat: ChatClient | None = None
        self._channel = None
        self.files: FileManager | None = None
        self._stop = threading.Event()
        # Files uploaded from the page wait here while they are being sent.
        self._outbox = Path(tempfile.mkdtemp(prefix="mmt-outbox-"))

    @property
    def logged_in(self) -> bool:
        return self.user is not None

    # --- logging in and out -------------------------------------------------------

    def login(self, user: str, pw: str, register: bool = False) -> tuple[bool, str]:
        """Log in (and with register=True create the account first).
        Returns (True, "") or (False, reason code); reason_text() explains it."""
        with self._login_lock:
            if self.logged_in:
                return False, "already_logged_in"
            channel = chat = None
            # ConnectionRefusedError and TimeoutError are kinds of OSError, and
            # ConnectionRefusedError is a ConnectionError: the order below matters.
            try:
                channel = client_tcp.connect(self.server, self.ip)
                if register:
                    user = client_tcp.register(channel, user, pw)
                session = client_tcp.login(channel, user, pw)
                chat = ChatClient(session, self.ip, self.server[0])
                chat.connect()
            except LoginRefused as exc:
                reason = exc.reason
            except ConnectionRefusedError:
                reason = "no_server"
            except TimeoutError:
                reason = "timeout"
            except ConnectionError:
                reason = "closed"
            except ProtocolError:
                reason = "protocol"
            except ValueError:  # a damaged shared.key
                reason = "shared_key"
            except OSError:
                reason = "network"
            else:
                reason = ""
            if reason:
                if chat is not None:
                    chat.close()
                if channel is not None:
                    channel.close()
                return False, reason
            files = FileManager(session.user, channel, chat.udp, folder=self.folder,
                                notify=lambda text: self._log("notice", text=text))
            stop = threading.Event()
            with self._lock:
                self._channel, self._chat, self.files, self._stop = channel, chat, files, stop
                self.user, self.lost = session.user, ""
                self.session += 1
            self._log("info", text=f"logged in as {session.user} from {self.ip}")
            threading.Thread(target=self._read_udp, args=(chat, stop), daemon=True,
                             name="client-udp-reader").start()
            threading.Thread(target=self._read_tcp, args=(channel, files, stop), daemon=True,
                             name="client-tcp-reader").start()
            return True, ""

    def logout(self) -> None:
        with self._login_lock:
            with self._lock:
                if not self.logged_in:
                    return
                self._stop.set()
                chat, channel, files = self._chat, self._channel, self.files
                self.user = None
            files.server_lost("you logged out")
            chat.close()
            try:
                client_tcp.logout(channel)
            except OSError:
                pass  # the server is already gone
            self._log("info", text="logged out")

    def close(self) -> None:
        """The program ends: log out, delete uploaded copies."""
        self.logout()
        shutil.rmtree(self._outbox, ignore_errors=True)

    # --- what the user does ---------------------------------------------------------

    def say(self, text: str) -> bool:
        chat = self._current_chat()
        return chat is not None and bool(chat.say(text))

    def tell(self, to: str, text: str) -> bool:
        chat = self._current_chat()
        return chat is not None and bool(chat.tell(to, text))

    def ask_who(self) -> None:
        chat = self._current_chat()
        if chat is not None:
            chat.ask_who()

    def upload_path(self, name: str) -> Path:
        """Where to store a file uploaded from the page before offering it.
        A folder of its own keeps the original (cleaned) name, which the offer uses."""
        folder = Path(tempfile.mkdtemp(dir=self._outbox))
        return folder / safe_name(name)

    def offer(self, to: str, path: str | Path) -> Transfer:
        return self._current_files().offer(to, path)

    def accept(self, number: int) -> Transfer:
        return self._current_files().accept(number)

    def reject(self, number: int) -> Transfer:
        return self._current_files().reject(number)

    def received_file(self, number: int) -> Path | None:
        """The saved file of a finished incoming transfer, for downloading from the page."""
        files = self.files
        for t in files.transfers() if files else []:
            if t.number == number and not t.sending and t.state == "done" and t.path:
                return t.path
        return None

    # --- what a screen shows -------------------------------------------------------

    def state(self, after: int = 0) -> dict:
        with self._lock:
            events = [e for e in self._events if e["n"] > after][:MAX_PER_STATE]
            chat, files = self._chat, self.files
            user, lost, session = self.user, self.lost, self.session
        return {
            "session": session, "user": user, "ip": self.ip, "logged_in": user is not None,
            "lost": lost, "lost_text": reason_text(lost) if lost else "",
            "events": events, "next": events[-1]["n"] if events else after,
            "online": list(chat.online) if chat and user else [],
            "transfers": [transfer_view(t) for t in files.transfers()] if files else [],
        }

    # --- the reader threads -------------------------------------------------------

    def _read_udp(self, chat: ChatClient, stop: threading.Event) -> None:
        """Thread: what the server sends over UDP, into the event log."""
        while not stop.is_set():
            event = chat.next_event(timeout=1.0)
            for text in chat.overdue():
                self._log("notice", text=f"no confirmation from the server for {text!r} "
                                         f"after {config.CHAT_CONFIRM_S:.0f} s")
            if event is None:
                continue
            if event.kind is EventKind.CLOSED:
                self._lose(stop, event.reason or "closed")
                return
            msg = event.msg
            if msg["type"] == "CHAT":
                delivered = chat.confirm(msg["cid"]) if "cid" in msg else None
                self._log("chat", chat_id=msg["chat_id"], **{"from": msg["from"]}, to=msg["to"],
                          text=msg["text"], ts=msg["ts"], mine=msg["from"] == chat.user,
                          delivered_ms=None if delivered is None else round(delivered))
            elif msg["type"] == "PRESENCE":
                self._log("presence", user=msg["user"], state=msg["state"], reason=msg["reason"])
            elif msg["type"] == "MSG_FAIL":
                self._log("fail", to=msg["to"], reason=msg["reason"],
                          text=reason_text(msg["reason"]))

    def _read_tcp(self, channel, files: FileManager, stop: threading.Event) -> None:
        """Thread: the TCP control channel (FILE_* messages); notice if it breaks."""
        try:
            while True:
                files.handle(channel.recv())
        except (OSError, ProtocolError):  # ConnectionClosed is an OSError too
            self._lose(stop, "connection closed")

    def _lose(self, stop: threading.Event, reason: str) -> None:
        """Step 7: the server is gone. No reconnect: transfers stop, the user logs in again."""
        with self._lock:
            if stop.is_set():
                return  # logging out anyway, or already handled
            stop.set()
            chat, channel, files = self._chat, self._channel, self.files
            self.user, self.lost = None, reason
        files.server_lost()
        chat.close()
        channel.close()
        self._log("lost", reason=reason,
                  text=f"Lost the server ({reason}). Log in again.")

    # --- helpers --------------------------------------------------------------------

    def _log(self, kind: str, **fields) -> None:
        with self._lock:
            self._events.append({"n": self._next_n, "session": self.session, "kind": kind,
                                 "time": time.time(), **fields})
            self._next_n += 1
            del self._events[:-MAX_EVENTS]  # keep the newest only

    def _current_chat(self) -> ChatClient | None:
        with self._lock:
            return self._chat if self.user else None

    def _current_files(self) -> FileManager:
        with self._lock:
            if not self.user:
                raise FileError("not logged in")
            return self.files


def transfer_view(t: Transfer) -> dict:
    """What a screen shows of one transfer (never its key)."""
    return {"number": t.number, "name": t.name, "peer": t.peer, "sending": t.sending,
            "size": t.size, "done": t.done, "percent": t.percent, "state": t.state,
            "reason": t.reason, "attempt": t.attempt, "seconds": round(t.seconds, 1),
            "saved": t.path.name if not t.sending and t.state == "done" and t.path else ""}
