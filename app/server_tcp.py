"""Server side of the TCP control channel. Rubric steps 2, 3 and 4.

    client                          server
      │── TCP connect ─────────────►│  accept()                          step 2
      │── HELLO {v} ───────────────►│  right message? right version?
      │◄────────────── HELLO_OK ────│  the acknowledgment
      │── REGISTER (0 or more) ────►│  create an account                 step 3
      │◄───── REGISTER_OK / _FAIL ──│
      │── AUTH {user, pw} ─────────►│  right password? not online already?
      │◄───── AUTH_OK / AUTH_FAIL ──│  AUTH_OK: the user is in the online table
      │   ... requests (step 6) ... │
      │── LOGOUT ──────────────────►│  removed from the online table

Step 4: one thread per client. The accept loop only accepts; every
connection is served by its own thread, so a slow or silent client never
holds up the others:

    accept loop (serve_forever)      one thread per connection
      accept() ── start thread ────► handle_client(): HELLO, AUTH, requests ... LOGOUT
      accept() ── start thread ────► handle_client(): ...

What the threads share sits behind locks, one lock per object, and no code
ever holds two at once (so two threads can never wait for each other
forever): the online table, the account store, and _clients here.
"""

import logging
import socket
import threading
import time

from app.accounts import AccountError, AccountStore
from app.sessions import Session, SessionTable
from common import config, crypto, faults
from common.channel import TcpChannel
from common.errors import ConnectionClosed, ProtocolError

log = logging.getLogger("server.tcp")

# What a logged-in client may send. The FILE_* requests are handled from step 6.
REQUESTS_AFTER_LOGIN = {"LOGOUT", "FILE_OFFER", "FILE_ACCEPT", "FILE_REJECT", "FILE_REPORT"}


class TcpServer:
    def __init__(self, accounts: AccountStore, host: str = config.SERVER_HOST,
                 port: int = config.SERVER_TCP_PORT, udp_port: int = config.SERVER_UDP_PORT,
                 on_login=None, on_logout=None, on_request=None, psk: bytes | None = None) -> None:
        """on_login(session) runs just before AUTH_OK is sent, on_logout(session,
        reason) when the session ends: how the UDP side (step 5) learns of both.
        on_request(session, msg) handles the FILE_* requests (step 6)."""
        self.accounts = accounts
        self.sessions = SessionTable()  # who is online right now
        self.udp_port = udp_port  # sent in AUTH_OK: where the client's UDP goes
        self.on_login = on_login
        self.on_logout = on_logout
        self.on_request = on_request
        self._psk = psk or crypto.shared_key()  # seals REGISTER, AUTH, AUTH_OK (step 8)
        # create_server = socket() + bind() + listen(). Raises OSError if the
        # port is taken (Windows error 10048), e.g. a server is already running.
        self._listener = socket.create_server((host, port))
        # accept() wakes up every ACCEPT_POLL_S to check stop(). Without this a
        # blocked accept() on Windows also ignores Ctrl+C until someone connects.
        self._listener.settimeout(config.ACCEPT_POLL_S)
        self._stop = threading.Event()
        # Every open connection and the thread serving it, so stopping can close them all.
        self._clients: dict[TcpChannel, threading.Thread] = {}
        self._clients_lock = threading.Lock()
        self.address = self._listener.getsockname()[:2]  # real port, even when asked for 0

    def serve_forever(self) -> None:
        log.info("listening on %s:%d (TCP)", *self.address)
        try:
            while not self._stop.is_set():
                try:
                    sock, addr = self._listener.accept()
                except TimeoutError:
                    continue  # nobody connected in this period; check stop() again
                self._start_client(sock, addr)
        finally:
            self._listener.close()
            self._close_all_clients()
            log.info("stopped")

    def stop(self) -> None:
        """Ask serve_forever() to close every connection and return (within ACCEPT_POLL_S)."""
        self._stop.set()

    def client_count(self) -> int:
        with self._clients_lock:
            return len(self._clients)

    def _start_client(self, sock: socket.socket, addr: tuple) -> None:
        """Give a new connection its own thread, or close it if the server is full."""
        channel = TcpChannel(sock, psk=self._psk, is_server=True)
        thread = threading.Thread(target=self._run_client, args=(channel, addr),
                                  name=f"client {addr[0]}:{addr[1]}", daemon=True)
        # Count and add in one step under the lock, so the limit is exact.
        with self._clients_lock:
            full = len(self._clients) >= config.MAX_CLIENTS
            if not full:
                self._clients[channel] = thread
        if full:
            log.warning("%s:%d refused: already %d connections", *addr, config.MAX_CLIENTS)
            channel.close()
        elif faults.SERVER_SINGLE_THREADED:
            log.warning("FAULT: serving %s:%d in the accept loop; everyone else waits", *addr)
            self._run_client(channel, addr)
        else:
            thread.start()  # returns at once; the new thread runs _run_client()

    def _run_client(self, channel: TcpChannel, addr: tuple) -> None:
        """Body of one client thread."""
        try:
            self.handle_client(channel, addr)
        except Exception:
            # A bug, not a network problem. Only this client is cut off;
            # log.exception writes the traceback into the server log.
            log.exception("%s:%d unexpected error in this client's thread", *addr)
        finally:
            with self._clients_lock:
                del self._clients[channel]

    def _close_all_clients(self) -> None:
        """On stop: close every open connection, then give their threads a moment to end."""
        with self._clients_lock:
            clients = dict(self._clients)  # a copy: the threads remove themselves meanwhile
        if clients:
            log.info("closing %d open connection(s)", len(clients))
        for channel in clients:
            channel.close()  # the thread's blocked recv() fails, so the thread ends
        end = time.monotonic() + config.STOP_WAIT_S
        for thread in clients.values():
            if thread.is_alive():
                thread.join(timeout=max(0.0, end - time.monotonic()))

    def handle_client(self, channel: TcpChannel, addr: tuple) -> None:
        """Serve one client from accept() until it leaves. Runs in that
        client's own thread. A network or protocol problem is logged and
        closes only this connection."""
        peer = f"{addr[0]}:{addr[1]}"
        log.info("%s connected (%d open)", peer, self.client_count())
        if faults.SERVER_DROP_AFTER_ACCEPT:
            log.warning("FAULT: closing %s right after accept()", peer)
            channel.close()
            return

        session = None
        reason = "connection_lost"  # why the session ended, unless LOGOUT or kick() says otherwise
        # The whole login phase (HELLO, REGISTER, AUTH) must finish in time.
        deadline = time.monotonic() + config.LOGIN_TIMEOUT_S
        try:
            self._handshake(channel, peer, deadline)
            session = self._login(channel, peer, addr, deadline)
            if session is None:
                return  # AUTH_FAIL was sent; finally closes the connection
            self._welcome(channel, peer, session)
            self._serve(channel, session)
            reason = "logout"
        except ConnectionClosed:
            log.info("%s disconnected", peer)
        except TimeoutError:
            log.warning("%s did not log in within %.0f s, closing", peer, config.LOGIN_TIMEOUT_S)
        except ProtocolError as exc:
            log.warning("%s broke the protocol (%s), closing", peer, exc)
        except OSError as exc:  # reset (10054), aborted (10053), or closed by stop()/kick() (10038)
            if self._stop.is_set():
                log.info("%s closed: the server is stopping", peer)
            elif session is not None and session.kicked:
                log.info("%s closed: %s", peer, session.kicked)
            else:
                log.warning("%s connection error (%s), closing", peer, exc)
        finally:
            channel.close()
            if session is not None:
                self._forget(session, session.kicked or reason)  # however the user left

    def kick(self, session: Session, reason: str) -> None:
        """End a session from another thread (its UDP timed out, it never sent the UDP
        handshake ...). Closing the channel wakes the session's own thread, which then
        cleans up as for any other ending. Does nothing if the channel is already closed."""
        if session.kicked or session.channel is None or session.channel.closed:
            return
        session.kicked = reason
        log.info("%s: ending the session (%s)", session.user, reason)
        session.channel.close()

    def _handshake(self, channel: TcpChannel, peer: str, deadline: float) -> None:
        hello = channel.recv(timeout=deadline - time.monotonic())
        if hello["type"] != "HELLO":
            raise ProtocolError(f"expected HELLO, got {hello['type']}")
        if hello["v"] != config.PROTOCOL_VERSION:
            raise ProtocolError(f"client speaks protocol v{hello['v']}, "
                                f"server speaks v{config.PROTOCOL_VERSION}")
        if faults.SERVER_HELLO_DELAY_S:
            log.warning("FAULT: holding HELLO_OK for %.1f s", faults.SERVER_HELLO_DELAY_S)
            time.sleep(faults.SERVER_HELLO_DELAY_S)
        channel.send({"type": "HELLO_OK"})
        log.info("%s handshake done: HELLO v%d -> HELLO_OK", peer, hello["v"])

    def _login(self, channel: TcpChannel, peer: str, addr: tuple,
               deadline: float) -> Session | None:
        """Answer REGISTER until AUTH arrives, then log the user in.
        Returns the new session, or None after sending AUTH_FAIL."""
        msg = channel.recv(timeout=deadline - time.monotonic())
        while msg["type"] == "REGISTER":
            channel.send(self._register(peer, msg["user"], msg["pw"]))
            msg = channel.recv(timeout=deadline - time.monotonic())

        if msg["type"] != "AUTH":
            self._refuse(channel, peer, "invalid_request", f"{msg['type']} before AUTH")
            return None
        user = self.accounts.verify(msg["user"], msg["pw"])
        if user is None:  # no such user, or wrong password: the same answer for both
            self._refuse(channel, peer, "bad_credentials", repr(msg["user"]))
            return None
        # Checked after the password, so only alice can learn that alice is online.
        session = self.sessions.add(user, ip=addr[0], tcp_port=addr[1], channel=channel)
        if session is None:
            self._refuse(channel, peer, "already_online", user)
            return None
        return session

    def _register(self, peer: str, user: str, pw: str) -> dict:
        """Create an account and return the reply. The connection stays open
        either way, so the client can try another name or send AUTH next."""
        try:
            name = self.accounts.register(user, pw)
        except AccountError as exc:
            log.info("%s sign-up as %r refused: %s", peer, user, exc.reason)
            return {"type": "REGISTER_FAIL", "reason": exc.reason}
        log.info("%s created account %s", peer, name)
        return {"type": "REGISTER_OK", "user": name}

    def _refuse(self, channel: TcpChannel, peer: str, reason: str, detail: str) -> None:
        log.warning("%s login refused: %s (%s)", peer, reason, detail)
        channel.send({"type": "AUTH_FAIL", "reason": reason})

    def _welcome(self, channel: TcpChannel, peer: str, session: Session) -> None:
        """Send AUTH_OK: the new conn_id and session key S, and where UDP goes."""
        if faults.SERVER_AUTH_DELAY_S:
            log.warning("FAULT: holding AUTH_OK for %.1f s", faults.SERVER_AUTH_DELAY_S)
            time.sleep(faults.SERVER_AUTH_DELAY_S)
        if self.on_login:
            self.on_login(session)  # first, so the UDP side expects conn_id before the client knows it
        channel.send({"type": "AUTH_OK", "user": session.user,
                      "conn_id": session.conn_id.hex(), "S": session.key.hex(),
                      "udp_port": self.udp_port})  # sealed with the PSK: S stays secret
        channel.use_session_key(session.key)  # FILE_GO / FILE_PEER to this user: sealed with S
        log.info("%s logged in as %s", peer, session.user)
        self._log_online()

    def _serve(self, channel: TcpChannel, session: Session) -> None:
        """Logged in: handle requests until LOGOUT. There is no time limit;
        a broken connection ends this with an exception instead."""
        if faults.SERVER_BUG_AFTER_LOGIN:
            raise RuntimeError("FAULT: a bug in the code serving this client")
        while True:
            msg = channel.recv()
            if msg["type"] not in REQUESTS_AFTER_LOGIN:
                raise ProtocolError(f"{msg['type']} is not allowed after login")
            if msg["type"] == "LOGOUT":
                log.info("%s logged out", session.user)
                return
            if self.on_request:
                self.on_request(session, msg)  # FILE_* (app/files.py)
            else:
                log.info("%s sent %s, but no one handles it", session.user, msg["type"])

    def _forget(self, session: Session, reason: str) -> None:
        if faults.SERVER_KEEP_STALE_SESSION:
            log.warning("FAULT: %s left but stays in the online table", session.user)
            return
        if self.on_logout:
            # Before removing: the UDP side hears of this logout before the
            # same user can log in again (that needs the removal first).
            self.on_logout(session, reason)
        self.sessions.remove(session)
        log.info("%s is offline", session.user)
        self._log_online()

    def _log_online(self) -> None:
        online = self.sessions.online()
        log.info("online now (%d): %s", len(online),
                 "; ".join(s.describe() for s in online) or "nobody")
