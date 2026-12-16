"""The whole server: TCP login, the UDP endpoint and the chat router, joined up.

    TcpServer (TCP 9000)          login → on_login: udp.expect(conn_id), then AUTH_OK
      one thread per client       FILE_* → on_request: files.handle(...)
                                  end   → on_logout: router.logged_out(...), files.user_left(...)
    UdpEndpoint (UDP 9001)        HANDSHAKE, chat packets → events queue
      receive thread, tick thread
    Router                        one thread: reads the events queue, sends through udp
    FileBroker                    offers and introductions; file data never passes the server
    housekeeping                  one thread, once a second: logins that never opened UDP,
                                  offers nobody answered (step 7)

The events queue is the queue.Queue between the transport and the app
from the group plan: the UDP threads and the TCP threads put events in,
the router takes them out in order.
"""

import logging
import queue
import threading
import time

from app.accounts import AccountStore
from app.files import FileBroker
from app.router import Router
from app.server_tcp import TcpServer
from app.sessions import Session
from common import config
from transport.endpoint import UdpEndpoint

log = logging.getLogger("server")


class ChatServer:
    def __init__(self, accounts: AccountStore, host: str = config.SERVER_HOST,
                 tcp_port: int = config.SERVER_TCP_PORT,
                 udp_port: int = config.SERVER_UDP_PORT) -> None:
        events: queue.Queue = queue.Queue()
        self.udp = UdpEndpoint((host, udp_port), inbox=events)
        try:
            self.tcp = TcpServer(accounts, host, tcp_port, udp_port=self.udp.address[1],
                                 on_login=self._on_login, on_logout=self._on_logout,
                                 on_request=self._on_request)
        except OSError:
            self.udp.stop()  # don't keep the UDP port if TCP can't start
            raise
        self.router = Router(accounts, self.tcp.sessions, self.udp, events, kick=self.tcp.kick)
        self.files = FileBroker(self.tcp.sessions, accounts)
        self.address = self.tcp.address
        self.udp_address = self.udp.address
        self._stopped = threading.Event()

    def serve_forever(self) -> None:
        """Run until stop() or Ctrl+C. TCP runs in this thread, the rest in their own."""
        self.udp.start()
        router = threading.Thread(target=self.router.run, name="router", daemon=True)
        router.start()
        threading.Thread(target=self._housekeeping, name="housekeeping", daemon=True).start()
        log.info("chat on %s:%d (UDP)", *self.udp_address)
        try:
            self.tcp.serve_forever()  # returns after closing every TCP connection
        finally:
            self._stopped.set()
            self.router.stop()  # after the OFFLINE events those closes just queued
            router.join(timeout=config.STOP_WAIT_S)
            self.udp.stop()

    def stop(self) -> None:
        self.tcp.stop()

    def _housekeeping(self) -> None:
        """Thread: once a second, end what waited too long. Never dies: a bug is logged."""
        while not self._stopped.wait(1.0):
            try:
                for session in self.tcp.sessions.online():
                    if session.udp_port is None and \
                            time.time() - session.since > config.PENDING_SESSION_TIMEOUT_S:
                        self.tcp.kick(session, "no UDP handshake")
                self.files.expire(time.monotonic())
            except Exception:
                log.exception("housekeeping failed; trying again in a second")

    def _on_login(self, session: Session) -> None:
        self.udp.expect(session.conn_id)

    def _on_logout(self, session: Session, reason: str) -> None:
        self.router.logged_out(session, reason)
        self.files.user_left(session.user)

    def _on_request(self, session: Session, msg: dict) -> None:
        self.files.handle(session, msg)
