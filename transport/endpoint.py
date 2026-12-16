"""One UDP socket and every connection that shares it.

    receive thread:  recvfrom() → parse_packet → connection by conn_id → conn.on_packet()
    tick thread:     every TICK_INTERVAL_S → conn.on_tick() for each connection (timers)
    any thread:      send(conn_id, msg) → conn.send(),  write(conn_id, stream, bytes) → conn.write()

Whatever a connection returns is sent with sendto() after its lock is
released, and its events go into a queue.Queue the app reads: `inbox`, or
the connection's own queue (each file transfer has one).
The server has one endpoint (UDP 9001) for all clients, like a QUIC
server: the conn_id in each packet's header says whose packet it is.

sendto() needs no lock of its own: one sendto() is one datagram, and the
OS never mixes two datagrams. (TCP's sendall() is different; see
common/channel.py.)

Both threads serve every connection, so neither may die: a bug while
handling one packet or one connection's timers is logged with its
traceback and that packet or tick is skipped (step 7).
"""

import logging
import queue
import socket
import threading
import time

from common import config
from common.errors import ProtocolError
from common.messages import Channel
from transport.conn import Connection, Event, EventKind
from transport.faulty_socket import FaultySocket
from transport.frames import CloseReason
from transport.packet import parse_packet

log = logging.getLogger("udp")


class UdpEndpoint:
    def __init__(self, address: tuple, inbox: queue.Queue | None = None,
                 channel: Channel = Channel.SERVER_STREAM) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(address)  # OSError 10048 if the port is taken
        self.address = self._sock.getsockname()[:2]
        self._out = FaultySocket(self._sock)
        self.inbox = inbox if inbox is not None else queue.Queue()
        self._channel = channel
        self._conns: dict[bytes, Connection] = {}
        self._lock = threading.Lock()  # guards _conns only
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        for target, role in ((self._receive_loop, "recv"), (self._tick_loop, "tick")):
            thread = threading.Thread(target=target, daemon=True,
                                      name=f"udp-{role} {self.address[0]}:{self.address[1]}")
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        if self._stop.is_set():
            return  # already stopped: safe to call twice
        self._stop.set()
        self._out.close()
        self._sock.close()  # wakes the receive thread blocked in recvfrom()
        for thread in self._threads:
            thread.join(timeout=2)

    # --- connections ------------------------------------------------------------

    def connect(self, conn_id: bytes, peer: tuple, channel: Channel | None = None,
                inbox: queue.Queue | None = None, key: bytes | None = None) -> None:
        """Open a connection to peer and send HANDSHAKE (the client role).
        Events go to `inbox` if given, else to self.inbox. With `key` (a file
        key F) every packet is encrypted."""
        conn = Connection(conn_id, is_client=True, peer=peer, channel=channel or self._channel,
                          key=key)
        self._add(conn, inbox)
        self._send_all(conn, conn.start(time.monotonic()))

    def expect(self, conn_id: bytes, peer: tuple | None = None, channel: Channel | None = None,
               inbox: queue.Queue | None = None, key: bytes | None = None) -> None:
        """Wait for a HANDSHAKE on conn_id (the server role). With `peer`, only
        from that address: a file receiver knows the sender's address from FILE_PEER."""
        conn = Connection(conn_id, is_client=False, peer=peer, channel=channel or self._channel,
                          key=key)
        self._add(conn, inbox)

    def send(self, conn_id: bytes, msg: dict) -> bool:
        """Queue msg on that connection's stream 0. False if there is no such connection."""
        conn = self._get(conn_id)
        if conn is None:
            return False
        self._send_all(conn, conn.send(msg, time.monotonic()))
        return True

    def write(self, conn_id: bytes, stream_id: int, data: bytes, fin: bool = False,
              limit: int = config.FILE_BUFFER, timeout: float | None = None) -> bool:
        """Queue bytes on a stream. Waits first while `limit` or more bytes are still
        unsent (backpressure), so a whole file never piles up in memory.
        False if the connection is gone or the wait timed out."""
        conn = self._get(conn_id)
        if conn is None or not conn.wait_room(stream_id, limit, timeout):
            return False
        self._send_all(conn, conn.write(stream_id, data, fin, time.monotonic()))
        return True

    def close(self, conn_id: bytes, reason: CloseReason = CloseReason.LOGOUT) -> None:
        """End that connection and tell the other side (CLOSE packet). No-op if unknown."""
        with self._lock:
            conn = self._conns.pop(conn_id, None)
        if conn is not None:
            self._send_all(conn, conn.close(reason, time.monotonic()))

    def connection(self, conn_id: bytes) -> Connection | None:
        return self._get(conn_id)

    def _add(self, conn: Connection, inbox: queue.Queue | None) -> None:
        conn.inbox = inbox if inbox is not None else self.inbox
        with self._lock:
            self._conns[conn.conn_id] = conn

    def _get(self, conn_id: bytes) -> Connection | None:
        with self._lock:
            return self._conns.get(conn_id)

    # --- threads ----------------------------------------------------------------

    def _receive_loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(config.UDP_RECV_SIZE)
            except ConnectionResetError:
                # Windows only: an earlier sendto() reached a port with nobody
                # listening (ICMP "port unreachable"). Not about this socket's health.
                continue
            except OSError as exc:
                if self._stop.is_set() or self._sock.fileno() == -1:
                    return  # stop() closed the socket
                log.warning("UDP socket %s:%d: %s; carrying on", *self.address, exc)
                time.sleep(0.01)  # never spin if the error repeats
                continue
            if self._out.silent():
                continue  # FAULT: the network went silent; incoming packets are lost too
            self._on_datagram(data, addr)

    def _on_datagram(self, data: bytes, addr: tuple) -> None:
        try:
            pkt = parse_packet(data)
        except ProtocolError as exc:
            log.debug("dropped %d bytes from %s:%d: %s", len(data), *addr, exc)
            return
        conn = self._get(pkt.conn_id)
        if conn is None:
            log.debug("dropped a packet for unknown conn_id %s from %s:%d",
                      pkt.conn_id.hex(), *addr)
            return
        try:
            out, events = conn.on_packet(pkt, addr, time.monotonic())
        except Exception:  # a bug: drop this packet, keep serving everyone
            log.exception("error handling a packet for %s; dropped", pkt.conn_id.hex())
            return
        self._deliver(conn, out, events)

    def _tick_loop(self) -> None:
        # time.sleep, not self._stop.wait(): measured on Windows, Event.wait(10 ms)
        # takes about 25 ms, while time.sleep uses a high-resolution timer (~10 ms).
        while not self._stop.is_set():
            time.sleep(config.TICK_INTERVAL_S)
            with self._lock:
                conns = list(self._conns.values())  # a copy: never call a connection under this lock
            now = time.monotonic()
            for conn in conns:
                try:
                    out, events = conn.on_tick(now)
                except Exception:  # a bug in one connection must not stop everyone's timers
                    log.exception("error in the timers of %s", conn.conn_id.hex())
                    continue
                self._deliver(conn, out, events)

    def _deliver(self, conn: Connection, datagrams: list[bytes], events: list[Event]) -> None:
        self._send_all(conn, datagrams)
        for event in events:
            if event.kind is EventKind.CLOSED:
                with self._lock:
                    if self._conns.get(conn.conn_id) is conn:
                        del self._conns[conn.conn_id]
            conn.inbox.put(event)

    def _send_all(self, conn: Connection, datagrams: list[bytes]) -> None:
        for datagram in datagrams:
            self._out.sendto(datagram, conn.peer)
