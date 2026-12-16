"""A UDP sender that misbehaves on purpose: loss, duplicates, delay, corruption.

Every packet a program sends goes through FaultySocket.sendto(). The
switches are in common/faults.py and are read for each packet, so a test
can turn them on and off while connections run. With every switch at 0
this is a plain sendto().

On loopback no packet is ever lost, so without this the retransmission
code would never run outside the tests. NETWORK_SILENT_AFTER_S (step 7)
cuts this program off completely after a while, like a pulled cable.
"""

import heapq
import itertools
import logging
import random
import socket
import threading
import time

from common import faults

log = logging.getLogger("udp")


class FaultySocket:
    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._random = random.Random()
        # Delayed packets: a heap ordered by the time each one is due.
        self._delayed: list[tuple[float, int, bytes, tuple]] = []
        self._order = itertools.count()  # tie-breaker, so equal times never compare bytes
        self._cond = threading.Condition()
        self._thread: threading.Thread | None = None
        self._closed = False

    def silent(self) -> bool:
        """FAULT: the network is gone (NETWORK_SILENT_AFTER_S after the program started)."""
        return faults.network_silent()

    def sendto(self, data: bytes, addr: tuple) -> None:
        r = self._random
        if self.silent() or r.random() < faults.UDP_LOSS_RATE:
            return  # lost on the way
        if r.random() < faults.UDP_CORRUPT_RATE:
            data = self._flip_a_bit(data)
        copies = 2 if r.random() < faults.UDP_DUP_RATE else 1
        for _ in range(copies):
            delay = faults.UDP_DELAY_S + r.uniform(0, faults.UDP_JITTER_S)
            if delay > 0:
                self._send_later(time.monotonic() + delay, data, addr)
            else:
                self._send_now(data, addr)

    def close(self) -> None:
        """Stop the delay thread; packets still waiting are dropped."""
        with self._cond:
            self._closed = True
            self._cond.notify()

    def _send_now(self, data: bytes, addr: tuple) -> None:
        try:
            self._sock.sendto(data, addr)
        except OSError as exc:  # socket closed, or the OS refused: UDP promises nothing anyway
            log.debug("sendto %s:%d failed: %s", *addr, exc)

    def _flip_a_bit(self, data: bytes) -> bytes:
        damaged = bytearray(data)
        damaged[self._random.randrange(len(damaged))] ^= 1 << self._random.randrange(8)
        return bytes(damaged)

    def _send_later(self, due: float, data: bytes, addr: tuple) -> None:
        with self._cond:
            heapq.heappush(self._delayed, (due, next(self._order), data, addr))
            if self._thread is None:  # started only when the first packet is delayed
                self._thread = threading.Thread(target=self._delay_loop, name="udp-delay",
                                                daemon=True)
                self._thread.start()
            self._cond.notify()

    def _delay_loop(self) -> None:
        while True:
            with self._cond:
                while not self._closed and not self._delayed:
                    self._cond.wait()
                if self._closed:
                    return
                wait = self._delayed[0][0] - time.monotonic()
                if wait <= 0:
                    _, _, data, addr = heapq.heappop(self._delayed)
            if wait > 0:
                # Not due yet. Sleep briefly outside the lock, then look again (a sooner
                # packet may have arrived). time.sleep, because on Windows a 1 ms
                # Condition.wait() lasts 7-14 ms, which would distort the jitter.
                time.sleep(min(wait, 0.001))
                continue
            self._send_now(data, addr)  # outside the lock: I/O
