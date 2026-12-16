"""Streams: an ordered byte stream inside a connection, carried in STREAM frames.

The sender cuts the stream into chunks and labels each with its byte
offset. The receiver puts chunks back in place by offset, so packets may
arrive in any order, twice, or overlapping, and the bytes still come out
in order, each exactly once.

    sender:  b"hello world"  →  (offset 0, b"hello ")  (offset 6, b"world", FIN)
    receiver gets offset 6 first: keeps it; then offset 0: delivers b"hello world", finished

FIN marks the last chunk: the stream ends after it. Stream 0 carries
length-prefixed JSON messages and never ends; stream 1 carries a file's
bytes and ends with the file.
"""

from collections import deque


class SendStream:
    def __init__(self, stream_id: int) -> None:
        self.stream_id = stream_id
        self._unsent = bytearray()  # written by the app, never sent yet
        self._next_offset = 0       # stream offset of _unsent[0]
        self._lost: deque[tuple[int, bytes, bool]] = deque()  # sent but lost: sent again first
        self._finished = False      # the app wrote its last byte
        self._fin_sent = False      # ... and the chunk with FIN has gone out

    def write(self, data: bytes, fin: bool = False) -> None:
        if self._finished:
            raise ValueError(f"stream {self.stream_id} is already finished")
        self._unsent += data
        self._finished = fin

    def unsent(self) -> int:
        """Bytes written but never sent: what backpressure counts."""
        return len(self._unsent)

    def has_data(self) -> bool:
        return bool(self._lost or self._unsent or (self._finished and not self._fin_sent))

    def take(self, max_len: int) -> tuple[int, bytes, bool]:
        """The next chunk to send, at most max_len bytes: lost data first, then new data.
        Returns (offset, data, fin)."""
        if self._lost:
            offset, data, fin = self._lost.popleft()
            if len(data) > max_len:  # less room in this packet than before: the rest goes next
                self._lost.appendleft((offset + max_len, data[max_len:], fin))
                data, fin = data[:max_len], False
            return offset, data, fin
        data = bytes(self._unsent[:max_len])
        del self._unsent[:max_len]
        offset = self._next_offset
        self._next_offset += len(data)
        fin = self._finished and not self._unsent  # the last byte goes with this chunk
        self._fin_sent |= fin
        return offset, data, fin

    def resend(self, offset: int, data: bytes, fin: bool) -> None:
        """The packet carrying this chunk was lost: send the chunk again (in a new packet)."""
        self._lost.append((offset, data, fin))


class RecvStream:
    def __init__(self) -> None:
        self._next = 0  # offset of the first byte not delivered yet
        self._early: dict[int, bytes] = {}  # chunks that arrived before the bytes in front of them
        self._fin_at: int | None = None     # the stream's length, once the FIN chunk arrived
        self._fin_told = False

    def receive(self, offset: int, data: bytes, fin: bool = False) -> bytes:
        """Store a chunk; return the bytes that are now in order (often none)."""
        if fin:
            self._fin_at = offset + len(data)
        if offset > self._next:  # a gap in front: keep it for later
            if len(data) > len(self._early.get(offset, b"")):
                self._early[offset] = data
            return b""
        out = bytearray()
        self._append(out, offset, data)
        # The new bytes may close a gap: pull in every early chunk that now fits.
        while ready := sorted(off for off in self._early if off <= self._next):
            for off in ready:
                self._append(out, off, self._early.pop(off))
        return bytes(out)

    def take_fin(self) -> bool:
        """True once, when every byte up to FIN has been delivered."""
        if self._fin_told or self._fin_at is None or self._next < self._fin_at:
            return False
        self._fin_told = True
        return True

    def _append(self, out: bytearray, offset: int, data: bytes) -> None:
        skip = self._next - offset  # bytes of this chunk we already have (a resent copy)
        if skip < len(data):
            out += data[skip:]
            self._next = offset + len(data)
