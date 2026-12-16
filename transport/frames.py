"""Frames: what goes inside a packet, after its 17-byte header.

A packet carries one or more frames back to back. Each starts with a type
byte, so the receiver reads them one after another until the bytes run out.

    STREAM  | 0x10 or 0x11 | stream_id 4 | offset 8 | len 2 | data (len) |
            (0x11 = 0x10 + FIN bit: this frame ends the stream)
    ACK     | 0x20 | largest 8 | ack_delay 2 | n 1 | (first 8, last 8) × n |
    PING    | 0x30 |
    CLOSE   | 0x40 | reason 1 |

Stream 0 carries control messages (length-prefixed JSON, see
common/framing.py) on every connection; stream 1 carries a file's bytes on a
file connection. Chat and file bytes travel on different connections, so a
lost file packet never holds up chat (no head-of-line blocking).
"""

import struct
from dataclasses import dataclass
from enum import IntEnum

from common.errors import ProtocolError
from transport.packet import MAX_PLAINTEXT


class FrameType(IntEnum):
    STREAM = 0x10
    ACK = 0x20
    PING = 0x30
    CLOSE = 0x40


class CloseReason(IntEnum):
    LOGOUT = 0
    TIMEOUT = 1
    ERROR = 2


FIN_BIT = 0x01
STREAM_HEADER = struct.Struct("!BIQH")  # type, stream_id, offset, len = 15 bytes
ACK_HEADER = struct.Struct("!BQHB")     # type, largest, ack_delay (ms), n = 12 bytes
ACK_RANGE = struct.Struct("!QQ")        # first, last pkt_num (inclusive) = 16 bytes
CLOSE_FRAME = struct.Struct("!BB")      # type, reason = 2 bytes

# File bytes that fit in one packet next to a single STREAM header: 1167 - 15.
MAX_STREAM_DATA = MAX_PLAINTEXT - STREAM_HEADER.size


@dataclass(frozen=True)
class StreamFrame:
    stream_id: int
    offset: int       # where data starts in the stream (byte position)
    data: bytes
    fin: bool = False


@dataclass(frozen=True)
class AckFrame:
    largest: int                         # highest pkt_num received
    ack_delay_ms: int                    # how long the receiver held this ACK
    ranges: tuple[tuple[int, int], ...]  # received pkt_nums, (first, last) inclusive


@dataclass(frozen=True)
class PingFrame:
    """Keepalive: proves the connection is alive and asks for an ACK."""


@dataclass(frozen=True)
class CloseFrame:
    reason: CloseReason


Frame = StreamFrame | AckFrame | PingFrame | CloseFrame


def encode_frames(frames: list[Frame]) -> bytes:
    """Pack frames back to back: the payload that gets sealed into a packet."""
    out = bytearray()
    for frame in frames:
        out += _encode_one(frame)
    if not out:
        raise ValueError("a packet needs at least one frame")
    if len(out) > MAX_PLAINTEXT:
        raise ValueError(f"{len(out)} bytes of frames don't fit in one packet ({MAX_PLAINTEXT})")
    return bytes(out)


def _encode_one(frame: Frame) -> bytes:
    if isinstance(frame, StreamFrame):
        kind = FrameType.STREAM | (FIN_BIT if frame.fin else 0)
        return STREAM_HEADER.pack(kind, frame.stream_id, frame.offset, len(frame.data)) + frame.data
    if isinstance(frame, AckFrame):
        if not frame.ranges or any(not 0 <= a <= b <= frame.largest for a, b in frame.ranges):
            raise ValueError("ACK needs at least one range, each first <= last <= largest")
        head = ACK_HEADER.pack(FrameType.ACK, frame.largest, frame.ack_delay_ms, len(frame.ranges))
        return head + b"".join(ACK_RANGE.pack(a, b) for a, b in frame.ranges)
    if isinstance(frame, PingFrame):
        return bytes([FrameType.PING])
    if isinstance(frame, CloseFrame):
        return CLOSE_FRAME.pack(FrameType.CLOSE, frame.reason)
    raise TypeError(f"not a frame: {frame!r}")


def decode_frames(payload: bytes) -> list[Frame]:
    """Read every frame out of a checked (or decrypted) packet payload, or raise ProtocolError."""
    if not payload:
        raise ProtocolError("packet has no frames")
    frames: list[Frame] = []
    pos = 0
    while pos < len(payload):
        kind = payload[pos]
        if (kind & ~FIN_BIT) == FrameType.STREAM:
            _need(payload, pos, STREAM_HEADER.size, "STREAM header")
            _, stream_id, offset, length = STREAM_HEADER.unpack_from(payload, pos)
            start = pos + STREAM_HEADER.size
            _need(payload, start, length, "STREAM data")
            frames.append(StreamFrame(stream_id, offset, payload[start:start + length],
                                      fin=bool(kind & FIN_BIT)))
            pos = start + length
        elif kind == FrameType.ACK:
            _need(payload, pos, ACK_HEADER.size, "ACK header")
            _, largest, delay, count = ACK_HEADER.unpack_from(payload, pos)
            pos += ACK_HEADER.size
            _need(payload, pos, count * ACK_RANGE.size, "ACK ranges")
            ranges = tuple(ACK_RANGE.unpack_from(payload, pos + i * ACK_RANGE.size)
                           for i in range(count))
            if count == 0 or any(not a <= b <= largest for a, b in ranges):
                raise ProtocolError("ACK ranges are empty or out of order")
            frames.append(AckFrame(largest, delay, ranges))
            pos += count * ACK_RANGE.size
        elif kind == FrameType.PING:
            frames.append(PingFrame())
            pos += 1
        elif kind == FrameType.CLOSE:
            _need(payload, pos, CLOSE_FRAME.size, "CLOSE")
            try:
                reason = CloseReason(payload[pos + 1])
            except ValueError:
                raise ProtocolError(f"unknown CLOSE reason {payload[pos + 1]}") from None
            frames.append(CloseFrame(reason))
            pos += CLOSE_FRAME.size
        else:
            raise ProtocolError(f"unknown frame type 0x{kind:02x}")
    return frames


def _need(payload: bytes, pos: int, size: int, what: str) -> None:
    """Raise if fewer than size bytes are left from pos: the frame was cut off."""
    if pos + size > len(payload):
        raise ProtocolError(f"{what} is cut off")
