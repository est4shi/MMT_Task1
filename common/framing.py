"""Length-prefixed framing: how separate messages travel on a byte stream.

    +--------------------------------+------------------------------------+
    |  length (4 bytes, big-endian)  |  body (length bytes)               |
    +--------------------------------+------------------------------------+

A byte stream has no message boundaries (Ch3): one recv() may return half a
message, or several glued together. The length in front tells the receiver
where each body ends. Two byte streams use this:

  * the TCP control channel. Body = a key_id byte, then plain JSON, or the
    JSON sealed with AES-GCM for the few messages that carry a secret
    (common/channel.py);
  * stream 0 of every UDP connection. Body = JSON (the packet around it carries
    a checksum on a chat connection, and is encrypted with F on a file connection).

Framing only finds where each body starts and ends. It never looks inside.
"""

import struct

from common import config
from common.errors import ProtocolError

LENGTH = struct.Struct("!I")  # unsigned 4-byte integer, network byte order


def encode_frame(body: bytes) -> bytes:
    """Put the 4-byte length in front of body, ready for sendall()."""
    if not body:
        raise ValueError("a frame body can't be empty")
    if len(body) > config.MAX_FRAME_BODY:
        raise ValueError(f"frame body of {len(body)} bytes is over MAX_FRAME_BODY")
    return LENGTH.pack(len(body)) + body


class FrameReader:
    """Rebuilds frame bodies from a byte stream. Use one per stream.

    feed() keeps whatever bytes arrived and returns every body that is now
    complete (0, 1 or many). A ProtocolError means the stream can no longer be
    trusted: after one bad length we can't know where the next frame starts.
    """

    def __init__(self) -> None:
        self._buf = bytearray()  # bytes received but not yet returned

    def feed(self, data: bytes) -> list[bytes]:
        self._buf += data
        bodies = []
        while len(self._buf) >= LENGTH.size:
            (length,) = LENGTH.unpack_from(self._buf)
            # Check the length before waiting for the body, so a garbage value
            # can't make us wait for (or buffer) gigabytes that never come.
            if not 1 <= length <= config.MAX_FRAME_BODY:
                raise ProtocolError(f"frame length {length} is outside 1..{config.MAX_FRAME_BODY}")
            end = LENGTH.size + length
            if len(self._buf) < end:
                break  # rest of this body hasn't arrived yet
            bodies.append(bytes(self._buf[LENGTH.size:end]))
            del self._buf[:end]
        return bodies
