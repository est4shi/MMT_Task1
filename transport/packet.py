"""UDP packet: the unit sent with one sendto().

     byte 0   1                9                17                     n-16       n
         +-------+----------------+----------------+----------------------+----------+
         | type  |  conn_id (8)   |  pkt_num (8)   |  frames              | 16 bytes |
         +-------+----------------+----------------+----------------------+----------+
         \_________ header: 17 bytes, readable _____/\___ 1167 max ______/\_ check _/

* The last 16 bytes are a checksum on a chat connection, and the AES-GCM tag on
  a file connection, whose frames are encrypted with the file key F
  (transport/seal.py). The header is never encrypted (the receiver needs
  conn_id to find the connection), but both cover it: the checksum includes
  it, and AES-GCM takes it as associated data, so a changed bit is caught.
* On a file connection pkt_num is also the AES-GCM nonce counter (nonce =
  direction | 01 | 00 00 | pkt_num), so it must never repeat. Lost data is
  therefore resent inside a NEW packet with a new pkt_num, never by sending
  the old packet again.
* A whole packet is at most 1200 bytes so IP never has to fragment it (Ch4).
"""

import struct
from dataclasses import dataclass
from enum import IntEnum

from common import config
from common.errors import ProtocolError

HEADER = struct.Struct("!B8sQ")  # type(1) conn_id(8) pkt_num(8) = 17 bytes
CONN_ID_SIZE = 8
TAG_SIZE = 16                    # the checksum (chat) or the AES-GCM tag (file)
OVERHEAD = HEADER.size + TAG_SIZE                     # 33 bytes
MAX_PLAINTEXT = config.MAX_PACKET_SIZE - OVERHEAD     # 1167 bytes of frames


class PacketType(IntEnum):
    HANDSHAKE = 0x01     # first packet on a new connection
    HANDSHAKE_OK = 0x02  # answer: the address is recorded (file connection: the key works)
    DATA = 0x03          # normal packet carrying frames
    CLOSE = 0x04         # last packet: carries a CLOSE frame with the reason


@dataclass(frozen=True)
class Packet:
    type: PacketType
    conn_id: bytes   # 8 bytes: login conn_id, or file transfer id T
    pkt_num: int     # 0 .. 2**64 - 1, never repeats on one connection
    sealed: bytes    # frames + the 16 closing bytes, not checked yet (encrypted on a file connection)

    @property
    def header(self) -> bytes:
        """The 17 header bytes: covered by the checksum, or AES-GCM associated data."""
        return pack_header(self.type, self.conn_id, self.pkt_num)


def pack_header(ptype: PacketType, conn_id: bytes, pkt_num: int) -> bytes:
    """Build the header first: the sender needs it to seal the packet (checksum or AAD)."""
    if len(conn_id) != CONN_ID_SIZE:
        raise ValueError(f"conn_id must be {CONN_ID_SIZE} bytes")
    return HEADER.pack(ptype, conn_id, pkt_num)


def build_packet(header: bytes, sealed: bytes) -> bytes:
    """Join header and sealed part into the bytes for sendto()."""
    if len(header) != HEADER.size or len(sealed) < TAG_SIZE:
        raise ValueError("header must be 17 bytes and sealed part at least 16")
    data = header + sealed
    if len(data) > config.MAX_PACKET_SIZE:
        raise ValueError(f"packet of {len(data)} bytes is over MAX_PACKET_SIZE")
    return data


def parse_packet(data: bytes) -> Packet:
    """Split one received datagram into header fields and the sealed part.

    This is the first stage of the receive pipeline. The later stages (known
    conn_id? pkt_num not seen before? checksum or tag right?) need connection state, so
    they live in the connection code, not here.
    """
    if len(data) < OVERHEAD:
        raise ProtocolError(f"packet of {len(data)} bytes is shorter than {OVERHEAD}")
    if len(data) > config.MAX_PACKET_SIZE:
        raise ProtocolError(f"packet of {len(data)} bytes is over {config.MAX_PACKET_SIZE}")
    code, conn_id, pkt_num = HEADER.unpack_from(data)
    try:
        ptype = PacketType(code)
    except ValueError:
        raise ProtocolError(f"unknown packet type 0x{code:02x}") from None
    return Packet(ptype, conn_id, pkt_num, data[HEADER.size:])
