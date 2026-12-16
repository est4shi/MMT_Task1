"""The 16 bytes at the end of every UDP packet, and whether the frames are encrypted.

Option B (step 8): only file transfers are encrypted.

    chat connection (client ↔ server)   Checksum: the first 16 bytes of SHA-256(header +
                                        frames). Frames readable. Catches damage on the way
                                        (the rdt2.0 checksum from Ch3), not tampering.
    file connection (A ↔ B, key F)      Encrypted: AES-256-GCM. Frames unreadable, and any
                                        changed bit (header included: it is the AAD) or a
                                        wrong key makes the packet fail and be dropped.

Both put exactly 16 bytes after the frames, so the packet layout is the same.
Nonce for F: direction | 01 (UDP) | 00 00 | pkt_num. The connection that
connected (A) sends with direction 0, the one that was expected (B) with 1,
so the two sides never use the same nonce, though both count from 0.
"""

import hashlib
import hmac

from common import crypto
from common.errors import ProtocolError
from transport.packet import TAG_SIZE


class Checksum:
    def seal(self, header: bytes, payload: bytes, pkt_num: int) -> bytes:
        return payload + self._tag(header, payload)

    def unseal(self, header: bytes, sealed: bytes, pkt_num: int) -> bytes:
        payload, tag = sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]
        if not hmac.compare_digest(tag, self._tag(header, payload)):
            raise ProtocolError("checksum failed (packet damaged on the way)")
        return payload

    @staticmethod
    def _tag(header: bytes, payload: bytes) -> bytes:
        return hashlib.sha256(header + payload).digest()[:TAG_SIZE]


class Encrypted:
    def __init__(self, key: bytes, out_direction: int) -> None:
        self._key = key
        self._out, self._in = out_direction, 1 - out_direction

    def seal(self, header: bytes, payload: bytes, pkt_num: int) -> bytes:
        nonce = crypto.counter_nonce(self._out, crypto.UDP, pkt_num)
        return crypto.seal(self._key, nonce, payload, header)

    def unseal(self, header: bytes, sealed: bytes, pkt_num: int) -> bytes:
        nonce = crypto.counter_nonce(self._in, crypto.UDP, pkt_num)
        return crypto.unseal(self._key, nonce, sealed, header)  # ProtocolError if not genuine


def sealer(key: bytes | None, is_client: bool) -> Checksum | Encrypted:
    """Encrypted with a key (file connections), a checksum without (chat)."""
    if key is None:
        return Checksum()
    return Encrypted(key, crypto.C2S if is_client else crypto.S2C)
