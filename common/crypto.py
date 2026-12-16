"""Everything cryptographic in one small file: AES-256-GCM from `cryptography`. Rubric step 8.

What is sealed (option B, chosen by the group): only what carries a secret.

    shared.key (PSK)  REGISTER, AUTH (passwords), AUTH_OK (the session key S)
    S (per login)     FILE_GO, FILE_PEER (the file key F)
    F (per transfer)  every UDP packet of that file transfer, A <-> B

Chat, presence, PINGs and file offers stay readable.

AES-GCM encrypts and authenticates in one go: unseal() fails if a single bit
of the ciphertext, the tag, or the associated data (AAD: bytes that are sent
in the clear but protected, like a packet header) was changed, or if the key
is wrong. It must never see the same nonce twice under one key:

    PSK      12 random bytes per message, sent along (many clients share the
             PSK and can't agree on counters; random 12-byte values don't collide)
    S and F  direction (1) | channel (1) | 00 00 | counter (8)
             direction: client→server 0, server→client 1 (files: A→B 0, B→A 1)
             channel:   TCP 0, UDP 1;  counter: message number (TCP) or pkt_num (UDP)
"""

import logging
import os
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common import config
from common.errors import ProtocolError

log = logging.getLogger("crypto")

KEY_SIZE = 32    # AES-256
NONCE_SIZE = 12
TAG_SIZE = 16
TCP, UDP = 0, 1
C2S, S2C = 0, 1  # also A→B, B→A on a file connection
_COUNTER_NONCE = struct.Struct("!BB2xQ")  # direction, channel, 2 zero bytes, counter = 12 bytes


def shared_key(path: Path | None = None) -> bytes:
    """The pre-shared key from shared.key. The first program that needs it
    creates it (32 random bytes); everyone in the same folder then reads it."""
    path = Path(path or config.SHARED_KEY_FILE)
    try:
        with open(path, "xb") as f:  # "x": create, but fail if it exists, so two can't both make one
            f.write(os.urandom(KEY_SIZE))
        log.info("created %s (programs in other folders need a copy of it)", path)
    except FileExistsError:
        pass
    key = path.read_bytes()
    if len(key) != KEY_SIZE:
        raise ValueError(f"{path} must hold exactly {KEY_SIZE} bytes, not {len(key)}")
    return key


def new_key() -> bytes:
    """S or F: 32 random bytes from the operating system's secure random source."""
    return os.urandom(KEY_SIZE)


def random_nonce() -> bytes:
    return os.urandom(NONCE_SIZE)


def counter_nonce(direction: int, channel: int, counter: int) -> bytes:
    return _COUNTER_NONCE.pack(direction, channel, counter)


def seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Ciphertext + 16-byte tag."""
    return _aes(key).encrypt(nonce, plaintext, aad)


def unseal(key: bytes, nonce: bytes, sealed: bytes, aad: bytes) -> bytes:
    """The plaintext, or ProtocolError if anything was changed or the key is wrong."""
    try:
        return _aes(key).decrypt(nonce, sealed, aad)
    except InvalidTag:
        raise ProtocolError("could not decrypt: wrong key or changed bytes") from None


_cache: dict[bytes, AESGCM] = {}


def _aes(key: bytes) -> AESGCM:
    """One AESGCM object per key: setting up the key schedule for every packet
    would cost more than encrypting the packet."""
    aes = _cache.get(key)
    if aes is None:
        if len(_cache) > 1000:  # keys come and go with logins and transfers
            _cache.clear()
        aes = _cache[key] = AESGCM(key)
    return aes
