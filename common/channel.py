"""One TCP control connection: send and receive whole JSON messages.

Stacks the step 1 pieces on a real socket:

    send:  dict ─ messages.encode ─► JSON ─ seal if secret ─► body ─ encode_frame ─► sendall()
    recv:  recv() ─► FrameReader.feed ─► body ─ unseal ─► JSON ─ messages.decode ─► dict

Step 8 (option B): only the messages that carry a secret are sealed. The
first byte of every body says how:

    key_id 0  plain     | 0 | JSON |
    key_id 1  PSK       | 1 | nonce 12 (random)  | AES-GCM(JSON) + tag 16 |   REGISTER, AUTH, AUTH_OK
    key_id 2  S         | 2 | nonce 12 (counter) | AES-GCM(JSON) + tag 16 |   FILE_GO, FILE_PEER
                         \_______ AAD ________/

The receiver checks both ways: a secret-carrying message that arrives plain,
or with the wrong key, is a protocol error, and so is a plain message that
arrives sealed. Messages sealed with S carry a counter in their nonce; it
must be exactly the next one, which catches replayed, deleted or reordered
messages.

Threads (step 4): recv() belongs to one thread, the one serving this
connection. send() and close() may be called from any thread.
"""

import socket
import threading
import time
from collections import deque

from common import crypto, faults, messages
from common.errors import ConnectionClosed, ProtocolError
from common.framing import FrameReader, encode_frame
from common.messages import Channel

RECV_SIZE = 4096  # bytes asked for per recv(); any size works, framing rebuilds messages

PLAIN, PSK, SESSION = 0, 1, 2  # key_id, the first byte of a frame body
SEALED_WITH = {"REGISTER": PSK, "AUTH": PSK, "AUTH_OK": PSK,   # passwords, S
               "FILE_GO": SESSION, "FILE_PEER": SESSION}       # F
HEADER_SIZE = 1 + crypto.NONCE_SIZE  # key_id + nonce: the AAD of a sealed body


class TcpChannel:
    def __init__(self, sock: socket.socket, psk: bytes | None = None,
                 is_server: bool = False) -> None:
        self.sock = sock
        self._reader = FrameReader()
        self._ready: deque[bytes] = deque()  # complete bodies not returned yet
        # sendall() may write a big frame in several pieces. Without the lock,
        # two threads sending at once could mix their pieces and break the framing.
        # Sealing with S happens under it too: counters must go out in order.
        self._send_lock = threading.Lock()
        self._psk = psk
        self._session: bytes | None = None  # S, from AUTH_OK on
        self._out_dir, self._in_dir = (crypto.S2C, crypto.C2S) if is_server else (crypto.C2S, crypto.S2C)
        self._sent_counter = 0      # S-sealed messages we sent
        self._expected_counter = 0  # the counter the next S-sealed message must have

    def use_session_key(self, key: bytes) -> None:
        """After AUTH_OK: FILE_GO / FILE_PEER are sealed with this login's S from now on."""
        self._session = key

    def send(self, msg: dict) -> None:
        plaintext = messages.encode(msg, Channel.TCP)
        if faults.network_silent():
            return  # FAULT: the cable is pulled: the bytes go nowhere
        with self._send_lock:
            body = self._seal(msg["type"], plaintext)
            if faults.TAMPER_SEALED_TCP and body[0] != PLAIN:
                body = body[:-1] + bytes([body[-1] ^ 0x01])  # FAULT: one bit flipped on the way
            frame = encode_frame(body)
            self.sock.sendall(frame)
            if faults.REPLAY_SESSION_FRAMES and body[0] == SESSION:
                self.sock.sendall(frame)  # FAULT: an attacker sends a captured frame again

    def recv(self, timeout: float | None = None) -> dict:
        """Return the next message, waiting at most `timeout` seconds in total
        (None = wait forever).

        Raises TimeoutError, ConnectionClosed (clean close), another
        ConnectionError (reset), or ProtocolError (bad bytes, failed decryption).
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        # One message may need several recv() calls, and one recv() may bring
        # several messages: those wait in _ready for the next call.
        while not self._ready:
            if deadline is None:
                self.sock.settimeout(None)
            else:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"no message within {timeout:.1f} s")
                self.sock.settimeout(remaining)
            data = self.sock.recv(RECV_SIZE)  # raises TimeoutError if remaining runs out
            if faults.network_silent():
                time.sleep(0.05)  # FAULT: the cable is pulled: nothing arrives, not even a close
                continue
            if not data:
                raise ConnectionClosed("the other side closed the connection")
            self._ready.extend(self._reader.feed(data))
        return self._open(self._ready.popleft())

    @property
    def closed(self) -> bool:
        return self.sock.fileno() == -1  # a closed socket has no handle any more

    def close(self) -> None:
        """Close the connection. Safe to call twice, and from another thread.

        Measured on Windows: if another thread is blocked in recv(), shutdown()
        alone does not wake it, and close() alone sends the other side a reset.
        shutdown() then close() wakes it (OSError 10038) and the other side sees
        a clean close.
        """
        try:
            self.sock.shutdown(socket.SHUT_RDWR)  # tell the other side we're done
        except OSError:
            pass  # already closed or reset by the other side
        self.sock.close()

    # --- sealing --------------------------------------------------------------------

    def _seal(self, msg_type: str, plaintext: bytes) -> bytes:
        key_id = SEALED_WITH.get(msg_type, PLAIN)
        if key_id == PLAIN:
            return bytes([PLAIN]) + plaintext
        key = self._psk if key_id == PSK else self._session
        if key is None:  # checked before a counter is used up
            raise ValueError(f"{msg_type} must be sealed, but this channel has no key for it")
        if key_id == PSK:
            nonce = crypto.random_nonce()
        else:
            nonce = crypto.counter_nonce(self._out_dir, crypto.TCP, self._sent_counter)
            self._sent_counter += 1
        header = bytes([key_id]) + nonce
        return header + crypto.seal(key, nonce, plaintext, header)

    def _open(self, body: bytes) -> dict:
        key_id = body[0]
        if key_id == PLAIN:
            msg = messages.decode(body[1:], Channel.TCP)
        elif key_id in (PSK, SESSION):
            if len(body) < HEADER_SIZE + crypto.TAG_SIZE:
                raise ProtocolError("sealed frame too short")
            header, nonce, sealed = body[:HEADER_SIZE], body[1:HEADER_SIZE], body[HEADER_SIZE:]
            if key_id == PSK:
                key, what = self._psk, "shared.key"
            else:
                expected = crypto.counter_nonce(self._in_dir, crypto.TCP, self._expected_counter)
                if self._session is None or nonce != expected:
                    raise ProtocolError("a replayed, missing or reordered message (wrong counter)")
                key, what = self._session, "session key"
            if key is None:
                raise ProtocolError("a sealed message, but no key for it")
            try:
                plaintext = crypto.unseal(key, nonce, sealed, header)
            except ProtocolError:
                hint = " (is shared.key the same on both sides?)" if key_id == PSK else ""
                raise ProtocolError(f"could not decrypt a message sealed with the {what}{hint}") from None
            if key_id == SESSION:
                self._expected_counter += 1
            msg = messages.decode(plaintext, Channel.TCP)
        else:
            raise ProtocolError(f"unknown key_id {key_id}")
        if SEALED_WITH.get(msg["type"], PLAIN) != key_id:
            raise ProtocolError(f"{msg['type']} arrived {'plain' if key_id == PLAIN else 'sealed'}, "
                                "which is not allowed")
        return msg
