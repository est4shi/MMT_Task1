"""Client side of the TCP control channel. Rubric steps 2 and 3.

connect() opens the channel and does HELLO / HELLO_OK. Then register()
(optional) and login() use it; logout() ends the session.
"""

import logging
import random
import socket
from dataclasses import dataclass

from common import config, crypto, faults
from common.channel import TcpChannel
from common.errors import ProtocolError

log = logging.getLogger("client.tcp")

# What a browser sends if someone points it at port 9000 by mistake.
GARBAGE = b"GET / HTTP/1.1\r\n\r\n"


class LoginRefused(Exception):
    """The server said no (AUTH_FAIL or REGISTER_FAIL). .reason is its code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class ClientSession:
    """What the client keeps from AUTH_OK."""

    user: str        # the name as the server stored it (lowercase)
    conn_id: bytes   # names our UDP connection to the server
    key: bytes       # S, the session key: secret, used from step 8
    udp_port: int    # the server's UDP port


def random_loopback_ip() -> str:
    """A made-up address in 127.0.0.0/8, never the server's 127.0.0.1.
    Windows answers on every 127.x.y.z, so the client can really bind it."""
    return f"127.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(2, 254)}"


def connect(server: tuple[str, int], local_ip: str, psk: bytes | None = None) -> TcpChannel:
    """Open the control channel from local_ip and do the HELLO / HELLO_OK handshake.

    Returns the open channel. Raises ConnectionRefusedError (no server),
    TimeoutError, another ConnectionError, or ProtocolError.
    """
    # source_address binds our end to the made-up IP before connecting
    # (port 0 = any free port), so the server sees 127.x.y.z, not 127.0.0.1.
    psk = psk or crypto.shared_key()  # seals REGISTER, AUTH; opens AUTH_OK (step 8)
    if faults.CLIENT_WRONG_SHARED_KEY:
        log.warning("FAULT: using a different shared.key than the server")
        psk = crypto.new_key()
    sock = socket.create_connection(server, timeout=config.CONNECT_TIMEOUT_S,
                                    source_address=(local_ip, 0))
    channel = TcpChannel(sock, psk=psk)
    try:
        # Logs stay plain ASCII: Windows can't print "→" when output goes to a file.
        log.info("connected %s:%d -> %s:%d", *sock.getsockname()[:2], *server)
        reply_timeout = config.REPLY_TIMEOUT_S
        if faults.CLIENT_SEND_GARBAGE:
            log.warning("FAULT: sending an HTTP request instead of HELLO")
            sock.sendall(GARBAGE)
        elif faults.CLIENT_SILENT:
            log.warning("FAULT: sending nothing; the server should hang up after %.0f s",
                        config.LOGIN_TIMEOUT_S)
            reply_timeout = config.LOGIN_TIMEOUT_S + config.REPLY_TIMEOUT_S
        else:
            version = 99 if faults.CLIENT_WRONG_VERSION else config.PROTOCOL_VERSION
            channel.send({"type": "HELLO", "v": version})

        reply = channel.recv(timeout=reply_timeout)
        if reply["type"] != "HELLO_OK":
            raise ProtocolError(f"expected HELLO_OK, got {reply['type']}")
        log.info("server acknowledged: HELLO_OK")
        return channel
    except Exception:
        channel.close()  # never leave a half-open socket behind
        raise


def register(channel: TcpChannel, user: str, pw: str) -> str:
    """Create an account. Returns the name as stored (lowercase).
    Raises LoginRefused; the connection stays open, so login() can follow."""
    channel.send({"type": "REGISTER", "user": user, "pw": pw})
    reply = _expect(channel, "REGISTER_OK", "REGISTER_FAIL")
    log.info("account %s created", reply["user"])
    return reply["user"]


def login(channel: TcpChannel, user: str, pw: str) -> ClientSession:
    """Send AUTH and return the session from AUTH_OK.
    Raises LoginRefused on AUTH_FAIL; the server then closes the connection."""
    if faults.CLIENT_WRONG_PASSWORD:
        log.warning("FAULT: sending a wrong password")
        pw += "x"
    if faults.CLIENT_SKIP_AUTH:
        log.warning("FAULT: sending LOGOUT instead of AUTH")
        channel.send({"type": "LOGOUT"})
    else:
        channel.send({"type": "AUTH", "user": user, "pw": pw})
    reply = _expect(channel, "AUTH_OK", "AUTH_FAIL")
    channel.use_session_key(bytes.fromhex(reply["S"]))  # FILE_GO / FILE_PEER come sealed with S
    log.info("logged in as %s, conn_id %s", reply["user"], reply["conn_id"])
    return ClientSession(reply["user"], bytes.fromhex(reply["conn_id"]),
                         bytes.fromhex(reply["S"]), reply["udp_port"])


def logout(channel: TcpChannel) -> None:
    """Send LOGOUT and close. Closes even if sending fails."""
    try:
        if faults.CLIENT_QUIT_WITHOUT_LOGOUT:
            log.warning("FAULT: closing without LOGOUT, as if the program crashed")
        else:
            channel.send({"type": "LOGOUT"})
    finally:
        channel.close()


def _expect(channel: TcpChannel, ok_type: str, fail_type: str) -> dict:
    """Wait for the server's answer: return it if it is ok_type, raise
    LoginRefused if it is fail_type, ProtocolError if it is anything else."""
    reply = channel.recv(timeout=config.REPLY_TIMEOUT_S)
    if reply["type"] == fail_type:
        raise LoginRefused(reply["reason"])
    if reply["type"] != ok_type:
        raise ProtocolError(f"expected {ok_type}, got {reply['type']}")
    return reply
