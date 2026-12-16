"""JSON messages: the full catalogue, plus encode/decode with validation.

An application-layer protocol defines message types, their syntax, their
meaning and the rules for sending them (Ch2, slide 2-12). SPECS below is the
"types + syntax" part; docs/PROTOCOL.md describes meaning and rules.

Every message is one JSON object whose "type" field names it, for example
    {"type": "AUTH", "user": "alice", "pw": "..."}
Binary values (keys, ids, hashes) are lowercase hex strings.
Addresses are [ip, port] lists.
"""

import json
from dataclasses import dataclass, field
from enum import Enum

from common.errors import ProtocolError


class Channel(Enum):
    """Where a message is allowed to travel. Anything else is rejected."""

    TCP = "TCP control channel"            # client ↔ server, persistent
    SERVER_STREAM = "UDP stream 0 (server)"  # client ↔ server UDP connection
    PEER_STREAM = "UDP stream 0 (peer)"      # A ↔ B file connection


@dataclass(frozen=True)
class Hex:
    """Rule: exactly `size` bytes written as 2 × size lowercase hex digits."""

    size: int


@dataclass(frozen=True)
class OneOf:
    """Rule: the value must be one of these."""

    values: tuple


@dataclass(frozen=True)
class Spec:
    """Where a message may travel and which fields it carries."""

    channel: Channel
    required: dict
    optional: dict = field(default_factory=dict)


KEY = Hex(32)           # AES-256 key: session key S or file key F
ID8 = Hex(8)            # conn_id, transfer id T
SHA256 = Hex(32)        # file hash
NUMBER = (int, float)   # JSON has one number type; Python reads 3 as int, 3.0 as float

TCP, SERVER, PEER = Channel.TCP, Channel.SERVER_STREAM, Channel.PEER_STREAM

SPECS: dict[str, Spec] = {
    # --- TCP control channel. Step 8, option B: REGISTER, AUTH and AUTH_OK are sealed
    # with the shared key (PSK), FILE_GO and FILE_PEER with S, the rest travel plain.
    "HELLO": Spec(TCP, {"v": int}),
    "HELLO_OK": Spec(TCP, {}),
    # Web sign-up. Any number of tries; after REGISTER_OK the client sends AUTH.
    "REGISTER": Spec(TCP, {"user": str, "pw": str}),
    "REGISTER_OK": Spec(TCP, {"user": str}),
    "REGISTER_FAIL": Spec(TCP, {"reason": OneOf(("taken", "invalid_name", "weak_password"))}),
    "AUTH": Spec(TCP, {"user": str, "pw": str}),
    # S = this login's session key, made by the server. The server's UDP port
    # is where the client sends its UDP HANDSHAKE on conn_id.
    "AUTH_OK": Spec(TCP, {"user": str, "conn_id": ID8, "S": KEY, "udp_port": int}),
    # The server closes the connection right after AUTH_FAIL.
    "AUTH_FAIL": Spec(TCP, {"reason": OneOf(("bad_credentials", "already_online",
                                             "invalid_request"))}),
    "LOGOUT": Spec(TCP, {}),
    # A → S has "to"; S → B adds "from". resume_of = file_id of the interrupted try.
    "FILE_OFFER": Spec(TCP, {"file_id": str, "to": str, "name": str, "size": int,
                             "sha256": SHA256},
                       {"from": str, "resume_of": str}),
    "FILE_ACCEPT": Spec(TCP, {"file_id": str, "resume_offset": int}),
    "FILE_REJECT": Spec(TCP, {"file_id": str, "reason": str}),
    # T = new transfer id, F = new file key: both made by the server, per attempt.
    "FILE_GO": Spec(TCP, {"file_id": str, "T": ID8, "B_addr": list, "F": KEY}),
    "FILE_PEER": Spec(TCP, {"file_id": str, "T": ID8, "A_addr": list, "F": KEY}),
    # The result, for the server's records: from the receiver, or from the
    # sender when the receiver never answered its HANDSHAKE (reason "no_peer").
    "FILE_REPORT": Spec(TCP, {"file_id": str, "ok": bool, "reason": str}),
    "FILE_FAIL": Spec(TCP, {"file_id": str, "reason": OneOf(("offline", "unknown_user", "invalid",
                                                              "corrupted", "no_answer"))}),

    # --- Stream 0 of the client ↔ server UDP connection: chat and presence.
    "MSG_BCAST": Spec(SERVER, {"cid": str, "text": str}),
    "MSG_PRIV": Spec(SERVER, {"cid": str, "to": str, "text": str}),
    # Server → clients. to = "ALL" or a username; cid only in the sender's echo.
    "CHAT": Spec(SERVER, {"chat_id": int, "from": str, "to": str, "text": str, "ts": NUMBER},
                 {"cid": str}),
    "PRESENCE": Spec(SERVER, {"version": int, "user": str,
                              "state": OneOf(("ONLINE", "OFFLINE")), "reason": str}),
    "PRESENCE_SNAPSHOT": Spec(SERVER, {"version": int, "users": list}),
    "SNAPSHOT_REQ": Spec(SERVER, {}),
    # Server → sender: the message with this cid went to nobody.
    "MSG_FAIL": Spec(SERVER, {"cid": str, "to": str,
                              "reason": OneOf(("offline", "unknown_user", "invalid"))}),

    # --- Stream 0 of an A ↔ B file connection.
    "FILE_DONE": Spec(PEER, {"T": ID8, "ok": bool}),
}

_HEX_DIGITS = frozenset("0123456789abcdef")


def encode(msg: dict, channel: Channel) -> bytes:
    """Check msg, then turn it into compact UTF-8 JSON bytes."""
    validate(msg, channel)  # catch our own bugs before they hit the wire
    return json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decode(data: bytes, channel: Channel) -> dict:
    """Turn received bytes back into a checked message dict, or raise ProtocolError."""
    try:
        msg = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"not valid JSON: {exc}") from None
    validate(msg, channel)
    return msg


def validate(msg: object, channel: Channel) -> None:
    """Raise ProtocolError unless msg is a known type, on the right channel,
    with every required field present and every field valid."""
    if not isinstance(msg, dict):
        raise ProtocolError("a message must be a JSON object")
    msg_type = msg.get("type")
    spec = SPECS.get(msg_type) if isinstance(msg_type, str) else None
    if spec is None:
        raise ProtocolError(f"unknown message type {msg_type!r}")
    if spec.channel is not channel:
        raise ProtocolError(f"{msg_type} is not allowed on the {channel.value}")
    for name, rule in spec.required.items():
        if name not in msg:
            raise ProtocolError(f"{msg_type} is missing field '{name}'")
        _check(msg_type, name, msg[name], rule)
    for name, rule in spec.optional.items():
        if name in msg:
            _check(msg_type, name, msg[name], rule)


def _check(msg_type: str, name: str, value: object, rule: object) -> None:
    if isinstance(rule, Hex):
        ok = (isinstance(value, str) and len(value) == 2 * rule.size
              and set(value) <= _HEX_DIGITS)
    elif isinstance(rule, OneOf):
        ok = value in rule.values
    else:
        # bool is a subclass of int in Python, so True would pass as an int.
        wrong_bool = isinstance(value, bool) and rule is not bool
        ok = isinstance(value, rule) and not wrong_bool
    if not ok:
        raise ProtocolError(f"{msg_type} field '{name}' is invalid")
