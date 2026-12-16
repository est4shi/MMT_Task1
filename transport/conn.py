"""One reliable UDP connection: Selective Repeat over our packets and frames.

    sender                                            receiver
      message → stream 0 bytes ┐                        packet → checks → frames
      file → stream 1 bytes    ┴→ STREAM frames         each packet ACKed (ACK ranges)
      every packet: new pkt_num, its own timer  ──────► STREAM: bytes placed by offset,
      ACK covers p: p is done, the window slides ◄─────   delivered once they are in order
      p lost: only p's bytes are sent again, in a NEW packet

Selective Repeat (Ch3): up to cwnd packets are in flight, each with its own
timer, and only lost packets are resent. (Go-Back-N would resend everything
after the first loss.) A packet counts as lost when its timer runs out, or
sooner, once a packet sent after it has been ACKed and either
  * 3 or more packets sent after it were ACKed (TCP's fast retransmit, Ch3), or
  * 9/8 RTT have passed since it was sent (QUIC's time threshold, RFC 9002),
    which also works when only one or two packets are in flight.
The receiver ACKs every packet and keeps data that arrives early until the
gap before it is filled. pkt_num has 64 bits and never wraps, so the Ch3
"Selective Repeat dilemma" can't happen.

Liveness (step 7): after PING_INTERVAL_S without sending anything, a
connection sends a PING, which the other side ACKs, so even an idle but
healthy connection hears something. After IDLE_TIMEOUT_S without a valid
packet the other side is gone (network down, program killed): CLOSED, "timeout".

cwnd comes from CUBIC (transport/cc.py): it grows while ACKs come back and
is cut on a loss.

Streams: 0 carries messages (chat, FILE_DONE) on every connection; 1
carries a file's bytes on an A ↔ B connection. Stream 0 always goes first
in a packet, so a message never waits behind file data.

Handshake: the client sends HANDSHAKE (a PING frame) on the conn_id it was
given and repeats it until HANDSHAKE_OK arrives. A server learns the
client's UDP address from it; packets from any other address are dropped.

This class never touches a socket. Each method takes the current time and
returns the datagrams to send (and events for the app); UdpEndpoint sends
them. Tests can therefore run two connections on a fake network with a
fake clock. One lock per connection: the receive thread, the tick thread
and the app all call in.
"""

import logging
import threading
from dataclasses import dataclass, field
from enum import Enum

from common import config, faults, messages
from common.errors import ProtocolError
from common.framing import FrameReader, encode_frame
from common.messages import Channel
from transport.cc import Cubic
from transport.frames import (STREAM_HEADER, AckFrame, CloseFrame, CloseReason, PingFrame,
                              StreamFrame, decode_frames, encode_frames)
from transport.packet import MAX_PLAINTEXT, Packet, PacketType, build_packet, pack_header
from transport.ranges import RangeSet
from transport.rtt import RttEstimator
from transport.seal import sealer
from transport.stream import RecvStream, SendStream

log = logging.getLogger("udp")

MESSAGES, FILE_DATA = 0, 1  # stream ids


class State(Enum):
    HANDSHAKING = "handshaking"  # client: HANDSHAKE sent, no HANDSHAKE_OK yet
    WAITING = "waiting"          # server: conn_id known, no HANDSHAKE yet
    ESTABLISHED = "established"
    CLOSED = "closed"


class EventKind(Enum):
    OPEN = "open"        # handshake done
    MESSAGE = "message"  # a whole stream-0 message arrived
    DATA = "data"        # stream-1 bytes, in order (fin: that was the last of them)
    CLOSED = "closed"    # the connection ended


@dataclass(frozen=True)
class Event:
    kind: EventKind
    conn_id: bytes
    msg: dict | None = None    # MESSAGE
    addr: tuple | None = None  # OPEN: the other side's UDP address
    reason: str = ""           # CLOSED
    data: bytes = b""          # DATA
    fin: bool = False          # DATA


@dataclass
class _Sent:
    """A packet waiting for its ACK."""

    time: float
    type: PacketType
    chunks: list[tuple[int, int, bytes, bool]] = field(default_factory=list)  # (stream, offset, data, fin)


Output = tuple[list[bytes], list[Event]]  # datagrams to send, events for the app


def liveness_timers() -> tuple[float, float]:
    """(idle timeout, PING interval): the short "fault demo" values with SHORT_TIMEOUTS."""
    if faults.SHORT_TIMEOUTS:
        return config.SHORT_IDLE_TIMEOUT_S, config.SHORT_PING_INTERVAL_S
    return config.IDLE_TIMEOUT_S, config.PING_INTERVAL_S


class Connection:
    def __init__(self, conn_id: bytes, *, is_client: bool, peer: tuple | None = None,
                 channel: Channel = Channel.SERVER_STREAM, key: bytes | None = None) -> None:
        """key: F for a file connection, whose packets are then encrypted (step 8);
        None for a chat connection, whose packets only carry a checksum."""
        self.conn_id = conn_id
        self.is_client = is_client
        self.peer = peer  # the other side's address; a server learns it at HANDSHAKE
        self.state = State.HANDSHAKING if is_client else State.WAITING
        self.inbox = None  # the queue UdpEndpoint puts this connection's events in
        self.rtt = RttEstimator()
        self.cc = Cubic()
        self._channel = channel  # which message types stream 0 may carry
        self._sealer = sealer(key, is_client)  # AES-GCM with F, or a checksum
        # A Condition is a lock that threads can also wait on: write() callers
        # wait here until ACKs make room (backpressure).
        self._lock = threading.Condition()
        streams = (MESSAGES,) if channel is Channel.SERVER_STREAM else (MESSAGES, FILE_DATA)
        # Sending
        self._next_pkt_num = 0
        self._in_flight: dict[int, _Sent] = {}  # pkt_num → packet not ACKed yet (oldest first)
        self._largest_acked = -1
        self._latest_rtt = 0.0               # the newest RTT sample, for the time threshold
        self._backed_off_at = float("-inf")  # when the RTO was last doubled
        self._last_sent = 0.0                # when we last sent any packet (PING when quiet)
        self._send = {sid: SendStream(sid) for sid in streams}  # stream 0 first
        # Receiving
        self._received = RangeSet()             # pkt_nums that arrived
        self._ack_since: float | None = None    # first packet we owe an ACK for
        self._ack_owed = 0                      # how many packets we owe an ACK for
        self._last_received = 0.0               # when the last valid packet arrived (idle timeout)
        self._recv = {sid: RecvStream() for sid in streams}
        self._reader = FrameReader()            # stream-0 bytes → whole messages

    # --- called by UdpEndpoint (and the app through it) -------------------------

    def start(self, now: float) -> list[bytes]:
        """Client: the first HANDSHAKE."""
        with self._lock:
            return [self._handshake(now)]

    def send(self, msg: dict, now: float) -> list[bytes]:
        """Queue one message on stream 0; return the packets the window lets out now."""
        return self.write(MESSAGES, encode_frame(messages.encode(msg, self._channel)), False, now)

    def write(self, stream_id: int, data: bytes, fin: bool, now: float) -> list[bytes]:
        """Queue bytes on a stream (fin: they are its last); return the packets that can go now."""
        with self._lock:
            if self.state is State.CLOSED:
                return []
            self._send[stream_id].write(data, fin)
            return self._flush(now)

    def wait_room(self, stream_id: int, limit: int, timeout: float | None) -> bool:
        """Block until fewer than `limit` bytes of the stream wait unsent.
        False if the connection closed or the timeout passed first."""
        with self._lock:
            self._lock.wait_for(lambda: self.state is State.CLOSED
                                or self._send[stream_id].unsent() < limit, timeout)
            return self.state is not State.CLOSED and self._send[stream_id].unsent() < limit

    def all_acked(self) -> bool:
        """Everything written has been sent and ACKed."""
        with self._lock:
            return not self._in_flight and not any(s.has_data() for s in self._send.values())

    def unsent(self, stream_id: int) -> int:
        with self._lock:
            return self._send[stream_id].unsent()

    def on_packet(self, pkt: Packet, addr: tuple, now: float) -> Output:
        with self._lock:
            out = self._on_packet(pkt, addr, now)
            self._lock.notify_all()  # ACKs may have made room for waiting writers
            return out

    def on_tick(self, now: float) -> Output:
        """Timers: the idle timeout, losses, an ACK that is due, a PING when quiet."""
        with self._lock:
            if self.state is State.CLOSED:
                return [], []
            idle_timeout, ping_every = liveness_timers()
            if self.state is State.ESTABLISHED and now - self._last_received > idle_timeout:
                log.info("%s: nothing from %s:%d for %.0f s: closed (timeout)",
                         self.conn_id.hex(), *self.peer, idle_timeout)
                self.state = State.CLOSED
                self._lock.notify_all()  # wake writers waiting for room
                return [], [Event(EventKind.CLOSED, self.conn_id, reason="timeout")]
            self._declare_lost(self._find_lost(now), now)  # the time threshold needs time to pass
            lost = [n for n, sent in self._in_flight.items() if now - sent.time >= self.rtt.rto]
            out = []
            if lost:
                log.debug("%s: %d packet(s) timed out (RTO %.2f s)",
                          self.conn_id.hex(), len(lost), self.rtt.rto)
                newest = max(self._in_flight[n].time for n in lost)
                handshake_lost = self._declare_lost(lost, now)
                # Double the RTO once per timeout event, not once per packet: packets
                # sent before the last doubling time out because of the same trouble.
                if newest > self._backed_off_at:
                    self.rtt.back_off()
                    self._backed_off_at = now
                if handshake_lost and self.state is State.HANDSHAKING:
                    out.append(self._handshake(now))
            out += self._flush(now)
            if (self.state is State.ESTABLISHED and now - self._last_sent >= ping_every
                    and not faults.NO_PING):  # FAULT: never PING, so an idle peer looks dead
                out.append(self._ping(now))
            self._lock.notify_all()
            return out, []

    def close(self, reason: CloseReason, now: float) -> list[bytes]:
        """End the connection; return a CLOSE packet if the other side can be told."""
        with self._lock:
            if self.state is State.CLOSED:
                return []
            told = self.state is State.ESTABLISHED
            self.state = State.CLOSED
            self._lock.notify_all()  # wake writers: there is nothing to wait for any more
            return [self._packet(PacketType.CLOSE, [CloseFrame(reason)], now)] if told else []

    def in_flight(self) -> int:
        with self._lock:
            return len(self._in_flight)

    # --- receiving ----------------------------------------------------------------

    def _on_packet(self, pkt: Packet, addr: tuple, now: float) -> Output:
        if not self._accepts(pkt.type):
            return [], []
        if self.peer is not None and addr != self.peer:
            log.debug("%s: dropped a packet from %s:%d, not this connection's address",
                      self.conn_id.hex(), *addr)
            return [], []
        if pkt.pkt_num in self._received:
            # A duplicate. Its sender may have missed our ACK, so ACK again soon.
            self._owe_ack(now)
            return self._flush(now), []
        try:
            frames = decode_frames(self._sealer.unseal(pkt.header, pkt.sealed, pkt.pkt_num))
        except ProtocolError as exc:
            log.debug("%s: dropped packet %d: %s", self.conn_id.hex(), pkt.pkt_num, exc)
            return [], []
        # Out of order, or something missing before it: ACK at once instead of waiting
        # up to 25 ms, because then the sender needs to hear back soonest (RFC 9000 13.2.1).
        expected = self._received.largest() + 1
        out_of_order = expected > 0 and pkt.pkt_num != expected
        # Marked as seen only now, so a damaged or forged copy can't block the real one.
        self._received.add(pkt.pkt_num)
        self._last_received = now  # proof of life: a valid packet from the other side

        if pkt.type is PacketType.HANDSHAKE:
            events = []
            if self.state is State.WAITING:
                self.peer, self.state = addr, State.ESTABLISHED
                events.append(Event(EventKind.OPEN, self.conn_id, addr=addr))
            # Answer every HANDSHAKE, also a repeated one: our last HANDSHAKE_OK may be lost.
            self._owe_ack(now)
            return [self._packet(PacketType.HANDSHAKE_OK, [self._ack_frame(now)], now)], events

        if pkt.type is PacketType.CLOSE:
            self.state = State.CLOSED
            reason = next((f.reason.name.lower() for f in frames if isinstance(f, CloseFrame)), "")
            return [], [Event(EventKind.CLOSED, self.conn_id, reason=reason)]

        try:  # HANDSHAKE_OK or DATA
            events = self._handle_frames(frames, now)
        except ProtocolError as exc:  # a stream is broken (bad length, JSON or stream id): give up
            log.warning("%s: closing: %s", self.conn_id.hex(), exc)
            out = [self._packet(PacketType.CLOSE, [CloseFrame(CloseReason.ERROR)], now)]
            self.state = State.CLOSED
            return out, [Event(EventKind.CLOSED, self.conn_id, reason="protocol_error")]
        if out_of_order and self._ack_since is not None:
            self._ack_owed = max(self._ack_owed, config.ACK_EVERY)  # _flush sends it now
        if pkt.type is PacketType.HANDSHAKE_OK and self.state is State.HANDSHAKING:
            self.state = State.ESTABLISHED
            # Older HANDSHAKE copies are pointless now; don't count them as losses later.
            for n in [n for n, s in self._in_flight.items() if s.type is PacketType.HANDSHAKE]:
                del self._in_flight[n]
            events.insert(0, Event(EventKind.OPEN, self.conn_id, addr=addr))
        return self._flush(now), events

    def _accepts(self, ptype: PacketType) -> bool:
        """Which packet types make sense in the current state. The rest is dropped
        before it is marked as seen, so nothing we drop is ever ACKed."""
        if self.state is State.CLOSED:
            return False
        if ptype is PacketType.HANDSHAKE:
            return not self.is_client
        if ptype is PacketType.HANDSHAKE_OK:
            return self.is_client
        return self.state is State.ESTABLISHED  # DATA, CLOSE

    def _handle_frames(self, frames: list, now: float) -> list[Event]:
        events = []
        wants_ack = False
        for frame in frames:
            if isinstance(frame, StreamFrame):
                stream = self._recv.get(frame.stream_id)
                if stream is None:
                    raise ProtocolError(f"stream {frame.stream_id} is not open")
                wants_ack = True
                in_order = stream.receive(frame.offset, frame.data, frame.fin)
                if frame.stream_id == MESSAGES:
                    for body in self._reader.feed(in_order):
                        events.append(Event(EventKind.MESSAGE, self.conn_id,
                                            msg=messages.decode(body, self._channel)))
                else:
                    fin = stream.take_fin()
                    if in_order or fin:
                        events.append(Event(EventKind.DATA, self.conn_id, data=in_order, fin=fin))
            elif isinstance(frame, AckFrame):
                self._on_ack(frame, now)
            elif isinstance(frame, PingFrame):
                wants_ack = True
            else:
                raise ProtocolError("CLOSE frame outside a CLOSE packet")
        if wants_ack:
            self._owe_ack(now)
        return events

    def _on_ack(self, ack: AckFrame, now: float) -> None:
        acked = [n for n in self._in_flight
                 if any(first <= n <= last for first, last in ack.ranges)]
        if not acked:
            return
        if ack.largest in acked:
            # The newest packet: one RTT sample, minus the time the receiver held the ACK.
            raw = now - self._in_flight[ack.largest].time
            held = ack.ack_delay_ms / 1000
            self._latest_rtt = raw - held if raw > held else raw
            self.rtt.sample(self._latest_rtt)
        for n in acked:
            del self._in_flight[n]  # done: the window slides
        self.cc.on_ack(len(acked), now, self.rtt.estimated or self.rtt.rto)
        self._largest_acked = max(self._largest_acked, ack.largest)
        self._declare_lost(self._find_lost(now), now)

    def _find_lost(self, now: float) -> list[int]:
        """Packets that must be lost because a packet sent after them got through:
        3 or more later ones were ACKed, or 9/8 RTT have passed since they were sent."""
        if self._largest_acked < 0:
            return []
        rtt = max(self.rtt.estimated or self.rtt.rto, self._latest_rtt)
        sent_before = now - max(config.LOSS_TIME_THRESHOLD * rtt, config.LOSS_TIME_MIN_S)
        lost = [n for n, sent in self._in_flight.items() if n < self._largest_acked
                and (n + config.LOSS_THRESHOLD <= self._largest_acked or sent.time <= sent_before)]
        if lost:
            log.debug("%s: %d packet(s) lost (a later one was ACKed)", self.conn_id.hex(), len(lost))
        return lost

    def _declare_lost(self, pkt_nums: list[int], now: float) -> bool:
        """Put the lost packets' chunks back in their streams. True if a HANDSHAKE was lost."""
        handshake_lost = False
        for n in pkt_nums:
            sent = self._in_flight.pop(n)
            for stream_id, offset, data, fin in sent.chunks:
                self._send[stream_id].resend(offset, data, fin)
            if sent.type is PacketType.HANDSHAKE:
                handshake_lost = True
            else:
                self.cc.on_loss(sent.time, now)
        return handshake_lost

    def _owe_ack(self, now: float) -> None:
        if self._ack_since is None:
            self._ack_since = now
        self._ack_owed += 1

    # --- sending ------------------------------------------------------------------

    def _flush(self, now: float) -> list[bytes]:
        """Send as much as the window allows, and an ACK if one is due."""
        if self.state is not State.ESTABLISHED:
            return []
        window = faults.CC_FIXED_WINDOW or self.cc.window()  # FAULT: a fixed window instead of CUBIC
        out = []
        while len(self._in_flight) < window and any(s.has_data() for s in self._send.values()):
            out.append(self._data_packet(now))
        if self._ack_since is not None and (self._ack_owed >= config.ACK_EVERY
                                            or now - self._ack_since >= config.MAX_ACK_DELAY_S):
            out.append(self._packet(PacketType.DATA, [self._ack_frame(now)], now))  # ACK only
        return out

    def _data_packet(self, now: float) -> bytes:
        """One packet of stream data, with an ACK in front if we owe one (piggybacking)."""
        frame_list = [self._ack_frame(now)] if self._ack_since is not None else []
        room = MAX_PLAINTEXT - len(encode_frames(frame_list)) if frame_list else MAX_PLAINTEXT
        chunks = []
        for stream in self._send.values():  # stream 0 first: messages never wait behind a file
            while room > STREAM_HEADER.size and stream.has_data():
                offset, data, fin = stream.take(room - STREAM_HEADER.size)
                frame_list.append(StreamFrame(stream.stream_id, offset, data, fin))
                chunks.append((stream.stream_id, offset, data, fin))
                room -= STREAM_HEADER.size + len(data)
        return self._packet(PacketType.DATA, frame_list, now, chunks)

    def _ack_frame(self, now: float) -> AckFrame:
        ranges = self._received.newest(config.MAX_ACK_RANGES)
        held_ms = 0 if self._ack_since is None else int((now - self._ack_since) * 1000)
        self._ack_since, self._ack_owed = None, 0
        return AckFrame(ranges[0][1], min(held_ms, 0xFFFF), ranges)

    def _handshake(self, now: float) -> bytes:
        return self._packet(PacketType.HANDSHAKE, [PingFrame()], now)

    def _ping(self, now: float) -> bytes:
        """The heartbeat: a PING the other side must ACK (with an owed ACK in front)."""
        frame_list = [self._ack_frame(now)] if self._ack_since is not None else []
        return self._packet(PacketType.DATA, frame_list + [PingFrame()], now)

    def _packet(self, ptype: PacketType, frame_list: list, now: float,
                chunks: list | None = None) -> bytes:
        """Number, seal and build one packet. Packets that need an ACK (stream
        data, PING) are remembered until it comes; pure ACKs and CLOSE are not."""
        pkt_num = self._next_pkt_num
        self._next_pkt_num += 1
        self._last_sent = now
        header = pack_header(ptype, self.conn_id, pkt_num)
        datagram = build_packet(header, self._sealer.seal(header, encode_frames(frame_list), pkt_num))
        if any(isinstance(f, (StreamFrame, PingFrame)) for f in frame_list):
            self._in_flight[pkt_num] = _Sent(now, ptype, chunks or [])
        return datagram
