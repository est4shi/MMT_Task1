"""Tests for the UDP transport (steps 5 and 6): Selective Repeat over loss,
duplicates, reordering and damage; file streams with FIN; CUBIC.

Most tests run two Connections on a fake network with a fake clock, so they
are exact and fast. The endpoint tests use real sockets with the fault
switches from common/faults.py.

Run from the project root: python -m unittest -v
"""

import heapq
import itertools
import logging
import queue
import random
import time
import unittest
from unittest import mock

from common import config, faults
from common.messages import Channel
from transport import packet
from transport.cc import Cubic
from transport.conn import FILE_DATA, Connection, EventKind, State
from transport.endpoint import UdpEndpoint
from transport.frames import CloseReason, StreamFrame, decode_frames
from transport.ranges import RangeSet
from transport.rtt import RttEstimator
from transport.seal import Checksum
from transport.stream import RecvStream, SendStream

CONN_ID = bytes.fromhex("9f2c41d07ab3e815")
CLIENT_ADDR, SERVER_ADDR = ("127.0.0.7", 50000), ("127.0.0.1", 9001)


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())


def chat(i, text="hi"):
    return {"type": "MSG_BCAST", "cid": str(i), "text": text}


class FakeNetwork:
    """A client and a server Connection joined by a fake wire, with a fake clock.

    loss/dup: share of datagrams dropped/doubled. jitter: extra random delay,
    so datagrams overtake each other. drop: a function(sender, datagram) that
    returns True for a datagram to lose on purpose.
    """

    def __init__(self, loss=0.0, dup=0.0, jitter=0.0, delay=0.005, drop=None, seed=1,
                 channel=Channel.SERVER_STREAM, key=None, server_key=None):
        self.now = 0.0
        self.random = random.Random(seed)
        self.loss, self.dup, self.jitter, self.delay, self.drop = loss, dup, jitter, delay, drop
        # key: a file key F, so packets are encrypted; server_key: a different one on purpose.
        self.client = Connection(CONN_ID, is_client=True, peer=SERVER_ADDR, channel=channel, key=key)
        self.server = Connection(CONN_ID, is_client=False, channel=channel,
                                 key=server_key or key)
        self.sent = {"client": [], "server": []}  # every datagram each side sent
        self.events = {"client": [], "server": []}
        self._wire = []  # heap of (arrival time, order, receiver name, datagram)
        self._order = itertools.count()
        self._next_tick = 0.0

    def send(self, sender, datagrams):
        receiver = "server" if sender == "client" else "client"
        for datagram in datagrams:
            self.sent[sender].append(datagram)
            if self.drop and self.drop(sender, datagram):
                continue
            if self.random.random() < self.loss:
                continue
            for _ in range(2 if self.random.random() < self.dup else 1):
                arrival = self.now + self.delay + self.random.uniform(0, self.jitter)
                heapq.heappush(self._wire, (arrival, next(self._order), receiver, datagram))

    def handshake(self):
        self.send("client", self.client.start(self.now))
        self.run_until(lambda: self.client.state is State.ESTABLISHED
                       and self.server.state is State.ESTABLISHED)

    def messages(self, side):
        return [e.msg for e in self.events[side] if e.kind is EventKind.MESSAGE]

    def file_bytes(self, side):
        return b"".join(e.data for e in self.events[side] if e.kind is EventKind.DATA)

    def fins(self, side):
        return sum(e.fin for e in self.events[side] if e.kind is EventKind.DATA)

    def write_file(self, data, block=64 * 1024):
        """Client writes data on stream 1 in blocks, FIN with the last block."""
        for start in range(0, max(len(data), 1), block):
            last = start + block >= len(data)
            self.send("client", self.client.write(FILE_DATA, data[start:start + block], last, self.now))

    def run_until(self, done, limit=120.0):
        """Advance the clock 1 ms at a time: deliver what is due, tick every 10 ms."""
        while not done():
            if self.now > limit:
                raise AssertionError(f"not done after {limit} simulated seconds")
            self.now += 0.001
            while self._wire and self._wire[0][0] <= self.now:
                _, _, receiver, datagram = heapq.heappop(self._wire)
                conn = getattr(self, receiver)
                addr = CLIENT_ADDR if receiver == "server" else SERVER_ADDR
                out, events = conn.on_packet(packet.parse_packet(datagram), addr, self.now)
                self.events[receiver] += events
                self.send(receiver, out)
            if self.now >= self._next_tick:
                self._next_tick = self.now + config.TICK_INTERVAL_S
                for name in ("client", "server"):
                    out, events = getattr(self, name).on_tick(self.now)
                    self.events[name] += events
                    self.send(name, out)


def carries_stream_data(datagram):
    pkt = packet.parse_packet(datagram)
    frames = decode_frames(Checksum().unseal(pkt.header, pkt.sealed, pkt.pkt_num))
    return any(isinstance(f, StreamFrame) for f in frames)


class SelectiveRepeatTests(unittest.TestCase):
    def test_handshake_opens_both_sides(self):
        net = FakeNetwork()
        net.handshake()
        self.assertEqual(net.server.peer, CLIENT_ADDR)  # the server learned the address
        self.assertEqual([e.kind for e in net.events["server"]], [EventKind.OPEN])
        self.assertEqual([e.kind for e in net.events["client"]], [EventKind.OPEN])

    def test_handshake_survives_heavy_loss(self):
        net = FakeNetwork(loss=0.5, seed=3)
        net.handshake()  # HANDSHAKE is repeated until HANDSHAKE_OK gets through

    def test_messages_both_ways_arrive_in_order_once_despite_loss_dups_and_reordering(self):
        net = FakeNetwork(loss=0.3, dup=0.1, jitter=0.02, seed=7)
        net.handshake()
        sent_up = [chat(i, f"up {i}") for i in range(300)]
        sent_down = [{"type": "SNAPSHOT_REQ"}] + [
            {"type": "PRESENCE", "version": i, "user": "bob", "state": "ONLINE", "reason": ""}
            for i in range(299)]
        for up, down in zip(sent_up, sent_down):
            net.send("client", net.client.send(up, net.now))
            net.send("server", net.server.send(down, net.now))
        net.run_until(lambda: len(net.messages("server")) == 300
                      and len(net.messages("client")) == 300)
        self.assertEqual(net.messages("server"), sent_up)
        self.assertEqual(net.messages("client"), sent_down)

    def test_a_big_message_is_cut_into_packets_and_put_back_together(self):
        net = FakeNetwork(loss=0.2, jitter=0.01, seed=5)
        net.handshake()
        big = chat(1, "x" * 4000 + "ü" * 4000)  # 12 KB of UTF-8: about 11 packets
        net.send("client", net.client.send(big, net.now))
        net.run_until(lambda: net.messages("server"))
        self.assertEqual(net.messages("server"), [big])

    def test_only_the_lost_packet_is_resent(self):
        # Lose the client's 3rd packet with stream data once. Selective Repeat
        # resends that one only; Go-Back-N would resend it and every one after it.
        data_packets = []

        def drop_third(sender, datagram):
            if sender == "client" and carries_stream_data(datagram):
                data_packets.append(datagram)
                return len(data_packets) == 3
            return False

        net = FakeNetwork(drop=drop_third)
        net.handshake()
        for i in range(10):
            net.send("client", net.client.send(chat(i), net.now))  # one packet each
        net.run_until(lambda: len(net.messages("server")) == 10)
        self.assertEqual(net.messages("server"), [chat(i) for i in range(10)])
        self.assertEqual(len(data_packets), 11)  # 10 + 1 resent

    def test_window_limits_packets_in_flight(self):
        net = FakeNetwork(loss=1.0)  # nothing arrives, so nothing is ever ACKed
        net.client.state = State.ESTABLISHED
        for i in range(50):
            net.send("client", net.client.send(chat(i, "y" * 1000), net.now))
        self.assertEqual(net.client.in_flight(), config.INITIAL_CWND)  # CUBIC's first window

    def test_fault_fixed_window(self):
        net = FakeNetwork(loss=1.0)
        net.client.state = State.ESTABLISHED
        with mock.patch.object(faults, "CC_FIXED_WINDOW", 3):
            for i in range(50):
                net.send("client", net.client.send(chat(i, "y" * 1000), net.now))
        self.assertEqual(net.client.in_flight(), 3)

    def test_a_lost_packet_is_found_by_the_3_later_rule_before_its_timer(self):
        dropped = []

        def drop_third(sender, datagram):
            if sender == "client" and carries_stream_data(datagram) and len(dropped) < 3:
                dropped.append(datagram)
                return len(dropped) == 3
            return False

        net = FakeNetwork(drop=drop_third)  # 10 ms round trip
        net.handshake()
        start = net.now
        for i in range(10):
            net.send("client", net.client.send(chat(i), net.now))
        net.run_until(lambda: len(net.messages("server")) == 10)
        self.assertLess(net.now - start, config.MIN_RTO_S)  # the timer alone would wait >= 200 ms

    def test_damaged_packets_are_dropped_and_resent(self):
        net = FakeNetwork(seed=2)
        net.handshake()
        original_send = net.send

        def send_damaging(sender, datagrams):
            damaged = []
            for d in datagrams:
                if sender == "client" and net.random.random() < 0.3:
                    d = d[:-1] + bytes([d[-1] ^ 0x01])  # flip one bit of the tag
                damaged.append(d)
            original_send(sender, damaged)

        net.send = send_damaging
        for i in range(50):
            net.send("client", net.client.send(chat(i), net.now))
        net.run_until(lambda: len(net.messages("server")) == 50)
        self.assertEqual(net.messages("server"), [chat(i) for i in range(50)])

    def test_packet_from_another_address_is_dropped(self):
        net = FakeNetwork()
        net.handshake()
        datagram = net.client.send(chat(1), net.now)[0]
        out, events = net.server.on_packet(packet.parse_packet(datagram), ("127.6.6.6", 4444), net.now)
        self.assertEqual((out, events), ([], []))
        # The same packet from the right address is still accepted: it wasn't marked as seen.
        _, events = net.server.on_packet(packet.parse_packet(datagram), CLIENT_ADDR, net.now)
        self.assertEqual([e.msg for e in events], [chat(1)])

    def test_close_reaches_the_other_side(self):
        net = FakeNetwork()
        net.handshake()
        net.send("client", net.client.close(CloseReason.LOGOUT, net.now))
        net.run_until(lambda: net.server.state is State.CLOSED)
        self.assertEqual(net.events["server"][-1].kind, EventKind.CLOSED)
        self.assertEqual(net.events["server"][-1].reason, "logout")

    def test_file_stream_arrives_whole_once_with_fin_despite_loss(self):
        data = random.Random(4).randbytes(300_000)  # about 260 packets
        net = FakeNetwork(loss=0.2, dup=0.05, jitter=0.01, seed=9, channel=Channel.PEER_STREAM)
        net.handshake()
        net.write_file(data)
        net.run_until(lambda: net.fins("server"))
        self.assertEqual(net.file_bytes("server"), data)
        self.assertEqual(net.fins("server"), 1)

    def test_empty_file_is_just_a_fin(self):
        net = FakeNetwork(channel=Channel.PEER_STREAM)
        net.handshake()
        net.write_file(b"")
        net.run_until(lambda: net.fins("server"))
        self.assertEqual(net.file_bytes("server"), b"")

    def test_a_message_overtakes_queued_file_data(self):
        net = FakeNetwork(channel=Channel.PEER_STREAM)
        net.handshake()
        net.write_file(b"z" * 200_000)  # more than the window: most of it waits
        done = {"type": "FILE_DONE", "T": "00" * 8, "ok": True}
        net.send("client", net.client.send(done, net.now))
        net.run_until(lambda: net.fins("server"))
        kinds = [e.kind for e in net.events["server"] if e.kind is not EventKind.OPEN]
        self.assertLess(kinds.index(EventKind.MESSAGE), len(kinds) - 1)  # not last: it went ahead

    def test_chat_connections_have_no_file_stream(self):
        net = FakeNetwork()  # a client <-> server connection
        net.handshake()
        with self.assertRaises(KeyError):
            net.client.write(FILE_DATA, b"x", True, net.now)

    def test_rtt_estimate_follows_the_network(self):
        net = FakeNetwork(delay=0.05)  # 100 ms round trip
        net.handshake()
        for i in range(30):
            net.send("client", net.client.send(chat(i), net.now))
            net.run_until(lambda i=i: len(net.messages("server")) == i + 1 and not net.client.in_flight())
        self.assertAlmostEqual(net.client.rtt.estimated, 0.1, delta=0.03)


class PieceTests(unittest.TestCase):
    def test_range_set(self):
        s = RangeSet()
        for n in [0, 1, 2, 3, 4, 7, 8, 9, 6]:
            s.add(n)
        self.assertEqual(s.newest(10), ((6, 9), (0, 4)))
        self.assertIn(3, s)
        self.assertNotIn(5, s)
        s.add(5)
        self.assertEqual(s.newest(10), ((0, 9),))

    def test_range_set_forgets_the_oldest_gap(self):
        s = RangeSet()
        for n in range(0, 2 * (config.MAX_KEPT_RANGES + 10), 2):  # every other number: all gaps
            s.add(n)
        self.assertEqual(len(s.newest(10_000)), config.MAX_KEPT_RANGES)
        self.assertIn(1, s)  # an old gap was closed: a packet that late counts as a duplicate

    def test_recv_stream_puts_chunks_in_order(self):
        r = RecvStream()
        self.assertEqual(r.receive(6, b"world"), b"")
        self.assertEqual(r.receive(0, b"hello "), b"hello world")
        self.assertEqual(r.receive(0, b"hello "), b"")       # a resent copy: ignored
        self.assertEqual(r.receive(8, b"rld!!"), b"!!")      # overlaps: only the new bytes

    def test_send_stream_resends_lost_chunks_first_and_splits_them_if_needed(self):
        s = SendStream(0)
        s.write(b"abcdefghij", fin=True)
        self.assertEqual(s.take(4), (0, b"abcd", False))
        self.assertEqual(s.take(4), (4, b"efgh", False))
        s.resend(0, b"abcd", False)
        self.assertEqual(s.take(3), (0, b"abc", False))
        self.assertEqual(s.take(3), (3, b"d", False))
        self.assertEqual(s.take(3), (8, b"ij", True))  # the last byte carries FIN
        self.assertFalse(s.has_data())

    def test_recv_stream_reports_fin_once_all_bytes_are_in(self):
        r = RecvStream()
        self.assertEqual(r.receive(4, b"ef", fin=True), b"")
        self.assertFalse(r.take_fin())  # FIN seen, but bytes 0-3 are missing
        self.assertEqual(r.receive(0, b"abcd"), b"abcdef")
        self.assertTrue(r.take_fin())
        self.assertFalse(r.take_fin())  # only once

    def test_cubic_slow_start_then_cut_then_curve(self):
        cc = Cubic()
        cc.on_ack(10, now=0.0, rtt=0.01)
        self.assertEqual(cc.window(), 20)  # slow start: +1 per ACKed packet
        cc.on_loss(sent_time=0.5, now=1.0)
        self.assertEqual(cc.window(), 14)  # cut to 70 %
        self.assertAlmostEqual(cc.k, 15 ** (1 / 3))  # K = cbrt(20 * 0.3 / 0.4)
        cc.on_loss(sent_time=0.9, now=1.1)  # sent before the cut: the same loss event
        self.assertEqual(cc.window(), 14)
        cc.on_ack(14, now=1.0 + cc.k, rtt=0.0)  # K seconds after the cut: back at Wmax
        self.assertAlmostEqual(cc.cwnd, 20.0, places=5)
        cc.on_ack(20, now=1.0 + cc.k + 2, rtt=0.0)  # past Wmax: growing faster again
        self.assertGreater(cc.cwnd, 23)

    def test_cubic_never_goes_past_the_receivers_limit(self):
        cc = Cubic()
        for _ in range(20):
            cc.on_ack(cc.window(), now=0.0, rtt=0.01)
        self.assertEqual(cc.window(), config.SR_WINDOW)

    def test_rtt_estimator(self):
        rtt = RttEstimator()
        self.assertEqual(rtt.rto, config.INITIAL_RTO_S)
        rtt.sample(0.1)
        self.assertAlmostEqual(rtt.rto, 0.3)  # 0.1 + 4 * 0.05
        rtt.sample(0.1)
        self.assertAlmostEqual(rtt.estimated, 0.1)
        self.assertAlmostEqual(rtt.deviation, 0.0375)  # 0.75 * 0.05
        rtt.sample(0.001)
        self.assertGreaterEqual(rtt.rto, config.MIN_RTO_S)
        for _ in range(10):
            rtt.back_off()
        self.assertEqual(rtt.rto, config.MAX_RTO_S)


class EndpointTests(unittest.TestCase):
    """Real UDP sockets on loopback, with the fault switches turned on."""

    def setUp(self):
        self.server = UdpEndpoint(("127.0.0.1", 0))
        self.client = UdpEndpoint(("127.0.0.8", 0))
        self.server.start()
        self.client.start()
        self.server.expect(CONN_ID)

    def tearDown(self):
        self.client.stop()
        self.server.stop()

    def collect(self, inbox, count, timeout=20.0):
        got, end = [], time.monotonic() + timeout
        while len(got) < count:
            try:
                event = inbox.get(timeout=max(0.0, end - time.monotonic()))
            except queue.Empty:
                break
            if event.kind is EventKind.MESSAGE:
                got.append(event.msg)
        return got

    def open(self):
        self.client.connect(CONN_ID, self.server.address)
        for endpoint in (self.client, self.server):
            self.assertIs(endpoint.inbox.get(timeout=10).kind, EventKind.OPEN)

    def test_server_records_the_clients_made_up_address(self):
        self.open()
        self.assertEqual(self.server.connection(CONN_ID).peer, self.client.address)
        self.assertEqual(self.client.address[0], "127.0.0.8")

    def test_chat_arrives_in_order_through_every_fault_at_once(self):
        with mock.patch.object(faults, "UDP_LOSS_RATE", 0.2), \
             mock.patch.object(faults, "UDP_DUP_RATE", 0.1), \
             mock.patch.object(faults, "UDP_CORRUPT_RATE", 0.05), \
             mock.patch.object(faults, "UDP_JITTER_S", 0.01):
            self.open()
            sent = [chat(i, f"message {i}") for i in range(200)]
            for msg in sent:
                self.client.send(CONN_ID, msg)
            self.assertEqual(self.collect(self.server.inbox, 200), sent)

    def test_garbage_and_unknown_conn_ids_are_ignored(self):
        self.open()
        raw = self.client._sock
        raw.sendto(b"not a packet", self.server.address)
        raw.sendto(b"\x03" + b"\x00" * 40, self.server.address)  # unknown conn_id
        self.client.send(CONN_ID, chat(1))
        self.assertEqual(self.collect(self.server.inbox, 1), [chat(1)])

    def test_close_tells_the_other_side(self):
        self.open()
        self.client.close(CONN_ID)
        event = self.server.inbox.get(timeout=5)
        self.assertEqual((event.kind, event.reason), (EventKind.CLOSED, "logout"))
        self.assertIsNone(self.server.connection(CONN_ID))


if __name__ == "__main__":
    unittest.main()
