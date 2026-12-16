"""Tests for transport/: UDP packet header and the frames inside a packet.

Run from the project root: python -m unittest -v
"""

import unittest

from common import config
from common.errors import ProtocolError
from transport import frames, packet
from transport.frames import AckFrame, CloseFrame, CloseReason, PingFrame, StreamFrame
from transport.packet import PacketType

CONN_ID = bytes.fromhex("9f2c41d07ab3e815")
FAKE_SEALED = b"\x00" * 40 + b"T" * packet.TAG_SIZE  # stands in for ciphertext + tag


class PacketTests(unittest.TestCase):
    def test_size_budget_matches_the_plan(self):
        self.assertEqual(packet.HEADER.size, 17)
        self.assertEqual(packet.OVERHEAD, 33)
        self.assertEqual(packet.MAX_PLAINTEXT, 1167)
        self.assertEqual(frames.MAX_STREAM_DATA, 1152)

    def test_round_trip(self):
        header = packet.pack_header(PacketType.DATA, CONN_ID, 7)
        p = packet.parse_packet(packet.build_packet(header, FAKE_SEALED))
        self.assertEqual((p.type, p.conn_id, p.pkt_num, p.sealed),
                         (PacketType.DATA, CONN_ID, 7, FAKE_SEALED))
        self.assertEqual(p.header, header)  # same bytes the sender authenticated

    def test_too_short_is_rejected(self):
        with self.assertRaises(ProtocolError):
            packet.parse_packet(b"\x03" + b"\x00" * 31)  # 32 bytes, minimum is 33

    def test_too_long_is_rejected(self):
        with self.assertRaises(ProtocolError):
            packet.parse_packet(b"\x03" + b"\x00" * config.MAX_PACKET_SIZE)

    def test_unknown_type_is_rejected(self):
        header = packet.HEADER.pack(0x99, CONN_ID, 1)
        with self.assertRaises(ProtocolError):
            packet.parse_packet(header + FAKE_SEALED)

    def test_builder_refuses_an_oversized_packet(self):
        header = packet.pack_header(PacketType.DATA, CONN_ID, 1)
        with self.assertRaises(ValueError):
            packet.build_packet(header, b"x" * config.MAX_PACKET_SIZE)


class FrameTests(unittest.TestCase):
    def round_trip(self, frame_list):
        return frames.decode_frames(frames.encode_frames(frame_list))

    def test_stream_frame_round_trip_with_and_without_fin(self):
        sent = [StreamFrame(1, 0, b"abc"), StreamFrame(1, 3, b"def", fin=True)]
        self.assertEqual(self.round_trip(sent), sent)

    def test_full_stream_frame_fills_a_1200_byte_packet_exactly(self):
        payload = frames.encode_frames([StreamFrame(1, 0, b"x" * frames.MAX_STREAM_DATA)])
        self.assertEqual(packet.HEADER.size + len(payload) + packet.TAG_SIZE,
                         config.MAX_PACKET_SIZE)
        with self.assertRaises(ValueError):
            frames.encode_frames([StreamFrame(1, 0, b"x" * (frames.MAX_STREAM_DATA + 1))])

    def test_several_frames_in_one_packet(self):
        sent = [AckFrame(10, 5, ((8, 10), (1, 5))), PingFrame(), StreamFrame(0, 0, b"{}")]
        self.assertEqual(self.round_trip(sent), sent)

    def test_close_frame_round_trip(self):
        self.assertEqual(self.round_trip([CloseFrame(CloseReason.TIMEOUT)]),
                         [CloseFrame(CloseReason.TIMEOUT)])

    def test_cut_off_stream_data_is_rejected(self):
        payload = frames.encode_frames([StreamFrame(1, 0, b"abcdef")])
        with self.assertRaises(ProtocolError):
            frames.decode_frames(payload[:-2])

    def test_unknown_frame_type_is_rejected(self):
        with self.assertRaises(ProtocolError):
            frames.decode_frames(b"\x99")

    def test_empty_payload_is_rejected(self):
        with self.assertRaises(ProtocolError):
            frames.decode_frames(b"")

    def test_ack_with_bad_ranges_is_rejected(self):
        no_ranges = frames.ACK_HEADER.pack(frames.FrameType.ACK, 5, 0, 0)
        backwards = (frames.ACK_HEADER.pack(frames.FrameType.ACK, 5, 0, 1)
                     + frames.ACK_RANGE.pack(4, 2))
        beyond_largest = (frames.ACK_HEADER.pack(frames.FrameType.ACK, 5, 0, 1)
                          + frames.ACK_RANGE.pack(1, 9))
        for payload in [no_ranges, backwards, beyond_largest]:
            with self.subTest(payload=payload), self.assertRaises(ProtocolError):
                frames.decode_frames(payload)

    def test_unknown_close_reason_is_rejected(self):
        with self.assertRaises(ProtocolError):
            frames.decode_frames(bytes([frames.FrameType.CLOSE, 9]))


if __name__ == "__main__":
    unittest.main()
