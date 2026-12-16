"""Tests for common/: length-prefixed framing and JSON messages.

Run from the project root: python -m unittest -v
"""

import json
import unittest

from common import config, messages
from common.errors import ProtocolError
from common.framing import LENGTH, FrameReader, encode_frame
from common.messages import Channel

KEY = "ab" * 32   # a valid 32-byte value written as hex
ID8 = "01" * 8

AUTH = {"type": "AUTH", "user": "alice", "pw": "s3cret"}
CHAT = {"type": "CHAT", "chat_id": 42, "from": "alice", "to": "ALL",
        "text": "xin chào mọi người", "ts": 1761379260.1}


class FramingTests(unittest.TestCase):
    def test_round_trip(self):
        self.assertEqual(FrameReader().feed(encode_frame(b"hello")), [b"hello"])

    def test_frame_arriving_one_byte_at_a_time(self):
        # TCP may hand us any number of bytes per recv(); worst case is one.
        data = encode_frame(b"hello")
        reader = FrameReader()
        results = [reader.feed(data[i:i + 1]) for i in range(len(data))]
        self.assertTrue(all(r == [] for r in results[:-1]))
        self.assertEqual(results[-1], [b"hello"])

    def test_several_frames_in_one_recv(self):
        data = encode_frame(b"one") + encode_frame(b"two") + encode_frame(b"three")
        self.assertEqual(FrameReader().feed(data), [b"one", b"two", b"three"])

    def test_largest_allowed_frame(self):
        body = b"x" * config.MAX_FRAME_BODY
        self.assertEqual(FrameReader().feed(encode_frame(body)), [body])

    def test_oversized_length_is_rejected_from_the_length_alone(self):
        # Only the 4 length bytes are sent: the reader must not wait for 10 MB.
        with self.assertRaises(ProtocolError):
            FrameReader().feed(LENGTH.pack(10_000_000))

    def test_zero_length_is_rejected(self):
        with self.assertRaises(ProtocolError):
            FrameReader().feed(LENGTH.pack(0))

    def test_encoder_refuses_empty_and_oversized_bodies(self):
        with self.assertRaises(ValueError):
            encode_frame(b"")
        with self.assertRaises(ValueError):
            encode_frame(b"x" * (config.MAX_FRAME_BODY + 1))


class MessageTests(unittest.TestCase):
    def test_round_trip_tcp_message(self):
        data = messages.encode(AUTH, Channel.TCP)
        self.assertEqual(messages.decode(data, Channel.TCP), AUTH)

    def test_round_trip_keeps_unicode(self):
        data = messages.encode(CHAT, Channel.SERVER_STREAM)
        self.assertIn("chào".encode("utf-8"), data)  # real UTF-8, not \u escapes
        self.assertEqual(messages.decode(data, Channel.SERVER_STREAM), CHAT)

    def test_message_on_the_wrong_channel_is_rejected(self):
        # CHAT belongs on UDP stream 0, never on the TCP control channel.
        data = json.dumps(CHAT).encode()
        with self.assertRaises(ProtocolError):
            messages.decode(data, Channel.TCP)

    def test_unknown_type_is_rejected(self):
        with self.assertRaises(ProtocolError):
            messages.decode(b'{"type": "HACK"}', Channel.TCP)

    def test_missing_field_is_rejected(self):
        with self.assertRaises(ProtocolError):
            messages.decode(b'{"type": "AUTH", "user": "alice"}', Channel.TCP)

    def test_hex_fields_must_have_the_exact_size(self):
        good = {"type": "AUTH_OK", "user": "alice", "conn_id": ID8, "S": KEY, "udp_port": 9001}
        messages.validate(good, Channel.TCP)
        for bad_value in ["ab" * 31, "AB" * 32, "zz" * 32, 12345]:
            with self.subTest(S=bad_value), self.assertRaises(ProtocolError):
                messages.validate({**good, "S": bad_value}, Channel.TCP)

    def test_bool_is_not_accepted_as_a_number(self):
        bad = {"type": "AUTH_OK", "user": "alice", "conn_id": ID8, "S": KEY, "udp_port": True}
        with self.assertRaises(ProtocolError):
            messages.validate(bad, Channel.TCP)

    def test_optional_field_is_checked_when_present(self):
        offer = {"type": "FILE_OFFER", "file_id": "f1", "to": "bob", "name": "a.pdf",
                 "size": 1000, "sha256": KEY}
        messages.validate(offer, Channel.TCP)
        messages.validate({**offer, "resume_of": "f0"}, Channel.TCP)
        with self.assertRaises(ProtocolError):
            messages.validate({**offer, "resume_of": 7}, Channel.TCP)

    def test_presence_state_must_be_online_or_offline(self):
        msg = {"type": "PRESENCE", "version": 3, "user": "bob", "state": "AWAY", "reason": ""}
        with self.assertRaises(ProtocolError):
            messages.validate(msg, Channel.SERVER_STREAM)

    def test_fail_reasons_come_from_a_fixed_list(self):
        messages.validate({"type": "AUTH_FAIL", "reason": "already_online"}, Channel.TCP)
        with self.assertRaises(ProtocolError):
            messages.validate({"type": "AUTH_FAIL", "reason": "taken"}, Channel.TCP)

    def test_not_an_object_or_not_json_is_rejected(self):
        for data in [b"[1, 2]", b"{not json", b"\xff\xfe"]:
            with self.subTest(data=data), self.assertRaises(ProtocolError):
                messages.decode(data, Channel.TCP)

    def test_encoder_refuses_an_invalid_message(self):
        with self.assertRaises(ProtocolError):
            messages.encode({"type": "AUTH", "user": "alice"}, Channel.TCP)


if __name__ == "__main__":
    unittest.main()
