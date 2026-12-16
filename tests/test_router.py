"""Step 5 tests for routing: the router on a mock transport, no network at all.

Events are handed to router.handle() directly, in the order a real
endpoint would queue them, and MockTransport records what would be sent.

Run from the project root: python -m unittest -v
"""

import logging
import queue
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from app.accounts import AccountStore
from app.chat import ChatRoom
from app.mock_transport import MockTransport
from app.router import Router
from app.sessions import SessionTable
from common import config, faults, messages
from common.messages import Channel
from transport.conn import Event, EventKind


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())


class RouterTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.accounts = AccountStore(Path(self._tmp.name) / "users.json")
        for name in ["alice", "bob", "carol"]:
            self.accounts.register(name, "long-enough-pw")
        self.sessions = SessionTable()
        self.net = MockTransport()
        self.router = Router(self.accounts, self.sessions, self.net, queue.Queue())
        self.conn = {}

    def tearDown(self):
        self._tmp.cleanup()

    def online(self, user, port=50000):
        """Log user in (TCP) and finish their UDP handshake."""
        session = self.sessions.add(user, f"127.0.0.{len(self.conn) + 2}", port)
        self.conn[user] = session.conn_id
        self.router.handle(Event(EventKind.OPEN, session.conn_id, addr=(session.ip, port + 1)))
        return session

    def everyone_online(self):
        for user in ["alice", "bob", "carol"]:
            self.online(user)
        for user in ["alice", "bob", "carol"]:
            self.got(user)  # clear snapshots and presence notices

    def say(self, user, text, cid="c1"):
        self.router.handle(Event(EventKind.MESSAGE, self.conn[user],
                                 msg={"type": "MSG_BCAST", "cid": cid, "text": text}))

    def tell(self, user, to, text, cid="c1"):
        self.router.handle(Event(EventKind.MESSAGE, self.conn[user],
                                 msg={"type": "MSG_PRIV", "cid": cid, "to": to, "text": text}))

    def got(self, user):
        msgs = self.net.take(self.conn[user])
        for msg in msgs:  # everything the router sends must be a valid stream-0 message
            messages.validate(msg, Channel.SERVER_STREAM)
        return msgs

    def test_joining_user_gets_snapshot_then_others_get_presence(self):
        self.online("alice")
        self.got("alice")
        bob = self.online("bob")
        self.assertEqual(self.got("bob"), [{"type": "PRESENCE_SNAPSHOT", "version": 2,
                                            "users": ["alice", "bob"]}])
        [notice] = self.got("alice")
        self.assertEqual((notice["user"], notice["state"], notice["version"]), ("bob", "ONLINE", 2))
        self.assertEqual(bob.udp_port, 50001)  # the online table now has the UDP port

    def test_broadcast_reaches_everyone_and_the_sender_copy_carries_cid(self):
        self.everyone_online()
        self.say("alice", "hello", cid="a1")
        [to_alice], [to_bob], [to_carol] = self.got("alice"), self.got("bob"), self.got("carol")
        self.assertEqual((to_bob["from"], to_bob["to"], to_bob["text"]), ("alice", "ALL", "hello"))
        self.assertEqual(to_alice["cid"], "a1")  # delivery confirmation
        self.assertNotIn("cid", to_bob)
        self.assertEqual(to_bob, to_carol)
        self.assertEqual(to_alice["chat_id"], to_bob["chat_id"])

    def test_chat_ids_give_everyone_the_same_order(self):
        self.online("alice")
        self.online("bob")
        self.got("alice"), self.got("bob")
        self.say("alice", "one")
        self.say("bob", "two")
        self.tell("alice", "bob", "three")
        ids = [m["chat_id"] for m in self.got("bob")]
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(set(ids)), 3)

    def test_private_message_goes_to_two_people_only(self):
        self.everyone_online()
        self.tell("alice", "Bob", "secret", cid="p1")  # names ignore case
        [to_bob] = self.got("bob")
        self.assertEqual((to_bob["from"], to_bob["to"], to_bob["text"]), ("alice", "bob", "secret"))
        self.assertEqual(self.got("alice")[0]["cid"], "p1")
        self.assertEqual(self.got("carol"), [])

    def test_private_message_to_offline_or_unknown_user_fails(self):
        self.online("alice")
        self.got("alice")
        self.tell("alice", "carol", "hi", cid="p1")    # has an account, not online
        self.tell("alice", "nobody", "hi", cid="p2")   # no such account
        self.tell("alice", "ALL", "hi", cid="p3")      # reserved, never a user
        reasons = [(m["cid"], m["reason"]) for m in self.got("alice")]
        self.assertEqual(reasons, [("p1", "offline"), ("p2", "unknown_user"), ("p3", "unknown_user")])

    def test_empty_or_too_long_text_fails(self):
        self.online("alice")
        self.got("alice")
        self.say("alice", "   ", cid="e1")
        self.say("alice", "x" * (config.MAX_CHAT_TEXT + 1), cid="e2")
        self.assertEqual([m["reason"] for m in self.got("alice")], ["invalid", "invalid"])

    def test_late_joiner_gets_the_last_50_global_messages_but_no_private_ones(self):
        self.online("alice")
        self.online("bob")
        for i in range(60):
            self.say("alice", f"m{i}")
        self.tell("alice", "bob", "secret")
        carol = self.online("carol")
        msgs = self.got("carol")
        self.assertEqual(msgs[0]["type"], "PRESENCE_SNAPSHOT")
        history = msgs[1:]
        self.assertEqual([m["text"] for m in history], [f"m{i}" for i in range(10, 60)])
        self.assertTrue(all("cid" not in m for m in history))

    def test_logout_makes_user_offline_for_the_others(self):
        self.online("alice")
        bob = self.online("bob")
        self.got("alice")
        self.router.logged_out(bob, "logout")
        self.router.handle(self.router.events.get_nowait())
        [notice] = self.got("alice")
        self.assertEqual((notice["user"], notice["state"], notice["reason"]),
                         ("bob", "OFFLINE", "logout"))
        self.assertIn(bob.conn_id, self.net.closed)  # bob's UDP connection is closed too
        self.assertEqual(self.router.presence.users(), ["alice"])

    def test_udp_close_and_tcp_logout_give_one_offline_notice(self):
        self.online("alice")
        bob = self.online("bob")
        self.got("alice")
        self.router.handle(Event(EventKind.CLOSED, bob.conn_id, reason="logout"))  # UDP CLOSE
        self.router.handle(Event(EventKind.CLOSED, bob.conn_id, reason="logout"))  # then TCP
        self.assertEqual(len(self.got("alice")), 1)

    def test_handshake_after_logout_is_closed_without_presence(self):
        session = self.sessions.add("alice", "127.0.0.2", 50000)
        self.sessions.remove(session)  # logged out before the UDP handshake arrived
        self.router.handle(Event(EventKind.OPEN, session.conn_id, addr=("127.0.0.2", 50001)))
        self.assertEqual(self.router.presence.users(), [])
        self.assertIn(session.conn_id, self.net.closed)

    def test_messages_from_a_connection_that_is_not_online_are_ignored(self):
        self.online("alice")
        self.got("alice")
        self.router.handle(Event(EventKind.MESSAGE, b"\x01" * 8,
                                 msg={"type": "MSG_BCAST", "cid": "x", "text": "spoof"}))
        self.assertEqual(self.got("alice"), [])

    def test_snapshot_request(self):
        self.online("alice")
        self.got("alice")
        self.router.handle(Event(EventKind.MESSAGE, self.conn["alice"], msg={"type": "SNAPSHOT_REQ"}))
        self.assertEqual(self.got("alice")[0]["users"], ["alice"])

    def test_fault_no_echo(self):
        self.online("alice")
        self.online("bob")
        self.got("alice"), self.got("bob")
        with mock.patch.object(faults, "SERVER_NO_ECHO", True):
            self.say("alice", "hello")
        self.assertEqual(self.got("alice"), [])  # no confirmation
        self.assertEqual(len(self.got("bob")), 1)

    def test_router_thread_runs_until_stopped(self):
        self.online("alice")
        self.router.stop()
        self.router.run()  # returns at the stop marker instead of blocking


class ChatRoomTests(unittest.TestCase):
    def test_history_keeps_only_the_newest(self):
        room = ChatRoom(history_size=3)
        for i in range(5):
            room.broadcast("alice", str(i), f"m{i}", ["alice"])
        self.assertEqual([c["text"] for c in room.history()], ["m2", "m3", "m4"])

    def test_private_message_to_yourself_is_delivered_once(self):
        room = ChatRoom()
        self.assertEqual(len(room.private("alice", "alice", "c1", "note to self")), 1)


if __name__ == "__main__":
    unittest.main()
