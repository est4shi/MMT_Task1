"""Step 3 tests: sign-up and login over the wire, the online table, logout
and clean-up however a user leaves.

Run from the project root: python -m unittest -v
"""

import logging
import threading
import unittest
from unittest import mock

from app import client_tcp
from app.client_tcp import LoginRefused
from app.sessions import SessionTable
from common import config, faults
from tests.helpers import ServerTestCase, wait_for

PW = "alice-password"


def setUpModule():
    logging.getLogger().addHandler(logging.NullHandler())  # see test_handshake.py


class SessionTableTests(unittest.TestCase):
    def setUp(self):
        self.table = SessionTable()

    def test_add_find_remove(self):
        session = self.table.add("alice", "127.0.0.5", 50000)
        self.assertEqual((len(session.conn_id), len(session.key)), (8, 32))
        self.assertIs(self.table.by_user("alice"), session)
        self.assertIs(self.table.by_conn_id(session.conn_id), session)
        self.assertTrue(self.table.remove(session))
        self.assertFalse(self.table.remove(session))  # already gone
        self.assertIsNone(self.table.by_user("alice"))
        self.assertIsNone(self.table.by_conn_id(session.conn_id))

    def test_same_user_twice_is_refused(self):
        self.assertIsNotNone(self.table.add("alice", "127.0.0.5", 50000))
        self.assertIsNone(self.table.add("alice", "127.0.0.6", 50001))

    def test_every_login_gets_its_own_conn_id_and_key(self):
        sessions = [self.table.add(f"user{i}", "127.0.0.5", 50000 + i) for i in range(50)]
        self.assertEqual(len({s.conn_id for s in sessions}), 50)
        self.assertEqual(len({s.key for s in sessions}), 50)

    def test_online_list_is_sorted_by_name(self):
        for name in ["carol", "alice", "bob"]:
            self.table.add(name, "127.0.0.5", 50000)
        self.assertEqual([s.user for s in self.table.online()], ["alice", "bob", "carol"])

    def test_removing_an_old_session_keeps_the_new_one(self):
        old = self.table.add("alice", "127.0.0.5", 50000)
        self.table.remove(old)
        new = self.table.add("alice", "127.0.0.6", 50001)
        self.assertFalse(self.table.remove(old))
        self.assertIs(self.table.by_user("alice"), new)

    def test_only_one_of_many_simultaneous_logins_wins(self):
        # 20 threads log alice in at the same moment, as 20 client threads could.
        barrier = threading.Barrier(20)
        results = []

        def try_login(i):
            barrier.wait()  # every thread calls add() at once
            results.append(self.table.add("alice", f"127.0.0.{i + 2}", 50000))

        threads = [threading.Thread(target=try_login, args=(i,)) for i in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(r is not None for r in results), 1)


class LoginTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        self.accounts.register("alice", PW)

    def assert_server_hung_up(self, channel):
        with self.assertRaises(ConnectionError):
            channel.recv(timeout=2)
        channel.close()

    def test_login_puts_the_user_in_the_online_table(self):
        channel = self.connect("127.0.0.7")
        session = client_tcp.login(channel, "alice", PW)
        self.assertEqual((session.user, session.udp_port), ("alice", config.SERVER_UDP_PORT))
        row = self.server.sessions.by_user("alice")
        # The server tracks the user's real IP and port, and the same conn_id and key.
        self.assertEqual((row.ip, row.tcp_port), channel.sock.getsockname()[:2])
        self.assertEqual((row.conn_id, row.key), (session.conn_id, session.key))
        client_tcp.logout(channel)

    def test_server_log_shows_who_is_online(self):
        with self.assertLogs("server.tcp", "INFO") as logs:
            channel = self.connect("127.0.0.7")
            client_tcp.login(channel, "alice", PW)
            port = channel.sock.getsockname()[1]
            client_tcp.logout(channel)
            wait_for(lambda: any("online now (0)" in line for line in logs.output))
        self.assertTrue(any(f"online now (1): alice 127.0.0.7 tcp:{port} udp:-" in line
                            for line in logs.output))

    def test_names_ignore_case(self):
        channel = self.connect()
        self.assertEqual(client_tcp.login(channel, "ALICE", PW).user, "alice")
        client_tcp.logout(channel)

    def test_logout_removes_the_user(self):
        channel = self.connect()
        client_tcp.login(channel, "alice", PW)
        client_tcp.logout(channel)
        wait_for(lambda: self.server.sessions.by_user("alice") is None)

    def test_wrong_password_and_unknown_user_get_the_same_answer(self):
        for user, pw in [("alice", "wrong-password"), ("nobody", PW)]:
            with self.subTest(user=user):
                channel = self.connect()
                with self.assertRaises(LoginRefused) as err:
                    client_tcp.login(channel, user, pw)
                self.assertEqual(err.exception.reason, "bad_credentials")
                self.assert_server_hung_up(channel)
        self.assertEqual(self.server.sessions.online(), [])

    def test_register_then_login_on_the_same_connection(self):
        channel = self.connect()
        self.assertEqual(client_tcp.register(channel, " Dave_1 ", "dave-password"), "dave_1")
        self.assertEqual(client_tcp.login(channel, "dave_1", "dave-password").user, "dave_1")
        client_tcp.logout(channel)
        self.assertIn("dave_1", self.accounts.names())  # saved for next time

    def test_refused_sign_ups_keep_the_connection_open(self):
        channel = self.connect()
        for user, pw, reason in [("alice", "long enough", "taken"),
                                 ("a b", "long enough", "invalid_name"),
                                 ("newuser", "short", "weak_password")]:
            with self.subTest(reason=reason), self.assertRaises(LoginRefused) as err:
                client_tcp.register(channel, user, pw)
            self.assertEqual(err.exception.reason, reason)
        client_tcp.login(channel, "alice", PW)  # same connection, still usable
        client_tcp.logout(channel)

    def test_second_login_of_an_online_user_is_refused(self):
        first = self.connect("127.0.0.7")
        client_tcp.login(first, "alice", PW)
        second = self.connect("127.0.0.8")  # served by its own thread (step 4)
        with self.assertRaises(LoginRefused) as err:
            client_tcp.login(second, "alice", PW)
        self.assertEqual(err.exception.reason, "already_online")
        self.assert_server_hung_up(second)
        self.assertEqual(self.server.sessions.by_user("alice").ip, "127.0.0.7")  # untouched
        client_tcp.logout(first)

    def test_wrong_password_does_not_reveal_that_a_user_is_online(self):
        first = self.connect("127.0.0.7")
        client_tcp.login(first, "alice", PW)
        second = self.connect("127.0.0.8")
        with self.assertRaises(LoginRefused) as err:
            client_tcp.login(second, "alice", "wrong-password")
        self.assertEqual(err.exception.reason, "bad_credentials")
        second.close()
        client_tcp.logout(first)

    def test_auth_again_after_login_is_a_protocol_error(self):
        channel = self.connect()
        client_tcp.login(channel, "alice", PW)
        channel.send({"type": "AUTH", "user": "alice", "pw": PW})
        self.assert_server_hung_up(channel)
        wait_for(lambda: self.server.sessions.online() == [])

    # --- fault switches -------------------------------------------------------

    def test_fault_wrong_password(self):
        with mock.patch.object(faults, "CLIENT_WRONG_PASSWORD", True):
            channel = self.connect()
            with self.assertRaises(LoginRefused) as err:
                client_tcp.login(channel, "alice", PW)
        self.assertEqual(err.exception.reason, "bad_credentials")
        channel.close()

    def test_fault_logout_before_auth_is_an_invalid_request(self):
        with mock.patch.object(faults, "CLIENT_SKIP_AUTH", True):
            channel = self.connect()
            with self.assertRaises(LoginRefused) as err:
                client_tcp.login(channel, "alice", PW)
        self.assertEqual(err.exception.reason, "invalid_request")
        self.assert_server_hung_up(channel)

    def test_fault_quitting_without_logout_still_marks_the_user_offline(self):
        with mock.patch.object(faults, "CLIENT_QUIT_WITHOUT_LOGOUT", True):
            channel = self.connect()
            client_tcp.login(channel, "alice", PW)
            client_tcp.logout(channel)  # closes without sending LOGOUT
        wait_for(lambda: self.server.sessions.by_user("alice") is None)

    def test_fault_slow_auth_ok_client_gives_up_and_server_cleans_up(self):
        with mock.patch.object(config, "REPLY_TIMEOUT_S", 0.3), \
             mock.patch.object(faults, "SERVER_AUTH_DELAY_S", 0.6):
            channel = self.connect()
            with self.assertRaises(TimeoutError):
                client_tcp.login(channel, "alice", PW)
            channel.close()
            wait_for(lambda: self.server.sessions.online() == [])

    def test_fault_stale_session_blocks_the_next_login(self):
        with mock.patch.object(faults, "SERVER_KEEP_STALE_SESSION", True), \
             self.assertLogs("server.tcp", "INFO") as logs:
            channel = self.connect()
            client_tcp.login(channel, "alice", PW)
            client_tcp.logout(channel)
            wait_for(lambda: any("stays in the online table" in line for line in logs.output))
            channel = self.connect()
            with self.assertRaises(LoginRefused) as err:
                client_tcp.login(channel, "alice", PW)
        self.assertEqual(err.exception.reason, "already_online")
        channel.close()


if __name__ == "__main__":
    unittest.main()
