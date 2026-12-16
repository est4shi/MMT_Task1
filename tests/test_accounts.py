"""Tests for app/accounts.py and tools/make_test_users.py.

Run from the project root: python -m unittest -v
Each test uses its own temporary folder, so the real data/users.json is never touched.
"""

import tempfile
import unittest
from pathlib import Path

from app.accounts import AccountError, AccountStore
from tools import make_test_users as tool


class AccountStoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "users.json"
        self.store = AccountStore(self.path)

    def tearDown(self):
        self._tmp.cleanup()

    def test_register_then_log_in(self):
        self.assertEqual(self.store.register("alice", "correct horse"), "alice")
        self.assertEqual(self.store.verify("alice", "correct horse"), "alice")
        self.assertIsNone(self.store.verify("alice", "wrong password"))

    def test_unknown_user_cannot_log_in(self):
        self.assertIsNone(self.store.verify("nobody", "whatever1"))

    def test_names_ignore_case_and_spaces(self):
        self.store.register("  Alice ", "correct horse")
        self.assertEqual(self.store.verify("ALICE", "correct horse"), "alice")
        with self.assertRaises(AccountError) as err:
            self.store.register("alice", "another one")
        self.assertEqual(err.exception.reason, "taken")

    def test_bad_names_are_refused(self):
        for name in ["", "ab", "x" * 17, "has space", "a-b", "a/b", "chào", "all", "ALL"]:
            with self.subTest(name=name), self.assertRaises(AccountError) as err:
                self.store.register(name, "correct horse")
            self.assertEqual(err.exception.reason, "invalid_name")

    def test_short_password_is_refused(self):
        with self.assertRaises(AccountError) as err:
            self.store.register("bob", "short")
        self.assertEqual(err.exception.reason, "weak_password")

    def test_accounts_survive_a_restart(self):
        self.store.register("alice", "correct horse")
        reloaded = AccountStore(self.path)  # like the server starting again
        self.assertEqual(reloaded.verify("alice", "correct horse"), "alice")

    def test_file_holds_no_password(self):
        self.store.register("alice", "correct horse")
        text = self.path.read_text(encoding="utf-8")
        self.assertNotIn("correct horse", text)
        self.assertIn('"salt"', text)

    def test_name_limits(self):
        self.assertEqual(self.store.register("bob", "correct horse"), "bob")  # 3 is enough
        self.assertEqual(self.store.register("a_" + "x" * 14, "correct horse"), "a_" + "x" * 14)

    def test_same_password_gives_different_hashes(self):
        self.store.register("alice", "same password")
        self.store.register("bob", "same password")
        raw = AccountStore(self.path)._users
        self.assertNotEqual(raw["alice"]["hash"], raw["bob"]["hash"])  # random salt


class TestUserToolTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.folder = Path(self._tmp.name)
        self.store = AccountStore(self.folder / "users.json")

    def tearDown(self):
        self._tmp.cleanup()

    def test_makes_five_users_that_can_log_in(self):
        credentials = tool.make_test_users(self.store)
        self.assertEqual(list(credentials), tool.TEST_USERS)
        self.assertEqual(len(set(credentials.values())), 5)  # each its own password
        for name, password in credentials.items():
            self.assertEqual(self.store.verify(name, password), name)

    def test_running_again_changes_passwords_but_keeps_other_accounts(self):
        self.store.register("webuser", "made in the web ui")
        first = tool.make_test_users(self.store)
        second = tool.make_test_users(self.store)
        self.assertIsNone(self.store.verify("alice", first["alice"]))
        self.assertEqual(self.store.verify("alice", second["alice"]), "alice")
        self.assertEqual(self.store.verify("webuser", "made in the web ui"), "webuser")

    def test_credentials_file_lists_every_user_and_password(self):
        credentials = tool.make_test_users(self.store)
        path = self.folder / "TEST_ACCOUNTS.txt"
        tool.write_credentials(path, credentials)
        text = path.read_text(encoding="utf-8")
        for name, password in credentials.items():
            self.assertIn(f"{name:<10} {password}", text)


if __name__ == "__main__":
    unittest.main()
