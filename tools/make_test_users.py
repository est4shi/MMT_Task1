"""Create 5 test accounts with random passwords, for people testing the app.

    python -m tools.make_test_users

* The server's account file (data/users.json) gets only salted hashes,
  as for any account made in the web UI.
* The plain passwords go into TEST_ACCOUNTS.txt in the project root, for
  humans. No program reads that file: the server only ever sees the hashes,
  so the file's path is kept here and not in common/config.py.
* Running it again gives the same 5 users new passwords. Accounts made in
  the web UI are kept.
"""

import secrets
import time
from pathlib import Path

from app.accounts import AccountStore
from common import config

TEST_USERS = ["alice", "bob", "carol", "dave", "erin"]
CREDENTIALS_FILE = config.PROJECT_ROOT / "TEST_ACCOUNTS.txt"

# No 0/o or 1/l/i, so a password copied by hand can't be misread.
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
PASSWORD_LENGTH = 10


def make_password() -> str:
    # secrets, not random: random is predictable and not meant for passwords.
    return "".join(secrets.choice(_ALPHABET) for _ in range(PASSWORD_LENGTH))


def make_test_users(store: AccountStore, names: list[str] = TEST_USERS) -> dict[str, str]:
    """Give each name a fresh random password in store. Returns {name: password}."""
    credentials = {}
    for name in names:
        password = make_password()
        store.set_password(name, password)
        credentials[name] = password
    return credentials


def write_credentials(path: Path, credentials: dict[str, str]) -> None:
    lines = [
        "TEST ACCOUNTS: for people testing the app. No program reads this file.",
        f"Made by: python -m tools.make_test_users   ({time.strftime('%Y-%m-%d %H:%M')})",
        "Running the tool again gives these users new passwords.",
        "",
        f"{'username':<10} password",
        f"{'-' * 8:<10} {'-' * PASSWORD_LENGTH}",
    ]
    lines += [f"{name:<10} {password}" for name, password in credentials.items()]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    credentials = make_test_users(AccountStore(config.USERS_FILE))
    write_credentials(CREDENTIALS_FILE, credentials)
    print(f"{len(credentials)} test users written to {config.USERS_FILE}")
    print(f"Their passwords are in {CREDENTIALS_FILE}")


if __name__ == "__main__":
    main()
