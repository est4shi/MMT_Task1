"""Server-side account store: usernames and salted password hashes.

The server never stores a password, only scrypt(password, salt). Someone who
copies data/users.json still can't read the passwords out of it, and the
random salt means two users with the same password get different hashes.

File format (data/users.json):
    {"version": 1,
     "users": {"alice": {"salt": "<32 hex>", "hash": "<64 hex>",
                         "n": 16384, "r": 8, "p": 1, "created": 1761379200.5}}}
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

from common import config

SALT_SIZE = 16
HASH_SIZE = 32
# Names are lowercased first, so "Alice" and "alice" are the same account.
_NAME_RE = re.compile(r"[a-z0-9_]+")
RESERVED_NAMES = {"all"}  # "ALL" means the global chat in CHAT.to


class AccountError(Exception):
    """An account can't be created. .reason is the code sent back in REGISTER_FAIL."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def normalize(name: str) -> str:
    return name.strip().lower()


def check_name(name: str) -> None:
    """name must already be normalized."""
    if (not config.MIN_USERNAME <= len(name) <= config.MAX_USERNAME
            or not _NAME_RE.fullmatch(name) or name in RESERVED_NAMES):
        raise AccountError("invalid_name")


def check_password(pw: str) -> None:
    if not config.MIN_PASSWORD <= len(pw) <= config.MAX_PASSWORD:
        raise AccountError("weak_password")


def hash_password(pw: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=HASH_SIZE)


class AccountStore:
    """All accounts, loaded from and saved to one JSON file. Safe to share between threads.

    One lock guards the dict and the file. Saving happens while holding it,
    the one exception to "no disk I/O under a lock": accounts only change on
    registration, which is rare, and two saves must never interleave or a
    new account could be lost. The slow part, hashing, runs outside the lock.
    """

    def __init__(self, path: Path = config.USERS_FILE) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._users: dict[str, dict] = {}
        if self._path.exists():
            self._users = json.loads(self._path.read_text(encoding="utf-8"))["users"]

    def register(self, name: str, pw: str) -> str:
        """Create a new account (web sign-up). Returns the stored name."""
        name = normalize(name)
        check_name(name)
        check_password(pw)
        record = _new_record(pw)
        with self._lock:
            if name in self._users:
                raise AccountError("taken")
            self._users[name] = record
            self._save()
        return name

    def set_password(self, name: str, pw: str) -> str:
        """Create the account, or give it a new password if it exists.
        Used by tools/make_test_users.py, never by the server."""
        name = normalize(name)
        check_name(name)
        check_password(pw)
        record = _new_record(pw)
        with self._lock:
            self._users[name] = record
            self._save()
        return name

    def verify(self, name: str, pw: str) -> str | None:
        """Return the stored name if pw is right for this account, else None."""
        name = normalize(name)
        with self._lock:
            record = self._users.get(name)
        if record is None:
            # Hash anyway, so "no such user" takes as long as "wrong password":
            # the reply time doesn't tell an outsider which names exist.
            _new_record(pw)
            return None
        expected = bytes.fromhex(record["hash"])
        actual = hash_password(pw, bytes.fromhex(record["salt"]),
                               record["n"], record["r"], record["p"])
        # compare_digest takes the same time wherever the bytes differ, so the
        # reply time gives no hint of how close a guess was.
        return name if hmac.compare_digest(actual, expected) else None

    def exists(self, name: str) -> bool:
        with self._lock:
            return normalize(name) in self._users

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._users)

    def _save(self) -> None:
        """Write the file atomically: write a temporary file, then swap it in.
        A crash halfway leaves the old file intact, never half a file."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "users": self._users}, indent=2),
                       encoding="utf-8")
        os.replace(tmp, self._path)


def _new_record(pw: str) -> dict:
    salt = secrets.token_bytes(SALT_SIZE)
    n, r, p = config.SCRYPT_N, config.SCRYPT_R, config.SCRYPT_P
    return {
        "salt": salt.hex(),
        "hash": hash_password(pw, salt, n, r, p).hex(),
        "n": n, "r": r, "p": p,  # stored, so old hashes still check if config changes
        "created": time.time(),
    }
