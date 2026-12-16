"""Presence: who is ONLINE for chat, and a version number for that list. Pure logic.

A user is ONLINE once their UDP handshake is done (before that the server
has no UDP address to send to), and OFFLINE when they log out or their
connection breaks. Every change adds 1 to `version`:

    PRESENCE_SNAPSHOT {version: 7, users: [alice, bob]}   the whole list
    PRESENCE {version: 8, user: carol, state: ONLINE}     one change

A client ignores a notice whose version is not newer than what it has,
and asks for a new snapshot (SNAPSHOT_REQ) if it sees a version skipped.
Only the router thread uses this, so it needs no lock.
"""


class Presence:
    def __init__(self) -> None:
        self.version = 0
        self._conn_of: dict[str, bytes] = {}  # user → their UDP conn_id

    def join(self, user: str, conn_id: bytes) -> dict:
        self._conn_of[user] = conn_id
        return self._notice(user, "ONLINE", "login")

    def leave(self, user: str, conn_id: bytes, reason: str) -> dict | None:
        """None if that connection was not the user's current one (already gone)."""
        if self._conn_of.get(user) != conn_id:
            return None
        del self._conn_of[user]
        return self._notice(user, "OFFLINE", reason)

    def conn_of(self, user: str) -> bytes | None:
        return self._conn_of.get(user)

    def users(self) -> list[str]:
        return sorted(self._conn_of)

    def snapshot(self) -> dict:
        return {"type": "PRESENCE_SNAPSHOT", "version": self.version, "users": self.users()}

    def _notice(self, user: str, state: str, reason: str) -> dict:
        self.version += 1
        return {"type": "PRESENCE", "version": self.version, "user": user,
                "state": state, "reason": reason}
