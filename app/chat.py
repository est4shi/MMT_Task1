"""The chat room: chat ids, history, and who gets each message. Pure logic.

No sockets and no threads: only the router thread calls this, so it needs
no lock, and tests can call it directly.

    broadcast   alice: "hi"        → CHAT #42 to everyone online, alice's copy with her cid
    private     alice → bob: "hi"  → CHAT #43 to bob, and to alice with her cid

The copy with `cid` is the sender's delivery confirmation: it proves the
server accepted the message and gave it its place (#42) in the order.
"""

import time
from collections import deque

from common import config

ALL = "ALL"  # the global chat in CHAT.to; no account may have this name


def valid_text(text: str) -> bool:
    return 0 < len(text) <= config.MAX_CHAT_TEXT and not text.isspace()


class ChatRoom:
    def __init__(self, history_size: int = config.CHAT_HISTORY) -> None:
        self._next_id = 1
        # Only global messages are kept. deque(maxlen) drops the oldest by itself.
        self._history: deque[dict] = deque(maxlen=history_size)

    def broadcast(self, sender: str, cid: str, text: str,
                  online: list[str]) -> list[tuple[str, dict]]:
        """A global message. Returns (user, CHAT) for every online user."""
        chat = self._new_chat(sender, ALL, text)
        self._history.append(chat)
        return [(user, {**chat, "cid": cid} if user == sender else chat) for user in online]

    def private(self, sender: str, to: str, cid: str, text: str) -> list[tuple[str, dict]]:
        """A private message: one copy for the receiver, one (with cid) for the sender.
        Never stored, so it is never replayed to anyone."""
        chat = self._new_chat(sender, to, text)
        copies = [(to, chat)] if to != sender else []
        return copies + [(sender, {**chat, "cid": cid})]

    def history(self) -> list[dict]:
        """The last CHAT_HISTORY global messages, oldest first, for someone just joining."""
        return list(self._history)

    def _new_chat(self, sender: str, to: str, text: str) -> dict:
        chat = {"type": "CHAT", "chat_id": self._next_id, "from": sender, "to": to,
                "text": text, "ts": time.time()}
        self._next_id += 1
        return chat
