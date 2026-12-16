"""A stand-in for UdpEndpoint, so the router can be tested without any network.

It has the two methods the router uses and records what they were asked to
do. With it, routing (role B's part) can be built and tested before or
apart from the UDP transport (role A's part).
"""


class MockTransport:
    def __init__(self) -> None:
        self.sent: list[tuple[bytes, dict]] = []  # (conn_id, message), in order
        self.closed: list[bytes] = []

    def send(self, conn_id: bytes, msg: dict) -> bool:
        self.sent.append((conn_id, msg))
        return True

    def close(self, conn_id: bytes, reason=None) -> None:
        self.closed.append(conn_id)

    def take(self, conn_id: bytes) -> list[dict]:
        """Messages sent to conn_id since the last take(), oldest first."""
        mine = [msg for cid, msg in self.sent if cid == conn_id]
        self.sent = [(cid, msg) for cid, msg in self.sent if cid != conn_id]
        return mine
