"""Our own exceptions: the other side broke the protocol, or closed the connection."""


class ProtocolError(Exception):
    """The other side sent bytes that break the protocol.

    Whoever catches this drops the packet (UDP) or closes that one client's
    connection (TCP). It is never a reason to crash the server. A real bug in
    our own code raises something else (ValueError, TypeError ...) on purpose,
    so it still crashes loudly and gets fixed.
    """


class ConnectionClosed(ConnectionError):
    """The other side closed the TCP connection (recv() returned no bytes).

    A subclass of ConnectionError, so `except ConnectionError` catches both a
    clean close and a reset (ConnectionResetError, Windows error 10054).
    """
