"""A set of packet numbers kept as ranges: 0..499 is one pair, not 500 numbers.

The receiver uses it twice: to drop duplicate packets ("seen this pkt_num
before?") and to write ACK frames, which list what arrived as ranges.

    add 0..4, 7, 8, 9   →   [[0, 4], [7, 9]]      (5 and 6 are missing)

Lost packets are never filled in later, because lost data comes back in a
packet with a new number. So every loss leaves a gap for good, and the list
would grow forever. Past MAX_KEPT_RANGES the oldest gap is forgotten: a
packet that late is then treated as a duplicate and dropped, which is
harmless, since its data was resent long ago.
"""

from common import config


class RangeSet:
    def __init__(self) -> None:
        self._ranges: list[list[int]] = []  # sorted, never touching: [[first, last], ...]

    def __contains__(self, n: int) -> bool:
        for first, last in reversed(self._ranges):  # new numbers are near the end
            if first <= n <= last:
                return True
            if last < n:
                return False
        return False

    def add(self, n: int) -> None:
        r = self._ranges
        i = len(r)
        while i > 0 and r[i - 1][0] > n:  # r[i-1] is now the last range starting at or before n
            i -= 1
        if i > 0 and n <= r[i - 1][1]:
            return  # already in
        joins_left = i > 0 and r[i - 1][1] == n - 1
        joins_right = i < len(r) and r[i][0] == n + 1
        if joins_left and joins_right:  # n fills a gap of one: merge the two ranges
            r[i - 1][1] = r[i][1]
            del r[i]
        elif joins_left:
            r[i - 1][1] = n
        elif joins_right:
            r[i][0] = n
        else:
            r.insert(i, [n, n])
        if len(r) > config.MAX_KEPT_RANGES:
            r[0][1] = r[1][1]  # forget the oldest gap
            del r[1]

    def largest(self) -> int:
        """The highest number so far, -1 if none."""
        return self._ranges[-1][1] if self._ranges else -1

    def newest(self, count: int) -> tuple[tuple[int, int], ...]:
        """The `count` highest ranges, highest first: what an ACK frame carries."""
        return tuple((first, last) for first, last in reversed(self._ranges[-count:]))
