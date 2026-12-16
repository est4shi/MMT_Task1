"""CUBIC congestion control (Ch3 pp. 126-127), counted in packets.

cwnd is how many packets may be in flight at once. It follows the network:

    slow start   +1 for every packet ACKed, so cwnd doubles every RTT,
                 until the first loss
    a loss       remember Wmax = cwnd, then cut: cwnd = 0.7 · cwnd
    after that   W(t) = C · (t - K)³ + Wmax,   K = ∛(Wmax · (1 - 0.7) / C),   C = 0.4
                 t = time since the cut. W(0) = 0.7 · Wmax, the cut value.
                 The curve climbs fast while far below Wmax, flattens near it
                 (where the last loss happened), then speeds up past it to
                 probe for more room.

One cut per loss event: a loss of a packet sent before the last cut belongs
to the same event. cwnd stays between MIN_CWND and SR_WINDOW (the most a
receiver buffers).

TCP-friendly region (RFC 9438 §4.3): cwnd never grows slower than TCP Reno
would, +α packets per RTT with α = 3·(1 - 0.7)/(1 + 0.7) ≈ 0.53. When losses
come every few RTTs the cubic curve (counted in seconds) hardly moves, and
this keeps the window from getting stuck at its minimum.

Simplified from RFC 9438: a timeout is one loss event like any other.
"""

import math

from common import config

RENO_ALPHA = 3 * (1 - config.CUBIC_BETA) / (1 + config.CUBIC_BETA)  # ≈ 0.53 packets per RTT


class Cubic:
    def __init__(self) -> None:
        self.cwnd = float(config.INITIAL_CWND)
        self.ssthresh = math.inf  # slow start until the first loss
        self.w_max = 0.0          # cwnd when the last loss happened
        self.k = 0.0              # seconds after the cut until the curve is back at w_max
        self._cut_at = -math.inf  # time of the last cut: the start of the curve
        self._reno = 0.0          # the window TCP Reno would have now

    def window(self) -> int:
        return int(self.cwnd)

    def on_ack(self, acked: int, now: float, rtt: float) -> None:
        """`acked` packets were newly ACKed."""
        if self.cwnd < self.ssthresh:
            self.cwnd += acked  # slow start
        else:
            t = now - self._cut_at + rtt  # where the curve will be one RTT from now
            target = config.CUBIC_C * (t - self.k) ** 3 + self.w_max
            target = min(target, 1.5 * self.cwnd)  # at most +50 % per RTT
            if target > self.cwnd:
                # Spread the step over the ACKs of one window: about one RTT.
                self.cwnd += (target - self.cwnd) / self.cwnd * acked
            self._reno += RENO_ALPHA * acked / self.cwnd
            self.cwnd = max(self.cwnd, self._reno)  # never slower than Reno
        self.cwnd = min(self.cwnd, config.SR_WINDOW)

    def on_loss(self, sent_time: float, now: float) -> None:
        """A packet sent at sent_time was lost."""
        if sent_time <= self._cut_at:
            return  # sent before the last cut: the same loss event
        self._cut_at = now
        self.w_max = self.cwnd
        self.cwnd = max(self.cwnd * config.CUBIC_BETA, config.MIN_CWND)
        self.ssthresh = self.cwnd  # from now on: the cubic curve, not slow start
        self.k = (self.w_max * (1 - config.CUBIC_BETA) / config.CUBIC_C) ** (1 / 3)
        self._reno = self.cwnd
