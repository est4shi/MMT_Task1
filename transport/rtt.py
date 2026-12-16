"""Retransmission timeout from measured round-trip times: TCP's formula (Ch3).

    EstimatedRTT = (1 - α) · EstimatedRTT + α · SampleRTT              α = 0.125
    DevRTT       = (1 - β) · DevRTT + β · |SampleRTT - EstimatedRTT|   β = 0.25
    RTO          = EstimatedRTT + 4 · DevRTT,  kept within 0.2 … 3 s

RTO is 1 s before the first sample. Every timeout doubles it (at most 3 s);
the next sample sets it from the formula again.

Samples are never ambiguous here: lost data is resent in a new packet with
a new pkt_num, so an ACK always says which transmission arrived. TCP
resends with the same sequence number and needs Karn's rule (no samples
from retransmitted segments) to avoid that confusion.
"""

from common import config


class RttEstimator:
    def __init__(self) -> None:
        self.estimated: float | None = None  # EstimatedRTT, None until the first sample
        self.deviation = 0.0                  # DevRTT
        self.rto = config.INITIAL_RTO_S

    def sample(self, rtt: float) -> None:
        if self.estimated is None:
            # First sample (RFC 6298): assume it varies by half its size.
            self.estimated, self.deviation = rtt, rtt / 2
        else:
            # DevRTT first: it compares the sample with the *old* estimate.
            self.deviation = ((1 - config.RTT_BETA) * self.deviation
                              + config.RTT_BETA * abs(rtt - self.estimated))
            self.estimated = (1 - config.RTT_ALPHA) * self.estimated + config.RTT_ALPHA * rtt
        rto = self.estimated + 4 * self.deviation
        self.rto = min(max(rto, config.MIN_RTO_S), config.MAX_RTO_S)

    def back_off(self) -> None:
        """A timeout: the network may be congested, so wait twice as long next time."""
        self.rto = min(self.rto * 2, config.MAX_RTO_S)
