use std::collections::VecDeque;
use std::fmt::{Debug, Display, Formatter};

use super::min_max::MinMax;
use crate::{Duration, Instant};

/// BBR's bandwidth estimate: the highest delivery rate of the last 10 round trips.
///
/// Each ACK batch gives one sample, as Linux (`tcp_rate.c`) takes it: the bytes acked since
/// the batch's newest packet was sent, over the longer of the time it took to send and the
/// time it took to ack them, both counted from the packet acked last before that one was
/// sent. Both spans are about a round trip, so neither an ACK of several packets nor ACKs
/// bunched together on the way back change the rate much.
#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    /// Bytes acked so far.
    delivered: u64,
    /// When `delivered` last grew, or when a packet was sent with nothing in flight.
    delivered_time: Option<Instant>,
    /// When the newest packet acked so far was sent, or a packet with nothing in flight: a
    /// sample's send span starts here.
    first_sent_time: Option<Instant>,
    /// Nothing was in flight at the end of the last ACK batch: the next packet sent starts
    /// both spans afresh, so that the idle time does not count as time the path took.
    idle: bool,
    /// The state at send of packets not yet acked, oldest first: one entry for each change
    /// of state, which holds for every packet sent from its `sent` until the next entry's.
    /// A state changes only with an ACK, so this holds about a round trip of ACK batches.
    sent: VecDeque<SendState>,
    /// The newest packet of the ACK batch being processed: when it was sent, and its state.
    batch: Option<(Instant, SendState)>,
    max_filter: MinMax,
    acked_at_last_window: u64,
}

/// What a packet's delivery rate is measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SendState {
    /// When the first packet with this state was sent.
    sent: Instant,
    first_sent_time: Instant,
    delivered_time: Instant,
    delivered: u64,
    /// Sent in ProbeRtt, whose small window says nothing about the path's bandwidth.
    app_limited: bool,
}

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, now: Instant, app_limited: bool) {
        if std::mem::take(&mut self.idle) || self.delivered_time.is_none() {
            self.delivered_time = Some(now);
            self.first_sent_time = Some(now);
        }
        let (Some(delivered_time), Some(first_sent_time)) =
            (self.delivered_time, self.first_sent_time)
        else {
            return;
        };
        let state = SendState {
            sent: now,
            first_sent_time,
            delivered_time,
            delivered: self.delivered,
            app_limited,
        };
        match self.sent.back() {
            Some(last) if SendState { sent: now, ..*last } == state || last.sent > now => {}
            _ => self.sent.push_back(state),
        }
    }

    pub(crate) fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64) {
        self.delivered += bytes;
        self.delivered_time = Some(now);
        // The states of packets sent before this one are no longer needed: they have been
        // acked, or they are lost or reordered and give no sample.
        while self.sent.get(1).is_some_and(|next| next.sent <= sent) {
            self.sent.pop_front();
        }
        let Some(state) = self.sent.front().filter(|state| state.sent <= sent) else {
            return;
        };
        if self.batch.is_none_or(|(newest, _)| newest <= sent) {
            self.batch = Some((sent, *state));
        }
        if self.first_sent_time.is_none_or(|first| first < sent) {
            self.first_sent_time = Some(sent);
        }
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.delivered - self.acked_at_last_window
    }

    /// The end of an ACK batch: its sample goes into the max filter, unless it is
    /// app-limited and lower than the estimate (quiche and Linux alike). A sample over less
    /// than `min_rtt` is dropped, as Linux does: it would come from ACKs bunched together.
    pub(crate) fn end_acks(
        &mut self,
        now: Instant,
        current_round: u64,
        app_limited: bool,
        min_rtt: Duration,
        in_flight: u64,
    ) {
        self.acked_at_last_window = self.delivered;
        self.idle = in_flight == 0;
        let Some((sent, state)) = self.batch.take() else {
            return;
        };
        let send_span = sent.saturating_duration_since(state.first_sent_time);
        let ack_span = now.saturating_duration_since(state.delivered_time);
        let span = send_span.max(ack_span);
        if span < min_rtt {
            return;
        }
        let Some(bandwidth) = Self::bw_from_delta(self.delivered - state.delivered, span) else {
            return;
        };
        if !(app_limited || state.app_limited) || bandwidth > self.max_filter.get() {
            self.max_filter.update_max(current_round, bandwidth);
        }
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let window_duration_ns = delta.as_nanos();
        if window_duration_ns == 0 {
            return None;
        }
        let b_ns = bytes * 1_000_000_000;
        let bytes_per_second = b_ns / (window_duration_ns as u64);
        Some(bytes_per_second)
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Packets of 1000 bytes, the next `gap(t)` µs after the one sent at `t`, on a 100 ms
    /// round trip whose receiver acks every second packet; the estimate after `end` µs.
    fn estimate(gap: impl Fn(u64) -> u64, end: u64) -> u64 {
        const RTT: u64 = 100_000;
        let start = Instant::now();
        let at = |us: u64| start + Duration::from_micros(us);
        let mut bw = BandwidthEstimation::default();
        let mut sent = Vec::new();
        let (mut next, mut acked) = (0, 0);
        for t in (0..=end).step_by(100) {
            while acked + 1 < sent.len() && sent[acked + 1] + RTT <= t {
                let now = sent[acked + 1] + RTT;
                bw.on_ack(at(now), at(sent[acked]), 1000);
                bw.on_ack(at(now), at(sent[acked + 1]), 1000);
                bw.end_acks(at(now), now / RTT, false, Duration::from_micros(RTT), 1);
                acked += 2;
            }
            if t >= next {
                bw.on_sent(at(t), false);
                sent.push(t);
                next = t + gap(t);
            }
        }
        bw.get_estimate()
    }

    #[test]
    fn an_ack_of_two_packets_gives_the_whole_rate() {
        // 1 MB/s. One packet's bytes over the time between ACKs gave half of it.
        let bw = estimate(|_| 1000, 1_000_000);
        assert!((950_000..1_050_000).contains(&bw), "{bw} B/s");
    }

    #[test]
    fn the_estimate_forgets_a_rate_after_ten_round_trips() {
        // 1 MB/s for 2 s, then 0.5 MB/s: 20 round trips later, the estimate is the new rate.
        let bw = estimate(|t| if t < 2_000_000 { 1000 } else { 2000 }, 4_000_000);
        assert!((475_000..525_000).contains(&bw), "{bw} B/s");
    }
}
