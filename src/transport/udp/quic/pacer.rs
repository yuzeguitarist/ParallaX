//! Send pacing for the QUIC data plane.
//!
//! Smooths a full-window line-rate burst into a stream paced at the congestion
//! controller's target rate. The congestion window still gates sends. Pacing
//! is bypassed before a bandwidth model exists, below the min rate, and while
//! burst tokens remain.

use std::time::{Duration, Instant};

/// Unpaced packets allowed back-to-back when leaving quiescence. A short burst
/// out of quiescence is what a real stack does and is what keeps pacing from
/// adding latency to interactive / bursty flows. Replenished whenever the pipe
/// is empty (nothing in flight).
const PACING_BURST_PACKETS: u32 = 10;

/// Below this pacing rate, do not pace at all — a single full-size datagram
/// already represents ~10ms of transmit time at this rate, so pacing buys
/// nothing and only risks under-utilizing the link. Mirrors quiche's
/// lumpy-pacing low-bandwidth bypass (~1.2 Mbps). 150_000 B/s ≈ 1.2 Mbit/s.
const PACING_MIN_RATE_BYTES_PER_SEC: u64 = 150_000;

/// Keep up to one Tokio timer tick of pacing credit when the driver wakes late.
/// This lets one flush send the packets that became due in that tick without
/// banking a large burst after a stall.
const PACING_CATCH_UP: Duration = Duration::from_millis(1);

/// Smooths a full-window line-rate burst into a stream paced at the congestion
/// controller's target rate (`bytes / pacing_rate` between packets).
#[derive(Debug, Clone)]
pub(crate) struct Pacer {
    /// Earliest instant the next paced (ack-eliciting DATA) packet may be sent.
    /// `None` = no restriction (send immediately).
    next_send_time: Option<Instant>,
    /// Remaining unpaced "leaving quiescence" burst credit.
    burst_tokens: u32,
    /// First observation of a genuinely empty relay send queue.
    queue_empty_since: Option<Instant>,
}

impl Pacer {
    pub(crate) fn new() -> Self {
        Self {
            next_send_time: None,
            burst_tokens: PACING_BURST_PACKETS,
            queue_empty_since: None,
        }
    }

    pub(crate) fn queue_empty(&mut self, now: Instant) {
        self.queue_empty_since.get_or_insert(now);
    }

    pub(crate) fn was_empty(&self) -> bool {
        self.queue_empty_since.is_some()
    }

    /// Bank unused pacing intervals between relay bursts. A tail or control
    /// packet awaiting acknowledgment can keep the flight nonempty across a
    /// quiet interval. The congestion window still bounds every send, and the
    /// credit never exceeds the usual burst size.
    pub(crate) fn queue_refilled(&mut self, now: Instant, mtu: usize, rate: u64) {
        let Some(empty_at) = self.queue_empty_since.take() else {
            return;
        };
        if self.burst_tokens != 0 || rate == u64::MAX || rate < PACING_MIN_RATE_BYTES_PER_SEC {
            return;
        }
        let Some(deadline) = self.next_send_time.filter(|deadline| *deadline <= now) else {
            return;
        };
        let waited_ns = now
            .saturating_duration_since(deadline.max(empty_at))
            .as_nanos();
        let packet_ns = (mtu as u128 * 1_000_000_000).div_ceil(u128::from(rate));
        self.burst_tokens =
            (1 + waited_ns / packet_ns).min(u128::from(PACING_BURST_PACKETS)) as u32;
        self.next_send_time = None;
    }

    /// The earliest instant the next paced packet may be sent, or `None` when
    /// unpaced (send immediately).
    pub(crate) fn next_send_time(&self) -> Option<Instant> {
        self.next_send_time
    }

    /// May a paced DATA packet be sent at `now`? True if bursting, unpaced, or the
    /// pacing deadline has passed.
    pub(crate) fn can_send(&self, now: Instant) -> bool {
        if self.burst_tokens > 0 {
            return true;
        }
        self.next_send_time.is_none_or(|t| now >= t)
    }

    /// Account for one sent DATA packet of `size` bytes at rate `pacing_rate`
    /// (bytes/sec). `in_flight_before` is bytes in flight BEFORE this packet — zero
    /// means the connection just left quiescence, which replenishes the burst.
    pub(crate) fn on_sent(
        &mut self,
        now: Instant,
        size: usize,
        pacing_rate: u64,
        in_flight_before: u64,
    ) {
        // Leaving quiescence (idle → active): refill the burst so a bursty/interactive
        // flow is never throttled on its first packets.
        if in_flight_before == 0 {
            self.burst_tokens = PACING_BURST_PACKETS;
        }
        if self.burst_tokens > 0 {
            self.burst_tokens -= 1;
            // Spend the token. Only AFTER the last token is spent do we start pacing,
            // so arm the deadline now (rather than leaving it None) — otherwise the
            // first post-burst packet would also see `next_send_time == None` and slip
            // through unpaced, making the effective burst PACING_BURST_PACKETS + 1.
            if self.burst_tokens == 0 {
                self.next_send_time = self.armed_deadline(now, size, pacing_rate);
            } else {
                self.next_send_time = None;
            }
            return;
        }
        self.next_send_time = self.armed_deadline(now, size, pacing_rate);
    }

    /// The pacing deadline after sending a `size`-byte packet at `pacing_rate`: `None`
    /// (unpaced) before a model exists or below the min rate, else `base + size/rate`
    /// with the previous deadline as the base, clamped to the catch-up window.
    fn armed_deadline(&self, now: Instant, size: usize, pacing_rate: u64) -> Option<Instant> {
        if pacing_rate == u64::MAX || pacing_rate < PACING_MIN_RATE_BYTES_PER_SEC {
            return None;
        }
        let delay = Duration::from_secs_f64(size as f64 / pacing_rate as f64);
        let earliest_base = now.checked_sub(PACING_CATCH_UP).unwrap_or(now);
        let base = self.next_send_time.map_or(now, |t| t.max(earliest_base));
        Some(base + delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_queue_idle_credit_spends_only_elapsed_intervals_with_a_burst_cap() {
        let start = Instant::now();
        let period = Duration::from_millis(2);
        let size = 1200;
        let rate = 600_000;
        for (elapsed, expected) in [(period * 4, 4), (period * 80, PACING_BURST_PACKETS)] {
            let mut pacer = Pacer {
                next_send_time: Some(start + period),
                burst_tokens: 0,
                queue_empty_since: None,
            };
            pacer.queue_empty(start);
            let now = start + elapsed;
            pacer.queue_refilled(now, size, rate);
            for _ in 0..expected {
                assert!(pacer.can_send(now));
                pacer.on_sent(now, size, rate, size as u64);
            }
            assert!(!pacer.can_send(now));
            assert_eq!(pacer.next_send_time(), Some(now + period));
        }
    }

    #[test]
    fn relay_queue_refill_respects_future_deadlines_and_cannot_reuse_idle_time() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(2);
        let mut pacer = Pacer {
            next_send_time: Some(deadline),
            burst_tokens: 0,
            queue_empty_since: None,
        };
        pacer.queue_empty(start);
        pacer.queue_refilled(start, 1200, 600_000);
        assert_eq!(pacer.next_send_time(), Some(deadline));
        assert!(!pacer.can_send(start));
        pacer.queue_refilled(deadline + Duration::from_millis(100), 1200, 600_000);
        assert_eq!(pacer.burst_tokens, 0);
    }

    #[test]
    fn late_wake_batches_packets_with_bounded_credit() {
        let deadline = Instant::now();
        let rate = 10_000_000; // 120 us per packet
        let pkt = 1200;

        for (lateness, packets, wait) in [
            (Duration::from_micros(750), 7, Duration::from_micros(90)),
            (Duration::from_secs(5), 9, Duration::from_micros(80)),
        ] {
            let now = deadline + lateness;
            let mut pacer = Pacer {
                next_send_time: Some(deadline),
                burst_tokens: 0,
                queue_empty_since: None,
            };

            // Like the endpoint flush, every packet in this batch uses one timestamp.
            for i in 0..packets {
                assert!(pacer.can_send(now), "packet {i} after {lateness:?}");
                pacer.on_sent(now, pkt, rate, 1);
            }
            assert!(!pacer.can_send(now), "batch exceeded its pacing credit");
            assert_eq!(pacer.next_send_time(), Some(now + wait));
        }
    }

    #[test]
    fn pacer_bursts_then_paces_then_bypasses() {
        let t0 = Instant::now();
        let mut pacer = Pacer::new();
        let rate = 1_000_000u64; // 1 MB/s, well above the low-bandwidth bypass
        let pkt = 1200usize;

        // Burst phase: EXACTLY PACING_BURST_PACKETS may send back-to-back at t0. Each
        // sends immediately; the deadline stays unset until the LAST token is spent,
        // which arms pacing so the very next packet is throttled (no off-by-one extra
        // unpaced packet).
        for i in 0..PACING_BURST_PACKETS {
            assert!(pacer.can_send(t0), "burst packet {i} sends immediately");
            pacer.on_sent(t0, pkt, rate, 1); // in_flight_before > 0 (not quiescence)
            if i + 1 < PACING_BURST_PACKETS {
                assert!(pacer.next_send_time.is_none(), "no deadline mid-burst");
            }
        }

        // The last burst token armed the deadline transfer_time ahead, so the NEXT
        // packet is already blocked — the burst is exactly PACING_BURST_PACKETS, not
        // one more.
        let deadline = pacer.next_send_time.expect("last burst token arms pacing");
        let expected = t0 + Duration::from_secs_f64(pkt as f64 / rate as f64);
        assert_eq!(deadline, expected, "deadline = transfer_time ahead");
        assert!(
            !pacer.can_send(t0),
            "the post-burst packet is blocked, no off-by-one"
        );
        assert!(pacer.can_send(deadline), "unblocked at the deadline");

        // The next paced send advances the deadline by another transfer_time.
        pacer.on_sent(deadline, pkt, rate, pkt as u64);
        let deadline2 = pacer.next_send_time.expect("still paced");
        assert_eq!(
            deadline2,
            deadline + Duration::from_secs_f64(pkt as f64 / rate as f64)
        );
        let deadline = deadline2;

        // Leaving quiescence (in_flight_before == 0) refills the burst → unpaced again.
        pacer.on_sent(deadline, pkt, rate, 0);
        assert!(pacer.can_send(deadline), "quiescence refilled the burst");

        // Unpaced sentinel and sub-min rate never arm a deadline (no-regression paths).
        let mut p2 = Pacer::new();
        for _ in 0..PACING_BURST_PACKETS {
            p2.on_sent(t0, pkt, u64::MAX, 1);
        }
        p2.on_sent(t0, pkt, u64::MAX, pkt as u64);
        assert!(p2.next_send_time.is_none(), "u64::MAX rate is unpaced");
        p2.on_sent(t0, pkt, PACING_MIN_RATE_BYTES_PER_SEC - 1, pkt as u64);
        assert!(p2.next_send_time.is_none(), "sub-min rate bypasses pacing");
    }
}
