//! Congestion control (RFC 9002 §7 + the BBR algorithm), clean-room.
//!
//! The [`Controller`] trait is the connection↔CC seam: the connection feeds each
//! ACK's outcome (newly-acked bytes, the latest RTT, a delivery-rate sample, and
//! bytes-in-flight) and gates its send budget on [`Controller::window`] minus
//! bytes-in-flight. One controller lives behind it:
//!
//! - [`Bbr`] — a clean-room BBRv1 (Cardwell et al. / draft-cardwell-iccrg-bbr):
//!   a model of the path (bottleneck bandwidth × round-trip propagation) drives a
//!   window of `gain × BDP`, and — crucially for the cross-border links this UDP
//!   leg exists for — it does NOT collapse the window on random loss the way
//!   Cubic/Reno do. This is the shipping controller.
//!
//! This is endpoint-local (peers need not agree on a CC — RFC 9002 / the `mod.rs`
//! camouflage note: CC is performance, not fingerprint). Pacing (sending at
//! `pacing_gain × BtlBw` rather than purely cwnd-gated) is a later refinement; this
//! slice is cwnd-based, which already gives BBR's loss-resilience.

use std::time::{Duration, Instant};

/// RFC 9002 §7.2 sender constants (fixed MTU; MTU discovery is out of scope).
const MAX_DATAGRAM_SIZE: u64 = 1200;
/// Initial window: `min(10*mss, max(2*mss, 14720))` (RFC 9002 §7.2) = 12000.
const INITIAL_WINDOW: u64 = 10 * MAX_DATAGRAM_SIZE;

/// The outcome of one received ACK, fed to the congestion controller.
#[derive(Debug, Clone, Copy)]
pub struct AckInfo {
    /// When the ACK was processed.
    pub now: Instant,
    /// Newly-acknowledged ack-eliciting bytes.
    pub bytes_acked: u64,
    /// The latest RTT sample (RFC 9002 §5).
    pub rtt: Duration,
    /// Delivery-rate sample in bytes/sec (0 if not measurable this ACK).
    pub delivery_rate: u64,
    /// Bytes still in flight after this ACK.
    pub in_flight: u64,
    /// Connection-wide cumulative delivered bytes after this ACK (BBR round count).
    pub delivered: u64,
    /// Application-limited feedback cannot advance the bandwidth round.
    pub app_limited: bool,
}

/// A congestion controller behind the connection↔CC seam.
pub trait Controller: Send {
    /// Fold in one ACK's outcome.
    fn on_ack(&mut self, info: &AckInfo);
    /// A congestion signal (declared loss / ECN-CE) at `now` — the caller collapses
    /// a loss batch into a single call.
    fn on_congestion_event(&mut self, now: Instant);
    /// The current congestion window, in bytes.
    fn window(&self) -> u64;
    /// Target send rate in bytes/sec for packet pacing. The connection spreads
    /// outgoing data packets at this rate (`transfer_time = bytes / rate`) instead of
    /// bursting a whole window at line rate. The default is `u64::MAX` (unpaced), so a
    /// controller that does not model a rate — or has not built its model yet — never
    /// throttles. [`Bbr`] overrides this with `pacing_gain × BtlBw`.
    fn pacing_rate(&self) -> u64 {
        u64::MAX
    }
}

/// BBR's high gain `2/ln(2) ≈ 2.885`: the startup pacing/cwnd gain that doubles the
/// sending rate each round until the pipe is full (Cardwell et al.).
const BBR_HIGH_GAIN: f64 = 2.885;
/// Steady-state cwnd gain in ProbeBW (two BDPs of headroom).
const BBR_CWND_GAIN: f64 = 2.0;
/// Pacing gain in Startup: pace ABOVE the bottleneck so the rate doubles each round
/// until the pipe fills (matches the high cwnd gain). Same value Cardwell et al. /
/// quiche use for the startup pacer.
const BBR_STARTUP_PACING_GAIN: f64 = BBR_HIGH_GAIN;
/// Pacing gain in ProbeRTT: pace AT the estimated bottleneck bandwidth (gain 1.0) while
/// the pipe drains for the RTprop re-measurement.
const BBR_STEADY_PACING_GAIN: f64 = 1.0;
/// BBRv1's ProbeBW pacing-gain cycle (Cardwell et al. §4.3.3): one phase per RTprop.
/// `5/4` probes for more bandwidth (sends faster to see if the pipe grew), `3/4` then
/// drains the queue that probe may have built, and the six `1.0` phases cruise at the
/// estimated bottleneck. The cycle averages to ~1.0 so steady-state throughput is
/// unchanged, but unlike a flat 1.0 it actively re-probes for additional bandwidth —
/// the property a flat gain lacks, leaving a widened path undiscovered.
const BBR_PROBE_BW_GAIN_CYCLE: [f64; 8] = [5.0 / 4.0, 3.0 / 4.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// Minimum cwnd (4 packets), used as the floor and during ProbeRTT (RFC/draft).
const BBR_MIN_PIPE_CWND: u64 = 4 * MAX_DATAGRAM_SIZE;
/// Ceiling for the pre-model bootstrap ramp (~32 MiB). The bootstrap branch runs
/// while no bandwidth sample exists, which normally lasts a couple of RTTs; a peer
/// that keeps every ACK app-limited can hold it there forever, so the ramp needs a
/// stop. Applied only to a window still below it — the branch is re-entrable (an
/// aged-out `btlbw` sends `bdp` back to 0), so treating it as a hard cap would
/// shrink an already-established window on a path fatter than this.
const BBR_MAX_BOOTSTRAP_CWND: u64 = 32 * 1024 * 1024;
/// RTprop min-filter window: re-take the minimum RTT at least this often.
const BBR_RTPROP_WINDOW: Duration = Duration::from_secs(10);
/// How often to dip into ProbeRTT to re-measure RTprop.
const BBR_PROBE_RTT_INTERVAL: Duration = Duration::from_secs(10);
/// How long a ProbeRTT dip holds cwnd at the floor.
const BBR_PROBE_RTT_DURATION: Duration = Duration::from_millis(200);
/// BtlBw must grow by ≥25% per round during Startup, or the pipe is deemed full.
const BBR_FULL_BW_THRESHOLD: f64 = 1.25;
/// Rounds without ≥25% BtlBw growth before declaring the pipe full.
const BBR_FULL_BW_COUNT: u32 = 3;
/// Length of the BtlBw max-filter (rounds).
const BBR_BTLBW_FILTER_LEN: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BbrMode {
    Startup,
    ProbeBw,
    ProbeRtt,
}

/// Clean-room BBRv1 (cwnd-based). Models the path as bottleneck bandwidth
/// (`BtlBw`, a max-filter of delivery-rate samples) × round-trip propagation
/// (`RTprop`, a min-filter of RTT), and sizes the window at `gain × BDP`. It does
/// not reduce the window on loss — the property that keeps cross-border throughput
/// up where Cubic/Reno collapse.
#[derive(Debug, Clone)]
pub struct Bbr {
    mode: BbrMode,
    cwnd: u64,
    /// Bottleneck bandwidth estimate (bytes/sec), the max over the round filter.
    btlbw: u64,
    /// Highest normal Startup sample. Tail feedback cannot raise this evidence.
    startup_max_non_app_limited_rate: u64,
    /// Per-round max delivery-rate samples (a sliding max-filter).
    rate_filter: [u64; BBR_BTLBW_FILTER_LEN],
    filter_idx: usize,
    round_rate_max: u64,
    /// Round-trip propagation estimate (min RTT), with its sample time.
    rtprop: Duration,
    rtprop_stamp: Option<Instant>,
    /// Round counting: a round ends when `delivered` passes this mark.
    next_round_delivered: u64,
    /// Startup full-pipe detection.
    filled_pipe: bool,
    full_bw: u64,
    full_bw_count: u32,
    /// ProbeRTT scheduling.
    last_probe_rtt: Option<Instant>,
    probe_rtt_done: Option<Instant>,
    prior_cwnd: u64,
    /// Index into [`BBR_PROBE_BW_GAIN_CYCLE`], advanced one phase per round while in
    /// ProbeBW so the pacer cycles 5/4 → 3/4 → 1×6, re-probing for more bandwidth.
    probe_bw_phase: usize,
}

impl Default for Bbr {
    fn default() -> Self {
        Self::new()
    }
}

impl Bbr {
    pub fn new() -> Self {
        Self {
            mode: BbrMode::Startup,
            cwnd: INITIAL_WINDOW,
            btlbw: 0,
            startup_max_non_app_limited_rate: 0,
            rate_filter: [0; BBR_BTLBW_FILTER_LEN],
            filter_idx: 0,
            round_rate_max: 0,
            rtprop: Duration::ZERO,
            rtprop_stamp: None,
            next_round_delivered: 0,
            filled_pipe: false,
            full_bw: 0,
            full_bw_count: 0,
            last_probe_rtt: None,
            probe_rtt_done: None,
            prior_cwnd: INITIAL_WINDOW,
            probe_bw_phase: 0,
        }
    }

    /// Bandwidth-delay product in bytes (0 until both estimates exist).
    fn bdp(&self) -> u64 {
        (self.btlbw as f64 * self.rtprop.as_secs_f64()) as u64
    }

    /// Fold the delivery-rate sample into the per-round max + the immediate max.
    fn update_btlbw(&mut self, rate: u64) {
        if rate > self.round_rate_max {
            self.round_rate_max = rate;
        }
        if rate > self.btlbw {
            self.btlbw = rate;
        }
    }

    /// Advance the round filter at a round boundary and run Startup detection.
    fn on_round_start(&mut self, now: Instant) {
        self.rate_filter[self.filter_idx] = self.round_rate_max;
        self.filter_idx = (self.filter_idx + 1) % BBR_BTLBW_FILTER_LEN;
        self.round_rate_max = 0;
        self.btlbw = self.rate_filter.iter().copied().max().unwrap_or(0);

        // In ProbeBW, advance the pacing-gain cycle one phase per round so the pacer
        // walks 5/4 → 3/4 → 1×6, periodically probing for more bandwidth.
        if self.mode == BbrMode::ProbeBw {
            self.probe_bw_phase = (self.probe_bw_phase + 1) % BBR_PROBE_BW_GAIN_CYCLE.len();
        }

        if !self.filled_pipe {
            if self.btlbw as f64 >= self.full_bw as f64 * BBR_FULL_BW_THRESHOLD {
                self.full_bw = self.btlbw;
                self.full_bw_count = 0;
            } else {
                self.full_bw_count += 1;
                if self.full_bw_count >= BBR_FULL_BW_COUNT {
                    self.filled_pipe = true;
                    self.mode = BbrMode::ProbeBw;
                    // Start the gain cycle at a cruise phase (1.0), not the 5/4 probe
                    // phase, so entering ProbeBW does not immediately overshoot.
                    self.probe_bw_phase = 2;
                    // Seed the ProbeRTT clock when the pipe first fills, so the first
                    // dip is deferred ~BBR_PROBE_RTT_INTERVAL rather than firing on
                    // this very ack (which would stall cwnd to 4 packets the instant
                    // we reach full bandwidth).
                    self.last_probe_rtt = Some(now);
                }
            }
        }
    }

    fn update_rtprop(&mut self, rtt: Duration, now: Instant) {
        if rtt.is_zero() {
            return;
        }
        let expired = self
            .rtprop_stamp
            .is_none_or(|s| now.duration_since(s) > BBR_RTPROP_WINDOW);
        if self.rtprop.is_zero() || rtt < self.rtprop || expired {
            self.rtprop = rtt;
            self.rtprop_stamp = Some(now);
        }
    }

    /// Enter/exit ProbeRTT to re-measure RTprop with a near-empty pipe.
    fn check_probe_rtt(&mut self, now: Instant, in_flight: u64) {
        match self.mode {
            BbrMode::ProbeRtt => {
                // Arm the 200ms timer only once the pipe has actually drained to the
                // floor, so RTprop is re-measured at a near-empty pipe (not while
                // queueing still inflates the RTT). Until then cwnd stays at the floor.
                if self.probe_rtt_done.is_none() && in_flight <= BBR_MIN_PIPE_CWND {
                    self.probe_rtt_done = Some(now + BBR_PROBE_RTT_DURATION);
                }
                if self.probe_rtt_done.is_some_and(|d| now >= d) {
                    self.last_probe_rtt = Some(now);
                    self.probe_rtt_done = None;
                    self.cwnd = self.prior_cwnd;
                    self.mode = if self.filled_pipe {
                        // Resume ProbeBW at a cruise phase, not the 5/4 probe.
                        self.probe_bw_phase = 2;
                        BbrMode::ProbeBw
                    } else {
                        BbrMode::Startup
                    };
                }
            }
            _ => {
                let due = self
                    .last_probe_rtt
                    .is_none_or(|t| now.duration_since(t) >= BBR_PROBE_RTT_INTERVAL);
                // Only probe once we have a model worth re-measuring against.
                if due && self.filled_pipe {
                    self.prior_cwnd = self.cwnd;
                    self.mode = BbrMode::ProbeRtt;
                    // Arm the timer later, after the pipe drains (see above).
                    self.probe_rtt_done = None;
                }
            }
        }
    }

    fn set_cwnd(&mut self, bytes_acked: u64) {
        if self.mode == BbrMode::ProbeRtt {
            self.cwnd = BBR_MIN_PIPE_CWND;
            return;
        }
        let bdp = self.bdp();
        if bdp == 0 {
            // Bootstrap before a bandwidth model exists: grow like slow start so the
            // first RTTs ramp up and produce delivery-rate samples. Bounded on both
            // ends — a peer whose ACKs are all app-limited never yields a `btlbw`
            // sample, so `bdp` can stay 0 indefinitely and an unchecked add would
            // grow the window every ACK with nothing to stop it.
            //
            // The ceiling only ever raises a small window toward itself; it must not
            // pull an already-larger one down. `btlbw` is NOT monotone (`on_round_start`
            // recomputes it as the max over the rate filter, so a run of zero-rate
            // rounds can age it back to 0 and re-enter this branch), and a fat path's
            // established cwnd can legitimately sit above the ceiling — clamping there
            // would cut a healthy transfer's window in a single ACK.
            self.cwnd = if self.cwnd >= BBR_MAX_BOOTSTRAP_CWND {
                self.cwnd
            } else {
                self.cwnd
                    .saturating_add(bytes_acked)
                    .clamp(BBR_MIN_PIPE_CWND, BBR_MAX_BOOTSTRAP_CWND)
            };
            return;
        }
        let gain = if self.mode == BbrMode::Startup {
            BBR_HIGH_GAIN
        } else {
            BBR_CWND_GAIN
        };
        let target = (gain * bdp as f64) as u64;
        if self.mode == BbrMode::Startup {
            // BBRv1 Startup never shrinks cwnd before the pipe fills (an early
            // small sample or sub-millisecond loopback RTT must not slash below
            // the RFC 9002 initial window).
            self.cwnd = self.cwnd.max(target).max(INITIAL_WINDOW);
        } else {
            // Without ACK-aggregation (`extra_acked`) tracking, sub-millisecond
            // paths (loopback/LAN) can yield a tiny BDP; keep ProbeBW at least
            // at RFC 9002's initial window while ProbeRTT still drains to
            // BBR_MIN_PIPE_CWND above.
            self.cwnd = target.max(INITIAL_WINDOW);
        }
    }
}

impl Controller for Bbr {
    fn on_ack(&mut self, info: &AckInfo) {
        self.update_rtprop(info.rtt, info.now);
        // App-limited acknowledgments do not advance the round model. A modestly
        // higher sample during Startup can still reveal useful delivery from the
        // tail of a flight that already left the send queue.
        if !info.app_limited {
            if self.mode == BbrMode::Startup {
                self.startup_max_non_app_limited_rate = self
                    .startup_max_non_app_limited_rate
                    .max(info.delivery_rate);
            }
            self.update_btlbw(info.delivery_rate);
            if info.delivered >= self.next_round_delivered {
                // ~one window of data per round (a cheap proxy for one RTT).
                self.next_round_delivered = info.delivered + self.cwnd.max(MAX_DATAGRAM_SIZE);
                self.on_round_start(info.now);
            }
        } else if self.mode == BbrMode::Startup && self.btlbw > 0 && info.delivery_rate > self.btlbw
        {
            // Clamp to the pre-ACK pace and to the pace supported by normal
            // samples. Consecutive app-limited ACKs cannot raise the latter bound.
            let evidence_ceiling =
                (BBR_STARTUP_PACING_GAIN * self.startup_max_non_app_limited_rate as f64) as u64;
            let rate = info
                .delivery_rate
                .min(self.pacing_rate())
                .min(evidence_ceiling);
            self.update_btlbw(rate);
        }
        self.check_probe_rtt(info.now, info.in_flight);
        self.set_cwnd(info.bytes_acked);
    }

    fn on_congestion_event(&mut self, _now: Instant) {
        // BBR does NOT multiplicatively reduce cwnd on loss: its model (BtlBw ×
        // RTprop) already bounds the window, and treating random cross-border loss
        // as congestion is exactly the Cubic failure mode this controller avoids.
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate(&self) -> u64 {
        // No bandwidth model yet (handshake / first RTTs, or a path so fast no sample
        // has landed) → do NOT throttle: return the unpaced sentinel so the initial
        // ramp and loopback transfers burst exactly as before. This is the key
        // no-regression property: pacing only engages once BtlBw is measured.
        if self.btlbw == 0 {
            return u64::MAX;
        }
        let gain = match self.mode {
            BbrMode::Startup => BBR_STARTUP_PACING_GAIN,
            // ProbeBW walks the 8-phase gain cycle (5/4, 3/4, 1×6): re-probe for more
            // bandwidth, then drain, then cruise. ProbeRTT paces at the bottleneck.
            BbrMode::ProbeBw => BBR_PROBE_BW_GAIN_CYCLE[self.probe_bw_phase],
            BbrMode::ProbeRtt => BBR_STEADY_PACING_GAIN,
        };
        // gain × BtlBw, saturating to the unpaced sentinel on overflow.
        let rate = gain * self.btlbw as f64;
        if rate >= u64::MAX as f64 {
            u64::MAX
        } else {
            (rate as u64).max(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A delivery-rate sample at a known RTT yields `cwnd ≈ gain × BDP`.
    fn bbr_ack(rate: u64, rtt_ms: u64, delivered: u64, now: Instant) -> AckInfo {
        AckInfo {
            now,
            bytes_acked: MAX_DATAGRAM_SIZE,
            rtt: Duration::from_millis(rtt_ms),
            delivery_rate: rate,
            in_flight: 0,
            delivered,
            app_limited: false,
        }
    }

    #[test]
    fn bbr_starts_at_the_initial_window() {
        assert_eq!(Bbr::new().window(), 12_000);
    }

    #[test]
    fn bbr_does_not_collapse_the_window_on_loss() {
        // The defining property vs Cubic/Reno: a loss event must NOT shrink cwnd.
        let now = Instant::now();
        let mut cc = Bbr::new();
        // Ramp the model up with a few delivery-rate samples.
        let mut delivered = 0;
        for i in 0..40 {
            delivered += 100_000;
            cc.on_ack(&bbr_ack(
                10_000_000,
                50,
                delivered,
                now + Duration::from_millis(i * 50),
            ));
        }
        let before = cc.window();
        assert!(
            before > BBR_MIN_PIPE_CWND,
            "model lifted cwnd above the floor"
        );
        cc.on_congestion_event(now + Duration::from_secs(3));
        assert_eq!(
            cc.window(),
            before,
            "BBR must hold its window through a loss event (no Cubic-style collapse)"
        );
    }

    #[test]
    fn bbr_window_tracks_bandwidth_delay_product() {
        // 10 MB/s over a 50 ms RTprop ⇒ BDP = 500 KB; ProbeBW cwnd ≈ 2×BDP = 1 MB.
        let now = Instant::now();
        let mut cc = Bbr::new();
        let mut delivered = 0;
        // Plateau the bandwidth so Startup detects a full pipe and enters ProbeBW.
        for i in 0..40 {
            delivered += 500_000;
            cc.on_ack(&bbr_ack(
                10_000_000,
                50,
                delivered,
                now + Duration::from_millis(i * 50),
            ));
        }
        let bdp = 10_000_000 / 20; // bytes over 50 ms
        let cwnd = cc.window();
        assert!(
            cwnd >= bdp && cwnd <= 3 * bdp,
            "cwnd ({cwnd}) should be ~2×BDP ({bdp}) once the model is built",
        );
    }

    #[test]
    fn bbr_does_not_enter_probe_rtt_the_instant_the_pipe_fills() {
        // Regression for the immediate-ProbeRTT bug: with last_probe_rtt unseeded,
        // BBR entered ProbeRTT on the very ack that filled the pipe, pinning cwnd to
        // the 4-packet floor for 200 ms exactly when full bandwidth was reached.
        let now = Instant::now();
        let mut cc = Bbr::new();
        let mut delivered = 0;
        let mut checked = false;
        for i in 0..40 {
            delivered += 500_000;
            cc.on_ack(&bbr_ack(
                10_000_000,
                50,
                delivered,
                now + Duration::from_millis(i * 50),
            ));
            if cc.filled_pipe && !checked {
                checked = true;
                assert!(
                    cc.window() > BBR_MIN_PIPE_CWND,
                    "cwnd collapsed to the ProbeRTT floor the instant the pipe filled",
                );
            }
        }
        assert!(checked, "the pipe should fill within the run");
    }

    #[test]
    fn bbr_pacing_rate_is_unpaced_until_the_model_exists_then_tracks_btlbw() {
        // No model yet → unpaced sentinel (the no-regression property: the initial
        // ramp / loopback never throttles).
        let mut cc = Bbr::new();
        assert_eq!(
            cc.pacing_rate(),
            u64::MAX,
            "unpaced before any BtlBw sample"
        );

        // Build the model up to ProbeBW, then pacing_rate ≈ BtlBw (steady gain 1.0).
        let now = Instant::now();
        let mut delivered = 0;
        for i in 0..40 {
            delivered += 500_000;
            cc.on_ack(&bbr_ack(
                10_000_000,
                50,
                delivered,
                now + Duration::from_millis(i * 50),
            ));
        }
        assert!(cc.btlbw > 0, "model built");
        let rate = cc.pacing_rate();
        assert_ne!(rate, u64::MAX, "paced once the model exists");
        // The rate tracks BtlBw × gain. The gain depends on the phase: Startup's high
        // gain, or any phase of the ProbeBW cycle (5/4, 3/4, or 1.0), so the lower
        // bound is the 3/4 drain phase and the upper bound is the Startup high gain.
        let min_gain = 3.0 / 4.0;
        assert!(
            rate as f64 >= cc.btlbw as f64 * min_gain - 1.0
                && rate as f64 <= cc.btlbw as f64 * BBR_HIGH_GAIN + 1.0,
            "pacing_rate ({rate}) tracks BtlBw ({}) × gain",
            cc.btlbw
        );
    }

    #[test]
    fn bbr_app_limited_sample_cannot_seed_bandwidth_model() {
        let now = Instant::now();
        let mut cc = Bbr::new();
        let mut limited = bbr_ack(10_000_000, 50, 500_000, now);
        limited.app_limited = true;
        cc.on_ack(&limited);
        assert_eq!(
            cc.btlbw, 0,
            "app-limited samples cannot establish the initial model"
        );
    }

    #[test]
    fn bbr_startup_tail_cannot_ratchet_past_normal_sample_evidence() {
        let now = Instant::now();
        let mut cc = Bbr::new();
        cc.on_ack(&bbr_ack(100_000, 150, 1_200, now));
        assert_eq!(cc.mode, BbrMode::Startup);
        let round_end = cc.next_round_delivered;
        let prev_pace = cc.pacing_rate();

        let mut tail = bbr_ack(800_000, 150, round_end + 1, now + Duration::from_secs(1));
        tail.app_limited = true;
        cc.on_ack(&tail);
        assert_eq!(cc.btlbw, prev_pace);
        assert_eq!(cc.next_round_delivered, round_end);

        for _ in 0..4 {
            tail.now += Duration::from_millis(1);
            tail.delivered += MAX_DATAGRAM_SIZE;
            tail.delivery_rate = u64::MAX;
            cc.on_ack(&tail);
            assert_eq!(cc.btlbw, prev_pace);
            assert_eq!(cc.next_round_delivered, round_end);
        }

        tail.delivery_rate = 1;
        cc.on_ack(&tail);
        assert_eq!(cc.btlbw, prev_pace);

        cc.on_ack(&bbr_ack(200_000, 150, tail.delivered + 1, tail.now));
        assert_eq!(cc.mode, BbrMode::Startup);
        let next_round_end = cc.next_round_delivered;
        tail.delivered += 2;
        tail.now += Duration::from_millis(1);
        tail.delivery_rate = u64::MAX;
        cc.on_ack(&tail);
        let new_ceiling = (BBR_STARTUP_PACING_GAIN * 200_000.0) as u64;
        assert_eq!(cc.btlbw, new_ceiling);
        assert_eq!(cc.next_round_delivered, next_round_end);

        cc.mode = BbrMode::ProbeBw;
        tail.delivery_rate = 800_000;
        cc.on_ack(&tail);
        assert_eq!(cc.btlbw, new_ceiling);
        assert_eq!(cc.next_round_delivered, next_round_end);
    }

    #[test]
    fn probe_bw_pacing_cycles_above_and_below_the_bottleneck() {
        // Once in ProbeBW, the pacing rate must walk the gain cycle: at least one round
        // paces ABOVE BtlBw (the 5/4 probe-for-more phase) and at least one BELOW (the
        // 3/4 drain phase), versus the old flat 1.0 that never re-probed. Average stays
        // ~1.0 so steady-state throughput is unchanged.
        let now = Instant::now();
        let mut cc = Bbr::new();
        let mut delivered = 0;
        // Reach ProbeBW.
        for i in 0..40 {
            delivered += 500_000;
            cc.on_ack(&bbr_ack(
                10_000_000,
                50,
                delivered,
                now + Duration::from_millis(i * 50),
            ));
        }
        assert_eq!(cc.mode, BbrMode::ProbeBw, "reached ProbeBW");
        let btlbw = cc.btlbw;

        // Sample the pacing rate across a full 8-round cycle; advancing rounds advances
        // the phase. Use a steady bandwidth so only the gain changes the rate.
        let mut saw_above = false;
        let mut saw_below = false;
        for i in 40..56 {
            delivered += 500_000;
            cc.on_ack(&bbr_ack(
                10_000_000,
                50,
                delivered,
                now + Duration::from_millis(i * 50),
            ));
            let rate = cc.pacing_rate();
            if rate as f64 > btlbw as f64 * 1.1 {
                saw_above = true;
            }
            if (rate as f64) < btlbw as f64 * 0.9 {
                saw_below = true;
            }
        }
        assert!(saw_above, "the 5/4 phase paced above the bottleneck");
        assert!(saw_below, "the 3/4 phase paced below the bottleneck");
    }

    #[test]
    fn bbr_does_not_shrink_below_initial_window_on_low_rtt_loopback() {
        let now = Instant::now();
        let mut cc = Bbr::new();
        let loopback_ack = |delivered: u64, at: Instant| AckInfo {
            now: at,
            bytes_acked: MAX_DATAGRAM_SIZE,
            rtt: Duration::from_micros(50),
            delivery_rate: 20_000_000, // BDP = 1_000 B -> 2.885 * BDP < 4_800 B
            in_flight: 0,
            delivered,
            app_limited: false,
        };

        // First Startup sample with tiny BDP must not slash cwnd below INITIAL_WINDOW.
        let mut delivered = 1_200;
        cc.on_ack(&loopback_ack(delivered, now));
        assert_eq!(cc.mode, BbrMode::Startup);
        assert!(
            cc.window() >= INITIAL_WINDOW,
            "Startup cwnd ({}) shrank below INITIAL_WINDOW ({INITIAL_WINDOW})",
            cc.window()
        );

        // Drive past Startup into ProbeBW on the same sub-millisecond loopback path.
        for i in 1..=20 {
            delivered += INITIAL_WINDOW;
            cc.on_ack(&loopback_ack(delivered, now + Duration::from_millis(i)));
        }
        assert_eq!(cc.mode, BbrMode::ProbeBw);
        assert!(
            cc.window() >= INITIAL_WINDOW,
            "ProbeBW cwnd ({}) shrank below INITIAL_WINDOW ({INITIAL_WINDOW})",
            cc.window()
        );

        // ProbeRTT must still dip to BBR_MIN_PIPE_CWND to drain queues.
        delivered += INITIAL_WINDOW;
        cc.on_ack(&loopback_ack(
            delivered,
            now + BBR_PROBE_RTT_INTERVAL + Duration::from_secs(1),
        ));
        assert_eq!(cc.mode, BbrMode::ProbeRtt);
        assert_eq!(cc.window(), BBR_MIN_PIPE_CWND);
    }
}
