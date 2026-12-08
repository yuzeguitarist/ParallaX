//! Cross-layer RTT discrepancy detector.
//!
//! Models the protocol-agnostic timing detector introduced by Xue, Stanley,
//! Kumar, and Ensafi (NDSS 2025, *"The Discriminative Power of Cross-layer RTTs
//! in Fingerprinting Proxy Traffic"*).
//!
//! ### Core mechanism
//! An on-path censor sitting between the client and the server observes two
//! distinct round-trip time scales on the same TCP flow:
//!
//! - **Transport-layer RTT ($T_{\text{RTT}}$):** Measured from TCP handshake
//!   (`SYN` → `SYN-ACK`) and ongoing `SEQ`/`ACK` pairs. Because a proxy server
//!   terminates TCP locally, $T_{\text{RTT}}$ reflects only the
//!   `client ↔ proxy` path.
//! - **Application-layer RTT ($A_{\text{RTT}}$):** Estimated passively from
//!   encrypted application turn-around intervals (end of a C2S request burst →
//!   start of the corresponding S2C response burst). Because a proxy must
//!   forward requests to remote destination servers, $A_{\text{RTT}}$ absorbs
//!   the extra geographic path latency $T_{\text{RTT}}^{\text{proxy}\leftrightarrow\text{origin}}$.
//!
//! In a direct connection to a CDN/origin, $\Delta = A_{\text{RTT}} - T_{\text{RTT}}$
//! is small (local server processing delay) and tightly clustered. In a proxied
//! flow:
//! 1. $\Delta_{\text{median}} = \text{median}(A_{\text{RTT}}) - \text{median}(T_{\text{RTT}})$
//!    is persistently elevated, AND the ratio $A_{\text{RTT}} / T_{\text{RTT}}$
//!    is significantly above 1.0.
//! 2. When a multiplexed proxy relays concurrent connections to geographically
//!    diverse origins over a single outer tunnel, $A_{\text{RTT}}$ shows wide
//!    spread / multimodality while $T_{\text{RTT}}$ stays tight.

use super::burst_statistics::LengthObservation;

/// Minimum transport and application RTT samples needed for a statistical call.
pub const MIN_TRANSPORT_SAMPLES: usize = 1;
pub const MIN_APP_SAMPLES: usize = 3;

/// Maximum gap (ms) considered a valid request->response application turnaround
/// (longer idle pauses reflect user think-time, not network RTT).
pub const MAX_APP_TURNAROUND_MS: f64 = 1500.0;

/// Minimum gap (ms) considered a genuine network turn-around rather than
/// pipelined/simultaneous full-duplex frames already in flight.
pub const MIN_APP_TURNAROUND_MS: f64 = 0.2;

/// Input RTT measurements for one flow.
#[derive(Debug, Clone, Default)]
pub struct RttObservations {
    /// Transport-layer RTT samples (ms), e.g., SYN->SYN-ACK and TCP SEQ->ACK.
    pub transport_rtts_ms: Vec<f64>,
    /// Optional explicit application-layer turn-around RTT samples (ms).
    /// When empty, [`CrossLayerRttDetector`] derives them passively from the
    /// flow's directional record timestamps.
    pub app_rtts_ms: Vec<f64>,
}

impl RttObservations {
    pub fn from_transport_only(transport_rtts_ms: Vec<f64>) -> Self {
        Self {
            transport_rtts_ms,
            app_rtts_ms: Vec::new(),
        }
    }
}

/// Summary metrics computed by [`CrossLayerRttDetector`].
#[derive(Debug, Clone, PartialEq)]
pub struct CrossLayerRttMetrics {
    pub transport_median_ms: f64,
    pub transport_iqr_ms: f64,
    pub app_median_ms: f64,
    pub app_iqr_ms: f64,
    /// `app_median_ms - transport_median_ms` (NDSS'25 $\Delta_{\text{proxy}}$).
    pub delta_ms: f64,
    /// `app_median_ms / transport_median_ms.max(0.5)`.
    pub rtt_ratio: f64,
    /// `app_iqr_ms / transport_iqr_ms.max(2.0)` — high when one outer proxy
    /// tunnel multiplexes remote destinations at varying geographic distances.
    pub spread_amplification: f64,
    pub transport_samples: usize,
    pub app_samples: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CrossLayerRttVerdict {
    InsufficientData {
        transport_samples: usize,
        app_samples: usize,
    },
    /// Application RTT tracks transport RTT within normal server processing time.
    DirectLike { metrics: CrossLayerRttMetrics },
    /// Noticeable cross-layer gap or variance (could be slow backend or nearby proxy).
    ElevatedDelta { metrics: CrossLayerRttMetrics },
    /// Persistent, large cross-layer RTT discrepancy characteristic of a forwarding proxy.
    ProxyRttDiscrepancy { metrics: CrossLayerRttMetrics },
}

/// Passively estimate application-layer turn-around RTTs (ms) from a record
/// sequence by measuring every C2S -> S2C direction flip whose gap falls in
/// `[MIN_APP_TURNAROUND_MS, MAX_APP_TURNAROUND_MS]`.
pub fn extract_app_rtts_from_records(records: &[LengthObservation]) -> Vec<f64> {
    let mut rtts = Vec::new();
    for pair in records.windows(2) {
        if pair[0].client_to_server && !pair[1].client_to_server {
            let dt_ms = pair[1]
                .at
                .saturating_duration_since(pair[0].at)
                .as_secs_f64()
                * 1000.0;
            if (MIN_APP_TURNAROUND_MS..=MAX_APP_TURNAROUND_MS).contains(&dt_ms) {
                rtts.push(dt_ms);
            }
        }
    }
    rtts
}

/// NDSS'25 cross-layer RTT discrepancy detector.
#[derive(Debug, Clone)]
pub struct CrossLayerRttDetector {
    /// Minimum $\Delta = A_{\text{RTT}} - T_{\text{RTT}}$ (ms) to flag Suspicious.
    pub suspicious_delta_ms: f64,
    /// Minimum $\Delta$ (ms) combined with `block_ratio` to flag ProxyRttDiscrepancy.
    pub block_delta_ms: f64,
    /// Minimum $A_{\text{RTT}} / T_{\text{RTT}}$ ratio required alongside `block_delta_ms`.
    pub block_ratio: f64,
    /// Spread amplification threshold for detecting multiplexed multi-origin RTT spread.
    pub multiplex_spread_threshold: f64,
}

impl Default for CrossLayerRttDetector {
    fn default() -> Self {
        Self {
            suspicious_delta_ms: 25.0,
            block_delta_ms: 55.0,
            block_ratio: 1.85,
            multiplex_spread_threshold: 6.0,
        }
    }
}

impl CrossLayerRttDetector {
    /// Evaluate a flow's transport vs application RTTs. If `obs.app_rtts_ms` is
    /// empty, falls back to passive extraction from `records`.
    pub fn evaluate(
        &self,
        obs: &RttObservations,
        records: &[LengthObservation],
    ) -> CrossLayerRttVerdict {
        let transport: Vec<f64> = obs
            .transport_rtts_ms
            .iter()
            .copied()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .collect();
        let app: Vec<f64> = if obs.app_rtts_ms.is_empty() {
            extract_app_rtts_from_records(records)
        } else {
            obs.app_rtts_ms
                .iter()
                .copied()
                .filter(|v| v.is_finite() && *v >= 0.0)
                .collect()
        };

        if transport.len() < MIN_TRANSPORT_SAMPLES || app.len() < MIN_APP_SAMPLES {
            return CrossLayerRttVerdict::InsufficientData {
                transport_samples: transport.len(),
                app_samples: app.len(),
            };
        }

        let t_med = quantile(&transport, 0.5);
        let t_iqr = (quantile(&transport, 0.75) - quantile(&transport, 0.25)).max(0.0);
        let a_med = quantile(&app, 0.5);
        let a_iqr = (quantile(&app, 0.75) - quantile(&app, 0.25)).max(0.0);

        let delta_ms = a_med - t_med;
        let rtt_ratio = a_med / t_med.max(0.5);
        let spread_amplification = a_iqr / t_iqr.max(2.0);

        let metrics = CrossLayerRttMetrics {
            transport_median_ms: t_med,
            transport_iqr_ms: t_iqr,
            app_median_ms: a_med,
            app_iqr_ms: a_iqr,
            delta_ms,
            rtt_ratio,
            spread_amplification,
            transport_samples: transport.len(),
            app_samples: app.len(),
        };

        if delta_ms >= self.block_delta_ms && rtt_ratio >= self.block_ratio {
            CrossLayerRttVerdict::ProxyRttDiscrepancy { metrics }
        } else if delta_ms >= self.suspicious_delta_ms
            || (delta_ms >= 20.0 && spread_amplification >= self.multiplex_spread_threshold)
        {
            CrossLayerRttVerdict::ElevatedDelta { metrics }
        } else {
            CrossLayerRttVerdict::DirectLike { metrics }
        }
    }
}

fn quantile(values: &[f64], frac: f64) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((sorted.len().saturating_sub(1)) as f64 * frac.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn direct_cdn_connection_is_direct_like() {
        // Direct HTTPS to Cloudflare: transport RTT ~24ms, app turnaround ~30ms (delta ~6ms).
        let obs = RttObservations {
            transport_rtts_ms: vec![23.5, 24.0, 24.5, 25.0, 23.8],
            app_rtts_ms: vec![28.0, 31.0, 29.5, 33.0, 30.0],
        };
        let verdict = CrossLayerRttDetector::default().evaluate(&obs, &[]);
        match verdict {
            CrossLayerRttVerdict::DirectLike { metrics } => {
                assert!(metrics.delta_ms < 15.0);
            }
            other => panic!("expected DirectLike, got {other:?}"),
        }
    }

    #[test]
    fn forwarding_proxy_with_remote_origin_is_flagged() {
        // Client <-> nearby proxy: ~20ms; proxy <-> overseas origin: +120ms -> app RTT ~140ms.
        let obs = RttObservations {
            transport_rtts_ms: vec![19.5, 20.1, 20.4, 19.8, 20.0],
            app_rtts_ms: vec![132.0, 145.0, 138.0, 185.0, 140.0],
        };
        let verdict = CrossLayerRttDetector::default().evaluate(&obs, &[]);
        match verdict {
            CrossLayerRttVerdict::ProxyRttDiscrepancy { metrics } => {
                assert!(metrics.delta_ms > 100.0);
                assert!(metrics.rtt_ratio > 5.0);
            }
            other => panic!("expected ProxyRttDiscrepancy, got {other:?}"),
        }
    }

    #[test]
    fn passive_extraction_from_record_series_detects_proxy_delay() {
        // Build a record series where every C2S -> S2C turn takes ~110ms while
        // transport RTT is 18ms.
        let base = Instant::now();
        let mut records = Vec::new();
        for turn in 0..5u64 {
            let t0 = turn * 250;
            records.push(LengthObservation {
                length: 300,
                at: base + Duration::from_millis(t0),
                client_to_server: true,
            });
            records.push(LengthObservation {
                length: 1400,
                at: base + Duration::from_millis(t0 + 110),
                client_to_server: false,
            });
        }
        let obs = RttObservations::from_transport_only(vec![17.5, 18.0, 18.5]);
        let verdict = CrossLayerRttDetector::default().evaluate(&obs, &records);
        assert!(
            matches!(verdict, CrossLayerRttVerdict::ProxyRttDiscrepancy { .. }),
            "expected ProxyRttDiscrepancy from passive record extraction, got {verdict:?}"
        );
    }

    #[test]
    fn insufficient_samples_never_false_fire() {
        let obs = RttObservations {
            transport_rtts_ms: vec![20.0],
            app_rtts_ms: vec![200.0, 210.0],
        };
        assert!(matches!(
            CrossLayerRttDetector::default().evaluate(&obs, &[]),
            CrossLayerRttVerdict::InsufficientData { .. }
        ));
    }
}
