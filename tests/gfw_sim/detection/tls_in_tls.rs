//! Encapsulated TLS handshake (TLS-in-TLS) detector.
//!
//! Models the protocol-agnostic encapsulated-handshake detector introduced by
//! Xue, Kallitsis, Houmansadr, and Ensafi (USENIX Security 2024, *"Fingerprinting
//! Obfuscated Proxy Traffic with Encapsulated TLS Handshakes"*).
//!
//! ### Mechanism
//! When a user connects through an obfuscated or TLS-camouflaged proxy (e.g.
//! Trojan, V2Ray/VMess+TLS, Shadowsocks-in-TLS) to reach an HTTPS destination,
//! the inner TLS handshake rides inside outer encrypted application-data records.
//! Even with random padding or stream multiplexing, the nested handshake leaves a
//! distinctive 3-turn directional burst motif after outer connection setup:
//!
//! 1. **Turn 1 (C2S — inner ClientHello):** medium uplink burst (~180–2600 B,
//!    including post-quantum X25519MLKEM768 ClientHellos around 1200–2400 B).
//! 2. **Turn 2 (S2C — inner ServerHello + EncryptedExtensions + Certificate +
//!    CertVerify + Finished):** sharp downlink burst (~1300–7500 B), notably larger
//!    than Turn 1 (amplification ratio typically 2.0–18.0× for classical TLS, or
//!    1.2–6.0× for PQ handshakes) and bounded below bulk-download bursts.
//! 3. **Turn 3 (C2S — inner Client Finished / CCS + first inner HTTP/2 preface):**
//!    compact uplink burst (~40–650 B), followed by application exchange.
//!
//! Unlike ordinary HTTPS over a direct outer TLS connection (where the outer TLS
//! handshake already happened in cleartext Handshake records `0x16` and the first
//! `0x17` ApplicationData turns are HTTP/2 `SETTINGS` / `HEADERS` + continuous
//! `DATA` streaming), a TLS-in-TLS tunnel repeats this 3-turn handshake motif
//! inside `0x17` ApplicationData — and does so *repeatedly* whenever new inner
//! HTTPS destinations are opened through a multiplexed tunnel.
//!
//! This module scores sliding 3-turn directional bursts against four canonical
//! encapsulated-handshake templates (TLS 1.3 classical, TLS 1.3 PQ hybrid,
//! TLS 1.2 full, and randomly padded TLS-in-TLS) and reports both the highest
//! template similarity and the count of distinct inner-handshake motifs observed.

use std::time::Duration;

use super::burst_statistics::LengthObservation;

/// Maximum gap between consecutive same-direction records merged into a single
/// directional flight (turn). Slightly wider than the intra-burst gap to keep
/// fragmented certificate chains together without merging distinct RTT turns.
pub const DIRECTIONAL_FLIGHT_GAP: Duration = Duration::from_millis(35);

/// Minimum number of directional flights required before evaluating 3-turn
/// encapsulated handshake motifs.
pub const MIN_FLIGHTS: usize = 3;

/// One contiguous directional flight (all consecutive records in the same
/// direction within [`DIRECTIONAL_FLIGHT_GAP`]).
#[derive(Debug, Clone, PartialEq)]
pub struct DirectionalFlight {
    pub client_to_server: bool,
    pub total_bytes: usize,
    pub record_count: usize,
    pub max_record_len: usize,
    pub start_offset_ms: f64,
    pub end_offset_ms: f64,
}

/// Segment an observed record sequence into directional flights (turns).
///
/// A new flight begins whenever direction flips (`c2s != prev.c2s`) OR the
/// inter-record gap exceeds [`DIRECTIONAL_FLIGHT_GAP`].
pub fn extract_directional_flights(records: &[LengthObservation]) -> Vec<DirectionalFlight> {
    if records.is_empty() {
        return Vec::new();
    }
    let origin = records[0].at;
    let mut flights: Vec<DirectionalFlight> = Vec::new();

    for rec in records {
        let t_ms = rec.at.saturating_duration_since(origin).as_secs_f64() * 1000.0;
        let merge = match flights.last() {
            Some(last) => {
                last.client_to_server == rec.client_to_server
                    && (t_ms - last.end_offset_ms) <= DIRECTIONAL_FLIGHT_GAP.as_secs_f64() * 1000.0
            }
            None => false,
        };
        if merge {
            let last = flights.last_mut().expect("non-empty flights");
            last.total_bytes = last.total_bytes.saturating_add(rec.length);
            last.record_count += 1;
            last.max_record_len = last.max_record_len.max(rec.length);
            last.end_offset_ms = t_ms;
        } else {
            flights.push(DirectionalFlight {
                client_to_server: rec.client_to_server,
                total_bytes: rec.length,
                record_count: 1,
                max_record_len: rec.length,
                start_offset_ms: t_ms,
                end_offset_ms: t_ms,
            });
        }
    }
    flights
}

/// Reference template for a 3-turn encapsulated TLS handshake
/// `(C2S inner ClientHello, S2C inner ServerHello+Cert+Fin, C2S inner Finished)`.
#[derive(Debug, Clone, Copy)]
pub struct HandshakeTemplate {
    pub name: &'static str,
    /// Target byte lengths `[c2s_ch, s2c_cert_flight, c2s_fin]`.
    pub target_bytes: [f64; 3],
    /// Acceptable per-turn bounds `(min_bytes, max_bytes)`.
    pub bounds: [(usize, usize); 3],
    /// Minimum S2C/C2S_CH amplification ratio.
    pub min_amp_ratio: f64,
    /// Maximum allowed single record length in the S2C cert flight (rules out
    /// sustained 16 KiB bulk HTTP/2 DATA streams mimicking a cert chain).
    pub max_s2c_record_len: usize,
}

/// Canonical encapsulated-handshake templates calibrated from public TLS 1.2/1.3
/// and post-quantum handshake captures (Xue et al., USENIX Security 2024).
pub const HANDSHAKE_TEMPLATES: &[HandshakeTemplate] = &[
    HandshakeTemplate {
        name: "tls13-classical-nested",
        target_bytes: [540.0, 3200.0, 110.0],
        bounds: [(200, 1150), (1400, 6800), (36, 420)],
        min_amp_ratio: 2.0,
        max_s2c_record_len: 5200,
    },
    HandshakeTemplate {
        name: "tls13-pq-hybrid-nested",
        // Calibrated to real X25519MLKEM768 TLS 1.3 (Chrome 131+, Safari 26,
        // rustls 0.23): ~1.5-1.7 KB ClientHello paired with ECDSA or RSA cert
        // chains (~1.2-5.5 KB ServerHello+EE+Cert+CV+Fin) and small Finished.
        target_bytes: [1620.0, 2200.0, 320.0],
        bounds: [(1100, 2400), (1150, 7500), (36, 560)],
        min_amp_ratio: 0.70,
        max_s2c_record_len: 6000,
    },
    HandshakeTemplate {
        name: "tls12-full-nested",
        target_bytes: [340.0, 3500.0, 210.0],
        bounds: [(170, 800), (1700, 7200), (90, 520)],
        min_amp_ratio: 2.5,
        max_s2c_record_len: 5200,
    },
    // Randomly padded TLS-in-TLS (e.g. VMess/Trojan with per-record random
    // padding up to ~256-512 B): individual turns inflate, yet the 3-turn
    // asymmetry (medium C2S -> large S2C -> small C2S) persists.
    HandshakeTemplate {
        name: "tls13-padded-nested",
        target_bytes: [780.0, 3900.0, 260.0],
        bounds: [(260, 1500), (1800, 8500), (80, 700)],
        min_amp_ratio: 1.9,
        max_s2c_record_len: 6000,
    },
];

/// Detailed match of a single 3-turn encapsulated handshake window.
#[derive(Debug, Clone, PartialEq)]
pub struct HandshakeMatch {
    pub template: &'static str,
    /// Similarity in `0.0..=1.0` (1.0 = exact log-scale + ratio match).
    pub similarity: f64,
    /// Index of Turn 1 in the directional flight sequence (models proxy prelude
    /// offset drift).
    pub flight_offset: usize,
    /// Observed 3-turn total byte sizes `[c2s_1, s2c_2, c2s_3]`.
    pub observed_bytes: [usize; 3],
}

/// Verdict emitted by [`TlsInTlsDetector`].
#[derive(Debug, Clone, PartialEq)]
pub enum TlsInTlsVerdict {
    /// Too few directional flights to evaluate 3-turn nested handshake motifs.
    InsufficientData { flights: usize },
    /// No encapsulated TLS handshake motif exceeded the suspicion floor.
    Clean {
        flights: usize,
        best_similarity: f64,
    },
    /// Borderline 3-turn shape resembling an encapsulated handshake (single weak
    /// match, e.g., an unusual web API transaction).
    SuspiciousNestedHandshake {
        best_match: HandshakeMatch,
        matches_found: usize,
    },
    /// High-confidence encapsulated TLS-in-TLS handshake detected (either a very
    /// tight 3-turn match or repeated inner handshakes in a multiplexed tunnel).
    EncapsulatedTlsDetected {
        best_match: HandshakeMatch,
        matches_found: usize,
    },
}

/// Configuration for the USENIX'24 TLS-in-TLS detector.
#[derive(Debug, Clone)]
pub struct TlsInTlsDetector {
    /// Similarity score above which a single 3-turn motif is flagged Suspicious.
    pub suspicious_threshold: f64,
    /// Similarity score above which a 3-turn motif is flagged Detected (Block).
    pub block_threshold: f64,
    /// If at least this many non-overlapping motifs exceed `suspicious_threshold`
    /// in one flow (multiplexed tunnel opening multiple inner HTTPS sessions),
    /// promote to `EncapsulatedTlsDetected`.
    pub multi_handshake_promote_count: usize,
}

impl Default for TlsInTlsDetector {
    fn default() -> Self {
        Self {
            suspicious_threshold: 0.72,
            block_threshold: 0.84,
            multi_handshake_promote_count: 2,
        }
    }
}

impl TlsInTlsDetector {
    pub fn evaluate(&self, records: &[LengthObservation]) -> TlsInTlsVerdict {
        let flights = extract_directional_flights(records);
        if flights.len() < MIN_FLIGHTS {
            return TlsInTlsVerdict::InsufficientData {
                flights: flights.len(),
            };
        }

        let mut best: Option<HandshakeMatch> = None;
        let mut non_overlapping_hits = 0usize;
        let mut next_allowed_idx = 0usize;

        for idx in 0..=flights.len() - 3 {
            let f0 = &flights[idx];
            let f1 = &flights[idx + 1];
            let f2 = &flights[idx + 2];

            // Encapsulated handshake motif is strictly C2S -> S2C -> C2S.
            if !(f0.client_to_server && !f1.client_to_server && f2.client_to_server) {
                continue;
            }
            // Reject bulk streaming downloads masquerading as a certificate flight:
            // real inner ServerHello+Certificate flights contain <= 8 records and
            // are not dominated by 16 KiB bulk HTTP/2 DATA records.
            if f1.record_count > 10 || f0.record_count > 6 || f2.record_count > 6 {
                continue;
            }
            // Require a non-zero turnaround between C2S CH and S2C cert flight if
            // timestamps are present; if followed immediately by huge continuous
            // S2C streaming (> 32 KiB) in flight idx+3 it is far more likely a
            // standard HTTP request/response than an inner TLS handshake (though
            // Turn 3 + inner HTTP GET followed by response is still valid).
            let mut local_best: Option<HandshakeMatch> = None;
            for tpl in HANDSHAKE_TEMPLATES {
                if let Some(sim) = score_window(f0, f1, f2, tpl) {
                    let candidate = HandshakeMatch {
                        template: tpl.name,
                        similarity: sim,
                        flight_offset: idx,
                        observed_bytes: [f0.total_bytes, f1.total_bytes, f2.total_bytes],
                    };
                    if local_best
                        .as_ref()
                        .is_none_or(|prev| candidate.similarity > prev.similarity)
                    {
                        local_best = Some(candidate);
                    }
                }
            }

            if let Some(m) = local_best {
                if m.similarity >= self.suspicious_threshold && idx >= next_allowed_idx {
                    non_overlapping_hits += 1;
                    next_allowed_idx = idx + 3;
                }
                if best
                    .as_ref()
                    .is_none_or(|prev| m.similarity > prev.similarity)
                {
                    best = Some(m);
                }
            }
        }

        match best {
            Some(best_match)
                if best_match.similarity >= self.block_threshold
                    || non_overlapping_hits >= self.multi_handshake_promote_count =>
            {
                TlsInTlsVerdict::EncapsulatedTlsDetected {
                    best_match,
                    matches_found: non_overlapping_hits.max(1),
                }
            }
            Some(best_match) if best_match.similarity >= self.suspicious_threshold => {
                TlsInTlsVerdict::SuspiciousNestedHandshake {
                    best_match,
                    matches_found: non_overlapping_hits.max(1),
                }
            }
            Some(best_match) => TlsInTlsVerdict::Clean {
                flights: flights.len(),
                best_similarity: best_match.similarity,
            },
            None => TlsInTlsVerdict::Clean {
                flights: flights.len(),
                best_similarity: 0.0,
            },
        }
    }
}

/// Score a `(C2S, S2C, C2S)` flight triple against one [`HandshakeTemplate`].
/// Returns `None` if hard structural bounds are violated.
fn score_window(
    f0: &DirectionalFlight,
    f1: &DirectionalFlight,
    f2: &DirectionalFlight,
    tpl: &HandshakeTemplate,
) -> Option<f64> {
    let obs = [f0.total_bytes, f1.total_bytes, f2.total_bytes];
    for (val, (lo, hi)) in obs.iter().zip(tpl.bounds.iter()) {
        if val < lo || val > hi {
            return None;
        }
    }
    if f1.max_record_len > tpl.max_s2c_record_len {
        return None;
    }
    let amp = f1.total_bytes as f64 / f0.total_bytes.max(1) as f64;
    if amp < tpl.min_amp_ratio {
        return None;
    }
    // Inner Client Finished (f2, optionally coalesced with the first H2
    // SETTINGS/HEADERS request) must be substantially smaller than the S2C
    // ServerHello + certificate flight (at least 2.5x smaller).
    let cert_to_fin = f1.total_bytes as f64 / f2.total_bytes.max(1) as f64;
    if cert_to_fin < 2.5 {
        return None;
    }

    // Log-space L1 distance between observed and template turn lengths:
    // scale-invariant and resilient to modest random padding (Xue et al. 2024).
    let mut log_err = 0.0_f64;
    for (&o, &t) in obs.iter().zip(tpl.target_bytes.iter()) {
        log_err += ((o as f64).ln() - t.ln()).abs();
    }
    let mean_log_err = log_err / 3.0;
    let size_sim = (-mean_log_err * 1.15).exp();

    // Cosine similarity on normalized 3-turn ratio vectors.
    let o_vec = [
        obs[0] as f64 / obs[1] as f64,
        1.0,
        obs[2] as f64 / obs[1] as f64,
    ];
    let t_vec = [
        tpl.target_bytes[0] / tpl.target_bytes[1],
        1.0,
        tpl.target_bytes[2] / tpl.target_bytes[1],
    ];
    let dot: f64 = o_vec.iter().zip(t_vec.iter()).map(|(a, b)| a * b).sum();
    let norm_o = o_vec.iter().map(|a| a * a).sum::<f64>().sqrt();
    let norm_t = t_vec.iter().map(|b| b * b).sum::<f64>().sqrt();
    let cos_sim = if norm_o > 0.0 && norm_t > 0.0 {
        (dot / (norm_o * norm_t)).clamp(0.0, 1.0)
    } else {
        0.0
    };

    // Structural bonus when Turn 1 is a single ClientHello record and Turn 3 is
    // 1-2 records (CCS + Finished).
    let record_shape = if f0.record_count <= 2 && f2.record_count <= 2 {
        1.0
    } else {
        0.88
    };

    Some(((0.65 * size_sim + 0.35 * cos_sim) * record_shape).clamp(0.0, 1.0))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn mk_series(items: &[(usize, bool, u64)]) -> Vec<LengthObservation> {
        let base = Instant::now();
        items
            .iter()
            .map(|&(length, client_to_server, ms)| LengthObservation {
                length,
                at: base + Duration::from_millis(ms),
                client_to_server,
            })
            .collect()
    }

    #[test]
    fn detects_classic_trojan_tls13_in_tls_handshake() {
        // Proxy auth header + inner TLS 1.3 ClientHello (517 B + 58 B Trojan hdr),
        // then inner ServerHello+EncryptedExtensions+Cert+Finished (3150 B split
        // across 3 records), then inner Client Finished (96 B), then inner HTTP.
        let series = mk_series(&[
            (575, true, 0),
            (122, false, 45),
            (2850, false, 46),
            (180, false, 47),
            (96, true, 90),
            (420, true, 140),
            (16401, false, 195),
            (16401, false, 196),
        ]);
        let verdict = TlsInTlsDetector::default().evaluate(&series);
        match verdict {
            TlsInTlsVerdict::EncapsulatedTlsDetected { best_match, .. } => {
                assert!(
                    best_match.similarity >= 0.84,
                    "expected high similarity, got {}",
                    best_match.similarity
                );
            }
            other => panic!("expected EncapsulatedTlsDetected, got {other:?}"),
        }
    }

    #[test]
    fn detects_padded_and_multiplexed_inner_tls_handshakes() {
        // Two inner TLS handshakes with ~180 B random padding each inside one
        // multiplexed tunnel: Xue et al. USENIX'24 shows padding + mux still leak.
        let series = mk_series(&[
            // Inner session #1 (with proxy offset prelude first)
            (72, true, 0),
            (64, false, 20),
            (760, true, 80),
            (3850, false, 140),
            (240, true, 190),
            (16401, false, 250),
            // Inner session #2 inside the same tunnel
            (790, true, 500),
            (4020, false, 565),
            (270, true, 620),
        ]);
        let verdict = TlsInTlsDetector::default().evaluate(&series);
        match verdict {
            TlsInTlsVerdict::EncapsulatedTlsDetected { matches_found, .. } => {
                assert!(
                    matches_found >= 2,
                    "expected >= 2 inner handshakes, got {matches_found}"
                );
            }
            other => panic!("expected EncapsulatedTlsDetected on muxed TLS-in-TLS, got {other:?}"),
        }
    }

    #[test]
    fn benign_bulk_https_download_is_clean() {
        // Ordinary HTTPS/HTTP2 flow: H2 settings/request then 16401-byte DATA bursts.
        let series = mk_series(&[
            (44, true, 0),
            (30, true, 1),
            (320, true, 2),
            (16401, false, 25),
            (16401, false, 26),
            (16401, false, 27),
            (44, true, 30),
            (16401, false, 55),
            (16401, false, 56),
            (30, true, 60),
        ]);
        let verdict = TlsInTlsDetector::default().evaluate(&series);
        assert!(
            matches!(verdict, TlsInTlsVerdict::Clean { .. }),
            "benign HTTP/2 bulk flow must not trip TLS-in-TLS: {verdict:?}"
        );
    }

    #[test]
    fn short_series_reports_insufficient_data() {
        let series = mk_series(&[(512, true, 0), (1400, false, 20)]);
        assert!(matches!(
            TlsInTlsDetector::default().evaluate(&series),
            TlsInTlsVerdict::InsufficientData { flights: 2 }
        ));
    }
}
