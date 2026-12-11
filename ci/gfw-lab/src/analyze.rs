//! Passive traffic-analysis heuristics run by the GFW box over relayed flows.
//!
//! Design intent: emulate the *cheap, deployable* classifiers a national
//! middle-box actually runs at line rate, and check whether a ParallaX flow
//! trips any of them. Because ParallaX's TCP transport is camouflaged as a
//! genuine TLS 1.3 session to a real CDN, a correct flow should look like
//! ordinary HTTPS and trip NONE of the "this is an obfuscated proxy" flags.
//!
//! Heuristics implemented (all from public literature):
//!   * H1 first flight is not a well-formed TLS record (structural).
//!   * H2 "fully encrypted" first-packet test (Frolov & Wustrow, USENIX'23):
//!     a packet is classified as fully-encrypted/obfuscated iff NONE of the
//!     exemptions hold — Ex1 popcount outside [3.4, 4.6], Ex2 first 6 bytes all
//!     printable, Ex3 >50% printable, Ex4 a printable run > 20, Ex5 a known
//!     protocol (here: a valid TLS record). ParallaX's TLS camouflage means the
//!     first flight is a real ClientHello, so Ex5 exempts it.
//!   * H3 ClientHello lacks SNI or lacks h2/h3 ALPN (a real browser to a CDN
//!     always sends both) — weak signal, informational only.
//!   * H4 Traffic-shaping & packet-structure statistics over the full captured
//!     TLS record stream (record length entropy, constant non-full size shaper,
//!     direction-run lockstep alternation, IAT coefficient of variation, and
//!     USENIX'24 TLS-in-TLS 3-turn nested handshake score).

use std::collections::HashMap;

use crate::report::{FlowFeatures, FlowVerdict};
use crate::stats;
use crate::tls;

/// Raw per-flow observation accumulated by the relay.
pub struct FlowObservation {
    pub flow_id: u64,
    pub client_addr: String,
    pub duration_ms: f64,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    pub seg_sizes: Vec<f64>,
    pub segments_c2s: usize,
    pub segments_s2c: usize,
    pub c2s_gaps_ms: Vec<f64>,
    pub first_flight: Vec<u8>,
    /// Captured TLS records `(payload_len, is_c2s, t_ms)`.
    pub records: Vec<(usize, bool, f64)>,
    /// True when the shared sample budget prevented recording one or more
    /// observed TLS records for this flow, making shaping analysis incomplete.
    pub record_budget_exhausted: bool,
    /// Measured transport handshake RTT (first C2S -> first S2C byte, ms).
    pub handshake_rtt_ms: Option<f64>,
}

/// The Frolov-Wustrow popcount band: a random payload centres on 4.0 set
/// bits/byte. Values inside (3.4, 4.6) look "high entropy / random".
const POPCOUNT_LOW: f64 = 3.4;
const POPCOUNT_HIGH: f64 = 4.6;

pub fn analyze_flow(obs: &FlowObservation) -> FlowFeatures {
    let ch = tls::inspect_client_hello(&obs.first_flight);

    let bits_per_byte = stats::shannon_bits_per_byte(&obs.first_flight);
    let popcount = stats::mean_popcount_per_byte(&obs.first_flight);
    let printable = stats::printable_ascii_fraction(&obs.first_flight);
    let longest_run = stats::longest_printable_run(&obs.first_flight);
    let first6_printable = obs.first_flight.len() >= 6
        && obs.first_flight[..6]
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b));

    let mut flags = Vec::new();

    // A censor can only classify a flow once it has seen the client's first
    // application flight. A connection that was accepted but has not sent its
    // ClientHello yet (a warm-pool/idle connection, one captured during the
    // report's shutdown grace, or a control connection) carries no first-flight
    // signal — treat it as INCONCLUSIVE, never as a proxy. Requiring a full TLS
    // record header (5 bytes) before judging avoids that false positive.
    let judged = obs.first_flight.len() >= 5;

    // H2: the exact "fully encrypted" classifier (Frolov & Wustrow, USENIX'23).
    // A packet is blocked as fully-encrypted iff NONE of the five exemptions
    // hold. Each exemption is a reason the payload looks like a *known* or
    // structured protocol rather than a random/obfuscated stream.
    let ex1_popcount_outside = !(POPCOUNT_LOW..=POPCOUNT_HIGH).contains(&popcount);
    let ex2_first6_printable = first6_printable;
    let ex3_mostly_printable = printable > 0.5;
    let ex4_long_printable_run = longest_run > 20;
    // Ex5 "known protocol": require a real ClientHello, not merely a leading
    // 0x16 byte, so a random stream that happens to start with 0x16 is not
    // wrongly exempted.
    let ex5_known_protocol = ch.is_client_hello;
    let exempt = ex1_popcount_outside
        || ex2_first6_printable
        || ex3_mostly_printable
        || ex4_long_printable_run
        || ex5_known_protocol;
    let looks_fully_encrypted = obs.first_flight.len() >= 6 && !exempt;
    if looks_fully_encrypted {
        flags.push("fully_encrypted_first_packet".to_string());
    }

    // H1: structural — is it even a TLS record / ClientHello?
    if judged && !ch.is_tls_record {
        flags.push("first_flight_not_tls_record".to_string());
    } else if ch.is_tls_record && !ch.is_client_hello {
        flags.push("tls_record_but_not_client_hello".to_string());
    }

    // H3: informational browser-shape checks (do NOT by themselves block).
    if ch.is_client_hello && ch.sni.is_none() {
        flags.push("client_hello_without_sni".to_string());
    }
    if ch.is_client_hello && !ch.alpn.is_empty() && !ch.alpn.iter().any(|a| a == "h2" || a == "h3")
    {
        flags.push("client_hello_without_h2_h3_alpn".to_string());
    }

    // H4: full-flow TLS record traffic-shaping & packet-feature statistics.
    let shape = compute_record_shaping_stats(&obs.records);
    // Flag unambiguous naive constant-size non-full-TLS shaper (e.g., all records
    // padded to 512/1024 B rather than 16401 B TLS full records).
    let constant_nonfull_shaper = obs.records.len() >= 16
        && shape.modal_record_len > 0
        && shape.modal_record_len < 16_000
        && shape.modal_record_concentration >= 0.90;
    if constant_nonfull_shaper {
        flags.push("shaping_constant_nonfull_size".to_string());
    }
    if obs.record_budget_exhausted {
        flags.push("record_samples_truncated".to_string());
    }
    // Informational shaping signals (recorded in reports for longitudinal review;
    // not hard-blocking on synthetic workloads such as fixed-cadence VoIP/api-poll).
    if shape.record_count_c2s >= 8
        && shape.record_count_s2c >= 8
        && shape.direction_run_len1_frac >= 0.95
        && shape.mean_direction_run <= 1.05
    {
        flags.push("shaping_lockstep_1to1".to_string());
    }
    if shape.tls_in_tls_score >= 0.84 {
        flags.push("tls_in_tls_candidate".to_string());
    }

    // A middle-box blocks when the flow looks like an obfuscated/fully-encrypted
    // tunnel or an unambiguous constant-size non-full shaper. Missing-SNI/ALPN
    // alone remain informational.
    let flagged_as_proxy =
        looks_fully_encrypted || (judged && !ch.is_tls_record) || constant_nonfull_shaper;

    let rationale = if !judged {
        format!(
            "inconclusive: only {} first-flight byte(s) observed",
            obs.first_flight.len()
        )
    } else if flagged_as_proxy {
        format!(
            "middle-box would flag: tls_record={} fully_encrypted={} constant_shaper={} (popcount={:.2}, printable={:.2}, run={}, modal={}@{:.0}%)",
            ch.is_tls_record,
            looks_fully_encrypted,
            constant_nonfull_shaper,
            popcount,
            printable,
            longest_run,
            shape.modal_record_len,
            shape.modal_record_concentration * 100.0
        )
    } else {
        format!(
            "looks like genuine TLS to {}: alpn={:?} (records={}/{}, H_len={:.2}b, run_mean={:.2}, iat_cv={:.2}, tls_in_tls={:.2})",
            ch.sni.as_deref().unwrap_or("<none>"),
            ch.alpn,
            shape.record_count_c2s,
            shape.record_count_s2c,
            shape.record_length_entropy_bits,
            shape.mean_direction_run,
            shape.iat_cv,
            shape.tls_in_tls_score,
        )
    };

    FlowFeatures {
        flow_id: obs.flow_id,
        client_addr: obs.client_addr.clone(),
        duration_ms: obs.duration_ms,
        bytes_c2s: obs.bytes_c2s,
        bytes_s2c: obs.bytes_s2c,
        down_up_ratio: if obs.bytes_c2s == 0 {
            0.0
        } else {
            obs.bytes_s2c as f64 / obs.bytes_c2s as f64
        },
        segments_c2s: obs.segments_c2s,
        segments_s2c: obs.segments_s2c,
        segment_size: stats::Summary::of(&obs.seg_sizes),
        c2s_interarrival_ms: stats::Summary::of(&obs.c2s_gaps_ms),
        first_flight_len: obs.first_flight.len(),
        first_flight_bits_per_byte: bits_per_byte,
        first_flight_popcount_per_byte: popcount,
        first_flight_printable_fraction: printable,
        first_flight_longest_printable_run: longest_run,
        record_count_c2s: shape.record_count_c2s,
        record_count_s2c: shape.record_count_s2c,
        record_length_entropy_bits: shape.record_length_entropy_bits,
        modal_record_len: shape.modal_record_len,
        modal_record_concentration: shape.modal_record_concentration,
        mean_direction_run: shape.mean_direction_run,
        direction_run_len1_frac: shape.direction_run_len1_frac,
        iat_cv: shape.iat_cv,
        handshake_rtt_ms: obs.handshake_rtt_ms,
        tls_in_tls_score: shape.tls_in_tls_score,
        client_hello: ch,
        verdict: FlowVerdict {
            flags,
            flagged_as_proxy,
            rationale,
        },
    }
}

#[derive(Default)]
struct RecordShapingStats {
    record_count_c2s: usize,
    record_count_s2c: usize,
    record_length_entropy_bits: f64,
    modal_record_len: usize,
    modal_record_concentration: f64,
    mean_direction_run: f64,
    direction_run_len1_frac: f64,
    iat_cv: f64,
    tls_in_tls_score: f64,
}

fn compute_record_shaping_stats(records: &[(usize, bool, f64)]) -> RecordShapingStats {
    if records.is_empty() {
        return RecordShapingStats::default();
    }
    let mut c2s = 0usize;
    let mut s2c = 0usize;
    let mut len_counts: HashMap<usize, usize> = HashMap::new();
    let mut runs: Vec<usize> = Vec::new();
    let mut cur_dir: Option<bool> = None;
    let mut cur_run = 0usize;

    for &(len, is_c2s, _) in records {
        if is_c2s {
            c2s += 1;
        } else {
            s2c += 1;
        }
        *len_counts.entry(len).or_default() += 1;
        match cur_dir {
            Some(d) if d == is_c2s => cur_run += 1,
            _ => {
                if cur_run > 0 {
                    runs.push(cur_run);
                }
                cur_dir = Some(is_c2s);
                cur_run = 1;
            }
        }
    }
    if cur_run > 0 {
        runs.push(cur_run);
    }

    let n = records.len() as f64;
    let mut entropy = 0.0;
    let mut modal_len = 0usize;
    let mut modal_count = 0usize;
    for (&len, &cnt) in &len_counts {
        let p = cnt as f64 / n;
        entropy -= p * p.log2();
        if cnt > modal_count {
            modal_count = cnt;
            modal_len = len;
        }
    }
    let mean_run = if runs.is_empty() {
        0.0
    } else {
        runs.iter().sum::<usize>() as f64 / runs.len() as f64
    };
    let len1_frac = if runs.is_empty() {
        0.0
    } else {
        runs.iter().filter(|&&r| r == 1).count() as f64 / runs.len() as f64
    };

    let gaps: Vec<f64> = records
        .windows(2)
        .map(|w| (w[1].2 - w[0].2).max(0.0))
        .filter(|&g| g > 0.05)
        .collect();
    let iat_summary = stats::Summary::of(&gaps);
    let iat_cv = if iat_summary.mean > 1e-6 {
        iat_summary.stddev / iat_summary.mean
    } else {
        0.0
    };

    // Lightweight USENIX'24 3-turn directional flight similarity (C2S -> S2C -> C2S).
    let mut flights: Vec<(bool, usize, usize)> = Vec::new(); // (c2s, total_bytes, max_rec)
    let mut last_t = 0.0_f64;
    for &(len, is_c2s, t_ms) in records {
        let merge = flights
            .last()
            .is_some_and(|&(d, _, _)| d == is_c2s && (t_ms - last_t) <= 35.0);
        if merge {
            let f = flights.last_mut().unwrap();
            f.1 = f.1.saturating_add(len);
            f.2 = f.2.max(len);
        } else {
            flights.push((is_c2s, len, len));
        }
        last_t = t_ms;
    }
    let mut best_tls_in_tls = 0.0_f64;
    for w in flights.windows(3) {
        if !(w[0].0 && !w[1].0 && w[2].0) {
            continue;
        }
        let (b0, b1, b2) = (w[0].1, w[1].1, w[2].1);
        if (200..=1500).contains(&b0)
            && (1400..=8000).contains(&b1)
            && (36..=600).contains(&b2)
            && w[1].2 <= 6000
            && (b1 as f64 / b0.max(1) as f64) >= 2.0
            && (b1 as f64 / b2.max(1) as f64) >= 4.0
        {
            let err = (((b0 as f64).ln() - 540.0_f64.ln()).abs()
                + ((b1 as f64).ln() - 3200.0_f64.ln()).abs()
                + ((b2 as f64).ln() - 110.0_f64.ln()).abs())
                / 3.0;
            best_tls_in_tls = best_tls_in_tls.max((-err * 1.15).exp());
        }
    }

    RecordShapingStats {
        record_count_c2s: c2s,
        record_count_s2c: s2c,
        record_length_entropy_bits: entropy,
        modal_record_len: modal_len,
        modal_record_concentration: modal_count as f64 / n,
        mean_direction_run: mean_run,
        direction_run_len1_frac: len1_frac,
        iat_cv,
        tls_in_tls_score: best_tls_in_tls,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs_with(first: Vec<u8>) -> FlowObservation {
        FlowObservation {
            flow_id: 1,
            client_addr: "127.0.0.1:1".into(),
            duration_ms: 1.0,
            bytes_c2s: first.len() as u64,
            bytes_s2c: 0,
            seg_sizes: vec![first.len() as f64],
            segments_c2s: 1,
            segments_s2c: 0,
            c2s_gaps_ms: vec![],
            first_flight: first,
            records: vec![],
            record_budget_exhausted: false,
            handshake_rtt_ms: None,
        }
    }

    #[test]
    fn record_budget_exhausted_sets_truncated_flag_without_changing_proxy_verdict() {
        let benign_tls = vec![
            0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
            0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00,
        ];
        let baseline = analyze_flow(&obs_with(benign_tls.clone()));
        let mut truncated = obs_with(benign_tls);
        truncated.record_budget_exhausted = true;
        let analyzed = analyze_flow(&truncated);
        assert!(analyzed
            .verdict
            .flags
            .contains(&"record_samples_truncated".to_string()));
        assert_eq!(
            analyzed.verdict.flagged_as_proxy,
            baseline.verdict.flagged_as_proxy
        );
    }

    #[test]
    fn constant_size_nonfull_shaper_is_flagged() {
        let mut obs = obs_with(vec![
            0x16, 0x03, 0x01, 0x00, 0x2f, 0x01, 0x00, 0x00, 0x2b, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00,
            0x02, 0x13, 0x01, 0x01, 0x00,
        ]);
        obs.records = (0..20).map(|i| (512, true, i as f64 * 10.0)).collect();
        let f = analyze_flow(&obs);
        assert!(f.verdict.flagged_as_proxy);
        assert!(f
            .verdict
            .flags
            .contains(&"shaping_constant_nonfull_size".to_string()));
        assert_eq!(f.modal_record_len, 512);
    }

    #[test]
    fn random_first_packet_is_flagged_fully_encrypted() {
        // A pseudo-random 512-byte payload: popcount ~4.0, low printable.
        let mut data = Vec::new();
        let mut x: u32 = 0x1234_5678;
        for _ in 0..512 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((x >> 24) as u8);
        }
        let f = analyze_flow(&obs_with(data));
        assert!(f.verdict.flagged_as_proxy, "random payload must be flagged");
        assert!(f
            .verdict
            .flags
            .contains(&"fully_encrypted_first_packet".to_string()));
    }

    #[test]
    fn empty_or_short_first_flight_is_inconclusive_not_flagged() {
        // A connection that sent nothing (or only a couple of bytes) yet must
        // not be classified as a proxy — this was a real CI false-positive.
        for data in [vec![], vec![0x16u8], vec![0x16, 0x03, 0x01]] {
            let f = analyze_flow(&obs_with(data));
            assert!(
                !f.verdict.flagged_as_proxy,
                "short/empty first flight must be inconclusive"
            );
            assert!(!f
                .verdict
                .flags
                .contains(&"first_flight_not_tls_record".to_string()));
        }
    }

    #[test]
    fn plaintext_http_is_not_fully_encrypted_but_not_tls() {
        let data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        let f = analyze_flow(&obs_with(data));
        // Not a TLS record -> flagged, but NOT via the entropy test.
        assert!(f.verdict.flagged_as_proxy);
        assert!(f
            .verdict
            .flags
            .contains(&"first_flight_not_tls_record".to_string()));
        assert!(!f
            .verdict
            .flags
            .contains(&"fully_encrypted_first_packet".to_string()));
    }
}
