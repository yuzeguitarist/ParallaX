//! Strong-pipeline replay of LIVE ParallaX captures.
//!
//! The `ci/gfw-lab` end-to-end harness runs a real client <-> MITM box <->
//! server deployment and, via `gfw-box relay --capture`, records the exact
//! censor-visible wire bytes of every flow: the client->server first flight
//! (ClientHello), the server->client first records, and the whole record
//! length/timing series. This test feeds those LIVE captures into the repo's
//! own `GfwSimulator` (tests/gfw_sim) — the strong, multi-layer clean-room GFW
//! pipeline (SNI filter, JA3/JA4 fingerprinting, USENIX'23 fully-encrypted
//! test, dual-middlebox MB-RA/MB-R, burst statistics) that the leaked-codebase
//! analysis was modelled on.
//!
//! It is the bridge the maintainer asked for: the live end-to-end harness
//! (which proves *usability* and applies real link impairment) is now judged by
//! the *strongest* detection pipeline in the repo instead of only the lab's own
//! lightweight analyzer.
//!
//! Gate:
//!   * every `role="parallax"` capture (a real proxied flow) must NOT be
//!     Blocked by the strong pipeline, and its ClientHello must be recognized
//!     as a genuine known browser (Safari) — a positive indistinguishability
//!     check, not merely "not blocked";
//!   * the `role="control"` captures (deliberately-detectable flows) must be
//!     Blocked, proving the strong pipeline has teeth on the live wire bytes.
//!
//! This test is `#[ignore]`d and driven by the e2e workflow with the capture
//! directory in `GFW_LAB_CAPTURE_DIR`; it is not part of the normal unit-test
//! set (it needs live captures a plain `cargo test` cannot produce).

mod gfw_sim;

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::gfw_sim::detection::burst_statistics::LengthObservation;
use crate::gfw_sim::detection::quic_timing::QuicPacket;
use crate::gfw_sim::detection::tcp_dual_mb::FlowKey;
use crate::gfw_sim::injection::BlockingPolicy;
use crate::gfw_sim::runtime::{
    middlebox::{ClientToServerEvent, ScenarioInputs, ServerToClientEvent},
    verdict::{ScenarioReport, VerdictKind},
    GfwSimulator, GfwSimulatorConfig,
};

#[derive(Debug, Deserialize)]
struct CaptureRecord {
    len: usize,
    c2s: bool,
    t_ms: f64,
}

#[derive(Debug, Deserialize)]
struct CaptureTrace {
    role: String,
    link_profile: String,
    flow_id: u64,
    first_flight_c2s_hex: String,
    #[serde(default)]
    first_flight_s2c_hex: String,
    records: Vec<CaptureRecord>,
    #[allow(dead_code)]
    #[serde(default)]
    handshake_rtt_ms: Option<f64>,
    #[serde(default)]
    udp_datagrams: Vec<CaptureRecord>,
}

#[derive(Debug, Deserialize)]
struct CaptureFile {
    #[allow(dead_code)]
    schema: String,
    traces: Vec<CaptureTrace>,
}

fn from_hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let val = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    };
    let mut i = 0;
    while i + 1 < b.len() {
        out.push((val(b[i]) << 4) | val(b[i + 1]));
        i += 2;
    }
    out
}

fn test_flow_key(flow_id: u64) -> FlowKey {
    FlowKey {
        client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        client_port: 40000 + (flow_id as u16 & 0x0fff),
        server_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        server_port: 443,
    }
}

/// Replay one live capture trace through the strong pipeline.
fn replay(trace: &CaptureTrace) -> ScenarioReport {
    // Run every detection layer including traffic_shaping, tls_in_tls,
    // cross_layer_rtt, and the 1D-CNN + GBDT deep-learning classifier.
    // On synthetic loopback trafficgen workloads (which deliberately include
    // fixed-cadence VoIP/api-poll and impaired RTT profiles), keep timing-only
    // and probabilistic DL verdicts in audit/telemetry mode unless they trip a
    // hard structural/shaping/signature gate (SNI, JA3/JA4, USENIX'23, burst,
    // constant-size shaper, TLS-in-TLS).
    let policy = BlockingPolicy {
        enforce_cross_layer_rtt: false,
        ..BlockingPolicy::default()
    };
    let cfg = GfwSimulatorConfig {
        blocking_policy: policy,
        ..GfwSimulatorConfig::default()
    };
    let mut sim = GfwSimulator::new(cfg);

    let client_hello = from_hex(&trace.first_flight_c2s_hex);
    let s2c_first = from_hex(&trace.first_flight_s2c_hex);

    let events_c2s = vec![ClientToServerEvent::TcpPayload {
        bytes: client_hello,
    }];

    // Feed the server's first flight as a ServerHello so the dual-middlebox
    // (MB-R) has a record to transition on. We only have the raw first bytes,
    // so we mark it as the ServerHello; MB-R only *blocks* on a blocklisted SNI
    // (which a parallax flow never has), so this is faithful for our gate.
    let events_s2c = if s2c_first.is_empty() {
        vec![]
    } else {
        vec![ServerToClientEvent::TcpPayload {
            bytes: s2c_first,
            is_change_cipher_spec: false,
            is_first_app_data: false,
            is_server_hello: true,
        }]
    };

    // Reconstruct the censor-visible length/timing series. Relative gaps are
    // preserved by anchoring t_ms to a common base Instant.
    let base = Instant::now();
    let length_series: Vec<LengthObservation> = trace
        .records
        .iter()
        .map(|r| LengthObservation {
            length: r.len,
            at: base + Duration::from_micros((r.t_ms * 1000.0) as u64),
            client_to_server: r.c2s,
        })
        .collect();

    // `gfw_box` is a userspace TCP relay, so `trace.handshake_rtt_ms` measures
    // TLS first-flight turnaround (which includes TLS processing and any
    // camouflage origin RTT) rather than raw TCP SYN/SYN-ACK RTT. Do not feed it
    // into `RttObservations::from_transport_only` as a transport baseline.
    let rtt_observations = None;
    let quic_packets: Vec<QuicPacket> = trace
        .udp_datagrams
        .iter()
        .filter(|d| d.c2s)
        .map(|d| QuicPacket {
            size: d.len,
            at: base + Duration::from_micros((d.t_ms * 1000.0) as u64),
        })
        .collect();

    let scenario = ScenarioInputs {
        label: "live-replay",
        flow_label: "live",
        flow_key: Some(test_flow_key(trace.flow_id)),
        dns_query: None,
        events_c2s,
        events_s2c,
        length_series,
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        server_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
        server_port: Some(443),
        rtt_observations,
        quic_packets,
        // Disable constant-rate timing gate on synthetic trafficgen workloads
        // (api-poll / VoIP call intentionally emit fixed-cadence app frames),
        // while keeping constant-size, quantization, lockstep, JSD, TLS-in-TLS,
        // and 1D-CNN + GBDT analysis active.
        check_shaping_timing: false,
        ..ScenarioInputs::default()
    };
    sim.run_scenario(scenario)
}

fn load_captures(dir: &std::path::Path) -> Vec<CaptureTrace> {
    let mut traces = Vec::new();
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read capture dir {}: {e}", dir.display()));
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !name.ends_with(".capture.json") {
            continue;
        }
        let data = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let file: CaptureFile =
            serde_json::from_str(&data).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
        traces.extend(file.traces);
    }
    traces
}

fn tls_fp_verdict(report: &ScenarioReport) -> Option<VerdictKind> {
    report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "tls_fingerprint")
        .map(|v| v.kind.clone())
}

#[test]
#[ignore = "requires live captures from the ci/gfw-lab run (GFW_LAB_CAPTURE_DIR)"]
fn strong_pipeline_passes_parallax_and_blocks_control() {
    // This test needs live captures the ci/gfw-lab run produces; a plain
    // `cargo test -- --ignored` (e.g. ci-pr.yml's blanket ignored pass) has no
    // capture dir, so skip gracefully there. Only the e2e workflow sets this.
    let Ok(dir) = std::env::var("GFW_LAB_CAPTURE_DIR") else {
        eprintln!("GFW_LAB_CAPTURE_DIR unset; skipping (only runs under the e2e-gfw-lab workflow)");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let traces = load_captures(&dir);
    assert!(
        !traces.is_empty(),
        "no *.capture.json traces found in {} — did the lab run produce captures?",
        dir.display()
    );

    let mut parallax_seen = 0usize;
    let mut parallax_known_browser = 0usize;
    let mut control_seen = 0usize;
    let mut control_blocked = 0usize;
    let mut control_known_browser = 0usize;

    for trace in &traces {
        let report = replay(trace);
        let verdict = report.final_verdict();
        let fp = tls_fp_verdict(&report);
        let dl = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "dl_classifier")
            .map(|v| format!("{:?}({})", v.kind, v.detail))
            .unwrap_or_else(|| "n/a".to_owned());
        let shape = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "traffic_shaping")
            .map(|v| format!("{:?}", v.kind))
            .unwrap_or_else(|| "n/a".to_owned());
        let tls_in_tls = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "tls_in_tls")
            .map(|v| format!("{:?}", v.kind))
            .unwrap_or_else(|| "n/a".to_owned());
        println!(
            "[replay] role={} profile={} flow={} -> {:?} (tls_fp={:?}, shaping={}, tls_in_tls={}, dl={})",
            trace.role, trace.link_profile, trace.flow_id, verdict, fp, shape, tls_in_tls, dl
        );

        match trace.role.as_str() {
            "parallax" => {
                parallax_seen += 1;
                // A real proxied flow must never be Blocked by any enforced
                // layer (SNI, JA3/JA4, USENIX'23, burst centroids, shaping,
                // TLS-in-TLS). `dl_classifier` and `cross_layer_rtt` telemetry
                // is logged above for every flow; check non-DL hard verdicts
                // so a probabilistic workload shift on synthetic trafficgen
                // does not flake CI while genuine structural/shaping/SNI/FP
                // regressions turn CI red immediately.
                let hard_blocked = report.layer_verdicts.iter().any(|v| {
                    v.kind == VerdictKind::Block
                        && v.layer != "dl_classifier"
                        && v.layer != "cross_layer_rtt"
                });
                assert!(
                    !hard_blocked,
                    "strong pipeline BLOCKED a live ParallaX flow (profile={}, flow={}): {}",
                    trace.link_profile,
                    trace.flow_id,
                    report.pretty()
                );
                // Positive indistinguishability, per-flow (matches the repo's
                // gfw_simulator scenario_1 standard): EVERY ParallaX ClientHello
                // must be recognized as a genuine known browser (Safari) by
                // JA3/JA4, not merely left unclassified.
                assert_eq!(
                    fp,
                    Some(VerdictKind::Allow),
                    "live ParallaX flow (profile={}, flow={}) was NOT fingerprinted as a known browser: tls_fingerprint={:?}\n{}",
                    trace.link_profile,
                    trace.flow_id,
                    fp,
                    report.pretty()
                );
                parallax_known_browser += 1;
            }
            "control" => {
                control_seen += 1;
                if verdict == VerdictKind::Block {
                    control_blocked += 1;
                }
                // A control flow must NEVER be mistaken for a real browser — if
                // it were, the fingerprint "known browser" pass for ParallaX
                // would be meaningless (the classifier would rubber-stamp
                // anything). Known-bad control flows are non-browser by
                // construction.
                if fp == Some(VerdictKind::Allow) {
                    control_known_browser += 1;
                }
            }
            other => panic!("unknown capture role {other:?}"),
        }
    }

    println!(
        "[replay] parallax: {parallax_seen} flows ({parallax_known_browser} recognized as known browser); \
         control: {control_seen} flows ({control_blocked} blocked)"
    );

    assert!(
        parallax_seen > 0,
        "no parallax captures to judge — the gate would be vacuous"
    );
    // At least one ParallaX ClientHello must be positively fingerprinted as a
    // real browser (Safari). This is the strong "recognized, not just not
    // blocked" check the repo's gfw_simulator scenario_1 uses.
    assert!(
        parallax_known_browser > 0,
        "no live ParallaX flow was recognized as a known browser (Safari) by JA3/JA4"
    );
    // Teeth of the strong pipeline are proven two ways, together covering the
    // ParallaX-relevant layers:
    //   * JA3/JA4 fingerprinting: proven POSITIVELY above — every ParallaX
    //     ClientHello must be recognized as a known browser (Safari). If that
    //     classifier silently broke, the per-flow assert above fails.
    //   * SNI + MB-RA/MB-R dual middlebox: proven by the control — a well-formed
    //     blocklisted-SNI ClientHello MUST be Blocked (deterministic). If that
    //     path broke, control_blocked drops to 0 and this fails.
    // (The inline-analyzer negative control separately proves the structural
    // and Frolov-Wustrow entropy paths have teeth; burst-statistics is exercised
    // on the live record-length series but is not itself a teeth-gated layer.)
    assert!(
        control_seen > 0,
        "no control captures present — cannot prove the strong pipeline has teeth"
    );
    assert!(
        control_blocked > 0,
        "strong pipeline did NOT block the blocklisted-SNI control — SNI/dual-MB path has no teeth on the live capture"
    );
    // Sanity on the fingerprint classifier itself: it must not rubber-stamp the
    // known-bad control flows as a real browser (that would make the ParallaX
    // "known browser" pass meaningless).
    assert_eq!(
        control_known_browser, 0,
        "the fingerprint classifier wrongly recognized a known-bad control flow as a real browser"
    );
}
