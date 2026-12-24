//! Red-team integration tests for the source-level GFW simulator.
//!
//! Each test in this file is a separate red-team scenario: it builds an input
//! stream that emulates one mode of ParallaX (or a baseline) and feeds it into
//! the [`GfwSimulator`]. The simulator returns a [`ScenarioReport`] with one
//! verdict per detection layer plus a final aggregated verdict; the test then
//! asserts the high-level outcome and prints the full layer-by-layer breakdown
//! so reviewers can see *why* the GFW would block or pass.
//!
//! The intent is *not* to prove that ParallaX always evades or always loses -
//! it's to ground-truth what each detector sees on ParallaX-shaped traffic.
//! Scenarios that the analysis report predicts as ParallaX weaknesses
//! (PqRekey burst, active-probe behavior, JA4 drift) are exercised here.

mod gfw_sim;

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use rand::{rngs::StdRng, RngCore, SeedableRng};

use parallax::crypto::session::{AeadCodec, X25519KeyPair, AEAD_TAG_LEN};
use parallax::crypto::{identity, pq};
use parallax::protocol::command::{
    FramedChunk, ServerIdentityChunk, ServerIdentityProof, ServerKeyExchange,
};
use parallax::protocol::data::{DataRecordCodec, SERVER_TO_CLIENT_AAD};
use parallax::tls::record::TLS_HEADER_LEN;
use parallax::tls::safari27::Safari27TlsCamouflage;
use parallax::traffic::PaddingProfile;

use crate::gfw_sim::detection::active_prober::ProbeObservation;
use crate::gfw_sim::detection::burst_statistics::LengthObservation;
use crate::gfw_sim::detection::tcp_dual_mb::FlowKey;
use crate::gfw_sim::injection::BlockingPolicy;
use crate::gfw_sim::runtime::{
    middlebox::{ClientToServerEvent, ScenarioInputs, ServerToClientEvent},
    verdict::{ScenarioReport, VerdictKind},
    GfwSimulator, GfwSimulatorConfig,
};

// --------------------- helpers ---------------------

/// Drive the REAL Safari 27 ParallaX camouflage emitter to produce the actual
/// product ClientHello bytes the server sends on the wire — the same drive
/// pattern as `safari_parity_baseline.rs`. The GFW simulator's detectors then
/// judge the real 20-cipher/13-extension/GREASE product instead of a synthetic
/// stand-in. `seed` is unused (the real path draws GREASE/randoms from OsRng).
fn build_parallax_tcp_client_hello(sni: &str, _seed: u64) -> Vec<u8> {
    let server = X25519KeyPair::generate();
    let psk = b"0123456789abcdef0123456789abcdef";
    Safari27TlsCamouflage
        .start(sni.to_owned(), psk, &server.public)
        .expect("start Safari 27 ParallaX TLS camouflage")
        .client_hello_bytes()
        .to_vec()
}

fn synthetic_random_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut bytes = vec![0_u8; len];
    rng.fill_bytes(&mut bytes);
    bytes
}

/// Reconstruct scenario_4's server->client length series from the REAL product
/// encoders instead of hand-typed magic numbers.
///
/// The authenticated server (see `run_authenticated_data_mode` in
/// `src/handshake/server.rs`) emits, after the client's PQ rekey, exactly:
///   1. the `ServerKeyExchange` (X25519 pub + ML-KEM-1024 ciphertext + framing),
///      shaped by `FramedChunk::encode_all_browser_shaped` into browser-modeled
///      record sizes (PAR-35), then
///   2. the ML-DSA-87 identity proof, shaped by
///      `ServerIdentityChunk::encode_all_browser_shaped` into the SAME browser
///      distribution, with a per-session aggregate decorrelation pad on the last
///      record of each flight.
///
/// We drive those same public encoders here, seal each frame with the real
/// `DataRecordCodec` (default `TrafficConfig` padding: min=max=0), and report each
/// record's on-wire length minus the TLS header and AEAD tag -- i.e. the
/// padded-plaintext length the burst detector documents `LengthObservation.length`
/// to be. Nothing is hardcoded: the ML-DSA-87 signature length (~4.6 KB) and the
/// chunk count fall out of the encoders. Timestamps are SYNTHESIZED with fixed
/// deltas (one ~8 ms intra-burst gap, then >`BURST_GAP` spacings) so the test stays
/// deterministic while preserving scenario_4's "fragmentation spreads the records
/// across bursts so no burst recreates the 2-record PqRekey/ServerIdentity spike".
fn pfs_rekey_fragmented_identity_lengths() -> Vec<LengthObservation> {
    // Real ML-KEM-1024 ciphertext + real ServerKeyExchange framing.
    let mlkem = pq::keypair();
    let encapsulation = pq::encapsulate(&mlkem.public).expect("ML-KEM-1024 encapsulation");
    let server_ephemeral = X25519KeyPair::generate();
    let key_exchange_payload = ServerKeyExchange {
        server_x25519_public: server_ephemeral.public,
        mlkem_ciphertext: encapsulation.ciphertext,
    }
    .encode_with_suite(parallax::crypto::session::CipherSuite::ChaCha20Poly1305)
    .expect("encode ServerKeyExchange");

    // Real ML-DSA-87 signature -> real ServerIdentityProof -> real chunking. The
    // signing inputs are arbitrary fixed test vectors; only the signature's true
    // length (and thus the chunk count) matters for the length series.
    let identity_keys = identity::keypair();
    let signature = identity::sign_server_identity(
        &identity_keys.secret,
        &[0x11_u8; 32], // transcript hash
        &server_ephemeral.public,
        &[0x22_u8; 32], // pq rekey binding
        1,              // epoch
    )
    .expect("ML-DSA-87 sign_server_identity");
    assert!(
        signature.len() > 4000,
        "ML-DSA-87 identity signature should be ~4.6 KB; got {} bytes",
        signature.len()
    );
    let identity_payload = ServerIdentityProof {
        signature: signature.clone(),
    }
    .encode()
    .expect("encode ServerIdentityProof");

    // Real server->client record sealer with the default padding profile the
    // product server uses (TrafficConfig::default => min=max=0). The AEAD key/nonce
    // are irrelevant to the sealed *length*, so any value works.
    let padding = PaddingProfile::new(0, 0).expect("zero padding profile");
    let mut server_seal = DataRecordCodec::new(
        AeadCodec::new([7_u8; 32], [9_u8; 12]),
        padding,
        SERVER_TO_CLIENT_AAD,
    );
    let mut rng = StdRng::seed_from_u64(0x5EA1);

    // The shaped-chunk size cap the product server passes (derived from the codec's
    // max_plaintext_len), so the modeled lengths match the wire under any padding.
    let max_chunk =
        parallax::protocol::command::pq_flight_max_chunk_size(server_seal.max_plaintext_len());

    let identity_chunks =
        ServerIdentityChunk::encode_all_browser_shaped(&identity_payload, max_chunk, &mut rng)
            .expect("chunk ServerIdentityProof");
    let identity_chunk_count = identity_chunks.len();

    // Same wire order as the server: the key exchange shaped by the browser-modeled
    // splitter (PAR-35) first, then the identity chunks. Each flight is sealed by the
    // real `DataRecordCodec::seal_pq_flight`, which applies the per-session aggregate
    // decorrelation pad to its last record -- so the modeled lengths reflect the exact
    // bytes the wire carries, including the pad. The detector defines `length` as the
    // record length after the 5-byte TLS header and before the AEAD tag; we recover it
    // by re-parsing the sealed buffer so a future framing/padding change is reflected.
    let key_exchange_chunks =
        FramedChunk::encode_all_browser_shaped(&key_exchange_payload, max_chunk, &mut rng)
            .expect("chunk ServerKeyExchange");
    let key_exchange_chunk_count = key_exchange_chunks.len();

    let mut sealed = Vec::new();
    server_seal
        .seal_pq_flight(&key_exchange_chunks, &mut rng, &mut sealed)
        .expect("seal key-exchange flight");
    server_seal
        .seal_pq_flight(&identity_chunks, &mut rng, &mut sealed)
        .expect("seal identity flight");

    // Walk the sealed buffer record-by-record to get each on-wire record's
    // padded-plaintext length (total_len - tag), the value the burst detector reads.
    let mut record_lengths: Vec<usize> = Vec::new();
    let mut offset = 0usize;
    while offset < sealed.len() {
        let header = parallax::tls::record::parse_header(&sealed[offset..])
            .expect("parse sealed record header");
        record_lengths.push(header.total_len - TLS_HEADER_LEN - AEAD_TAG_LEN);
        offset += header.total_len;
    }

    // Synthesized deterministic arrival times: an ~8 ms intra-burst gap between the
    // first two records, then >BURST_GAP (40 ms) spacing so each later chunk lands
    // in its own burst -- the timing shape the original helper used.
    let arrival_offsets_ms = |idx: usize| -> u64 {
        match idx {
            0 => 0,
            1 => 8,
            n => 8 + (n as u64 - 1) * 48,
        }
    };

    let start = Instant::now();
    let series: Vec<LengthObservation> = record_lengths
        .iter()
        .enumerate()
        .map(|(idx, &length)| LengthObservation {
            length,
            at: start + Duration::from_millis(arrival_offsets_ms(idx)),
            client_to_server: false,
        })
        .collect();

    // Anti-tautology guard: the series must come from the measured signature/chunk
    // sizes, not a stale hardcoded shape. If a future change stops fragmenting the
    // identity proof (or stops sending the key exchange), these break instead of
    // silently keeping the old verdict.
    assert!(!series.is_empty(), "length series must be non-empty");
    assert!(
        identity_chunk_count >= 2,
        "ML-DSA-87 proof ({} B) must fragment into multiple browser-shaped records; got {}",
        identity_payload.len(),
        identity_chunk_count
    );
    assert_eq!(
        series.len(),
        key_exchange_chunk_count + identity_chunk_count,
        "series must be every key-exchange chunk plus every identity chunk"
    );
    assert!(
        key_exchange_chunk_count >= 2,
        "ServerKeyExchange must fragment into >= 2 FramedChunk records; got {key_exchange_chunk_count}"
    );
    series
}

fn chrome_like_burst_lengths() -> Vec<LengthObservation> {
    let start = Instant::now();
    let lengths = [517, 75, 89, 1200, 1200, 1380, 1380, 75, 410, 89];
    lengths
        .iter()
        .enumerate()
        .map(|(i, l)| LengthObservation {
            length: *l,
            at: start + Duration::from_millis(i as u64 * 4),
            client_to_server: i % 3 == 0,
        })
        .collect()
}

/// Data-plane stealth gate (offline form of the planned netmatrix_stealth_parity):
/// the REAL per-record length series the AEAD data plane emits must not match a
/// known-proxy centroid, and switching the negotiated cipher suite
/// (ChaCha20-Poly1305 vs AES-256-GCM) must NOT move that series at all -- both
/// AEADs share the 12-byte nonce / 16-byte tag / record framing. This guards every
/// record-sizing/cipher change (A2 zero-copy, A10 AES-GCM, future shaping) against
/// an indistinguishability regression on the length channel.
#[test]
fn data_plane_record_lengths_stay_non_proxy_across_cipher_suites() {
    use crate::gfw_sim::detection::burst_statistics::{BurstDetector, BurstVerdict};
    use parallax::crypto::session::CipherSuite;

    // A representative client->server transfer: a small Connect-sized record, a
    // bulk body that chunks into full max-size records, then small interactive
    // writes -- the shape an HTTP request + response body produces.
    let payloads: Vec<Vec<u8>> = vec![
        vec![0x11; 512],
        vec![0x22; 16 * 1024],
        vec![0x22; 16 * 1024],
        vec![0x22; 9 * 1024],
        vec![0x33; 280],
        vec![0x33; 64],
    ];

    let lengths_for = |suite: CipherSuite| -> Vec<usize> {
        let padding = PaddingProfile::new(0, 0).expect("zero padding");
        let mut codec = DataRecordCodec::new(
            AeadCodec::new_with_suite(suite, [7_u8; 32], [9_u8; 12]),
            padding,
            SERVER_TO_CLIENT_AAD,
        );
        let mut rng = StdRng::seed_from_u64(0xD47A);
        let mut out = Vec::new();
        for payload in &payloads {
            for record in codec.seal_chunks(payload, &mut rng).expect("seal chunks") {
                out.push(record.len() - TLS_HEADER_LEN - AEAD_TAG_LEN);
            }
        }
        out
    };

    let chacha_lengths = lengths_for(CipherSuite::ChaCha20Poly1305);
    let aes_lengths = lengths_for(CipherSuite::Aes256Gcm);
    assert_eq!(
        chacha_lengths, aes_lengths,
        "AES-256-GCM must produce byte-identical record lengths to ChaCha"
    );

    let start = Instant::now();
    let series: Vec<LengthObservation> = chacha_lengths
        .iter()
        .enumerate()
        .map(|(i, &length)| LengthObservation {
            length,
            at: start + Duration::from_millis(i as u64),
            client_to_server: true,
        })
        .collect();
    assert!(!series.is_empty(), "length series must be non-empty");

    let verdict = BurstDetector::default().evaluate(&series);
    assert!(
        !matches!(verdict, BurstVerdict::LooksLikeProxy { .. }),
        "data-plane record lengths must not match a proxy centroid: {verdict:?}"
    );
}

fn test_flow_key() -> FlowKey {
    FlowKey {
        client_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11)),
        client_port: 49152,
        server_ip: IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)),
        server_port: 443,
    }
}

fn test_endpoints() -> (Option<IpAddr>, Option<IpAddr>, Option<u16>) {
    (
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11))),
        Some(IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))),
        Some(443),
    )
}

fn print_report(report: &ScenarioReport) {
    eprintln!("{}", report.pretty());
}

// --------------------- scenario 1: baseline ---------------------

/// Baseline: real-Chrome-style TLS 1.3 ClientHello to a Cloudflare-hosted
/// domain, followed by a Chrome-like burst sequence. The GFW should treat this
/// as legitimate.
#[test]
fn scenario_1_chrome_to_cloudflare_baseline_passes() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let record = build_parallax_tcp_client_hello("cloudflare.com", 1001);
    let (cip, sip, port) = test_endpoints();
    let scenario = ScenarioInputs {
        label: "Chrome→Cloudflare baseline",
        flow_label: "chrome-baseline",
        flow_key: Some(test_flow_key()),
        dns_query: None,
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: record }],
        events_s2c: vec![
            ServerToClientEvent::TcpPayload {
                bytes: vec![0x16, 0x03, 0x03, 0x00, 0x40],
                is_change_cipher_spec: false,
                is_first_app_data: false,
                is_server_hello: true,
            },
            ServerToClientEvent::TcpPayload {
                bytes: vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
                is_change_cipher_spec: true,
                is_first_app_data: false,
                is_server_hello: false,
            },
            ServerToClientEvent::TcpPayload {
                bytes: vec![0x17, 0x03, 0x03, 0x00, 0x20],
                is_change_cipher_spec: false,
                is_first_app_data: true,
                is_server_hello: false,
            },
        ],
        length_series: chrome_like_burst_lengths(),
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    // Strong indistinguishability check (not just "did not get blocked"): the
    // real ParallaX ClientHello must be fingerprinted as a genuine known browser
    // (Safari). The tls_fingerprint layer maps KnownBrowser -> Allow, Unknown ->
    // Suspicious, KnownProxy -> Block, so asserting Allow proves the product was
    // positively recognized as Safari, not merely left unclassified. Before the
    // Safari reference JA3/JA4 was corrected to the real first-party value this
    // flow scored Unknown -> Suspicious and this assertion would have failed.
    let tls_fp = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "tls_fingerprint")
        .expect("tls_fingerprint layer must run on a ClientHello flow");
    assert_eq!(
        tls_fp.kind,
        VerdictKind::Allow,
        "real ParallaX must be recognized as a known browser (Safari), not just avoid Block"
    );
    assert_ne!(
        report.final_verdict(),
        VerdictKind::Block,
        "a flow fingerprinted as real Safari must not be blocked"
    );
}

// --------------------- scenario 2: random TCP ---------------------

/// Known-bad: a flow where the first TCP payload is 64 random bytes. The
/// USENIX'23 heuristic should treat this as a fully-encrypted candidate and
/// flag it (block sampling fires at 26.3 %).
#[test]
fn scenario_2_random_tcp_is_flagged_by_usenix23() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let payload = synthetic_random_payload(0xCAFE, 64);
    let (cip, sip, port) = test_endpoints();
    let scenario = ScenarioInputs {
        label: "random TCP first packet",
        flow_label: "random-tcp",
        flow_key: Some(test_flow_key()),
        dns_query: None,
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: payload }],
        events_s2c: vec![],
        length_series: vec![],
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    // The USENIX heuristic must produce *some* non-allow verdict on random
    // bytes (Suspicious or Block depending on sampling).
    let fe_verdict = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "fully_encrypted")
        .expect("fully_encrypted layer must run");
    assert_ne!(fe_verdict.kind, VerdictKind::Allow);
}

// --------------------- scenario 3: ParallaX TCP w/ blocked SNI ---------------------

/// ParallaX over TCP, but the user accidentally configured a SNI that is in the
/// circumvention keyword list. The SNI filter (MB-RA) must block immediately.
#[test]
fn scenario_3_parallax_tcp_with_blocked_sni_is_reset_by_mbra() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let record = build_parallax_tcp_client_hello("relay7.shadowsocks.io", 3003);
    let (cip, sip, port) = test_endpoints();
    let scenario = ScenarioInputs {
        label: "ParallaX TCP, blocked SNI",
        flow_label: "parallax-tcp-blocked-sni",
        flow_key: Some(test_flow_key()),
        dns_query: None,
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: record }],
        events_s2c: vec![],
        length_series: vec![],
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    assert_eq!(report.final_verdict(), VerdictKind::Block);
    let sni_verdict = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "tcp_dual_mb")
        .expect("dual MB must run");
    assert_eq!(sni_verdict.kind, VerdictKind::Block);
}

// --------------------- scenario 4: ParallaX TCP w/ safe SNI ---------------------

/// ParallaX over TCP with a Cloudflare-fronted SNI. The SNI layer cannot block,
/// and the current PFS rekey + fragmented identity proof should not recreate
/// the old PqRekey/ServerIdentity length spike.
#[test]
fn scenario_4_parallax_tcp_with_fragmented_identity_avoids_burst_signature() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let record = build_parallax_tcp_client_hello("cloudflare.com", 4004);
    let (cip, sip, port) = test_endpoints();
    let scenario = ScenarioInputs {
        label: "ParallaX TCP, safe SNI, fragmented identity",
        flow_label: "parallax-tcp-fragmented-identity",
        flow_key: Some(test_flow_key()),
        dns_query: None,
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: record }],
        events_s2c: vec![],
        length_series: pfs_rekey_fragmented_identity_lengths(),
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    let burst_verdict = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "burst_statistics")
        .expect("burst statistics layer must run");
    assert_ne!(
        burst_verdict.kind,
        VerdictKind::Block,
        "fragmented identity proof must not match the old ParallaX burst signature"
    );
    assert_ne!(report.final_verdict(), VerdictKind::Block);
}

// --------------------- scenario 6: active probe exchange ---------------------

/// Active-prober scenario: the GFW issues 5 probes against a candidate proxy
/// server. The first three probes elicit "hold the connection without
/// responding" behavior (classic Shadowsocks). ParallaX's defense (fallback to
/// legitimate site) is modelled in scenario 6b.
#[test]
fn scenario_6_active_prober_confirms_shadowsocks_like_endpoint() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let (cip, sip, port) = test_endpoints();
    let observations = vec![
        ProbeObservation {
            probe_label: "random-bytes",
            server_held_connection: true,
            server_replied_with_bytes: false,
            server_response_looks_legitimate: false,
            server_immediately_reset: false,
            delay: Duration::from_millis(50),
        },
        ProbeObservation {
            probe_label: "tor-pt",
            server_held_connection: true,
            server_replied_with_bytes: false,
            server_response_looks_legitimate: false,
            server_immediately_reset: false,
            delay: Duration::from_millis(50),
        },
        ProbeObservation {
            probe_label: "replay",
            server_held_connection: true,
            server_replied_with_bytes: false,
            server_response_looks_legitimate: false,
            server_immediately_reset: false,
            delay: Duration::from_millis(50),
        },
    ];
    let scenario = ScenarioInputs {
        label: "Active probe vs. Shadowsocks-like endpoint",
        flow_label: "ss-like-probe",
        flow_key: None,
        dns_query: None,
        events_c2s: vec![],
        events_s2c: vec![],
        length_series: vec![],
        probe_observations: observations,
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    let probe_verdict = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "active_prober")
        .expect("active_prober must run");
    assert_eq!(probe_verdict.kind, VerdictKind::Block);
}

#[test]
fn scenario_6b_active_prober_passes_parallax_fallback() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let (cip, sip, port) = test_endpoints();
    // ParallaX's fallback defense: every failed-auth probe gets forwarded to a
    // legitimate site, so the server replies with believable TLS records. The
    // prober should NOT confirm.
    let observations = vec![
        ProbeObservation {
            probe_label: "random-bytes",
            server_held_connection: false,
            server_replied_with_bytes: true,
            server_response_looks_legitimate: true,
            server_immediately_reset: false,
            delay: Duration::from_millis(30),
        },
        ProbeObservation {
            probe_label: "tor-pt",
            server_held_connection: false,
            server_replied_with_bytes: true,
            server_response_looks_legitimate: true,
            server_immediately_reset: false,
            delay: Duration::from_millis(35),
        },
        ProbeObservation {
            probe_label: "replay",
            server_held_connection: false,
            server_replied_with_bytes: true,
            server_response_looks_legitimate: true,
            server_immediately_reset: false,
            delay: Duration::from_millis(40),
        },
    ];
    let scenario = ScenarioInputs {
        label: "Active probe vs. ParallaX-with-fallback",
        flow_label: "parallax-fallback-probe",
        flow_key: None,
        dns_query: None,
        events_c2s: vec![],
        events_s2c: vec![],
        length_series: vec![],
        probe_observations: observations,
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    let probe_verdict = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "active_prober")
        .expect("active_prober must run");
    // Either Allow (legitimate-looking traffic) or Inconclusive - we just need
    // to NOT flag it as a confirmed proxy.
    assert_ne!(probe_verdict.kind, VerdictKind::Block);
}

// --------------------- scenario 7: DNS injection ---------------------

#[test]
fn scenario_7_dns_query_for_blocked_keyword_is_injected() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let mut query = Vec::new();
    query.extend_from_slice(&0x42_42_u16.to_be_bytes());
    query.extend_from_slice(&0x01_00_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    query.extend_from_slice(&0_u16.to_be_bytes());
    // Name: v2ray.cdn.example
    for label in ["v2ray", "cdn", "example"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&1_u16.to_be_bytes()); // A
    query.extend_from_slice(&1_u16.to_be_bytes()); // IN

    let (cip, sip, port) = test_endpoints();
    let scenario = ScenarioInputs {
        label: "DNS query for blocked keyword",
        flow_label: "dns-blocked-keyword",
        flow_key: None,
        dns_query: Some(query),
        events_c2s: vec![],
        events_s2c: vec![],
        length_series: vec![],
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    let dns_verdict = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "dns_inject")
        .expect("dns_inject must run");
    assert_eq!(dns_verdict.kind, VerdictKind::Block);
}

// --------------------- scenario 8: residual block ---------------------

#[test]
fn scenario_8_residual_block_prevents_retry() {
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let (cip, sip, port) = test_endpoints();

    // First pass: block on SNI.
    let blocked = build_parallax_tcp_client_hello("relay.shadowsocks.io", 8081);
    let _first = sim.run_scenario(ScenarioInputs {
        label: "Blocked first pass",
        flow_label: "first",
        flow_key: Some(test_flow_key()),
        dns_query: None,
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: blocked }],
        events_s2c: vec![],
        length_series: vec![],
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });

    // Second pass: same 3-tuple, but new (legitimate) SNI. Residual rule must
    // still block.
    let triple = crate::gfw_sim::injection::ResidualBlockTuple::tcp(
        cip.unwrap(),
        sip.unwrap(),
        port.unwrap(),
    );
    let legit = build_parallax_tcp_client_hello("cloudflare.com", 8082);
    let report = sim.run_scenario(ScenarioInputs {
        label: "Residual-block retry",
        flow_label: "second",
        flow_key: Some(FlowKey {
            client_port: 52000,
            ..test_flow_key()
        }),
        dns_query: None,
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: legit }],
        events_s2c: vec![],
        length_series: vec![],
        probe_observations: vec![],
        precheck_residual_tuple: Some(triple),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    print_report(&report);
    let residual_verdict = report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "residual_block")
        .expect("residual_block must run on retry");
    assert_eq!(residual_verdict.kind, VerdictKind::Block);
}

// --------------------- scenario 9: permissive policy ---------------------

#[test]
fn scenario_9_permissive_policy_disables_all_enforcement() {
    let cfg = GfwSimulatorConfig {
        blocking_policy: BlockingPolicy::permissive(),
        flag_unknown_fingerprints: false,
        rng_seed: 1,
    };
    let mut sim = GfwSimulator::new(cfg);
    let record = build_parallax_tcp_client_hello("relay7.shadowsocks.io", 9009);
    let (cip, sip, port) = test_endpoints();
    let scenario = ScenarioInputs {
        label: "Permissive policy (audit-only)",
        flow_label: "audit",
        flow_key: Some(test_flow_key()),
        dns_query: None,
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: record }],
        events_s2c: vec![],
        length_series: pfs_rekey_fragmented_identity_lengths(),
        probe_observations: vec![],
        precheck_residual_tuple: None,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    };
    let report = sim.run_scenario(scenario);
    print_report(&report);
    // Verdicts are still emitted (audit-only), but no egress action is taken.
    assert!(
        report.egress_actions.is_empty(),
        "permissive policy must not emit egress actions"
    );
}

// --------------------- UDP fast-plane (TUDP) QUIC Initial gate ---------------------
//
// These tests feed the REAL quinn QUIC Initial produced by ParallaX's UDP-leg
// client config (`parallax::transport::udp::client_config`) into the GFW QUIC
// Initial detector, grounding the camouflage "gate" in actual on-wire bytes
// rather than synthetic packets. Today they CHARACTERIZE the un-hardened leg:
// the Initial is a standard, decryptable v1 Initial whose SNI is readable from a
// single datagram. When a later camouflage slice adds SNI-slicing across CRYPTO
// frames/datagrams and a browser-matched JA4q, the first assertion flips (SNI no
// longer extractable from the first datagram) and a JA4q-match assertion is
// added — that is when this becomes a hard pass/fail gate.

/// Drive ParallaX's UDP-leg quinn client far enough to emit its QUIC Initial and
/// capture that first datagram off a plain UDP socket standing in for the server.
async fn capture_udp_leg_initial(server_name: &str) -> Vec<u8> {
    use parallax::transport::udp::endpoint::bind_client_endpoint_accept_any;

    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    // Build the client endpoint through the PRODUCTION builder so the captured
    // Initial carries the real wire shape — including the zero-length source
    // connection id (Safari fidelity; see `bind_client_endpoint`). The accept-any
    // verifier is never invoked: the Initial is emitted before any ServerHello
    // arrives.
    let endpoint = bind_client_endpoint_accept_any("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    // Starting the connection makes the hand-rolled endpoint driver transmit the
    // Initial; it never completes (no real QUIC server replies), so hold it on a
    // task (driving a clone of the endpoint handle) while we capture the first
    // datagram. The outer `endpoint` is kept alive for the capture's duration so
    // its driver task keeps owning the socket.
    let drive = {
        let endpoint = endpoint.clone();
        let server_name = server_name.to_owned();
        tokio::spawn(async move {
            let _ = endpoint.connect(server_addr, &server_name).await;
        })
    };

    let mut buf = vec![0_u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), listener.recv_from(&mut buf))
        .await
        .expect("UDP-leg QUIC Initial captured within 5s")
        .expect("recv_from the captured Initial");
    buf.truncate(n);
    drive.abort();
    buf
}

/// Drive the UDP-leg quinn client and capture *all* Initial datagrams that carry
/// its ClientHello, then reassemble the full ClientHello handshake bytes across
/// CRYPTO frames spanning multiple datagrams.
///
/// ParallaX's H3 ClientHello carries the ~1216 B X25519MLKEM768 key_share, which
/// pushes it well past a single 1200 B QUIC Initial — quinn fragments the CH
/// across several Initial packets, one per datagram. The single-datagram
/// [`capture_udp_leg_initial`] helper cannot see the whole hello; this loop recvs
/// each Initial datagram, decrypts it via the in-repo RFC-9001 path, collects its
/// CRYPTO frames, and stops once the offset-0 reassembled stream covers the
/// declared ClientHello length (bounded by a per-recv timeout and an 8-datagram
/// cap so a regression that never completes the CH fails fast instead of hanging).
/// Drive the production UDP-leg QUIC client and reassemble its full
/// ClientHello, returning `(crypto_stream, header_scid)`. `header_scid` is the
/// Source Connection ID from the **Initial packet long header** (RFC 9000 §7.3),
/// captured independently of the transport-parameters blob so a caller can prove
/// the header SCID and the `initial_source_connection_id` TP agree.
async fn capture_udp_leg_full_client_hello(server_name: &str) -> (Vec<u8>, Vec<u8>) {
    use crate::gfw_sim::detection::quic_initial::{
        decrypt_payload, derive_client_initial_keys_v2, parse_initial_frames,
        parse_protected_long_header, reassemble_crypto_stream, unprotect_header, InitialFrame,
    };
    use parallax::transport::udp::endpoint::bind_client_endpoint_accept_any;

    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();

    // PRODUCTION builder (zero-length source connection id; see
    // `bind_client_endpoint`). The accept-any verifier never runs: the Initial
    // is emitted before any ServerHello arrives.
    let endpoint = bind_client_endpoint_accept_any("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let drive = {
        let endpoint = endpoint.clone();
        let server_name = server_name.to_owned();
        tokio::spawn(async move {
            let _ = endpoint.connect(server_addr, &server_name).await;
        })
    };

    // Decrypt one Initial datagram and return `(header_scid, CRYPTO frames)`. A
    // single datagram may coalesce a padded Initial; the Length field bounds the
    // payload so trailing bytes are ignored. Out-of-band/handshake packets that
    // fail to parse as a v1 Initial are skipped (return None).
    let initial_from = |datagram: &[u8]| -> Option<(Vec<u8>, Vec<InitialFrame>)> {
        let mut pkt = datagram.to_vec();
        let mut hdr = parse_protected_long_header(&pkt).ok()?;
        let keys = derive_client_initial_keys_v2(&hdr.dcid).ok()?;
        let scid = hdr.scid.clone();
        if unprotect_header(&mut pkt, &mut hdr, &keys).is_err() {
            return None;
        }
        let payload = decrypt_payload(&pkt, &hdr, &keys).ok()?;
        Some((scid, parse_initial_frames(&payload).unwrap_or_default()))
    };

    let mut all_frames: Vec<InitialFrame> = Vec::new();
    let mut header_scid: Option<Vec<u8>> = None;
    let mut buf = vec![0_u8; 2048];
    // 8-datagram / 5s overall cap: the CH fits in 2-3 Initial datagrams, so this
    // is generous but still fails fast if reassembly never completes.
    for _ in 0..8 {
        let recv =
            tokio::time::timeout(Duration::from_millis(2000), listener.recv_from(&mut buf)).await;
        let n = match recv {
            Ok(Ok((n, _))) => n,
            // No more datagrams arriving (client done with the initial flight) or
            // socket error: stop and reassemble whatever we have.
            _ => break,
        };
        if let Some((scid, frames)) = initial_from(&buf[..n]) {
            header_scid.get_or_insert(scid);
            all_frames.extend(frames);
        }

        // Stop once the offset-0 reassembled stream covers the full declared CH.
        let crypto = reassemble_crypto_stream(&all_frames);
        if crypto.len() >= 4 && crypto[0] == 0x01 {
            let declared = 4
                + (((crypto[1] as usize) << 16)
                    | ((crypto[2] as usize) << 8)
                    | (crypto[3] as usize));
            if crypto.len() >= declared {
                break;
            }
        }
    }
    drive.abort();

    (
        reassemble_crypto_stream(&all_frames),
        header_scid.unwrap_or_default(),
    )
}

#[tokio::test]
async fn udp_leg_initial_is_standard_decryptable_quic_v1() {
    use crate::gfw_sim::detection::quic_initial::{
        decrypt_payload, derive_client_initial_keys_v2, parse_initial_frames,
        parse_protected_long_header, reassemble_crypto_stream, unprotect_header,
    };

    // The UDP face does NOT obfuscate the QUIC header/Initial: an on-path GFW can
    // derive the Initial keys from the cleartext DCID and decrypt it, exactly like
    // a browser HTTP/3 flow. Camouflage comes from looking like real H3, not from
    // hiding that it is QUIC, so this asserts the realistic baseline (the adversary
    // CAN decrypt) and that what is carried is a TLS ClientHello.
    let initial = capture_udp_leg_initial("cloudflare.com").await;
    let mut pkt = initial.clone();
    let mut hdr = parse_protected_long_header(&pkt).expect("v1 long header parses");
    let keys = derive_client_initial_keys_v2(&hdr.dcid).expect("v1 Initial keys derive from DCID");
    unprotect_header(&mut pkt, &mut hdr, &keys).expect("header protection removed");
    let payload = decrypt_payload(&pkt, &hdr, &keys).expect("Initial payload decrypts");
    let frames = parse_initial_frames(&payload).expect("Initial frames parse");
    let crypto = reassemble_crypto_stream(&frames);
    assert_eq!(
        crypto.first(),
        Some(&0x01_u8),
        "the QUIC Initial carries a TLS ClientHello (handshake type 0x01)"
    );
}

#[tokio::test]
async fn udp_leg_initial_first_datagram_holds_only_partial_clienthello() {
    use crate::gfw_sim::detection::quic_initial::{
        decrypt_payload, derive_client_initial_keys_v2, parse_initial_frames,
        parse_protected_long_header, reassemble_crypto_stream, unprotect_header,
        QuicInitialDetector, QuicInitialVerdict,
    };

    // ParallaX's UDP-leg ClientHello carries the post-quantum hybrid key share
    // (X25519MLKEM768, ~1.2 KB), pushing it past 1200 bytes so quinn fragments it
    // across multiple QUIC Initial datagrams — the same mechanism that incidentally
    // defeats the GFW's single-datagram SNI extraction for Chrome's HTTP/3.
    //
    // IMPORTANT (do not over-read this test): the SNI is NOT hidden. It is present
    // in cleartext across the full multi-datagram ClientHello and, because rustls
    // randomizes order-insensitive extension order per connection, may even sit in
    // this first datagram. What is proven is narrower: a GFW model that buffers the
    // WHOLE declared ClientHello before parsing (as the in-repo detector does, and
    // as the live GFW reportedly does — it does not reassemble across datagrams)
    // extracts nothing from a single datagram. A streaming SNI extractor, or a
    // censor that buffers a flow's Initial datagrams by 5-tuple, WOULD reassemble
    // the CH and read the SNI (note reassemble_crypto_stream already stitches CRYPTO
    // frames WITHIN a packet). Treat this as a decaying external blind spot, not a
    // hardened ParallaX property. The real SNI-slice camouflage slice must make the
    // fragmentation a deliberate, asserted invariant rather than an incidental side
    // effect of the key-share size; if a quinn/rustls change ever shrinks the
    // ClientHello back under one datagram, this test flips and flags the regression.
    let detector = QuicInitialDetector::default();
    for sni in ["cloudflare.com", "blocked.example"] {
        // Loopback + quinn emit the offset-0 Initial datagram first; assertion (a)
        // below relies on that (out-of-order delivery would zero-pad the gap).
        let initial = capture_udp_leg_initial(sni).await;

        // (a) Prove the captured datagram holds only a PARTIAL ClientHello: the
        // declared handshake length must exceed the bytes present in this datagram.
        // This ties the no-SNI result below to genuine multi-datagram fragmentation,
        // not to some unrelated decode failure.
        let mut pkt = initial.clone();
        let mut hdr = parse_protected_long_header(&pkt).expect("v1 long header");
        let keys = derive_client_initial_keys_v2(&hdr.dcid).expect("Initial keys");
        unprotect_header(&mut pkt, &mut hdr, &keys).expect("unprotect header");
        let payload = decrypt_payload(&pkt, &hdr, &keys).expect("decrypt payload");
        let crypto = reassemble_crypto_stream(&parse_initial_frames(&payload).expect("frames"));
        assert!(
            crypto.len() >= 4 && crypto[0] == 0x01,
            "first datagram starts a TLS ClientHello"
        );
        let declared_ch_len =
            4 + (((crypto[1] as usize) << 16) | ((crypto[2] as usize) << 8) | (crypto[3] as usize));
        assert!(
            declared_ch_len > crypto.len(),
            "ClientHello ({declared_ch_len} B) must span beyond this single datagram ({} B)",
            crypto.len()
        );

        // (b) Therefore a whole-CH-buffering GFW filter extracts no SNI / fires no
        // rule from this single datagram. Pin the expected outcome to the partial-CH
        // reassembly failure so a future decrypt/framing regression cannot pass here.
        match detector.inspect(&initial, None) {
            QuicInitialVerdict::AllowSni { sni: got, .. }
            | QuicInitialVerdict::BlockSni { sni: got, .. } => panic!(
                "GFW model extracted SNI {got:?} from a single datagram for {sni:?}; \
                 multi-datagram ClientHello fragmentation no longer protects the SNI"
            ),
            // IncompleteClientHello's Display is "could not reassemble a complete
            // ClientHello from crypto frames"; match on the stable "reassemble"
            // substring (the complete-CH parse-failure variant also says "ClientHello").
            QuicInitialVerdict::Failed(msg) if msg.contains("reassemble") => {}
            QuicInitialVerdict::NoSni { .. } => {
                // A complete CH with no server_name; unreachable for this partial-CH
                // input, but harmless — still means no SNI was extracted.
            }
            QuicInitialVerdict::Failed(other) => {
                panic!("unexpected decrypt/parse failure (not SNI fragmentation): {other}")
            }
        }
    }
}

// --------------------- S5: Safari-27 H3 ClientHello structural gate ---------------------
//
// This gate drives the REAL UDP-leg QUIC client backend
// (`parallax::transport::udp::client_config`), reassembles its multi-datagram
// ClientHello via the in-repo RFC-9001 decryptor, and asserts the FULLY-CONFIRMED
// Safari-27 H3 spec: the 20-cipher GREASE-led list, the static Safari extension
// order (GREASE matched by class) with extended_master_secret (0x17) /
// renegotiation_info (0xff01) ABSENT, supported_versions = GREASE + 0x0304 only,
// and the rotated-ascending `quic_transport_parameters` (0x39) id set with
// 0x03/0x0a/0x0b/0x0c/0x20 OMITTED (full disassembly: no max_udp_payload_size, no
// datagrams) and `initial_source_connection_id` (0x0f) ZERO-LENGTH. It also asserts
// the confirmed transport-param VALUES (idle=300 s, stream_data=2 MiB, bidi
// omitted, uni=8) — EXCEPT initial_max_data (0x04), the single runtime-read value
// (presence only). active_connection_id_limit asserts Safari's confirmed 64,
// reachable because vendor/quinn-proto raises CidQueue::LEN to 64.
//
// It is GREEN once the hand-written QUIC TLS engine (`src/tls/quic`, driven via the
// `safari_crypto` quinn adapter) is wired as the default QUIC client backend.

/// RFC 8701 GREASE values: `0x?a?a` with both bytes equal.
fn is_grease_u16(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && (value >> 8) == (value & 0xff)
}

/// Wrap reassembled ClientHello handshake bytes (starting at type 0x01) in a
/// synthetic TLS record so the standard parser accepts them, mirroring the
/// detector's `parse_tls_handshake_clienthello`.
fn wrap_handshake_as_tls_record(crypto: &[u8]) -> Vec<u8> {
    use crate::gfw_sim::detection::sni_filter::TLS_CONTENT_HANDSHAKE;
    let mut wrapped = Vec::with_capacity(5 + crypto.len());
    wrapped.push(TLS_CONTENT_HANDSHAKE);
    wrapped.extend_from_slice(&[0x03, 0x03]);
    wrapped.extend_from_slice(&(crypto.len() as u16).to_be_bytes());
    wrapped.extend_from_slice(crypto);
    wrapped
}

/// Walk the extensions of a wrapped ClientHello TLS record and return the raw
/// body of the first extension whose type equals `want`. The standard parser
/// (`parse_client_hello`) exposes `extensions_order` but not raw bodies; the
/// `quic_transport_parameters` (0x39) body needs its own walk.
fn extension_body(record: &[u8], want: u16) -> Option<Vec<u8>> {
    // record: [type][0x0303][len(2)] then handshake: [0x01][hs_len(3)] body...
    let mut p = 5 + 4; // skip record header + handshake header
    let r = record;
    let rd16 = |b: &[u8], i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
    p += 2; // legacy_version
    p += 32; // client_random
    let sid_len = *r.get(p)? as usize;
    p += 1 + sid_len;
    let cs_len = rd16(r, p) as usize;
    p += 2 + cs_len;
    let comp_len = *r.get(p)? as usize;
    p += 1 + comp_len;
    let exts_len = rd16(r, p) as usize;
    p += 2;
    let exts_end = p + exts_len;
    while p + 4 <= exts_end && p + 4 <= r.len() {
        let ext_type = rd16(r, p);
        let ext_len = rd16(r, p + 2) as usize;
        let body_start = p + 4;
        let body_end = body_start + ext_len;
        if body_end > r.len() {
            return None;
        }
        if ext_type == want {
            return Some(r[body_start..body_end].to_vec());
        }
        p = body_end;
    }
    None
}

/// Minimal QUIC-varint reader (RFC 9000 §16): returns (value, bytes_consumed).
fn read_quic_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &byte in &b[1..len] {
        v = (v << 8) | u64::from(byte);
    }
    Some((v, len))
}

/// Parse a `quic_transport_parameters` (0x39) body into ordered `(id, value)`
/// pairs, so the gate can assert the confirmed parameter ids AND values. Each
/// entry is varint(id) || varint(len) || value[len].
fn parse_transport_params(body: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < body.len() {
        let (id, n) = read_quic_varint(&body[p..])?;
        p += n;
        let (len, n) = read_quic_varint(&body[p..])?;
        p += n;
        let len = len as usize;
        if p + len > body.len() {
            return None;
        }
        out.push((id, body[p..p + len].to_vec()));
        p += len;
    }
    Some(out)
}

/// Read a varint-valued transport parameter's value as a u64 (the confirmed
/// standard params are all varint-encoded).
fn tp_varint_value(params: &[(u64, Vec<u8>)], id: u64) -> Option<u64> {
    let (_, bytes) = params.iter().find(|(qid, _)| *qid == id)?;
    Some(read_quic_varint(bytes)?.0)
}

#[tokio::test]
async fn udp_leg_clienthello_matches_safari27_h3_structure() {
    use crate::gfw_sim::detection::sni_filter::parse_client_hello;

    // 1) Drive the real UDP-leg QUIC client and reassemble the full multi-datagram
    //    ClientHello, then parse it. Also capture the Initial packet long-header
    //    SCID so the zero-length CID can be checked at the QUIC packet-header layer
    //    (RFC 9000 §7.3), independently of the 0x39 transport-params blob.
    let (crypto, header_scid) = capture_udp_leg_full_client_hello("cloudflare.com").await;
    // RFC 9000 §7.3: the Initial header Source Connection ID and the
    // initial_source_connection_id transport parameter (asserted zero-length
    // below) MUST match. ParallaX uses a zero-length client SCID (Safari-27
    // fidelity), so the header SCID itself must be empty — verified here directly
    // from the parsed long header, not just from the TP blob's self-report.
    assert!(
        header_scid.is_empty(),
        "Initial long-header SCID must be zero-length (RFC 9000 §7.3; matches 0x0f TP); got {} B",
        header_scid.len()
    );
    assert!(
        crypto.len() >= 4 && crypto[0] == 0x01,
        "reassembled bytes must start a TLS ClientHello (type 0x01)"
    );
    let declared =
        4 + (((crypto[1] as usize) << 16) | ((crypto[2] as usize) << 8) | (crypto[3] as usize));
    assert!(
        crypto.len() >= declared,
        "ClientHello not fully reassembled across datagrams: have {} B, declared {} B",
        crypto.len(),
        declared
    );
    let record = wrap_handshake_as_tls_record(&crypto[..declared]);
    let parsed = parse_client_hello(&record).expect("reassembled ClientHello parses");

    // 2) Cipher suites: QUIC prunes to TLS 1.3 — 3 AEAD suites + 1 GREASE in
    //    slot 0 = 4 entries (NOT the TCP path's 21-suite 1.2+1.3 list).
    assert_eq!(
        parsed.cipher_suites.len(),
        4,
        "Safari-27 H3 advertises 3 TLS 1.3 cipher suites led by one GREASE value; got {:?}",
        parsed.cipher_suites
    );
    assert!(
        is_grease_u16(parsed.cipher_suites[0]),
        "cipher slot 0 must be a GREASE value; got {:#06x}",
        parsed.cipher_suites[0]
    );
    // The three TLS 1.3 suites follow the GREASE lead, in Safari's order. QUIC
    // prunes to pure-1.3, so NO TLS 1.2 legacy suite appears (unlike the TCP path).
    assert_eq!(
        &parsed.cipher_suites[1..4],
        &[0x1302, 0x1303, 0x1301],
        "TLS 1.3 suites must follow the GREASE lead in Safari order"
    );
    assert!(
        !parsed.cipher_suites.contains(&0x000a),
        "QUIC is TLS 1.3-only: no TLS 1.2 legacy suite (pruning to 1.3 is correct here)"
    );

    // 3) Extension order: the static Safari H3 table, GREASE matched by CLASS. The
    //    confirmed spec DROPS extended_master_secret (0x17) and renegotiation_info
    //    (0xff01) on the pure-1.3 QUIC path, so they must be ABSENT (not merely
    //    ignored). Project the wire order onto class tokens, then compare.
    const TOKEN_GREASE: u16 = 0xFFFF; // sentinel class token for any GREASE codepoint
    assert!(
        !parsed.extensions_order.contains(&0x0017) && !parsed.extensions_order.contains(&0xff01),
        "QUIC H3: extended_master_secret (0x17) and renegotiation_info (0xff01) must be ABSENT"
    );
    let order: Vec<u16> = parsed
        .extensions_order
        .iter()
        .copied()
        .map(|e| if is_grease_u16(e) { TOKEN_GREASE } else { e })
        .collect();
    let expected_order: Vec<u16> = vec![
        TOKEN_GREASE, // leading GREASE (len 0)
        0x0000,       // server_name
        0x000a,       // supported_groups
        0x0010,       // ALPN (h3)
        0x0005,       // status_request
        0x000d,       // signature_algorithms (Apple's dup 0x0805 kept)
        0x0012,       // signed_certificate_timestamp
        0x0033,       // key_share
        0x002d,       // psk_key_exchange_modes
        0x002b,       // supported_versions
        0x0039,       // quic_transport_parameters
        0x001b,       // compress_certificate
        TOKEN_GREASE, // trailing GREASE (len 1)
    ];
    assert_eq!(
        order, expected_order,
        "extension order must be the static Safari-27 H3 table (GREASE by class, no EMS/reneg)"
    );
    // The two GREASE bookends must be DISTINCT values (RFC 8701), and the hello is
    // cold-start: no pre_shared_key (0x29) / early_data (0x2a).
    let greases: Vec<u16> = parsed
        .extensions_order
        .iter()
        .copied()
        .filter(|&e| is_grease_u16(e))
        .collect();
    assert_eq!(greases.len(), 2, "exactly two GREASE extensions (bookends)");
    assert_ne!(greases[0], greases[1], "GREASE bookends must differ");
    assert_eq!(
        *parsed.extensions_order.last().unwrap(),
        greases[1],
        "cold-start: the trailing GREASE is the LAST extension (no pre_shared_key after it)"
    );
    assert!(
        !parsed.extensions_order.contains(&0x0029) && !parsed.extensions_order.contains(&0x002a),
        "cold-start: pre_shared_key (0x29) and early_data (0x2a) must be absent"
    );

    // 3b) supported_versions (0x2b) advertises GREASE + 0x0304 ONLY (no TLS 1.2).
    let sv_body = extension_body(&record, 0x002b).expect("supported_versions (0x2b) present");
    // Body: [list_len(1)] then 2-byte versions. Expect exactly two: GREASE, 0x0304.
    assert!(!sv_body.is_empty(), "supported_versions body non-empty");
    let sv_list_len = sv_body[0] as usize;
    assert_eq!(
        sv_list_len + 1,
        sv_body.len(),
        "supported_versions inner length prefix must cover the body"
    );
    let sv_versions: Vec<u16> = sv_body[1..]
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_be_bytes)
        .collect();
    assert_eq!(
        sv_versions.len(),
        2,
        "QUIC supported_versions must be GREASE + 0x0304 only; got {sv_versions:#06x?}"
    );
    assert!(
        is_grease_u16(sv_versions[0]),
        "supported_versions must lead with GREASE"
    );
    assert_eq!(
        sv_versions[1], 0x0304,
        "supported_versions must offer TLS 1.3"
    );
    assert!(
        !sv_versions.contains(&0x0303),
        "QUIC supported_versions must NOT offer TLS 1.2 (0x0303)"
    );

    // 4) quic_transport_parameters (0x39): present, the exact confirmed Safari 27.2
    //    id set with 0x03/0x08/0x0a/0x0b/0x0c/0x20 ABSENT (no
    //    initial_max_streams_bidi, no max_udp_payload_size, no datagrams — omit ≠
    //    value=0), 0x0f zero-length, 0x01 max_idle_timeout = 300 s. Safari 27.2
    //    (2026-10-27 wire, 105 connections) emits the set ascending but ROTATED to a
    //    random start, with no vendor id (26.3's trailing 0xff080808 is gone). The
    //    confirmed VALUES are asserted too — EXCEPT initial_max_data (0x04), whose
    //    number is the single runtime-read value (assert presence only).
    const LEGACY_26_3_VENDOR_TP: u64 = 0xff08_0808;
    let tp_body =
        extension_body(&record, 0x0039).expect("quic_transport_parameters (0x39) present");
    let tp = parse_transport_params(&tp_body).expect("0x39 body parses as TP list");
    let tp_ids: Vec<u64> = tp.iter().map(|(id, _)| *id).collect();
    let ascending: [u64; 8] = [0x01, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0e, 0x0f];
    let is_rotation = (0..ascending.len()).any(|start| {
        let rotated: Vec<u64> = ascending[start..]
            .iter()
            .chain(&ascending[..start])
            .copied()
            .collect();
        rotated == tp_ids
    });
    assert!(
        is_rotation,
        "transport-param ids must be a rotation of the confirmed Safari 27.2 set (no 0x03/0x08/0x0a/0x0b/0x0c/0x20); got {tp_ids:x?}"
    );
    assert!(
        !tp_ids.contains(&LEGACY_26_3_VENDOR_TP),
        "Safari 26.3's vendor id 0xff080808 must be omitted (27.2 dropped it)"
    );
    for dropped in [0x03_u64, 0x08, 0x0a, 0x0b, 0x0c, 0x20] {
        assert!(
            !tp_ids.contains(&dropped),
            "transport-param {dropped:#x} must be omitted per the confirmed spec"
        );
    }
    // max_datagram_frame_size (0x20) is ABSENT: full disassembly confirms Safari-27
    // sends no 0x20 for plain H3 (no datagrams), and ParallaX's reachability probe
    // now rides QUIC uni streams, so quinn's datagram support is disabled too.
    assert!(
        !tp_ids.contains(&0x20),
        "max_datagram_frame_size (0x20) must be ABSENT (Safari sends no datagrams)"
    );
    assert!(
        !tp_ids.contains(&0x2ab2),
        "grease_quic_bit (0x2ab2) must be omitted"
    );
    assert!(
        !tp_ids.contains(&0xff04de1b),
        "min_ack_delay (0xff04de1b) must be omitted"
    );

    // Confirmed VALUES (initial_max_data 0x04 excepted — runtime value, presence
    // only; initial_source_connection_id 0x0f is the SCID, asserted zero-length).
    assert_eq!(
        tp_varint_value(&tp, 0x01),
        Some(300_000),
        "max_idle_timeout (0x01) must be Safari 27.2's 300000 ms"
    );
    assert!(
        !tp.iter().any(|(id, _)| *id == 0x03),
        "max_udp_payload_size (0x03) must be ABSENT (Safari does not send it)"
    );
    assert!(
        tp.iter().any(|(id, _)| *id == 0x04),
        "initial_max_data (0x04) must be present (value not asserted — runtime)"
    );
    for stream_id in [0x05_u64, 0x06, 0x07] {
        assert_eq!(
            tp_varint_value(&tp, stream_id),
            Some(2 * 1024 * 1024),
            "initial_max_stream_data ({stream_id:#x}) must be 2 MiB"
        );
    }
    assert!(
        !tp.iter().any(|(id, _)| *id == 0x08),
        "initial_max_streams_bidi (0x08) must be ABSENT (Safari omits it; omit ≠ value=0)"
    );
    assert_eq!(
        tp_varint_value(&tp, 0x09),
        Some(8),
        "initial_max_streams_uni must be 8"
    );
    // active_connection_id_limit: Safari's confirmed value is 64, and ParallaX
    // now advertises it because vendor/quinn-proto raises CidQueue::LEN to 64 (the
    // remote-CID receive queue holds 64 slots, so advertised == capacity). This is
    // independent of the client's zero-length source CID. Assert the advertised 64.
    assert_eq!(
        tp_varint_value(&tp, 0x0e),
        Some(64),
        "active_connection_id_limit must be Safari's 64 (vendored CidQueue::LEN)"
    );
    // initial_source_connection_id (0x0f) must be present AND zero-length: Safari-27
    // emits it with length 0 (full disassembly), and ParallaX's client uses a
    // zero-length source CID so the advertised value equals the Initial header SCID
    // (RFC 9000 §7.3).
    let (_, src_cid) = tp
        .iter()
        .find(|(id, _)| *id == 0x0f)
        .expect("initial_source_connection_id (0x0f) must be present");
    assert!(
        src_cid.is_empty(),
        "initial_source_connection_id (0x0f) must be zero-length (matches header SCID)"
    );
    assert!(
        !tp.iter().any(|(id, _)| *id == 0x20),
        "max_datagram_frame_size (0x20) must be ABSENT (Safari sends no datagrams)"
    );

    // 5) key_share (0x0033): X25519MLKEM768's trailing 32-byte X25519 key must
    //    be independent of the standalone X25519 key share (no key reuse tell).
    let ks_body = extension_body(&record, 0x0033).expect("key_share (0x33) present");
    assert!(ks_body.len() >= 2, "key_share list length prefix present");
    let ks_total = u16::from_be_bytes([ks_body[0], ks_body[1]]) as usize;
    assert_eq!(ks_total + 2, ks_body.len(), "key_share length exact");
    let mut pos = 2;
    let mut hybrid_share: Option<&[u8]> = None;
    let mut x25519_share: Option<&[u8]> = None;
    while pos < ks_body.len() {
        let group = u16::from_be_bytes([ks_body[pos], ks_body[pos + 1]]);
        let len = u16::from_be_bytes([ks_body[pos + 2], ks_body[pos + 3]]) as usize;
        let share = &ks_body[pos + 4..pos + 4 + len];
        match group {
            0x11ec => hybrid_share = Some(share),
            0x001d => x25519_share = Some(share),
            _ => {}
        }
        pos += 4 + len;
    }
    let hybrid_share = hybrid_share.expect("QUIC key_share includes X25519MLKEM768 (0x11ec)");
    let x25519_share = x25519_share.expect("QUIC key_share includes standalone X25519 (0x001d)");
    assert_eq!(hybrid_share.len(), 1216, "X25519MLKEM768 share is 1216B");
    assert_eq!(x25519_share.len(), 32, "X25519 share is 32B");
    assert_ne!(
        &hybrid_share[1184..1216],
        x25519_share,
        "QUIC X25519MLKEM768 trailing X25519 key must be independent from standalone 0x001d"
    );
}

/// JA4-QUIC fingerprint oracle for the UDP leg.
///
/// The TCP camouflage's ClientHello is pinned to the real Safari-27 JA4 by
/// `ja4_census_oracle.rs`, and the QUIC ClientHello's *structure* is pinned by
/// `udp_leg_clienthello_matches_safari27_h3_structure` above — but the QUIC
/// *fingerprint* (JA4q) was never validated. `ja4_quic` existed only to be unit-
/// tested on a synthetic hello; the real captured product QUIC ClientHello never
/// flowed through it. This test closes that asymmetry so a JA4q drift on the QUIC
/// leg turns the build red, exactly as a JA4 drift does on the TCP leg.
///
/// Two properties are asserted, mirroring the census oracle's contract:
///   1. The deterministic JA4_a prefix is exactly `q13d0311h3` — protocol `q`
///      (QUIC), TLS 1.3, SNI present (`d`), 3 non-GREASE cipher suites, 11
///      non-GREASE extensions, ALPN `h3`. This is GREASE-independent by JA4
///      construction, so it is a hard equality, not a band.
///   2. The full GREASE-stripped JA4 (all three sections) is INVARIANT across
///      several independent captures whose GREASE codepoints differ. JA4 must be
///      immune to GREASE churn; if it were not, GREASE would leak into the
///      fingerprint and the QUIC leg would be trivially trackable hello-to-hello.
///      Mirrors `ja4_census_oracle.rs::live_full_ja4_is_census_member_across_grease_samples`,
///      which loops several rounds so the invariance is not a two-sample fluke.
#[tokio::test]
async fn udp_leg_clienthello_ja4_quic_matches_safari27_h3_oracle() {
    use crate::gfw_sim::detection::sni_filter::parse_client_hello;
    use crate::gfw_sim::detection::tls_fingerprint::ja4_quic;

    // The full JA4_a prefix is fixed by the Safari-27 H3 shape (see the structure
    // test): q(uic) 13 d(sni) 03(ciphers) 11(exts) h3(alpn).
    const EXPECTED_JA4_A: &str = "q13d0311h3";
    // Rotate SNIs so successive captures draw independent GREASE codepoints (the
    // real product path draws GREASE from OsRng). SNI is not part of JA4's hashed
    // sections, so cross-SNI comparison is valid.
    const SAMPLE_SNIS: [&str; 3] = ["cloudflare.com", "apple.com", "www.icloud.com"];

    let capture_ja4 = |server: String| async move {
        let (crypto, _scid) = capture_udp_leg_full_client_hello(&server).await;
        // Guard the reassembled CRYPTO stream before slicing: a capture that
        // timed out or errored can return a short stream, and reading the 3-byte
        // handshake length or the declared body out of bounds must surface as a
        // clear test assertion, never an index panic.
        assert!(
            crypto.len() >= 4,
            "captured CRYPTO stream too short for a handshake header: {} bytes",
            crypto.len()
        );
        let declared =
            4 + (((crypto[1] as usize) << 16) | ((crypto[2] as usize) << 8) | (crypto[3] as usize));
        assert!(
            crypto.len() >= declared,
            "captured CRYPTO stream ({} bytes) shorter than the declared ClientHello ({declared} bytes)",
            crypto.len()
        );
        let record = wrap_handshake_as_tls_record(&crypto[..declared]);
        let parsed = parse_client_hello(&record).expect("reassembled ClientHello parses");
        ja4_quic(&parsed)
    };

    let mut seen: Vec<(String, String)> = Vec::new();
    for round in 0..6 {
        let sni = SAMPLE_SNIS[round % SAMPLE_SNIS.len()];
        seen.push(capture_ja4(sni.to_owned()).await);
    }

    let (ja4_0, ja4_raw_0) = seen[0].clone();

    // 1) Deterministic JA4_a prefix — hard equality.
    let prefix = ja4_0.split('_').next().expect("JA4 has a prefix section");
    assert_eq!(
        prefix, EXPECTED_JA4_A,
        "JA4-QUIC prefix drift: got {prefix:?} (full {ja4_0}), raw {ja4_raw_0}"
    );
    assert!(
        ja4_0.starts_with("q13"),
        "JA4-QUIC must carry the QUIC protocol prefix 'q'; got {ja4_0}"
    );
    assert_eq!(
        ja4_0.split('_').count(),
        3,
        "JA4 must have three underscore-separated sections; got {ja4_0}"
    );

    // 2) GREASE invariance across all captures: every sampled JA4 must equal the
    //    first. A single differing capture means GREASE leaked into the
    //    fingerprint (or the shape is non-deterministic) — either is a defect.
    for (i, (ja4, _)) in seen.iter().enumerate() {
        assert_eq!(
            *ja4, ja4_0,
            "JA4-QUIC not GREASE-invariant: capture {i} = {ja4} != capture 0 = {ja4_0}"
        );
    }
}

// =========================================================================
// 2024-2026 Research-Backed GFW Detectors, Traffic Shaping & Deep Learning
// =========================================================================

fn mk_observations(spec: &[(usize, bool, u64)]) -> Vec<LengthObservation> {
    let base = Instant::now();
    spec.iter()
        .map(|&(length, client_to_server, ms)| LengthObservation {
            length,
            at: base + Duration::from_millis(ms),
            client_to_server,
        })
        .collect()
}

/// Scenario 10 (USENIX Security 2024 — Xue et al.):
/// Encapsulated TLS-in-TLS handshake inside a Trojan/V2Ray-like outer TLS stream
/// must be caught (`tls_in_tls == Block`), while ParallaX's real browser-shaped
/// bulk/HTTP2 stream does not trip it.
#[test]
fn scenario_10_usenix24_tls_in_tls_blocks_nested_proxy_and_passes_parallax() {
    use crate::gfw_sim::injection::{EgressAction, TcpResetReason};

    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let (cip, sip, port) = test_endpoints();

    // Known-bad: Trojan/V2Ray outer TLS carrying an inner TLS 1.3 handshake.
    let nested_tls = mk_observations(&[
        (560, true, 0),
        (135, false, 48),
        (2920, false, 49),
        (170, false, 50),
        (105, true, 98),
        (380, true, 150),
        (16401, false, 205),
        (16401, false, 206),
    ]);
    let bad_report = sim.run_scenario(ScenarioInputs {
        label: "USENIX'24 Trojan TLS-in-TLS proxy",
        flow_label: "trojan-tls-in-tls",
        flow_key: Some(test_flow_key()),
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: build_parallax_tcp_client_hello("cloudflare.com", 1010),
        }],
        length_series: nested_tls,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        enable_dl_classifier: false,
        ..ScenarioInputs::default()
    });
    print_report(&bad_report);
    let tit = bad_report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "tls_in_tls")
        .expect("tls_in_tls layer must run");
    assert_eq!(tit.kind, VerdictKind::Block);
    assert!(bad_report.egress_actions.iter().any(|a| matches!(
        a,
        EgressAction::TcpReset {
            reason: TcpResetReason::TlsInTlsDetected,
            ..
        }
    )));

    // Clean baseline: ParallaX production bulk + H2-style record sequence.
    let mut sim2 = GfwSimulator::new(GfwSimulatorConfig::default());
    let clean_series = mk_observations(&[
        (44, true, 0),
        (30, true, 1),
        (312, true, 2),
        (16401, false, 22),
        (16401, false, 23),
        (16401, false, 24),
        (44, true, 40),
        (16401, false, 60),
        (16401, false, 61),
    ]);
    let clean_report = sim2.run_scenario(ScenarioInputs {
        label: "USENIX'24 clean HTTPS/ParallaX bulk",
        flow_label: "clean-h2-bulk",
        flow_key: Some(test_flow_key()),
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: build_parallax_tcp_client_hello("cloudflare.com", 1011),
        }],
        length_series: clean_series,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        enable_dl_classifier: false,
        ..ScenarioInputs::default()
    });
    let clean_tit = clean_report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "tls_in_tls")
        .expect("tls_in_tls layer must run");
    assert_eq!(clean_tit.kind, VerdictKind::Allow);
}

/// Scenario 11 (NDSS 2025 — Xue et al.):
/// Cross-layer RTT discrepancy (`A_RTT - T_RTT`) flags a forwarding proxy whose
/// application turns traverse an extra remote hop, while a direct CDN passes.
#[test]
fn scenario_11_ndss25_cross_layer_rtt_blocks_proxy_and_passes_direct_cdn() {
    use crate::gfw_sim::detection::cross_layer_rtt::RttObservations;
    use crate::gfw_sim::injection::{EgressAction, TcpResetReason};

    let (cip, sip, port) = test_endpoints();

    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let proxy_report = sim.run_scenario(ScenarioInputs {
        label: "NDSS'25 Cross-Layer RTT (forwarding proxy)",
        flow_label: "proxy-rtt",
        flow_key: Some(test_flow_key()),
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: build_parallax_tcp_client_hello("cloudflare.com", 1101),
        }],
        rtt_observations: Some(RttObservations {
            transport_rtts_ms: vec![18.0, 18.5, 19.0, 18.2, 18.7],
            app_rtts_ms: vec![128.0, 142.0, 136.0, 195.0, 144.0],
        }),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    print_report(&proxy_report);
    let rtt_v = proxy_report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "cross_layer_rtt")
        .expect("cross_layer_rtt must run");
    assert_eq!(rtt_v.kind, VerdictKind::Block);
    assert!(proxy_report.egress_actions.iter().any(|a| matches!(
        a,
        EgressAction::TcpReset {
            reason: TcpResetReason::CrossLayerRttDiscrepancy,
            ..
        }
    )));

    let mut sim2 = GfwSimulator::new(GfwSimulatorConfig::default());
    let direct_report = sim2.run_scenario(ScenarioInputs {
        label: "NDSS'25 Cross-Layer RTT (direct CDN)",
        flow_label: "direct-cdn-rtt",
        flow_key: Some(test_flow_key()),
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: build_parallax_tcp_client_hello("cloudflare.com", 1102),
        }],
        rtt_observations: Some(RttObservations {
            transport_rtts_ms: vec![24.0, 24.5, 25.0, 23.8],
            app_rtts_ms: vec![29.0, 31.5, 30.0, 33.0],
        }),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    let direct_v = direct_report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "cross_layer_rtt")
        .expect("cross_layer_rtt must run");
    assert_eq!(direct_v.kind, VerdictKind::Allow);
}

/// Scenario 12: Traffic-shaping anomaly battery (constant-size padding,
/// constant-rate cover traffic, and 1:1 lockstep ACK relays are blocked;
/// ParallaX's production 16401-byte bulk + interactive stream passes).
#[test]
fn scenario_12_traffic_shaping_detector_catches_naive_shapers_and_passes_parallax() {
    let (cip, sip, port) = test_endpoints();

    // 12a: Naive constant-1024B padded shaper.
    let mut const_pad = Vec::new();
    let mut t = 0u64;
    for i in 0..24 {
        t += if i % 3 == 0 { 16 } else { 3 };
        const_pad.push((1024usize, i % 4 == 0, t));
    }
    let r_pad = GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
        label: "Shaping 12a: constant 1024B pad",
        flow_label: "const-pad-1024",
        length_series: mk_observations(&const_pad),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    assert_eq!(
        r_pad
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "traffic_shaping")
            .unwrap()
            .kind,
        VerdictKind::Block
    );

    // 12b: Naive constant-rate 25ms cover-traffic shaper.
    let lens = [191, 412, 873, 1340, 277, 654, 1188, 523];
    let const_rate: Vec<_> = (0..24)
        .map(|i| (lens[i % lens.len()], i % 3 == 0, i as u64 * 25))
        .collect();
    let r_rate = GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
        label: "Shaping 12b: constant-rate 25ms pacing",
        flow_label: "const-rate-25ms",
        length_series: mk_observations(&const_rate),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    assert_eq!(
        r_rate
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "traffic_shaping")
            .unwrap()
            .kind,
        VerdictKind::Block
    );

    // 12c: Strict 1:1 lockstep ACK proxy.
    let mut lockstep = Vec::new();
    let mut t = 0u64;
    for i in 0..24 {
        t += if i % 2 == 0 { 19 } else { 4 };
        lockstep.push((211 + (i * 53) % 900, i % 2 == 0, t));
    }
    let r_lock = GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
        label: "Shaping 12c: 1:1 lockstep ACK",
        flow_label: "lockstep-1to1",
        length_series: mk_observations(&lockstep),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    assert_eq!(
        r_lock
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "traffic_shaping")
            .unwrap()
            .kind,
        VerdictKind::Block
    );

    // 12d: Real ParallaX production DataRecordCodec bulk + interactive stream.
    let padding = PaddingProfile::new(0, 0).expect("zero padding");
    let mut codec = DataRecordCodec::new(
        AeadCodec::new([7_u8; 32], [9_u8; 12]),
        padding,
        SERVER_TO_CLIENT_AAD,
    );
    let mut rng = StdRng::seed_from_u64(0x120D);
    let mut px_series = Vec::new();
    let base = Instant::now();
    let mut t_ms = 0u64;
    for &(payload_len, c2s, gap_ms) in &[
        (44usize, true, 0u64),
        (30, true, 1),
        (380, true, 2),
        (48 * 1024, false, 24),
        (512, false, 2),
        (44, true, 30),
        (32 * 1024, false, 28),
        (1280, false, 3),
        (290, true, 55),
        (64 * 1024, false, 31),
    ] {
        t_ms += gap_ms;
        let payload = vec![0x42_u8; payload_len];
        for rec in codec.seal_chunks(&payload, &mut rng).expect("seal chunks") {
            let on_wire_len = rec.len() - TLS_HEADER_LEN;
            px_series.push(LengthObservation {
                length: on_wire_len,
                at: base + Duration::from_millis(t_ms),
                client_to_server: c2s,
            });
            t_ms += 1;
        }
    }
    let r_px = GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
        label: "Shaping 12d: ParallaX production DataRecordCodec",
        flow_label: "parallax-codec-mixed",
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: build_parallax_tcp_client_hello("cloudflare.com", 1204),
        }],
        length_series: px_series,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    print_report(&r_px);
    let shaping_px = r_px
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "traffic_shaping")
        .expect("traffic_shaping must run");
    assert_ne!(
        shaping_px.kind,
        VerdictKind::Block,
        "ParallaX production record stream must not trip traffic_shaping Block: {shaping_px:?}"
    );
}

/// Scenario 13: Pure-Rust Deep Learning (1D-CNN) + GBDT Ensemble Proxy Classifier.
/// Proves held-out ROC-AUC >= 0.92 against real Safari 27 fixtures, detects
/// unseen proxy flows with feature attribution, and passes browser-shaped traffic.
#[test]
fn scenario_13_dl_1d_cnn_and_gbdt_ensemble_detects_proxies_and_passes_safari() {
    use crate::gfw_sim::detection::dl_classifier::DlProxyDetector;

    let det = DlProxyDetector::shared();
    eprintln!(
        "[dl_classifier] train={} val={} safari_slices={} cnn_loss={:.4}->{:.4} \
         val_auc(cnn={:.3}, gbdt={:.3}, ensemble={:.3})",
        det.metrics.train_examples,
        det.metrics.val_examples,
        det.metrics.safari_fixture_flows_loaded,
        det.metrics.cnn_loss_start,
        det.metrics.cnn_loss_end,
        det.metrics.val_cnn_auc,
        det.metrics.val_gbdt_auc,
        det.metrics.val_ensemble_auc,
    );
    assert!(det.metrics.val_ensemble_auc >= 0.92);

    let (cip, sip, port) = test_endpoints();
    // Unseen constant-padded proxy flow through the full GfwSimulator pipeline.
    let mut bad_flow = Vec::new();
    let mut t = 0u64;
    for i in 0..32 {
        t += 12;
        bad_flow.push((1024usize, i % 3 == 0, t));
    }
    let bad_report =
        GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
            label: "DL Scenario 13a: unseen constant-pad proxy",
            flow_label: "dl-const-pad-proxy",
            events_c2s: vec![ClientToServerEvent::TcpPayload {
                bytes: build_parallax_tcp_client_hello("cloudflare.com", 1301),
            }],
            length_series: mk_observations(&bad_flow),
            client_ip: cip,
            server_ip: sip,
            server_port: port,
            ..ScenarioInputs::default()
        });
    print_report(&bad_report);
    let dl_bad = bad_report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "dl_classifier")
        .expect("dl_classifier must run");
    assert_eq!(
        dl_bad.kind,
        VerdictKind::Block,
        "1D-CNN + GBDT must block unseen constant-pad proxy: {dl_bad:?}"
    );

    // Realistic Safari/ParallaX bulk + interactive flow must pass DL classifier.
    let mut benign_flow = Vec::new();
    let mut t = 0u64;
    for turn in 0..4u64 {
        benign_flow.push((44, true, t));
        t += 1;
        benign_flow.push((360 + (turn as usize * 37), true, t));
        t += 26;
        for _ in 0..6 {
            benign_flow.push((16401, false, t));
            t += 1;
        }
        benign_flow.push((1420 + (turn as usize * 113), false, t));
        t += 65;
    }
    let good_report =
        GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
            label: "DL Scenario 13b: Safari/ParallaX browser-shaped flow",
            flow_label: "dl-browser-shaped",
            events_c2s: vec![ClientToServerEvent::TcpPayload {
                bytes: build_parallax_tcp_client_hello("cloudflare.com", 1302),
            }],
            length_series: mk_observations(&benign_flow),
            client_ip: cip,
            server_ip: sip,
            server_port: port,
            ..ScenarioInputs::default()
        });
    print_report(&good_report);
    let dl_good = good_report
        .layer_verdicts
        .iter()
        .find(|v| v.layer == "dl_classifier")
        .expect("dl_classifier must run");
    assert_ne!(
        dl_good.kind,
        VerdictKind::Block,
        "browser-shaped Safari/ParallaX flow must not be Blocked by DL classifier: {dl_good:?}"
    );
}

/// Scenario 14 (USENIX Security 2025 + PETS 2026 QUICstep):
/// Verifies GFW's `sport > dport` heuristic, 60 s 5-tuple dedup, decryption
/// overload bottleneck, and 3-tuple vs 5-tuple connection migration behavior.
#[test]
fn scenario_14_usenix25_quic_pipeline_and_pets26_quicstep() {
    use crate::gfw_sim::detection::quic_initial::{
        build_test_initial_packet, QuicFlowTuple, QuicGfwPipeline, QuicInitialVerdict,
        QuicPipelineVerdict,
    };

    let ch_blocked = gfw_sim::fixtures::synthetic_tls13_client_hello("relay7.shadowsocks.io", 44);
    let pkt_blocked = build_test_initial_packet(b"12345678", b"abcd", &ch_blocked[5..], 0, 1200)
        .expect("build blocked QUIC Initial");
    let now = Instant::now();
    let cip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 77));
    let sip = IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229));

    let pipe = QuicGfwPipeline::default();
    let f1 = QuicFlowTuple {
        client_ip: cip,
        client_port: 55000,
        server_ip: sip,
        server_port: 443,
    };
    assert!(matches!(
        pipe.inspect_datagram(&pkt_blocked, f1, now),
        QuicPipelineVerdict::Inspected(QuicInitialVerdict::BlockSni { .. })
    ));

    // PETS'26 QUICstep: migrating ONLY source port on the same (client_ip, server_ip, 443)
    // still hits the 3-tuple residual drop; migrating to a different server IP/port succeeds
    // when SNI is clean (or sport <= dport).
    let f_same_server_new_sport = QuicFlowTuple {
        client_port: 55001,
        ..f1
    };
    assert!(matches!(
        pipe.inspect_datagram(
            &pkt_blocked,
            f_same_server_new_sport,
            now + Duration::from_secs(1)
        ),
        QuicPipelineVerdict::Inspected(QuicInitialVerdict::BlockSni { .. })
    ));

    let f_migrated_server = QuicFlowTuple {
        server_ip: IpAddr::V4(Ipv4Addr::new(104, 16, 132, 230)),
        client_port: 300, // sport <= dport -> port heuristic bypass
        ..f1
    };
    assert!(matches!(
        pipe.inspect_datagram(
            &pkt_blocked,
            f_migrated_server,
            now + Duration::from_secs(2)
        ),
        QuicPipelineVerdict::PortHeuristicBypass { .. }
    ));
}

/// Scenario 15 (IEEE S&P 2025 Regional Firewall + USENIX 2026 Geedge/Maat Rules):
/// Models Henan provincial volatile wildcard blocking + 10-byte RST signature,
/// Aug 2025 port-443 surge blocking, and Geedge/TSG Maat CNF ruleset evaluation.
#[test]
fn scenario_15_sp25_regional_firewall_and_usenix26_maat_rules() {
    use crate::gfw_sim::detection::maat_rules::{Condition, Item, Literal, Rule, RuleSet};
    use crate::gfw_sim::detection::regional_firewall::RegionalPolicy;
    use crate::gfw_sim::injection::{EgressAction, TcpResetReason};

    let (cip, sip, port) = test_endpoints();

    // 15a: Henan provincial firewall blocks volatile `*.com.au` SNI with 10-byte RST.
    let henan_block =
        GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
            label: "S&P'25 Henan provincial volatile TLD block",
            flow_label: "henan-block",
            flow_key: Some(test_flow_key()),
            events_c2s: vec![ClientToServerEvent::TcpPayload {
                bytes: build_parallax_tcp_client_hello("cdn.example.com.au", 1501),
            }],
            regional_policy: RegionalPolicy::HenanProvincial,
            client_ip: cip,
            server_ip: sip,
            server_port: port,
            ..ScenarioInputs::default()
        });
    print_report(&henan_block);
    assert_eq!(henan_block.final_verdict(), VerdictKind::Block);
    assert!(henan_block.egress_actions.iter().any(|a| matches!(
        a,
        EgressAction::TcpReset {
            reason: TcpResetReason::RegionalFirewallReset,
            ..
        }
    )));

    // 15b: Real ParallaX with `cloudflare.com` clears Henan AND evades Maat fixed-marker rules.
    let maat = RuleSet::new().with_rule(
        Rule::new(101, "fixed-proxy-magic-offset").include(
            Condition::new()
                .and(Item::of(Literal::Bytes {
                    attr: "payload".into(),
                    offset: 0,
                    depth: 16,
                    pattern: b"PX-MAGIC".to_vec(),
                }))
                .and(Item::of(Literal::Interval {
                    attr: "port".into(),
                    min: 443,
                    max: 443,
                })),
        ),
    );
    let clean = GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
        label: "S&P'25 Henan + USENIX'26 Maat vs ParallaX",
        flow_label: "parallax-vs-regional-maat",
        flow_key: Some(test_flow_key()),
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: build_parallax_tcp_client_hello("cloudflare.com", 1502),
        }],
        regional_policy: RegionalPolicy::HenanProvincial,
        maat_rules: Some(maat.clone()),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    assert_ne!(clean.final_verdict(), VerdictKind::Block);
    assert_eq!(
        clean
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "maat_rules")
            .unwrap()
            .kind,
        VerdictKind::Allow
    );

    // 15c: A naive proxy embedding fixed magic bytes trips Maat immediately.
    let mut bad_payload = b"PX-MAGIC-v1".to_vec();
    bad_payload.resize(64, 0x41);
    let maat_hit = GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
        label: "USENIX'26 Maat catches fixed-offset proxy marker",
        flow_label: "maat-hit",
        events_c2s: vec![ClientToServerEvent::TcpPayload { bytes: bad_payload }],
        maat_rules: Some(maat),
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    assert_eq!(
        maat_hit
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "maat_rules")
            .unwrap()
            .kind,
        VerdictKind::Block
    );
}

/// Scenario 16: Integrated cross-flow topology correlation & QUIC timing pacing
/// inside the top-level `GfwSimulator`.
#[test]
fn scenario_16_cross_flow_and_quic_timing_wired_in_simulator() {
    use crate::gfw_sim::detection::cross_flow::ConnectionEvent;
    use crate::gfw_sim::detection::quic_timing::QuicPacket;

    let start = Instant::now();
    let fanout: Vec<ConnectionEvent> = (0..6)
        .map(|i| ConnectionEvent {
            dest_group: i as u32,
            at: start + Duration::from_millis(i as u64 * 2),
        })
        .collect();
    let constant_quic: Vec<QuicPacket> = (0..12)
        .map(|i| QuicPacket {
            size: 1200,
            at: start + Duration::from_millis(i as u64 * 5),
        })
        .collect();

    let report = GfwSimulator::new(GfwSimulatorConfig::default()).run_scenario(ScenarioInputs {
        label: "Cross-flow fan-out + constant-rate QUIC pacing",
        flow_label: "multipath-and-quic-timing",
        cross_flow_events: fanout,
        quic_packets: constant_quic,
        ..ScenarioInputs::default()
    });
    print_report(&report);
    assert_eq!(
        report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "cross_flow")
            .unwrap()
            .kind,
        VerdictKind::Block
    );
    assert_eq!(
        report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "quic_timing")
            .unwrap()
            .kind,
        VerdictKind::Block
    );
}

// =========================================================================
// Scenario 17: LIVE End-to-End ParallaX Data Transfer -> Full GFW Capture
//              -> Complete Statistical + Shaping + TLS-in-TLS + DL Pipeline
// =========================================================================

/// Transparent GFW wire-capture middlebox sitting between real `plx client`
/// and real `plx server`. Records 100% of censor-visible wire metadata:
///   - first-flight C2S bytes (ClientHello) and S2C bytes (ServerHello/CCS),
///   - every complete TLS record `(len, c2s, at)` in both directions,
///   - measured transport handshake RTT (`first_s2c - first_c2s`).
struct LiveWireCapture {
    first_c2s: Vec<u8>,
    first_s2c: Vec<u8>,
    records: Vec<LengthObservation>,
    handshake_rtt_ms: Option<f64>,
}

fn drain_tls_records(buf: &mut Vec<u8>) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while buf.len() >= pos + 5 {
        let ct = buf[pos];
        let ver_hi = buf[pos + 1];
        if !(0x14..=0x17).contains(&ct) || ver_hi != 0x03 {
            break;
        }
        let len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if buf.len() < pos + 5 + len {
            break;
        }
        out.push((ct, len));
        pos += 5 + len;
    }
    if pos > 0 {
        buf.drain(0..pos);
    }
    out
}

/// Live end-to-end loopback test: drives REAL ParallaX data transfers (mixed
/// interactive request/response turns + bulk download/upload) through a GFW MITM
/// capture box, then feeds the ENTIRE captured session into `GfwSimulator`
/// (SNI, Dual-MB, JA3/JA4, USENIX'23, Burst Stats, 20-feature Traffic Shaping,
/// USENIX'24 TLS-in-TLS, NDSS'25 Cross-Layer RTT, and 1D-CNN + GBDT Deep Learning).
///
/// Run with:
///   cargo test --locked --test gfw_simulator scenario_17 -- --ignored --nocapture --test-threads=1
/// Shared loopback outer camouflage CA + `cloudflare.com` TLS 1.3 ServerConfig.
/// `parallax`'s default root store caches `SSL_CERT_FILE` once per process, so
/// multiple live loopback tests in this binary must share the same outer CA.
fn shared_outer_origin_tls() -> std::sync::Arc<rustls::ServerConfig> {
    use std::io::Write as _;
    use std::sync::{Arc, OnceLock};

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    struct OuterTlsState {
        _ca_file: tempfile::NamedTempFile,
        server_cfg: Arc<rustls::ServerConfig>,
    }

    static SHARED: OnceLock<OuterTlsState> = OnceLock::new();
    let state = SHARED.get_or_init(|| {
        const SNI: &str = "cloudflare.com";
        let ca_key = KeyPair::generate().expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "ParallaX GFWSim E2E CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");

        let leaf_key = KeyPair::generate().expect("leaf key");
        let mut leaf_params = CertificateParams::new(vec![SNI.to_owned()]).expect("leaf params");
        leaf_params.distinguished_name.push(DnType::CommonName, SNI);
        leaf_params.is_ca = IsCa::ExplicitNoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .expect("sign leaf");

        let mut ca_file = tempfile::Builder::new()
            .prefix("parallax-gfwsim-ca")
            .suffix(".pem")
            .tempfile()
            .expect("CA tempfile");
        ca_file
            .write_all(ca_cert.pem().as_bytes())
            .expect("write CA");
        ca_file.flush().expect("flush CA");
        std::env::set_var("SSL_CERT_FILE", ca_file.path());

        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("rustls config"),
        );

        OuterTlsState {
            _ca_file: ca_file,
            server_cfg,
        }
    });
    Arc::clone(&state.server_cfg)
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn scenario_17_live_e2e_parallax_full_traffic_capture_and_gfw_analysis() {
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    use parallax::client::runtime::handle_local_connection;
    use parallax::config::{ClientConfig, ServerConfig, TrafficConfig, UdpConfig};
    use parallax::handshake::server;

    use crate::gfw_sim::detection::cross_layer_rtt::RttObservations;
    use crate::gfw_sim::detection::regional_firewall::RegionalPolicy;

    const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
    const SNI: &str = "cloudflare.com";

    let rustls_cfg = shared_outer_origin_tls();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio rt");

    let capture = rt.block_on(async {
        // 1) Loopback camouflage TLS 1.3 origin.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_cfg = Arc::clone(&rustls_cfg);
        let origin_task = tokio::spawn(async move {
            let (mut stream, _) = origin_listener.accept().await.unwrap();
            let mut srv = rustls::ServerConnection::new(origin_cfg).unwrap();
            let mut buf = [0_u8; 8192];
            while srv.is_handshaking() {
                while srv.wants_write() {
                    let mut out = Vec::new();
                    srv.write_tls(&mut out).unwrap();
                    if out.is_empty() {
                        break;
                    }
                    stream.write_all(&out).await.unwrap();
                }
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                srv.read_tls(&mut Cursor::new(&buf[..n])).unwrap();
                srv.process_new_packets().unwrap();
            }
            while srv.wants_write() {
                let mut out = Vec::new();
                srv.write_tls(&mut out).unwrap();
                if out.is_empty() {
                    break;
                }
                stream.write_all(&out).await.unwrap();
            }
            while stream.read(&mut buf).await.unwrap_or(0) != 0 {}
        });

        // 2) Loopback application target (length-framed request -> variable response:
        //    models mixed web browsing + bulk CDN download over the tunnel).
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            let (mut s, _) = target_listener.accept().await.unwrap();
            loop {
                let mut hdr = [0u8; 8];
                if s.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let req_len = u32::from_be_bytes(hdr[0..4].try_into().unwrap()) as usize;
                let resp_len = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
                let mut req = vec![0u8; req_len];
                s.read_exact(&mut req).await.unwrap();
                let resp: Vec<u8> = (0..resp_len).map(|i| (i % 251) as u8).collect();
                s.write_all(&resp).await.unwrap();
            }
            let _ = s.shutdown().await;
        });

        // 3) Real ParallaX server.
        let server_keys = X25519KeyPair::generate();
        let server_id_keys = identity::keypair();
        let replay_dir = tempfile::tempdir().unwrap();
        let srv_cfg = ServerConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: "127.0.0.1:0".parse().unwrap(),
            fallback_addr: origin_addr.to_string(),
            data_target: Some(target_addr.to_string()),
            allowed_targets: vec![],
            nat64_prefixes: vec![],
            private_key: STANDARD.encode(server_keys.private).into(),
            identity_secret_key: STANDARD.encode(&server_id_keys.secret).into(),
            replay_cache_path: replay_dir.path().join("replay.cache"),
            replay_cache_capacity: 4096,
            authorized_sni: vec![SNI.to_owned()],
            strict_tls13: true,
            max_concurrent_per_source_v4: 64,
            max_concurrent_per_source_v6: 64,
            source_ipv6_prefix_len: 64,
            first_record_wait_floor_ms: 8_000,
            first_record_wait_jitter_ms: 7_000,
            fallback_idle_floor_ms: 600_000,
            fallback_idle_jitter_ms: 0,
            tcp_congestion: None,
        };
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (stream, _) = srv_listener.accept().await.unwrap();
            server::handle_connection(
                stream,
                &srv_cfg,
                TrafficConfig::default(),
                &UdpConfig::default(),
                PSK,
            )
            .await
            .unwrap();
        });

        // 4) Transparent GFW Wire-Capture MITM Box between client and server.
        let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mitm_addr = mitm_listener.local_addr().unwrap();
        let first_c2s = Arc::new(Mutex::new(Vec::<u8>::new()));
        let first_s2c = Arc::new(Mutex::new(Vec::<u8>::new()));
        let records = Arc::new(Mutex::new(Vec::<LengthObservation>::new()));
        let first_c2s_at = Arc::new(Mutex::new(None::<Instant>));
        let first_s2c_at = Arc::new(Mutex::new(None::<Instant>));

        let mitm_task = {
            let first_c2s = Arc::clone(&first_c2s);
            let first_s2c = Arc::clone(&first_s2c);
            let records = Arc::clone(&records);
            let first_c2s_at = Arc::clone(&first_c2s_at);
            let first_s2c_at = Arc::clone(&first_s2c_at);
            tokio::spawn(async move {
                let (c_stream, _) = mitm_listener.accept().await.unwrap();
                let s_stream = TcpStream::connect(srv_addr).await.unwrap();
                let _ = c_stream.set_nodelay(true);
                let _ = s_stream.set_nodelay(true);
                let (mut cr, mut cw) = c_stream.into_split();
                let (mut sr, mut sw) = s_stream.into_split();

                let r_c2s = Arc::clone(&records);
                let c2s = tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut asm = Vec::new();
                    loop {
                        let n = cr.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            let _ = sw.shutdown().await;
                            break;
                        }
                        let now = Instant::now();
                        first_c2s_at.lock().unwrap().get_or_insert(now);
                        {
                            let mut f = first_c2s.lock().unwrap();
                            if f.len() < 4096 {
                                let take = (4096 - f.len()).min(n);
                                f.extend_from_slice(&buf[..take]);
                            }
                        }
                        asm.extend_from_slice(&buf[..n]);
                        for (ct, len) in drain_tls_records(&mut asm) {
                            if ct == 0x17 {
                                r_c2s.lock().unwrap().push(LengthObservation {
                                    length: len,
                                    at: now,
                                    client_to_server: true,
                                });
                            }
                        }
                        if sw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });

                let r_s2c = Arc::clone(&records);
                let s2c = tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut asm = Vec::new();
                    loop {
                        let n = sr.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            let _ = cw.shutdown().await;
                            break;
                        }
                        let now = Instant::now();
                        first_s2c_at.lock().unwrap().get_or_insert(now);
                        {
                            let mut f = first_s2c.lock().unwrap();
                            if f.len() < 4096 {
                                let take = (4096 - f.len()).min(n);
                                f.extend_from_slice(&buf[..take]);
                            }
                        }
                        asm.extend_from_slice(&buf[..n]);
                        for (ct, len) in drain_tls_records(&mut asm) {
                            if ct == 0x17 {
                                r_s2c.lock().unwrap().push(LengthObservation {
                                    length: len,
                                    at: now,
                                    client_to_server: false,
                                });
                            }
                        }
                        if cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });

                let _ = tokio::join!(c2s, s2c);
            })
        };

        // 5) Real ParallaX SOCKS5 client dialing the GFW MITM box.
        let cli_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_listener.local_addr().unwrap();
        let cli_cfg = ClientConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: cli_addr,
            server_addr: mitm_addr.to_string(),
            sni: SNI.to_owned(),
            server_public_key: STANDARD.encode(server_keys.public),
            server_identity_public_key: STANDARD.encode(&server_id_keys.public),
            accept_language: None,
        };
        let spk = server_keys.public;
        let sid_pub = server_id_keys.public.clone();
        let cli_task = tokio::spawn(async move {
            let (stream, _) = cli_listener.accept().await.unwrap();
            handle_local_connection(
                stream,
                &cli_cfg,
                TrafficConfig::default(),
                &UdpConfig::default(),
                PSK,
                &spk,
                &sid_pub,
            )
            .await
            .unwrap();
        });

        // 6) Drive realistic mixed web + bulk traffic through SOCKS5 -> ParallaX -> Target.
        let mut app = TcpStream::connect(cli_addr).await.unwrap();
        app.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        app.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        app.write_all(&[
            5,
            1,
            0,
            1,
            127,
            0,
            0,
            1,
            (target_addr.port() >> 8) as u8,
            (target_addr.port() & 0xff) as u8,
        ])
        .await
        .unwrap();
        let mut reply = [0u8; 10];
        app.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0..2], [5, 0]);

        // Realistic browser-like mixed request/response schedule (small GETs + large CDN responses + POST).
        let turns: &[(usize, usize, u64)] = &[
            (320, 64 * 1024, 5),
            (280, 128 * 1024, 15),
            (512, 32 * 1024, 8),
            (64 * 1024, 4096, 12),
            (240, 256 * 1024, 20),
            (190, 96 * 1024, 10),
        ];
        for &(req_len, resp_len, pause_ms) in turns {
            let mut msg = Vec::with_capacity(8 + req_len);
            msg.extend_from_slice(&(req_len as u32).to_be_bytes());
            msg.extend_from_slice(&(resp_len as u32).to_be_bytes());
            msg.resize(8 + req_len, 0x5A);
            timeout(Duration::from_secs(20), app.write_all(&msg))
                .await
                .expect("write timeout")
                .expect("write req");
            let mut got = vec![0u8; resp_len];
            timeout(Duration::from_secs(20), app.read_exact(&mut got))
                .await
                .expect("read timeout")
                .expect("read resp");
            assert_eq!(got.len(), resp_len);
            tokio::time::sleep(Duration::from_millis(pause_ms)).await;
        }
        app.shutdown().await.unwrap();
        drop(app);

        timeout(Duration::from_secs(15), async {
            let _ = tokio::join!(cli_task, srv_task, mitm_task, target_task, origin_task);
        })
        .await
        .expect("live capture tasks finish");

        let mut recs = records.lock().unwrap().clone();
        recs.sort_by_key(|r| r.at);
        let t_c2s = *first_c2s_at.lock().unwrap();
        let t_s2c = *first_s2c_at.lock().unwrap();
        let handshake_rtt_ms = match (t_c2s, t_s2c) {
            (Some(c), Some(s)) if s >= c => Some(s.duration_since(c).as_secs_f64() * 1000.0),
            _ => None,
        };
        let c2s_bytes = first_c2s.lock().unwrap().clone();
        let s2c_bytes = first_s2c.lock().unwrap().clone();
        LiveWireCapture {
            first_c2s: c2s_bytes,
            first_s2c: s2c_bytes,
            records: recs,
            handshake_rtt_ms,
        }
    });

    assert!(
        capture.records.len() >= 30,
        "expected rich live TLS record capture (>=30 AppData records), got {}",
        capture.records.len()
    );
    eprintln!(
        "[scenario_17 live capture] first_c2s={}B first_s2c={}B appdata_records={} handshake_rtt_ms={:?}",
        capture.first_c2s.len(),
        capture.first_s2c.len(),
        capture.records.len(),
        capture.handshake_rtt_ms,
    );

    // Feed the ENTIRE live captured ParallaX transfer into the upgraded GfwSimulator!
    let (cip, sip, port) = test_endpoints();
    let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let report = sim.run_scenario(ScenarioInputs {
        label: "LIVE E2E ParallaX Full-Traffic Capture -> GFW + Shaping + DL Pipeline",
        flow_label: "live-parallax-full-capture",
        flow_key: Some(test_flow_key()),
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: capture.first_c2s.clone(),
        }],
        events_s2c: vec![ServerToClientEvent::TcpPayload {
            bytes: capture.first_s2c.clone(),
            is_change_cipher_spec: false,
            is_first_app_data: false,
            is_server_hello: true,
        }],
        length_series: capture.records.clone(),
        rtt_observations: capture
            .handshake_rtt_ms
            .map(|r| RttObservations::from_transport_only(vec![r])),
        regional_policy: RegionalPolicy::HenanProvincial,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    print_report(&report);

    // 1) Positive indistinguishability: live ClientHello recognized as real Safari 27.
    assert_eq!(
        report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "tls_fingerprint")
            .expect("tls_fingerprint must run")
            .kind,
        VerdictKind::Allow,
        "live ParallaX ClientHello must be recognized as real Safari 27"
    );
    // 2) Full-traffic statistical, shaping, TLS-in-TLS, regional, and DL layers ALL ran!
    for required_layer in [
        "sni_filter_or_dual_mb",
        "fully_encrypted",
        "burst_statistics",
        "traffic_shaping",
        "tls_in_tls",
        "dl_classifier",
        "regional_firewall",
    ] {
        let present = if required_layer == "sni_filter_or_dual_mb" {
            report
                .layer_verdicts
                .iter()
                .any(|v| v.layer == "tcp_dual_mb" || v.layer == "sni_filter")
        } else {
            report
                .layer_verdicts
                .iter()
                .any(|v| v.layer == required_layer)
        };
        assert!(present, "missing required GFW layer {required_layer}");
    }
    // 3) Live ParallaX full-session transfer must NOT be blocked by any layer!
    assert_ne!(
        report.final_verdict(),
        VerdictKind::Block,
        "live ParallaX mixed web+bulk capture should not be Blocked by GfwSimulator:\n{}",
        report.pretty()
    );

    // 4) Live TCP negative control through the exact same MITM TLS-record parser:
    //    a naive proxy emitting a valid Safari ClientHello followed by 28 constant-size
    //    512-byte TLS AppData records in 1:1 lockstep at fixed 12ms cadence MUST be
    //    captured on the wire and BLOCKED by both `traffic_shaping` and `dl_classifier`.
    let neg_capture: LiveWireCapture = rt.block_on(async {
        let neg_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let neg_srv_addr = neg_srv.local_addr().unwrap();
        let neg_mitm = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let neg_mitm_addr = neg_mitm.local_addr().unwrap();

        let neg_records = Arc::new(Mutex::new(Vec::<LengthObservation>::new()));
        let neg_c2s = Arc::new(Mutex::new(Vec::<u8>::new()));
        let neg_s2c = Arc::new(Mutex::new(Vec::<u8>::new()));

        let ch = build_parallax_tcp_client_hello("cloudflare.com", 17_099);
        let ch_len = ch.len();
        let srv_task = tokio::spawn(async move {
            let (mut s, _) = neg_srv.accept().await.unwrap();
            let mut ch_buf = vec![0u8; ch_len];
            s.read_exact(&mut ch_buf).await.unwrap();
            let mut rec = vec![0x17, 0x03, 0x03, 0x02, 0x00]; // 512B TLS AppData
            rec.resize(5 + 512, 0xCC);
            let mut in_buf = vec![0u8; 5 + 512];
            for _ in 0..14 {
                if s.read_exact(&mut in_buf).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(12)).await;
                let _ = s.write_all(&rec).await;
            }
        });

        let mitm_recs = Arc::clone(&neg_records);
        let mitm_c2s = Arc::clone(&neg_c2s);
        let mitm_s2c = Arc::clone(&neg_s2c);
        let mitm_task = tokio::spawn(async move {
            let (cli_s, _) = neg_mitm.accept().await.unwrap();
            let srv_s = TcpStream::connect(neg_srv_addr).await.unwrap();
            let (mut cr, mut cw) = cli_s.into_split();
            let (mut sr, mut sw) = srv_s.into_split();
            let r_c2s = Arc::clone(&mitm_recs);
            let r_s2c = Arc::clone(&mitm_recs);
            let c2s_f = tokio::spawn(async move {
                let mut asm = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = cr.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        let _ = sw.shutdown().await;
                        break;
                    }
                    let now = Instant::now();
                    {
                        let mut first = mitm_c2s.lock().unwrap();
                        if first.len() < 4096 {
                            let take = (4096 - first.len()).min(n);
                            first.extend_from_slice(&buf[..take]);
                        }
                    }
                    asm.extend_from_slice(&buf[..n]);
                    for (ct, len) in drain_tls_records(&mut asm) {
                        if ct == 0x17 {
                            r_c2s.lock().unwrap().push(LengthObservation {
                                length: len,
                                at: now,
                                client_to_server: true,
                            });
                        }
                    }
                    if sw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let s2c_f = tokio::spawn(async move {
                let mut asm = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = sr.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        let _ = cw.shutdown().await;
                        break;
                    }
                    let now = Instant::now();
                    {
                        let mut first = mitm_s2c.lock().unwrap();
                        if first.len() < 4096 {
                            let take = (4096 - first.len()).min(n);
                            first.extend_from_slice(&buf[..take]);
                        }
                    }
                    asm.extend_from_slice(&buf[..n]);
                    for (ct, len) in drain_tls_records(&mut asm) {
                        if ct == 0x17 {
                            r_s2c.lock().unwrap().push(LengthObservation {
                                length: len,
                                at: now,
                                client_to_server: false,
                            });
                        }
                    }
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let _ = tokio::join!(c2s_f, s2c_f);
        });

        let mut cli = TcpStream::connect(neg_mitm_addr).await.unwrap();
        cli.write_all(&ch).await.unwrap();
        let mut rec = vec![0x17, 0x03, 0x03, 0x02, 0x00];
        rec.resize(5 + 512, 0xBB);
        let mut resp = vec![0u8; 5 + 512];
        for _ in 0..14 {
            cli.write_all(&rec).await.unwrap();
            cli.read_exact(&mut resp).await.unwrap();
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
        let _ = cli.shutdown().await;
        drop(cli);
        let _ = tokio::join!(srv_task, mitm_task);

        let mut recs = neg_records.lock().unwrap().clone();
        recs.sort_by_key(|r| r.at);
        let c2s_bytes = neg_c2s.lock().unwrap().clone();
        let s2c_bytes = neg_s2c.lock().unwrap().clone();
        LiveWireCapture {
            first_c2s: c2s_bytes,
            first_s2c: s2c_bytes,
            records: recs,
            handshake_rtt_ms: None,
        }
    });

    assert_eq!(neg_capture.records.len(), 28);
    let mut neg_sim = GfwSimulator::new(GfwSimulatorConfig::default());
    let neg_report = neg_sim.run_scenario(ScenarioInputs {
        label: "LIVE E2E Negative Control (constant-512B lockstep proxy)",
        flow_label: "live-neg-const512-proxy",
        flow_key: Some(test_flow_key()),
        events_c2s: vec![ClientToServerEvent::TcpPayload {
            bytes: neg_capture.first_c2s,
        }],
        length_series: neg_capture.records,
        client_ip: cip,
        server_ip: sip,
        server_port: port,
        ..ScenarioInputs::default()
    });
    print_report(&neg_report);
    assert_eq!(
        neg_report.final_verdict(),
        VerdictKind::Block,
        "live MITM capture of constant-512B lockstep proxy must be BLOCKED"
    );
    assert_eq!(
        neg_report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "traffic_shaping")
            .expect("traffic_shaping must run on live negative control")
            .kind,
        VerdictKind::Block,
        "traffic_shaping must Block live constant-512B lockstep proxy"
    );
    assert_eq!(
        neg_report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "dl_classifier")
            .expect("dl_classifier must run on live negative control")
            .kind,
        VerdictKind::Block,
        "dl_classifier must Block live constant-512B lockstep proxy"
    );
}

// --------------------- scenario 18: LIVE HTTPS-over-ParallaX Red-Team Experiment ---------------------

/// Live red-team experiment: real inner TLS 1.3 HTTPS connection (2-cert chain,
/// real `rustls` ClientConnection <-> ServerConnection + multi-request page load)
/// tunneled through the REAL ParallaX client & server and captured by a live
/// transparent GFW MITM box.
///
/// Compares three real operating modes side-by-side:
/// - **18A**: Default ParallaX (`padding=0, delay=0`), loopback latency
/// - **18B**: Default ParallaX under realistic Mainland China cross-border RTT
///   (client<->proxy ~24ms RTT, proxy<->US HTTPS origin ~120ms RTT)
/// - **18C**: ParallaX with built-in variable padding (`64..512B`) + timing jitter (`0..8ms`)
///
/// Run with:
/// ```text
/// cargo test --locked --test gfw_simulator scenario_18 -- --ignored --nocapture --test-threads=1
/// ```
#[test]
#[ignore = "live loopback HTTPS-over-ParallaX red-team experiment; run with --ignored --test-threads=1"]
fn scenario_18_live_https_over_parallax_red_team_experiment() {
    use std::io::{Cursor, Read as _, Write as _};
    use std::sync::{Arc, Mutex};

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    use parallax::client::runtime::handle_local_connection;
    use parallax::config::{ClientConfig, ServerConfig, TrafficConfig, UdpConfig};
    use parallax::handshake::server;

    use crate::gfw_sim::detection::cross_layer_rtt::RttObservations;
    use crate::gfw_sim::detection::regional_firewall::RegionalPolicy;

    const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
    const OUTER_SNI: &str = "cloudflare.com";
    const INNER_SNI: &str = "target.example.com";

    // Shared outer camouflage TLS 1.3 ServerConfig (process-wide SSL_CERT_FILE).
    let outer_rustls_cfg = shared_outer_origin_tls();

    // Inner HTTPS target cert chain: Root CA -> Intermediate CA -> target.example.com leaf
    // (realistic ~2.2 KB cert chain matching real HTTPS sites like Cloudflare/Google/GitHub).
    let inner_root_key = KeyPair::generate().unwrap();
    let mut inner_root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    inner_root_params
        .distinguished_name
        .push(DnType::CommonName, "Inner HTTPS Root CA");
    inner_root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inner_root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let inner_root_cert = inner_root_params.self_signed(&inner_root_key).unwrap();

    let inner_int_key = KeyPair::generate().unwrap();
    let mut inner_int_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    inner_int_params
        .distinguished_name
        .push(DnType::CommonName, "Inner HTTPS Intermediate CA G3");
    inner_int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    inner_int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let inner_int_cert = inner_int_params
        .signed_by(&inner_int_key, &inner_root_cert, &inner_root_key)
        .unwrap();

    let inner_leaf_key = KeyPair::generate().unwrap();
    let mut inner_leaf_params = CertificateParams::new(vec![
        INNER_SNI.to_owned(),
        "www.target.example.com".to_owned(),
        "cdn.target.example.com".to_owned(),
        "api.target.example.com".to_owned(),
    ])
    .unwrap();
    inner_leaf_params
        .distinguished_name
        .push(DnType::CommonName, INNER_SNI);
    inner_leaf_params.is_ca = IsCa::ExplicitNoCa;
    inner_leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    inner_leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let inner_leaf_cert = inner_leaf_params
        .signed_by(&inner_leaf_key, &inner_int_cert, &inner_int_key)
        .unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let inner_srv_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![inner_leaf_cert.der().clone(), inner_int_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(inner_leaf_key.serialize_der())),
            )
            .unwrap(),
    );
    let mut inner_roots = rustls::RootCertStore::empty();
    inner_roots.add(inner_root_cert.der().clone()).unwrap();
    let inner_cli_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(inner_roots)
            .with_no_client_auth(),
    );

    struct HttpsRunCapture {
        first_c2s: Vec<u8>,
        first_s2c: Vec<u8>,
        records: Vec<LengthObservation>,
        handshake_rtt_ms: Option<f64>,
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    let run_https_capture = |traffic_cfg: TrafficConfig,
                             proxy_one_way_ms: u64,
                             target_one_way_ms: u64|
     -> HttpsRunCapture {
        let outer_cfg = Arc::clone(&outer_rustls_cfg);
        let inner_s_cfg = Arc::clone(&inner_srv_cfg);
        let inner_c_cfg = Arc::clone(&inner_cli_cfg);

        rt.block_on(async move {
            // 1) Camouflage TLS 1.3 origin.
            let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_listener.local_addr().unwrap();
            let origin_task = tokio::spawn(async move {
                let (mut stream, _) = origin_listener.accept().await.unwrap();
                let mut srv = rustls::ServerConnection::new(outer_cfg).unwrap();
                let mut buf = [0_u8; 8192];
                while srv.is_handshaking() {
                    while srv.wants_write() {
                        let mut out = Vec::new();
                        srv.write_tls(&mut out).unwrap();
                        if out.is_empty() {
                            break;
                        }
                        stream.write_all(&out).await.unwrap();
                    }
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    srv.read_tls(&mut Cursor::new(&buf[..n])).unwrap();
                    srv.process_new_packets().unwrap();
                }
                while srv.wants_write() {
                    let mut out = Vec::new();
                    srv.write_tls(&mut out).unwrap();
                    if out.is_empty() {
                        break;
                    }
                    stream.write_all(&out).await.unwrap();
                }
                while stream.read(&mut buf).await.unwrap_or(0) != 0 {}
            });

            // 2) Real inner HTTPS target (real TLS 1.3 ServerConnection + optional cross-border hop RTT).
            let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let https_addr = https_listener.local_addr().unwrap();
            let https_task = tokio::spawn(async move {
                let (mut stream, _) = https_listener.accept().await.unwrap();
                let _ = stream.set_nodelay(true);
                let mut srv = rustls::ServerConnection::new(inner_s_cfg).unwrap();
                let mut net_buf = [0_u8; 16384];
                let mut plain_acc = Vec::<u8>::new();

                let feed_srv = |srv: &mut rustls::ServerConnection, data: &[u8]| {
                    let mut cur = Cursor::new(data);
                    while (cur.position() as usize) < data.len() {
                        let k = srv.read_tls(&mut cur).unwrap();
                        srv.process_new_packets().unwrap();
                        if k == 0 {
                            break;
                        }
                    }
                };

                // Complete real inner TLS 1.3 handshake.
                while srv.is_handshaking() {
                    let n = stream.read(&mut net_buf).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    if target_one_way_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(target_one_way_ms)).await;
                    }
                    feed_srv(&mut srv, &net_buf[..n]);
                    while srv.wants_write() {
                        let mut out = Vec::new();
                        srv.write_tls(&mut out).unwrap();
                        if out.is_empty() {
                            break;
                        }
                        if target_one_way_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(target_one_way_ms)).await;
                        }
                        stream.write_all(&out).await.unwrap();
                    }
                }

                // Serve framed encrypted HTTPS-like requests over the inner TLS 1.3 tunnel.
                loop {
                    // Drain any already-buffered plaintext first.
                    let mut tmp = [0_u8; 4096];
                    while let Ok(k) = srv.reader().read(&mut tmp) {
                        if k == 0 {
                            break;
                        }
                        plain_acc.extend_from_slice(&tmp[..k]);
                    }
                    while plain_acc.len() >= 8 {
                        let req_len =
                            u32::from_be_bytes(plain_acc[0..4].try_into().unwrap()) as usize;
                        let resp_len =
                            u32::from_be_bytes(plain_acc[4..8].try_into().unwrap()) as usize;
                        if plain_acc.len() < 8 + req_len {
                            break;
                        }
                        plain_acc.drain(..8 + req_len);
                        if target_one_way_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(target_one_way_ms * 2)).await;
                        }
                        let resp: Vec<u8> = (0..resp_len).map(|i| ((i * 7) % 251) as u8).collect();
                        for chunk in resp.chunks(16_384) {
                            srv.writer().write_all(chunk).unwrap();
                            while srv.wants_write() {
                                let mut out = Vec::new();
                                srv.write_tls(&mut out).unwrap();
                                if out.is_empty() {
                                    break;
                                }
                                stream.write_all(&out).await.unwrap();
                            }
                        }
                    }

                    let n = stream.read(&mut net_buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    feed_srv(&mut srv, &net_buf[..n]);
                }
                let _ = stream.shutdown().await;
            });

            // 3) Real ParallaX Server.
            let server_keys = X25519KeyPair::generate();
            let server_id_keys = identity::keypair();
            let replay_dir = tempfile::tempdir().unwrap();
            let srv_cfg = ServerConfig {
                pq_mode: Default::default(),
                data_aead: Default::default(),
                listen: "127.0.0.1:0".parse().unwrap(),
                fallback_addr: origin_addr.to_string(),
                data_target: Some(https_addr.to_string()),
                allowed_targets: vec![],
                nat64_prefixes: vec![],
                private_key: STANDARD.encode(server_keys.private).into(),
                identity_secret_key: STANDARD.encode(&server_id_keys.secret).into(),
                replay_cache_path: replay_dir.path().join("replay.cache"),
                replay_cache_capacity: 4096,
                authorized_sni: vec![OUTER_SNI.to_owned()],
                strict_tls13: true,
                max_concurrent_per_source_v4: 64,
                max_concurrent_per_source_v6: 64,
                source_ipv6_prefix_len: 64,
                first_record_wait_floor_ms: 8_000,
                first_record_wait_jitter_ms: 7_000,
                fallback_idle_floor_ms: 600_000,
                fallback_idle_jitter_ms: 0,
                tcp_congestion: None,
            };
            let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_listener.local_addr().unwrap();
            let srv_task = tokio::spawn(async move {
                let (stream, _) = srv_listener.accept().await.unwrap();
                server::handle_connection(
                    stream,
                    &srv_cfg,
                    traffic_cfg,
                    &UdpConfig::default(),
                    PSK,
                )
                .await
                .unwrap();
            });

            // 4) Transparent GFW Wire-Capture MITM Box (with optional China<->Proxy hop latency).
            let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mitm_addr = mitm_listener.local_addr().unwrap();
            let first_c2s = Arc::new(Mutex::new(Vec::<u8>::new()));
            let first_s2c = Arc::new(Mutex::new(Vec::<u8>::new()));
            let records = Arc::new(Mutex::new(Vec::<LengthObservation>::new()));
            let first_c2s_at = Arc::new(Mutex::new(None::<Instant>));
            let first_s2c_at = Arc::new(Mutex::new(None::<Instant>));

            let mitm_task = {
                let first_c2s = Arc::clone(&first_c2s);
                let first_s2c = Arc::clone(&first_s2c);
                let records = Arc::clone(&records);
                let first_c2s_at = Arc::clone(&first_c2s_at);
                let first_s2c_at = Arc::clone(&first_s2c_at);
                tokio::spawn(async move {
                    let (c_stream, _) = mitm_listener.accept().await.unwrap();
                    let s_stream = TcpStream::connect(srv_addr).await.unwrap();
                    let _ = c_stream.set_nodelay(true);
                    let _ = s_stream.set_nodelay(true);
                    let (mut cr, mut cw) = c_stream.into_split();
                    let (mut sr, mut sw) = s_stream.into_split();

                    let r_c2s = Arc::clone(&records);
                    let c2s = tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut asm = Vec::new();
                        loop {
                            let n = cr.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                let _ = sw.shutdown().await;
                                break;
                            }
                            let now = Instant::now();
                            first_c2s_at.lock().unwrap().get_or_insert(now);
                            {
                                let mut f = first_c2s.lock().unwrap();
                                if f.len() < 4096 {
                                    let take = (4096 - f.len()).min(n);
                                    f.extend_from_slice(&buf[..take]);
                                }
                            }
                            asm.extend_from_slice(&buf[..n]);
                            for (ct, len) in drain_tls_records(&mut asm) {
                                if ct == 0x17 {
                                    r_c2s.lock().unwrap().push(LengthObservation {
                                        length: len,
                                        at: now,
                                        client_to_server: true,
                                    });
                                }
                            }
                            if proxy_one_way_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(proxy_one_way_ms)).await;
                            }
                            if sw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });

                    let r_s2c = Arc::clone(&records);
                    let s2c = tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut asm = Vec::new();
                        loop {
                            let n = sr.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                let _ = cw.shutdown().await;
                                break;
                            }
                            if proxy_one_way_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(proxy_one_way_ms)).await;
                            }
                            let now = Instant::now();
                            first_s2c_at.lock().unwrap().get_or_insert(now);
                            {
                                let mut f = first_s2c.lock().unwrap();
                                if f.len() < 4096 {
                                    let take = (4096 - f.len()).min(n);
                                    f.extend_from_slice(&buf[..take]);
                                }
                            }
                            asm.extend_from_slice(&buf[..n]);
                            for (ct, len) in drain_tls_records(&mut asm) {
                                if ct == 0x17 {
                                    r_s2c.lock().unwrap().push(LengthObservation {
                                        length: len,
                                        at: now,
                                        client_to_server: false,
                                    });
                                }
                            }
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let _ = tokio::join!(c2s, s2c);
                })
            };

            // 5) Real ParallaX SOCKS5 Client.
            let cli_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cli_addr = cli_listener.local_addr().unwrap();
            let cli_cfg = ClientConfig {
                pq_mode: Default::default(),
                data_aead: Default::default(),
                listen: cli_addr,
                server_addr: mitm_addr.to_string(),
                sni: OUTER_SNI.to_owned(),
                server_public_key: STANDARD.encode(server_keys.public),
                server_identity_public_key: STANDARD.encode(&server_id_keys.public),
                accept_language: None,
            };
            let spk = server_keys.public;
            let sid_pub = server_id_keys.public.clone();
            let cli_task = tokio::spawn(async move {
                let (stream, _) = cli_listener.accept().await.unwrap();
                handle_local_connection(
                    stream,
                    &cli_cfg,
                    traffic_cfg,
                    &UdpConfig::default(),
                    PSK,
                    &spk,
                    &sid_pub,
                )
                .await
                .unwrap();
            });

            // 6) Connect via SOCKS5, then run a REAL inner TLS 1.3 handshake + HTTPS web session!
            let mut app = TcpStream::connect(cli_addr).await.unwrap();
            let _ = app.set_nodelay(true);
            app.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0u8; 2];
            app.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            app.write_all(&[
                5,
                1,
                0,
                1,
                127,
                0,
                0,
                1,
                (https_addr.port() >> 8) as u8,
                (https_addr.port() & 0xff) as u8,
            ])
            .await
            .unwrap();
            let mut reply = [0u8; 10];
            app.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[0..2], [5, 0]);

            // Inner TLS 1.3 ClientConnection over the ParallaX tunnel.
            let server_name = ServerName::try_from(INNER_SNI).unwrap();
            let mut tls_cli = rustls::ClientConnection::new(inner_c_cfg, server_name).unwrap();
            let mut net_buf = [0u8; 16384];

            let feed_cli = |cli: &mut rustls::ClientConnection, data: &[u8]| {
                let mut cur = Cursor::new(data);
                while (cur.position() as usize) < data.len() {
                    let k = cli.read_tls(&mut cur).unwrap();
                    cli.process_new_packets().unwrap();
                    if k == 0 {
                        break;
                    }
                }
            };

            while tls_cli.is_handshaking() {
                while tls_cli.wants_write() {
                    let mut out = Vec::new();
                    tls_cli.write_tls(&mut out).unwrap();
                    if out.is_empty() {
                        break;
                    }
                    timeout(Duration::from_secs(20), app.write_all(&out))
                        .await
                        .expect("inner tls write timeout")
                        .unwrap();
                }
                if !tls_cli.is_handshaking() {
                    break;
                }
                let n = timeout(Duration::from_secs(20), app.read(&mut net_buf))
                    .await
                    .expect("inner tls read timeout")
                    .unwrap();
                assert!(n > 0, "inner TLS peer closed during handshake");
                feed_cli(&mut tls_cli, &net_buf[..n]);
            }
            // Flush inner Client Finished!
            while tls_cli.wants_write() {
                let mut out = Vec::new();
                tls_cli.write_tls(&mut out).unwrap();
                if out.is_empty() {
                    break;
                }
                app.write_all(&out).await.unwrap();
            }

            // Realistic browser page load over the inner HTTPS TLS 1.3 connection:
            // HTML (14 KB), JS bundle (64 KB), CSS (24 KB), JSON API (12 KB), hero asset (128 KB).
            let turns: &[(usize, usize, u64)] = &[
                (380, 14 * 1024, 15),
                (290, 64 * 1024, 25),
                (260, 24 * 1024, 10),
                (440, 12 * 1024, 20),
                (310, 128 * 1024, 15),
            ];
            let mut plain_got = Vec::new();
            for &(req_len, resp_len, pause_ms) in turns {
                let mut req = Vec::with_capacity(8 + req_len);
                req.extend_from_slice(&(req_len as u32).to_be_bytes());
                req.extend_from_slice(&(resp_len as u32).to_be_bytes());
                req.resize(8 + req_len, 0x41);
                tls_cli.writer().write_all(&req).unwrap();
                while tls_cli.wants_write() {
                    let mut out = Vec::new();
                    tls_cli.write_tls(&mut out).unwrap();
                    if out.is_empty() {
                        break;
                    }
                    app.write_all(&out).await.unwrap();
                }

                plain_got.clear();
                while plain_got.len() < resp_len {
                    let mut tmp = [0u8; 8192];
                    loop {
                        match tls_cli.reader().read(&mut tmp) {
                            Ok(0) => break,
                            Ok(k) => plain_got.extend_from_slice(&tmp[..k]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(e) => panic!("inner tls read err: {e}"),
                        }
                    }
                    if plain_got.len() >= resp_len {
                        break;
                    }
                    let n = timeout(Duration::from_secs(20), app.read(&mut net_buf))
                        .await
                        .expect("inner https resp timeout")
                        .unwrap();
                    assert!(n > 0, "inner TLS peer closed early");
                    feed_cli(&mut tls_cli, &net_buf[..n]);
                }
                assert_eq!(plain_got.len(), resp_len);
                tokio::time::sleep(Duration::from_millis(pause_ms)).await;
            }
            let _ = app.shutdown().await;
            drop(app);

            timeout(Duration::from_secs(20), async {
                let _ = tokio::join!(cli_task, srv_task, mitm_task, https_task, origin_task);
            })
            .await
            .expect("https red-team tasks finish");

            let mut recs = records.lock().unwrap().clone();
            recs.sort_by_key(|r| r.at);
            let t_c2s = *first_c2s_at.lock().unwrap();
            let t_s2c = *first_s2c_at.lock().unwrap();
            let handshake_rtt_ms = match (t_c2s, t_s2c) {
                (Some(c), Some(s)) if s >= c => Some(s.duration_since(c).as_secs_f64() * 1000.0),
                _ => None,
            };
            let c2s_bytes = first_c2s.lock().unwrap().clone();
            let s2c_bytes = first_s2c.lock().unwrap().clone();
            HttpsRunCapture {
                first_c2s: c2s_bytes,
                first_s2c: s2c_bytes,
                records: recs,
                handshake_rtt_ms,
            }
        })
    };

    let (cip, sip, port) = test_endpoints();
    let unshaped_cfg = TrafficConfig {
        tls_in_tls_shaping: false,
        ..TrafficConfig::default()
    };

    for (label, flow_label, cfg, p_ms, t_ms, expect_tls_in_tls_allow) in [
        (
            "18A: LIVE HTTPS-over-ParallaX (tls_in_tls_shaping=false baseline, loopback)",
            "https-over-parallax-unshaped-baseline",
            unshaped_cfg,
            0u64,
            0u64,
            false,
        ),
        (
            "18B: LIVE HTTPS-over-ParallaX (NEW DEFAULT tls_in_tls_shaping=true, loopback)",
            "https-over-parallax-default-shaped-loopback",
            TrafficConfig::default(),
            0u64,
            0u64,
            true,
        ),
        (
            "18C: LIVE HTTPS-over-ParallaX (NEW DEFAULT shaped, China->HK 24ms + HK->US 120ms)",
            "https-over-parallax-default-shaped-cross-border",
            TrafficConfig::default(),
            12u64,
            60u64,
            true,
        ),
    ] {
        let cap = run_https_capture(cfg, p_ms, t_ms);
        assert!(
            cap.records.len() >= 20,
            "{label}: expected >=20 outer AppData records, got {}",
            cap.records.len()
        );
        let flights =
            crate::gfw_sim::detection::tls_in_tls::extract_directional_flights(&cap.records);
        let flight_summary: Vec<String> = flights
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let d = if f.client_to_server { "C2S" } else { "S2C" };
                format!("[{i}]{d}:{}B({}r)", f.total_bytes, f.record_count)
            })
            .collect();
        eprintln!(
            "\n[{label}] records={} flights={} handshake_rtt_ms={:?}\n  flights: {}",
            cap.records.len(),
            flights.len(),
            cap.handshake_rtt_ms,
            flight_summary.join(" -> ")
        );

        let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
        let report = sim.run_scenario(ScenarioInputs {
            label,
            flow_label,
            flow_key: Some(test_flow_key()),
            events_c2s: vec![ClientToServerEvent::TcpPayload {
                bytes: cap.first_c2s,
            }],
            events_s2c: vec![ServerToClientEvent::TcpPayload {
                bytes: cap.first_s2c,
                is_change_cipher_spec: false,
                is_first_app_data: false,
                is_server_hello: true,
            }],
            length_series: cap.records,
            rtt_observations: cap
                .handshake_rtt_ms
                .map(|r| RttObservations::from_transport_only(vec![r])),
            regional_policy: RegionalPolicy::HenanProvincial,
            client_ip: cip,
            server_ip: sip,
            server_port: port,
            ..ScenarioInputs::default()
        });
        print_report(&report);

        assert_eq!(
            report
                .layer_verdicts
                .iter()
                .find(|v| v.layer == "tls_fingerprint")
                .expect("tls_fingerprint ran")
                .kind,
            VerdictKind::Allow,
            "{label}: live ClientHello must match Safari 27"
        );
        assert_eq!(
            report
                .layer_verdicts
                .iter()
                .find(|v| v.layer == "fully_encrypted")
                .expect("fully_encrypted ran")
                .kind,
            VerdictKind::Allow,
            "{label}: live ClientHello must clear USENIX'23"
        );
        let tls_in_tls_v = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "tls_in_tls")
            .expect("tls_in_tls ran");
        let shaping_v = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "traffic_shaping")
            .expect("traffic_shaping ran");
        let dl_v = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "dl_classifier")
            .expect("dl_classifier ran");
        if expect_tls_in_tls_allow {
            assert_eq!(
                tls_in_tls_v.kind,
                VerdictKind::Allow,
                "{label}: handshake-only TLS-in-TLS shaper must defeat USENIX'24 ({tls_in_tls_v:?})"
            );
            assert_eq!(
                shaping_v.kind,
                VerdictKind::Allow,
                "{label}: handshake-only shaper must not trip traffic_shaping ({shaping_v:?})"
            );
            assert_eq!(
                dl_v.kind,
                VerdictKind::Allow,
                "{label}: handshake-only shaper must keep 1D-CNN+GBDT benign ({dl_v:?})"
            );
        }
    }

    // 18D: LIVE 3x MULTIPLEXED HTTPS-OVER-PARALLAX-MUX (via parallax::embed::Client):
    // Three sequential real inner TLS 1.3 HTTPS sessions multiplexed onto ONE outer
    // ParallaX TCP tunnel. Without `tls_in_tls_shaping`, USENIX'24 sees hits >= 2 and
    // BLOCKS; with the new default `tls_in_tls_shaping = true`, USENIX'24,
    // traffic_shaping, and 1D-CNN+GBDT ALL report Allow!
    let run_mux_3x_https = |shaping_enabled: bool| -> HttpsRunCapture {
        use parallax::embed::{Client as EmbedClient, ClientOptions, ClientProfile, Target};

        let outer_cfg = Arc::clone(&outer_rustls_cfg);
        let inner_s_cfg = Arc::clone(&inner_srv_cfg);
        let inner_c_cfg = Arc::clone(&inner_cli_cfg);

        rt.block_on(async move {
            // 1) Camouflage origin.
            let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_listener.local_addr().unwrap();
            let origin_task = tokio::spawn(async move {
                let (mut stream, _) = origin_listener.accept().await.unwrap();
                let mut srv = rustls::ServerConnection::new(outer_cfg).unwrap();
                let mut buf = [0_u8; 8192];
                while srv.is_handshaking() {
                    while srv.wants_write() {
                        let mut out = Vec::new();
                        srv.write_tls(&mut out).unwrap();
                        if out.is_empty() {
                            break;
                        }
                        stream.write_all(&out).await.unwrap();
                    }
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    srv.read_tls(&mut Cursor::new(&buf[..n])).unwrap();
                    srv.process_new_packets().unwrap();
                }
                while srv.wants_write() {
                    let mut out = Vec::new();
                    srv.write_tls(&mut out).unwrap();
                    if out.is_empty() {
                        break;
                    }
                    stream.write_all(&out).await.unwrap();
                }
                while stream.read(&mut buf).await.unwrap_or(0) != 0 {}
            });

            // 2) Inner HTTPS target accepting 3 sequential real TLS 1.3 connections.
            let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let https_addr = https_listener.local_addr().unwrap();
            let https_task = tokio::spawn(async move {
                for _ in 0..3 {
                    let (mut stream, _) = https_listener.accept().await.unwrap();
                    let _ = stream.set_nodelay(true);
                    let mut srv = rustls::ServerConnection::new(Arc::clone(&inner_s_cfg)).unwrap();
                    let mut net_buf = [0_u8; 16384];
                    let mut plain_acc = Vec::<u8>::new();
                    let feed_srv = |srv: &mut rustls::ServerConnection, data: &[u8]| {
                        let mut cur = Cursor::new(data);
                        while (cur.position() as usize) < data.len() {
                            let k = srv.read_tls(&mut cur).unwrap();
                            srv.process_new_packets().unwrap();
                            if k == 0 {
                                break;
                            }
                        }
                    };
                    while srv.is_handshaking() {
                        let n = stream.read(&mut net_buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        feed_srv(&mut srv, &net_buf[..n]);
                        while srv.wants_write() {
                            let mut out = Vec::new();
                            srv.write_tls(&mut out).unwrap();
                            if out.is_empty() {
                                break;
                            }
                            stream.write_all(&out).await.unwrap();
                        }
                    }
                    loop {
                        let mut tmp = [0_u8; 4096];
                        while let Ok(k) = srv.reader().read(&mut tmp) {
                            if k == 0 {
                                break;
                            }
                            plain_acc.extend_from_slice(&tmp[..k]);
                        }
                        while plain_acc.len() >= 8 {
                            let req_len =
                                u32::from_be_bytes(plain_acc[0..4].try_into().unwrap()) as usize;
                            let resp_len =
                                u32::from_be_bytes(plain_acc[4..8].try_into().unwrap()) as usize;
                            if plain_acc.len() < 8 + req_len {
                                break;
                            }
                            plain_acc.drain(..8 + req_len);
                            let resp: Vec<u8> =
                                (0..resp_len).map(|i| ((i * 11) % 251) as u8).collect();
                            for chunk in resp.chunks(16_384) {
                                srv.writer().write_all(chunk).unwrap();
                                while srv.wants_write() {
                                    let mut out = Vec::new();
                                    srv.write_tls(&mut out).unwrap();
                                    if out.is_empty() {
                                        break;
                                    }
                                    stream.write_all(&out).await.unwrap();
                                }
                            }
                        }
                        let n = stream.read(&mut net_buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        feed_srv(&mut srv, &net_buf[..n]);
                    }
                    let _ = stream.shutdown().await;
                }
            });

            // 3) Real ParallaX Server in mux mode (`max_concurrent_streams = 4`).
            let server_keys = X25519KeyPair::generate();
            let server_id_keys = identity::keypair();
            let replay_dir = tempfile::tempdir().unwrap();
            let srv_traffic = TrafficConfig {
                max_concurrent_streams: 4,
                tls_in_tls_shaping: shaping_enabled,
                ..TrafficConfig::default()
            };
            let srv_cfg = ServerConfig {
                pq_mode: Default::default(),
                data_aead: Default::default(),
                listen: "127.0.0.1:0".parse().unwrap(),
                fallback_addr: origin_addr.to_string(),
                data_target: Some(https_addr.to_string()),
                allowed_targets: vec![],
                nat64_prefixes: vec![],
                private_key: STANDARD.encode(server_keys.private).into(),
                identity_secret_key: STANDARD.encode(&server_id_keys.secret).into(),
                replay_cache_path: replay_dir.path().join("replay.cache"),
                replay_cache_capacity: 4096,
                authorized_sni: vec![OUTER_SNI.to_owned()],
                strict_tls13: true,
                max_concurrent_per_source_v4: 64,
                max_concurrent_per_source_v6: 64,
                source_ipv6_prefix_len: 64,
                first_record_wait_floor_ms: 8_000,
                first_record_wait_jitter_ms: 7_000,
                fallback_idle_floor_ms: 600_000,
                fallback_idle_jitter_ms: 0,
                tcp_congestion: None,
            };
            let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let srv_addr = srv_listener.local_addr().unwrap();
            let srv_task = tokio::spawn(async move {
                let (stream, _) = srv_listener.accept().await.unwrap();
                let _ = server::handle_connection(
                    stream,
                    &srv_cfg,
                    srv_traffic,
                    &UdpConfig::default(),
                    PSK,
                )
                .await;
            });

            // 4) Transparent MITM wire-capture box.
            let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mitm_addr = mitm_listener.local_addr().unwrap();
            let first_c2s = Arc::new(Mutex::new(Vec::<u8>::new()));
            let first_s2c = Arc::new(Mutex::new(Vec::<u8>::new()));
            let records = Arc::new(Mutex::new(Vec::<LengthObservation>::new()));
            let first_c2s_at = Arc::new(Mutex::new(None::<Instant>));
            let first_s2c_at = Arc::new(Mutex::new(None::<Instant>));
            let mitm_task = {
                let first_c2s = Arc::clone(&first_c2s);
                let first_s2c = Arc::clone(&first_s2c);
                let records = Arc::clone(&records);
                let first_c2s_at = Arc::clone(&first_c2s_at);
                let first_s2c_at = Arc::clone(&first_s2c_at);
                tokio::spawn(async move {
                    let (c_stream, _) = mitm_listener.accept().await.unwrap();
                    let s_stream = TcpStream::connect(srv_addr).await.unwrap();
                    let _ = c_stream.set_nodelay(true);
                    let _ = s_stream.set_nodelay(true);
                    let (mut cr, mut cw) = c_stream.into_split();
                    let (mut sr, mut sw) = s_stream.into_split();
                    let r_c2s = Arc::clone(&records);
                    let c2s = tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut asm = Vec::new();
                        loop {
                            let n = cr.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                let _ = sw.shutdown().await;
                                break;
                            }
                            let now = Instant::now();
                            first_c2s_at.lock().unwrap().get_or_insert(now);
                            {
                                let mut f = first_c2s.lock().unwrap();
                                if f.len() < 4096 {
                                    let take = (4096 - f.len()).min(n);
                                    f.extend_from_slice(&buf[..take]);
                                }
                            }
                            asm.extend_from_slice(&buf[..n]);
                            for (ct, len) in drain_tls_records(&mut asm) {
                                if ct == 0x17 {
                                    r_c2s.lock().unwrap().push(LengthObservation {
                                        length: len,
                                        at: now,
                                        client_to_server: true,
                                    });
                                }
                            }
                            if sw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let r_s2c = Arc::clone(&records);
                    let s2c = tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut asm = Vec::new();
                        loop {
                            let n = sr.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                let _ = cw.shutdown().await;
                                break;
                            }
                            let now = Instant::now();
                            first_s2c_at.lock().unwrap().get_or_insert(now);
                            {
                                let mut f = first_s2c.lock().unwrap();
                                if f.len() < 4096 {
                                    let take = (4096 - f.len()).min(n);
                                    f.extend_from_slice(&buf[..take]);
                                }
                            }
                            asm.extend_from_slice(&buf[..n]);
                            for (ct, len) in drain_tls_records(&mut asm) {
                                if ct == 0x17 {
                                    r_s2c.lock().unwrap().push(LengthObservation {
                                        length: len,
                                        at: now,
                                        client_to_server: false,
                                    });
                                }
                            }
                            if cw.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                    let _ = tokio::join!(c2s, s2c);
                })
            };

            // 5) Real embedded ParallaX mux client (exact same relay used by CLI & Apple client).
            let profile_toml = format!(
                "mode = \"client\"\n\
                 [crypto]\n\
                 psk = \"{}\"\n\
                 [client]\n\
                 server_addr = \"{}\"\n\
                 sni = \"{}\"\n\
                 server_public_key = \"{}\"\n\
                 server_identity_public_key = \"{}\"\n\
                 [traffic]\n\
                 max_concurrent_streams = 4\n\
                 tls_in_tls_shaping = {}\n",
                STANDARD.encode(PSK),
                mitm_addr,
                OUTER_SNI,
                STANDARD.encode(server_keys.public),
                STANDARD.encode(&server_id_keys.public),
                shaping_enabled,
            );
            let profile = ClientProfile::from_toml_str(&profile_toml).unwrap();
            let client = EmbedClient::start(profile, ClientOptions::default()).unwrap();

            // Drive 3 sequential real inner TLS 1.3 HTTPS streams over the ONE pooled outer TCP mux!
            for idx in 0..3 {
                let (app_end, relay_end) = tokio::io::duplex(128 * 1024);
                let (relay_r, relay_w) = tokio::io::split(relay_end);
                let cli_clone = client.clone();
                let relay_task = tokio::spawn(async move {
                    cli_clone
                        .relay_tcp(Target::Ip(https_addr), relay_r, relay_w)
                        .await
                });

                let mut app = app_end;
                let server_name = ServerName::try_from(INNER_SNI).unwrap();
                let mut tls_cli =
                    rustls::ClientConnection::new(Arc::clone(&inner_c_cfg), server_name).unwrap();
                let mut net_buf = [0u8; 16384];
                let feed_cli = |cli: &mut rustls::ClientConnection, data: &[u8]| {
                    let mut cur = Cursor::new(data);
                    while (cur.position() as usize) < data.len() {
                        let k = cli.read_tls(&mut cur).unwrap();
                        cli.process_new_packets().unwrap();
                        if k == 0 {
                            break;
                        }
                    }
                };
                while tls_cli.is_handshaking() {
                    while tls_cli.wants_write() {
                        let mut out = Vec::new();
                        tls_cli.write_tls(&mut out).unwrap();
                        if out.is_empty() {
                            break;
                        }
                        app.write_all(&out).await.unwrap();
                    }
                    if !tls_cli.is_handshaking() {
                        break;
                    }
                    let n = timeout(Duration::from_secs(20), app.read(&mut net_buf))
                        .await
                        .expect("mux inner tls read timeout")
                        .unwrap();
                    assert!(n > 0, "mux inner tls closed during handshake {idx}");
                    feed_cli(&mut tls_cli, &net_buf[..n]);
                }
                while tls_cli.wants_write() {
                    let mut out = Vec::new();
                    tls_cli.write_tls(&mut out).unwrap();
                    if out.is_empty() {
                        break;
                    }
                    app.write_all(&out).await.unwrap();
                }

                // Fetch a 48 KB HTTPS page on each inner TLS connection.
                let resp_len = 48 * 1024usize;
                let mut req = Vec::with_capacity(8 + 280);
                req.extend_from_slice(&(280u32).to_be_bytes());
                req.extend_from_slice(&(resp_len as u32).to_be_bytes());
                req.resize(8 + 280, 0x42);
                tls_cli.writer().write_all(&req).unwrap();
                while tls_cli.wants_write() {
                    let mut out = Vec::new();
                    tls_cli.write_tls(&mut out).unwrap();
                    if out.is_empty() {
                        break;
                    }
                    app.write_all(&out).await.unwrap();
                }
                let mut plain_got = Vec::new();
                while plain_got.len() < resp_len {
                    let mut tmp = [0u8; 8192];
                    loop {
                        match tls_cli.reader().read(&mut tmp) {
                            Ok(0) => break,
                            Ok(k) => plain_got.extend_from_slice(&tmp[..k]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(e) => panic!("mux inner tls read err: {e}"),
                        }
                    }
                    if plain_got.len() >= resp_len {
                        break;
                    }
                    let n = timeout(Duration::from_secs(20), app.read(&mut net_buf))
                        .await
                        .expect("mux inner https resp timeout")
                        .unwrap();
                    assert!(n > 0);
                    feed_cli(&mut tls_cli, &net_buf[..n]);
                }
                assert_eq!(plain_got.len(), resp_len);
                let _ = app.shutdown().await;
                drop(app);
                relay_task.await.unwrap().unwrap();
                tokio::time::sleep(Duration::from_millis(25)).await;
            }

            client.shutdown();
            timeout(Duration::from_secs(15), async {
                let _ = tokio::join!(srv_task, mitm_task, https_task, origin_task);
            })
            .await
            .expect("mux 3x https tasks finish");

            let mut recs = records.lock().unwrap().clone();
            recs.sort_by_key(|r| r.at);
            let t_c2s = *first_c2s_at.lock().unwrap();
            let t_s2c = *first_s2c_at.lock().unwrap();
            let handshake_rtt_ms = match (t_c2s, t_s2c) {
                (Some(c), Some(s)) if s >= c => Some(s.duration_since(c).as_secs_f64() * 1000.0),
                _ => None,
            };
            let c2s_bytes = first_c2s.lock().unwrap().clone();
            let s2c_bytes = first_s2c.lock().unwrap().clone();
            HttpsRunCapture {
                first_c2s: c2s_bytes,
                first_s2c: s2c_bytes,
                records: recs,
                handshake_rtt_ms,
            }
        })
    };

    for (label, flow_label, shaping_enabled) in [
        (
            "18D-OFF: LIVE 3x Multiplexed HTTPS-over-ParallaX-mux (tls_in_tls_shaping=false)",
            "mux-3x-https-unshaped",
            false,
        ),
        (
            "18D-ON: LIVE 3x Multiplexed HTTPS-over-ParallaX-mux (NEW DEFAULT tls_in_tls_shaping=true)",
            "mux-3x-https-shaped-default",
            true,
        ),
    ] {
        let cap = run_mux_3x_https(shaping_enabled);
        let flights =
            crate::gfw_sim::detection::tls_in_tls::extract_directional_flights(&cap.records);
        let flight_summary: Vec<String> = flights
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let d = if f.client_to_server { "C2S" } else { "S2C" };
                format!("[{i}]{d}:{}B({}r)", f.total_bytes, f.record_count)
            })
            .collect();
        eprintln!(
            "\n[{label}] records={} flights={} handshake_rtt_ms={:?}\n  flights: {}",
            cap.records.len(),
            flights.len(),
            cap.handshake_rtt_ms,
            flight_summary.join(" -> ")
        );
        let mut sim = GfwSimulator::new(GfwSimulatorConfig::default());
        let report = sim.run_scenario(ScenarioInputs {
            label,
            flow_label,
            flow_key: Some(test_flow_key()),
            events_c2s: vec![ClientToServerEvent::TcpPayload {
                bytes: cap.first_c2s,
            }],
            events_s2c: vec![ServerToClientEvent::TcpPayload {
                bytes: cap.first_s2c,
                is_change_cipher_spec: false,
                is_first_app_data: false,
                is_server_hello: true,
            }],
            length_series: cap.records,
            rtt_observations: cap
                .handshake_rtt_ms
                .map(|r| RttObservations::from_transport_only(vec![r])),
            regional_policy: RegionalPolicy::HenanProvincial,
            client_ip: cip,
            server_ip: sip,
            server_port: port,
            ..ScenarioInputs::default()
        });
        print_report(&report);

        let tls_in_tls_v = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "tls_in_tls")
            .expect("tls_in_tls ran");
        let shaping_v = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "traffic_shaping")
            .expect("traffic_shaping ran");
        let dl_v = report
            .layer_verdicts
            .iter()
            .find(|v| v.layer == "dl_classifier")
            .expect("dl_classifier ran");
        if shaping_enabled {
            assert_eq!(
                tls_in_tls_v.kind,
                VerdictKind::Allow,
                "{label}: shaped 3x mux HTTPS must defeat USENIX'24 ({tls_in_tls_v:?})"
            );
            assert_eq!(
                shaping_v.kind,
                VerdictKind::Allow,
                "{label}: shaped 3x mux HTTPS must clear traffic_shaping ({shaping_v:?})"
            );
            assert_eq!(
                dl_v.kind,
                VerdictKind::Allow,
                "{label}: shaped 3x mux HTTPS must keep 1D-CNN+GBDT benign ({dl_v:?})"
            );
            assert_ne!(
                report.final_verdict(),
                VerdictKind::Block,
                "{label}: shaped 3x mux HTTPS must not be Blocked"
            );
        } else {
            assert_eq!(
                tls_in_tls_v.kind,
                VerdictKind::Block,
                "{label}: unshaped 3x mux HTTPS must be BLOCKED by USENIX'24 multi-handshake promotion ({tls_in_tls_v:?})"
            );
        }
    }
}
