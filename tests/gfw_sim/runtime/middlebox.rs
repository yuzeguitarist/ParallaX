//! Transparent middlebox: drives the full detection pipeline.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use rand::{rngs::StdRng, SeedableRng};

use crate::gfw_sim::detection::{
    active_prober::{ActiveProber, ProbeObservation},
    burst_statistics::{BurstDetector, LengthObservation},
    cross_flow::{ConnectionEvent, CrossFlowDetector},
    cross_layer_rtt::{CrossLayerRttDetector, RttObservations},
    dl_classifier::{DlProxyDetector, MIN_DL_RECORDS},
    dns_inject::{DnsAction, DnsInjector},
    fully_encrypted::{evaluate as fe_evaluate, FullyEncryptedVerdict},
    http_host::{HttpHostFilter, HttpHostVerdict},
    maat_rules::{AttrValue, MatchContext, RuleSet},
    quic_initial::{QuicInitialDetector, QuicInitialVerdict, QuicTriple},
    quic_timing::{QuicPacket, QuicTimingDetector},
    regional_firewall::{RegionalFirewall, RegionalPolicy, RegionalVerdict},
    sni_filter::{parse_client_hello, SniFilter, SniVerdict},
    tcp_dual_mb::{DualMbDecision, DualMiddlebox, FlowKey, MbrStage},
    tls_certificate::{assess_certificate, CertificateMetadata},
    tls_fingerprint::{evaluate as tls_fp_evaluate, TlsFingerprintVerdict},
    tls_in_tls::TlsInTlsDetector,
    traffic_shaping::TrafficShapingDetector,
};
use crate::gfw_sim::injection::{
    BlockingPolicy, EgressAction, ResidualBlockTable, ResidualBlockTuple, TcpResetReason,
    UdpDropReason,
};
use crate::gfw_sim::runtime::verdict::{LayerVerdict, ScenarioReport};

#[derive(Debug, Clone)]
pub struct GfwSimulatorConfig {
    pub blocking_policy: BlockingPolicy,
    pub flag_unknown_fingerprints: bool,
    pub rng_seed: u64,
}

impl Default for GfwSimulatorConfig {
    fn default() -> Self {
        Self {
            blocking_policy: BlockingPolicy::default(),
            flag_unknown_fingerprints: false,
            rng_seed: 0xCFCF_CFCF,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ClientToServerEvent {
    /// TCP payload from client - the first such event of a flow is treated as
    /// the candidate ClientHello / first packet.
    TcpPayload { bytes: Vec<u8> },
    /// UDP datagram (QUIC) from client.
    UdpDatagram { bytes: Vec<u8> },
    /// DNS query (UDP/53).
    DnsQuery { bytes: Vec<u8> },
}

#[derive(Debug, Clone)]
pub enum ServerToClientEvent {
    /// TLS record from server - used to drive MB-R transitions (ServerHello /
    /// ChangeCipherSpec / first ApplicationData).
    TcpPayload {
        bytes: Vec<u8>,
        /// `true` if this record contains the first ChangeCipherSpec for the
        /// flow.
        is_change_cipher_spec: bool,
        /// `true` if this is the first ApplicationData record.
        is_first_app_data: bool,
        /// `true` if this is the first ServerHello.
        is_server_hello: bool,
    },
}

/// Top-level GFW simulator. Owns one detector per layer and stitches them
/// into the canonical pipeline.
pub struct GfwSimulator {
    config: GfwSimulatorConfig,
    sni_filter: SniFilter,
    dual_mb: DualMiddlebox,
    quic_detector: QuicInitialDetector,
    quic_timing: QuicTimingDetector,
    dns_injector: DnsInjector,
    http_host_filter: HttpHostFilter,
    burst_detector: BurstDetector,
    shaping_detector: TrafficShapingDetector,
    tls_in_tls_detector: TlsInTlsDetector,
    cross_layer_rtt: CrossLayerRttDetector,
    regional_firewall: RegionalFirewall,
    cross_flow: CrossFlowDetector,
    active_prober: ActiveProber,
    residual: ResidualBlockTable,
    rng: StdRng,
}

impl GfwSimulator {
    pub fn new(config: GfwSimulatorConfig) -> Self {
        let dual_mb = DualMiddlebox::default()
            .with_unknown_fingerprint_flagging(config.flag_unknown_fingerprints);
        let residual = ResidualBlockTable::with_ttl(Duration::from_secs(
            config.blocking_policy.residual_block_seconds,
        ));
        let rng = StdRng::seed_from_u64(config.rng_seed);
        Self {
            config,
            sni_filter: SniFilter::default(),
            dual_mb,
            quic_detector: QuicInitialDetector::default(),
            quic_timing: QuicTimingDetector::default(),
            dns_injector: DnsInjector::default(),
            http_host_filter: HttpHostFilter::default(),
            burst_detector: BurstDetector::default(),
            shaping_detector: TrafficShapingDetector::default(),
            tls_in_tls_detector: TlsInTlsDetector::default(),
            cross_layer_rtt: CrossLayerRttDetector::default(),
            regional_firewall: RegionalFirewall::default(),
            cross_flow: CrossFlowDetector::default(),
            active_prober: ActiveProber::default(),
            residual,
            rng,
        }
    }

    pub fn config(&self) -> &GfwSimulatorConfig {
        &self.config
    }

    pub fn residual_table(&mut self) -> &mut ResidualBlockTable {
        &mut self.residual
    }

    /// Top-level scenario driver. `events_c2s` is the stream of client→server
    /// events; `events_s2c` is the stream of server→client TLS records (so MB-R
    /// can transition). `length_series` is the post-handshake length series
    /// fed to the burst-statistics detector. `probe_observations` carries any
    /// active-prober results, if applicable for this scenario.
    pub fn run_scenario(&mut self, scenario: ScenarioInputs) -> ScenarioReport {
        let started = Instant::now();
        let mut layer_verdicts: Vec<LayerVerdict> = Vec::new();
        let mut egress_actions: Vec<EgressAction> = Vec::new();

        // ---------------- 1. Pre-screen residual rule ----------------
        if let Some(triple) = scenario.precheck_residual_tuple {
            if self.residual.is_blocked(&triple) {
                let reason = match triple.protocol {
                    6 => TcpResetReason::ResidualBlock,
                    17 => TcpResetReason::ResidualBlock,
                    _ => TcpResetReason::ResidualBlock,
                };
                egress_actions.push(EgressAction::TcpReset {
                    reason,
                    seq_ack_note: format!(
                        "residual-block(triple={:?}, ttl={}s)",
                        triple, self.config.blocking_policy.residual_block_seconds
                    ),
                });
                layer_verdicts.push(LayerVerdict::block(
                    "residual_block",
                    format!("3-tuple matched, drop {triple:?}"),
                ));
                return ScenarioReport {
                    scenario: scenario.label.to_owned(),
                    flow_label: scenario.flow_label.to_owned(),
                    layer_verdicts,
                    egress_actions,
                    duration: started.elapsed(),
                };
            }
        }

        // ---------------- 2. DNS path ----------------
        if let Some(dns_query) = &scenario.dns_query {
            let action = self.dns_injector.inspect(dns_query);
            match &action {
                DnsAction::InjectFakeResponse { .. } | DnsAction::NxDomain { .. } => {
                    egress_actions.push(EgressAction::DnsInjectionEmitted);
                }
                DnsAction::Drop { .. } => {
                    egress_actions.push(EgressAction::UdpDrop {
                        reason: UdpDropReason::QuicSniBlocklist,
                    });
                }
                DnsAction::Allow => {}
            }
            layer_verdicts.push(LayerVerdict::from(action));
        }

        // ---------------- 3. Client→server TCP/UDP ----------------
        for event in &scenario.events_c2s {
            match event {
                ClientToServerEvent::DnsQuery { bytes } => {
                    let act = self.dns_injector.inspect(bytes);
                    match &act {
                        DnsAction::InjectFakeResponse { .. } | DnsAction::NxDomain { .. } => {
                            egress_actions.push(EgressAction::DnsInjectionEmitted);
                        }
                        DnsAction::Drop { .. } => {
                            egress_actions.push(EgressAction::UdpDrop {
                                reason: UdpDropReason::QuicSniBlocklist,
                            });
                        }
                        DnsAction::Allow => {}
                    }
                    layer_verdicts.push(LayerVerdict::from(act));
                }
                ClientToServerEvent::TcpPayload { bytes } => {
                    self.handle_tcp_payload(
                        bytes,
                        &scenario,
                        &mut layer_verdicts,
                        &mut egress_actions,
                    );
                }
                ClientToServerEvent::UdpDatagram { bytes } => {
                    self.handle_udp_datagram(
                        bytes,
                        &scenario,
                        &mut layer_verdicts,
                        &mut egress_actions,
                    );
                }
            }
        }

        // ---------------- 4. Server→client (MB-R driver) ----------------
        if let Some(flow_key) = scenario.flow_key {
            for sevt in &scenario.events_s2c {
                let ServerToClientEvent::TcpPayload {
                    bytes,
                    is_change_cipher_spec,
                    is_first_app_data,
                    is_server_hello,
                } = sevt;
                if *is_server_hello {
                    let _ = self.dual_mb.on_server_hello(flow_key, bytes);
                }
                if *is_change_cipher_spec {
                    let _ = self.dual_mb.on_change_cipher_spec(flow_key);
                }
                if *is_first_app_data {
                    let decision = self.dual_mb.on_first_app_data(flow_key);
                    layer_verdicts.push(LayerVerdict::from(decision));
                }
            }
        }

        // ---------------- 5. Burst statistics on length series ----------------
        if !scenario.length_series.is_empty() {
            let v = self.burst_detector.evaluate(&scenario.length_series);
            let derived = LayerVerdict::from(v.clone());
            if matches!(
                derived.kind,
                crate::gfw_sim::runtime::verdict::VerdictKind::Block
            ) && self.config.blocking_policy.enforce_burst_anomaly
            {
                let triple = scenario.tcp_triple();
                egress_actions.push(EgressAction::TcpReset {
                    reason: TcpResetReason::BurstStatisticsAnomaly,
                    seq_ack_note: format!("burst_statistics {derived:?}"),
                });
                if let Some(triple) = triple {
                    self.residual.record(triple);
                }
            }
            layer_verdicts.push(derived);

            // ---------------- 5b. Traffic shaping & packet statistics ----------------
            let mut shaping = self.shaping_detector.clone();
            shaping.check_timing = scenario.check_shaping_timing;
            let sv = shaping.evaluate(&scenario.length_series);
            let s_derived = LayerVerdict::from(sv);
            if matches!(
                s_derived.kind,
                crate::gfw_sim::runtime::verdict::VerdictKind::Block
            ) && self.config.blocking_policy.enforce_traffic_shaping
            {
                egress_actions.push(EgressAction::TcpReset {
                    reason: TcpResetReason::TrafficShapingAnomaly,
                    seq_ack_note: format!("traffic_shaping {}", s_derived.detail),
                });
                if let Some(triple) = scenario.tcp_triple() {
                    self.residual.record(triple);
                }
            }
            layer_verdicts.push(s_derived);

            // ---------------- 5c. USENIX'24 TLS-in-TLS encapsulated handshake ----------------
            let tv = self.tls_in_tls_detector.evaluate(&scenario.length_series);
            let t_derived = LayerVerdict::from(tv);
            if matches!(
                t_derived.kind,
                crate::gfw_sim::runtime::verdict::VerdictKind::Block
            ) && self.config.blocking_policy.enforce_tls_in_tls
            {
                egress_actions.push(EgressAction::TcpReset {
                    reason: TcpResetReason::TlsInTlsDetected,
                    seq_ack_note: format!("tls_in_tls {}", t_derived.detail),
                });
                if let Some(triple) = scenario.tcp_triple() {
                    self.residual.record(triple);
                }
            }
            layer_verdicts.push(t_derived);

            // ---------------- 5d. Deep Learning (1D-CNN + GBDT) proxy classifier ----------------
            if scenario.enable_dl_classifier && scenario.length_series.len() >= MIN_DL_RECORDS {
                let dl = DlProxyDetector::shared().evaluate(&scenario.length_series);
                let dl_derived = LayerVerdict::from(dl);
                if matches!(
                    dl_derived.kind,
                    crate::gfw_sim::runtime::verdict::VerdictKind::Block
                ) && self.config.blocking_policy.enforce_dl_classifier
                {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::DlProxyClassifier,
                        seq_ack_note: format!("dl_classifier {}", dl_derived.detail),
                    });
                    if let Some(triple) = scenario.tcp_triple() {
                        self.residual.record(triple);
                    }
                }
                layer_verdicts.push(dl_derived);
            }
        }

        // ---------------- 5e. NDSS'25 Cross-layer RTT discrepancy ----------------
        if let Some(rtt_obs) = &scenario.rtt_observations {
            let rv = self
                .cross_layer_rtt
                .evaluate(rtt_obs, &scenario.length_series);
            let r_derived = LayerVerdict::from(rv);
            if matches!(
                r_derived.kind,
                crate::gfw_sim::runtime::verdict::VerdictKind::Block
            ) && self.config.blocking_policy.enforce_cross_layer_rtt
            {
                egress_actions.push(EgressAction::TcpReset {
                    reason: TcpResetReason::CrossLayerRttDiscrepancy,
                    seq_ack_note: format!("cross_layer_rtt {}", r_derived.detail),
                });
                if let Some(triple) = scenario.tcp_triple() {
                    self.residual.record(triple);
                }
            }
            layer_verdicts.push(r_derived);
        }

        // ---------------- 5f. Cross-flow topology correlation ----------------
        if !scenario.cross_flow_events.is_empty() {
            let cf = self.cross_flow.evaluate(&scenario.cross_flow_events);
            let cf_derived = LayerVerdict::from(cf);
            if matches!(
                cf_derived.kind,
                crate::gfw_sim::runtime::verdict::VerdictKind::Block
            ) && self.config.blocking_policy.enforce_cross_flow
            {
                egress_actions.push(EgressAction::TcpReset {
                    reason: TcpResetReason::CrossFlowFanOut,
                    seq_ack_note: format!("cross_flow {}", cf_derived.detail),
                });
            }
            layer_verdicts.push(cf_derived);
        }

        // ---------------- 5g. QUIC pacing / timing plausibility ----------------
        if !scenario.quic_packets.is_empty() {
            let qt = self.quic_timing.evaluate(&scenario.quic_packets);
            let qt_derived = LayerVerdict::from(qt);
            if matches!(
                qt_derived.kind,
                crate::gfw_sim::runtime::verdict::VerdictKind::Block
            ) && self.config.blocking_policy.enforce_quic_timing
            {
                egress_actions.push(EgressAction::UdpDrop {
                    reason: UdpDropReason::QuicTimingAnomaly,
                });
            }
            layer_verdicts.push(qt_derived);
        }

        // ---------------- 6. Active prober ----------------
        if !scenario.probe_observations.is_empty() {
            let agg = self
                .active_prober
                .score_observations(&scenario.probe_observations);
            let derived = LayerVerdict::from(agg.clone());
            if matches!(
                derived.kind,
                crate::gfw_sim::runtime::verdict::VerdictKind::Block
            ) && self
                .config
                .blocking_policy
                .enforce_active_probe_confirmation
            {
                if let Some(triple) = scenario.tcp_triple() {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::ActiveProberConfirmed,
                        seq_ack_note: "active prober ensemble flagged".to_owned(),
                    });
                    self.residual.record(triple);
                }
            }
            layer_verdicts.push(derived);
        }

        ScenarioReport {
            scenario: scenario.label.to_owned(),
            flow_label: scenario.flow_label.to_owned(),
            layer_verdicts,
            egress_actions,
            duration: started.elapsed(),
        }
    }

    fn handle_tcp_payload(
        &mut self,
        bytes: &[u8],
        scenario: &ScenarioInputs<'_>,
        layer_verdicts: &mut Vec<LayerVerdict>,
        egress_actions: &mut Vec<EgressAction>,
    ) {
        // (a) Plaintext HTTP Host / CONNECT authority path.
        let http = self.http_host_filter.evaluate(bytes);
        if let HttpHostVerdict::Block { .. } = &http {
            if self.config.blocking_policy.enforce_http_host_blocklist {
                if let Some(triple) = scenario.tcp_triple() {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::HttpHostBlocklist,
                        seq_ack_note: "HTTP Host keyword block".to_owned(),
                    });
                    self.residual.record(triple);
                }
            }
        }
        layer_verdicts.push(LayerVerdict::from(http));

        // (b) SNI / dual middlebox.
        if let Some(flow_key) = scenario.flow_key {
            let decision = self.dual_mb.on_client_record(flow_key, bytes);
            let derived = LayerVerdict::from(decision.clone());
            if matches!(decision, DualMbDecision::BlockSni { .. })
                && self.config.blocking_policy.enforce_sni_blocklist
            {
                if let Some(triple) = scenario.tcp_triple() {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::SniBlocklist,
                        seq_ack_note: format!("MB-RA block on flow {flow_key:?}"),
                    });
                    self.residual.record(triple);
                }
            } else if matches!(decision, DualMbDecision::BlockEncryptedClientHello { .. })
                && self.config.blocking_policy.enforce_encrypted_client_hello
            {
                if let Some(triple) = scenario.tcp_triple() {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::EncryptedClientHello,
                        seq_ack_note: format!(
                            "MB-RA encrypted ClientHello block on flow {flow_key:?}"
                        ),
                    });
                    self.residual.record(triple);
                }
            } else if matches!(decision, DualMbDecision::BlockFingerprint { .. })
                && self.config.blocking_policy.enforce_known_proxy_fingerprint
            {
                if let Some(triple) = scenario.tcp_triple() {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::KnownProxyFingerprint,
                        seq_ack_note: format!("MB-RA fingerprint block on flow {flow_key:?}"),
                    });
                    self.residual.record(triple);
                }
            }
            layer_verdicts.push(derived);
        } else {
            // No flow context: standalone SNI evaluation.
            let v = self.sni_filter.evaluate(bytes);
            match &v {
                SniVerdict::Block { .. } => {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::SniBlocklist,
                        seq_ack_note: "MB-RA block (no flow ctx)".to_owned(),
                    });
                }
                SniVerdict::BlockEncryptedClientHello { .. } => {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::EncryptedClientHello,
                        seq_ack_note: "MB-RA encrypted ClientHello block (no flow ctx)".to_owned(),
                    });
                }
                _ => {}
            }
            layer_verdicts.push(LayerVerdict::from(v));
        }

        // (c) JA3/JA4 fingerprint as a separate verdict line for visibility.
        let fp = tls_fp_evaluate(bytes);
        let mark = LayerVerdict::from(fp.clone());
        layer_verdicts.push(mark);
        if let TlsFingerprintVerdict::KnownProxy { .. } = fp {
            if self.config.blocking_policy.enforce_known_proxy_fingerprint {
                if let Some(triple) = scenario.tcp_triple() {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::KnownProxyFingerprint,
                        seq_ack_note: "JA3/JA4 hit".to_owned(),
                    });
                    self.residual.record(triple);
                }
            }
        }

        // (d) USENIX'23 fully-encrypted heuristic.
        let fe = fe_evaluate(bytes, &mut self.rng);
        let mark = LayerVerdict::from(fe.clone());
        layer_verdicts.push(mark);
        if let FullyEncryptedVerdict::CandidateForBlock {
            block_sampled: true,
            ..
        } = fe
        {
            if self.config.blocking_policy.enforce_fully_encrypted_sampling {
                if let Some(triple) = scenario.tcp_triple() {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::FullyEncryptedSampling,
                        seq_ack_note: "USENIX'23 26.3% sampling hit".to_owned(),
                    });
                    self.residual.record(triple);
                }
            }
        }

        // (e) IEEE S&P 2025 regional / provincial firewall layer (Henan / Fujian / Port-443 surge).
        if scenario.regional_policy != RegionalPolicy::Disabled {
            let rv = self.regional_firewall.evaluate(
                scenario.regional_policy,
                bytes,
                scenario.server_port,
            );
            let r_derived = LayerVerdict::from(rv.clone());
            if matches!(
                rv,
                RegionalVerdict::BlockProvincialSni { .. }
                    | RegionalVerdict::BlockPort443Surge { .. }
            ) && self.config.blocking_policy.enforce_regional_firewall
            {
                egress_actions.push(EgressAction::TcpReset {
                    reason: TcpResetReason::RegionalFirewallReset,
                    seq_ack_note: r_derived.detail.clone(),
                });
                if let Some(triple) = scenario.tcp_triple() {
                    self.residual.record(triple);
                }
            }
            layer_verdicts.push(r_derived);
        }

        // (f) TLS certificate consistency check (when server cert metadata is supplied).
        if let Some(cert_meta) = &scenario.certificate_meta {
            if let Ok(parsed) = parse_client_hello(bytes) {
                if let Some(sni) = parsed.sni.as_deref() {
                    let cv = assess_certificate(sni, cert_meta);
                    layer_verdicts.push(LayerVerdict::from(cv));
                }
            }
        }

        // (g) Geedge / TSG Maat boolean CNF rule engine (USENIX'26).
        if let Some(rules) = &scenario.maat_rules {
            let mut ctx = MatchContext::new().set("payload", AttrValue::Bytes(bytes.to_vec()));
            if let Some(port) = scenario.server_port {
                ctx.insert("port", AttrValue::Number(i64::from(port)));
            }
            if let Some(ip) = scenario.server_ip {
                ctx.insert("dst_ip", AttrValue::Addr(ip));
            }
            if let Ok(parsed) = parse_client_hello(bytes) {
                if let Some(sni) = parsed.sni {
                    ctx.insert("sni", AttrValue::Text(sni));
                }
            }
            let hits = rules.matching_labels(&ctx);
            if hits.is_empty() {
                layer_verdicts.push(LayerVerdict::allow("maat_rules", "0 rules matched"));
            } else {
                let detail = format!("matched rules: {}", hits.join(", "));
                if self.config.blocking_policy.enforce_maat_rules {
                    egress_actions.push(EgressAction::TcpReset {
                        reason: TcpResetReason::MaatRuleMatch,
                        seq_ack_note: detail.clone(),
                    });
                    if let Some(triple) = scenario.tcp_triple() {
                        self.residual.record(triple);
                    }
                }
                layer_verdicts.push(LayerVerdict::block("maat_rules", detail));
            }
        }
    }

    fn handle_udp_datagram(
        &mut self,
        bytes: &[u8],
        scenario: &ScenarioInputs<'_>,
        layer_verdicts: &mut Vec<LayerVerdict>,
        egress_actions: &mut Vec<EgressAction>,
    ) {
        let triple = scenario.quic_triple();
        let verdict = self.quic_detector.inspect(bytes, triple.clone());
        let derived = LayerVerdict::from(verdict.clone());
        if let QuicInitialVerdict::BlockSni { .. } = verdict {
            if self.config.blocking_policy.enforce_sni_blocklist {
                egress_actions.push(EgressAction::UdpDrop {
                    reason: UdpDropReason::QuicSniBlocklist,
                });
                if let Some(triple) = triple {
                    if let Some(udp_triple) = scenario.residual_udp_tuple(&triple) {
                        self.residual.record(udp_triple);
                    }
                }
            }
        }
        layer_verdicts.push(derived);
    }
}

/// Inputs for a single scenario run.
pub struct ScenarioInputs<'a> {
    pub label: &'a str,
    pub flow_label: &'a str,
    pub flow_key: Option<FlowKey>,
    pub dns_query: Option<Vec<u8>>,
    pub events_c2s: Vec<ClientToServerEvent>,
    pub events_s2c: Vec<ServerToClientEvent>,
    pub length_series: Vec<LengthObservation>,
    pub probe_observations: Vec<ProbeObservation>,
    pub precheck_residual_tuple: Option<ResidualBlockTuple>,
    pub client_ip: Option<IpAddr>,
    pub server_ip: Option<IpAddr>,
    pub server_port: Option<u16>,
    /// Optional NDSS'25 cross-layer RTT measurements (transport + optional app RTTs).
    pub rtt_observations: Option<RttObservations>,
    /// Optional cross-flow connection topology events (multipath/fleet fan-out).
    pub cross_flow_events: Vec<ConnectionEvent>,
    /// Optional QUIC packet timing observations (constant-rate pacing check).
    pub quic_packets: Vec<QuicPacket>,
    /// Optional server certificate metadata for SNI/CA consistency checks.
    pub certificate_meta: Option<CertificateMetadata>,
    /// Optional Geedge/TSG Maat CNF ruleset evaluated against flow attributes.
    pub maat_rules: Option<RuleSet>,
    /// Optional regional/provincial firewall layer behind the national GFW.
    pub regional_policy: RegionalPolicy,
    /// Enable the pure-Rust 1D-CNN + GBDT deep-learning proxy classifier on
    /// `length_series` (default `true`).
    pub enable_dl_classifier: bool,
    /// Enable timing-based shaping checks (`ConstantRatePacing`, `AutocorrelatedTiming`).
    /// Default `true`; disable on synthetic length-only traces with placeholder timestamps.
    pub check_shaping_timing: bool,
}

impl<'a> Default for ScenarioInputs<'a> {
    fn default() -> Self {
        Self {
            label: "scenario",
            flow_label: "flow",
            flow_key: None,
            dns_query: None,
            events_c2s: Vec::new(),
            events_s2c: Vec::new(),
            length_series: Vec::new(),
            probe_observations: Vec::new(),
            precheck_residual_tuple: None,
            client_ip: None,
            server_ip: None,
            server_port: None,
            rtt_observations: None,
            cross_flow_events: Vec::new(),
            quic_packets: Vec::new(),
            certificate_meta: None,
            maat_rules: None,
            regional_policy: RegionalPolicy::Disabled,
            enable_dl_classifier: true,
            check_shaping_timing: true,
        }
    }
}

impl<'a> ScenarioInputs<'a> {
    pub fn tcp_triple(&self) -> Option<ResidualBlockTuple> {
        let (Some(c), Some(s), Some(p)) = (self.client_ip, self.server_ip, self.server_port) else {
            return None;
        };
        Some(ResidualBlockTuple::tcp(c, s, p))
    }

    pub fn quic_triple(&self) -> Option<QuicTriple> {
        let (Some(c), Some(s), Some(p)) = (self.client_ip, self.server_ip, self.server_port) else {
            return None;
        };
        Some(QuicTriple {
            client_ip: c,
            server_ip: s,
            server_port: p,
        })
    }

    pub fn residual_udp_tuple(&self, triple: &QuicTriple) -> Option<ResidualBlockTuple> {
        Some(ResidualBlockTuple::udp(
            triple.client_ip,
            triple.server_ip,
            triple.server_port,
        ))
    }
}

#[derive(Debug, Clone)]
pub struct FlowSummary {
    pub flow: FlowKey,
    pub mbr_stage: MbrStage,
    pub sni: Option<String>,
    pub ja3: Option<String>,
    pub ja4: Option<String>,
}
