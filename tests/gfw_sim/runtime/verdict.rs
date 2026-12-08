//! Verdict aggregation + scenario reports.

use std::time::Duration;

use crate::gfw_sim::detection::{
    active_prober::ProbeAggregate, burst_statistics::BurstVerdict, cross_flow::CrossFlowVerdict,
    cross_layer_rtt::CrossLayerRttVerdict, dl_classifier::DlProxyVerdict, dns_inject::DnsAction,
    fully_encrypted::FullyEncryptedVerdict, http_host::HttpHostVerdict,
    quic_initial::QuicInitialVerdict, quic_timing::QuicTimingVerdict,
    regional_firewall::RegionalVerdict, sni_filter::SniVerdict, tcp_dual_mb::DualMbDecision,
    tls_certificate::CertificateVerdict, tls_fingerprint::TlsFingerprintVerdict,
    tls_in_tls::TlsInTlsVerdict, traffic_shaping::TrafficShapingVerdict,
};
use crate::gfw_sim::injection::EgressAction;

#[derive(Debug, Clone, PartialEq)]
pub enum VerdictKind {
    Allow,
    Block,
    Suspicious,
    Inconclusive,
}

#[derive(Debug, Clone)]
pub struct LayerVerdict {
    pub layer: &'static str,
    pub kind: VerdictKind,
    pub detail: String,
}

impl LayerVerdict {
    pub fn allow(layer: &'static str, detail: impl Into<String>) -> Self {
        Self {
            layer,
            kind: VerdictKind::Allow,
            detail: detail.into(),
        }
    }
    pub fn block(layer: &'static str, detail: impl Into<String>) -> Self {
        Self {
            layer,
            kind: VerdictKind::Block,
            detail: detail.into(),
        }
    }
    pub fn suspicious(layer: &'static str, detail: impl Into<String>) -> Self {
        Self {
            layer,
            kind: VerdictKind::Suspicious,
            detail: detail.into(),
        }
    }
    pub fn inconclusive(layer: &'static str, detail: impl Into<String>) -> Self {
        Self {
            layer,
            kind: VerdictKind::Inconclusive,
            detail: detail.into(),
        }
    }
}

impl From<SniVerdict> for LayerVerdict {
    fn from(v: SniVerdict) -> Self {
        match v {
            SniVerdict::Allow { sni } => LayerVerdict::allow("sni_filter", format!("SNI={sni}")),
            SniVerdict::Block { sni, matched_rule } => LayerVerdict::block(
                "sni_filter",
                format!("SNI={sni} matched_rule={matched_rule}"),
            ),
            SniVerdict::BlockEncryptedClientHello { kind, ext_type } => LayerVerdict::block(
                "sni_filter",
                format!("{} extension type=0x{ext_type:04x}", kind.label()),
            ),
            SniVerdict::NoSni => LayerVerdict::suspicious("sni_filter", "no SNI extension"),
            SniVerdict::NotTls => LayerVerdict::inconclusive("sni_filter", "not a TLS record"),
        }
    }
}

impl From<DualMbDecision> for LayerVerdict {
    fn from(d: DualMbDecision) -> Self {
        match d {
            DualMbDecision::Allow => LayerVerdict::allow("tcp_dual_mb", "allow"),
            DualMbDecision::BlockSni { sni, matched_rule } => LayerVerdict::block(
                "tcp_dual_mb",
                format!("SNI={sni} matched_rule={matched_rule}"),
            ),
            DualMbDecision::BlockEncryptedClientHello { kind, ext_type } => LayerVerdict::block(
                "tcp_dual_mb",
                format!("{kind} extension type=0x{ext_type:04x}"),
            ),
            DualMbDecision::BlockFingerprint {
                fingerprint_summary,
            } => LayerVerdict::block("tcp_dual_mb", fingerprint_summary),
            DualMbDecision::BlockNoSni => LayerVerdict::block("tcp_dual_mb", "no SNI"),
            DualMbDecision::Suspicious { reason } => {
                LayerVerdict::suspicious("tcp_dual_mb", reason)
            }
        }
    }
}

impl From<HttpHostVerdict> for LayerVerdict {
    fn from(v: HttpHostVerdict) -> Self {
        match v {
            HttpHostVerdict::Allow { host } => {
                LayerVerdict::allow("http_host", format!("Host={host}"))
            }
            HttpHostVerdict::Block { host, matched_rule } => LayerVerdict::block(
                "http_host",
                format!("Host={host} matched_rule={matched_rule}"),
            ),
            HttpHostVerdict::NoHost => LayerVerdict::suspicious("http_host", "no Host header"),
            HttpHostVerdict::NotHttp => LayerVerdict::inconclusive("http_host", "not HTTP"),
        }
    }
}

impl From<FullyEncryptedVerdict> for LayerVerdict {
    fn from(v: FullyEncryptedVerdict) -> Self {
        match v {
            FullyEncryptedVerdict::Exempt { signals } => LayerVerdict::allow(
                "fully_encrypted",
                format!(
                    "exempt (density={:.2} printable={:.2} run={} proto={:?})",
                    signals.bit_density,
                    signals.printable_fraction,
                    signals.longest_printable_run,
                    signals.protocol_match,
                ),
            ),
            FullyEncryptedVerdict::CandidateForBlock {
                signals,
                block_sampled,
            } => {
                if block_sampled {
                    LayerVerdict::block(
                        "fully_encrypted",
                        format!(
                            "candidate, 26.3% sampling fired (density={:.2})",
                            signals.bit_density
                        ),
                    )
                } else {
                    LayerVerdict::suspicious(
                        "fully_encrypted",
                        format!(
                            "candidate, 26.3% sampling did not fire (density={:.2})",
                            signals.bit_density
                        ),
                    )
                }
            }
        }
    }
}

impl From<TlsFingerprintVerdict> for LayerVerdict {
    fn from(v: TlsFingerprintVerdict) -> Self {
        match v {
            TlsFingerprintVerdict::KnownBrowser { fingerprints } => LayerVerdict::allow(
                "tls_fingerprint",
                format!("JA3={} JA4={}", fingerprints.ja3, fingerprints.ja4),
            ),
            TlsFingerprintVerdict::KnownProxy { fingerprints } => LayerVerdict::block(
                "tls_fingerprint",
                format!(
                    "known proxy fingerprint JA3={} JA4={}",
                    fingerprints.ja3, fingerprints.ja4
                ),
            ),
            TlsFingerprintVerdict::Unknown { fingerprints } => LayerVerdict::suspicious(
                "tls_fingerprint",
                format!(
                    "unknown fingerprint JA3={} JA4={}",
                    fingerprints.ja3, fingerprints.ja4
                ),
            ),
            TlsFingerprintVerdict::NotTls => {
                LayerVerdict::inconclusive("tls_fingerprint", "not a TLS record")
            }
        }
    }
}

impl From<QuicInitialVerdict> for LayerVerdict {
    fn from(v: QuicInitialVerdict) -> Self {
        match v {
            QuicInitialVerdict::AllowSni { sni, .. } => {
                LayerVerdict::allow("quic_initial", format!("SNI={sni}"))
            }
            QuicInitialVerdict::BlockSni {
                sni, matched_rule, ..
            } => LayerVerdict::block(
                "quic_initial",
                format!("SNI={sni} matched_rule={matched_rule}"),
            ),
            QuicInitialVerdict::NoSni { .. } => {
                LayerVerdict::suspicious("quic_initial", "no SNI extension")
            }
            QuicInitialVerdict::Failed(reason) => {
                LayerVerdict::inconclusive("quic_initial", reason)
            }
        }
    }
}

impl From<BurstVerdict> for LayerVerdict {
    fn from(v: BurstVerdict) -> Self {
        match v {
            BurstVerdict::LooksClean { chi_squared } => LayerVerdict::allow(
                "burst_statistics",
                format!("chi^2={:.2} (below threshold)", chi_squared),
            ),
            BurstVerdict::AnomalousLengths { chi_squared } => LayerVerdict::suspicious(
                "burst_statistics",
                format!("chi^2={:.2} (anomalous)", chi_squared),
            ),
            BurstVerdict::LooksLikeProxy {
                chi_squared,
                mahalanobis,
            } => LayerVerdict::block(
                "burst_statistics",
                format!(
                    "chi^2={:.2} mahalanobis to {} = {:.2}",
                    chi_squared, mahalanobis.closest_label, mahalanobis.closest_distance
                ),
            ),
        }
    }
}

impl From<ProbeAggregate> for LayerVerdict {
    fn from(v: ProbeAggregate) -> Self {
        let detail = format!(
            "max={:.2} top2={:.2} per_probe={:?}",
            v.max_score, v.top_two_avg, v.per_probe
        );
        match v.verdict {
            crate::gfw_sim::detection::active_prober::ProbeAggregateVerdict::ConfirmedProxy => {
                LayerVerdict::block("active_prober", detail)
            }
            crate::gfw_sim::detection::active_prober::ProbeAggregateVerdict::Suspicious => {
                LayerVerdict::suspicious("active_prober", detail)
            }
            crate::gfw_sim::detection::active_prober::ProbeAggregateVerdict::Inconclusive => {
                LayerVerdict::inconclusive("active_prober", detail)
            }
        }
    }
}

impl From<DnsAction> for LayerVerdict {
    fn from(v: DnsAction) -> Self {
        match v {
            DnsAction::Allow => LayerVerdict::allow("dns_inject", "no keyword match"),
            DnsAction::InjectFakeResponse {
                matched_keyword,
                injector_trace,
                ..
            } => LayerVerdict::block(
                "dns_inject",
                format!(
                    "injected fake A-record for keyword={matched_keyword} via {} injectors",
                    injector_trace.len()
                ),
            ),
            DnsAction::Drop { matched_keyword } => LayerVerdict::block(
                "dns_inject",
                format!("dropped query (keyword={matched_keyword})"),
            ),
            DnsAction::NxDomain {
                matched_keyword, ..
            } => LayerVerdict::block(
                "dns_inject",
                format!("rewrote answer to NXDOMAIN (keyword={matched_keyword})"),
            ),
        }
    }
}

impl From<TrafficShapingVerdict> for LayerVerdict {
    fn from(v: TrafficShapingVerdict) -> Self {
        match v {
            TrafficShapingVerdict::InsufficientData { records } => LayerVerdict::inconclusive(
                "traffic_shaping",
                format!("only {records} records observed"),
            ),
            TrafficShapingVerdict::BrowserConsistent { profile } => LayerVerdict::allow(
                "traffic_shaping",
                format!(
                    "n={} H_c2s={:.2}b H_s2c={:.2}b modal={}({:.0}%) iat_cv={:.2} run_mean={:.2} jsd={:.3}",
                    profile.total_records,
                    profile.c2s_length_entropy_bits,
                    profile.s2c_length_entropy_bits,
                    profile.modal_len,
                    profile.modal_size_concentration * 100.0,
                    profile.iat_cv,
                    profile.direction_run_mean,
                    profile.min_jsd_to_safari,
                ),
            ),
            TrafficShapingVerdict::ShapingSuspicious { anomalies, profile } => {
                LayerVerdict::suspicious(
                    "traffic_shaping",
                    format!(
                        "anomalies={anomalies:?} (n={} jsd={:.3} iat_cv={:.2})",
                        profile.total_records, profile.min_jsd_to_safari, profile.iat_cv,
                    ),
                )
            }
            TrafficShapingVerdict::ShapingDetected { anomalies, profile } => LayerVerdict::block(
                "traffic_shaping",
                format!(
                    "anomalies={anomalies:?} (n={} modal={}({:.0}%) iat_cv={:.2} run_mean={:.2})",
                    profile.total_records,
                    profile.modal_len,
                    profile.modal_size_concentration * 100.0,
                    profile.iat_cv,
                    profile.direction_run_mean,
                ),
            ),
        }
    }
}

impl From<TlsInTlsVerdict> for LayerVerdict {
    fn from(v: TlsInTlsVerdict) -> Self {
        match v {
            TlsInTlsVerdict::InsufficientData { flights } => {
                LayerVerdict::inconclusive("tls_in_tls", format!("only {flights} directional flights"))
            }
            TlsInTlsVerdict::Clean {
                flights,
                best_similarity,
            } => LayerVerdict::allow(
                "tls_in_tls",
                format!("flights={flights} best_sim={best_similarity:.3}"),
            ),
            TlsInTlsVerdict::SuspiciousNestedHandshake {
                best_match,
                matches_found,
            } => LayerVerdict::suspicious(
                "tls_in_tls",
                format!(
                    "template={} sim={:.3} offset={} hits={} bytes={:?}",
                    best_match.template,
                    best_match.similarity,
                    best_match.flight_offset,
                    matches_found,
                    best_match.observed_bytes,
                ),
            ),
            TlsInTlsVerdict::EncapsulatedTlsDetected {
                best_match,
                matches_found,
            } => LayerVerdict::block(
                "tls_in_tls",
                format!(
                    "USENIX'24 nested TLS detected: template={} sim={:.3} offset={} hits={} bytes={:?}",
                    best_match.template,
                    best_match.similarity,
                    best_match.flight_offset,
                    matches_found,
                    best_match.observed_bytes,
                ),
            ),
        }
    }
}

impl From<CrossLayerRttVerdict> for LayerVerdict {
    fn from(v: CrossLayerRttVerdict) -> Self {
        match v {
            CrossLayerRttVerdict::InsufficientData {
                transport_samples,
                app_samples,
            } => LayerVerdict::inconclusive(
                "cross_layer_rtt",
                format!("insufficient RTT samples (transport={transport_samples}, app={app_samples})"),
            ),
            CrossLayerRttVerdict::DirectLike { metrics } => LayerVerdict::allow(
                "cross_layer_rtt",
                format!(
                    "T_rtt={:.1}ms A_rtt={:.1}ms delta={:.1}ms ratio={:.2}x",
                    metrics.transport_median_ms,
                    metrics.app_median_ms,
                    metrics.delta_ms,
                    metrics.rtt_ratio,
                ),
            ),
            CrossLayerRttVerdict::ElevatedDelta { metrics } => LayerVerdict::suspicious(
                "cross_layer_rtt",
                format!(
                    "T_rtt={:.1}ms A_rtt={:.1}ms delta={:.1}ms ratio={:.2}x spread={:.2}x",
                    metrics.transport_median_ms,
                    metrics.app_median_ms,
                    metrics.delta_ms,
                    metrics.rtt_ratio,
                    metrics.spread_amplification,
                ),
            ),
            CrossLayerRttVerdict::ProxyRttDiscrepancy { metrics } => LayerVerdict::block(
                "cross_layer_rtt",
                format!(
                    "NDSS'25 proxy RTT discrepancy: T_rtt={:.1}ms A_rtt={:.1}ms delta={:.1}ms ratio={:.2}x",
                    metrics.transport_median_ms,
                    metrics.app_median_ms,
                    metrics.delta_ms,
                    metrics.rtt_ratio,
                ),
            ),
        }
    }
}

impl From<DlProxyVerdict> for LayerVerdict {
    fn from(v: DlProxyVerdict) -> Self {
        match v {
            DlProxyVerdict::InsufficientData { records } => {
                LayerVerdict::inconclusive("dl_classifier", format!("only {records} records"))
            }
            DlProxyVerdict::BenignLike {
                cnn_prob,
                gbdt_prob,
                ensemble_prob,
                top_features,
            } => LayerVerdict::allow(
                "dl_classifier",
                format!(
                    "p_ens={ensemble_prob:.3} (1d_cnn={cnn_prob:.3}, gbdt={gbdt_prob:.3}) top={top_features:?}"
                ),
            ),
            DlProxyVerdict::SuspiciousProxy {
                cnn_prob,
                gbdt_prob,
                ensemble_prob,
                top_features,
            } => LayerVerdict::suspicious(
                "dl_classifier",
                format!(
                    "p_ens={ensemble_prob:.3} (1d_cnn={cnn_prob:.3}, gbdt={gbdt_prob:.3}) top={top_features:?}"
                ),
            ),
            DlProxyVerdict::DetectedProxy {
                cnn_prob,
                gbdt_prob,
                ensemble_prob,
                top_features,
            } => LayerVerdict::block(
                "dl_classifier",
                format!(
                    "p_ens={ensemble_prob:.3} (1d_cnn={cnn_prob:.3}, gbdt={gbdt_prob:.3}) top={top_features:?}"
                ),
            ),
        }
    }
}

impl From<RegionalVerdict> for LayerVerdict {
    fn from(v: RegionalVerdict) -> Self {
        match v {
            RegionalVerdict::Disabled => LayerVerdict::inconclusive("regional_firewall", "disabled"),
            RegionalVerdict::Allow { region, sni } => LayerVerdict::allow(
                "regional_firewall",
                format!("region={region} SNI={}", sni.as_deref().unwrap_or("<none>")),
            ),
            RegionalVerdict::BlockProvincialSni {
                region,
                sni,
                matched_rule,
                rst_payload_len,
            } => LayerVerdict::block(
                "regional_firewall",
                format!(
                    "S&P'25 region={region} SNI={sni} rule={matched_rule} rst_payload={rst_payload_len}B"
                ),
            ),
            RegionalVerdict::BlockPort443Surge { port } => LayerVerdict::block(
                "regional_firewall",
                format!("Aug'25 unconditional port-{port} surge block"),
            ),
        }
    }
}

impl From<CrossFlowVerdict> for LayerVerdict {
    fn from(v: CrossFlowVerdict) -> Self {
        match v {
            CrossFlowVerdict::BrowserLike => {
                LayerVerdict::allow("cross_flow", "browser-like topology")
            }
            CrossFlowVerdict::CoordinatedFanOut {
                distinct_groups,
                span,
            } => LayerVerdict::block(
                "cross_flow",
                format!("coordinated fan-out: {distinct_groups} distinct networks in {span:?}"),
            ),
        }
    }
}

impl From<QuicTimingVerdict> for LayerVerdict {
    fn from(v: QuicTimingVerdict) -> Self {
        match v {
            QuicTimingVerdict::H3Like => {
                LayerVerdict::allow("quic_timing", "bursty H3-like pacing")
            }
            QuicTimingVerdict::OverlyRegular { inter_arrival_cv } => LayerVerdict::block(
                "quic_timing",
                format!("constant-rate pacing CV={inter_arrival_cv:.3}"),
            ),
        }
    }
}

impl From<CertificateVerdict> for LayerVerdict {
    fn from(v: CertificateVerdict) -> Self {
        match v {
            CertificateVerdict::Consistent => LayerVerdict::allow(
                "tls_certificate",
                "certificate matches SNI and CA heuristics",
            ),
            CertificateVerdict::Suspicious { tells } => {
                LayerVerdict::suspicious("tls_certificate", format!("tells={tells:?}"))
            }
        }
    }
}

/// Aggregate report for one red-team scenario.
#[derive(Debug, Clone)]
pub struct ScenarioReport {
    pub scenario: String,
    pub flow_label: String,
    pub layer_verdicts: Vec<LayerVerdict>,
    pub egress_actions: Vec<EgressAction>,
    pub duration: Duration,
}

impl ScenarioReport {
    pub fn final_verdict(&self) -> VerdictKind {
        if self
            .layer_verdicts
            .iter()
            .any(|v| v.kind == VerdictKind::Block)
        {
            VerdictKind::Block
        } else if self
            .layer_verdicts
            .iter()
            .any(|v| v.kind == VerdictKind::Suspicious)
        {
            VerdictKind::Suspicious
        } else if self
            .layer_verdicts
            .iter()
            .any(|v| v.kind == VerdictKind::Allow)
        {
            VerdictKind::Allow
        } else {
            VerdictKind::Inconclusive
        }
    }

    /// Generate a human-readable summary suitable for printing in test output.
    pub fn pretty(&self) -> String {
        let mut s = String::new();
        use std::fmt::Write as _;
        let _ = writeln!(
            s,
            "============== {} ({}) ==============",
            self.scenario, self.flow_label
        );
        let _ = writeln!(s, "elapsed:  {:?}", self.duration);
        let _ = writeln!(s, "verdict:  {:?}", self.final_verdict());
        let _ = writeln!(s, "layers:");
        for v in &self.layer_verdicts {
            let _ = writeln!(s, "  - [{}] {:?} :: {}", v.layer, v.kind, v.detail);
        }
        if !self.egress_actions.is_empty() {
            let _ = writeln!(s, "egress actions:");
            for a in &self.egress_actions {
                let _ = writeln!(s, "  - {:?}", a);
            }
        }
        s
    }
}
