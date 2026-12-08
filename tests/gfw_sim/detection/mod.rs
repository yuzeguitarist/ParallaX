//! Detection layers of the GFW simulator.
//!
//! Each module models a single censor layer described in the public GFW research
//! corpus and reproduced in the 2025 Geedge / MESA leak analyses:
//!
//! - [`sni_filter`]: TLS 1.3 SNI keyword filter + dual middlebox;
//!   gfw.report TLS 1.3 SNI study, 2019.
//! - [`dns_inject`]: DNS injection subsystem;
//!   Anonymous 2014, "Towards a Comprehensive Picture of GFW DNS".
//! - [`http_host`]: HTTP Host / CONNECT keyword filter;
//!   Weaver 2009 and ongoing GFW HTTP keyword measurements.
//! - [`fully_encrypted`]: USENIX'23 first-packet heuristic;
//!   Wu et al. USENIX Security 2023.
//! - [`tls_fingerprint`]: JA3 / JA4 rule matching;
//!   InterSecLab Geedge analysis 2025 and FoxIO JA4 spec.
//! - [`quic_initial`]: QUIC Initial decryption + SNI extraction + USENIX'25
//!   `sport > dport` / 60s dedup / overload pipeline + PETS'26 QUICstep;
//!   Zohaib et al. USENIX Security 2025, gfw.report 2024–2026, and RFC 9001.
//! - [`burst_statistics`]: chi-squared 3-gram + Mahalanobis bursts + CICFlow
//!   open-world one-class model; Xue et al. NDSS 2022.
//! - [`traffic_shaping`]: 20-feature statistical packet/record & traffic-shaping
//!   analyzer (length entropy, mod-64/pow2 padding quantization, constant-rate
//!   pacing, Ljung-Box autocorrelation, lockstep alternation, JSD to Safari 26).
//! - [`tls_in_tls`]: encapsulated TLS-in-TLS handshake detector;
//!   Xue et al. USENIX Security 2024.
//! - [`cross_layer_rtt`]: cross-layer transport vs application RTT discrepancy;
//!   Xue et al. NDSS 2025.
//! - [`dl_classifier`]: pure-Rust 1D-CNN sequence neural network + GBDT
//!   tabular ensemble with feature attribution, trained on Safari 26 fixtures
//!   and six proxy families.
//! - [`regional_firewall`]: Henan/Fujian provincial middleboxes (10-byte RST+ACK
//!   payload, volatile TLD wildcards) + Aug 2025 port-443 surge block;
//!   Wu et al. IEEE S&P 2025 & Ablove/Walker et al. USENIX Security 2026.
//! - [`cross_flow`]: cross-flow connection-topology correlation (one source ->
//!   many destinations near-simultaneously); guards multipath/fleet designs
//!   against fan-out tells the per-flow layers above are blind to.
//! - [`quic_timing`]: QUIC send-behavior plausibility (inter-packet pacing CV);
//!   guards future FEC / congestion-pacing changes against constant-rate tells.
//! - [`active_prober`]: active-probing infrastructure;
//!   Fifield 2015, Alice 2020, and Frolov 2020.
//! - [`tcp_dual_mb`]: dual middlebox MB-RA + MB-R state machine;
//!   Bock et al. CCS 2021, "Even Censors Have a Backup".

pub mod active_prober;
pub mod burst_statistics;
pub mod cross_flow;
pub mod cross_layer_rtt;
pub mod dl_classifier;
pub mod dns_inject;
pub mod fully_encrypted;
pub mod http_host;
pub mod maat_rules;
pub mod quic_initial;
pub mod quic_timing;
pub mod regional_firewall;
pub mod sni_filter;
pub mod tcp_dual_mb;
pub mod tls_certificate;
pub mod tls_fingerprint;
pub mod tls_in_tls;
pub mod traffic_shaping;
