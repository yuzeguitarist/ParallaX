//! Regional (provincial) firewall layer and surge port-blocking simulator.
//!
//! Models two major 2025 empirical discoveries documented by GFW Report and
//! academic collaborators:
//!
//! 1. **IEEE S&P 2025 — Wu et al., *"A Wall Behind a Wall: Emerging Regional
//!    Censorship in China"*:**
//!    Provincial middleboxes (empirically measured in Henan Province since
//!    August 2023 and documented in leaked Geedge deployments across Fujian
//!    data centers) layer *behind* the national GFW with independent, more
//!    volatile blocklists — including sweeping second-level / country-code TLD
//!    wildcards (e.g., `*.com.au`, `*.net.br`, `*.jp`) covering ~10× more
//!    domains than the national firewall. When Henan's middlebox blocks a TCP
//!    flow, it injects a fingerprintable **TCP RST+ACK carrying a fixed 10-byte
//!    payload** rather than an empty RST.
//! 2. **GFW Report (August 2025) — Unconditional Port-443 Surge Blocking:**
//!    Temporary border-wide or regional windows where TCP traffic targeting
//!    port 443 is unconditionally reset/dropped regardless of SNI, stressing
//!    fallback/port-agility resilience.

use super::super::data::sni_blocklist::SniBlocklist;
use super::sni_filter::parse_client_hello;

/// Fixed 10-byte TCP RST+ACK payload signature empirically measured from the
/// Henan provincial middlebox (Wu et al., IEEE S&P 2025).
pub const HENAN_RST_PAYLOAD_LEN: usize = 10;

/// Representative volatile provincial wildcard rules observed in the S&P 2025
/// Henan study (broad regional TLD / SLD over-blocking patterns).
pub const DEFAULT_HENAN_VOLATILE_RULES: &[&str] = &[
    "*.com.au",
    "*.net.br",
    "*.co.uk",
    "*.org.au",
    "*.edu.tw",
    "*.gov.tw",
    "*.shadowsocks.io",
    "*.v2fly.org",
];

/// Representative Fujian-style regional Geedge TSG rules (aggressive proxy SaaS
/// + unapproved foreign CDN edge wildcards).
pub const DEFAULT_FUJIAN_REGIONAL_RULES: &[&str] = &[
    "*.workers.dev",
    "*.pages.dev",
    "*.trycloudflare.com",
    "*.shadowsocks.io",
    "*.v2ray.com",
    "*.trojan-gfw.io",
];

/// Which regional censorship regime (if any) sits behind the national GFW.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegionalPolicy {
    /// National GFW only (default for backward-compatible scenarios).
    #[default]
    Disabled,
    /// Henan provincial middlebox (S&P 2025): volatile TLD rules + 10-byte RST+ACK.
    HenanProvincial,
    /// Fujian regional Geedge TSG node: aggressive CDN-tunneling wildcards.
    FujianRegional,
    /// August 2025 unconditional TCP port-443 surge block window.
    Port443SurgeBlock,
}

/// Verdict returned by [`RegionalFirewall`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegionalVerdict {
    /// Regional layer inactive for this scenario.
    Disabled,
    /// Flow cleared the provincial firewall.
    Allow {
        region: &'static str,
        sni: Option<String>,
    },
    /// Blocked by a provincial wildcard rule (with optional Henan 10-byte RST
    /// injection signature).
    BlockProvincialSni {
        region: &'static str,
        sni: String,
        matched_rule: String,
        rst_payload_len: usize,
    },
    /// Blocked unconditionally by a port-443 surge window (Aug 2025).
    BlockPort443Surge { port: u16 },
}

pub struct RegionalFirewall {
    henan_blocklist: SniBlocklist,
    fujian_blocklist: SniBlocklist,
}

impl Default for RegionalFirewall {
    fn default() -> Self {
        Self {
            henan_blocklist: SniBlocklist::from_patterns(
                DEFAULT_HENAN_VOLATILE_RULES.iter().copied(),
            ),
            fujian_blocklist: SniBlocklist::from_patterns(
                DEFAULT_FUJIAN_REGIONAL_RULES.iter().copied(),
            ),
        }
    }
}

impl RegionalFirewall {
    pub fn evaluate(
        &self,
        policy: RegionalPolicy,
        client_hello_bytes: &[u8],
        server_port: Option<u16>,
    ) -> RegionalVerdict {
        match policy {
            RegionalPolicy::Disabled => RegionalVerdict::Disabled,
            RegionalPolicy::Port443SurgeBlock => {
                if server_port == Some(443) {
                    RegionalVerdict::BlockPort443Surge { port: 443 }
                } else {
                    RegionalVerdict::Allow {
                        region: "port443-surge",
                        sni: parse_client_hello(client_hello_bytes)
                            .ok()
                            .and_then(|ch| ch.sni),
                    }
                }
            }
            RegionalPolicy::HenanProvincial => {
                let sni = parse_client_hello(client_hello_bytes)
                    .ok()
                    .and_then(|ch| ch.sni);
                if let Some(ref host) = sni {
                    if let Some(rule) = self.henan_blocklist.matched_rule(host) {
                        return RegionalVerdict::BlockProvincialSni {
                            region: "henan-provincial",
                            sni: host.clone(),
                            matched_rule: rule,
                            rst_payload_len: HENAN_RST_PAYLOAD_LEN,
                        };
                    }
                }
                RegionalVerdict::Allow {
                    region: "henan-provincial",
                    sni,
                }
            }
            RegionalPolicy::FujianRegional => {
                let sni = parse_client_hello(client_hello_bytes)
                    .ok()
                    .and_then(|ch| ch.sni);
                if let Some(ref host) = sni {
                    if let Some(rule) = self.fujian_blocklist.matched_rule(host) {
                        return RegionalVerdict::BlockProvincialSni {
                            region: "fujian-regional",
                            sni: host.clone(),
                            matched_rule: rule,
                            rst_payload_len: 0,
                        };
                    }
                }
                RegionalVerdict::Allow {
                    region: "fujian-regional",
                    sni,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfw_sim::fixtures::synthetic_tls13_client_hello;

    #[test]
    fn henan_blocks_volatile_tld_with_10_byte_rst_signature() {
        let fw = RegionalFirewall::default();
        let ch = synthetic_tls13_client_hello("shop.example.com.au", 1);
        match fw.evaluate(RegionalPolicy::HenanProvincial, &ch, Some(443)) {
            RegionalVerdict::BlockProvincialSni {
                region,
                matched_rule,
                rst_payload_len,
                ..
            } => {
                assert_eq!(region, "henan-provincial");
                assert_eq!(matched_rule, "*.com.au");
                assert_eq!(rst_payload_len, HENAN_RST_PAYLOAD_LEN);
            }
            other => panic!("expected Henan block, got {other:?}"),
        }
    }

    #[test]
    fn henan_allows_standard_cdn_sni() {
        let fw = RegionalFirewall::default();
        let ch = synthetic_tls13_client_hello("cloudflare.com", 2);
        assert!(matches!(
            fw.evaluate(RegionalPolicy::HenanProvincial, &ch, Some(443)),
            RegionalVerdict::Allow { .. }
        ));
    }

    #[test]
    fn fujian_blocks_workers_dev_tunnel_sni() {
        let fw = RegionalFirewall::default();
        let ch = synthetic_tls13_client_hello("proxy-node.workers.dev", 3);
        assert!(matches!(
            fw.evaluate(RegionalPolicy::FujianRegional, &ch, Some(443)),
            RegionalVerdict::BlockProvincialSni {
                region: "fujian-regional",
                ..
            }
        ));
    }

    #[test]
    fn port443_surge_blocks_443_but_allows_alt_port() {
        let fw = RegionalFirewall::default();
        let ch = synthetic_tls13_client_hello("cloudflare.com", 4);
        assert_eq!(
            fw.evaluate(RegionalPolicy::Port443SurgeBlock, &ch, Some(443)),
            RegionalVerdict::BlockPort443Surge { port: 443 }
        );
        assert!(matches!(
            fw.evaluate(RegionalPolicy::Port443SurgeBlock, &ch, Some(8443)),
            RegionalVerdict::Allow { .. }
        ));
    }
}
