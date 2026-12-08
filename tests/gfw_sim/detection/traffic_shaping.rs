//! Traffic shaping & packet-feature statistical detector.
//!
//! Performs comprehensive, payload-blind flow-level traffic analysis across an
//! entire captured bidirectional TLS record stream — inspecting the exact
//! packet/record statistics modern censors and traffic-analysis papers use to
//! identify both *unshaped proxies* and *naive traffic-shaping defenses*
//! (constant-size padding, block/power-of-two quantization, constant-rate dummy
//! cover traffic, periodic/autocorrelated timers, and 1:1 lockstep ACK relays).
//!
//! ### Feature groups extracted into [`FlowTrafficProfile`] (20 numeric features)
//! 1. **Volume & asymmetry:** C2S/S2C record counts, total bytes, down/up byte
//!    ratio, down/up record ratio.
//! 2. **Record-length distribution & entropy:** C2S/S2C mean, std, median, p90,
//!    Shannon entropy of record lengths (bits), modal-size concentration, and
//!    full-TLS-record (`16401 B`) fraction.
//! 3. **Padding-quantization artifacts:** fraction of non-full records aligned
//!    to `mod 64` or exact powers of two — a tell of naive block/pow2 padding.
//! 4. **Timing & pacing regularity:** C2S/S2C inter-arrival time (IAT) mean,
//!    std, coefficient of variation (CV = std/mean), constant-cadence fraction
//!    (IATs clustered within ±10% of median), and lag-5 Ljung-Box serial
//!    autocorrelation Q-statistic.
//! 5. **Directionality & Markov structure:** direction-run mean, max, fraction
//!    of length-1 runs (1:1 lockstep tell), and 2×2 Markov transition rates
//!    `P(C2S->C2S)` and `P(S2C->S2C)`.
//! 6. **Browser distribution distance:** minimum Jensen-Shannon Divergence (JSD)
//!    against empirical Safari 26 reference length histograms (both interactive
//!    and bulk-transfer regimes).

use std::collections::HashMap;

use super::burst_statistics::{bucket_length, LengthObservation, LENGTH_BUCKETS};

/// Minimum number of records before running full shaping statistics.
pub const MIN_SHAPING_RECORDS: usize = 12;

/// ParallaX / Safari TLS 1.3 full application-data record length (16384 + 17).
pub const FULL_TLS_RECORD_LEN: usize = 16401;

/// Empirical 10-bucket length distributions for real Safari 26 traffic
/// (calibrated from `tests/fixtures/safari26_tcp_records.tsv` and
/// `tests/fixtures/safari26_tcp_bigpost_records.tsv`, plus standard web-browse
/// HTTPS/2 mix). Taking the minimum JSD across legitimate browser regimes avoids
/// falsely flagging bulk downloads against an interactive-only baseline.
const SAFARI_INTERACTIVE_HIST: [f64; LENGTH_BUCKETS] =
    [0.10, 0.28, 0.16, 0.10, 0.08, 0.08, 0.10, 0.04, 0.03, 0.03];
const SAFARI_BULK_HIST: [f64; LENGTH_BUCKETS] =
    [0.04, 0.08, 0.04, 0.02, 0.02, 0.02, 0.04, 0.02, 0.04, 0.68];
const SAFARI_MIXED_WEB_HIST: [f64; LENGTH_BUCKETS] =
    [0.06, 0.14, 0.10, 0.08, 0.09, 0.11, 0.16, 0.08, 0.08, 0.10];

/// Feature names matching [`FlowTrafficProfile::to_feature_vec`] order (used
/// for feature-importance attribution in [`super::dl_classifier`]).
pub const TRAFFIC_FEATURE_NAMES: [&str; 20] = [
    "c2s_len_mean",
    "c2s_len_std",
    "s2c_len_mean",
    "s2c_len_std",
    "down_up_byte_ratio",
    "down_up_record_ratio",
    "c2s_length_entropy_bits",
    "s2c_length_entropy_bits",
    "modal_size_concentration",
    "full_16401_fraction",
    "mod64_quantization_frac",
    "pow2_quantization_frac",
    "iat_mean_ms",
    "iat_cv",
    "constant_cadence_frac",
    "iat_ljung_box_q",
    "direction_run_mean",
    "direction_run_len1_frac",
    "markov_same_dir_prob",
    "min_jsd_to_safari",
];

/// Complete statistical packet/record profile of one captured flow.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowTrafficProfile {
    pub total_records: usize,
    pub c2s_records: usize,
    pub s2c_records: usize,
    pub c2s_bytes: u64,
    pub s2c_bytes: u64,
    pub c2s_len_mean: f64,
    pub c2s_len_std: f64,
    pub s2c_len_mean: f64,
    pub s2c_len_std: f64,
    pub down_up_byte_ratio: f64,
    pub down_up_record_ratio: f64,
    pub c2s_length_entropy_bits: f64,
    pub s2c_length_entropy_bits: f64,
    pub modal_len: usize,
    pub modal_size_concentration: f64,
    pub full_16401_fraction: f64,
    pub mod64_quantization_frac: f64,
    pub pow2_quantization_frac: f64,
    pub iat_mean_ms: f64,
    pub iat_std_ms: f64,
    pub iat_cv: f64,
    pub constant_cadence_frac: f64,
    pub iat_ljung_box_q: f64,
    pub direction_run_mean: f64,
    pub direction_run_max: usize,
    pub direction_run_len1_frac: f64,
    pub markov_c2s_stay: f64,
    pub markov_s2c_stay: f64,
    pub markov_same_dir_prob: f64,
    pub min_jsd_to_safari: f64,
}

impl FlowTrafficProfile {
    /// Fixed-width 20-dimensional numeric feature vector aligned with
    /// [`TRAFFIC_FEATURE_NAMES`]. All values are finite.
    pub fn to_feature_vec(&self) -> [f64; 20] {
        [
            self.c2s_len_mean,
            self.c2s_len_std,
            self.s2c_len_mean,
            self.s2c_len_std,
            self.down_up_byte_ratio.min(100.0),
            self.down_up_record_ratio.min(100.0),
            self.c2s_length_entropy_bits,
            self.s2c_length_entropy_bits,
            self.modal_size_concentration,
            self.full_16401_fraction,
            self.mod64_quantization_frac,
            self.pow2_quantization_frac,
            self.iat_mean_ms.min(10_000.0),
            self.iat_cv.min(20.0),
            self.constant_cadence_frac,
            self.iat_ljung_box_q.min(500.0),
            self.direction_run_mean.min(100.0),
            self.direction_run_len1_frac,
            self.markov_same_dir_prob,
            self.min_jsd_to_safari,
        ]
    }
}

/// Specific traffic-shaping or packet-structure tell detected on a flow.
#[derive(Debug, Clone, PartialEq)]
pub enum ShapingAnomaly {
    /// Non-full records collapse onto a single fixed length (classic naive
    /// constant-size padding shaper, e.g., every packet padded to 512/1024 B).
    ConstantPacketSize {
        modal_len: usize,
        concentration: f64,
    },
    /// Non-full record lengths show unnatural alignment to `mod 64` or powers
    /// of two (naive block-aligned or pow2 traffic shaping).
    BlockOrPow2Quantization { mod64_frac: f64, pow2_frac: f64 },
    /// Inter-arrival times are overly uniform / fixed-period (naive constant-rate
    /// cover traffic or fixed-cadence pacing timer).
    ConstantRatePacing {
        iat_cv: f64,
        constant_cadence_frac: f64,
    },
    /// Strong serial autocorrelation in inter-arrival times (synthetic AR/periodic
    /// traffic scheduler).
    AutocorrelatedTiming { ljung_box_q: f64 },
    /// Direction flips on nearly every record (1:1 lockstep ACK proxy pathology).
    LockstepDirectionAlternation { len1_run_frac: f64, mean_run: f64 },
    /// Record-length histogram diverges strongly from every reference Safari 26
    /// browser regime (interactive, mixed web, and bulk transfer).
    BrowserHistogramDivergence { min_jsd: f64 },
}

#[derive(Debug, Clone, PartialEq)]
pub enum TrafficShapingVerdict {
    InsufficientData {
        records: usize,
    },
    BrowserConsistent {
        profile: FlowTrafficProfile,
    },
    ShapingSuspicious {
        anomalies: Vec<ShapingAnomaly>,
        profile: FlowTrafficProfile,
    },
    ShapingDetected {
        anomalies: Vec<ShapingAnomaly>,
        profile: FlowTrafficProfile,
    },
}

/// Extract the full 20-feature [`FlowTrafficProfile`] from a record sequence.
pub fn extract_traffic_profile(records: &[LengthObservation]) -> FlowTrafficProfile {
    let total_records = records.len();
    let mut c2s_lens = Vec::new();
    let mut s2c_lens = Vec::new();
    let mut all_lens = Vec::with_capacity(total_records);
    let mut c2s_bytes = 0u64;
    let mut s2c_bytes = 0u64;

    for r in records {
        all_lens.push(r.length);
        if r.client_to_server {
            c2s_lens.push(r.length);
            c2s_bytes = c2s_bytes.saturating_add(r.length as u64);
        } else {
            s2c_lens.push(r.length);
            s2c_bytes = s2c_bytes.saturating_add(r.length as u64);
        }
    }

    let (c2s_len_mean, c2s_len_std) = mean_std_usize(&c2s_lens);
    let (s2c_len_mean, s2c_len_std) = mean_std_usize(&s2c_lens);
    let down_up_byte_ratio = if c2s_bytes > 0 {
        s2c_bytes as f64 / c2s_bytes as f64
    } else {
        0.0
    };
    let down_up_record_ratio = if !c2s_lens.is_empty() {
        s2c_lens.len() as f64 / c2s_lens.len() as f64
    } else {
        0.0
    };

    let c2s_length_entropy_bits = shannon_entropy_usize(&c2s_lens);
    let s2c_length_entropy_bits = shannon_entropy_usize(&s2c_lens);

    let (modal_len, modal_count) = modal_value(&all_lens);
    let modal_size_concentration = if total_records > 0 {
        modal_count as f64 / total_records as f64
    } else {
        0.0
    };
    let full_16401_count = all_lens
        .iter()
        .filter(|&&l| l == FULL_TLS_RECORD_LEN || l == FULL_TLS_RECORD_LEN - 16)
        .count();
    let full_16401_fraction = if total_records > 0 {
        full_16401_count as f64 / total_records as f64
    } else {
        0.0
    };

    // Quantization checks operate on non-full records (legitimate bulk TLS 1.3
    // records are naturally fixed at 16401 B).
    let non_full: Vec<usize> = all_lens
        .iter()
        .copied()
        .filter(|&l| l < 16000 && l > 0)
        .collect();
    let mod64_quantization_frac = if non_full.len() >= 8 {
        non_full.iter().filter(|&&l| l % 64 == 0).count() as f64 / non_full.len() as f64
    } else {
        0.0
    };
    let pow2_quantization_frac = if non_full.len() >= 8 {
        non_full
            .iter()
            .filter(|&&l| l >= 32 && l.is_power_of_two())
            .count() as f64
            / non_full.len() as f64
    } else {
        0.0
    };

    // Inter-arrival times (ms) across the whole stream (only positive gaps so
    // coalesced records read in one syscall don't masquerade as constant-rate).
    let raw_iats_ms: Vec<f64> = records
        .windows(2)
        .map(|w| w[1].at.saturating_duration_since(w[0].at).as_secs_f64() * 1000.0)
        .collect();
    let nonzero_iats: Vec<f64> = raw_iats_ms
        .iter()
        .copied()
        .filter(|&dt| dt > 0.05)
        .collect();
    let (iat_mean_ms, iat_std_ms) = mean_std_f64(&nonzero_iats);
    let iat_cv = if iat_mean_ms > 1e-6 {
        iat_std_ms / iat_mean_ms
    } else {
        0.0
    };
    let constant_cadence_frac = if nonzero_iats.len() >= 6 {
        let med = median_f64(&nonzero_iats);
        if med > 0.5 {
            let tol = (med * 0.10).max(0.25);
            nonzero_iats
                .iter()
                .filter(|&&dt| (dt - med).abs() <= tol)
                .count() as f64
                / nonzero_iats.len() as f64
        } else {
            0.0
        }
    } else {
        0.0
    };
    let iat_ljung_box_q = ljung_box_q(&nonzero_iats, 5);

    // Direction runs + 2x2 Markov transition matrix.
    let runs = direction_runs(records);
    let direction_run_mean = if runs.is_empty() {
        0.0
    } else {
        runs.iter().sum::<usize>() as f64 / runs.len() as f64
    };
    let direction_run_max = runs.iter().copied().max().unwrap_or(0);
    let direction_run_len1_frac = if runs.is_empty() {
        0.0
    } else {
        runs.iter().filter(|&&r| r == 1).count() as f64 / runs.len() as f64
    };

    let (mut cc, mut cs, mut sc, mut ss) = (0usize, 0usize, 0usize, 0usize);
    for w in records.windows(2) {
        match (w[0].client_to_server, w[1].client_to_server) {
            (true, true) => cc += 1,
            (true, false) => cs += 1,
            (false, true) => sc += 1,
            (false, false) => ss += 1,
        }
    }
    let markov_c2s_stay = if cc + cs > 0 {
        cc as f64 / (cc + cs) as f64
    } else {
        0.0
    };
    let markov_s2c_stay = if sc + ss > 0 {
        ss as f64 / (sc + ss) as f64
    } else {
        0.0
    };
    let total_trans = cc + cs + sc + ss;
    let markov_same_dir_prob = if total_trans > 0 {
        (cc + ss) as f64 / total_trans as f64
    } else {
        0.0
    };

    // Histogram JSD against real Safari 26 regimes.
    let mut hist = [0.0_f64; LENGTH_BUCKETS];
    if total_records > 0 {
        for &l in &all_lens {
            hist[bucket_length(l)] += 1.0;
        }
        for bin in &mut hist {
            *bin /= total_records as f64;
        }
    }
    let min_jsd_to_safari = [
        jensen_shannon_divergence(&hist, &SAFARI_INTERACTIVE_HIST),
        jensen_shannon_divergence(&hist, &SAFARI_BULK_HIST),
        jensen_shannon_divergence(&hist, &SAFARI_MIXED_WEB_HIST),
    ]
    .into_iter()
    .fold(f64::INFINITY, f64::min);

    FlowTrafficProfile {
        total_records,
        c2s_records: c2s_lens.len(),
        s2c_records: s2c_lens.len(),
        c2s_bytes,
        s2c_bytes,
        c2s_len_mean,
        c2s_len_std,
        s2c_len_mean,
        s2c_len_std,
        down_up_byte_ratio,
        down_up_record_ratio,
        c2s_length_entropy_bits,
        s2c_length_entropy_bits,
        modal_len,
        modal_size_concentration,
        full_16401_fraction,
        mod64_quantization_frac,
        pow2_quantization_frac,
        iat_mean_ms,
        iat_std_ms,
        iat_cv,
        constant_cadence_frac,
        iat_ljung_box_q,
        direction_run_mean,
        direction_run_max,
        direction_run_len1_frac,
        markov_c2s_stay,
        markov_s2c_stay,
        markov_same_dir_prob,
        min_jsd_to_safari,
    }
}

/// Detector that flags artificial traffic-shaping signatures and proxy packet
/// statistics on a captured flow.
#[derive(Debug, Clone)]
pub struct TrafficShapingDetector {
    /// Concentration on a single non-full record size above which we flag
    /// `ConstantPacketSize`.
    pub max_non_full_modal_concentration: f64,
    /// Minimum fraction of non-full records divisible by 64 to flag quantization.
    pub mod64_quantization_threshold: f64,
    /// Minimum fraction of non-full records that are powers of two.
    pub pow2_quantization_threshold: f64,
    /// IAT coefficient of variation below which (paired with high constant cadence)
    /// we flag constant-rate cover traffic / fixed timer pacing.
    pub min_iat_cv: f64,
    pub constant_cadence_threshold: f64,
    /// Ljung-Box lag-5 Q threshold (df=5: p<0.001 at Q≈20.5; use conservative 35.0
    /// so bursty real traffic with moderate clustering never false-fires).
    pub ljung_box_q_threshold: f64,
    /// Lockstep 1:1 alternation threshold (both high len-1 run fraction and low
    /// mean direction run on a bidirectional stream).
    pub lockstep_len1_threshold: f64,
    /// Minimum JSD to all Safari regimes above which we emit a divergence tell.
    pub jsd_divergence_threshold: f64,
    /// If true, evaluate timing-based anomalies (`ConstantRatePacing` and
    /// `AutocorrelatedTiming`). Disable on synthetic length-only traces whose
    /// timestamps are placeholder constants.
    pub check_timing: bool,
}

impl Default for TrafficShapingDetector {
    fn default() -> Self {
        Self {
            max_non_full_modal_concentration: 0.78,
            mod64_quantization_threshold: 0.72,
            pow2_quantization_threshold: 0.55,
            min_iat_cv: 0.16,
            constant_cadence_threshold: 0.75,
            ljung_box_q_threshold: 45.0,
            lockstep_len1_threshold: 0.90,
            jsd_divergence_threshold: 0.42,
            check_timing: true,
        }
    }
}

impl TrafficShapingDetector {
    pub fn evaluate(&self, records: &[LengthObservation]) -> TrafficShapingVerdict {
        if records.len() < MIN_SHAPING_RECORDS {
            return TrafficShapingVerdict::InsufficientData {
                records: records.len(),
            };
        }

        let profile = extract_traffic_profile(records);
        let mut anomalies = Vec::new();
        let mut high_severity_count = 0usize;

        // 1. Constant non-full packet/record size (naive fixed-size shaper).
        let is_legit_full_tls = profile.modal_len >= 16000;
        if !is_legit_full_tls
            && profile.modal_size_concentration >= self.max_non_full_modal_concentration
        {
            anomalies.push(ShapingAnomaly::ConstantPacketSize {
                modal_len: profile.modal_len,
                concentration: profile.modal_size_concentration,
            });
            high_severity_count += 1;
        }

        // 2. Block (mod-64) or power-of-two padding quantization.
        if profile.mod64_quantization_frac >= self.mod64_quantization_threshold
            || profile.pow2_quantization_frac >= self.pow2_quantization_threshold
        {
            anomalies.push(ShapingAnomaly::BlockOrPow2Quantization {
                mod64_frac: profile.mod64_quantization_frac,
                pow2_frac: profile.pow2_quantization_frac,
            });
            high_severity_count += 1;
        }

        // 3. Constant-rate pacing / fixed-cadence cover traffic.
        // Guard: require nonzero IAT mean >= 2ms so loopback sub-ms burst reads
        // aren't misread as an intentional constant-rate shaper.
        if self.check_timing
            && profile.iat_mean_ms >= 2.0
            && profile.iat_cv < self.min_iat_cv
            && profile.constant_cadence_frac >= self.constant_cadence_threshold
        {
            anomalies.push(ShapingAnomaly::ConstantRatePacing {
                iat_cv: profile.iat_cv,
                constant_cadence_frac: profile.constant_cadence_frac,
            });
            high_severity_count += 1;
        }

        // 4. Autocorrelated synthetic timing (AR(1) / periodic timer).
        if self.check_timing
            && profile.iat_mean_ms >= 2.0
            && profile.iat_ljung_box_q >= self.ljung_box_q_threshold
        {
            anomalies.push(ShapingAnomaly::AutocorrelatedTiming {
                ljung_box_q: profile.iat_ljung_box_q,
            });
        }

        // 5. Lockstep 1:1 direction alternation (both directions present and
        // nearly every run has length 1).
        if profile.c2s_records >= 6
            && profile.s2c_records >= 6
            && profile.direction_run_len1_frac >= self.lockstep_len1_threshold
            && profile.direction_run_mean <= 1.12
        {
            anomalies.push(ShapingAnomaly::LockstepDirectionAlternation {
                len1_run_frac: profile.direction_run_len1_frac,
                mean_run: profile.direction_run_mean,
            });
            high_severity_count += 1;
        }

        // 6. Strong histogram divergence from all Safari 26 reference regimes.
        if profile.min_jsd_to_safari >= self.jsd_divergence_threshold {
            anomalies.push(ShapingAnomaly::BrowserHistogramDivergence {
                min_jsd: profile.min_jsd_to_safari,
            });
        }

        if high_severity_count >= 1 && (anomalies.len() >= 2 || high_severity_count >= 2)
            || anomalies.iter().any(|a| {
                matches!(
                    a,
                    ShapingAnomaly::ConstantPacketSize { concentration, .. } if *concentration >= 0.88
                ) || matches!(
                    a,
                    ShapingAnomaly::ConstantRatePacing { iat_cv, constant_cadence_frac }
                        if *iat_cv < 0.08 && *constant_cadence_frac >= 0.85
                ) || matches!(
                    a,
                    ShapingAnomaly::LockstepDirectionAlternation { len1_run_frac, .. }
                        if *len1_run_frac >= 0.95
                )
            })
        {
            TrafficShapingVerdict::ShapingDetected { anomalies, profile }
        } else if !anomalies.is_empty() {
            TrafficShapingVerdict::ShapingSuspicious { anomalies, profile }
        } else {
            TrafficShapingVerdict::BrowserConsistent { profile }
        }
    }
}

fn mean_std_usize(xs: &[usize]) -> (f64, f64) {
    if xs.is_empty() {
        return (0.0, 0.0);
    }
    let n = xs.len() as f64;
    let mean = xs.iter().map(|&v| v as f64).sum::<f64>() / n;
    let var = xs.iter().map(|&v| (v as f64 - mean).powi(2)).sum::<f64>() / n;
    (mean, var.sqrt())
}

fn mean_std_f64(xs: &[f64]) -> (f64, f64) {
    if xs.is_empty() {
        return (0.0, 0.0);
    }
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|&v| (v - mean).powi(2)).sum::<f64>() / n;
    (mean, var.sqrt())
}

fn median_f64(xs: &[f64]) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    let mut s = xs.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = s.len() / 2;
    if s.len() % 2 == 1 {
        s[mid]
    } else {
        (s[mid - 1] + s[mid]) / 2.0
    }
}

fn shannon_entropy_usize(xs: &[usize]) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<usize, usize> = HashMap::new();
    for &x in xs {
        *counts.entry(x).or_default() += 1;
    }
    let n = xs.len() as f64;
    let mut h = 0.0;
    for c in counts.values() {
        let p = *c as f64 / n;
        h -= p * p.log2();
    }
    h
}

fn modal_value(xs: &[usize]) -> (usize, usize) {
    let mut counts: HashMap<usize, usize> = HashMap::new();
    for &x in xs {
        *counts.entry(x).or_default() += 1;
    }
    counts.into_iter().max_by_key(|&(_, c)| c).unwrap_or((0, 0))
}

fn direction_runs(records: &[LengthObservation]) -> Vec<usize> {
    let mut runs = Vec::new();
    let mut cur: Option<bool> = None;
    let mut len = 0usize;
    for r in records {
        match cur {
            Some(dir) if dir == r.client_to_server => len += 1,
            _ => {
                if len > 0 {
                    runs.push(len);
                }
                cur = Some(r.client_to_server);
                len = 1;
            }
        }
    }
    if len > 0 {
        runs.push(len);
    }
    runs
}

/// Lag-`h` Ljung-Box portmanteau Q-statistic (returns 0.0 if too few samples or
/// zero variance).
pub fn ljung_box_q(xs: &[f64], max_lag: usize) -> f64 {
    let n = xs.len();
    if n < 10 || max_lag == 0 {
        return 0.0;
    }
    let h = max_lag.min(n - 2);
    let mean = xs.iter().sum::<f64>() / n as f64;
    let denom: f64 = xs.iter().map(|&v| (v - mean).powi(2)).sum();
    if denom <= 1e-12 || !denom.is_finite() {
        return 0.0;
    }
    let mut q = 0.0;
    for lag in 1..=h {
        let mut num = 0.0;
        for t in lag..n {
            num += (xs[t] - mean) * (xs[t - lag] - mean);
        }
        let rk = num / denom;
        q += (rk * rk) / (n - lag) as f64;
    }
    q * (n * (n + 2)) as f64
}

/// Jensen-Shannon Divergence in bits (`0.0..=1.0`, base-2 log) between two
/// probability distributions.
pub fn jensen_shannon_divergence(p: &[f64], q: &[f64]) -> f64 {
    let mut jsd = 0.0;
    for (&pi, &qi) in p.iter().zip(q.iter()) {
        let m = 0.5 * (pi + qi);
        if m <= 0.0 {
            continue;
        }
        if pi > 0.0 {
            jsd += 0.5 * pi * (pi / m).log2();
        }
        if qi > 0.0 {
            jsd += 0.5 * qi * (qi / m).log2();
        }
    }
    jsd.clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    fn mk_flow(spec: &[(usize, bool, u64)]) -> Vec<LengthObservation> {
        let base = Instant::now();
        spec.iter()
            .map(|&(length, client_to_server, ms)| LengthObservation {
                length,
                at: base + Duration::from_millis(ms),
                client_to_server,
            })
            .collect()
    }

    #[test]
    fn detects_constant_size_padded_shaper() {
        // Naive shaper pads every record to exactly 1024 B (also pow2 + mod64).
        let mut spec = Vec::new();
        let mut t = 0u64;
        for i in 0..24 {
            t += if i % 3 == 0 { 15 } else { 3 };
            spec.push((1024, i % 4 == 0, t));
        }
        let flow = mk_flow(&spec);
        let verdict = TrafficShapingDetector::default().evaluate(&flow);
        match verdict {
            TrafficShapingVerdict::ShapingDetected { anomalies, .. } => {
                assert!(anomalies
                    .iter()
                    .any(|a| matches!(a, ShapingAnomaly::ConstantPacketSize { .. })));
                assert!(anomalies
                    .iter()
                    .any(|a| matches!(a, ShapingAnomaly::BlockOrPow2Quantization { .. })));
            }
            other => panic!("expected ShapingDetected on constant-1024B shaper, got {other:?}"),
        }
    }

    #[test]
    fn detects_constant_rate_cover_traffic_shaper() {
        // Every packet emitted on an exact 25ms metronome.
        let lens = [183, 412, 917, 1340, 291, 678, 1205, 511];
        let spec: Vec<_> = (0..24)
            .map(|i| (lens[i % lens.len()], i % 3 == 0, i as u64 * 25))
            .collect();
        let flow = mk_flow(&spec);
        let verdict = TrafficShapingDetector::default().evaluate(&flow);
        match verdict {
            TrafficShapingVerdict::ShapingDetected { anomalies, .. } => {
                assert!(anomalies
                    .iter()
                    .any(|a| matches!(a, ShapingAnomaly::ConstantRatePacing { .. })));
            }
            other => panic!("expected ShapingDetected on constant-rate shaper, got {other:?}"),
        }
    }

    #[test]
    fn detects_lockstep_1to1_ack_relay() {
        // Strict C2S / S2C alternation on every single record.
        let mut spec = Vec::new();
        let mut t = 0u64;
        for i in 0..24 {
            t += if i % 2 == 0 { 18 } else { 3 };
            let len = 213 + (i * 47) % 900;
            spec.push((len, i % 2 == 0, t));
        }
        let flow = mk_flow(&spec);
        let verdict = TrafficShapingDetector::default().evaluate(&flow);
        match verdict {
            TrafficShapingVerdict::ShapingDetected { anomalies, .. } => {
                assert!(anomalies
                    .iter()
                    .any(|a| matches!(a, ShapingAnomaly::LockstepDirectionAlternation { .. })));
            }
            other => panic!("expected ShapingDetected on lockstep relay, got {other:?}"),
        }
    }

    #[test]
    fn browser_like_bursty_https_flow_is_consistent() {
        // Realistic bursty HTTPS/2 mix: variable sizes, variable gaps, multi-record bursts.
        let spec = [
            (44, true, 0),
            (30, true, 1),
            (387, true, 2),
            (612, false, 24),
            (1389, false, 25),
            (16401, false, 26),
            (16401, false, 27),
            (4120, false, 29),
            (44, true, 48),
            (295, true, 110),
            (843, false, 141),
            (1421, false, 142),
            (16401, false, 144),
            (1290, false, 146),
            (30, true, 175),
            (518, true, 320),
            (16401, false, 351),
            (16401, false, 352),
            (2311, false, 355),
            (44, true, 390),
        ];
        let flow = mk_flow(&spec);
        let verdict = TrafficShapingDetector::default().evaluate(&flow);
        assert!(
            matches!(verdict, TrafficShapingVerdict::BrowserConsistent { .. }),
            "realistic browser flow should be BrowserConsistent, got {verdict:?}"
        );
    }
}
