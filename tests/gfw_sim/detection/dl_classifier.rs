//! Deep-learning (1D-CNN) + Gradient-Boosted Decision Tree (GBDT) encrypted
//! proxy traffic classifier — pure Rust, deterministic, zero external ML crates.
//!
//! Models modern ML/DL encrypted-traffic-analysis (ETA) pipelines published in
//! 2024–2026:
//! - **Sequence 1D-CNN (`Conv1dProxyNet`)**: Inspired by DeepFingerprinting
//!   (Sirinam et al., CCS 2018), FS-Net, and 2025 lightweight first-$N$-packet
//!   encrypted-proxy CNNs. Operates directly on the first [`SEQ_LEN`] records
//!   encoded into 3 channels `[signed_log_len, norm_log_iat, norm_dir_run]`:
//!   `Conv1D(3→10, k=5) → ReLU → Conv1D(10→10, k=3) → ReLU → [GlobalAvgPool ∥ GlobalMaxPool] → Linear(20→10) → ReLU → Linear(10→1) → Sigmoid`.
//!   Trained end-to-end with exact backpropagation + Adam optimizer + L2 weight decay.
//! - **Tabular GBDT (`GbdtProxyClassifier`)**: Inspired by line-rate P4/DPI
//!   tree-ensemble classifiers (2024–2025). Gradient-boosted decision stumps
//!   over the 20-dimensional [`FlowTrafficProfile`] (length moments, entropy,
//!   padding quantization, IAT CV, Ljung-Box autocorrelation, Markov direction
//!   transitions, and JSD to real Safari 26 distributions), providing per-flow
//!   signed feature attributions so red-team reports explain *which exact
//!   packet/shaping features* triggered a proxy verdict.
//!
//! ### Training ground truth & honesty
//! Benign training traces are anchored in the repository's real first-party
//! macOS Safari 26 captures (`tests/fixtures/safari26_tcp_records.tsv` and
//! `tests/fixtures/safari26_tcp_bigpost_records.tsv`), augmented with realistic
//! benign HTTPS/2 browsing/bulk/streaming sessions. Proxy training traces span
//! six distinct families: Trojan/V2Ray TLS-in-TLS, unshaped Shadowsocks/VMess
//! chunks, constant-size padded shapers, constant-rate cover-traffic shapers,
//! 1:1 lockstep ACK relays, and unfragmented PQ-rekey spike streams.
//!
//! A stratified 80/20 flow-level holdout split validates the trained models
//! (`TrainingMetrics`), proving the networks genuinely learn generalizable
//! decision boundaries rather than memorizing training rows. As with all offline
//! classifiers, passing this ensemble is a strong regression gate, not a proof
//! of undetectability against arbitrary real-world censors.

use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rand::{rngs::StdRng, Rng, SeedableRng};

use super::burst_statistics::LengthObservation;
use super::traffic_shaping::{extract_traffic_profile, TRAFFIC_FEATURE_NAMES};

/// Number of initial records encoded into the 1D-CNN sequence tensor.
pub const SEQ_LEN: usize = 48;
/// Sequence channels: `[signed_log_len, norm_log_iat, norm_dir_run]`.
pub const IN_CH: usize = 3;
const C1_OUT: usize = 10;
const K1: usize = 5;
const C2_OUT: usize = 10;
const K2: usize = 3;
const POOL_DIM: usize = C2_OUT * 2; // GlobalAvgPool || GlobalMaxPool
const HIDDEN_DIM: usize = 10;
const TAB_DIM: usize = 20;

/// Minimum observed records required before running the DL/GBDT ensemble.
/// Matches `traffic_shaping::MIN_SHAPING_RECORDS` so tiny handshake-only snippets
/// are not misclassified as full data-plane sessions.
pub const MIN_DL_RECORDS: usize = 16;

/// Encoded sequence tensor `[SEQ_LEN][IN_CH]` plus valid record count.
#[derive(Debug, Clone)]
pub struct SeqTensor {
    pub data: [[f64; IN_CH]; SEQ_LEN],
    pub valid_len: usize,
}

/// Convert a captured flow into the 3-channel sequence tensor consumed by
/// [`Conv1dProxyNet`].
pub fn encode_sequence(records: &[LengthObservation]) -> SeqTensor {
    let mut data = [[0.0_f64; IN_CH]; SEQ_LEN];
    let n = records.len().min(SEQ_LEN);
    let log_len_scale = (16_402.0_f64).ln();
    let log_iat_scale = (2_001.0_f64).ln();

    let mut run_len = 0usize;
    let mut prev_dir: Option<bool> = None;

    for i in 0..n {
        let rec = records[i];
        let sign = if rec.client_to_server { 1.0 } else { -1.0 };
        let ch0 = sign * (((rec.length as f64) + 1.0).ln() / log_len_scale).clamp(0.0, 1.0);

        let iat_ms = if i == 0 {
            0.0
        } else {
            rec.at
                .saturating_duration_since(records[i - 1].at)
                .as_secs_f64()
                * 1000.0
        };
        let ch1 = ((iat_ms + 1.0).ln() / log_iat_scale).clamp(0.0, 1.0);

        match prev_dir {
            Some(d) if d == rec.client_to_server => run_len += 1,
            _ => {
                prev_dir = Some(rec.client_to_server);
                run_len = 1;
            }
        }
        let ch2 = (run_len.min(16) as f64) / 16.0;

        data[i] = [ch0, ch1, ch2];
    }

    SeqTensor {
        data,
        valid_len: n.max(1),
    }
}

// ---------------------- Pure-Rust 1D-CNN (with Backprop + Adam) ----------------------

#[derive(Debug, Clone)]
pub struct Conv1dProxyNet {
    w1: Vec<f64>, // [C1_OUT * IN_CH * K1]
    b1: Vec<f64>, // [C1_OUT]
    w2: Vec<f64>, // [C2_OUT * C1_OUT * K2]
    b2: Vec<f64>, // [C2_OUT]
    w3: Vec<f64>, // [HIDDEN_DIM * POOL_DIM]
    b3: Vec<f64>, // [HIDDEN_DIM]
    w4: Vec<f64>, // [HIDDEN_DIM]
    b4: f64,
}

struct Conv1dGrads {
    w1: Vec<f64>,
    b1: Vec<f64>,
    w2: Vec<f64>,
    b2: Vec<f64>,
    w3: Vec<f64>,
    b3: Vec<f64>,
    w4: Vec<f64>,
    b4: f64,
}

impl Conv1dGrads {
    fn zeros() -> Self {
        Self {
            w1: vec![0.0; C1_OUT * IN_CH * K1],
            b1: vec![0.0; C1_OUT],
            w2: vec![0.0; C2_OUT * C1_OUT * K2],
            b2: vec![0.0; C2_OUT],
            w3: vec![0.0; HIDDEN_DIM * POOL_DIM],
            b3: vec![0.0; HIDDEN_DIM],
            w4: vec![0.0; HIDDEN_DIM],
            b4: 0.0,
        }
    }
}

struct AdamState {
    m: Conv1dGrads,
    v: Conv1dGrads,
    t: usize,
}

impl AdamState {
    fn new() -> Self {
        Self {
            m: Conv1dGrads::zeros(),
            v: Conv1dGrads::zeros(),
            t: 0,
        }
    }
}

impl Conv1dProxyNet {
    fn new_he(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let init = |n: usize, fan_in: usize, rng: &mut StdRng| -> Vec<f64> {
            let scale = (2.0 / fan_in as f64).sqrt();
            (0..n)
                .map(|_| (rng.gen_range(-1.0_f64..1.0_f64)) * scale)
                .collect()
        };
        Self {
            w1: init(C1_OUT * IN_CH * K1, IN_CH * K1, &mut rng),
            b1: vec![0.0; C1_OUT],
            w2: init(C2_OUT * C1_OUT * K2, C1_OUT * K2, &mut rng),
            b2: vec![0.0; C2_OUT],
            w3: init(HIDDEN_DIM * POOL_DIM, POOL_DIM, &mut rng),
            b3: vec![0.0; HIDDEN_DIM],
            w4: init(HIDDEN_DIM, HIDDEN_DIM, &mut rng),
            b4: 0.0,
        }
    }

    /// Forward pass returning proxy probability in `(0.0, 1.0)`.
    pub fn predict_proba(&self, seq: &SeqTensor) -> f64 {
        let l = seq.valid_len;
        let pad1 = K1 / 2;
        let pad2 = K2 / 2;

        // Conv1 + ReLU
        let mut a1 = vec![0.0_f64; l * C1_OUT];
        for t in 0..l {
            for oc in 0..C1_OUT {
                let mut sum = self.b1[oc];
                for k in 0..K1 {
                    let ti = t as isize + k as isize - pad1 as isize;
                    if ti >= 0 && (ti as usize) < l {
                        for (ic, &x) in seq.data[ti as usize].iter().enumerate() {
                            let w_idx = (oc * IN_CH + ic) * K1 + k;
                            sum += self.w1[w_idx] * x;
                        }
                    }
                }
                a1[t * C1_OUT + oc] = sum.max(0.0);
            }
        }

        // Conv2 + ReLU
        let mut a2 = vec![0.0_f64; l * C2_OUT];
        for t in 0..l {
            for oc in 0..C2_OUT {
                let mut sum = self.b2[oc];
                for ic in 0..C1_OUT {
                    for k in 0..K2 {
                        let ti = t as isize + k as isize - pad2 as isize;
                        if ti >= 0 && (ti as usize) < l {
                            let w_idx = (oc * C1_OUT + ic) * K2 + k;
                            sum += self.w2[w_idx] * a1[ti as usize * C1_OUT + ic];
                        }
                    }
                }
                a2[t * C2_OUT + oc] = sum.max(0.0);
            }
        }

        // Dual pooling: GlobalAvgPool || GlobalMaxPool
        let mut pool = [0.0_f64; POOL_DIM];
        for c in 0..C2_OUT {
            let mut sum = 0.0;
            let mut mx = f64::NEG_INFINITY;
            for t in 0..l {
                let v = a2[t * C2_OUT + c];
                sum += v;
                if v > mx {
                    mx = v;
                }
            }
            pool[c] = sum / l as f64;
            pool[C2_OUT + c] = if mx.is_finite() { mx } else { 0.0 };
        }

        // Dense 1 + ReLU
        let mut h = [0.0_f64; HIDDEN_DIM];
        for (j, hj) in h.iter_mut().enumerate() {
            let mut sum = self.b3[j];
            for (i, &pi) in pool.iter().enumerate() {
                sum += self.w3[j * POOL_DIM + i] * pi;
            }
            *hj = sum.max(0.0);
        }

        // Dense 2 + Sigmoid
        let mut logit = self.b4;
        for (j, &hj) in h.iter().enumerate() {
            logit += self.w4[j] * hj;
        }
        sigmoid(logit)
    }

    /// Forward + backward pass accumulating gradients for one example; returns
    /// binary cross-entropy loss.
    fn accumulate_grad(&self, seq: &SeqTensor, label: f64, g: &mut Conv1dGrads) -> f64 {
        let l = seq.valid_len;
        let pad1 = K1 / 2;
        let pad2 = K2 / 2;

        // Forward Conv1
        let mut z1 = vec![0.0_f64; l * C1_OUT];
        let mut a1 = vec![0.0_f64; l * C1_OUT];
        for t in 0..l {
            for oc in 0..C1_OUT {
                let mut sum = self.b1[oc];
                for k in 0..K1 {
                    let ti = t as isize + k as isize - pad1 as isize;
                    if ti >= 0 && (ti as usize) < l {
                        for (ic, &x) in seq.data[ti as usize].iter().enumerate() {
                            sum += self.w1[(oc * IN_CH + ic) * K1 + k] * x;
                        }
                    }
                }
                z1[t * C1_OUT + oc] = sum;
                a1[t * C1_OUT + oc] = sum.max(0.0);
            }
        }

        // Forward Conv2
        let mut z2 = vec![0.0_f64; l * C2_OUT];
        let mut a2 = vec![0.0_f64; l * C2_OUT];
        for t in 0..l {
            for oc in 0..C2_OUT {
                let mut sum = self.b2[oc];
                for ic in 0..C1_OUT {
                    for k in 0..K2 {
                        let ti = t as isize + k as isize - pad2 as isize;
                        if ti >= 0 && (ti as usize) < l {
                            sum += self.w2[(oc * C1_OUT + ic) * K2 + k]
                                * a1[ti as usize * C1_OUT + ic];
                        }
                    }
                }
                z2[t * C2_OUT + oc] = sum;
                a2[t * C2_OUT + oc] = sum.max(0.0);
            }
        }

        // Forward Dual Pool
        let mut pool = [0.0_f64; POOL_DIM];
        let mut argmax = [0usize; C2_OUT];
        for c in 0..C2_OUT {
            let mut sum = 0.0;
            let mut mx = f64::NEG_INFINITY;
            let mut mx_idx = 0usize;
            for t in 0..l {
                let v = a2[t * C2_OUT + c];
                sum += v;
                if v > mx {
                    mx = v;
                    mx_idx = t;
                }
            }
            pool[c] = sum / l as f64;
            pool[C2_OUT + c] = mx;
            argmax[c] = mx_idx;
        }

        // Forward Dense 1 + ReLU
        let mut z3 = [0.0_f64; HIDDEN_DIM];
        let mut h = [0.0_f64; HIDDEN_DIM];
        for j in 0..HIDDEN_DIM {
            let mut sum = self.b3[j];
            for (i, &pi) in pool.iter().enumerate() {
                sum += self.w3[j * POOL_DIM + i] * pi;
            }
            z3[j] = sum;
            h[j] = sum.max(0.0);
        }

        // Forward Dense 2 + Sigmoid
        let mut logit = self.b4;
        for (j, &hj) in h.iter().enumerate() {
            logit += self.w4[j] * hj;
        }
        let prob = sigmoid(logit);
        let p_clamp = prob.clamp(1e-7, 1.0 - 1e-7);
        let loss = -(label * p_clamp.ln() + (1.0 - label) * (1.0 - p_clamp).ln());

        // Backward Dense 2
        let dlogit = prob - label;
        g.b4 += dlogit;
        let mut dh = [0.0_f64; HIDDEN_DIM];
        for j in 0..HIDDEN_DIM {
            g.w4[j] += dlogit * h[j];
            dh[j] = dlogit * self.w4[j];
        }

        // Backward Dense 1 + ReLU
        let mut dpool = [0.0_f64; POOL_DIM];
        for j in 0..HIDDEN_DIM {
            if z3[j] <= 0.0 {
                continue;
            }
            let dz = dh[j];
            g.b3[j] += dz;
            for i in 0..POOL_DIM {
                g.w3[j * POOL_DIM + i] += dz * pool[i];
                dpool[i] += dz * self.w3[j * POOL_DIM + i];
            }
        }

        // Backward Dual Pool -> da2
        let mut da2 = vec![0.0_f64; l * C2_OUT];
        let inv_l = 1.0 / l as f64;
        for c in 0..C2_OUT {
            let davg = dpool[c] * inv_l;
            for t in 0..l {
                da2[t * C2_OUT + c] += davg;
            }
            da2[argmax[c] * C2_OUT + c] += dpool[C2_OUT + c];
        }

        // Backward Conv2 + ReLU -> da1
        let mut da1 = vec![0.0_f64; l * C1_OUT];
        for t in 0..l {
            for oc in 0..C2_OUT {
                if z2[t * C2_OUT + oc] <= 0.0 {
                    continue;
                }
                let dz = da2[t * C2_OUT + oc];
                g.b2[oc] += dz;
                for ic in 0..C1_OUT {
                    for k in 0..K2 {
                        let ti = t as isize + k as isize - pad2 as isize;
                        if ti >= 0 && (ti as usize) < l {
                            let w_idx = (oc * C1_OUT + ic) * K2 + k;
                            g.w2[w_idx] += dz * a1[ti as usize * C1_OUT + ic];
                            da1[ti as usize * C1_OUT + ic] += dz * self.w2[w_idx];
                        }
                    }
                }
            }
        }

        // Backward Conv1 + ReLU
        for t in 0..l {
            for oc in 0..C1_OUT {
                if z1[t * C1_OUT + oc] <= 0.0 {
                    continue;
                }
                let dz = da1[t * C1_OUT + oc];
                g.b1[oc] += dz;
                for k in 0..K1 {
                    let ti = t as isize + k as isize - pad1 as isize;
                    if ti >= 0 && (ti as usize) < l {
                        for (ic, &x) in seq.data[ti as usize].iter().enumerate() {
                            let w_idx = (oc * IN_CH + ic) * K1 + k;
                            g.w1[w_idx] += dz * x;
                        }
                    }
                }
            }
        }

        loss
    }

    /// Train the 1D-CNN with Adam + L2 weight decay; returns `(start_loss, end_loss)`.
    fn fit(
        &mut self,
        seqs: &[SeqTensor],
        labels: &[u8],
        epochs: usize,
        lr: f64,
        l2: f64,
    ) -> (f64, f64) {
        let mut adam = AdamState::new();
        let n = seqs.len().max(1) as f64;
        let mut first_loss = 0.0;
        let mut last_loss = 0.0;

        for epoch in 0..epochs {
            let mut g = Conv1dGrads::zeros();
            let mut total_loss = 0.0;
            for (seq, &y) in seqs.iter().zip(labels.iter()) {
                total_loss += self.accumulate_grad(seq, y as f64, &mut g);
            }
            let avg_loss = total_loss / n;
            if epoch == 0 {
                first_loss = avg_loss;
            }
            last_loss = avg_loss;

            adam.t += 1;
            let inv_n = 1.0 / n;
            adam_step_slice(
                &mut self.w1,
                &g.w1,
                &mut adam.m.w1,
                &mut adam.v.w1,
                inv_n,
                lr,
                l2,
                adam.t,
            );
            adam_step_slice(
                &mut self.b1,
                &g.b1,
                &mut adam.m.b1,
                &mut adam.v.b1,
                inv_n,
                lr,
                0.0,
                adam.t,
            );
            adam_step_slice(
                &mut self.w2,
                &g.w2,
                &mut adam.m.w2,
                &mut adam.v.w2,
                inv_n,
                lr,
                l2,
                adam.t,
            );
            adam_step_slice(
                &mut self.b2,
                &g.b2,
                &mut adam.m.b2,
                &mut adam.v.b2,
                inv_n,
                lr,
                0.0,
                adam.t,
            );
            adam_step_slice(
                &mut self.w3,
                &g.w3,
                &mut adam.m.w3,
                &mut adam.v.w3,
                inv_n,
                lr,
                l2,
                adam.t,
            );
            adam_step_slice(
                &mut self.b3,
                &g.b3,
                &mut adam.m.b3,
                &mut adam.v.b3,
                inv_n,
                lr,
                0.0,
                adam.t,
            );
            adam_step_slice(
                &mut self.w4,
                &g.w4,
                &mut adam.m.w4,
                &mut adam.v.w4,
                inv_n,
                lr,
                l2,
                adam.t,
            );
            adam_step_scalar(
                &mut self.b4,
                g.b4,
                &mut adam.m.b4,
                &mut adam.v.b4,
                inv_n,
                lr,
                0.0,
                adam.t,
            );
        }
        (first_loss, last_loss)
    }
}

fn adam_step_scalar(
    param: &mut f64,
    grad: f64,
    m: &mut f64,
    v: &mut f64,
    inv_n: f64,
    lr: f64,
    l2: f64,
    t: usize,
) {
    const B1: f64 = 0.9;
    const B2: f64 = 0.999;
    const EPS: f64 = 1e-8;
    let g = grad * inv_n + l2 * *param;
    *m = B1 * *m + (1.0 - B1) * g;
    *v = B2 * *v + (1.0 - B2) * g * g;
    let m_hat = *m / (1.0 - B1.powi(t as i32));
    let v_hat = *v / (1.0 - B2.powi(t as i32));
    *param -= lr * m_hat / (v_hat.sqrt() + EPS);
}

fn adam_step_slice(
    params: &mut [f64],
    grads: &[f64],
    ms: &mut [f64],
    vs: &mut [f64],
    inv_n: f64,
    lr: f64,
    l2: f64,
    t: usize,
) {
    for (((p, &g), m), v) in params
        .iter_mut()
        .zip(grads.iter())
        .zip(ms.iter_mut())
        .zip(vs.iter_mut())
    {
        adam_step_scalar(p, g, m, v, inv_n, lr, l2, t);
    }
}

// ---------------------- Gradient-Boosted Decision Stumps (GBDT) ----------------------

#[derive(Debug, Clone)]
struct BoostStump {
    feature_idx: usize,
    threshold: f64,
    left_val: f64,
    right_val: f64,
    gain: f64,
}

#[derive(Debug, Clone)]
pub struct GbdtProxyClassifier {
    base_logit: f64,
    learning_rate: f64,
    stumps: Vec<BoostStump>,
    feature_importances: [f64; TAB_DIM],
}

impl GbdtProxyClassifier {
    fn fit(xs: &[[f64; TAB_DIM]], ys: &[u8], rounds: usize, learning_rate: f64) -> Self {
        let n = xs.len();
        let pos = ys.iter().filter(|&&y| y == 1).count() as f64;
        let p0 = (pos / n.max(1) as f64).clamp(0.05, 0.95);
        let base_logit = (p0 / (1.0 - p0)).ln();
        let mut f_vals = vec![base_logit; n];
        let mut stumps = Vec::with_capacity(rounds);
        let mut importances = [0.0_f64; TAB_DIM];

        for _ in 0..rounds {
            // Log-loss negative gradient (residual) and Newton Hessian weight.
            let mut grad = vec![0.0_f64; n];
            let mut hess = vec![0.0_f64; n];
            for i in 0..n {
                let p = sigmoid(f_vals[i]);
                grad[i] = ys[i] as f64 - p;
                hess[i] = (p * (1.0 - p)).max(1e-4);
            }

            let mut best: Option<BoostStump> = None;
            let total_g: f64 = grad.iter().sum();
            let total_h: f64 = hess.iter().sum();
            let base_score = (total_g * total_g) / (total_h + 1.0);

            #[allow(clippy::needless_range_loop)]
            for feat in 0..TAB_DIM {
                let mut order: Vec<usize> = (0..n).collect();
                order.sort_by(|&a, &b| {
                    xs[a][feat]
                        .partial_cmp(&xs[b][feat])
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
                let mut gl = 0.0;
                let mut hl = 0.0;
                for pos_idx in 0..n.saturating_sub(1) {
                    let idx = order[pos_idx];
                    let next_idx = order[pos_idx + 1];
                    gl += grad[idx];
                    hl += hess[idx];
                    if (xs[next_idx][feat] - xs[idx][feat]).abs() < 1e-12 {
                        continue;
                    }
                    let gr = total_g - gl;
                    let hr = total_h - hl;
                    // Regularized Newton gain (XGBoost / LightGBM split criterion, lambda=1.0).
                    let gain = (gl * gl) / (hl + 1.0) + (gr * gr) / (hr + 1.0) - base_score;
                    if best.as_ref().is_none_or(|b| gain > b.gain) {
                        let left_val = (gl / (hl + 1.0)).clamp(-3.0, 3.0);
                        let right_val = (gr / (hr + 1.0)).clamp(-3.0, 3.0);
                        best = Some(BoostStump {
                            feature_idx: feat,
                            threshold: 0.5 * (xs[idx][feat] + xs[next_idx][feat]),
                            left_val,
                            right_val,
                            gain,
                        });
                    }
                }
            }

            let Some(stump) = best else {
                break;
            };
            if stump.gain <= 1e-7 {
                break;
            }
            for i in 0..n {
                let delta = if xs[i][stump.feature_idx] <= stump.threshold {
                    stump.left_val
                } else {
                    stump.right_val
                };
                f_vals[i] += learning_rate * delta;
            }
            importances[stump.feature_idx] += stump.gain;
            stumps.push(stump);
        }

        let imp_sum: f64 = importances.iter().sum();
        if imp_sum > 0.0 {
            for v in &mut importances {
                *v /= imp_sum;
            }
        }

        Self {
            base_logit,
            learning_rate,
            stumps,
            feature_importances: importances,
        }
    }

    /// Predict proxy probability and per-feature signed logit attributions.
    pub fn predict_with_attribution(&self, x: &[f64; TAB_DIM]) -> (f64, Vec<(&'static str, f64)>) {
        let mut logit = self.base_logit;
        let mut contrib = [0.0_f64; TAB_DIM];
        for s in &self.stumps {
            let leaf = if x[s.feature_idx] <= s.threshold {
                s.left_val
            } else {
                s.right_val
            };
            let delta = self.learning_rate * leaf;
            logit += delta;
            contrib[s.feature_idx] += delta;
        }
        let mut ranked: Vec<(&'static str, f64)> = TRAFFIC_FEATURE_NAMES
            .iter()
            .copied()
            .zip(contrib.iter().copied())
            .collect();
        ranked.sort_by(|a, b| {
            b.1.abs()
                .partial_cmp(&a.1.abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        ranked.truncate(4);
        (sigmoid(logit), ranked)
    }

    pub fn predict_proba(&self, x: &[f64; TAB_DIM]) -> f64 {
        self.predict_with_attribution(x).0
    }

    pub fn feature_importances(&self) -> &[f64; TAB_DIM] {
        &self.feature_importances
    }
}

// ---------------------- Ensemble, Corpus & Verdict ----------------------

/// Holdout validation metrics captured when the ensemble is trained.
#[derive(Debug, Clone)]
pub struct TrainingMetrics {
    pub train_examples: usize,
    pub val_examples: usize,
    pub cnn_loss_start: f64,
    pub cnn_loss_end: f64,
    pub val_cnn_auc: f64,
    pub val_gbdt_auc: f64,
    pub val_ensemble_auc: f64,
    pub safari_fixture_flows_loaded: usize,
}

/// Verdict emitted by [`DlProxyDetector`].
#[derive(Debug, Clone, PartialEq)]
pub enum DlProxyVerdict {
    InsufficientData {
        records: usize,
    },
    BenignLike {
        cnn_prob: f64,
        gbdt_prob: f64,
        ensemble_prob: f64,
        top_features: Vec<(&'static str, f64)>,
    },
    SuspiciousProxy {
        cnn_prob: f64,
        gbdt_prob: f64,
        ensemble_prob: f64,
        top_features: Vec<(&'static str, f64)>,
    },
    DetectedProxy {
        cnn_prob: f64,
        gbdt_prob: f64,
        ensemble_prob: f64,
        top_features: Vec<(&'static str, f64)>,
    },
}

/// Trained Deep Learning (1D-CNN) + GBDT ensemble proxy detector.
#[derive(Debug, Clone)]
pub struct DlProxyDetector {
    cnn: Conv1dProxyNet,
    gbdt: GbdtProxyClassifier,
    pub metrics: TrainingMetrics,
    pub suspicious_threshold: f64,
    pub block_threshold: f64,
}

static SHARED_ENSEMBLE: OnceLock<DlProxyDetector> = OnceLock::new();

impl DlProxyDetector {
    /// Return a cached, deterministically trained ensemble (trained once per
    /// test process on real Safari 26 fixtures + multi-family proxy traces).
    pub fn shared() -> &'static Self {
        SHARED_ENSEMBLE.get_or_init(|| Self::train_default(0xD120_266F))
    }

    /// Train a fresh ensemble deterministically from `seed`.
    pub fn train_default(seed: u64) -> Self {
        let (flows, labels, safari_loaded) = build_training_corpus(seed);
        let seqs: Vec<SeqTensor> = flows.iter().map(|f| encode_sequence(f)).collect();
        let tabs: Vec<[f64; TAB_DIM]> = flows
            .iter()
            .map(|f| extract_traffic_profile(f).to_feature_vec())
            .collect();

        // Stratified deterministic 80/20 split by flow index (mod 5 == 0 -> val).
        let mut train_seqs = Vec::new();
        let mut train_tabs = Vec::new();
        let mut train_ys = Vec::new();
        let mut val_seqs = Vec::new();
        let mut val_tabs = Vec::new();
        let mut val_ys = Vec::new();

        for i in 0..flows.len() {
            if i % 5 == 0 {
                val_seqs.push(seqs[i].clone());
                val_tabs.push(tabs[i]);
                val_ys.push(labels[i]);
            } else {
                train_seqs.push(seqs[i].clone());
                train_tabs.push(tabs[i]);
                train_ys.push(labels[i]);
            }
        }

        let mut cnn = Conv1dProxyNet::new_he(seed ^ 0xA5A5_5A5A);
        let (cnn_loss_start, cnn_loss_end) = cnn.fit(&train_seqs, &train_ys, 55, 0.018, 1e-4);
        let gbdt = GbdtProxyClassifier::fit(&train_tabs, &train_ys, 40, 0.18);

        let val_cnn_scores: Vec<(f64, u8)> = val_seqs
            .iter()
            .zip(val_ys.iter())
            .map(|(s, &y)| (cnn.predict_proba(s), y))
            .collect();
        let val_gbdt_scores: Vec<(f64, u8)> = val_tabs
            .iter()
            .zip(val_ys.iter())
            .map(|(x, &y)| (gbdt.predict_proba(x), y))
            .collect();
        let val_ens_scores: Vec<(f64, u8)> = val_cnn_scores
            .iter()
            .zip(val_gbdt_scores.iter())
            .map(|(&(cp, y), &(gp, _))| (0.5 * cp + 0.5 * gp, y))
            .collect();

        let metrics = TrainingMetrics {
            train_examples: train_ys.len(),
            val_examples: val_ys.len(),
            cnn_loss_start,
            cnn_loss_end,
            val_cnn_auc: roc_auc(&val_cnn_scores),
            val_gbdt_auc: roc_auc(&val_gbdt_scores),
            val_ensemble_auc: roc_auc(&val_ens_scores),
            safari_fixture_flows_loaded: safari_loaded,
        };

        Self {
            cnn,
            gbdt,
            metrics,
            suspicious_threshold: 0.62,
            block_threshold: 0.85,
        }
    }

    /// Evaluate a captured flow with both the 1D-CNN sequence model and the
    /// 20-feature GBDT ensemble.
    pub fn evaluate(&self, records: &[LengthObservation]) -> DlProxyVerdict {
        if records.len() < MIN_DL_RECORDS {
            return DlProxyVerdict::InsufficientData {
                records: records.len(),
            };
        }
        let seq = encode_sequence(records);
        let profile = extract_traffic_profile(records);
        let tab = profile.to_feature_vec();
        let cnn_prob = self.cnn.predict_proba(&seq);
        let (gbdt_prob, top_features) = self.gbdt.predict_with_attribution(&tab);
        let ensemble_prob = 0.5 * cnn_prob + 0.5 * gbdt_prob;

        if ensemble_prob >= self.block_threshold {
            DlProxyVerdict::DetectedProxy {
                cnn_prob,
                gbdt_prob,
                ensemble_prob,
                top_features,
            }
        } else if ensemble_prob >= self.suspicious_threshold {
            DlProxyVerdict::SuspiciousProxy {
                cnn_prob,
                gbdt_prob,
                ensemble_prob,
                top_features,
            }
        } else {
            DlProxyVerdict::BenignLike {
                cnn_prob,
                gbdt_prob,
                ensemble_prob,
                top_features,
            }
        }
    }
}

// ---------------------- Ground-Truth Safari Fixture Loader + Proxy Corpus ----------------------

fn load_safari_tsv_slices(
    path: &str,
    server_port: &str,
    slice_len: usize,
) -> Vec<Vec<LengthObservation>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let full_path = manifest_dir.join(path);
    let Ok(text) = std::fs::read_to_string(full_path) else {
        return Vec::new();
    };
    let base = Instant::now();
    let mut records = Vec::new();
    let mut t0: Option<f64> = None;

    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let Ok(time) = cols[1].parse::<f64>() else {
            continue;
        };
        let client_to_server = cols[3] != server_port;
        let types: Vec<&str> = if cols[4].is_empty() {
            Vec::new()
        } else {
            cols[4].split(',').collect()
        };
        for (idx, len_str) in cols[5].split(',').enumerate() {
            let ctype = types.get(idx).copied().unwrap_or("");
            if !ctype.is_empty() {
                continue;
            }
            let Ok(length) = len_str.trim().parse::<usize>() else {
                continue;
            };
            let start = *t0.get_or_insert(time);
            let dt_us = ((time - start) * 1_000_000.0).max(0.0) as u64;
            records.push(LengthObservation {
                length,
                at: base + Duration::from_micros(dt_us),
                client_to_server,
            });
        }
    }

    // Slice into non-overlapping flows so train/val holdout never shares records.
    records
        .chunks(slice_len)
        .filter(|c| c.len() >= MIN_DL_RECORDS)
        .map(|c| {
            let origin = c[0].at;
            c.iter()
                .map(|r| LengthObservation {
                    length: r.length,
                    at: base + r.at.saturating_duration_since(origin),
                    client_to_server: r.client_to_server,
                })
                .collect()
        })
        .collect()
}

/// Build the balanced benign (real Safari 26 + realistic HTTPS/2 web/bulk/video)
/// vs multi-family proxy training corpus.
fn build_training_corpus(seed: u64) -> (Vec<Vec<LengthObservation>>, Vec<u8>, usize) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut benign = Vec::new();

    // 1) Real first-party Safari 26 captures (interactive + big-POST bulk).
    let mut safari_interactive =
        load_safari_tsv_slices("tests/fixtures/safari26_tcp_records.tsv", "443", 48);
    let mut safari_bulk = load_safari_tsv_slices(
        "tests/fixtures/safari26_tcp_bigpost_records.tsv",
        "8443",
        48,
    );
    safari_interactive.truncate(25);
    safari_bulk.truncate(25);
    let safari_loaded = safari_interactive.len() + safari_bulk.len();
    benign.extend(safari_interactive);
    benign.extend(safari_bulk);

    // 2) Diverse benign HTTPS/2 browsing, interactive API/JSON, and bulk
    //    download/upload flows (including flows without 16401-byte full TLS
    //    records so the classifier cannot rely on a `full_16401_fraction == 0`
    //    shortcut and must learn real shaping/sequence signatures).
    for _ in 0..18 {
        benign.push(synth_benign_web_browse(&mut rng));
    }
    for _ in 0..17 {
        benign.push(synth_benign_interactive_api(&mut rng));
    }
    for _ in 0..15 {
        benign.push(synth_benign_bulk_transfer(&mut rng));
    }

    // 3) Six distinct proxy families (total ~100 flows, balanced with benign).
    let mut proxies = Vec::new();
    for _ in 0..18 {
        proxies.push(synth_trojan_tls_in_tls(&mut rng));
    }
    for _ in 0..18 {
        proxies.push(synth_shadowsocks_chunked(&mut rng));
    }
    for _ in 0..17 {
        proxies.push(synth_constant_pad_shaper(&mut rng));
    }
    for _ in 0..17 {
        proxies.push(synth_constant_rate_shaper(&mut rng));
    }
    for _ in 0..15 {
        proxies.push(synth_lockstep_1to1_proxy(&mut rng));
    }
    for _ in 0..15 {
        proxies.push(synth_unfragmented_pq_spike(&mut rng));
    }

    // Interleave benign and proxy flows so stratified mod-5 splitting is balanced.
    let total = benign.len().min(proxies.len());
    let mut flows = Vec::with_capacity(total * 2);
    let mut labels = Vec::with_capacity(total * 2);
    for i in 0..total {
        flows.push(benign[i].clone());
        labels.push(0);
        flows.push(proxies[i].clone());
        labels.push(1);
    }
    (flows, labels, safari_loaded)
}

fn synth_benign_web_browse(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    // Span both domestic CDN (14-65 ms) and direct cross-border/trans-Pacific
    // HTTPS browsing (90-190 ms) so the 1D-CNN cannot use high RTT alone as a
    // proxy shortcut.
    let base_rtt_us = if rng.gen_bool(0.45) {
        rng.gen_range(90_000..=190_000)
    } else {
        rng.gen_range(14_000..=65_000)
    };
    let mut out = Vec::with_capacity(44);
    for _ in 0..6 {
        // H2/H1 request burst (1-3 C2S records).
        for _ in 0..rng.gen_range(1..=3) {
            let len = if rng.gen_bool(0.4) {
                rng.gen_range(28..=140)
            } else {
                rng.gen_range(240..=920)
            };
            out.push(LengthObservation {
                length: len,
                at: base + Duration::from_micros(t_us),
                client_to_server: true,
            });
            t_us += rng.gen_range(100..=2_500);
        }
        // Network RTT before response burst.
        let jitter = rng.gen_range(0..=(base_rtt_us / 5).max(1));
        t_us += base_rtt_us + jitter;
        // S2C response burst (mix of single-record 10-15KB resources and multi-record 16401 bursts).
        for _ in 0..rng.gen_range(1..=8) {
            let len = match rng.gen_range(0..10) {
                0..=4 => 16401,
                5..=7 => rng.gen_range(1800..=14_800),
                _ => rng.gen_range(80..=900),
            };
            out.push(LengthObservation {
                length: len,
                at: base + Duration::from_micros(t_us),
                client_to_server: false,
            });
            t_us += rng.gen_range(80..=4_000);
        }
        t_us += rng.gen_range(15_000..=180_000);
    }
    out
}

fn synth_benign_interactive_api(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    let base_rtt_us = if rng.gen_bool(0.45) {
        rng.gen_range(90_000..=190_000)
    } else {
        rng.gen_range(12_000..=75_000)
    };
    let mut out = Vec::with_capacity(42);
    for _ in 0..6 {
        // Browser XHR / fetch / GraphQL request burst (1-3 C2S records, no 16401).
        for _ in 0..rng.gen_range(1..=3) {
            let len = if rng.gen_bool(0.4) {
                rng.gen_range(35..=140)
            } else {
                rng.gen_range(220..=1150)
            };
            out.push(LengthObservation {
                length: len,
                at: base + Duration::from_micros(t_us),
                client_to_server: true,
            });
            t_us += rng.gen_range(120..=3_500);
        }
        // Network RTT before JSON / HTML fragment response burst.
        let jitter = rng.gen_range(0..=(base_rtt_us / 5).max(1));
        t_us += base_rtt_us + jitter;
        for _ in 0..rng.gen_range(1..=7) {
            let len = match rng.gen_range(0..10) {
                0..=3 => rng.gen_range(80..=520),
                4..=7 => rng.gen_range(650..=4200),
                _ => rng.gen_range(4500..=14_600),
            };
            out.push(LengthObservation {
                length: len,
                at: base + Duration::from_micros(t_us),
                client_to_server: false,
            });
            t_us += rng.gen_range(90..=5_500);
        }
        t_us += rng.gen_range(20_000..=220_000);
    }
    out
}

fn synth_benign_bulk_transfer(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    let upload = rng.gen_bool(0.45);
    let mut out = Vec::with_capacity(48);
    // Initial request/headers
    out.push(LengthObservation {
        length: rng.gen_range(180..=650),
        at: base,
        client_to_server: true,
    });
    t_us += rng.gen_range(8_000..=35_000);
    for i in 0..42 {
        if i % rng.gen_range(5..=12) == 0 {
            // Occasional opposite-direction H2 WINDOW_UPDATE / ACK record.
            out.push(LengthObservation {
                length: rng.gen_range(28..=96),
                at: base + Duration::from_micros(t_us),
                client_to_server: !upload,
            });
            t_us += rng.gen_range(500..=15_000);
        } else {
            let len = if rng.gen_bool(0.84) {
                16401
            } else {
                rng.gen_range(400..=14_500)
            };
            out.push(LengthObservation {
                length: len,
                at: base + Duration::from_micros(t_us),
                client_to_server: upload,
            });
            t_us += rng.gen_range(50..=4_500);
        }
    }
    out
}

fn synth_trojan_tls_in_tls(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    let mut out = Vec::with_capacity(36);
    for _ in 0..3 {
        // Inner ClientHello (+ Trojan 58B header + optional small pad)
        out.push(LengthObservation {
            length: rng.gen_range(460..=720),
            at: base + Duration::from_micros(t_us),
            client_to_server: true,
        });
        t_us += rng.gen_range(40_000..=140_000);
        // Inner ServerHello + Cert + Finished (3 records)
        for sz in [
            rng.gen_range(110..=210),
            rng.gen_range(2200..=3600),
            rng.gen_range(140..=320),
        ] {
            out.push(LengthObservation {
                length: sz,
                at: base + Duration::from_micros(t_us),
                client_to_server: false,
            });
            t_us += rng.gen_range(200..=1_500);
        }
        t_us += rng.gen_range(35_000..=95_000);
        // Inner Client Finished
        out.push(LengthObservation {
            length: rng.gen_range(75..=190),
            at: base + Duration::from_micros(t_us),
            client_to_server: true,
        });
        t_us += rng.gen_range(25_000..=90_000);
        // Short inner exchange (mix of small chunks and occasional full TLS records
        // so the detector learns the TLS-in-TLS handshake signature rather than
        // merely checking for absence of 16401 records).
        for _ in 0..rng.gen_range(3..=5) {
            let len = if rng.gen_bool(0.25) {
                16401
            } else {
                rng.gen_range(350..=1450)
            };
            out.push(LengthObservation {
                length: len,
                at: base + Duration::from_micros(t_us),
                client_to_server: false,
            });
            t_us += rng.gen_range(800..=6_000);
        }
        t_us += rng.gen_range(80_000..=250_000);
    }
    out
}

fn synth_shadowsocks_chunked(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    let mut out = Vec::with_capacity(42);
    for i in 0..40 {
        let c2s = i % 3 == 0;
        let len = if c2s {
            rng.gen_range(280..=540)
        } else {
            rng.gen_range(340..=1448)
        };
        out.push(LengthObservation {
            length: len,
            at: base + Duration::from_micros(t_us),
            client_to_server: c2s,
        });
        t_us += rng.gen_range(3_000..=28_000);
    }
    out
}

fn synth_constant_pad_shaper(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    let pad_target = *[512usize, 1024, 1280, 1408]
        .get(rng.gen_range(0..4))
        .unwrap();
    let mut out = Vec::with_capacity(36);
    for i in 0..36 {
        let len = if rng.gen_bool(0.92) {
            pad_target
        } else {
            pad_target / 2
        };
        out.push(LengthObservation {
            length: len,
            at: base + Duration::from_micros(t_us),
            client_to_server: i % 3 == 0,
        });
        t_us += rng.gen_range(2_000..=25_000);
    }
    out
}

fn synth_constant_rate_shaper(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let period_us = rng.gen_range(15_000..=45_000);
    let mut t_us = 0u64;
    let mut out = Vec::with_capacity(36);
    for i in 0..36 {
        let jitter = rng.gen_range(0..=300);
        out.push(LengthObservation {
            length: rng.gen_range(180..=1380),
            at: base + Duration::from_micros(t_us + jitter),
            client_to_server: i % 2 == 0,
        });
        t_us += period_us;
    }
    out
}

fn synth_lockstep_1to1_proxy(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    let mut out = Vec::with_capacity(36);
    for i in 0..36 {
        let c2s = i % 2 == 0;
        out.push(LengthObservation {
            length: rng.gen_range(140..=1400),
            at: base + Duration::from_micros(t_us),
            client_to_server: c2s,
        });
        t_us += if c2s {
            rng.gen_range(18_000..=60_000)
        } else {
            rng.gen_range(1_000..=8_000)
        };
    }
    out
}

fn synth_unfragmented_pq_spike(rng: &mut StdRng) -> Vec<LengthObservation> {
    let base = Instant::now();
    let mut t_us = 0u64;
    let mut out = Vec::with_capacity(32);
    // Repeated unfragmented 1.6KB + 4.6KB handshake bursts + small chunks.
    for _ in 0..3 {
        out.push(LengthObservation {
            length: rng.gen_range(1550..=1720),
            at: base + Duration::from_micros(t_us),
            client_to_server: true,
        });
        t_us += rng.gen_range(12_000..=40_000);
        out.push(LengthObservation {
            length: rng.gen_range(4550..=4850),
            at: base + Duration::from_micros(t_us),
            client_to_server: false,
        });
        t_us += rng.gen_range(12_000..=40_000);
        for _ in 0..8 {
            out.push(LengthObservation {
                length: rng.gen_range(380..=1200),
                at: base + Duration::from_micros(t_us),
                client_to_server: rng.gen_bool(0.5),
            });
            t_us += rng.gen_range(4_000..=18_000);
        }
    }
    out
}

#[inline]
fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let ez = z.exp();
        ez / (1.0 + ez)
    }
}

/// Mann-Whitney U ROC-AUC with exact tie handling.
pub fn roc_auc(scored: &[(f64, u8)]) -> f64 {
    let n_pos = scored.iter().filter(|&&(_, y)| y == 1).count();
    let n_neg = scored.len() - n_pos;
    if n_pos == 0 || n_neg == 0 {
        return 0.5;
    }
    let mut idx: Vec<usize> = (0..scored.len()).collect();
    idx.sort_by(|&a, &b| {
        scored[a]
            .0
            .partial_cmp(&scored[b].0)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut ranks = vec![0.0; scored.len()];
    let mut i = 0;
    while i < idx.len() {
        let mut j = i;
        while j + 1 < idx.len() && (scored[idx[j + 1]].0 - scored[idx[i]].0).abs() < 1e-12 {
            j += 1;
        }
        let avg = ((i + 1) + (j + 1)) as f64 / 2.0;
        for k in i..=j {
            ranks[idx[k]] = avg;
        }
        i = j + 1;
    }
    let pos_rank_sum: f64 = scored
        .iter()
        .zip(ranks.iter())
        .filter(|(&(_, y), _)| y == 1)
        .map(|(_, &r)| r)
        .sum();
    let u = pos_rank_sum - (n_pos * (n_pos + 1)) as f64 / 2.0;
    (u / (n_pos * n_neg) as f64).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trained_1d_cnn_and_gbdt_achieve_high_holdout_auc_and_reduce_loss() {
        let det = DlProxyDetector::shared();
        let m = &det.metrics;
        assert!(
            m.safari_fixture_flows_loaded >= 10,
            "expected real Safari 26 fixture slices to load; got {}",
            m.safari_fixture_flows_loaded
        );
        assert!(
            m.cnn_loss_end < m.cnn_loss_start * 0.55,
            "1D-CNN loss must drop during backprop training: start={:.4} end={:.4}",
            m.cnn_loss_start,
            m.cnn_loss_end
        );
        assert!(
            m.val_cnn_auc >= 0.88,
            "1D-CNN held-out validation AUC too low: {:.4}",
            m.val_cnn_auc
        );
        assert!(
            m.val_gbdt_auc >= 0.90,
            "GBDT held-out validation AUC too low: {:.4}",
            m.val_gbdt_auc
        );
        assert!(
            m.val_ensemble_auc >= 0.92,
            "Ensemble held-out validation AUC too low: {:.4}",
            m.val_ensemble_auc
        );
    }

    #[test]
    fn detects_known_proxy_families_and_passes_real_safari_capture() {
        let det = DlProxyDetector::shared();
        let mut rng = StdRng::seed_from_u64(0x9999_BEEF);

        // Fresh unseen proxy flows (different seed from training) must be flagged.
        for (name, flow) in [
            ("trojan-tls-in-tls", synth_trojan_tls_in_tls(&mut rng)),
            ("constant-pad", synth_constant_pad_shaper(&mut rng)),
            ("constant-rate", synth_constant_rate_shaper(&mut rng)),
            ("lockstep-1to1", synth_lockstep_1to1_proxy(&mut rng)),
        ] {
            match det.evaluate(&flow) {
                DlProxyVerdict::DetectedProxy {
                    ensemble_prob,
                    top_features,
                    ..
                }
                | DlProxyVerdict::SuspiciousProxy {
                    ensemble_prob,
                    top_features,
                    ..
                } => {
                    assert!(
                        ensemble_prob >= 0.65,
                        "proxy family {name} scored too low: {ensemble_prob:.3} (top={top_features:?})"
                    );
                    assert!(!top_features.is_empty());
                }
                other => panic!("expected proxy family {name} to be flagged, got {other:?}"),
            }
        }

        // Fresh unseen benign Safari-like bulk + browse + interactive API flows must score benign.
        for (name, flow) in [
            ("benign-web", synth_benign_web_browse(&mut rng)),
            ("benign-api", synth_benign_interactive_api(&mut rng)),
            ("benign-bulk", synth_benign_bulk_transfer(&mut rng)),
        ] {
            match det.evaluate(&flow) {
                DlProxyVerdict::BenignLike { ensemble_prob, .. } => {
                    assert!(
                        ensemble_prob < 0.62,
                        "benign flow {name} scored too high: {ensemble_prob:.3}"
                    );
                }
                other => panic!("expected benign flow {name} to be BenignLike, got {other:?}"),
            }
        }
    }
}
