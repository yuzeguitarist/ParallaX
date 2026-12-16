use fips205::slh_dsa_sha2_256f as algorithm;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const CONTEXT: &[u8] = b"ParallaX v2 SLH-DSA-SHA2-256f server identity";
pub(crate) const PUBLIC_KEY_BYTES: usize = algorithm::PK_LEN;
pub(crate) const SECRET_KEY_BYTES: usize = algorithm::SK_LEN;
pub(crate) const SIGNATURE_BYTES: usize = algorithm::SIG_LEN;

// FIPS 205 Table 2 parameters for SLH-DSA-SHA2-256f.
const N: usize = 32;
const D: usize = 17;
const HP: usize = 4;
const A: usize = 9;
const K: usize = 35;
const M: usize = 49;
const W: usize = 16;
const LEN: usize = 2 * N + 3; // 67

const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("invalid SLH-DSA-SHA2-256f public key")]
    PublicKey,
    #[error("invalid SLH-DSA-SHA2-256f secret key")]
    SecretKey,
    #[error("invalid SLH-DSA-SHA2-256f signature")]
    Signature,
    #[error("SLH-DSA-SHA2-256f system randomness unavailable")]
    Randomness,
}

pub(crate) struct KeyPair {
    pub(crate) public: [u8; PUBLIC_KEY_BYTES],
    pub(crate) secret: Zeroizing<[u8; SECRET_KEY_BYTES]>,
}

/// Compressed 22-byte SLH-DSA SHA2 ADRS (FIPS 205 §11.2).
///
/// Layout:
/// - `[0]`: layer address (1 byte)
/// - `[1..9]`: tree address (8 bytes, big-endian)
/// - `[9]`: type (1 byte)
/// - `[10..14]`: key pair address (4 bytes, big-endian)
/// - `[14..18]`: chain address / tree height (4 bytes, big-endian)
/// - `[18..22]`: hash address / tree index (4 bytes, big-endian)
#[derive(Clone, Copy, Default)]
struct AdrsC([u8; 22]);

impl AdrsC {
    #[inline]
    fn set_layer_address(&mut self, layer: u32) {
        self.0[0] = layer as u8;
    }

    #[inline]
    fn set_tree_address(&mut self, tree: u64) {
        self.0[1..9].copy_from_slice(&tree.to_be_bytes());
    }

    #[inline]
    fn set_type_and_clear(&mut self, ty: u8) {
        self.0[9] = ty;
        self.0[10..22].fill(0);
    }

    #[inline]
    fn set_key_pair_address(&mut self, kp: u32) {
        self.0[10..14].copy_from_slice(&kp.to_be_bytes());
    }

    #[inline]
    fn set_chain_address(&mut self, chain: u32) {
        self.0[14..18].copy_from_slice(&chain.to_be_bytes());
    }

    #[inline]
    fn set_tree_height(&mut self, height: u32) {
        self.0[14..18].copy_from_slice(&height.to_be_bytes());
    }

    #[inline]
    fn set_tree_index(&mut self, index: u32) {
        self.0[18..22].copy_from_slice(&index.to_be_bytes());
    }
}

#[cfg(target_arch = "aarch64")]
mod armv8_sha256 {
    use core::arch::aarch64::{
        uint32x4_t, vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vreinterpretq_u8_u32,
        vrev32q_u8, vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
        vst1q_u8,
    };

    const IV: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    /// Total bit length of `PK.seed(32) || 0^32 || ADRS_c(22) || M(32)` = 118 bytes = 944 bits.
    const F_BITLEN_BE: [u8; 8] = (118u64 * 8).to_be_bytes();

    #[inline(always)]
    unsafe fn compress_block(
        abcd_in: uint32x4_t,
        efgh_in: uint32x4_t,
        block: &[u8; 64],
    ) -> (uint32x4_t, uint32x4_t) {
        let ptr = block.as_ptr();
        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr)));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16))));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32))));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48))));

        let mut abcd = abcd_in;
        let mut efgh = efgh_in;
        let kp = K.as_ptr();

        macro_rules! round4 {
            ($idx:expr, $m:expr) => {{
                let wk = vaddq_u32($m, vld1q_u32(kp.add($idx)));
                let tmp = abcd;
                abcd = vsha256hq_u32(abcd, efgh, wk);
                efgh = vsha256h2q_u32(efgh, tmp, wk);
            }};
        }
        macro_rules! sched {
            ($a:expr, $b:expr, $c:expr, $d:expr) => {{
                $a = vsha256su1q_u32(vsha256su0q_u32($a, $b), $c, $d);
            }};
        }

        round4!(0, m0);
        sched!(m0, m1, m2, m3);
        round4!(4, m1);
        sched!(m1, m2, m3, m0);
        round4!(8, m2);
        sched!(m2, m3, m0, m1);
        round4!(12, m3);
        sched!(m3, m0, m1, m2);

        round4!(16, m0);
        sched!(m0, m1, m2, m3);
        round4!(20, m1);
        sched!(m1, m2, m3, m0);
        round4!(24, m2);
        sched!(m2, m3, m0, m1);
        round4!(28, m3);
        sched!(m3, m0, m1, m2);

        round4!(32, m0);
        sched!(m0, m1, m2, m3);
        round4!(36, m1);
        sched!(m1, m2, m3, m0);
        round4!(40, m2);
        sched!(m2, m3, m0, m1);
        round4!(44, m3);
        sched!(m3, m0, m1, m2);

        round4!(48, m0);
        round4!(52, m1);
        round4!(56, m2);
        round4!(60, m3);

        (vaddq_u32(abcd, abcd_in), vaddq_u32(efgh, efgh_in))
    }

    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn midstate(pk_seed: &[u8; 32]) -> [u32; 8] {
        let mut block = [0u8; 64];
        block[..32].copy_from_slice(pk_seed);
        let abcd0 = vld1q_u32(IV.as_ptr());
        let efgh0 = vld1q_u32(IV.as_ptr().add(4));
        let (abcd, efgh) = compress_block(abcd0, efgh0, &block);
        let mut out = [0u32; 8];
        vst1q_u32(out.as_mut_ptr(), abcd);
        vst1q_u32(out.as_mut_ptr().add(4), efgh);
        out
    }

    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn f(mid: &[u32; 8], adrs: &[u8; 22], m1: &[u8; 32]) -> [u8; 32] {
        let mut block = zeroize::Zeroizing::new([0u8; 64]);
        block[..22].copy_from_slice(adrs);
        block[22..54].copy_from_slice(m1);
        block[54] = 0x80;
        block[56..64].copy_from_slice(&F_BITLEN_BE);

        let abcd_mid = vld1q_u32(mid.as_ptr());
        let efgh_mid = vld1q_u32(mid.as_ptr().add(4));
        let (abcd, efgh) = compress_block(abcd_mid, efgh_mid, &block);

        let mut out = [0u8; 32];
        vst1q_u8(out.as_mut_ptr(), vrev32q_u8(vreinterpretq_u8_u32(abcd)));
        vst1q_u8(
            out.as_mut_ptr().add(16),
            vrev32q_u8(vreinterpretq_u8_u32(efgh)),
        );
        out
    }

    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn chain(
        mid: &[u32; 8],
        x: [u8; 32],
        start: u32,
        steps: u32,
        adrs: &[u8; 22],
    ) -> [u8; 32] {
        if steps == 0 {
            return x;
        }
        let mut block = zeroize::Zeroizing::new([0u8; 64]);
        block[..22].copy_from_slice(adrs);
        block[22..54].copy_from_slice(&x);
        block[54] = 0x80;
        block[56..64].copy_from_slice(&F_BITLEN_BE);

        let abcd_mid = vld1q_u32(mid.as_ptr());
        let efgh_mid = vld1q_u32(mid.as_ptr().add(4));

        for j in start..(start + steps) {
            block[18..22].copy_from_slice(&j.to_be_bytes());
            let (abcd, efgh) = compress_block(abcd_mid, efgh_mid, &block);
            vst1q_u8(
                block.as_mut_ptr().add(22),
                vrev32q_u8(vreinterpretq_u8_u32(abcd)),
            );
            vst1q_u8(
                block.as_mut_ptr().add(38),
                vrev32q_u8(vreinterpretq_u8_u32(efgh)),
            );
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&block[22..54]);
        out
    }

    #[inline(always)]
    unsafe fn compress_block_2x(
        abcd_mid: uint32x4_t,
        efgh_mid: uint32x4_t,
        b0: &[u8; 64],
        b1: &[u8; 64],
    ) -> ((uint32x4_t, uint32x4_t), (uint32x4_t, uint32x4_t)) {
        let p0 = b0.as_ptr();
        let p1 = b1.as_ptr();
        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0)));
        let mut n0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1)));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0.add(16))));
        let mut n1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1.add(16))));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0.add(32))));
        let mut n2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1.add(32))));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p0.add(48))));
        let mut n3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p1.add(48))));

        let mut abcd0 = abcd_mid;
        let mut efgh0 = efgh_mid;
        let mut abcd1 = abcd_mid;
        let mut efgh1 = efgh_mid;
        let kp = K.as_ptr();

        macro_rules! round4_2x {
            ($idx:expr, $m:expr, $n:expr) => {{
                let kv = vld1q_u32(kp.add($idx));
                let wk0 = vaddq_u32($m, kv);
                let wk1 = vaddq_u32($n, kv);
                let t0 = abcd0;
                let t1 = abcd1;
                abcd0 = vsha256hq_u32(abcd0, efgh0, wk0);
                abcd1 = vsha256hq_u32(abcd1, efgh1, wk1);
                efgh0 = vsha256h2q_u32(efgh0, t0, wk0);
                efgh1 = vsha256h2q_u32(efgh1, t1, wk1);
            }};
        }
        macro_rules! sched_2x {
            ($a0:expr, $b0:expr, $c0:expr, $d0:expr, $a1:expr, $b1:expr, $c1:expr, $d1:expr) => {{
                $a0 = vsha256su1q_u32(vsha256su0q_u32($a0, $b0), $c0, $d0);
                $a1 = vsha256su1q_u32(vsha256su0q_u32($a1, $b1), $c1, $d1);
            }};
        }

        round4_2x!(0, m0, n0);
        sched_2x!(m0, m1, m2, m3, n0, n1, n2, n3);
        round4_2x!(4, m1, n1);
        sched_2x!(m1, m2, m3, m0, n1, n2, n3, n0);
        round4_2x!(8, m2, n2);
        sched_2x!(m2, m3, m0, m1, n2, n3, n0, n1);
        round4_2x!(12, m3, n3);
        sched_2x!(m3, m0, m1, m2, n3, n0, n1, n2);

        round4_2x!(16, m0, n0);
        sched_2x!(m0, m1, m2, m3, n0, n1, n2, n3);
        round4_2x!(20, m1, n1);
        sched_2x!(m1, m2, m3, m0, n1, n2, n3, n0);
        round4_2x!(24, m2, n2);
        sched_2x!(m2, m3, m0, m1, n2, n3, n0, n1);
        round4_2x!(28, m3, n3);
        sched_2x!(m3, m0, m1, m2, n3, n0, n1, n2);

        round4_2x!(32, m0, n0);
        sched_2x!(m0, m1, m2, m3, n0, n1, n2, n3);
        round4_2x!(36, m1, n1);
        sched_2x!(m1, m2, m3, m0, n1, n2, n3, n0);
        round4_2x!(40, m2, n2);
        sched_2x!(m2, m3, m0, m1, n2, n3, n0, n1);
        round4_2x!(44, m3, n3);
        sched_2x!(m3, m0, m1, m2, n3, n0, n1, n2);

        round4_2x!(48, m0, n0);
        round4_2x!(52, m1, n1);
        round4_2x!(56, m2, n2);
        round4_2x!(60, m3, n3);

        (
            (vaddq_u32(abcd0, abcd_mid), vaddq_u32(efgh0, efgh_mid)),
            (vaddq_u32(abcd1, abcd_mid), vaddq_u32(efgh1, efgh_mid)),
        )
    }

    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn chain_pair_full(
        mid: &[u32; 8],
        sk_seed: &[u8; 32],
        prf_adrs0: &[u8; 22],
        prf_adrs1: &[u8; 22],
        hash_adrs0: &[u8; 22],
        hash_adrs1: &[u8; 22],
        steps: u32,
    ) -> ([u8; 32], [u8; 32]) {
        let mut b0 = zeroize::Zeroizing::new([0u8; 64]);
        let mut b1 = zeroize::Zeroizing::new([0u8; 64]);
        b0[..22].copy_from_slice(prf_adrs0);
        b0[22..54].copy_from_slice(sk_seed);
        b0[54] = 0x80;
        b0[56..64].copy_from_slice(&F_BITLEN_BE);

        b1[..22].copy_from_slice(prf_adrs1);
        b1[22..54].copy_from_slice(sk_seed);
        b1[54] = 0x80;
        b1[56..64].copy_from_slice(&F_BITLEN_BE);

        let abcd_mid = vld1q_u32(mid.as_ptr());
        let efgh_mid = vld1q_u32(mid.as_ptr().add(4));

        // Step 0: PRF for both chains in parallel.
        let ((a0, e0), (a1, e1)) = compress_block_2x(abcd_mid, efgh_mid, &b0, &b1);
        b0[..22].copy_from_slice(hash_adrs0);
        b1[..22].copy_from_slice(hash_adrs1);
        vst1q_u8(
            b0.as_mut_ptr().add(22),
            vrev32q_u8(vreinterpretq_u8_u32(a0)),
        );
        vst1q_u8(
            b0.as_mut_ptr().add(38),
            vrev32q_u8(vreinterpretq_u8_u32(e0)),
        );
        vst1q_u8(
            b1.as_mut_ptr().add(22),
            vrev32q_u8(vreinterpretq_u8_u32(a1)),
        );
        vst1q_u8(
            b1.as_mut_ptr().add(38),
            vrev32q_u8(vreinterpretq_u8_u32(e1)),
        );

        for j in 0..steps {
            let jb = j.to_be_bytes();
            b0[18..22].copy_from_slice(&jb);
            b1[18..22].copy_from_slice(&jb);
            let ((a0, e0), (a1, e1)) = compress_block_2x(abcd_mid, efgh_mid, &b0, &b1);
            vst1q_u8(
                b0.as_mut_ptr().add(22),
                vrev32q_u8(vreinterpretq_u8_u32(a0)),
            );
            vst1q_u8(
                b0.as_mut_ptr().add(38),
                vrev32q_u8(vreinterpretq_u8_u32(e0)),
            );
            vst1q_u8(
                b1.as_mut_ptr().add(22),
                vrev32q_u8(vreinterpretq_u8_u32(a1)),
            );
            vst1q_u8(
                b1.as_mut_ptr().add(38),
                vrev32q_u8(vreinterpretq_u8_u32(e1)),
            );
        }

        let mut o0 = [0u8; 32];
        let mut o1 = [0u8; 32];
        o0.copy_from_slice(&b0[22..54]);
        o1.copy_from_slice(&b1[22..54]);
        (o0, o1)
    }
}

/// Precomputed SHA-256 and SHA-512 midstates after absorbing `PK.seed || 0^pad`.
///
/// Every `F`, `PRF`, `H`, and `T_l` call in SLH-DSA-SHA2-256f begins with an
/// identical 64-byte (`PK.seed || 0^32`) or 128-byte (`PK.seed || 0^96`) block.
/// Precomputing those first-block compressions once per operation halves the
/// SHA-2 compression count for `F`, `PRF`, and `H`.
struct Sha2Ctx {
    sha256_mid: Sha256,
    sha512_mid: Sha512,
    #[cfg(target_arch = "aarch64")]
    sha256_armv8_mid: Option<[u32; 8]>,
}

impl Sha2Ctx {
    fn new(pk_seed: &[u8; N]) -> Self {
        let mut block256 = [0u8; 64];
        block256[..N].copy_from_slice(pk_seed);
        let mut sha256_mid = Sha256::new();
        sha256_mid.update(block256);

        let mut block512 = [0u8; 128];
        block512[..N].copy_from_slice(pk_seed);
        let mut sha512_mid = Sha512::new();
        sha512_mid.update(block512);

        #[cfg(target_arch = "aarch64")]
        let sha256_armv8_mid = if std::arch::is_aarch64_feature_detected!("sha2") {
            // SAFETY: Runtime feature check confirmed ARMv8 SHA-256 support.
            Some(unsafe { armv8_sha256::midstate(pk_seed) })
        } else {
            None
        };

        Self {
            sha256_mid,
            sha512_mid,
            #[cfg(target_arch = "aarch64")]
            sha256_armv8_mid,
        }
    }

    #[inline]
    fn f(&self, adrs: &AdrsC, m1: &[u8; N]) -> [u8; N] {
        #[cfg(target_arch = "aarch64")]
        if let Some(ref mid) = self.sha256_armv8_mid {
            // SAFETY: `sha256_armv8_mid` is only `Some` when ARMv8 `sha2` is present.
            return unsafe { armv8_sha256::f(mid, &adrs.0, m1) };
        }
        let mut buf = Zeroizing::new([0u8; 22 + N]);
        buf[..22].copy_from_slice(&adrs.0);
        buf[22..].copy_from_slice(m1);
        let mut h = self.sha256_mid.clone();
        h.update(&buf[..]);
        h.finalize().into()
    }

    #[inline]
    fn prf(&self, sk_seed: &[u8; N], adrs: &AdrsC) -> [u8; N] {
        self.f(adrs, sk_seed)
    }

    #[inline]
    fn chain(&self, x: [u8; N], start: u32, steps: u32, adrs: &AdrsC) -> [u8; N] {
        #[cfg(target_arch = "aarch64")]
        if let Some(ref mid) = self.sha256_armv8_mid {
            // SAFETY: `sha256_armv8_mid` is only `Some` when ARMv8 `sha2` is present.
            return unsafe { armv8_sha256::chain(mid, x, start, steps, &adrs.0) };
        }
        let mut buf = Zeroizing::new([0u8; 22 + N]);
        buf[..22].copy_from_slice(&adrs.0);
        buf[22..].copy_from_slice(&x);
        for j in start..(start + steps) {
            buf[18..22].copy_from_slice(&j.to_be_bytes());
            let mut h = self.sha256_mid.clone();
            h.update(&buf[..]);
            let out = h.finalize();
            buf[22..].copy_from_slice(&out);
        }
        let mut res = [0u8; N];
        res.copy_from_slice(&buf[22..]);
        res
    }

    #[inline]
    fn h(&self, adrs: &AdrsC, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut buf = [0u8; 22 + 2 * N];
        buf[..22].copy_from_slice(&adrs.0);
        buf[22..22 + N].copy_from_slice(left);
        buf[22 + N..].copy_from_slice(right);
        let mut h = self.sha512_mid.clone();
        h.update(buf);
        let out = h.finalize();
        let mut res = [0u8; N];
        res.copy_from_slice(&out[..N]);
        res
    }

    #[inline]
    fn t_l(&self, adrs: &AdrsC, flat: &[u8]) -> [u8; N] {
        let mut h = self.sha512_mid.clone();
        h.update(adrs.0);
        h.update(flat);
        let out = h.finalize();
        let mut res = [0u8; N];
        res.copy_from_slice(&out[..N]);
        res
    }
}

/// Overwrite the stack frame used by secret-bearing SHA-2 calls (FIPS 205 §3.1).
#[inline(never)]
fn scrub_hash_stack() {
    let mut area = [0u64; 256];
    area.zeroize();
    let _ = core::hint::black_box(&area);
}

fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], ctx: &[u8], message: &[u8]) -> [u8; N] {
    let mut pad = Zeroizing::new([0x36u8; 128]);
    for (p, &k) in pad.iter_mut().zip(sk_prf.iter()) {
        *p ^= k;
    }
    let mut inner = Sha512::new();
    inner.update(&pad[..]);
    inner.update(opt_rand);
    inner.update([0u8, ctx.len() as u8]);
    inner.update(ctx);
    inner.update(message);
    let inner_digest = inner.finalize();

    for p in pad.iter_mut() {
        *p ^= 0x6a;
    }
    let mut outer = Sha512::new();
    outer.update(&pad[..]);
    outer.update(inner_digest);
    let full = outer.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

fn h_msg(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], ctx: &[u8], message: &[u8]) -> [u8; M] {
    let mut h1 = Sha512::new();
    h1.update(r);
    h1.update(pk_seed);
    h1.update(pk_root);
    h1.update([0u8, ctx.len() as u8]);
    h1.update(ctx);
    h1.update(message);
    let digest1 = h1.finalize();

    // M = 49 <= 64, so MGF1-SHA512 needs only counter = 0.
    let mut h2 = Sha512::new();
    h2.update(r);
    h2.update(pk_seed);
    h2.update(digest1);
    h2.update(0u32.to_be_bytes());
    let mgf = h2.finalize();
    let mut out = [0u8; M];
    out.copy_from_slice(&mgf[..M]);
    out
}

#[inline]
fn wots_digits_and_csum(msg: &[u8; N]) -> [u8; LEN] {
    let mut digits = [0u8; LEN];
    let mut csum: u32 = 0;
    for i in 0..N {
        let hi = msg[i] >> 4;
        let lo = msg[i] & 0x0f;
        digits[2 * i] = hi;
        digits[2 * i + 1] = lo;
        csum += (W as u32 - 1 - hi as u32) + (W as u32 - 1 - lo as u32);
    }
    digits[64] = ((csum >> 8) & 0x0f) as u8;
    digits[65] = ((csum >> 4) & 0x0f) as u8;
    digits[66] = (csum & 0x0f) as u8;
    digits
}

fn fors_indices(md: &[u8]) -> [u32; K] {
    let mut out = [0u32; K];
    let mut inn = 0usize;
    let mut bits = 0u32;
    let mut total = 0u32;
    for slot in &mut out {
        while bits < A as u32 {
            total = (total << 8) | u32::from(md[inn]);
            inn += 1;
            bits += 8;
        }
        bits -= A as u32;
        *slot = (total >> bits) & ((1u32 << A) - 1);
    }
    out
}

fn wots_pk_gen(ctx: &Sha2Ctx, sk_seed: &[u8; N], layer: u32, tree: u64, kp: u32) -> [u8; N] {
    let mut sk_adrs = AdrsC::default();
    sk_adrs.set_layer_address(layer);
    sk_adrs.set_tree_address(tree);
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    let mut hash_adrs = AdrsC::default();
    hash_adrs.set_layer_address(layer);
    hash_adrs.set_tree_address(tree);
    hash_adrs.set_type_and_clear(WOTS_HASH);
    hash_adrs.set_key_pair_address(kp);

    let mut tmp = [0u8; LEN * N];
    #[cfg(target_arch = "aarch64")]
    let mut start_chain = 0usize;
    #[cfg(not(target_arch = "aarch64"))]
    let start_chain = 0usize;

    #[cfg(target_arch = "aarch64")]
    if let Some(ref mid) = ctx.sha256_armv8_mid {
        let mut sk_adrs1 = sk_adrs;
        let mut hash_adrs1 = hash_adrs;
        let mut i = 0usize;
        while i + 1 < LEN {
            sk_adrs.set_chain_address(i as u32);
            sk_adrs1.set_chain_address((i + 1) as u32);
            hash_adrs.set_chain_address(i as u32);
            hash_adrs1.set_chain_address((i + 1) as u32);
            // SAFETY: `sha256_armv8_mid` is only `Some` when ARMv8 `sha2` is present.
            let (pk0, pk1) = unsafe {
                armv8_sha256::chain_pair_full(
                    mid,
                    sk_seed,
                    &sk_adrs.0,
                    &sk_adrs1.0,
                    &hash_adrs.0,
                    &hash_adrs1.0,
                    (W - 1) as u32,
                )
            };
            tmp[i * N..(i + 1) * N].copy_from_slice(&pk0);
            tmp[(i + 1) * N..(i + 2) * N].copy_from_slice(&pk1);
            i += 2;
        }
        start_chain = i;
    }

    let mut sk = Zeroizing::new([0u8; N]);
    for i in start_chain..LEN {
        sk_adrs.set_chain_address(i as u32);
        *sk = ctx.prf(sk_seed, &sk_adrs);
        hash_adrs.set_chain_address(i as u32);
        let pk_i = ctx.chain(*sk, 0, (W - 1) as u32, &hash_adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&pk_i);
    }

    let mut pk_adrs = AdrsC::default();
    pk_adrs.set_layer_address(layer);
    pk_adrs.set_tree_address(tree);
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(kp);
    ctx.t_l(&pk_adrs, &tmp)
}

/// Computes both the WOTS+ signature (written to `sig_out`) and the WOTS+
/// public key in a single pass. Every chain runs all `W - 1` steps so signing
/// time is independent of the message digits.
fn wots_sign_and_pk(
    ctx: &Sha2Ctx,
    msg: &[u8; N],
    sk_seed: &[u8; N],
    layer: u32,
    tree: u64,
    kp: u32,
    sig_out: &mut [u8],
) -> [u8; N] {
    let digits = wots_digits_and_csum(msg);

    let mut sk_adrs = AdrsC::default();
    sk_adrs.set_layer_address(layer);
    sk_adrs.set_tree_address(tree);
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    let mut hash_adrs = AdrsC::default();
    hash_adrs.set_layer_address(layer);
    hash_adrs.set_tree_address(tree);
    hash_adrs.set_type_and_clear(WOTS_HASH);
    hash_adrs.set_key_pair_address(kp);

    let mut tmp = [0u8; LEN * N];
    let mut sk = Zeroizing::new([0u8; N]);
    for (i, &d) in digits.iter().enumerate() {
        let steps = u32::from(d);
        sk_adrs.set_chain_address(i as u32);
        *sk = ctx.prf(sk_seed, &sk_adrs);
        hash_adrs.set_chain_address(i as u32);
        let sig_i = ctx.chain(*sk, 0, steps, &hash_adrs);
        sig_out[i * N..(i + 1) * N].copy_from_slice(&sig_i);
        let pk_i = ctx.chain(sig_i, steps, (W as u32 - 1) - steps, &hash_adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&pk_i);
    }

    let mut pk_adrs = AdrsC::default();
    pk_adrs.set_layer_address(layer);
    pk_adrs.set_tree_address(tree);
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(kp);
    ctx.t_l(&pk_adrs, &tmp)
}

fn wots_pk_from_sig(
    ctx: &Sha2Ctx,
    sig_wots: &[u8],
    msg: &[u8; N],
    layer: u32,
    tree: u64,
    kp: u32,
) -> [u8; N] {
    let digits = wots_digits_and_csum(msg);
    let mut hash_adrs = AdrsC::default();
    hash_adrs.set_layer_address(layer);
    hash_adrs.set_tree_address(tree);
    hash_adrs.set_type_and_clear(WOTS_HASH);
    hash_adrs.set_key_pair_address(kp);

    let mut tmp = [0u8; LEN * N];
    for (i, &d) in digits.iter().enumerate() {
        let start = u32::from(d);
        hash_adrs.set_chain_address(i as u32);
        let mut sig_i = [0u8; N];
        sig_i.copy_from_slice(&sig_wots[i * N..(i + 1) * N]);
        let pk_i = ctx.chain(sig_i, start, (W as u32 - 1) - start, &hash_adrs);
        tmp[i * N..(i + 1) * N].copy_from_slice(&pk_i);
    }

    let mut pk_adrs = AdrsC::default();
    pk_adrs.set_layer_address(layer);
    pk_adrs.set_tree_address(tree);
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(kp);
    ctx.t_l(&pk_adrs, &tmp)
}

fn xmss_root(ctx: &Sha2Ctx, sk_seed: &[u8; N], layer: u32, tree: u64) -> [u8; N] {
    let mut tree_adrs = AdrsC::default();
    tree_adrs.set_layer_address(layer);
    tree_adrs.set_tree_address(tree);
    tree_adrs.set_type_and_clear(TREE);

    let mut stack = [[0u8; N]; HP + 1];
    let mut heights = [0u32; HP + 1];
    let mut top = 0usize;

    for leaf in 0..(1u32 << HP) {
        let mut node = wots_pk_gen(ctx, sk_seed, layer, tree, leaf);
        let mut h = 0u32;
        let mut idx = leaf;
        while top > 0 && heights[top - 1] == h {
            top -= 1;
            h += 1;
            idx >>= 1;
            tree_adrs.set_tree_height(h);
            tree_adrs.set_tree_index(idx);
            node = ctx.h(&tree_adrs, &stack[top], &node);
        }
        stack[top] = node;
        heights[top] = h;
        top += 1;
    }
    stack[0]
}

/// Computes the XMSS signature (WOTS+ sig + auth path) directly into `sig_out`
/// and returns the XMSS tree root in a single iterative pass.
fn xmss_sign_and_root(
    ctx: &Sha2Ctx,
    msg: &[u8; N],
    sk_seed: &[u8; N],
    idx_leaf: u32,
    layer: u32,
    tree: u64,
    sig_out: &mut [u8],
) -> [u8; N] {
    let (sig_wots_out, auth_out) = sig_out.split_at_mut(LEN * N);

    let mut tree_adrs = AdrsC::default();
    tree_adrs.set_layer_address(layer);
    tree_adrs.set_tree_address(tree);
    tree_adrs.set_type_and_clear(TREE);

    let mut stack = [[0u8; N]; HP + 1];
    let mut heights = [0u32; HP + 1];
    let mut top = 0usize;

    for leaf in 0..(1u32 << HP) {
        let mut node = if leaf == idx_leaf {
            wots_sign_and_pk(ctx, msg, sk_seed, layer, tree, leaf, sig_wots_out)
        } else {
            wots_pk_gen(ctx, sk_seed, layer, tree, leaf)
        };
        let mut h = 0u32;
        let mut idx = leaf;
        if idx == (idx_leaf ^ 1) {
            auth_out[0..N].copy_from_slice(&node);
        }
        while top > 0 && heights[top - 1] == h {
            top -= 1;
            h += 1;
            idx >>= 1;
            tree_adrs.set_tree_height(h);
            tree_adrs.set_tree_index(idx);
            node = ctx.h(&tree_adrs, &stack[top], &node);
            if (h as usize) < HP && idx == ((idx_leaf >> h) ^ 1) {
                let off = (h as usize) * N;
                auth_out[off..off + N].copy_from_slice(&node);
            }
        }
        stack[top] = node;
        heights[top] = h;
        top += 1;
    }
    stack[0]
}

fn xmss_pk_from_sig(
    ctx: &Sha2Ctx,
    idx_leaf: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    layer: u32,
    tree: u64,
) -> [u8; N] {
    let (sig_wots, auth) = sig_xmss.split_at(LEN * N);
    let mut node = wots_pk_from_sig(ctx, sig_wots, msg, layer, tree, idx_leaf);

    let mut tree_adrs = AdrsC::default();
    tree_adrs.set_layer_address(layer);
    tree_adrs.set_tree_address(tree);
    tree_adrs.set_type_and_clear(TREE);

    let mut tree_idx = idx_leaf;
    for k in 0..HP {
        tree_adrs.set_tree_height((k + 1) as u32);
        let mut auth_k = [0u8; N];
        auth_k.copy_from_slice(&auth[k * N..(k + 1) * N]);
        let is_right = ((idx_leaf >> k) & 1) != 0;
        tree_idx >>= 1;
        tree_adrs.set_tree_index(tree_idx);
        node = if is_right {
            ctx.h(&tree_adrs, &auth_k, &node)
        } else {
            ctx.h(&tree_adrs, &node, &auth_k)
        };
    }
    node
}

/// Computes the FORS signature directly into `sig_fors_out` and returns the
/// FORS public key in a single iterative treehash pass per tree.
fn fors_sign_and_pk(
    ctx: &Sha2Ctx,
    md: &[u8],
    sk_seed: &[u8; N],
    tree_addr: u64,
    kp: u32,
    sig_fors_out: &mut [u8],
) -> [u8; N] {
    let indices = fors_indices(md);
    let mut roots = [0u8; K * N];

    let mut prf_adrs = AdrsC::default();
    prf_adrs.set_tree_address(tree_addr);
    prf_adrs.set_type_and_clear(FORS_PRF);
    prf_adrs.set_key_pair_address(kp);

    let mut tree_adrs = AdrsC::default();
    tree_adrs.set_tree_address(tree_addr);
    tree_adrs.set_type_and_clear(FORS_TREE);
    tree_adrs.set_key_pair_address(kp);

    let mut sk = Zeroizing::new([0u8; N]);
    let mut stack = [[0u8; N]; A + 1];
    let mut heights = [0u32; A + 1];

    let tree_stride = (1 + A) * N;
    for (i, &target) in indices.iter().enumerate() {
        let i_u32 = i as u32;
        let tree_out = &mut sig_fors_out[i * tree_stride..(i + 1) * tree_stride];
        let mut top = 0usize;

        for leaf in 0..(1u32 << A) {
            let global_idx = (i_u32 << A) + leaf;
            prf_adrs.set_tree_index(global_idx);
            *sk = ctx.prf(sk_seed, &prf_adrs);
            if leaf == target {
                tree_out[..N].copy_from_slice(&sk[..]);
            }

            tree_adrs.set_tree_height(0);
            tree_adrs.set_tree_index(global_idx);
            let mut node = ctx.f(&tree_adrs, &sk);

            let mut h = 0u32;
            let mut idx = leaf;
            if idx == (target ^ 1) {
                tree_out[N..2 * N].copy_from_slice(&node);
            }
            while top > 0 && heights[top - 1] == h {
                top -= 1;
                h += 1;
                idx >>= 1;
                tree_adrs.set_tree_height(h);
                tree_adrs.set_tree_index((i_u32 << (A as u32 - h)) + idx);
                node = ctx.h(&tree_adrs, &stack[top], &node);
                if (h as usize) < A && idx == ((target >> h) ^ 1) {
                    let off = (1 + h as usize) * N;
                    tree_out[off..off + N].copy_from_slice(&node);
                }
            }
            stack[top] = node;
            heights[top] = h;
            top += 1;
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&stack[0]);
        scrub_hash_stack();
    }

    let mut pk_adrs = AdrsC::default();
    pk_adrs.set_tree_address(tree_addr);
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair_address(kp);
    ctx.t_l(&pk_adrs, &roots)
}

fn fors_pk_from_sig(ctx: &Sha2Ctx, sig_fors: &[u8], md: &[u8], tree_addr: u64, kp: u32) -> [u8; N] {
    let indices = fors_indices(md);
    let mut roots = [0u8; K * N];

    let mut tree_adrs = AdrsC::default();
    tree_adrs.set_tree_address(tree_addr);
    tree_adrs.set_type_and_clear(FORS_TREE);
    tree_adrs.set_key_pair_address(kp);

    let tree_stride = (1 + A) * N;
    for (i, &target) in indices.iter().enumerate() {
        let i_u32 = i as u32;
        let tree_sig = &sig_fors[i * tree_stride..(i + 1) * tree_stride];
        let mut sk = [0u8; N];
        sk.copy_from_slice(&tree_sig[..N]);

        let mut tree_idx = (i_u32 << A) + target;
        tree_adrs.set_tree_height(0);
        tree_adrs.set_tree_index(tree_idx);
        let mut node = ctx.f(&tree_adrs, &sk);

        for j in 0..A {
            tree_adrs.set_tree_height((j + 1) as u32);
            let mut auth_j = [0u8; N];
            auth_j.copy_from_slice(&tree_sig[(1 + j) * N..(2 + j) * N]);
            let is_right = ((target >> j) & 1) != 0;
            tree_idx >>= 1;
            tree_adrs.set_tree_index(tree_idx);
            node = if is_right {
                ctx.h(&tree_adrs, &auth_j, &node)
            } else {
                ctx.h(&tree_adrs, &node, &auth_j)
            };
        }
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }

    let mut pk_adrs = AdrsC::default();
    pk_adrs.set_tree_address(tree_addr);
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair_address(kp);
    ctx.t_l(&pk_adrs, &roots)
}

fn keygen_from_seed(sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> KeyPair {
    let ctx = Sha2Ctx::new(pk_seed);
    let pk_root = xmss_root(&ctx, sk_seed, (D - 1) as u32, 0);
    scrub_hash_stack();

    let mut public = [0u8; PUBLIC_KEY_BYTES];
    public[..N].copy_from_slice(pk_seed);
    public[N..].copy_from_slice(&pk_root);

    let mut secret = Zeroizing::new([0u8; SECRET_KEY_BYTES]);
    secret[..N].copy_from_slice(sk_seed);
    secret[N..2 * N].copy_from_slice(sk_prf);
    secret[2 * N..3 * N].copy_from_slice(pk_seed);
    secret[3 * N..].copy_from_slice(&pk_root);

    KeyPair { public, secret }
}

fn sign_with_opt_rand(
    secret_key: &[u8; SECRET_KEY_BYTES],
    message: &[u8],
    ctx_bytes: &[u8],
    opt_rand: &[u8; N],
) -> Result<Vec<u8>, Error> {
    let sk_seed: &[u8; N] = secret_key[..N].try_into().unwrap();
    let sk_prf: &[u8; N] = secret_key[N..2 * N].try_into().unwrap();
    let pk_seed: &[u8; N] = secret_key[2 * N..3 * N].try_into().unwrap();
    let pk_root: &[u8; N] = secret_key[3 * N..].try_into().unwrap();

    let ctx = Sha2Ctx::new(pk_seed);
    let mut sig = vec![0u8; SIGNATURE_BYTES];

    let r = prf_msg(sk_prf, opt_rand, ctx_bytes, message);
    sig[..N].copy_from_slice(&r);

    let digest = h_msg(&r, pk_seed, pk_root, ctx_bytes, message);
    let md = &digest[..40];
    let mut idx_tree = u64::from_be_bytes(digest[40..48].try_into().unwrap());
    let mut idx_leaf = u32::from(digest[48] & ((1u8 << HP) - 1));

    let fors_len = K * (1 + A) * N;
    let pk_fors = fors_sign_and_pk(
        &ctx,
        md,
        sk_seed,
        idx_tree,
        idx_leaf,
        &mut sig[N..N + fors_len],
    );

    let xmss_stride = (LEN + HP) * N;
    let mut root = pk_fors;
    let mut offset = N + fors_len;
    for layer in 0..D as u32 {
        root = xmss_sign_and_root(
            &ctx,
            &root,
            sk_seed,
            idx_leaf,
            layer,
            idx_tree,
            &mut sig[offset..offset + xmss_stride],
        );
        offset += xmss_stride;
        idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
        idx_tree >>= HP;
    }
    let valid_root = bool::from(root.ct_eq(pk_root));
    scrub_hash_stack();
    if !valid_root {
        return Err(Error::SecretKey);
    }
    Ok(sig)
}

pub(crate) fn keypair() -> Result<KeyPair, Error> {
    let mut sk_seed = Zeroizing::new([0u8; N]);
    let mut sk_prf = Zeroizing::new([0u8; N]);
    let mut pk_seed = [0u8; N];
    OsRng
        .try_fill_bytes(&mut sk_seed[..])
        .map_err(|_| Error::Randomness)?;
    OsRng
        .try_fill_bytes(&mut sk_prf[..])
        .map_err(|_| Error::Randomness)?;
    OsRng
        .try_fill_bytes(&mut pk_seed)
        .map_err(|_| Error::Randomness)?;
    Ok(keygen_from_seed(&sk_seed, &sk_prf, &pk_seed))
}

pub(crate) fn sign(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let bytes = <&[u8; SECRET_KEY_BYTES]>::try_from(secret_key).map_err(|_| Error::SecretKey)?;
    let mut opt_rand = Zeroizing::new([0u8; N]);
    OsRng
        .try_fill_bytes(&mut opt_rand[..])
        .map_err(|_| Error::Randomness)?;
    sign_with_opt_rand(bytes, message, CONTEXT, &opt_rand)
}

pub(crate) fn verify(public_key: &[u8], signature: &[u8], message: &[u8]) -> Result<(), Error> {
    let pk: &[u8; PUBLIC_KEY_BYTES] = public_key.try_into().map_err(|_| Error::PublicKey)?;
    let sig: &[u8; SIGNATURE_BYTES] = signature.try_into().map_err(|_| Error::Signature)?;
    let pk_seed: &[u8; N] = pk[..N].try_into().unwrap();
    let pk_root: &[u8; N] = pk[N..].try_into().unwrap();
    let r: &[u8; N] = sig[..N].try_into().unwrap();

    let ctx = Sha2Ctx::new(pk_seed);
    let digest = h_msg(r, pk_seed, pk_root, CONTEXT, message);
    let md = &digest[..40];
    let mut idx_tree = u64::from_be_bytes(digest[40..48].try_into().unwrap());
    let mut idx_leaf = u32::from(digest[48] & ((1u8 << HP) - 1));

    let fors_len = K * (1 + A) * N;
    let mut node = fors_pk_from_sig(&ctx, &sig[N..N + fors_len], md, idx_tree, idx_leaf);

    let xmss_stride = (LEN + HP) * N;
    let mut offset = N + fors_len;
    for layer in 0..D as u32 {
        node = xmss_pk_from_sig(
            &ctx,
            idx_leaf,
            &sig[offset..offset + xmss_stride],
            &node,
            layer,
            idx_tree,
        );
        offset += xmss_stride;
        idx_leaf = (idx_tree & ((1u64 << HP) - 1)) as u32;
        idx_tree >>= HP;
    }

    bool::from(node.ct_eq(pk_root))
        .then_some(())
        .ok_or(Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::traits::{KeyGen, SerDes, Signer, Verifier};

    #[test]
    fn slh_sha2_256f_matches_nist_acvp_keygen_vector() {
        // ACVP-Server 975de31eb83d87039ec88934fdc47d8c312b892d,
        // SLH-DSA-keyGen-FIPS205/internalProjection.json, tgId 11, tcId 101.
        let decode = |hex| <[u8; 32]>::try_from(hex::decode(hex).unwrap()).unwrap();
        let sk_seed = decode("18523702A0FE2C9E488948B127185BAB93D3F02C3D7C23A1B379F762DE0509E5");
        let sk_prf = decode("6AB0D9F93540BD809D1D2E8A050440AA81E853750470E2B00C959DBD3BE40E2B");
        let pk_seed = decode("D7125F5D00BA47F1FC8D4C32C2F57C444BD384D7CE770BC50DD5980C1D1264D0");
        let root = decode("0AD5197FFCBAAFE11B1E413F26ADB1504CE1C3F5C40C1DCDA14E99FD126D5B81");

        let (ref_pk, ref_sk) = algorithm::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        let fast = keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(fast.public.as_slice(), [pk_seed, root].concat());
        assert_eq!(
            fast.secret.as_slice(),
            [sk_seed, sk_prf, pk_seed, root].concat()
        );
        assert_eq!(fast.public, ref_pk.into_bytes());
        assert_eq!(*fast.secret, ref_sk.into_bytes());
    }

    #[test]
    fn slh_signatures_bind_message_and_context() {
        let keys = keypair().unwrap();
        let message = b"server identity transcript";
        let signature = sign(&keys.secret[..], message).unwrap();
        assert_eq!(keys.public.len(), 64);
        assert_eq!(keys.secret.len(), 128);
        assert_eq!(signature.len(), 49_856);
        verify(&keys.public, &signature, message).unwrap();
        assert!(verify(&keys.public, &signature, b"other transcript").is_err());
        assert!(verify(&keys.public, &signature[..SIGNATURE_BYTES - 1], message).is_err());

        let verifier = algorithm::PublicKey::try_from_bytes(keys.public).unwrap();
        assert!(verifier.verify(message, signature.as_slice().try_into().unwrap(), CONTEXT));
        assert!(!verifier.verify(message, signature.as_slice().try_into().unwrap(), b""));
    }

    #[test]
    fn slh_deterministic_sign_matches_fips205_byte_for_byte() {
        let decode = |hex| <[u8; 32]>::try_from(hex::decode(hex).unwrap()).unwrap();
        let sk_seed = decode("18523702A0FE2C9E488948B127185BAB93D3F02C3D7C23A1B379F762DE0509E5");
        let sk_prf = decode("6AB0D9F93540BD809D1D2E8A050440AA81E853750470E2B00C959DBD3BE40E2B");
        let pk_seed = decode("D7125F5D00BA47F1FC8D4C32C2F57C444BD384D7CE770BC50DD5980C1D1264D0");

        let keys = keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        let ref_sk = algorithm::PrivateKey::try_from_bytes(*keys.secret).unwrap();
        let message = b"deterministic cross-verification transcript";

        // Deterministic mode uses opt_rand = pk_seed.
        let ref_sig = ref_sk
            .try_sign_with_rng(&mut OsRng, message, CONTEXT, false)
            .unwrap();
        let fast_sig = sign_with_opt_rand(&keys.secret, message, CONTEXT, &pk_seed).unwrap();
        assert_eq!(fast_sig.as_slice(), ref_sig.as_slice());

        // Cross-verify: fips205-produced signature verified by our verifier.
        verify(&keys.public, &ref_sig, message).unwrap();
    }

    #[test]
    fn slh_sign_rejects_corrupted_public_root() {
        let keys = keypair().unwrap();
        let mut corrupted = *keys.secret;
        corrupted[SECRET_KEY_BYTES - 1] ^= 0x01;
        assert!(matches!(
            sign(&corrupted, b"corrupted root test"),
            Err(Error::SecretKey)
        ));
    }
}
