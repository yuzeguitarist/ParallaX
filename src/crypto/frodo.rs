use frodo_kem_rs::{
    hazmat::{
        CiphertextRef, DecryptionKeyRef, EncryptionKeyRef, Expanded, FrodoKem1344Aes, Kem, Params,
        Sample,
    },
    Algorithm,
};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use zeroize::Zeroizing;

pub(crate) use frodo_kem_rs::DecryptionKey as SecretKey;

const ALGORITHM: Algorithm = Algorithm::FrodoKem1344Aes;
const SEED_BYTES: usize = ALGORITHM.params().key_seed_length;
const MESSAGE_BYTES: usize = ALGORITHM.params().message_length;
const SALT_BYTES: usize = ALGORITHM.params().salt_length;
pub(crate) const PUBLIC_KEY_BYTES: usize = ALGORITHM.params().encryption_key_length;
pub(crate) const CIPHERTEXT_BYTES: usize = ALGORITHM.params().ciphertext_length;

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("FrodoKEM-1344-AES system randomness unavailable")]
    Randomness,
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    #[error("FrodoKEM-1344-AES cannot run with a partial ARM SHA-3 extension")]
    UnsupportedCpu,
    #[error("FrodoKEM-1344-AES provider failure")]
    Provider(#[from] frodo_kem_rs::Error),
}

pub(crate) struct KeyPair {
    pub(crate) public: Vec<u8>,
    pub(crate) secret: SecretKey,
}

/// FrodoKEM-1344-AES with hardware-accelerated AES-128-ECB matrix expansion and
/// SIMD-friendly matrix products for key generation, encapsulation, and
/// decapsulation.
///
/// All matrix products use wrapping 16-bit arithmetic with no secret-dependent
/// branches or indices. Known-answer and differential tests verify byte-for-byte
/// equivalence with `frodo-kem-rs`.
#[derive(Default)]
struct OptimizedFrodo(FrodoKem1344Aes);

impl Params for OptimizedFrodo {
    type Shake = <FrodoKem1344Aes as Params>::Shake;

    const N: usize = FrodoKem1344Aes::N;
    const LOG_Q: usize = FrodoKem1344Aes::LOG_Q;
    const EXTRACTED_BITS: usize = FrodoKem1344Aes::EXTRACTED_BITS;
    const CDF_TABLE: &'static [u16] = FrodoKem1344Aes::CDF_TABLE;
    const CLAIMED_NIST_LEVEL: usize = FrodoKem1344Aes::CLAIMED_NIST_LEVEL;
    const SHARED_SECRET_LENGTH: usize = FrodoKem1344Aes::SHARED_SECRET_LENGTH;
    const BYTES_SEED_SE: usize = FrodoKem1344Aes::BYTES_SEED_SE;
    const BYTES_SALT: usize = FrodoKem1344Aes::BYTES_SALT;
}

impl Expanded for OptimizedFrodo {
    const METHOD: &'static str = FrodoKem1344Aes::METHOD;

    fn expand_a_rows(&self, seed_a: &[u8], n: usize, f: &mut dyn FnMut(usize, &[u16])) {
        self.0.expand_a_rows(seed_a, n, f);
    }
}

impl Sample for OptimizedFrodo {
    fn sample(&self, s: &mut [u16]) {
        self.0.sample(s);
    }
}

/// Compute `out[c] = e[c] + dot(row, s[c])` for all 8 columns of `s` in a single
/// pass over `row`, using 8 independent 8-lane accumulators to saturate SIMD
/// pipelines and break the RAW dependency chain.
#[inline]
fn dot8_add(
    row: &[u16; FrodoKem1344Aes::N],
    cols: &[[u16; FrodoKem1344Aes::N]; 8],
    e: &[u16; 8],
) -> [u16; 8] {
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{vaddvq_u16, vdupq_n_u16, vld1q_u16, vmlaq_u16};
        // SAFETY: NEON is mandatory on aarch64. `N = 1344` is an exact multiple of 8,
        // and all pointers stay strictly within `[0..N)`.
        unsafe {
            let mut a0 = vdupq_n_u16(0);
            let mut a1 = vdupq_n_u16(0);
            let mut a2 = vdupq_n_u16(0);
            let mut a3 = vdupq_n_u16(0);
            let mut a4 = vdupq_n_u16(0);
            let mut a5 = vdupq_n_u16(0);
            let mut a6 = vdupq_n_u16(0);
            let mut a7 = vdupq_n_u16(0);

            let rp = row.as_ptr();
            let p0 = cols[0].as_ptr();
            let p1 = cols[1].as_ptr();
            let p2 = cols[2].as_ptr();
            let p3 = cols[3].as_ptr();
            let p4 = cols[4].as_ptr();
            let p5 = cols[5].as_ptr();
            let p6 = cols[6].as_ptr();
            let p7 = cols[7].as_ptr();

            let mut j = 0usize;
            while j < FrodoKem1344Aes::N {
                let rv = vld1q_u16(rp.add(j));
                a0 = vmlaq_u16(a0, rv, vld1q_u16(p0.add(j)));
                a1 = vmlaq_u16(a1, rv, vld1q_u16(p1.add(j)));
                a2 = vmlaq_u16(a2, rv, vld1q_u16(p2.add(j)));
                a3 = vmlaq_u16(a3, rv, vld1q_u16(p3.add(j)));
                a4 = vmlaq_u16(a4, rv, vld1q_u16(p4.add(j)));
                a5 = vmlaq_u16(a5, rv, vld1q_u16(p5.add(j)));
                a6 = vmlaq_u16(a6, rv, vld1q_u16(p6.add(j)));
                a7 = vmlaq_u16(a7, rv, vld1q_u16(p7.add(j)));
                j += 8;
            }

            [
                e[0].wrapping_add(vaddvq_u16(a0)),
                e[1].wrapping_add(vaddvq_u16(a1)),
                e[2].wrapping_add(vaddvq_u16(a2)),
                e[3].wrapping_add(vaddvq_u16(a3)),
                e[4].wrapping_add(vaddvq_u16(a4)),
                e[5].wrapping_add(vaddvq_u16(a5)),
                e[6].wrapping_add(vaddvq_u16(a6)),
                e[7].wrapping_add(vaddvq_u16(a7)),
            ]
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut out = *e;
        for col in 0..8 {
            out[col] = row
                .iter()
                .zip(&cols[col])
                .fold(out[col], |sum, (a, s)| sum.wrapping_add(a.wrapping_mul(*s)));
        }
        out
    }
}

/// Accumulate `out[i] += a0[i]*s0 + a1[i]*s1 + a2[i]*s2 + a3[i]*s3` for `i in 0..N`.
#[inline]
fn axpy4_row(out: &mut [u16; FrodoKem1344Aes::N], a: [&[u16; FrodoKem1344Aes::N]; 4], s: [u16; 4]) {
    let [a0, a1, a2, a3] = a;
    let [s0, s1, s2, s3] = s;
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::{vdupq_n_u16, vld1q_u16, vmlaq_u16, vst1q_u16};
        // SAFETY: NEON is mandatory on aarch64. `N = 1344` is an exact multiple of 16.
        unsafe {
            let sv0 = vdupq_n_u16(s0);
            let sv1 = vdupq_n_u16(s1);
            let sv2 = vdupq_n_u16(s2);
            let sv3 = vdupq_n_u16(s3);
            let op = out.as_mut_ptr();
            let p0 = a0.as_ptr();
            let p1 = a1.as_ptr();
            let p2 = a2.as_ptr();
            let p3 = a3.as_ptr();
            let mut i = 0usize;
            while i < FrodoKem1344Aes::N {
                let mut o = vld1q_u16(op.add(i));
                o = vmlaq_u16(o, vld1q_u16(p0.add(i)), sv0);
                o = vmlaq_u16(o, vld1q_u16(p1.add(i)), sv1);
                o = vmlaq_u16(o, vld1q_u16(p2.add(i)), sv2);
                o = vmlaq_u16(o, vld1q_u16(p3.add(i)), sv3);
                vst1q_u16(op.add(i), o);
                i += 8;
            }
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..FrodoKem1344Aes::N {
            out[i] = out[i]
                .wrapping_add(a0[i].wrapping_mul(s0))
                .wrapping_add(a1[i].wrapping_mul(s1))
                .wrapping_add(a2[i].wrapping_mul(s2))
                .wrapping_add(a3[i].wrapping_mul(s3));
        }
    }
}

impl Kem for OptimizedFrodo {
    const NAME: &'static str = FrodoKem1344Aes::NAME;

    fn mul_add_as_plus_e_from_seed(&self, seed_a: &[u8], s: &[u16], e: &[u16], b: &mut [u16]) {
        const N: usize = FrodoKem1344Aes::N;
        let (s_cols, _) = s.as_chunks::<N>();
        let s_cols: &[[u16; N]; 8] = s_cols.try_into().expect("8 columns of N");
        let (e_rows, _) = e.as_chunks::<8>();
        let (b_rows, _) = b.as_chunks_mut::<8>();

        self.expand_a_rows(seed_a, N, &mut |first, rows| {
            let (rows, _) = rows.as_chunks::<N>();
            for (r, row) in rows.iter().enumerate() {
                let idx = first + r;
                b_rows[idx] = dot8_add(row, s_cols, &e_rows[idx]);
            }
        });
    }

    fn mul_add_sa_plus_e_from_seed(&self, seed_a: &[u8], s: &[u16], e: &[u16], out: &mut [u16]) {
        const N: usize = FrodoKem1344Aes::N;
        out.copy_from_slice(e);
        let (s_rows, _) = s.as_chunks::<N>();
        let (out_rows, _) = out.as_chunks_mut::<N>();

        self.expand_a_rows(seed_a, N, &mut |j0, rows| {
            let (a_rows, _) = rows.as_chunks::<N>();
            let mut r = 0;
            // Process 4 rows of A per pass over each `out_row[k]` to cut
            // `out` load/store traffic by 4x without spilling registers.
            while r + 4 <= a_rows.len() {
                let j = j0 + r;
                let a0 = &a_rows[r];
                let a1 = &a_rows[r + 1];
                let a2 = &a_rows[r + 2];
                let a3 = &a_rows[r + 3];
                for k in 0..8 {
                    let sr = &s_rows[k];
                    axpy4_row(
                        &mut out_rows[k],
                        [a0, a1, a2, a3],
                        [sr[j], sr[j + 1], sr[j + 2], sr[j + 3]],
                    );
                }
                r += 4;
            }
            while r < a_rows.len() {
                let j = j0 + r;
                let a_row = a_rows[r].as_chunks::<8>().0;
                for k in 0..8 {
                    let sp = s_rows[k][j];
                    let (orow, _) = out_rows[k].as_chunks_mut::<8>();
                    for i in 0..orow.len() {
                        let v = a_row[i];
                        let o = &mut orow[i];
                        for lane in 0..8 {
                            o[lane] = o[lane].wrapping_add(v[lane].wrapping_mul(sp));
                        }
                    }
                }
                r += 1;
            }
        });
    }

    fn mul_add_sb_plus_e(&self, s: &[u16], b: &[u16], e: &[u16], out: &mut [u16]) {
        const N: usize = FrodoKem1344Aes::N;
        let (s_rows, _) = s.as_chunks::<N>();
        let (b_rows, _) = b.as_chunks::<8>();
        let (e_rows, _) = e.as_chunks::<8>();
        let (out_rows, _) = out.as_chunks_mut::<8>();

        for k in 0..8 {
            let mut sum = e_rows[k];
            let sr = &s_rows[k];
            for j in 0..N {
                let sp = sr[j];
                let br = b_rows[j];
                for i in 0..8 {
                    sum[i] = sum[i].wrapping_add(sp.wrapping_mul(br[i]));
                }
            }
            out_rows[k] = sum;
        }
    }

    fn mul_bs(&self, b: &[u16], s: &[u16], out: &mut [u16]) {
        const N: usize = FrodoKem1344Aes::N;
        let (b_rows, _) = b.as_chunks::<N>();
        let (s_cols, _) = s.as_chunks::<N>();
        let s_cols: &[[u16; N]; 8] = s_cols.try_into().expect("8 columns of N");
        let (out_rows, _) = out.as_chunks_mut::<8>();
        let zeros = [0u16; 8];

        for i in 0..8 {
            out_rows[i] = dot8_add(&b_rows[i], s_cols, &zeros);
        }
    }
}

pub(crate) fn keypair() -> Result<KeyPair, Error> {
    check_cpu()?;
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    OsRng
        .try_fill_bytes(&mut seed[..])
        .map_err(|_| Error::Randomness)?;
    keypair_from_seed(&mut seed)
}

/// Wipes `seed`. Both halves the provider returns wipe themselves on drop.
fn keypair_from_seed(seed: &mut [u8; SEED_BYTES]) -> Result<KeyPair, Error> {
    let (public, secret) = OptimizedFrodo::default().generate_keypair_from_seed(seed);
    Ok(KeyPair {
        public: public.as_ref().to_vec(),
        secret: SecretKey::from_bytes(ALGORITHM, secret)?,
    })
}

pub(crate) fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    check_cpu()?;
    let mut randomness = Zeroizing::new([0; MESSAGE_BYTES + SALT_BYTES]);
    OsRng
        .try_fill_bytes(&mut randomness[..])
        .map_err(|_| Error::Randomness)?;
    let (message, salt) = randomness.split_at(MESSAGE_BYTES);
    encapsulate_deterministic(public_key, message, salt)
}

fn encapsulate_deterministic(
    public_key: &[u8],
    message: &[u8],
    salt: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    let pk = EncryptionKeyRef::<OptimizedFrodo>::from_slice(public_key)?;
    let (ciphertext, shared_secret) = OptimizedFrodo::default().encapsulate(pk, message, salt);
    let mut output = Zeroizing::new([0; 32]);
    output.copy_from_slice(shared_secret.as_ref());
    Ok((ciphertext.as_ref().to_vec(), output))
}

pub(crate) fn decapsulate(
    ciphertext: &[u8],
    secret_key: &SecretKey,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    check_cpu()?;
    let ct = CiphertextRef::<OptimizedFrodo>::from_slice(ciphertext)?;
    let sk = DecryptionKeyRef::<OptimizedFrodo>::from_slice(secret_key.value())?;
    // Implicit rejection returns a pseudorandom shared secret for a malformed
    // ciphertext of the correct length. The handshake authenticates the result.
    let shared_secret = OptimizedFrodo::default().decapsulate_shared_secret(sk, ct);
    let mut output = Zeroizing::new([0; 32]);
    output.copy_from_slice(shared_secret.as_ref());
    Ok(output)
}

fn check_cpu() -> Result<(), Error> {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        // Keccak's cpufeatures dispatch treats either bit as the combined
        // Rust `sha3` target feature. Reject split capabilities before entering
        // the provider so it uses either a supported accelerated or soft path.
        let (capabilities, _) = rustix::param::linux_hwcap();
        let sha3_extension = (libc::HWCAP_SHA3 | libc::HWCAP_SHA512) as usize;
        if !has_compatible_sha3_extension(capabilities, sha3_extension) {
            return Err(Error::UnsupportedCpu);
        }
    }
    Ok(())
}

#[cfg(any(test, all(target_os = "linux", target_arch = "aarch64")))]
fn has_compatible_sha3_extension(capabilities: usize, sha3_extension: usize) -> bool {
    let advertised = capabilities & sha3_extension;
    advertised == 0 || advertised == sha3_extension
}

#[cfg(test)]
mod tests {
    use super::*;
    use frodo_kem_rs::EncryptionKey;
    use sha2::{Digest, Sha256};

    #[test]
    fn frodo_arm_dispatch_rejects_split_extension_bits() {
        const SHA3: usize = 1 << 17;
        const SHA512: usize = 1 << 21;
        const OTHER_CAPABILITIES: usize = 0xff;
        let extension = SHA3 | SHA512;
        assert!(has_compatible_sha3_extension(OTHER_CAPABILITIES, extension));
        assert!(has_compatible_sha3_extension(
            extension | OTHER_CAPABILITIES,
            extension
        ));
        for partial in [SHA3, SHA512] {
            assert!(!has_compatible_sha3_extension(
                partial | OTHER_CAPABILITIES,
                extension
            ));
        }
    }

    #[test]
    fn frodo_standard_matches_reference_known_answer() {
        check_cpu().unwrap();
        // Microsoft PQCrypto-LWEKE e1edeb3af1fae0d5727683bd2f5465280ec2437a,
        // FrodoKEM/KAT/PQCkemKAT_43088.rsp count 0. Expand the per-case CTR_DRBG
        // seed into the first key generation and encapsulation entropy draws.
        let seed = hex::decode(concat!(
            "7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d",
            "b505d7cfad1b497499323c8686325e4792f267aafa3f87ca60d01cb54f29202a3",
            "e784ccb7ebcdcfd45542b7f6af778742e0f4479175084aa488b3b74340678aa38",
            "e22e9628b0a161fdeb0bd252173b9c"
        ))
        .unwrap();
        let message =
            hex::decode("9f08587687ff66765c671de73e918d2823ca573ff4e7a31a9160324026e540ea")
                .unwrap();
        let salt = hex::decode(concat!(
            "cb3a04e0d54c75deb9705bfdfbdf935a7528802ee6e5b0c6a73b2b761d9bd0848",
            "a6e4cf3fc4ca84f14e0331af35bfef41e42b13a6dae6df937f738c1857ba1ca"
        ))
        .unwrap();
        let keys = keypair_from_seed(&mut seed.try_into().unwrap()).unwrap();
        let (public, secret) = (
            EncryptionKey::from_bytes(ALGORITHM, &keys.public).unwrap(),
            keys.secret,
        );
        let (ciphertext, shared) =
            encapsulate_deterministic(&keys.public, &message, &salt).unwrap();
        let (ref_ct, ref_shared) = public.encapsulate(&message, &salt).unwrap();
        assert_eq!(ciphertext.as_slice(), ref_ct.value());
        assert_eq!(shared.as_slice(), ref_shared.value());
        let check_hash = |bytes, expected| {
            assert_eq!(hex::encode(Sha256::digest(bytes)), expected);
        };
        check_hash(
            public.value(),
            "e283bfd59bcca4da5380bca9e43c0dfcc3b3b2b4d3f3a02c642e0d439203ee81",
        );
        check_hash(
            secret.value(),
            "ee4a3360945b718fb10474e9c664e2c39bd77dfd6bfeba733c10d26950f462ce",
        );
        check_hash(
            ciphertext.as_slice(),
            "4a377dba12e378eb9a82320281c9e86108d831b2debae1e19cc5195fe86d7320",
        );
        assert_eq!(
            hex::encode(shared.as_slice()),
            "376955161273fc667f3feae5ec98681820dbd759971bb0a2d2bec4510f557e83"
        );
        assert_eq!(
            decapsulate(&ciphertext, &secret).unwrap().as_slice(),
            shared.as_slice()
        );
    }

    #[test]
    fn vectorized_key_generation_matches_the_provider() {
        for case in 0..4_u8 {
            let mut seed = [case; SEED_BYTES];
            for (i, byte) in seed.iter_mut().enumerate() {
                *byte = byte.wrapping_mul(29).wrapping_add(i as u8);
            }
            let (public, secret) = ALGORITHM.generate_keypair_from_seed(seed).unwrap();
            let keys = keypair_from_seed(&mut seed).unwrap();
            assert!(keys.public == public.value());
            assert!(keys.secret.value() == secret.value());
            assert_eq!(seed, [0; SEED_BYTES], "the seed is wiped");
        }
    }

    #[test]
    fn frodo_standard_parameters_and_implicit_rejection() {
        // The salted standard ciphertext is 64 bytes longer than eFrodoKEM's.
        assert_eq!(PUBLIC_KEY_BYTES, 21_520);
        assert_eq!(CIPHERTEXT_BYTES, 21_696);
        let keys = keypair().unwrap();
        assert_eq!(keys.public.len(), 21_520);
        let (mut ciphertext, expected) = encapsulate(&keys.public).unwrap();
        assert_eq!(ciphertext.len(), 21_696);
        assert_eq!(*decapsulate(&ciphertext, &keys.secret).unwrap(), *expected);

        ciphertext[CIPHERTEXT_BYTES - 1] ^= 1;
        assert_ne!(*decapsulate(&ciphertext, &keys.secret).unwrap(), *expected);
        assert!(decapsulate(&ciphertext[..CIPHERTEXT_BYTES - 1], &keys.secret).is_err());
        assert!(encapsulate(&keys.public[..PUBLIC_KEY_BYTES - 1]).is_err());
    }
}
