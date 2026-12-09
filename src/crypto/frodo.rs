use frodo_kem_rs::{
    hazmat::{Expanded, FrodoKem1344Aes, Kem, Params, Sample},
    Algorithm, Ciphertext, EncryptionKey, SharedSecret,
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

/// FrodoKEM-1344-AES with key generation's matrix product arranged for SIMD.
///
/// The provider sums all eight columns of `A*S + E` inside one loop over a row of
/// `A`. That reads eight distant places of `S` per element, compiles to scalar
/// code, and took 3.0 ms of a client's 3.8 ms FrodoKEM work on an Apple M5. One
/// dot product per column reads memory in order and vectorizes, and key generation
/// takes 0.75 ms. The arithmetic is the same: wrapping 16-bit products and sums,
/// with no branch or index that depends on a secret. Everything else is the
/// provider's, and the known-answer test compares the resulting keys.
#[derive(Default)]
struct VectorizedKeygen(FrodoKem1344Aes);

impl Params for VectorizedKeygen {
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

impl Expanded for VectorizedKeygen {
    const METHOD: &'static str = FrodoKem1344Aes::METHOD;

    fn expand_a_rows(&self, seed_a: &[u8], n: usize, f: &mut dyn FnMut(usize, &[u16])) {
        self.0.expand_a_rows(seed_a, n, f);
    }
}

impl Sample for VectorizedKeygen {
    fn sample(&self, s: &mut [u16]) {
        self.0.sample(s);
    }
}

impl Kem for VectorizedKeygen {
    const NAME: &'static str = FrodoKem1344Aes::NAME;

    fn mul_add_as_plus_e_from_seed(&self, seed_a: &[u8], s: &[u16], e: &[u16], b: &mut [u16]) {
        let (columns, _) = s.as_chunks::<{ FrodoKem1344Aes::N }>();
        self.expand_a_rows(seed_a, Self::N, &mut |first, rows| {
            let (rows, _) = rows.as_chunks::<{ FrodoKem1344Aes::N }>();
            for (r, row) in rows.iter().enumerate() {
                let at = (first + r) * Self::N_BAR..(first + r + 1) * Self::N_BAR;
                for ((out, e), column) in b[at.clone()].iter_mut().zip(&e[at]).zip(columns) {
                    *out = row
                        .iter()
                        .zip(column)
                        .fold(*e, |sum, (a, s)| sum.wrapping_add(a.wrapping_mul(*s)));
                }
            }
        });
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
    let (public, secret) = VectorizedKeygen::default().generate_keypair_from_seed(seed);
    Ok(KeyPair {
        public: public.as_ref().to_vec(),
        secret: SecretKey::from_bytes(ALGORITHM, secret)?,
    })
}

pub(crate) fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    check_cpu()?;
    let public_key = EncryptionKey::from_bytes(ALGORITHM, public_key)?;
    let mut randomness = Zeroizing::new([0; MESSAGE_BYTES + SALT_BYTES]);
    OsRng
        .try_fill_bytes(&mut randomness[..])
        .map_err(|_| Error::Randomness)?;
    let (message, salt) = randomness.split_at(MESSAGE_BYTES);
    let (ciphertext, shared_secret) = public_key.encapsulate(message, salt)?;
    Ok((
        ciphertext.value().to_vec(),
        shared_secret_bytes(&shared_secret),
    ))
}

pub(crate) fn decapsulate(
    ciphertext: &[u8],
    secret_key: &SecretKey,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    check_cpu()?;
    let ciphertext = Ciphertext::from_bytes(ALGORITHM, ciphertext)?;
    // Implicit rejection returns a pseudorandom shared secret for a malformed
    // ciphertext of the correct length. The handshake authenticates the result.
    let shared_secret = secret_key.decapsulate_shared_secret(&ciphertext)?;
    Ok(shared_secret_bytes(&shared_secret))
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

fn shared_secret_bytes(shared_secret: &SharedSecret) -> Zeroizing<[u8; 32]> {
    let mut output = Zeroizing::new([0; 32]);
    output.copy_from_slice(shared_secret.value());
    output
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let (ciphertext, shared) = public.encapsulate(&message, &salt).unwrap();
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
            ciphertext.value(),
            "4a377dba12e378eb9a82320281c9e86108d831b2debae1e19cc5195fe86d7320",
        );
        assert_eq!(
            hex::encode(shared.value()),
            "376955161273fc667f3feae5ec98681820dbd759971bb0a2d2bec4510f557e83"
        );
        assert_eq!(
            decapsulate(ciphertext.value(), &secret).unwrap().as_slice(),
            shared.value()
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
