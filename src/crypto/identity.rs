use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::mldsa::{self, MlDsaError};

use super::{pq::PqMode, slh};

const IDENTITY_CONTEXT: &[u8] = b"ParallaX v2 ML-DSA-87 server identity";
const IDENTITY_MESSAGE_LABEL: &[u8] = b"ParallaX v2 server identity proof";
const PQ_REKEY_BINDING_LABEL: &[u8] = b"ParallaX v1 PQ rekey identity binding";

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid ML-DSA-87 public key")]
    InvalidPublicKey,
    #[error("invalid ML-DSA-87 secret key")]
    InvalidSecretKey,
    #[error("invalid ML-DSA-87 signature")]
    InvalidSignature,
    #[error("ML-DSA-87 signature verification failed")]
    VerificationFailed,
    #[error("{0}")]
    SlhDsa(String),
}

impl From<slh::Error> for IdentityError {
    fn from(error: slh::Error) -> Self {
        Self::SlhDsa(error.to_string())
    }
}

impl From<MlDsaError> for IdentityError {
    /// Exhaustively map the hand-rolled `crypto::mldsa` error surface onto the
    /// identity error surface. `ContextTooLong` cannot occur here — the only
    /// context this module signs/verifies under is the fixed 37-byte
    /// `IDENTITY_CONTEXT`, well within the FIPS 204 255-byte cap — but it is mapped
    /// explicitly (to `InvalidSignature`, the malformed-input bucket) so no variant
    /// is silently dropped if the upstream enum grows.
    fn from(e: MlDsaError) -> Self {
        match e {
            MlDsaError::InvalidPublicKeyLength => IdentityError::InvalidPublicKey,
            MlDsaError::InvalidSecretKeyLength => IdentityError::InvalidSecretKey,
            MlDsaError::InvalidSignatureLength => IdentityError::InvalidSignature,
            MlDsaError::ContextTooLong => IdentityError::InvalidSignature,
            MlDsaError::VerificationFailed => IdentityError::VerificationFailed,
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsaKeyPair {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
}

pub fn keypair() -> MlDsaKeyPair {
    let (public, secret) = mldsa::keypair();
    MlDsaKeyPair { public, secret }
}

pub const fn public_key_bytes_for(mode: PqMode) -> usize {
    mldsa::PUBLICKEY_BYTES
        + match mode {
            PqMode::High => slh::PUBLIC_KEY_BYTES,
            _ => 0,
        }
}

pub const fn secret_key_bytes_for(mode: PqMode) -> usize {
    mldsa::SECRETKEY_BYTES
        + match mode {
            PqMode::High => slh::SECRET_KEY_BYTES,
            _ => 0,
        }
}

pub(crate) const fn signature_bytes_for(mode: PqMode) -> usize {
    mldsa::SIG_BYTES
        + match mode {
            PqMode::High => slh::SIGNATURE_BYTES,
            _ => 0,
        }
}

pub fn identity_message(
    transcript_hash: &[u8; 32],
    server_x25519_public_key: &[u8; 32],
    pq_rekey_binding: &[u8; 32],
    epoch: u64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        IDENTITY_MESSAGE_LABEL.len()
            + transcript_hash.len()
            + server_x25519_public_key.len()
            + pq_rekey_binding.len()
            + 8,
    );
    message.extend_from_slice(IDENTITY_MESSAGE_LABEL);
    message.extend_from_slice(&epoch.to_be_bytes());
    message.extend_from_slice(transcript_hash);
    message.extend_from_slice(server_x25519_public_key);
    message.extend_from_slice(pq_rekey_binding);
    message
}

pub fn pq_rekey_binding(client_pq_rekey_request: &[u8], server_key_exchange: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PQ_REKEY_BINDING_LABEL);
    hasher.update((client_pq_rekey_request.len() as u32).to_be_bytes());
    hasher.update(client_pq_rekey_request);
    hasher.update((server_key_exchange.len() as u32).to_be_bytes());
    hasher.update(server_key_exchange);
    hasher.finalize().into()
}

pub fn sign_server_identity(
    secret_key: &[u8],
    transcript_hash: &[u8; 32],
    server_x25519_public_key: &[u8; 32],
    pq_rekey_binding: &[u8; 32],
    epoch: u64,
) -> Result<Vec<u8>, IdentityError> {
    let message = identity_message(
        transcript_hash,
        server_x25519_public_key,
        pq_rekey_binding,
        epoch,
    );
    Ok(mldsa::sign(secret_key, &message, IDENTITY_CONTEXT)?)
}

pub fn verify_server_identity(
    public_key: &[u8],
    signature: &[u8],
    transcript_hash: &[u8; 32],
    server_x25519_public_key: &[u8; 32],
    pq_rekey_binding: &[u8; 32],
    epoch: u64,
) -> Result<(), IdentityError> {
    let message = identity_message(
        transcript_hash,
        server_x25519_public_key,
        pq_rekey_binding,
        epoch,
    );
    Ok(mldsa::verify(
        public_key,
        signature,
        &message,
        IDENTITY_CONTEXT,
    )?)
}

pub(crate) fn sign_server_identity_for(
    mode: PqMode,
    secret_key: &[u8],
    transcript_hash: &[u8; 32],
    server_x25519_public_key: &[u8; 32],
    pq_rekey_binding: &[u8; 32],
    epoch: u64,
) -> Result<Vec<u8>, IdentityError> {
    if mode != PqMode::High {
        return sign_server_identity(
            secret_key,
            transcript_hash,
            server_x25519_public_key,
            pq_rekey_binding,
            epoch,
        );
    }
    if secret_key.len() != secret_key_bytes_for(mode) {
        return Err(IdentityError::InvalidSecretKey);
    }
    let (mldsa_identity_key, slh_identity_key) = secret_key.split_at(mldsa::SECRETKEY_BYTES);
    let message = identity_message(
        transcript_hash,
        server_x25519_public_key,
        pq_rekey_binding,
        epoch,
    );
    let mut signatures = Vec::with_capacity(signature_bytes_for(mode));
    signatures.extend_from_slice(&mldsa::sign(
        mldsa_identity_key,
        &message,
        IDENTITY_CONTEXT,
    )?);
    signatures.extend_from_slice(&slh::sign(slh_identity_key, &message)?);
    Ok(signatures)
}

pub(crate) fn verify_server_identity_for(
    mode: PqMode,
    public_key: &[u8],
    signature: &[u8],
    transcript_hash: &[u8; 32],
    server_x25519_public_key: &[u8; 32],
    pq_rekey_binding: &[u8; 32],
    epoch: u64,
) -> Result<(), IdentityError> {
    if mode != PqMode::High {
        return verify_server_identity(
            public_key,
            signature,
            transcript_hash,
            server_x25519_public_key,
            pq_rekey_binding,
            epoch,
        );
    }
    if public_key.len() != public_key_bytes_for(mode) {
        return Err(IdentityError::InvalidPublicKey);
    }
    if signature.len() != signature_bytes_for(mode) {
        return Err(IdentityError::InvalidSignature);
    }
    let (mldsa_public_key, slh_public_key) = public_key.split_at(mldsa::PUBLICKEY_BYTES);
    let (mldsa_signature, slh_signature) = signature.split_at(mldsa::SIG_BYTES);
    let message = identity_message(
        transcript_hash,
        server_x25519_public_key,
        pq_rekey_binding,
        epoch,
    );
    mldsa::verify(
        mldsa_public_key,
        mldsa_signature,
        &message,
        IDENTITY_CONTEXT,
    )?;
    Ok(slh::verify(slh_public_key, slh_signature, &message)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn high_identity_requires_both_signatures_for_the_same_exchange() {
        let ml_keys = keypair();
        let slh_keys = slh::keypair().unwrap();
        let mut secret = Zeroizing::new(Vec::with_capacity(secret_key_bytes_for(PqMode::High)));
        secret.extend_from_slice(&ml_keys.secret);
        secret.extend_from_slice(slh_keys.secret.as_slice());
        let public = [ml_keys.public.as_slice(), &slh_keys.public].concat();
        let transcript = [0x11; 32];
        let server_key = [0x22; 32];
        let binding = [0x33; 32];
        let mut signature =
            sign_server_identity_for(PqMode::High, &secret, &transcript, &server_key, &binding, 1)
                .unwrap();
        let verify = |signature: &[u8], binding: &[u8; 32]| {
            verify_server_identity_for(
                PqMode::High,
                &public,
                signature,
                &transcript,
                &server_key,
                binding,
                1,
            )
        };
        assert!(verify(&signature, &binding).is_ok());
        assert!(verify(&signature[..mldsa::SIG_BYTES], &binding).is_err());
        assert!(verify(&signature, &[0x44; 32]).is_err());
        signature[mldsa::SIG_BYTES] ^= 1;
        assert!(matches!(
            verify(&signature, &binding),
            Err(IdentityError::SlhDsa(_))
        ));
        signature[mldsa::SIG_BYTES] ^= 1;
        signature[0] ^= 1;
        assert!(matches!(
            verify(&signature, &binding),
            Err(IdentityError::VerificationFailed)
        ));
    }

    #[test]
    fn identity_secret_container_live_wipe_has_automatic_drop_contract() {
        fn drops_zeroized<T: ZeroizeOnDrop>() {}
        drops_zeroized::<MlDsaKeyPair>();
        let mut keys = keypair();
        assert!(!keys.public.is_empty());
        assert!(!keys.secret.is_empty());
        // Safely observe live Vec::zeroize behavior; this does not read freed
        // storage or claim that every compiler/OS copy has been erased.
        keys.zeroize();
        assert!(keys.public.is_empty());
        assert!(keys.secret.is_empty());
    }

    #[test]
    fn os_rng_identity_key_generation_and_hedged_signing_smoke_is_consistent() {
        let mut public_keys = std::collections::BTreeSet::new();
        for _ in 0..3 {
            let keys = keypair();
            assert!(public_keys.insert(keys.public.clone()));
            let first =
                sign_server_identity(&keys.secret, &[1; 32], &[2; 32], &[3; 32], 1).unwrap();
            let second =
                sign_server_identity(&keys.secret, &[1; 32], &[2; 32], &[3; 32], 1).unwrap();
            assert_ne!(first, second, "hedged signing draws fresh OS randomness");
            for signature in [first, second] {
                verify_server_identity(&keys.public, &signature, &[1; 32], &[2; 32], &[3; 32], 1)
                    .unwrap();
            }
        }
        // Three key pairs/six signatures are regression smoke, not an OS
        // entropy assessment or a signature-security proof.
    }

    #[test]
    fn mldsa87_identity_signature_round_trip() {
        let keys = keypair();
        let transcript_hash = [7_u8; 32];
        let x25519 = [9_u8; 32];
        let binding = pq_rekey_binding(b"client pq", b"server kex");
        let signature =
            sign_server_identity(&keys.secret, &transcript_hash, &x25519, &binding, 0).unwrap();

        verify_server_identity(
            &keys.public,
            &signature,
            &transcript_hash,
            &x25519,
            &binding,
            0,
        )
        .unwrap();
        assert!(verify_server_identity(
            &keys.public,
            &signature,
            &[8_u8; 32],
            &x25519,
            &binding,
            0
        )
        .is_err());
    }

    #[test]
    fn mldsa87_identity_signature_binds_pq_rekey_exchange() {
        let keys = keypair();
        let transcript_hash = [7_u8; 32];
        let x25519 = [9_u8; 32];
        let first_binding = pq_rekey_binding(b"client pq request", b"server key exchange");
        let second_binding = pq_rekey_binding(b"other client pq request", b"server key exchange");
        let signature =
            sign_server_identity(&keys.secret, &transcript_hash, &x25519, &first_binding, 1)
                .unwrap();

        assert!(verify_server_identity(
            &keys.public,
            &signature,
            &transcript_hash,
            &x25519,
            &second_binding,
            1,
        )
        .is_err());
    }

    #[test]
    fn mldsa87_identity_signature_binds_epoch() {
        // The epoch is authenticated (folded into the signed message), so a
        // signature minted for one epoch must not verify against another — this
        // is what prevents an identity proof from being lifted across a key
        // rotation. Neither happy-path test varies the epoch, so pin it here.
        let keys = keypair();
        let transcript_hash = [7_u8; 32];
        let x25519 = [9_u8; 32];
        let binding = pq_rekey_binding(b"client pq", b"server kex");
        let signature =
            sign_server_identity(&keys.secret, &transcript_hash, &x25519, &binding, 41).unwrap();

        // Same everything, one epoch later: must fail closed.
        assert!(verify_server_identity(
            &keys.public,
            &signature,
            &transcript_hash,
            &x25519,
            &binding,
            42,
        )
        .is_err());

        // Sanity: it does verify at the epoch it was signed under.
        verify_server_identity(
            &keys.public,
            &signature,
            &transcript_hash,
            &x25519,
            &binding,
            41,
        )
        .unwrap();
    }
}
