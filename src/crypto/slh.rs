use fips205::{
    slh_dsa_sha2_256f as algorithm,
    traits::{SerDes, Signer, Verifier},
};
use rand::rngs::OsRng;
use thiserror::Error;
use zeroize::Zeroizing;

const CONTEXT: &[u8] = b"ParallaX v2 SLH-DSA-SHA2-256f server identity";
pub(crate) const PUBLIC_KEY_BYTES: usize = algorithm::PK_LEN;
pub(crate) const SECRET_KEY_BYTES: usize = algorithm::SK_LEN;
pub(crate) const SIGNATURE_BYTES: usize = algorithm::SIG_LEN;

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

pub(crate) fn keypair() -> Result<KeyPair, Error> {
    let (public, secret) =
        algorithm::try_keygen_with_rng(&mut OsRng).map_err(|_| Error::Randomness)?;
    Ok(KeyPair {
        public: public.into_bytes(),
        secret: Zeroizing::new(secret.into_bytes()),
    })
}

pub(crate) fn sign(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let bytes = <&[u8; SECRET_KEY_BYTES]>::try_from(secret_key).map_err(|_| Error::SecretKey)?;
    let signer = algorithm::PrivateKey::try_from_bytes(*bytes).map_err(|_| Error::SecretKey)?;
    let signature = signer
        .try_sign_with_rng(&mut OsRng, message, CONTEXT, true)
        .map_err(|_| Error::Randomness)?;
    Ok(signature.to_vec())
}

pub(crate) fn verify(public_key: &[u8], signature: &[u8], message: &[u8]) -> Result<(), Error> {
    let bytes = public_key.try_into().map_err(|_| Error::PublicKey)?;
    let signature = signature.try_into().map_err(|_| Error::Signature)?;
    let verifier = algorithm::PublicKey::try_from_bytes(bytes).map_err(|_| Error::PublicKey)?;
    verifier
        .verify(message, signature, CONTEXT)
        .then_some(())
        .ok_or(Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::traits::KeyGen;

    #[test]
    fn slh_sha2_256f_matches_nist_acvp_keygen_vector() {
        // ACVP-Server 975de31eb83d87039ec88934fdc47d8c312b892d,
        // SLH-DSA-keyGen-FIPS205/internalProjection.json, tgId 11, tcId 101.
        let decode = |hex| <[u8; 32]>::try_from(hex::decode(hex).unwrap()).unwrap();
        let sk_seed = decode("18523702A0FE2C9E488948B127185BAB93D3F02C3D7C23A1B379F762DE0509E5");
        let sk_prf = decode("6AB0D9F93540BD809D1D2E8A050440AA81E853750470E2B00C959DBD3BE40E2B");
        let pk_seed = decode("D7125F5D00BA47F1FC8D4C32C2F57C444BD384D7CE770BC50DD5980C1D1264D0");
        let root = decode("0AD5197FFCBAAFE11B1E413F26ADB1504CE1C3F5C40C1DCDA14E99FD126D5B81");
        let (public, secret) = algorithm::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
        assert_eq!(public.into_bytes().as_slice(), [pk_seed, root].concat());
        assert_eq!(
            secret.into_bytes().as_slice(),
            [sk_seed, sk_prf, pk_seed, root].concat()
        );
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
        assert!(!verifier.verify(message, signature.as_slice().try_into().unwrap(), b""));
    }
}
