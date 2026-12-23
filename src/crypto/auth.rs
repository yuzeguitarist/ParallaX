use std::time::{SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{CryptoRng, RngCore};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::session::x25519_shared_secret;
use crate::tls::client_hello::{parse_client_hello, ClientHello, ClientHelloError};

type HmacSha256 = Hmac<Sha256>;

pub const SESSION_ID_LEN: usize = 32;
pub const AUTH_TAG_LEN: usize = 16;
pub const STATEFUL_AUTH_TAIL_LEN: usize = SESSION_ID_LEN - AUTH_TAG_LEN;
pub const AUTH_TIMESTAMP_LEN: usize = 8;
pub const AUTH_NONCE_LEN: usize = STATEFUL_AUTH_TAIL_LEN - AUTH_TIMESTAMP_LEN;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAuth {
    pub authenticated: bool,
    pub sni: Option<String>,
    /// ParallaX ephemeral X25519 public key recovered from the authenticated
    /// ClientHello carrier.
    pub x25519_key_share: Option<[u8; 32]>,
    pub timestamp: Option<u64>,
    pub nonce: Option<[u8; AUTH_NONCE_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatefulAuthMaterial {
    pub x25519_public: [u8; 32],
    pub tail: [u8; STATEFUL_AUTH_TAIL_LEN],
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("psk must not be empty")]
    EmptyPsk,
    #[error("client hello parse failed: {0}")]
    ClientHello(#[from] ClientHelloError),
    #[error("ClientHello session_id must be 32 bytes for ParallaX authentication")]
    InvalidSessionIdLen,
    #[error("ClientHello auth key derivation failed")]
    Hkdf,
    #[error("degenerate (all-zero) X25519 shared secret")]
    DegenerateSharedSecret,
    #[error("system clock is before UNIX epoch")]
    Clock,
}

pub fn build_masked_stateful_client_random(
    psk: &[u8],
    mask_ecdh: &[u8; 32],
    sni: &str,
    parallax_x25519_public: &[u8; 32],
    tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<[u8; 32], AuthError> {
    let mask_key = derive_mask_key(psk, mask_ecdh)?;
    build_masked_stateful_client_random_with_mask_key(&mask_key, sni, parallax_x25519_public, tail)
}

pub(crate) fn build_masked_stateful_client_random_with_mask_key(
    mask_key: &[u8; 32],
    sni: &str,
    parallax_x25519_public: &[u8; 32],
    tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<[u8; 32], AuthError> {
    let mask = stateful_client_random_mask(mask_key, sni, tail)?;
    let mut encoded = [0_u8; 32];
    for (dst, (public, mask)) in encoded
        .iter_mut()
        .zip(parallax_x25519_public.iter().zip(mask.iter().copied()))
    {
        *dst = public ^ mask;
    }
    Ok(encoded)
}

pub fn build_masked_stateful_auth_session_id(
    psk: &[u8],
    mask_ecdh: &[u8; 32],
    auth_key: &[u8],
    sni: &str,
    parallax_x25519_public: &[u8; 32],
    encoded_client_random: &[u8; 32],
    tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<[u8; SESSION_ID_LEN], AuthError> {
    let mask_key = derive_mask_key(psk, mask_ecdh)?;
    build_masked_stateful_auth_session_id_with_mask_key(
        &mask_key,
        auth_key,
        sni,
        parallax_x25519_public,
        encoded_client_random,
        tail,
    )
}

pub(crate) fn build_masked_stateful_auth_session_id_with_mask_key(
    mask_key: &[u8; 32],
    auth_key: &[u8],
    sni: &str,
    parallax_x25519_public: &[u8; 32],
    encoded_client_random: &[u8; 32],
    tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<[u8; SESSION_ID_LEN], AuthError> {
    let encoded_tail = encode_stateful_auth_tail(mask_key, sni, encoded_client_random, tail)?;
    let tag = compute_masked_stateful_tag(
        auth_key,
        sni,
        parallax_x25519_public,
        tail,
        encoded_client_random,
        &encoded_tail,
    )?;
    let mut session_id = [0_u8; SESSION_ID_LEN];
    session_id[..AUTH_TAG_LEN].copy_from_slice(&tag);
    session_id[AUTH_TAG_LEN..].copy_from_slice(&encoded_tail);
    Ok(session_id)
}

pub fn recover_stateful_auth_material(
    record: &[u8],
    psk: &[u8],
    mask_ecdh: &[u8; 32],
) -> Result<Option<StatefulAuthMaterial>, AuthError> {
    let parsed = parse_client_hello(record)?;
    recover_stateful_auth_material_from_parsed(record, psk, mask_ecdh, &parsed)
}

pub(crate) fn recover_stateful_auth_material_from_parsed(
    record: &[u8],
    psk: &[u8],
    mask_ecdh: &[u8; 32],
    parsed: &ClientHello,
) -> Result<Option<StatefulAuthMaterial>, AuthError> {
    if parsed.session_id_range.len() != SESSION_ID_LEN {
        return Ok(None);
    }
    if parsed.sni.is_none() {
        return Ok(None);
    }
    let mask_key = derive_mask_key(psk, mask_ecdh)?;
    recover_stateful_auth_material_from_parsed_with_mask_key(record, &mask_key, parsed)
}

pub(crate) fn recover_stateful_auth_material_from_parsed_with_mask_key(
    record: &[u8],
    mask_key: &[u8; 32],
    parsed: &ClientHello,
) -> Result<Option<StatefulAuthMaterial>, AuthError> {
    if parsed.session_id_range.len() != SESSION_ID_LEN {
        return Ok(None);
    }
    let Some(sni) = parsed.sni.as_deref() else {
        return Ok(None);
    };
    let mut encoded_tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
    encoded_tail.copy_from_slice(
        &record[parsed.session_id_range.start + AUTH_TAG_LEN..parsed.session_id_range.end],
    );
    Ok(Some(decode_stateful_auth_material(
        mask_key,
        sni,
        &parsed.client_random,
        &encoded_tail,
    )?))
}

pub fn build_auth_tail<R>(rng: &mut R) -> Result<[u8; STATEFUL_AUTH_TAIL_LEN], AuthError>
where
    R: RngCore + CryptoRng,
{
    let timestamp = current_unix_timestamp()?;
    Ok(build_auth_tail_at(timestamp, rng))
}

pub fn build_auth_tail_at<R>(timestamp: u64, rng: &mut R) -> [u8; STATEFUL_AUTH_TAIL_LEN]
where
    R: RngCore + CryptoRng,
{
    let mut tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
    tail[..AUTH_TIMESTAMP_LEN].copy_from_slice(&timestamp.to_be_bytes());
    rng.fill_bytes(&mut tail[AUTH_TIMESTAMP_LEN..]);
    tail
}

pub(crate) fn verify_masked_stateful_client_hello_auth_with_material(
    record: &[u8],
    auth_key: &[u8],
    material: &StatefulAuthMaterial,
) -> Result<ClientAuth, AuthError> {
    let parsed = parse_client_hello(record)?;
    verify_masked_stateful_client_hello_auth_owned(record, auth_key, material, parsed)
}

pub(crate) fn verify_masked_stateful_client_hello_auth_with_parsed_material(
    record: &[u8],
    auth_key: &[u8],
    material: &StatefulAuthMaterial,
    parsed: &ClientHello,
) -> Result<ClientAuth, AuthError> {
    if auth_key.is_empty() {
        return Err(AuthError::EmptyPsk);
    }

    if parsed.session_id_range.len() != SESSION_ID_LEN {
        return Ok(ClientAuth {
            authenticated: false,
            sni: parsed.sni.clone(),
            x25519_key_share: Some(material.x25519_public),
            timestamp: None,
            nonce: None,
        });
    }

    let Some(sni) = parsed.sni.as_deref() else {
        let (timestamp, nonce) = auth_tail_timestamp_nonce(&material.tail);
        return Ok(ClientAuth {
            authenticated: false,
            sni: None,
            x25519_key_share: Some(material.x25519_public),
            timestamp: Some(timestamp),
            nonce: Some(nonce),
        });
    };

    let actual =
        &record[parsed.session_id_range.start..parsed.session_id_range.start + AUTH_TAG_LEN];
    let mut encoded_tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
    encoded_tail.copy_from_slice(
        &record[parsed.session_id_range.start + AUTH_TAG_LEN..parsed.session_id_range.end],
    );
    let expected = compute_masked_stateful_tag(
        auth_key,
        sni,
        &material.x25519_public,
        &material.tail,
        &parsed.client_random,
        &encoded_tail,
    )?;
    let authenticated = bool::from(actual.ct_eq(&expected));
    let (timestamp, nonce) = auth_tail_timestamp_nonce(&material.tail);

    Ok(ClientAuth {
        authenticated,
        sni: parsed.sni.clone(),
        x25519_key_share: Some(material.x25519_public),
        timestamp: Some(timestamp),
        nonce: Some(nonce),
    })
}

fn verify_masked_stateful_client_hello_auth_owned(
    record: &[u8],
    auth_key: &[u8],
    material: &StatefulAuthMaterial,
    parsed: ClientHello,
) -> Result<ClientAuth, AuthError> {
    if auth_key.is_empty() {
        return Err(AuthError::EmptyPsk);
    }

    if parsed.session_id_range.len() != SESSION_ID_LEN {
        return Ok(ClientAuth {
            authenticated: false,
            sni: parsed.sni,
            x25519_key_share: Some(material.x25519_public),
            timestamp: None,
            nonce: None,
        });
    }

    let Some(sni) = parsed.sni.as_deref() else {
        let (timestamp, nonce) = auth_tail_timestamp_nonce(&material.tail);
        return Ok(ClientAuth {
            authenticated: false,
            sni: None,
            x25519_key_share: Some(material.x25519_public),
            timestamp: Some(timestamp),
            nonce: Some(nonce),
        });
    };

    let actual =
        &record[parsed.session_id_range.start..parsed.session_id_range.start + AUTH_TAG_LEN];
    let mut encoded_tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
    encoded_tail.copy_from_slice(
        &record[parsed.session_id_range.start + AUTH_TAG_LEN..parsed.session_id_range.end],
    );
    let expected = compute_masked_stateful_tag(
        auth_key,
        sni,
        &material.x25519_public,
        &material.tail,
        &parsed.client_random,
        &encoded_tail,
    )?;
    let authenticated = bool::from(actual.ct_eq(&expected));
    let (timestamp, nonce) = auth_tail_timestamp_nonce(&material.tail);

    Ok(ClientAuth {
        authenticated,
        sni: parsed.sni,
        x25519_key_share: Some(material.x25519_public),
        timestamp: Some(timestamp),
        nonce: Some(nonce),
    })
}

fn auth_tail_timestamp_nonce(tail: &[u8; STATEFUL_AUTH_TAIL_LEN]) -> (u64, [u8; AUTH_NONCE_LEN]) {
    let timestamp = u64::from_be_bytes(
        tail[..AUTH_TIMESTAMP_LEN]
            .try_into()
            .expect("timestamp range is fixed"),
    );
    let mut nonce = [0_u8; AUTH_NONCE_LEN];
    nonce.copy_from_slice(&tail[AUTH_TIMESTAMP_LEN..]);
    (timestamp, nonce)
}

pub(crate) fn current_unix_timestamp() -> Result<u64, AuthError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Clock)?
        .as_secs())
}

pub fn derive_client_auth_key(
    psk: &[u8],
    client_private: &[u8; 32],
    server_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    derive_auth_key(psk, client_private, server_public)
}

pub fn derive_client_auth_key_from_shared(
    psk: &[u8],
    x25519_shared_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    derive_auth_key_from_shared(psk, x25519_shared_secret)
}

pub fn derive_server_auth_key_from_shared(
    psk: &[u8],
    x25519_shared_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    derive_auth_key_from_shared(psk, x25519_shared_secret)
}

pub fn derive_server_auth_key(
    psk: &[u8],
    server_private: &[u8; 32],
    client_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    derive_auth_key(psk, server_private, client_public)
}

fn derive_auth_key(
    psk: &[u8],
    private: &[u8; 32],
    peer_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    if psk.is_empty() {
        return Err(AuthError::EmptyPsk);
    }

    let shared = Zeroizing::new(x25519_shared_secret(private, peer_public));
    derive_auth_key_from_shared(psk, &shared)
}

/// Reject a degenerate (all-zero) X25519 shared secret before it seeds an HKDF.
///
/// Applied to the AUTH slot only — X25519(server_static, the ParallaX ephemeral
/// recovered from the carrier). That input is PSK-derived, so a peer without the
/// PSK cannot steer it, and the guard is unreachable in practice: it exists for
/// parity with the equivalent checks in `crypto/session.rs` and `crypto/pq.rs`, and
/// as a fail-safe if the recovery path ever changes. Compared in constant time.
///
/// DELIBERATELY NOT applied to the mask slot (`derive_mask_key`), whose `mask_ecdh`
/// is X25519(server_static, the client's *raw TLS key_share*) and is therefore
/// directly attacker-chosen. Guarding it would buy nothing — the PSK is the HKDF
/// *salt*, so forcing `mask_ecdh` to zero still leaves the PRK unknown and the tag
/// unforgeable to anyone without the PSK — while handing a prober a free
/// distinguisher: a small-order key_share would divert an otherwise byte-identical
/// ClientHello from the auth-fail arm (which HMACs the peer's real, variable-length
/// SNI) onto the constant-work ballast arm (fixed 15-byte SNI), letting it select
/// between two reject shapes while holding every other byte fixed. See the reject
/// arms in `handshake::server::decide_connection_inbound`.
fn reject_degenerate_shared_secret(shared: &[u8; 32]) -> Result<(), AuthError> {
    if bool::from(shared.ct_eq(&[0_u8; 32])) {
        return Err(AuthError::DegenerateSharedSecret);
    }
    Ok(())
}

fn derive_auth_key_from_shared(
    psk: &[u8],
    x25519_shared_secret: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    if psk.is_empty() {
        return Err(AuthError::EmptyPsk);
    }
    reject_degenerate_shared_secret(x25519_shared_secret)?;

    let hk = Hkdf::<Sha256>::new(Some(psk), x25519_shared_secret);
    // Wipe the derived auth key's stack slot on return, matching `derive_mask_key`
    // below and the Zeroizing discipline in crypto/session.rs (callers wrap the
    // returned copy in Zeroizing). The auth key is a live HMAC authentication key.
    let mut out = Zeroizing::new([0_u8; 32]);
    hk.expand(b"ParallaX v1 ClientHello authentication", out.as_mut())
        .map_err(|_| AuthError::Hkdf)?;
    Ok(out)
}

/// Derives the v4 carrier-mask key for the stateful ClientHello masks.
///
/// salt = psk, IKM = `mask_ecdh` = X25519(server_static, tls_ephemeral). Binding
/// the PSK as the HKDF salt (NOT the IKM) preserves the two-secret property: a
/// leaked server static private key ALONE does not reveal the masks, because the
/// HKDF-Extract PRK is unknown without the PSK — both secrets are required, just
/// as [`derive_auth_key_from_shared`] requires both for the auth tag. Do NOT
/// swap salt and IKM.
pub(crate) fn derive_mask_key(
    psk: &[u8],
    mask_ecdh: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    if psk.is_empty() {
        return Err(AuthError::EmptyPsk);
    }
    // NO degenerate-shared-secret guard here, deliberately: `mask_ecdh` is derived
    // from the client's raw TLS key_share, so a guard would be a prober-selectable
    // reject-shape fork and buys no security (the PSK is the salt). See
    // [`reject_degenerate_shared_secret`].

    let hk = Hkdf::<Sha256>::new(Some(psk), mask_ecdh);
    let mut out = Zeroizing::new([0_u8; 32]);
    hk.expand(b"ParallaX v4 ClientHello carrier mask key", out.as_mut())
        .map_err(|_| AuthError::Hkdf)?;
    Ok(out)
}

fn compute_masked_stateful_tag(
    auth_key: &[u8],
    sni: &str,
    parallax_x25519_public: &[u8; 32],
    tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
    encoded_client_random: &[u8; 32],
    encoded_tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<[u8; AUTH_TAG_LEN], AuthError> {
    if auth_key.is_empty() {
        return Err(AuthError::EmptyPsk);
    }

    let mut mac = <HmacSha256 as Mac>::new_from_slice(auth_key).map_err(|_| AuthError::EmptyPsk)?;
    mac.update(b"ParallaX v3 masked stateful rustls ClientHello auth");
    mac.update(&(sni.len() as u16).to_be_bytes());
    mac.update(sni.as_bytes());
    mac.update(parallax_x25519_public);
    mac.update(tail);
    mac.update(encoded_client_random);
    mac.update(encoded_tail);
    let digest = mac.finalize().into_bytes();

    let mut tag = [0_u8; AUTH_TAG_LEN];
    tag.copy_from_slice(&digest[..AUTH_TAG_LEN]);
    Ok(tag)
}

fn decode_stateful_auth_material(
    mask_key: &[u8; 32],
    sni: &str,
    encoded_client_random: &[u8; 32],
    encoded_tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<StatefulAuthMaterial, AuthError> {
    let tail = decode_stateful_auth_tail(mask_key, sni, encoded_client_random, encoded_tail)?;
    let mask = stateful_client_random_mask(mask_key, sni, &tail)?;
    let mut x25519_public = [0_u8; 32];
    for (dst, (encoded, mask)) in x25519_public
        .iter_mut()
        .zip(encoded_client_random.iter().zip(mask.iter().copied()))
    {
        *dst = encoded ^ mask;
    }
    Ok(StatefulAuthMaterial {
        x25519_public,
        tail,
    })
}

fn encode_stateful_auth_tail(
    mask_key: &[u8; 32],
    sni: &str,
    encoded_client_random: &[u8; 32],
    tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<[u8; STATEFUL_AUTH_TAIL_LEN], AuthError> {
    let mask = stateful_auth_tail_mask(mask_key, sni, encoded_client_random)?;
    let mut encoded = [0_u8; STATEFUL_AUTH_TAIL_LEN];
    for (dst, (plain, mask)) in encoded
        .iter_mut()
        .zip(tail.iter().zip(mask.iter().copied()))
    {
        *dst = plain ^ mask;
    }
    Ok(encoded)
}

fn decode_stateful_auth_tail(
    mask_key: &[u8; 32],
    sni: &str,
    encoded_client_random: &[u8; 32],
    encoded_tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<[u8; STATEFUL_AUTH_TAIL_LEN], AuthError> {
    let mask = stateful_auth_tail_mask(mask_key, sni, encoded_client_random)?;
    let mut tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
    for (dst, (encoded, mask)) in tail
        .iter_mut()
        .zip(encoded_tail.iter().zip(mask.iter().copied()))
    {
        *dst = encoded ^ mask;
    }
    Ok(tail)
}

fn stateful_client_random_mask(
    mask_key: &[u8; 32],
    sni: &str,
    tail: &[u8; STATEFUL_AUTH_TAIL_LEN],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    stateful_mask(
        mask_key,
        b"ParallaX v4 ClientHello.random mask",
        sni,
        tail,
        &[],
    )
}

fn stateful_auth_tail_mask(
    mask_key: &[u8; 32],
    sni: &str,
    encoded_client_random: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    stateful_mask(
        mask_key,
        b"ParallaX v4 ClientHello session_id tail mask",
        sni,
        encoded_client_random,
        &[],
    )
}

/// Keystream for an XOR carrier mask.
///
/// v4: keyed by `mask_key` = HKDF(salt=psk, IKM=X25519(server_static,
/// tls_ephemeral)) — see [`derive_mask_key`] — NOT the raw PSK. A passive
/// observer who captures the ClientHello sees the unmasked TLS ephemeral key
/// share and at most the server's static public key, but recovering the shared
/// secret is the X25519 CDH problem, so the mask key (and therefore the masked
/// carrier) is pseudorandom to them. This closes the v3 offline PSK-guessing
/// oracle, where the mask was HMAC(raw psk, observable bytes).
fn stateful_mask(
    mask_key: &[u8; 32],
    label: &[u8],
    sni: &str,
    first: &[u8],
    second: &[u8],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(mask_key).expect("HMAC accepts any key length");
    mac.update(label);
    mac.update(&(sni.len() as u16).to_be_bytes());
    mac.update(sni.as_bytes());
    mac.update(&(first.len() as u16).to_be_bytes());
    mac.update(first);
    mac.update(&(second.len() as u16).to_be_bytes());
    mac.update(second);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::session::X25519KeyPair;
    use crate::tls::client_hello::tests::client_hello_fixture;

    #[test]
    fn rejects_degenerate_auth_shared_secret_before_hkdf() {
        let psk = b"0123456789abcdef0123456789abcdef";
        assert!(matches!(
            derive_auth_key_from_shared(psk, &[0_u8; 32]),
            Err(AuthError::DegenerateSharedSecret)
        ));
        assert!(derive_auth_key_from_shared(psk, &[1_u8; 32]).is_ok());
        // The externally controllable mask ECDH must not acquire the auth-only
        // guard: doing so would create a distinguishable rejection path.
        assert!(derive_mask_key(psk, &[0_u8; 32]).is_ok());
    }

    #[test]
    fn derives_same_ecdh_bound_auth_key() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let psk = b"0123456789abcdef0123456789abcdef";

        let client_key = derive_client_auth_key(psk, &client.private, &server.public).unwrap();
        let server_key = derive_server_auth_key(psk, &server.private, &client.public).unwrap();

        assert_eq!(client_key, server_key);
    }

    #[test]
    fn derives_same_client_auth_key_from_cached_shared_secret() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let psk = b"0123456789abcdef0123456789abcdef";
        let shared = crate::crypto::session::x25519_shared_secret(&client.private, &server.public);

        let from_private = derive_client_auth_key(psk, &client.private, &server.public).unwrap();
        let from_shared = derive_client_auth_key_from_shared(psk, &shared).unwrap();

        assert_eq!(from_private, from_shared);
    }

    #[test]
    fn wrong_mask_ecdh_cannot_recover_timestamp_oracle_closed() {
        // Finding #10 regression: the v3 masks were HMAC(raw psk, observable),
        // so a passive attacker could offline-guess the PSK by recomputing the
        // mask and checking the recovered tail's leading-timestamp redundancy.
        // v4 keys the mask on HKDF(psk, X25519(server_static, tls_ephemeral)); an
        // attacker without the server static key cannot derive the mask key, so
        // with ANY wrong mask_ecdh the recovered timestamp is not the real one and
        // the oracle yields no PSK signal.
        let mut hello = client_hello_fixture("example.com");
        let parsed = parse_client_hello(&hello).unwrap();
        let public = parsed.client_random;
        let psk = b"0123456789abcdef0123456789abcdef";
        let auth_key = psk;
        let real_mask_ecdh = [0x55_u8; 32];
        let mut tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
        tail[..AUTH_TIMESTAMP_LEN].copy_from_slice(&1_700_000_000_u64.to_be_bytes());
        tail[AUTH_TIMESTAMP_LEN..].copy_from_slice(&[7_u8; AUTH_NONCE_LEN]);
        let encoded_random = build_masked_stateful_client_random(
            psk,
            &real_mask_ecdh,
            "example.com",
            &public,
            &tail,
        )
        .unwrap();
        let session_id = build_masked_stateful_auth_session_id(
            psk,
            &real_mask_ecdh,
            auth_key,
            "example.com",
            &public,
            &encoded_random,
            &tail,
        )
        .unwrap();
        let random_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2;
        hello[random_offset..random_offset + 32].copy_from_slice(&encoded_random);
        hello[parsed.session_id_range.clone()].copy_from_slice(&session_id);

        // An all-zero mask_ecdh (what a small-order/identity peer point produces) is
        // deliberately NOT rejected — see `reject_degenerate_shared_secret` — so it
        // must behave like any other wrong mask: recovery succeeds structurally but
        // yields garbage, never the real timestamp.
        for wrong in [[0_u8; 32], [0x11_u8; 32], [0xAB_u8; 32]] {
            let material = recover_stateful_auth_material(&hello, psk, &wrong)
                .unwrap()
                .unwrap();
            let recovered_ts =
                u64::from_be_bytes(material.tail[..AUTH_TIMESTAMP_LEN].try_into().unwrap());
            assert_ne!(
                recovered_ts, 1_700_000_000,
                "a wrong mask_ecdh must not recover the real timestamp"
            );
        }

        // The correct mask_ecdh still recovers it (sanity).
        let material = recover_stateful_auth_material(&hello, psk, &real_mask_ecdh)
            .unwrap()
            .unwrap();
        assert_eq!(
            u64::from_be_bytes(material.tail[..AUTH_TIMESTAMP_LEN].try_into().unwrap()),
            1_700_000_000
        );
    }

    #[test]
    fn verifies_masked_stateful_client_random_and_tail() {
        // Shares the construction with `valid_authed_hello`; this case additionally
        // asserts the recovered key_share / timestamp / nonce round-trip. The
        // fixture's client_random ([0x22; 32]) is the ParallaX public key share.
        let public = parse_client_hello(&client_hello_fixture(TEST_SNI))
            .unwrap()
            .client_random;
        let auth = recover_and_verify(&valid_authed_hello(TEST_SNI));

        assert!(auth.authenticated);
        assert_eq!(auth.x25519_key_share, Some(public));
        assert_eq!(auth.timestamp, Some(TEST_TIMESTAMP));
        assert_eq!(auth.nonce, Some(TEST_NONCE));
    }

    // ---- Issue #50 (#3): field-mutation / negative property tests ----
    //
    // Every authenticated field must fail verification when mutated. Replay is NOT
    // tested here: this layer is stateless, so replay rejection is enforced and
    // tested in crypto/replay.rs. The reject path's crypto-work / X25519-op-count
    // uniformity (missing key_share / recover-None / auth-fail) is a property of
    // handshake::server::decide_connection_inbound and is tested there
    // (rejection_path_x25519_count_*); this layer performs no DH.

    const TEST_SNI: &str = "example.com";
    const TEST_PSK: &[u8] = b"0123456789abcdef0123456789abcdef";
    const TEST_MASK_ECDH: [u8; 32] = [0x55_u8; 32];
    const TEST_TIMESTAMP: u64 = 1_700_000_000;
    const TEST_NONCE: [u8; AUTH_NONCE_LEN] = [7_u8; AUTH_NONCE_LEN];

    /// Builds a fully valid masked-stateful authenticated ClientHello for `sni`.
    fn valid_authed_hello(sni: &str) -> Vec<u8> {
        let mut hello = client_hello_fixture(sni);
        let parsed = parse_client_hello(&hello).unwrap();
        let public = parsed.client_random;
        let mut tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
        tail[..AUTH_TIMESTAMP_LEN].copy_from_slice(&TEST_TIMESTAMP.to_be_bytes());
        tail[AUTH_TIMESTAMP_LEN..].copy_from_slice(&TEST_NONCE);
        let encoded_random =
            build_masked_stateful_client_random(TEST_PSK, &TEST_MASK_ECDH, sni, &public, &tail)
                .unwrap();
        let session_id = build_masked_stateful_auth_session_id(
            TEST_PSK,
            &TEST_MASK_ECDH,
            TEST_PSK,
            sni,
            &public,
            &encoded_random,
            &tail,
        )
        .unwrap();
        let random_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2;
        hello[random_offset..random_offset + 32].copy_from_slice(&encoded_random);
        hello[parsed.session_id_range].copy_from_slice(&session_id);
        hello
    }

    fn recover_and_verify(hello: &[u8]) -> ClientAuth {
        let material = recover_material(hello);
        verify_masked_stateful_client_hello_auth_with_material(hello, TEST_PSK, &material).unwrap()
    }

    /// Recovers the stateful auth material for `hello` under the test PSK/mask.
    /// Shared by the field-mutation tests, which then perturb one recovered field.
    fn recover_material(hello: &[u8]) -> StatefulAuthMaterial {
        recover_stateful_auth_material(hello, TEST_PSK, &TEST_MASK_ECDH)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn unmutated_hello_authenticates() {
        assert!(recover_and_verify(&valid_authed_hello(TEST_SNI)).authenticated);
    }

    #[test]
    fn changing_sni_fails() {
        // Same-length host swap so record offsets are unchanged; the SNI is bound
        // into both the carrier masks and the auth tag, so verification must fail.
        let mut hello = valid_authed_hello(TEST_SNI);
        let pos = hello
            .windows(TEST_SNI.len())
            .position(|w| w == TEST_SNI.as_bytes())
            .expect("sni present in record");
        hello[pos..pos + TEST_SNI.len()].copy_from_slice(b"example.net");
        assert!(!recover_and_verify(&hello).authenticated);
    }

    #[test]
    fn changing_encoded_client_random_fails() {
        let mut hello = valid_authed_hello(TEST_SNI);
        let random_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2;
        hello[random_offset] ^= 0x01;
        assert!(!recover_and_verify(&hello).authenticated);
    }

    #[test]
    fn changing_encoded_tail_fails() {
        let mut hello = valid_authed_hello(TEST_SNI);
        let parsed = parse_client_hello(&hello).unwrap();
        // The encoded tail occupies session_id[AUTH_TAG_LEN..].
        let tail_start = parsed.session_id_range.start + AUTH_TAG_LEN;
        hello[tail_start] ^= 0x01;
        assert!(!recover_and_verify(&hello).authenticated);
    }

    #[test]
    fn changing_auth_tag_fails() {
        let mut hello = valid_authed_hello(TEST_SNI);
        let parsed = parse_client_hello(&hello).unwrap();
        // The tag occupies session_id[..AUTH_TAG_LEN].
        hello[parsed.session_id_range.start] ^= 0x01;
        assert!(!recover_and_verify(&hello).authenticated);
    }

    #[test]
    fn changing_parallax_public_key_fails() {
        // Mutate the recovered ParallaX public key only; the record (and thus the
        // stored tag) is unchanged, so the recomputed tag must no longer match.
        let hello = valid_authed_hello(TEST_SNI);
        let mut material = recover_material(&hello);
        material.x25519_public[0] ^= 0x01;
        let auth =
            verify_masked_stateful_client_hello_auth_with_material(&hello, TEST_PSK, &material)
                .unwrap();
        assert!(!auth.authenticated);
    }

    #[test]
    fn changing_timestamp_fails() {
        let hello = valid_authed_hello(TEST_SNI);
        let mut material = recover_material(&hello);
        material.tail[0] ^= 0x01; // first timestamp byte
        let auth =
            verify_masked_stateful_client_hello_auth_with_material(&hello, TEST_PSK, &material)
                .unwrap();
        assert!(!auth.authenticated);
    }

    #[test]
    fn changing_nonce_fails() {
        let hello = valid_authed_hello(TEST_SNI);
        let mut material = recover_material(&hello);
        material.tail[AUTH_TIMESTAMP_LEN] ^= 0x01; // first nonce byte
        let auth =
            verify_masked_stateful_client_hello_auth_with_material(&hello, TEST_PSK, &material)
                .unwrap();
        assert!(!auth.authenticated);
    }

    #[test]
    fn wrong_psk_fails() {
        let hello = valid_authed_hello(TEST_SNI);
        let material = recover_material(&hello);
        let auth = verify_masked_stateful_client_hello_auth_with_material(
            &hello,
            b"a totally different 32-byte psk!",
            &material,
        )
        .unwrap();
        assert!(!auth.authenticated);
    }

    #[test]
    fn missing_sni_is_unauthenticated_without_extra_oracle() {
        // A ClientHello with a valid 32-byte session_id but NO SNI: verification
        // must report unauthenticated. The returned ClientAuth still exposes the
        // material-derived timestamp/nonce/key_share (intended, uniform shape) so
        // the missing-SNI path is not a distinguishable oracle beyond "not authed".
        use crate::tls::client_hello::tests::client_hello_fixture_with_key_share_no_sni;
        let hello = client_hello_fixture_with_key_share_no_sni(&[0x22_u8; 32]);
        let mut tail = [0_u8; STATEFUL_AUTH_TAIL_LEN];
        tail[..AUTH_TIMESTAMP_LEN].copy_from_slice(&TEST_TIMESTAMP.to_be_bytes());
        tail[AUTH_TIMESTAMP_LEN..].copy_from_slice(&TEST_NONCE);
        let material = StatefulAuthMaterial {
            x25519_public: [0x22_u8; 32],
            tail,
        };
        let auth =
            verify_masked_stateful_client_hello_auth_with_material(&hello, TEST_PSK, &material)
                .unwrap();
        assert!(!auth.authenticated);
        assert_eq!(auth.sni, None);
        assert_eq!(auth.x25519_key_share, Some([0x22_u8; 32]));
        assert_eq!(auth.timestamp, Some(TEST_TIMESTAMP));
        assert_eq!(auth.nonce, Some(TEST_NONCE));
    }

    // ---- Issue #54: kill surviving cargo-mutants in the auth-key / tail / mask
    // derivation helpers. These pin the *content* of values whose constant-return
    // mutants (Ok([0;..]) / Ok([1;..])) the field-level tests above did not catch.

    #[test]
    fn build_auth_tail_embeds_a_live_timestamp_and_random_nonce() {
        // Kills `build_auth_tail -> Ok([0;..])` / `Ok([1;..])` and
        // `current_unix_timestamp -> Ok(0)` / `Ok(1)`: the tail's leading 8 bytes are
        // the real Unix time (well past 2021), and the nonce bytes are not constant.
        use rand::rngs::OsRng;
        let tail = build_auth_tail(&mut OsRng).unwrap();
        let ts = u64::from_be_bytes(tail[..AUTH_TIMESTAMP_LEN].try_into().unwrap());
        assert!(
            ts > 1_600_000_000,
            "tail timestamp must be the live clock, not 0/1 (got {ts})"
        );
        // The all-0 / all-1 constant-return mutants would make the whole tail uniform.
        assert!(
            tail.iter().any(|&b| b != 0) && tail.iter().any(|&b| b != 1),
            "the tail is not a constant array"
        );
        // Two draws share the (second-granularity) timestamp prefix but differ in the
        // random nonce suffix — a constant-return mutant could not produce that.
        let tail2 = build_auth_tail(&mut OsRng).unwrap();
        assert_ne!(
            tail[AUTH_TIMESTAMP_LEN..],
            tail2[AUTH_TIMESTAMP_LEN..],
            "the nonce suffix is freshly random per call"
        );
    }

    #[test]
    fn os_rng_auth_nonce_smoke_keeps_live_timestamps_and_distinct_nonces() {
        let before = current_unix_timestamp().unwrap();
        let mut timestamps = Vec::new();
        let mut nonces = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let tail = build_auth_tail(&mut rand::rngs::OsRng).unwrap();
            let (timestamp, nonce) = auth_tail_timestamp_nonce(&tail);
            timestamps.push(timestamp);
            assert!(nonces.insert(nonce), "OS-backed auth nonce repeated");
        }
        let after = current_unix_timestamp().unwrap();
        assert!(timestamps
            .into_iter()
            .all(|timestamp| (before..=after).contains(&timestamp)));
        // A bounded uniqueness/clock smoke test cannot establish OS entropy
        // quality and does not exercise an unavailable OS-RNG failure seam.
    }

    #[test]
    fn derived_auth_key_is_nonconstant_and_binds_the_shared_secret() {
        // Kills `derive_auth_key_from_shared -> Ok([0;32])` / `Ok([1;32])`: the key is
        // neither constant nor independent of the X25519 shared secret.
        let psk = b"0123456789abcdef0123456789abcdef";
        let k1 = derive_client_auth_key_from_shared(psk, &[0x11_u8; 32]).unwrap();
        let k2 = derive_client_auth_key_from_shared(psk, &[0x22_u8; 32]).unwrap();
        assert_ne!(*k1, [0_u8; 32], "key is not the all-zero constant mutant");
        assert_ne!(*k1, [1_u8; 32], "key is not the all-one constant mutant");
        assert_ne!(
            *k1, *k2,
            "a different shared secret yields a different auth key"
        );
    }

    #[test]
    fn client_random_mask_is_nonconstant_and_binds_the_tail() {
        // Kills `stateful_client_random_mask -> Ok([1;32])`: masking the SAME public
        // key under two different tails yields two different carriers, which a
        // constant mask could not do (XOR with a constant would preserve the
        // difference, but a CONSTANT mask makes both encode to `public ^ const`,
        // i.e. identical for identical `public`).
        let psk = b"0123456789abcdef0123456789abcdef";
        let mask_ecdh = [0x55_u8; 32];
        let public = [0x22_u8; 32];
        let mut tail_a = [0_u8; STATEFUL_AUTH_TAIL_LEN];
        tail_a[..AUTH_TIMESTAMP_LEN].copy_from_slice(&1_700_000_000_u64.to_be_bytes());
        let mut tail_b = tail_a;
        tail_b[AUTH_TIMESTAMP_LEN] ^= 0xFF; // differ only in the nonce
        let enc_a =
            build_masked_stateful_client_random(psk, &mask_ecdh, "example.com", &public, &tail_a)
                .unwrap();
        let enc_b =
            build_masked_stateful_client_random(psk, &mask_ecdh, "example.com", &public, &tail_b)
                .unwrap();
        assert_ne!(
            enc_a, enc_b,
            "the mask binds the tail: a constant mask would make these equal"
        );
        // And the mask actually hides the public key (carrier != raw public).
        assert_ne!(
            enc_a, public,
            "the carrier is masked, not the raw public key"
        );
    }

    #[test]
    fn empty_auth_key_is_rejected() {
        // An empty auth key short-circuits to EmptyPsk before any recovered
        // material or stored tag is read, so a parseable hello plus a placeholder
        // material is enough to exercise the guard — no recover scaffolding needed.
        let hello = valid_authed_hello(TEST_SNI);
        let material = StatefulAuthMaterial {
            x25519_public: [0_u8; 32],
            tail: [0_u8; STATEFUL_AUTH_TAIL_LEN],
        };
        assert!(matches!(
            verify_masked_stateful_client_hello_auth_with_material(&hello, b"", &material),
            Err(AuthError::EmptyPsk)
        ));
    }

    // ---- Statistical uniformity & zero bit/curve-bias verification ----

    /// Minimal radix-2^51 field arithmetic mod p = 2^255 - 19 to test whether a
    /// 32-byte value (interpreted as a Curve25519 Montgomery u-coordinate) is a
    /// quadratic residue on the curve (u^3 + 486662*u^2 + u is a square mod p).
    /// Raw X25519 public keys are 100% on-curve with bit 255 == 0; uniform
    /// 256-bit random strings (and properly masked ParallaX ClientHello.random
    /// carriers) must be ~50% on-curve and ~50% bit-255 == 1.
    fn is_curve25519_u_on_curve(bytes: &[u8; 32]) -> bool {
        const MASK51: u64 = (1_u64 << 51) - 1;
        fn from_bytes(b: &[u8; 32]) -> [u64; 5] {
            let load64 =
                |off: usize| -> u64 { u64::from_le_bytes(b[off..off + 8].try_into().unwrap()) };
            [
                load64(0) & MASK51,
                (load64(6) >> 3) & MASK51,
                (load64(12) >> 6) & MASK51,
                (load64(19) >> 1) & MASK51,
                (load64(24) >> 12) & MASK51, // clears bit 255 automatically
            ]
        }
        fn reduce(mut t: [u128; 5]) -> [u64; 5] {
            for _ in 0..2 {
                for i in 0..4 {
                    let c = t[i] >> 51;
                    t[i] &= u128::from(MASK51);
                    t[i + 1] += c;
                }
                let c = t[4] >> 51;
                t[4] &= u128::from(MASK51);
                t[0] += c * 19;
            }
            let c = t[0] >> 51;
            t[0] &= u128::from(MASK51);
            t[1] += c;
            [
                t[0] as u64,
                t[1] as u64,
                t[2] as u64,
                t[3] as u64,
                t[4] as u64,
            ]
        }
        fn add(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
            reduce([
                u128::from(a[0]) + u128::from(b[0]),
                u128::from(a[1]) + u128::from(b[1]),
                u128::from(a[2]) + u128::from(b[2]),
                u128::from(a[3]) + u128::from(b[3]),
                u128::from(a[4]) + u128::from(b[4]),
            ])
        }
        fn mul(a: [u64; 5], b: [u64; 5]) -> [u64; 5] {
            let mut t = [0_u128; 5];
            for i in 0..5 {
                for j in 0..5 {
                    let prod = u128::from(a[i]) * u128::from(b[j]);
                    if i + j < 5 {
                        t[i + j] += prod;
                    } else {
                        t[i + j - 5] += prod * 19;
                    }
                }
            }
            reduce(t)
        }
        fn canonical_is_one(a: [u64; 5]) -> bool {
            let mut x = reduce([
                u128::from(a[0]),
                u128::from(a[1]),
                u128::from(a[2]),
                u128::from(a[3]),
                u128::from(a[4]),
            ]);
            // Subtract p = 2^255 - 19 if x >= p (equivalently x + 19 >= 2^255).
            let mut q = (x[0] + 19) >> 51;
            q = (x[1] + q) >> 51;
            q = (x[2] + q) >> 51;
            q = (x[3] + q) >> 51;
            q = (x[4] + q) >> 51;
            if q != 0 {
                x[0] += 19;
                for i in 0..4 {
                    x[i + 1] += x[i] >> 51;
                    x[i] &= MASK51;
                }
                x[4] &= MASK51;
            }
            x == [1, 0, 0, 0, 0]
        }

        let u = from_bytes(bytes);
        let u2 = mul(u, u);
        let u3 = mul(u2, u);
        let a24_term = mul(u2, [486_662, 0, 0, 0, 0]);
        let rhs = add(add(u3, a24_term), u);
        // Euler's criterion: rhs^((p-1)/2) mod p == 1 iff rhs is a quadratic residue.
        // (p - 1) / 2 = 2^254 - 10: bits 253..=4 are 1, bit 3 = 0, bit 2 = 1, bit 1 = 1, bit 0 = 0.
        let mut acc = [1_u64, 0, 0, 0, 0];
        let mut base = rhs;
        for bit in 0..254 {
            let set = if bit >= 4 { true } else { matches!(bit, 1 | 2) };
            if set {
                acc = mul(acc, base);
            }
            base = mul(base, base);
        }
        canonical_is_one(acc)
    }

    #[test]
    fn masked_client_random_and_session_id_are_statistically_uniform_with_no_curve_or_bit_bias() {
        use crate::crypto::session::x25519_public_from_private;
        use rand::{rngs::StdRng, SeedableRng};

        const N: usize = 2048;
        let mut rng = StdRng::seed_from_u64(0x5061_7261_6c6c_6158);
        let psk = b"0123456789abcdef0123456789abcdef";
        let mut server_priv = [0_u8; 32];
        rng.fill_bytes(&mut server_priv);
        let server_pub = x25519_public_from_private(&server_priv);

        let mut raw_bit255_ones = 0_usize;
        let mut raw_on_curve = 0_usize;

        let mut enc_bit255_ones = 0_usize;
        let mut enc_on_curve = 0_usize;
        let mut random_ones = 0_usize;
        let mut sid_ones = 0_usize;
        let mut cross_xor_ones = 0_usize;
        let mut random_hist = [0_u64; 256];
        let mut sid_hist = [0_u64; 256];
        // Specifically audit the 8 timestamp bytes (session_id[16..24]), where
        // unmasked big-endian UNIX timestamps carry near-zero entropy.
        let mut ts_region_hist = [0_u64; 256];

        for i in 0..N {
            let mut parallax_priv = [0_u8; 32];
            let mut tls_priv = [0_u8; 32];
            rng.fill_bytes(&mut parallax_priv);
            rng.fill_bytes(&mut tls_priv);
            let parallax_pub = x25519_public_from_private(&parallax_priv);
            let auth_key = derive_client_auth_key(psk, &parallax_priv, &server_pub).unwrap();
            let mask_ecdh = x25519_shared_secret(&tls_priv, &server_pub);
            let tail = build_auth_tail_at(1_760_000_000 + (i as u64 / 4), &mut rng);

            // Negative control on raw X25519 public keys: proves our distinguisher
            // has full discriminating power if carrier masking were ever broken.
            if (parallax_pub[31] & 0x80) != 0 {
                raw_bit255_ones += 1;
            }
            if is_curve25519_u_on_curve(&parallax_pub) {
                raw_on_curve += 1;
            }

            let encoded_random = build_masked_stateful_client_random(
                psk,
                &mask_ecdh,
                "apple.com",
                &parallax_pub,
                &tail,
            )
            .unwrap();
            let session_id = build_masked_stateful_auth_session_id(
                psk,
                &mask_ecdh,
                auth_key.as_slice(),
                "apple.com",
                &parallax_pub,
                &encoded_random,
                &tail,
            )
            .unwrap();

            if (encoded_random[31] & 0x80) != 0 {
                enc_bit255_ones += 1;
            }
            if is_curve25519_u_on_curve(&encoded_random) {
                enc_on_curve += 1;
            }
            for (&rb, &sb) in encoded_random.iter().zip(session_id.iter()) {
                random_ones += rb.count_ones() as usize;
                sid_ones += sb.count_ones() as usize;
                cross_xor_ones += (rb ^ sb).count_ones() as usize;
                random_hist[rb as usize] += 1;
                sid_hist[sb as usize] += 1;
            }
            for &b in &session_id[AUTH_TAG_LEN..AUTH_TAG_LEN + AUTH_TIMESTAMP_LEN] {
                ts_region_hist[b as usize] += 1;
            }
        }

        // Negative control assertions: raw X25519 keys MUST trip both detectors.
        assert_eq!(raw_bit255_ones, 0, "raw X25519 always has bit 255 == 0");
        assert_eq!(raw_on_curve, N, "raw X25519 keys are always on-curve QRs");

        // Masked ClientHello.random MUST eliminate both bit-255 and Legendre bias.
        assert!(
            (890..=1158).contains(&enc_bit255_ones),
            "masked ClientHello.random bit-255 bias detected: {enc_bit255_ones}/{N}"
        );
        assert!(
            (890..=1158).contains(&enc_on_curve),
            "masked ClientHello.random Curve25519 Legendre bias detected: {enc_on_curve}/{N}"
        );

        // Global monobit & cross-field XOR balance across 524,288 bits (~50% +/- 6 sigma).
        let total_bits = N * 32 * 8;
        let expected_ones = total_bits / 2;
        let tol = 2_200; // >6 sigma (sigma = 362)
        for (name, count) in [
            ("ClientHello.random", random_ones),
            ("ClientHello.session_id", sid_ones),
            ("random^session_id", cross_xor_ones),
        ] {
            assert!(
                count.abs_diff(expected_ones) <= tol,
                "{name} monobit skew: {count}/{total_bits}"
            );
        }

        // Pearson chi-square byte uniformity (df = 255; critical value at p=1e-6 is ~373).
        let chi2 = |hist: &[u64; 256], total: usize| -> f64 {
            let exp = total as f64 / 256.0;
            hist.iter()
                .map(|&c| {
                    let d = c as f64 - exp;
                    d * d / exp
                })
                .sum()
        };
        let chi2_rand = chi2(&random_hist, N * 32);
        let chi2_sid = chi2(&sid_hist, N * 32);
        let chi2_ts = chi2(&ts_region_hist, N * AUTH_TIMESTAMP_LEN);
        assert!(chi2_rand < 370.0, "random byte chi2={chi2_rand:.2}");
        assert!(chi2_sid < 370.0, "session_id byte chi2={chi2_sid:.2}");
        assert!(
            chi2_ts < 370.0,
            "masked timestamp region byte chi2={chi2_ts:.2}"
        );
    }
}
