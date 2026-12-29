//! Safari 27 single-path TLS camouflage backend.
//!
//! ParallaX intentionally owns the visible TLS 1.3 wire image here instead of
//! delegating the client state machine to rustls. The implementation is narrow
//! on purpose: Safari 27-style ClientHello, TLS 1.3 server-authenticated
//! handshake, and the small amount of encrypted HTTP/2 camouflage traffic that
//! ParallaX sends before switching to its own data records.

use std::{
    fmt, io,
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aes_gcm::{Aes128Gcm, Aes256Gcm};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305,
};
use flate2::{Decompress, FlushDecompress, Status};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use zeroize::Zeroizing;

use super::{
    record::{
        change_cipher_spec, parse_header, read_record, TlsRecordReader, TLS_CONTENT_ALERT,
        TLS_CONTENT_APPLICATION_DATA,
    },
    safari_shape::{
        write_key_share_extension, write_signature_algorithms_extension,
        write_supported_groups_extension, write_supported_versions_extension, GreaseSet,
        GROUP_SECP256R1, GROUP_SECP384R1, GROUP_SECP521R1, GROUP_X25519, GROUP_X25519_MLKEM768,
        MLKEM768_PUBLIC_KEY_LEN, SIG_ECDSA_SECP256R1_SHA256, SIG_ECDSA_SECP384R1_SHA384,
        SIG_RSA_PKCS1_SHA256, SIG_RSA_PKCS1_SHA384, SIG_RSA_PKCS1_SHA512, SIG_RSA_PSS_RSAE_SHA256,
        SIG_RSA_PSS_RSAE_SHA384, SIG_RSA_PSS_RSAE_SHA512, TLS12, TLS13, TLS_AES_128_GCM_SHA256,
        TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, X25519_KEY_LEN,
    },
    server_hello::{
        is_compat_change_cipher_spec, parse_server_hello_records, server_hello_payload,
        ServerHelloReassembly, MAX_CHANGE_CIPHER_SPEC_RECORDS,
    },
};
#[cfg(test)]
use crate::crypto::auth::{current_unix_timestamp, recover_stateful_auth_material};
use crate::crypto::{
    auth::{
        build_auth_tail, build_masked_stateful_auth_session_id_with_mask_key,
        build_masked_stateful_client_random_with_mask_key, derive_client_auth_key_from_shared,
        derive_mask_key, recover_stateful_auth_material_from_parsed_with_mask_key,
        verify_masked_stateful_client_hello_auth_with_parsed_material, AuthError,
    },
    session::{
        x25519_public_and_shared, x25519_public_from_private, x25519_shared_secret, X25519KeyPair,
    },
};
use crate::fingerprint::http2::{Http2Fingerprint, Http2FingerprintError, Http2FrameHeader};
use crate::tls::client_hello::parse_client_hello;
#[cfg(test)]
use crate::tls::server_hello::parse_server_hello;
use crate::tls::server_hello::ServerHelloError;

const POST_HANDSHAKE_DRAIN_LIMIT: usize = 4;
// Only finish a record whose prefix was already consumed; never wait for a new
// post-handshake record during the ready-only drain.
const TLS_RECORD_COMPLETION_TIMEOUT: Duration = Duration::from_secs(20);
const FATAL_ALERT_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
const H2_SETTINGS_RECORD_LIMIT: usize = 8;
// Covers the round trip to an origin that sends its SETTINGS only after the
// client's Finished; the wait ends when they arrive.
const H2_SETTINGS_TIMEOUT: Duration = Duration::from_millis(1500);
const H2_FRAME_BUFFER_LIMIT: usize = 64 * 1024;
const MAX_POST_HANDSHAKE_MESSAGE: usize = 64 * 1024;
const POST_HANDSHAKE_BUFFER_LIMIT: usize =
    MAX_POST_HANDSHAKE_MESSAGE + 4 + super::record::MAX_TLS_RECORD_PAYLOAD + 256;

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_RECORD_APPLICATION_DATA: u8 = 0x17;
const TLS_RECORD_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_RECORD_VERSION_CLIENT_HELLO: [u8; 2] = [0x03, 0x01];
const TLS_RECORD_VERSION_TLS13: [u8; 2] = [0x03, 0x03];

// RFC 8446 alert bytes. A warning-level close_notify (level 1, description 0) is
// the graceful end-of-stream a served origin sends before/around its FIN; it is
// the only alert value tolerated as a clean close (see is_warning_close_notify).
const TLS_ALERT_LEVEL_WARNING: u8 = 0x01;
const TLS_ALERT_DESC_CLOSE_NOTIFY: u8 = 0x00;
const TLS_ALERT_DESC_UNEXPECTED_MESSAGE: u8 = 10;
const TLS_ALERT_DESC_RECORD_OVERFLOW: u8 = 22;
const TLS_ALERT_DESC_BAD_CERTIFICATE: u8 = 42;
const TLS_ALERT_DESC_ILLEGAL_PARAMETER: u8 = 47;
const TLS_ALERT_DESC_DECODE_ERROR: u8 = 50;
const TLS_ALERT_DESC_DECRYPT_ERROR: u8 = 51;
const TLS_ALERT_DESC_MISSING_EXTENSION: u8 = 109;
const TLS_ALERT_DESC_UNSUPPORTED_EXTENSION: u8 = 110;

/// Upper bound on a decompressed server certificate chain (TLS 1.3 cert
/// compression). Real chains are a few KiB; 256 KiB is generous headroom while
/// bounding the memory an attacker-supplied CompressedCertificate can force.
const MAX_DECOMPRESSED_CERT_CHAIN: usize = 256 * 1024;

/// Upper bound on a single encrypted handshake message length declared by the
/// (still-unauthenticated, at this stage) server. Must exceed
/// `MAX_DECOMPRESSED_CERT_CHAIN` (256 KiB) plus Certificate framing — the largest
/// legitimate member of the flight — while killing the ~16 MiB memory-amplification
/// vector a malicious cover origin could otherwise force via one length field.
const MAX_ENCRYPTED_HANDSHAKE_MESSAGE: usize = 512 * 1024;

/// Upper bound on the number of records read while assembling the encrypted
/// server flight. A keyed peer (the cover origin, or a MITM holding the handshake
/// keys) could otherwise trickle AEAD-valid records that each decrypt to a
/// 0/1-byte fragment, keeping `flight.finished == false` forever without ever
/// growing the buffer. A real TLS 1.3 flight is a handful of records even when a
/// ~256 KiB cert chain is fragmented into 16 KiB records, so this leaves ample
/// headroom while bounding the per-flight loop. Defense-in-depth: the outer
/// `CLIENT_ESTABLISH_TIMEOUT` already bounds wall-clock time.
const MAX_SERVER_FLIGHT_RECORDS: usize = 256;

/// Upper bound on total decrypted handshake bytes accumulated across the server
/// flight. Bounds the "grow forever with small-but-nonzero fragments" variant of
/// the same trickle: the whole legitimate flight (EncryptedExtensions,
/// Certificate up to `MAX_ENCRYPTED_HANDSHAKE_MESSAGE`, CertificateVerify,
/// Finished) fits within one max-size message plus framing for the small ones.
const MAX_SERVER_FLIGHT_DECRYPTED_BYTES: usize = MAX_ENCRYPTED_HANDSHAKE_MESSAGE + 64 * 1024;

/// Keep the aggregate limit's exact inclusive boundary independently testable.
/// A complete TLS flight may fail another validation before accumulating this
/// much plaintext, but defense-in-depth still requires rejecting the first
/// byte *past* the budget, not a byte *at* the budget.
fn server_flight_exceeds_decrypted_budget(total_decrypted: usize) -> bool {
    total_decrypted > MAX_SERVER_FLIGHT_DECRYPTED_BYTES
}

const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const HANDSHAKE_NEW_SESSION_TICKET: u8 = 0x04;
const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HANDSHAKE_CERTIFICATE: u8 = 0x0b;
const HANDSHAKE_CERTIFICATE_REQUEST: u8 = 0x0d;
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 0x0f;
const HANDSHAKE_FINISHED: u8 = 0x14;
const HANDSHAKE_KEY_UPDATE: u8 = 0x18;
const HANDSHAKE_COMPRESSED_CERTIFICATE: u8 = 0x19;
/// Synthetic handshake type that stands in for ClientHello1 in a
/// HelloRetryRequest transcript (RFC 8446 §4.4.1). Never sent on the wire.
const HANDSHAKE_MESSAGE_HASH: u8 = 0xfe;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SIGNED_CERTIFICATE_TIMESTAMP: u16 = 0x0012;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const CERT_COMPRESSION_ZLIB: u16 = 0x0001;

const AEAD_TAG_LEN: usize = 16;
const TLS13_IV_LEN: usize = 12;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

#[cfg(test)]
const LOOPBACK_CAMOUFLAGE_CERT_SHA256: [u8; 32] = [
    0x2b, 0x05, 0xc7, 0x0a, 0x17, 0x2e, 0xe9, 0x87, 0x32, 0xd1, 0xf5, 0xd0, 0x49, 0x48, 0xa2, 0x46,
    0xa8, 0xf7, 0x33, 0xa8, 0x48, 0x04, 0x64, 0xa5, 0x35, 0x42, 0xd2, 0x72, 0x03, 0x92, 0xa1, 0xc0,
];

#[derive(Debug, Error)]
pub enum Safari27TlsError {
    #[error("ClientHello authentication failed: {0}")]
    Auth(#[from] AuthError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("HTTP/2 fingerprint build failed: {0}")]
    Http2Fingerprint(#[from] Http2FingerprintError),
    #[error("invalid SNI for Safari TLS ServerName: {0}")]
    InvalidServerName(String),
    #[error("ServerHello parse failed: {0}")]
    ServerHello(#[from] ServerHelloError),
    #[error("Safari 27 TLS camouflage did not observe a TLS 1.3 ServerHello")]
    MissingServerHello,
    #[error("Safari 27 TLS camouflage generated an unauthenticated ClientHello")]
    UnauthenticatedClientHello,
    #[error("TLS handshake parse failed: {0}")]
    Handshake(String),
    #[error("TLS protocol error (alert {description}): {message}")]
    Protocol { description: u8, message: String },
    #[error("unsupported TLS handshake path: {0}")]
    Unsupported(&'static str),
    #[error("TLS alert from fallback origin: level={level} description={description}")]
    Alert { level: u8, description: u8 },
    #[error("TLS certificate verification failed: {0}")]
    Certificate(String),
    #[error("TLS AEAD operation failed")]
    Aead,
    #[error("TLS HKDF operation failed")]
    Hkdf,
    #[error("TLS ML-KEM operation failed")]
    MlKem,
}

impl Safari27TlsError {
    fn protocol(description: u8, message: impl Into<String>) -> Self {
        Self::Protocol {
            description,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum RecordDirection {
    Outbound,
    Inbound,
}

#[derive(Debug, Clone, Copy)]
pub struct RecordEvent {
    pub direction: RecordDirection,
    pub content_type: u8,
    pub len: usize,
}

pub trait RecordEventTap {
    fn on_record(&mut self, event: RecordEvent);
}

#[derive(Debug, Default)]
pub struct VecRecordTap {
    events: Vec<RecordEvent>,
}

impl VecRecordTap {
    pub fn events(&self) -> &[RecordEvent] {
        &self.events
    }
}

impl RecordEventTap for VecRecordTap {
    fn on_record(&mut self, event: RecordEvent) {
        self.events.push(event);
    }
}

/// Pluggable trust decision for the camouflage origin's certificate chain.
///
/// By default the client validates the chain with webpki against the platform
/// root store loaded through `rustls-native-certs`. A host that cannot load a
/// root store that way (an iOS app extension cannot enumerate the system roots)
/// injects its platform verifier here instead, for example one backed by
/// `SecTrustEvaluateWithError`. Either way the client still checks the server's
/// CertificateVerify signature against the leaf's public key itself.
pub trait ServerCertVerifier: Send + Sync + fmt::Debug {
    /// Verify that `end_entity` chains through `intermediates` to a trusted root
    /// and is valid for `server_name` at `now_unix_secs`. Every certificate is DER.
    fn verify(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        server_name: &str,
        now_unix_secs: u64,
    ) -> Result<(), String>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Safari27TlsCamouflage;

impl Safari27TlsCamouflage {
    pub fn start(
        &self,
        sni: String,
        psk: &[u8],
        server_public_key: &[u8; 32],
    ) -> Result<Safari27TlsSession, Safari27TlsError> {
        self.start_with_key_share(sni, psk, server_public_key, Self::prepare_key_share()?)
    }

    pub(crate) fn prepare_key_share() -> Result<DecapsulationKey, Safari27TlsError> {
        DecapsulationKey::generate(&ML_KEM_768).map_err(|_| Safari27TlsError::MlKem)
    }

    pub(crate) fn start_with_key_share(
        &self,
        sni: String,
        psk: &[u8],
        server_public_key: &[u8; 32],
        mlkem_dk: DecapsulationKey,
    ) -> Result<Safari27TlsSession, Safari27TlsError> {
        ServerName::try_from(sni.as_str())
            .map_err(|_| Safari27TlsError::InvalidServerName(sni.clone()))?;

        let mut parallax_priv = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(&mut *parallax_priv);
        let (parallax_pub, parallax_shared) =
            x25519_public_and_shared(&parallax_priv, server_public_key);
        let parallax_x25519 = X25519KeyPair {
            private: *parallax_priv,
            public: parallax_pub,
        };
        let parallax_shared_secret = Zeroizing::new(parallax_shared);
        let auth_key = derive_client_auth_key_from_shared(psk, &parallax_shared_secret)?;

        // Generate the standalone TLS X25519 ephemeral up-front: its public half
        // is carried UNMASKED in the standalone `x25519` key_share, and the v4
        // carrier-mask key is derived from X25519(server_static, this ephemeral)
        // so a passive observer (who lacks the server static private key) cannot
        // recompute the masks and therefore cannot run the v3 offline PSK-guessing
        // oracle. This MUST precede the mask builds below.
        let mut tls_priv = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(&mut *tls_priv);
        let (tls_pub, mask_ecdh_raw) = x25519_public_and_shared(&tls_priv, server_public_key);
        let tls_x25519 = X25519KeyPair {
            private: *tls_priv,
            public: tls_pub,
        };
        let mask_ecdh = Zeroizing::new(mask_ecdh_raw);
        let mask_key = derive_mask_key(psk, &mask_ecdh)?;

        // Real Safari 27 generates an INDEPENDENT X25519 keypair for the
        // classical component of X25519MLKEM768 (confirmed in both first-party
        // captures `safari27_{apple,cloudflare}_com_clienthello.bin`). Reusing
        // `tls_x25519.public` in both shares would be a 100%-TPR / ~0%-FPR
        // single-packet DPI signature.
        let mut tls_hybrid_priv = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(&mut *tls_hybrid_priv);
        let tls_hybrid_x25519 = X25519KeyPair {
            private: *tls_hybrid_priv,
            public: x25519_public_from_private(&tls_hybrid_priv),
        };

        let tail = build_auth_tail(&mut OsRng)?;

        let encoded_client_random = build_masked_stateful_client_random_with_mask_key(
            &mask_key,
            &sni,
            &parallax_x25519.public,
            &tail,
        )?;
        let session_id = build_masked_stateful_auth_session_id_with_mask_key(
            &mask_key,
            auth_key.as_slice(),
            &sni,
            &parallax_x25519.public,
            &encoded_client_random,
            &tail,
        )?;

        let mlkem_public = mlkem_dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .map_err(|_| Safari27TlsError::MlKem)?;
        let mut grease_seed = [0_u8; 6];
        OsRng.fill_bytes(&mut grease_seed);
        let grease = GreaseSet::from_seed(grease_seed);
        let client_hello = build_safari_client_hello(
            &sni,
            encoded_client_random,
            session_id,
            &tls_hybrid_x25519.public,
            &tls_x25519.public,
            mlkem_public.as_ref(),
            grease,
        )?;

        let parsed = parse_client_hello(&client_hello).map_err(AuthError::from)?;
        let Some(material) = recover_stateful_auth_material_from_parsed_with_mask_key(
            &client_hello,
            &mask_key,
            &parsed,
        )?
        else {
            return Err(Safari27TlsError::UnauthenticatedClientHello);
        };
        let auth = verify_masked_stateful_client_hello_auth_with_parsed_material(
            &client_hello,
            auth_key.as_slice(),
            &material,
            &parsed,
        )?;
        if !own_client_hello_is_authenticated(
            auth.authenticated,
            auth.x25519_key_share,
            parallax_x25519.public,
        ) {
            return Err(Safari27TlsError::UnauthenticatedClientHello);
        }

        Ok(Safari27TlsSession {
            client_hello,
            parallax_x25519,
            parallax_x25519_shared_secret: parallax_shared_secret,
            tls_x25519,
            tls_hybrid_x25519,
            tls_mlkem768_dk: mlkem_dk,
            sent_session_id: session_id,
            sni,
            accept_language: crate::fingerprint::http2::SAFARI27_ACCEPT_LANGUAGE.to_owned(),
            retry_key_share: None,
            tls13_selected: false,
            sent_compat_ccs: false,
            pending_http2_plaintext: Vec::new(),
            pending_post_handshake: Vec::new(),
            tap: VecRecordTap::default(),
            cert_verifier: None,
        })
    }
}

/// Keep both security requirements observable as independent test cases: a
/// verified MAC is insufficient if the recovered key_share is not OUR share.
fn own_client_hello_is_authenticated(
    authenticated: bool,
    recovered_share: Option<[u8; 32]>,
    expected_share: [u8; 32],
) -> bool {
    authenticated && recovered_share == Some(expected_share)
}

pub struct Safari27TlsSession {
    client_hello: Vec<u8>,
    parallax_x25519: X25519KeyPair,
    parallax_x25519_shared_secret: Zeroizing<[u8; 32]>,
    tls_x25519: X25519KeyPair,
    tls_hybrid_x25519: X25519KeyPair,
    tls_mlkem768_dk: DecapsulationKey,
    /// The `legacy_session_id` this client placed in its ClientHello. RFC 8446
    /// §4.1.3 requires the server to echo it back verbatim in the ServerHello, so
    /// it is retained here to enforce that exact echo at parse time (matching the
    /// BoringSSL/Safari client we imitate, which aborts on any mismatch).
    sent_session_id: [u8; 32],
    sni: String,
    /// `accept-language` value advertised in the H2 camouflage request. Defaults
    /// to [`crate::fingerprint::http2::SAFARI27_ACCEPT_LANGUAGE`]; overridable via
    /// [`Self::with_accept_language`] so an operator's configured locale flows
    /// into the emitted request instead of a fleet-wide constant.
    accept_language: String,
    /// Key share generated in response to a HelloRetryRequest, if one occurred.
    /// Its group supersedes the first ClientHello's shares for the ECDH step.
    retry_key_share: Option<RetryKeyShare>,
    /// Whether a ServerHello or HelloRetryRequest has selected TLS 1.3. From then
    /// on BoringSSL has the ChangeCipherSpec queued for whatever it sends next, also
    /// for a fatal alert, and no longer uses the ClientHello's record version.
    tls13_selected: bool,
    /// Whether the middlebox-compatibility ChangeCipherSpec has been sent.
    ///
    /// RFC 8446 §D.4 has the client send it exactly ONCE, immediately before its
    /// second flight. Without a HelloRetryRequest that flight is the encrypted
    /// Finished; with one it is ClientHello2, which arrives earlier. Both sites
    /// set this and both honor it, so an HRR handshake emits one CCS rather than
    /// two — a doubled CCS is a wire shape no real client produces.
    sent_compat_ccs: bool,
    /// HTTP/2 bytes received alongside post-handshake TLS tickets, before the
    /// client has sent its own HTTP/2 preface. Retain even a partial frame here.
    pending_http2_plaintext: Vec<u8>,
    /// Exact handshake framing shared by the ready-only drain and H2 phase.
    /// A fragmented ticket/KeyUpdate cannot be silently dropped at handoff.
    pending_post_handshake: Vec<u8>,
    tap: VecRecordTap,
    /// Injected origin-chain trust decision; `None` keeps the webpki + native
    /// roots path (see [`ServerCertVerifier`]).
    cert_verifier: Option<Arc<dyn ServerCertVerifier>>,
}

impl Safari27TlsSession {
    /// Borrow the raw ClientHello TLS record emitted by the handwritten Safari
    /// 26 path.
    pub fn client_hello_bytes(&self) -> &[u8] {
        &self.client_hello
    }

    /// Override the `accept-language` advertised in the H2 camouflage request
    /// (default: Safari en-US). The client threads its configured value here so
    /// the fleet is not a single fixed `accept-language` cross-connection tell.
    pub fn with_accept_language(mut self, accept_language: String) -> Self {
        self.accept_language = accept_language;
        self
    }

    /// Validate the origin's certificate chain with `verifier` instead of webpki
    /// and the native root store. `None` keeps the default path unchanged.
    pub fn with_cert_verifier(mut self, verifier: Option<Arc<dyn ServerCertVerifier>>) -> Self {
        self.cert_verifier = verifier;
        self
    }

    pub async fn complete(
        mut self,
        stream: &mut TcpStream,
    ) -> Result<CompletedSafari27Handshake, Safari27TlsError> {
        // Retain the current write epoch across every fallible handshake stage so
        // protocol failures produce an alert the peer can actually decrypt.
        let mut traffic_keys = None;
        let mut client_finished_sent = false;
        let result = async {
            let mut transcript = HandshakeTranscript::new();
            transcript.push_handshake_record(&self.client_hello)?;

            let client_hello = self.client_hello.clone();
            self.tap_records(RecordDirection::Outbound, &client_hello);
            stream.write_all(&self.client_hello).await?;

            let mut server_hello_record = self.read_server_hello_record(stream).await?;
            let mut hrr_exchange = None;
            if is_hello_retry_request(&server_hello_record) {
                let hrr_record = server_hello_record;
                let (second_client_hello, next_server_hello) = self
                    .retry_after_hello_retry_request(stream, &mut transcript, &hrr_record)
                    .await?;
                hrr_exchange = Some((hrr_record, second_client_hello));
                server_hello_record = next_server_hello;
            }
            transcript.push_handshake_record(&server_hello_record)?;
            let server_hello =
                parse_safari_server_hello(&server_hello_record, &self.sent_session_id)?;
            let shared_secret = self.tls_shared_secret(&server_hello)?;
            traffic_keys = Some(Tls13Keys::new(
                server_hello.cipher_suite,
                &shared_secret,
                &transcript,
            )?);
            let keys = traffic_keys
                .as_mut()
                .expect("handshake keys were installed");

            let server_flight = self
                .read_encrypted_server_flight(stream, keys, &mut transcript)
                .await?;
            keys.install_application_keys(&transcript)?;
            self.write_client_finished(
                stream,
                keys,
                &mut transcript,
                server_flight.certificate_request_seen,
            )
            .await?;
            client_finished_sent = true;

            let negotiated_alpn = keys.negotiated_alpn.clone();
            let post_handshake_records = self.open_http2_connection(stream, keys).await?;
            self.ensure_post_handshake_boundary()?;
            Ok::<_, Safari27TlsError>((
                server_hello_record,
                hrr_exchange,
                negotiated_alpn,
                post_handshake_records,
            ))
        }
        .await;
        let (server_hello_record, hrr_exchange, negotiated_alpn, post_handshake_records) =
            match result {
                Ok(completed) => completed,
                Err(error) => {
                    let cipher = traffic_keys.as_mut().map(|keys| {
                        if client_finished_sent {
                            &mut keys.client_application
                        } else {
                            &mut keys.client_handshake
                        }
                    });
                    self.send_fatal_alert(stream, cipher, &error).await;
                    return Err(error);
                }
            };

        Ok(CompletedSafari27Handshake {
            client_hello: self.client_hello,
            client_x25519: self.parallax_x25519,
            x25519_shared_secret: self.parallax_x25519_shared_secret,
            server_hello_record,
            hrr_exchange,
            record_events: self.tap.events,
            negotiated_alpn,
            post_handshake_records,
        })
    }

    async fn send_fatal_alert(
        &mut self,
        stream: &mut TcpStream,
        cipher: Option<&mut RecordCipher>,
        error: &Safari27TlsError,
    ) {
        let Some(description) = fatal_alert_description(error) else {
            return;
        };
        let alert = [2, description];
        let mut flight = Vec::new();
        if self.tls13_selected {
            self.append_compat_ccs_once(&mut flight);
        }
        match cipher {
            Some(cipher) => match cipher.encrypt_record(TLS_CONTENT_ALERT, &alert) {
                Ok(record) => flight.extend_from_slice(&record),
                Err(_) => return,
            },
            None => {
                let [major, minor] = if self.tls13_selected {
                    TLS_RECORD_VERSION_TLS13
                } else {
                    TLS_RECORD_VERSION_CLIENT_HELLO
                };
                flight.extend_from_slice(&[TLS_CONTENT_ALERT, major, minor, 0, 2]);
                flight.extend_from_slice(&alert);
            }
        }
        self.tap_records(RecordDirection::Outbound, &flight);
        // Sending an alert must neither replace the original failure nor let a
        // peer that stopped reading hold establishment indefinitely.
        let _ = timeout(FATAL_ALERT_WRITE_TIMEOUT, stream.write_all(&flight)).await;
    }

    /// Append the TLS 1.3 middlebox-compatibility ChangeCipherSpec into `out`,
    /// at most once per connection (RFC 8446 §D.4).
    ///
    /// A real BoringSSL/Safari client emits `14 03 03 00 01 01` immediately before
    /// its SECOND flight, COALESCED into the same TCP write as that flight (e.g.
    /// 6B CCS + 58B Finished = one 64B TCP segment in `safari27_tcp_records.tsv`
    /// pkt 202 and `safari27_tcp_bigpost_records.tsv` pkt 32). Writing CCS in its
    /// own `write_all` under `TCP_NODELAY` would emit a standalone 6-byte TCP
    /// packet no real Safari client produces.
    ///
    /// The CCS is a record-layer message, not a handshake message, so it is never
    /// folded into the handshake transcript (which must stay CH || SH || ... for
    /// the Finished verify_data). The server treats it as undecryptable camouflage
    /// and forwards it verbatim to the origin.
    fn append_compat_ccs_once(&mut self, out: &mut Vec<u8>) {
        if self.sent_compat_ccs {
            return;
        }
        out.extend_from_slice(&change_cipher_spec());
        self.sent_compat_ccs = true;
    }

    #[cfg(test)]
    async fn send_compat_ccs_once(
        &mut self,
        stream: &mut TcpStream,
    ) -> Result<(), Safari27TlsError> {
        let mut ccs = Vec::with_capacity(6);
        self.append_compat_ccs_once(&mut ccs);
        if ccs.is_empty() {
            return Ok(());
        }
        self.tap_records(RecordDirection::Outbound, &ccs);
        stream.write_all(&ccs).await?;
        Ok(())
    }

    /// Answer a HelloRetryRequest the way Safari/BoringSSL does and return the
    /// real ServerHello that follows (#198).
    ///
    /// Ordering follows RFC 8446 §4.4.1 and §4.1.4 exactly:
    /// 1. validate the selected group if present (offered, and not one already shared),
    /// 2. collapse ClientHello1 in the transcript into `message_hash`,
    /// 3. hash the HelloRetryRequest,
    /// 4. build ClientHello2 (with optional new key_share and/or cookie),
    /// 5. coalesce the middlebox-compatibility ChangeCipherSpec + ClientHello2 into
    ///    one write and hash ClientHello2,
    /// 6. read the next ServerHello, refusing a second HelloRetryRequest.
    ///
    /// The ChangeCipherSpec is deliberately NOT hashed: it is a record-layer
    /// message, not a handshake message.
    async fn retry_after_hello_retry_request(
        &mut self,
        stream: &mut TcpStream,
        transcript: &mut HandshakeTranscript,
        hrr_record: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Safari27TlsError> {
        let hrr = parse_hello_retry_request(hrr_record, &self.sent_session_id)?;

        let (retry_share, key_share_body) = if let Some(selected_group) = hrr.selected_group {
            // RFC 8446 §4.1.4: abort if the server asks for a group we already sent a
            // key share for — retrying would loop forever and no real client does it.
            if matches!(selected_group, GROUP_X25519 | GROUP_X25519_MLKEM768) {
                return Err(Safari27TlsError::protocol(
                    TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                    "HelloRetryRequest selected a group already offered as a key_share",
                ));
            }
            // Rejects anything outside the advertised supported_groups, including the
            // GREASE group, which a real client never generates a share for.
            let share = generate_retry_key_share(selected_group)?;
            let body = single_key_share_extension(share.group, &share.public)?;
            (Some(share), Some(body))
        } else {
            // Cookie-only HRR (RFC 8446 §4.1.4): preserve ClientHello1's key_share
            // and only echo the cookie. `parse_hello_retry_request` already enforced
            // that `cookie` is present when `selected_group` is absent.
            (None, None)
        };

        transcript.collapse_for_hello_retry(hrr.cipher_suite)?;
        transcript.push_handshake_record(hrr_record)?;

        let second_client_hello = rewrite_client_hello_for_retry(
            &self.client_hello,
            key_share_body.as_deref(),
            hrr.cookie.as_deref(),
        )?;
        self.retry_key_share = retry_share;

        // With a HelloRetryRequest the client's second flight is ClientHello2, so
        // the compat CCS belongs here, coalesced with ClientHello2 into one TCP
        // write (and therefore NOT repeated before Finished).
        let mut flight = Vec::with_capacity(6 + second_client_hello.len());
        self.append_compat_ccs_once(&mut flight);
        flight.extend_from_slice(&second_client_hello);

        transcript.push_handshake_record(&second_client_hello)?;
        self.tap_records(RecordDirection::Outbound, &flight);
        stream.write_all(&flight).await?;

        let next = self.read_server_hello_record(stream).await?;
        if is_hello_retry_request(&next) {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                "server sent a second HelloRetryRequest",
            ));
        }
        // RFC 8446 §4.1.4: the ServerHello must keep the cipher suite the
        // HelloRetryRequest chose. This is not just conformance — the transcript
        // above was collapsed under the HRR suite's hash, while the key schedule
        // is derived under the ServerHello's. Letting them diverge would silently
        // build the handshake on two different hashes.
        let selected = parse_safari_server_hello(&next, &self.sent_session_id)?.cipher_suite;
        if selected != hrr.cipher_suite {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                "ServerHello cipher_suite does not match the HelloRetryRequest",
            ));
        }
        Ok((second_client_hello, next))
    }

    async fn read_server_hello_record(
        &mut self,
        stream: &mut TcpStream,
    ) -> Result<Vec<u8>, Safari27TlsError> {
        let mut ccs_records = 0_usize;
        let mut reassembly = ServerHelloReassembly::default();
        loop {
            let record = read_record(stream).await?;
            self.tap_records(RecordDirection::Inbound, &record);
            let header = parse_header(&record)
                .map_err(|err| Safari27TlsError::Handshake(err.to_string()))?;
            match header.content_type {
                TLS_RECORD_CHANGE_CIPHER_SPEC => {
                    if reassembly.started() {
                        return Err(ServerHelloError::NotHandshakeRecord.into());
                    }
                    if !is_compat_change_cipher_spec(&record) {
                        return Err(Safari27TlsError::protocol(
                            TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                            "invalid compatibility ChangeCipherSpec",
                        ));
                    }
                    ccs_records += 1;
                    if ccs_records > MAX_CHANGE_CIPHER_SPEC_RECORDS {
                        return Err(Safari27TlsError::Handshake(
                            "too many ChangeCipherSpec records before ServerHello".to_owned(),
                        ));
                    }
                    continue;
                }
                TLS_CONTENT_ALERT => return parse_alert(&record),
                TLS_RECORD_HANDSHAKE => {
                    if reassembly.push_record(&record)? {
                        let records = reassembly.into_records();
                        self.tls13_selected |= parse_server_hello_records(&records)?.tls13_selected;
                        return Ok(records);
                    }
                }
                _ => return Err(Safari27TlsError::MissingServerHello),
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn read_server_hello_record_for_test(
        &mut self,
        stream: &mut TcpStream,
    ) -> Result<(Vec<u8>, Vec<RecordEvent>), Safari27TlsError> {
        let records = self.read_server_hello_record(stream).await?;
        Ok((records, self.tap.events.clone()))
    }

    fn tls_shared_secret(
        &self,
        server_hello: &ParsedServerHello,
    ) -> Result<Zeroizing<Vec<u8>>, Safari27TlsError> {
        // After a HelloRetryRequest the negotiated group is the retried one, and
        // the first ClientHello's shares are no longer on the table. Requiring an
        // exact match closes the door on a server that answers the retry with a
        // key_share for some OTHER group.
        if let Some(retry) = &self.retry_key_share {
            if server_hello.key_share_group != retry.group {
                return Err(Safari27TlsError::protocol(
                    TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                    "ServerHello key_share group does not match the retried group",
                ));
            }
            let peer = aws_lc_rs::agreement::UnparsedPublicKey::new(
                retry.private.algorithm(),
                server_hello.key_share.as_slice(),
            );
            let shared = aws_lc_rs::agreement::agree(
                &retry.private,
                peer,
                Safari27TlsError::protocol(
                    TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                    "EC key agreement failed",
                ),
                |secret| Ok(Zeroizing::new(secret.to_vec())),
            )?;
            return Ok(shared);
        }
        match server_hello.key_share_group {
            GROUP_X25519 => {
                if server_hello.key_share.len() != X25519_KEY_LEN {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                        "invalid X25519 server key_share length",
                    ));
                }
                let mut server_public = [0_u8; X25519_KEY_LEN];
                server_public.copy_from_slice(&server_hello.key_share);
                // Scrub the raw [u8; 32] x25519 secret: the returned Zeroizing<Vec>
                // wipes its copy, but the transient stack array must be wiped too.
                let shared = Zeroizing::new(x25519_shared_secret(
                    &self.tls_x25519.private,
                    &server_public,
                ));
                // RFC 8446 §7.4.2 MUST: reject an all-zero X25519 shared secret
                // (small-order peer point) with illegal_parameter, matching Safari.
                if bool::from(shared.ct_eq(&[0_u8; X25519_KEY_LEN])) {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                        "degenerate X25519 server key_share",
                    ));
                }
                Ok(Zeroizing::new(shared.to_vec()))
            }
            GROUP_X25519_MLKEM768 => {
                if server_hello.key_share.len() != MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                        "invalid X25519MLKEM768 server key_share length",
                    ));
                }
                let (mlkem_ciphertext, server_x25519) =
                    server_hello.key_share.split_at(MLKEM768_CIPHERTEXT_LEN);
                let mlkem_shared = self
                    .tls_mlkem768_dk
                    .decapsulate(Ciphertext::from(mlkem_ciphertext))
                    .map_err(|_| Safari27TlsError::MlKem)?;
                let mut server_public = [0_u8; X25519_KEY_LEN];
                server_public.copy_from_slice(server_x25519);
                // Scrub the raw [u8; 32] x25519 secret on drop (mlkem_shared is
                // already zeroized by its own type); the combined output is returned
                // wrapped in Zeroizing. Uses the hybrid share's independent keypair.
                let x25519_shared = Zeroizing::new(x25519_shared_secret(
                    &self.tls_hybrid_x25519.private,
                    &server_public,
                ));
                if bool::from(x25519_shared.ct_eq(&[0_u8; X25519_KEY_LEN])) {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                        "degenerate X25519 server key_share in X25519MLKEM768",
                    ));
                }
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(mlkem_shared.as_ref());
                combined.extend_from_slice(&*x25519_shared);
                Ok(Zeroizing::new(combined))
            }
            _ => Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                "unsupported TLS key_share group",
            )),
        }
    }

    async fn read_encrypted_server_flight(
        &mut self,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
        transcript: &mut HandshakeTranscript,
    ) -> Result<ServerFlight, Safari27TlsError> {
        let mut flight = ServerFlight::default();
        let mut handshake_buf = Vec::new();
        let mut ccs_records = 0_usize;
        let mut records_read = 0_usize;
        let mut total_decrypted = 0_usize;
        let mut certificate_verified = false;

        while !flight.finished {
            // Bound the loop before each read: a keyed peer trickling records that
            // each decrypt to a tiny fragment could otherwise keep `finished`
            // false indefinitely. Mirror the CCS/message-length caps and fail
            // closed on exceed (defense-in-depth atop CLIENT_ESTABLISH_TIMEOUT).
            if records_read >= MAX_SERVER_FLIGHT_RECORDS {
                return Err(Safari27TlsError::Handshake(
                    "server flight exceeded maximum record count".to_owned(),
                ));
            }
            records_read += 1;
            let record = read_record(stream).await?;
            self.tap_records(RecordDirection::Inbound, &record);
            let header = parse_header(&record)
                .map_err(|err| Safari27TlsError::Handshake(err.to_string()))?;
            match header.content_type {
                TLS_RECORD_CHANGE_CIPHER_SPEC => {
                    if !is_compat_change_cipher_spec(&record) || !handshake_buf.is_empty() {
                        return Err(Safari27TlsError::protocol(
                            TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                            "invalid or interleaved ChangeCipherSpec in server flight",
                        ));
                    }
                    ccs_records += 1;
                    if ccs_records > MAX_CHANGE_CIPHER_SPEC_RECORDS {
                        return Err(Safari27TlsError::Handshake(
                            "too many ChangeCipherSpec records in server flight".to_owned(),
                        ));
                    }
                    continue;
                }
                TLS_CONTENT_ALERT => return parse_alert(&record),
                TLS_RECORD_APPLICATION_DATA => {
                    let decrypted = keys.server_handshake.decrypt_record(&record)?;
                    if decrypted.content_type != TLS_RECORD_HANDSHAKE {
                        if decrypted.content_type == TLS_CONTENT_ALERT
                            && decrypted.plaintext.len() >= 2
                        {
                            return Err(Safari27TlsError::Alert {
                                level: decrypted.plaintext[0],
                                description: decrypted.plaintext[1],
                            });
                        }
                        return Err(Safari27TlsError::Handshake(
                            "expected encrypted handshake record".to_owned(),
                        ));
                    }
                    total_decrypted = total_decrypted.saturating_add(decrypted.plaintext.len());
                    if server_flight_exceeds_decrypted_budget(total_decrypted) {
                        return Err(Safari27TlsError::Handshake(
                            "server flight exceeded maximum decrypted size".to_owned(),
                        ));
                    }
                    handshake_buf.extend_from_slice(&decrypted.plaintext);
                    loop {
                        let buffered = handshake_buf.len();
                        process_server_handshake_messages(
                            &mut handshake_buf,
                            &mut flight,
                            transcript,
                            keys,
                        )?;
                        if !certificate_verified && !flight.certificates.is_empty() {
                            match self.cert_verifier.as_deref() {
                                Some(verifier) => {
                                    verify_server_certificate_with(verifier, &self.sni, &flight)?
                                }
                                None => verify_server_certificate(&self.sni, &flight, transcript)?,
                            }
                            certificate_verified = true;
                        }
                        if flight.finished || handshake_buf.len() == buffered {
                            break;
                        }
                    }
                }
                _ => {
                    return Err(Safari27TlsError::Handshake(format!(
                        "unexpected TLS record type {} in server flight",
                        header.content_type
                    )));
                }
            }
        }

        Ok(flight)
    }

    async fn write_client_finished(
        &mut self,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
        transcript: &mut HandshakeTranscript,
        certificate_requested: bool,
    ) -> Result<(), Safari27TlsError> {
        // Coalesce the entire client second flight — [optional compat CCS] +
        // [optional empty Certificate] + Finished — into ONE write_all so under
        // TCP_NODELAY the wire carries Safari's single 64B (SHA-256) / 80B
        // (SHA-384) TCP segment instead of a telltale standalone 6B CCS packet
        // (confirmed in safari27_tcp_records.tsv pkt 202 and
        // safari27_tcp_bigpost_records.tsv pkt 32).
        let mut flight = Vec::with_capacity(128);
        self.append_compat_ccs_once(&mut flight);

        if certificate_requested {
            // No client identity is configured. RFC 8446 §4.4.2 requires an
            // empty Certificate, with the initial handshake's empty context.
            let certificate = [HANDSHAKE_CERTIFICATE, 0, 0, 4, 0, 0, 0, 0];
            let record = keys
                .client_handshake
                .encrypt_record(TLS_RECORD_HANDSHAKE, &certificate)?;
            flight.extend_from_slice(&record);
            transcript.push(&certificate);
        }

        let verify_data = keys.client_finished_verify_data(transcript)?;
        let mut message = Vec::with_capacity(4 + verify_data.len());
        message.push(HANDSHAKE_FINISHED);
        push_u24(&mut message, verify_data.len())?;
        message.extend_from_slice(&verify_data);
        let record = keys
            .client_handshake
            .encrypt_record(TLS_RECORD_HANDSHAKE, &message)?;
        flight.extend_from_slice(&record);

        self.tap_records(RecordDirection::Outbound, &flight);
        stream.write_all(&flight).await?;
        transcript.push(&message);
        Ok(())
    }

    async fn drain_post_handshake(
        &mut self,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
    ) -> Result<usize, Safari27TlsError> {
        let mut observed = 0usize;
        // Drain only immediately readable records before our opening flight.
        // Keep one UNBUFFERED reader: if the ready-only poll consumes a prefix,
        // completing that same record is mandatory before handing off the stream.
        // Late tickets/SETTINGS use the same application keys in the H2 phase.
        let mut reader = TlsRecordReader::new(&mut *stream);
        let mut record = Vec::new();
        for _ in 0..POST_HANDSHAKE_DRAIN_LIMIT {
            let read = match reader.try_read_record_into(&mut record).await {
                Some(result) => result,
                None if reader.at_record_boundary() => return Ok(observed),
                None => match timeout(
                    TLS_RECORD_COMPLETION_TIMEOUT,
                    reader.read_record_into(&mut record),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => {
                        return Err(Safari27TlsError::Handshake(
                            "post-handshake drain timed out mid-record".to_owned(),
                        ))
                    }
                },
            };
            match read {
                Ok(()) => {}
                Err(err) if is_clean_close(&err) && reader.at_record_boundary() => {
                    return Ok(observed)
                }
                Err(err) => return Err(err.into()),
            }
            observed += 1;
            self.tap_records(RecordDirection::Inbound, &record);
            let header = parse_header(&record)
                .map_err(|err| Safari27TlsError::Handshake(err.to_string()))?;
            match header.content_type {
                TLS_CONTENT_ALERT => return parse_alert(&record),
                TLS_RECORD_CHANGE_CIPHER_SPEC => {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                        "ChangeCipherSpec arrived after server Finished",
                    ));
                }
                TLS_RECORD_APPLICATION_DATA => {
                    let decrypted = keys.server_application.decrypt_record(&record)?;
                    if decrypted.content_type == TLS_RECORD_HANDSHAKE {
                        self.process_post_handshake_record(
                            reader.get_mut(),
                            keys,
                            &decrypted.plaintext,
                        )
                        .await?;
                        continue;
                    }
                    self.ensure_post_handshake_boundary()?;
                    if decrypted.content_type == TLS_CONTENT_ALERT && decrypted.plaintext.len() >= 2
                    {
                        let (level, description) = (decrypted.plaintext[0], decrypted.plaintext[1]);
                        // A warning close_notify is the origin's clean end-of-drain
                        // (same benign class as the bare FIN handled at :541); a real
                        // client treats it as end-of-stream, not a failure. Report the
                        // count WITHOUT this terminator record (`observed` was already
                        // incremented above): a close_notify is an end-of-stream signal,
                        // not a post-handshake data record, so it must match the bare-FIN
                        // path's count exactly — otherwise a clean close would score as a
                        // spurious post-handshake/ticket signal in `plx probe`.
                        if is_warning_close_notify(level, description) {
                            return Ok(observed - 1);
                        }
                        return Err(Safari27TlsError::Alert { level, description });
                    }
                    if decrypted.content_type == TLS_RECORD_APPLICATION_DATA && keys.negotiated_h2()
                    {
                        // Servers can send their H2 preface immediately after TLS
                        // Finished. Decrypt once, preserve the bytes, then send our
                        // own preface before ACKing these SETTINGS in the H2 phase.
                        self.pending_http2_plaintext
                            .extend_from_slice(&decrypted.plaintext);
                        return Ok(observed);
                    }
                }
                _ => self.ensure_post_handshake_boundary()?,
            }
        }
        Ok(observed)
    }

    async fn process_post_handshake_record(
        &mut self,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
        plaintext: &[u8],
    ) -> Result<(), Safari27TlsError> {
        if plaintext.is_empty()
            || self
                .pending_post_handshake
                .len()
                .saturating_add(plaintext.len())
                > POST_HANDSHAKE_BUFFER_LIMIT
        {
            return Err(Safari27TlsError::Handshake(
                "empty or oversized post-handshake fragment".to_owned(),
            ));
        }
        self.pending_post_handshake.extend_from_slice(plaintext);
        let mut consumed = 0;
        while let Some(message) =
            parse_post_handshake_message(&self.pending_post_handshake[consumed..])
                .map_err(|message| Safari27TlsError::Handshake(message.to_owned()))?
        {
            match message {
                PostHandshakeMessage::NewSessionTicket(total) => {
                    // Resumption is unused here. Skip only an exactly framed,
                    // bounded message, not bytes that happen to contain 0x18.
                    consumed += total;
                }
                PostHandshakeMessage::KeyUpdate { request_update } => {
                    keys.update_server_application_keys()?;
                    if request_update {
                        // RFC 8446 §§4.6.3/7.2: send the response with the OLD
                        // sending keys, then switch before the next app record.
                        let response = keys.client_application.encrypt_record(
                            TLS_RECORD_HANDSHAKE,
                            &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
                        )?;
                        self.tap_records(RecordDirection::Outbound, &response);
                        stream.write_all(&response).await?;
                        keys.update_client_application_keys()?;
                    }
                    consumed = self.pending_post_handshake.len();
                }
            }
        }
        self.pending_post_handshake.drain(..consumed);
        Ok(())
    }

    fn ensure_post_handshake_boundary(&self) -> Result<(), Safari27TlsError> {
        if !self.pending_post_handshake.is_empty() {
            return Err(Safari27TlsError::Handshake(
                "incomplete post-handshake message at record-type change or handoff".to_owned(),
            ));
        }
        Ok(())
    }

    async fn open_http2_connection(
        &mut self,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
    ) -> Result<usize, Safari27TlsError> {
        if !keys.negotiated_h2() {
            return self.drain_post_handshake(stream, keys).await;
        }

        // HTTP/2 clients send their opening request right after their own preface,
        // without first waiting for the server's SETTINGS — the standard behavior
        // that saves a round trip (a client may send requests as soon as it has
        // sent its preface; the server buffers them). Writing the preface, blocking
        // on the server's SETTINGS, then sending HEADERS made the first
        // client->server flight preface-only and added a
        // server-round-trip-before-request pattern no browser exhibits. Send the
        // preface and the opening HEADERS back-to-back as one flight, then drain
        // and ACK the server's SETTINGS afterward.
        //
        // The flight is ONE TLS record, [preface + SETTINGS + WINDOW_UPDATE +
        // HEADERS], as real Safari sends it over a real network (2026-06-23 capture:
        // first app-data record carries H2 frame types 4,8,1). Two records would put
        // a preface-sized record length on the wire that Safari never produces.
        let fingerprint = Http2Fingerprint::safari27();
        let mut flight = fingerprint.connection_preface()?;
        flight.extend_from_slice(
            &fingerprint.headers_frame_with_language(&self.sni, &self.accept_language)?,
        );
        self.write_application_data(stream, keys, &flight).await?;
        // A fragmented ticket must not delay the browser's opening request.
        // Process any available post-handshake records only after writing it.
        let observed = self.drain_post_handshake(stream, keys).await?;
        // ACK the origin's SETTINGS once received. The opening request is
        // already in flight, so the origin's ACK can arrive after handoff.
        self.await_http2_peer_settings(stream, keys).await?;
        Ok(observed)
    }

    async fn write_application_data(
        &mut self,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
        plaintext: &[u8],
    ) -> Result<(), Safari27TlsError> {
        for chunk in plaintext.chunks(super::record::MAX_TLS_RECORD_PAYLOAD) {
            let record = keys
                .client_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, chunk)?;
            self.tap_records(RecordDirection::Outbound, &record);
            stream.write_all(&record).await?;
        }
        Ok(())
    }

    async fn await_http2_peer_settings(
        &mut self,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
    ) -> Result<(), Safari27TlsError> {
        let mut plaintext = std::mem::take(&mut self.pending_http2_plaintext);
        if self
            .process_http2_frames(&mut plaintext, stream, keys)
            .await?
        {
            self.ensure_post_handshake_boundary()?;
            return Ok(());
        }
        // Long-lived UNBUFFERED reader (see drain_post_handshake): a mid-record
        // timeout must not discard buffered bytes and desync the stream. The
        // settings-ack write is routed through reader.get_mut() because the reader
        // holds the stream borrow for the loop's lifetime.
        let mut reader = TlsRecordReader::new(&mut *stream);
        let mut record = Vec::new();
        for _ in 0..H2_SETTINGS_RECORD_LIMIT {
            let record_deadline = tokio::time::Instant::now() + TLS_RECORD_COMPLETION_TIMEOUT;
            match timeout(H2_SETTINGS_TIMEOUT, reader.read_record_into(&mut record)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) if is_clean_close(&err) && reader.at_record_boundary() => {
                    return self.ensure_post_handshake_boundary()
                }
                Ok(Err(err)) => return Err(err.into()),
                Err(_) if reader.at_record_boundary() => {
                    return self.ensure_post_handshake_boundary()
                }
                Err(_) => {
                    match tokio::time::timeout_at(
                        record_deadline,
                        reader.read_record_into(&mut record),
                    )
                    .await
                    {
                        Ok(result) => result?,
                        Err(_) => {
                            return Err(Safari27TlsError::Handshake(
                                "http/2 settings timed out mid-record".to_owned(),
                            ))
                        }
                    }
                }
            }
            self.tap_records(RecordDirection::Inbound, &record);
            let header = parse_header(&record)
                .map_err(|err| Safari27TlsError::Handshake(err.to_string()))?;
            match header.content_type {
                TLS_CONTENT_ALERT => return parse_alert(&record),
                TLS_RECORD_CHANGE_CIPHER_SPEC => {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                        "ChangeCipherSpec arrived after server Finished",
                    ));
                }
                TLS_RECORD_APPLICATION_DATA => {
                    let chunk = keys.server_application.decrypt_record(&record)?;
                    if chunk.content_type == TLS_RECORD_HANDSHAKE {
                        self.process_post_handshake_record(
                            reader.get_mut(),
                            keys,
                            &chunk.plaintext,
                        )
                        .await?;
                        continue;
                    }
                    self.ensure_post_handshake_boundary()?;
                    if chunk.content_type != TLS_RECORD_APPLICATION_DATA {
                        if chunk.content_type == TLS_CONTENT_ALERT && chunk.plaintext.len() >= 2 {
                            let (level, description) = (chunk.plaintext[0], chunk.plaintext[1]);
                            // Origin closed before/around its SETTINGS: a warning
                            // close_notify is a clean close, identical to the bare-FIN
                            // path at :641 (no ACK, no responding write).
                            if is_warning_close_notify(level, description) {
                                return Ok(());
                            }
                            return Err(Safari27TlsError::Alert { level, description });
                        }
                        continue;
                    }
                    plaintext.extend_from_slice(&chunk.plaintext);
                    if self
                        .process_http2_frames(&mut plaintext, reader.get_mut(), keys)
                        .await?
                    {
                        return Ok(());
                    }
                    // Bound only the UNCONSUMED remainder, AFTER draining complete
                    // frames above. A residual past the limit means a single frame
                    // larger than we will buffer (abnormal for a server preface); stop
                    // waiting cleanly rather than clear() mid-frame, which would drop a
                    // partial frame header and desync the parser for the rest of the
                    // loop.
                    if plaintext.len() > H2_FRAME_BUFFER_LIMIT {
                        return Ok(());
                    }
                }
                _ => self.ensure_post_handshake_boundary()?,
            }
        }
        self.ensure_post_handshake_boundary()
    }

    async fn process_http2_frames(
        &mut self,
        plaintext: &mut Vec<u8>,
        stream: &mut TcpStream,
        keys: &mut Tls13Keys,
    ) -> Result<bool, Safari27TlsError> {
        let mut offset = 0;
        let mut saw_settings = false;

        while let Some((header, total)) = Http2FrameHeader::parse_complete(&plaintext[offset..]) {
            if header.is_settings_ack() {
                saw_settings = true;
            } else if header.is_settings() {
                saw_settings = true;
                // RFC 9113 §6.5.3 requires one ACK per SETTINGS, in receipt order;
                // a batch containing multiple frames must not collapse their ACKs.
                let ack = Http2Fingerprint::settings_ack_frame()?;
                self.write_application_data(stream, keys, &ack).await?;
            }
            offset += total;
        }

        // Draining an empty prefix is a no-op. Avoid an equivalent branch
        // (offset > 0 versus offset >= 0) that adds no parsing protection.
        plaintext.drain(..offset);

        Ok(saw_settings)
    }

    fn tap_records(&mut self, direction: RecordDirection, records: &[u8]) {
        let mut offset = 0;
        while offset + super::record::TLS_HEADER_LEN <= records.len() {
            let len = u16::from_be_bytes([records[offset + 3], records[offset + 4]]) as usize;
            let total = super::record::TLS_HEADER_LEN + len;
            if offset + total > records.len() {
                break;
            }
            self.tap.on_record(RecordEvent {
                direction,
                content_type: records[offset],
                len,
            });
            offset += total;
        }
    }
}

pub struct CompletedSafari27Handshake {
    pub client_hello: Vec<u8>,
    pub client_x25519: X25519KeyPair,
    pub server_hello_record: Vec<u8>,
    /// Present iff the fallback origin sent a TLS 1.3 `HelloRetryRequest`:
    /// `(hello_retry_request_record, second_client_hello_record)`.
    pub hrr_exchange: Option<(Vec<u8>, Vec<u8>)>,
    pub record_events: Vec<RecordEvent>,
    pub negotiated_alpn: Option<Vec<u8>>,
    pub post_handshake_records: usize,
    x25519_shared_secret: Zeroizing<[u8; 32]>,
}

impl CompletedSafari27Handshake {
    pub fn x25519_shared_secret(&self) -> &[u8; 32] {
        &self.x25519_shared_secret
    }
}

impl fmt::Debug for CompletedSafari27Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletedSafari27Handshake")
            .field("client_hello", &self.client_hello)
            .field("client_x25519", &self.client_x25519)
            .field("x25519_shared_secret", &"<redacted>")
            .field("server_hello_record", &self.server_hello_record)
            .field("record_events", &self.record_events)
            .field("negotiated_alpn", &self.negotiated_alpn)
            .field("post_handshake_records", &self.post_handshake_records)
            .finish()
    }
}

fn build_safari_client_hello(
    sni: &str,
    client_random: [u8; 32],
    session_id: [u8; 32],
    hybrid_x25519_public: &[u8; 32],
    x25519_public: &[u8; 32],
    mlkem768_public: &[u8],
    grease: GreaseSet,
) -> Result<Vec<u8>, Safari27TlsError> {
    if mlkem768_public.len() != MLKEM768_PUBLIC_KEY_LEN {
        return Err(Safari27TlsError::MlKem);
    }

    // Assemble the entire TLS record + ClientHello handshake message + extensions
    // in a single pre-sized buffer, then patch the three length fields at the end.
    const ALPN_EXTENSION_BYTES: [u8; 14] = [
        0x00, 0x0c, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ];
    let mut record = Vec::with_capacity(1560 + sni.len());
    // 5-byte TLS record header (length patched below)
    record.push(TLS_RECORD_HANDSHAKE);
    record.extend_from_slice(&TLS_RECORD_VERSION_CLIENT_HELLO);
    record.extend_from_slice(&[0, 0]);
    // 4-byte Handshake header (length patched below)
    record.push(HANDSHAKE_CLIENT_HELLO);
    record.extend_from_slice(&[0, 0, 0]);
    let body_start = record.len();

    record.extend_from_slice(&TLS12.to_be_bytes());
    record.extend_from_slice(&client_random);
    record.push(session_id.len() as u8);
    record.extend_from_slice(&session_id);

    push_u16_len_prefixed_u16s(
        &mut record,
        &super::safari_shape::safari_cipher_suites(grease),
    )?;
    record.push(1);
    record.push(0);

    // 2-byte extensions length placeholder (patched below)
    let ext_len_pos = record.len();
    record.extend_from_slice(&[0, 0]);
    let ext_start = record.len();

    push_extension(&mut record, grease.extension, &[])?;
    push_server_name_extension(&mut record, sni)?;
    push_extension(&mut record, EXT_EXTENDED_MASTER_SECRET, &[])?;
    push_extension(&mut record, EXT_RENEGOTIATION_INFO, &[0])?;
    push_extension_with(&mut record, EXT_SUPPORTED_GROUPS, |out| {
        write_supported_groups_extension(out, grease.group);
    })?;
    push_extension(&mut record, EXT_EC_POINT_FORMATS, &[1, 0])?;
    push_extension(&mut record, EXT_ALPN, &ALPN_EXTENSION_BYTES)?;
    push_extension(&mut record, EXT_STATUS_REQUEST, &[1, 0, 0, 0, 0])?;
    push_extension_with(&mut record, EXT_SIGNATURE_ALGORITHMS, |out| {
        write_signature_algorithms_extension(out);
    })?;
    push_extension(&mut record, EXT_SIGNED_CERTIFICATE_TIMESTAMP, &[])?;
    push_extension_with(&mut record, EXT_KEY_SHARE, |out| {
        write_key_share_extension(
            out,
            grease.group,
            mlkem768_public,
            hybrid_x25519_public,
            x25519_public,
        );
    })?;
    push_extension(&mut record, EXT_PSK_KEY_EXCHANGE_MODES, &[1, 1])?;
    push_extension_with(&mut record, EXT_SUPPORTED_VERSIONS, |out| {
        write_supported_versions_extension(out, grease.version);
    })?;
    push_extension(&mut record, EXT_COMPRESS_CERTIFICATE, &[2, 0, 1])?;
    push_extension(&mut record, grease.final_extension, &[0])?;

    let ext_len = u16::try_from(record.len() - ext_start)
        .map_err(|_| Safari27TlsError::Handshake("TLS vector too large".to_owned()))?;
    record[ext_len_pos..ext_len_pos + 2].copy_from_slice(&ext_len.to_be_bytes());

    let handshake_len = u16::try_from(4 + record.len() - body_start)
        .map_err(|_| Safari27TlsError::Handshake("TLS vector too large".to_owned()))?;
    record[3..5].copy_from_slice(&handshake_len.to_be_bytes());
    // The body length has 24 bits, but a hello that fits into one record needs only the
    // lower 16.
    record[7..9].copy_from_slice(&(handshake_len - 4).to_be_bytes());

    Ok(record)
}

fn push_server_name_extension(out: &mut Vec<u8>, sni: &str) -> Result<(), Safari27TlsError> {
    let name = sni.as_bytes();
    let name_len = u16::try_from(name.len())
        .map_err(|_| Safari27TlsError::Handshake("SNI too long".to_owned()))?;
    let list_len = name_len
        .checked_add(3)
        .ok_or_else(|| Safari27TlsError::Handshake("SNI too long".to_owned()))?;
    let ext_len = list_len
        .checked_add(2)
        .ok_or_else(|| Safari27TlsError::Handshake("SNI too long".to_owned()))?;
    out.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
    out.extend_from_slice(&ext_len.to_be_bytes());
    out.extend_from_slice(&list_len.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&name_len.to_be_bytes());
    out.extend_from_slice(name);
    Ok(())
}

fn push_extension_with(
    out: &mut Vec<u8>,
    ext_type: u16,
    write_body: impl FnOnce(&mut Vec<u8>),
) -> Result<(), Safari27TlsError> {
    out.extend_from_slice(&ext_type.to_be_bytes());
    let len_pos = out.len();
    out.extend_from_slice(&[0, 0]);
    let body_start = out.len();
    write_body(out);
    let body_len = u16::try_from(out.len() - body_start)
        .map_err(|_| Safari27TlsError::Handshake("TLS vector too large".to_owned()))?;
    out[len_pos..len_pos + 2].copy_from_slice(&body_len.to_be_bytes());
    Ok(())
}

#[cfg(test)]
fn alpn_extension() -> Result<Vec<u8>, Safari27TlsError> {
    let mut out = Vec::with_capacity(14);
    push_u16_len(&mut out, 12)?;
    out.push(2);
    out.extend_from_slice(b"h2");
    out.push(8);
    out.extend_from_slice(b"http/1.1");
    Ok(out)
}

/// The ALPN protocols the Safari-shaped ClientHello offers, in wire order — exactly
/// what [`alpn_extension`] encodes (pinned by a test). A server selecting anything
/// outside this list is rejected in EncryptedExtensions (RFC 7301 §3.2).
const OFFERED_ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) -> Result<(), Safari27TlsError> {
    out.extend_from_slice(&ext_type.to_be_bytes());
    push_vec_u16(out, data)
}

fn handshake_record(
    record_version: [u8; 2],
    handshake_type: u8,
    body: &[u8],
) -> Result<Vec<u8>, Safari27TlsError> {
    let handshake_len = 4 + body.len();
    let mut record = Vec::with_capacity(5 + handshake_len);
    record.push(TLS_RECORD_HANDSHAKE);
    record.extend_from_slice(&record_version);
    push_u16_len(&mut record, handshake_len)?;
    record.push(handshake_type);
    push_u24(&mut record, body.len())?;
    record.extend_from_slice(body);
    Ok(record)
}

fn push_u16_len_prefixed_u16s(out: &mut Vec<u8>, values: &[u16]) -> Result<(), Safari27TlsError> {
    push_u16_len(out, values.len() * 2)?;
    for value in values {
        out.extend_from_slice(&value.to_be_bytes());
    }
    Ok(())
}

fn push_vec_u16(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Safari27TlsError> {
    push_u16_len(out, data.len())?;
    out.extend_from_slice(data);
    Ok(())
}

fn push_u16_len(out: &mut Vec<u8>, len: usize) -> Result<(), Safari27TlsError> {
    let len = u16::try_from(len)
        .map_err(|_| Safari27TlsError::Handshake("TLS vector too large".to_owned()))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn push_u24(out: &mut Vec<u8>, len: usize) -> Result<(), Safari27TlsError> {
    if len > 0x00ff_ffff {
        return Err(Safari27TlsError::Handshake(
            "TLS handshake message too large".to_owned(),
        ));
    }
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    Ok(())
}

#[derive(Clone)]
struct ParsedServerHello {
    cipher_suite: TlsCipherSuite,
    key_share_group: u16,
    key_share: Vec<u8>,
}

fn parse_safari_server_hello(
    record: &[u8],
    expected_session_id: &[u8],
) -> Result<ParsedServerHello, Safari27TlsError> {
    let payload = server_hello_payload(record)?;
    let mut c = TlsCursor::new(&payload);
    let handshake_type = c.u8()?;
    if handshake_type != HANDSHAKE_SERVER_HELLO {
        return Err(Safari27TlsError::Handshake(
            "expected ServerHello".to_owned(),
        ));
    }
    let body_len = c.u24()? as usize;
    let body = c.bytes(body_len)?;
    if c.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after ServerHello".to_owned(),
        ));
    }
    let mut b = TlsCursor::new(body);
    let legacy_version = b.u16()?;
    if legacy_version != TLS12 {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_DECODE_ERROR,
            "ServerHello legacy_version is not TLS 1.2",
        ));
    }
    let random = b.bytes(32)?;
    if random == hrr_random() {
        return Err(Safari27TlsError::Unsupported("HelloRetryRequest"));
    }
    let session_id = b.vec_u8()?;
    // RFC 8446 §4.1.3: the server MUST echo the ClientHello's legacy_session_id
    // verbatim. Checking equality (not just the 32-byte length) matches the
    // BoringSSL/Safari client we imitate, which aborts on any mismatch. Not
    // security-critical on its own — the ServerHello is transcript-bound into the
    // Finished MAC — but a length-only check is a behavioral deviation from that
    // client. The comparison subsumes the prior length guard because
    // `expected_session_id` is always the 32-byte value this client sent.
    if session_id != expected_session_id {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_DECODE_ERROR,
            "ServerHello did not echo the ClientHello legacy_session_id",
        ));
    }
    let cipher_suite = TlsCipherSuite::from_u16(b.u16()?)?;
    if b.u8()? != 0 {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_DECODE_ERROR,
            "ServerHello compression_method is not null",
        ));
    }
    let extensions = b.vec_u16()?;
    if b.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after ServerHello extensions".to_owned(),
        ));
    }
    let mut e = TlsCursor::new(extensions);
    let mut tls13_selected = false;
    let mut key_share_group = None;
    let mut key_share = None;
    let mut seen_extensions = Vec::new();
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let data = e.vec_u16()?;
        if seen_extensions.contains(&ext_type) {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                "duplicate extension in ServerHello",
            ));
        }
        seen_extensions.push(ext_type);
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if data.len() != 2 || u16::from_be_bytes([data[0], data[1]]) != TLS13 {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                        "ServerHello supported_versions did not select TLS 1.3",
                    ));
                }
                tls13_selected = true;
            }
            EXT_KEY_SHARE => {
                let mut ks = TlsCursor::new(data);
                key_share_group = Some(ks.u16()?);
                key_share = Some(ks.vec_u16()?.to_vec());
                if ks.remaining() != 0 {
                    return Err(Safari27TlsError::Handshake(
                        "trailing bytes in ServerHello key_share".to_owned(),
                    ));
                }
            }
            _ => {
                return Err(Safari27TlsError::protocol(
                    TLS_ALERT_DESC_UNSUPPORTED_EXTENSION,
                    "unsolicited extension in ServerHello",
                ))
            }
        }
    }
    if !tls13_selected {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_ILLEGAL_PARAMETER,
            "ServerHello missing supported_versions",
        ));
    }
    Ok(ParsedServerHello {
        cipher_suite,
        key_share_group: key_share_group.ok_or_else(|| {
            Safari27TlsError::protocol(
                TLS_ALERT_DESC_MISSING_EXTENSION,
                "ServerHello missing key_share",
            )
        })?,
        key_share: key_share.ok_or_else(|| {
            Safari27TlsError::protocol(
                TLS_ALERT_DESC_MISSING_EXTENSION,
                "ServerHello missing key_share data",
            )
        })?,
    })
}

/// `cookie` (RFC 8446 §4.2.2). Absent from a Safari ClientHello, and only ever
/// echoed back when a HelloRetryRequest supplies one.
const EXT_COOKIE: u16 = 0x002c;

/// A HelloRetryRequest, which is a ServerHello carrying the special random.
struct HelloRetryRequest {
    cipher_suite: TlsCipherSuite,
    /// The group the server wants a key share for, if it requested a new share.
    /// Absent on a cookie-only HelloRetryRequest (RFC 8446 §4.1.4).
    selected_group: Option<u16>,
    /// Opaque cookie to echo in the second ClientHello, if the server sent one.
    cookie: Option<Vec<u8>>,
}

/// A freshly generated key share for the group a HelloRetryRequest selected.
struct RetryKeyShare {
    group: u16,
    private: aws_lc_rs::agreement::PrivateKey,
    /// Uncompressed EC point, i.e. the wire form of a `KeyShareEntry.key_exchange`.
    public: Vec<u8>,
}

fn is_hello_retry_request(record: &[u8]) -> bool {
    // Handshake type (1) + u24 length (3) + legacy_version (2).
    const RANDOM_OFFSET: usize = 1 + 3 + 2;
    server_hello_payload(record).is_ok_and(|payload| {
        payload
            .get(RANDOM_OFFSET..RANDOM_OFFSET + 32)
            .is_some_and(|random| random == hrr_random())
    })
}

/// Parse a HelloRetryRequest, enforcing the same invariants the real ServerHello
/// parser does (echoed session_id, TLS 1.3 actually selected).
fn parse_hello_retry_request(
    record: &[u8],
    expected_session_id: &[u8; 32],
) -> Result<HelloRetryRequest, Safari27TlsError> {
    let payload = server_hello_payload(record)?;
    let mut c = TlsCursor::new(&payload);
    if c.u8()? != HANDSHAKE_SERVER_HELLO {
        return Err(Safari27TlsError::Handshake(
            "expected HelloRetryRequest".to_owned(),
        ));
    }
    let body_len = c.u24()? as usize;
    let body = c.bytes(body_len)?;
    if c.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after HelloRetryRequest".to_owned(),
        ));
    }
    let mut b = TlsCursor::new(body);
    if b.u16()? != TLS12 {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_DECODE_ERROR,
            "HelloRetryRequest legacy_version is not TLS 1.2",
        ));
    }
    let _random = b.bytes(32)?;
    if b.vec_u8()? != expected_session_id {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_DECODE_ERROR,
            "HelloRetryRequest did not echo the ClientHello legacy_session_id",
        ));
    }
    let cipher_suite = TlsCipherSuite::from_u16(b.u16()?)?;
    if b.u8()? != 0 {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_DECODE_ERROR,
            "HelloRetryRequest compression_method is not null",
        ));
    }

    let mut e = TlsCursor::new(b.vec_u16()?);
    if b.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after HelloRetryRequest extensions".to_owned(),
        ));
    }
    let mut tls13_selected = false;
    let mut selected_group = None;
    let mut cookie = None;
    // RFC 8446 §4.2: "There MUST NOT be more than one extension of the same type
    // in a given extension block." Enforced across EVERY type, not just the ones
    // read below — a peer must not be able to steer the retry by appending a
    // second, differing copy of anything a conforming client would have rejected
    // outright. The list is a handful of entries, so a linear scan is the right
    // shape here.
    let mut seen_extensions: Vec<u16> = Vec::new();
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let data = e.vec_u16()?;
        if seen_extensions.contains(&ext_type) {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                format!("HelloRetryRequest repeated extension {ext_type:#06x}"),
            ));
        }
        seen_extensions.push(ext_type);
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if data.len() != 2 {
                    return Err(Safari27TlsError::Handshake(
                        "malformed HelloRetryRequest supported_versions".to_owned(),
                    ));
                }
                if u16::from_be_bytes([data[0], data[1]]) != TLS13 {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                        "HelloRetryRequest supported_versions did not select TLS 1.3",
                    ));
                }
                tls13_selected = true;
            }
            // In an HRR the key_share extension carries ONLY the selected group,
            // never a key_exchange (RFC 8446 §4.2.8).
            EXT_KEY_SHARE => {
                let mut ks = TlsCursor::new(data);
                selected_group = Some(ks.u16()?);
                if ks.remaining() != 0 {
                    return Err(Safari27TlsError::Handshake(
                        "HelloRetryRequest key_share carried a key_exchange".to_owned(),
                    ));
                }
            }
            // RFC 8446 §4.2.2 defines this as `opaque cookie<1..2^16-1>`, so an
            // empty cookie is malformed, as are trailing bytes after the
            // length-prefixed body. Worth being strict: whatever lands here is
            // echoed verbatim into ClientHello2, so a lax parse would put a
            // server-chosen malformed extension on the wire under our fingerprint.
            EXT_COOKIE => {
                let mut ck = TlsCursor::new(data);
                let value = ck.vec_u16()?.to_vec();
                if value.is_empty() || ck.remaining() != 0 {
                    return Err(Safari27TlsError::Handshake(
                        "HelloRetryRequest cookie is malformed".to_owned(),
                    ));
                }
                cookie = Some(value);
            }
            _ => {
                return Err(Safari27TlsError::protocol(
                    TLS_ALERT_DESC_UNSUPPORTED_EXTENSION,
                    "unsolicited extension in HelloRetryRequest",
                ))
            }
        }
    }
    if !tls13_selected {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_ILLEGAL_PARAMETER,
            "HelloRetryRequest missing supported_versions",
        ));
    }
    // RFC 8446 §4.1.4: "If the HelloRetryRequest would not result in any change
    // in the ClientHello, then the client MUST abort the handshake with an
    // 'illegal_parameter' alert." Either key_share or cookie (or both) suffices.
    if selected_group.is_none() && cookie.is_none() {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_ILLEGAL_PARAMETER,
            "HelloRetryRequest caused no change to ClientHello",
        ));
    }
    Ok(HelloRetryRequest {
        cipher_suite,
        selected_group,
        cookie,
    })
}

/// Generate a key share for the group a HelloRetryRequest selected.
///
/// Only the three EC groups this client advertises in `supported_groups` but does
/// NOT send a key share for are reachable: RFC 8446 §4.1.4 forbids the server from
/// requesting a group the client already shared (x25519, X25519MLKEM768), and a
/// group outside `supported_groups` was never on offer. Both illegal cases are
/// rejected by the caller before reaching here, matching BoringSSL, which treats
/// either as `illegal_parameter`.
fn generate_retry_key_share(group: u16) -> Result<RetryKeyShare, Safari27TlsError> {
    use aws_lc_rs::agreement;
    let algorithm = match group {
        GROUP_SECP256R1 => &agreement::ECDH_P256,
        GROUP_SECP384R1 => &agreement::ECDH_P384,
        GROUP_SECP521R1 => &agreement::ECDH_P521,
        _ => {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                "HelloRetryRequest selected a group this client does not offer",
            ))
        }
    };
    let private = agreement::PrivateKey::generate(algorithm)
        .map_err(|_| Safari27TlsError::Handshake("EC key generation failed".to_owned()))?;
    let public = private
        .compute_public_key()
        .map_err(|_| Safari27TlsError::Handshake("EC public key encoding failed".to_owned()))?
        .as_ref()
        .to_vec();
    Ok(RetryKeyShare {
        group,
        private,
        public,
    })
}

/// A `key_share` extension body carrying exactly one entry, which is the shape
/// RFC 8446 §4.2.8 requires in a post-HelloRetryRequest ClientHello.
fn single_key_share_extension(group: u16, public: &[u8]) -> Result<Vec<u8>, Safari27TlsError> {
    let mut entry = Vec::with_capacity(4 + public.len());
    entry.extend_from_slice(&group.to_be_bytes());
    push_vec_u16(&mut entry, public)?;
    let mut out = Vec::with_capacity(2 + entry.len());
    push_vec_u16(&mut out, &entry)?;
    Ok(out)
}

/// Build the second ClientHello by REWRITING the first one's bytes in place of
/// rebuilding it (#198).
///
/// RFC 8446 §4.1.2 requires the second ClientHello to be identical to the first
/// except for a closed list of fields; for this client that list reduces to the
/// `key_share` (replaced with the single selected group) and `cookie` (added when
/// the server supplied one) — there is no `early_data` or `pre_shared_key` to
/// adjust. Rewriting guarantees that by construction: every other extension, the
/// cipher-suite list, the GREASE placement, the random and the session_id are
/// copied through byte-for-byte, so the retry cannot drift from the Safari 27
/// fingerprint the first ClientHello was validated against. Rebuilding from the
/// original inputs would re-derive all of that and put every field back at risk of
/// divergence — the exact passive tell this change must not introduce.
///
/// Cookie placement is the one degree of freedom: a Safari ClientHello never
/// carries `cookie`, so there is no captured ordering to match. It is emitted
/// immediately after `supported_versions`, where BoringSSL's extension table has
/// it, with every pre-existing extension in its original order. See the module
/// tests for the byte-level invariants this pins.
///
/// # Interaction with ParallaX authentication
///
/// Recovering ParallaX's masked auth material depends on the FIRST ClientHello's
/// X25519 `key_share` (see [`Safari27TlsCamouflage::start`]). This rewrite replaces
/// that extension wholesale, so ClientHello2 does not preserve the auth binding.
///
/// The server authenticates ClientHello1 and the retry preserves its random,
/// session ID and SNI. Both peers bind the four relayed handshake messages into
/// the epoch-0 keys after the final ServerHello. See SPEC §12.3.
fn rewrite_client_hello_for_retry(
    client_hello: &[u8],
    key_share_body: Option<&[u8]>,
    cookie: Option<&[u8]>,
) -> Result<Vec<u8>, Safari27TlsError> {
    let (_, payload) = super::record::parse_exact(client_hello)
        .map_err(|err| Safari27TlsError::Handshake(err.to_string()))?;
    let mut c = TlsCursor::new(payload);
    if c.u8()? != HANDSHAKE_CLIENT_HELLO {
        return Err(Safari27TlsError::Handshake(
            "cannot retry a non-ClientHello".to_owned(),
        ));
    }
    let body_len = c.u24()? as usize;
    let body = c.bytes(body_len)?;

    let mut b = TlsCursor::new(body);
    let prefix_start = 0;
    let _legacy_version = b.u16()?;
    let _random = b.bytes(32)?;
    let _session_id = b.vec_u8()?;
    let _cipher_suites = b.vec_u16()?;
    let _compression = b.vec_u8()?;
    // Everything before the extension vector is reproduced verbatim.
    let prefix_end = body.len() - b.remaining();
    let prefix = &body[prefix_start..prefix_end];
    let extensions = b.vec_u16()?;
    if b.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after ClientHello extensions".to_owned(),
        ));
    }

    let mut rebuilt =
        Vec::with_capacity(extensions.len() + key_share_body.map_or(0, <[u8]>::len) + 64);
    let mut e = TlsCursor::new(extensions);
    let mut saw_key_share = false;
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let data = e.vec_u16()?;
        if ext_type == EXT_KEY_SHARE {
            saw_key_share = true;
            push_extension(&mut rebuilt, EXT_KEY_SHARE, key_share_body.unwrap_or(data))?;
        } else {
            push_extension(&mut rebuilt, ext_type, data)?;
        }
        if let (EXT_SUPPORTED_VERSIONS, Some(cookie)) = (ext_type, cookie) {
            let mut cookie_body = Vec::with_capacity(2 + cookie.len());
            push_vec_u16(&mut cookie_body, cookie)?;
            push_extension(&mut rebuilt, EXT_COOKIE, &cookie_body)?;
        }
    }
    if !saw_key_share {
        return Err(Safari27TlsError::Handshake(
            "first ClientHello carried no key_share to replace".to_owned(),
        ));
    }

    let mut new_body = Vec::with_capacity(prefix.len() + 2 + rebuilt.len());
    new_body.extend_from_slice(prefix);
    push_vec_u16(&mut new_body, &rebuilt)?;
    // RFC 8446 §5.1: legacy_record_version MUST be 0x0303 for all records
    // other than an initial ClientHello (explicitly including ClientHello2
    // sent after HelloRetryRequest).
    handshake_record(TLS_RECORD_VERSION_TLS13, HANDSHAKE_CLIENT_HELLO, &new_body)
}

fn hrr_random() -> &'static [u8] {
    &[
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TlsCipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
}

impl TlsCipherSuite {
    fn from_u16(value: u16) -> Result<Self, Safari27TlsError> {
        match value {
            TLS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            TLS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            TLS_CHACHA20_POLY1305_SHA256 => Ok(Self::Chacha20Poly1305Sha256),
            _ => Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                "unsupported TLS cipher suite",
            )),
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::Chacha20Poly1305Sha256 => 32,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::Chacha20Poly1305Sha256 => 32,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => Sha384::digest(data).to_vec(),
            Self::Aes128GcmSha256 | Self::Chacha20Poly1305Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Safari27TlsError> {
        match self {
            Self::Aes256GcmSha384 => {
                let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
                    .map_err(|_| Safari27TlsError::Hkdf)?;
                mac.update(data);
                Ok(mac.finalize().into_bytes().to_vec())
            }
            Self::Aes128GcmSha256 | Self::Chacha20Poly1305Sha256 => {
                let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                    .map_err(|_| Safari27TlsError::Hkdf)?;
                mac.update(data);
                Ok(mac.finalize().into_bytes().to_vec())
            }
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes256GcmSha384 => {
                let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
                prk.to_vec()
            }
            Self::Aes128GcmSha256 | Self::Chacha20Poly1305Sha256 => {
                let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
                prk.to_vec()
            }
        }
    }

    fn hkdf_expand_label(
        self,
        secret: &[u8],
        label: &str,
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, Safari27TlsError> {
        let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
        push_u16_len(&mut info, len)?;
        let full_label = format!("tls13 {label}");
        info.push(full_label.len() as u8);
        info.extend_from_slice(full_label.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);

        let mut out = vec![0_u8; len];
        match self {
            Self::Aes256GcmSha384 => Hkdf::<Sha384>::from_prk(secret)
                .map_err(|_| Safari27TlsError::Hkdf)?
                .expand(&info, &mut out)
                .map_err(|_| Safari27TlsError::Hkdf)?,
            Self::Aes128GcmSha256 | Self::Chacha20Poly1305Sha256 => {
                Hkdf::<Sha256>::from_prk(secret)
                    .map_err(|_| Safari27TlsError::Hkdf)?
                    .expand(&info, &mut out)
                    .map_err(|_| Safari27TlsError::Hkdf)?
            }
        }
        Ok(out)
    }

    fn derive_secret(
        self,
        secret: &[u8],
        label: &str,
        transcript: &[u8],
    ) -> Result<Vec<u8>, Safari27TlsError> {
        let hash = self.digest(transcript);
        self.hkdf_expand_label(secret, label, &hash, self.hash_len())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostHandshakeMessage {
    NewSessionTicket(usize),
    KeyUpdate { request_update: bool },
}

/// Parse one bounded post-handshake message, without searching inside ticket
/// bodies. RFC 8446 §5.1 permits fragmentation under the old keys, but a complete
/// KeyUpdate must end the record: no subsequent old-key bytes may follow it.
fn parse_post_handshake_message(
    bytes: &[u8],
) -> Result<Option<PostHandshakeMessage>, &'static str> {
    if bytes.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) as usize;
    if len > MAX_POST_HANDSHAKE_MESSAGE {
        return Err("post-handshake message length exceeds maximum");
    }
    let total = 4 + len;
    match bytes[0] {
        HANDSHAKE_NEW_SESSION_TICKET => {
            if bytes.len() < total {
                return Ok(None);
            }
            validate_new_session_ticket(&bytes[4..total])?;
            Ok(Some(PostHandshakeMessage::NewSessionTicket(total)))
        }
        HANDSHAKE_KEY_UPDATE => {
            if len != 1 {
                return Err("KeyUpdate must contain exactly one request byte");
            }
            if bytes.len() < total {
                return Ok(None);
            }
            if bytes.len() != total {
                return Err("KeyUpdate must end at a record boundary");
            }
            match bytes[4] {
                0 => Ok(Some(PostHandshakeMessage::KeyUpdate {
                    request_update: false,
                })),
                1 => Ok(Some(PostHandshakeMessage::KeyUpdate {
                    request_update: true,
                })),
                _ => Err("invalid KeyUpdate request value"),
            }
        }
        _ => Err("unexpected post-handshake message"),
    }
}

/// Validate RFC 8446 §4.6.1's ticket body before discarding it. The ticket and
/// nonce remain opaque, and unrecognized extensions are deliberately ignored.
fn validate_new_session_ticket(body: &[u8]) -> Result<(), &'static str> {
    let malformed = |_| "malformed NewSessionTicket";
    if body.len() < 14 {
        return Err("NewSessionTicket body is too short");
    }
    let mut ticket = TlsCursor::new(body);
    ticket.bytes(8).map_err(malformed)?;
    ticket.vec_u8().map_err(malformed)?;
    if ticket.vec_u16().map_err(malformed)?.is_empty() {
        return Err("NewSessionTicket ticket is empty");
    }
    let extensions = ticket.vec_u16().map_err(malformed)?;
    if extensions.len() > 65_534 || ticket.remaining() != 0 {
        return Err("malformed NewSessionTicket extensions");
    }
    let mut extensions = TlsCursor::new(extensions);
    let mut seen = std::collections::BTreeSet::new();
    while extensions.remaining() > 0 {
        let ext_type = extensions.u16().map_err(malformed)?;
        let data = extensions.vec_u16().map_err(malformed)?;
        if !seen.insert(ext_type) || (ext_type == 0x002a && data.len() != 4) {
            return Err("invalid NewSessionTicket extension");
        }
    }
    Ok(())
}

#[cfg(kani)]
mod post_handshake_proofs {
    use super::*;

    #[kani::proof]
    // Eight input bytes cannot contain the minimum 14-byte ticket body, so
    // its extension loop is unreachable. Keep unwinding assertions enabled
    // to verify that bound instead of expanding the unreachable BTreeSet.
    #[kani::unwind(1)]
    fn bounded_prefix_parser_never_consumes_unavailable_bytes() {
        let bytes: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        if let Ok(Some(message)) = parse_post_handshake_message(&bytes[..len]) {
            match message {
                PostHandshakeMessage::NewSessionTicket(total) => {
                    assert!(total >= 4 && total <= len);
                    assert!(total <= MAX_POST_HANDSHAKE_MESSAGE + 4);
                    assert_eq!(bytes[0], HANDSHAKE_NEW_SESSION_TICKET);
                }
                PostHandshakeMessage::KeyUpdate { request_update } => {
                    assert_eq!(len, 5);
                    // Compare every header byte without a loop in memcmp.
                    assert_eq!(bytes[0], HANDSHAKE_KEY_UPDATE);
                    assert_eq!(bytes[1], 0);
                    assert_eq!(bytes[2], 0);
                    assert_eq!(bytes[3], 1);
                    assert_eq!(bytes[4], u8::from(request_update));
                }
            }
        }
    }

    #[kani::proof]
    fn key_update_requires_exact_length_value_and_record_end() {
        let header: [u8; 3] = kani::any();
        let request: u8 = kani::any();
        let suffix: u8 = kani::any();
        let bytes = [
            HANDSHAKE_KEY_UPDATE,
            header[0],
            header[1],
            header[2],
            request,
            suffix,
        ];
        let len: usize = kani::any();
        kani::assume((4..=6).contains(&len));
        let result = parse_post_handshake_message(&bytes[..len]);
        if header == [0, 0, 1] && len == 4 {
            assert_eq!(result, Ok(None));
        } else if header == [0, 0, 1] && len == 5 && request <= 1 {
            assert_eq!(
                result,
                Ok(Some(PostHandshakeMessage::KeyUpdate {
                    request_update: request == 1,
                }))
            );
        } else {
            assert!(result.is_err());
        }
    }

    #[kani::proof]
    #[kani::unwind(1)]
    fn minimal_ticket_requires_nonempty_ticket_and_exact_vector_lengths() {
        let nonce_len: u8 = kani::any();
        let ticket_len: [u8; 2] = kani::any();
        let extensions_len: [u8; 2] = kani::any();
        let opaque_ticket: u8 = kani::any();
        let body = [
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            nonce_len,
            ticket_len[0],
            ticket_len[1],
            opaque_ticket,
            extensions_len[0],
            extensions_len[1],
        ];
        assert_eq!(
            validate_new_session_ticket(&body).is_ok(),
            nonce_len == 0
                && ticket_len[0] == 0
                && ticket_len[1] == 1
                && extensions_len[0] == 0
                && extensions_len[1] == 0
        );
    }
}

struct Tls13Keys {
    suite: TlsCipherSuite,
    client_handshake: RecordCipher,
    server_handshake: RecordCipher,
    client_application: RecordCipher,
    server_application: RecordCipher,
    // Camouflage TLS 1.3 traffic secrets: scrubbed on drop so the cover-handshake
    // key material does not linger in freed heap (core dump / swap / heap
    // disclosure). The ParallaX tunnel keys are protected separately.
    client_handshake_secret: Zeroizing<Vec<u8>>,
    server_handshake_secret: Zeroizing<Vec<u8>>,
    client_application_secret: Zeroizing<Vec<u8>>,
    server_application_secret: Zeroizing<Vec<u8>>,
    master_secret: Zeroizing<Vec<u8>>,
    negotiated_alpn: Option<Vec<u8>>,
}

impl Tls13Keys {
    fn new(
        suite: TlsCipherSuite,
        shared_secret: &[u8],
        transcript: &HandshakeTranscript,
    ) -> Result<Self, Safari27TlsError> {
        let zeros = vec![0_u8; suite.hash_len()];
        // `early_secret`/first `derived` are the PSK-less public HKDF(0,0) constant
        // and its derivative (not secret), but `handshake_secret` and the second
        // `derived` (below) ARE secret intermediates the stored keys flow from, so
        // scrub them on drop like the stored fields — the freed heap must not retain
        // camouflage key material (core dump / swap / heap disclosure).
        let early_secret = suite.hkdf_extract(&zeros, &zeros);
        let derived = suite.derive_secret(&early_secret, "derived", &[])?;
        let handshake_secret = Zeroizing::new(suite.hkdf_extract(&derived, shared_secret));
        let client_handshake_secret = Zeroizing::new(suite.derive_secret(
            &handshake_secret,
            "c hs traffic",
            transcript.bytes(),
        )?);
        let server_handshake_secret = Zeroizing::new(suite.derive_secret(
            &handshake_secret,
            "s hs traffic",
            transcript.bytes(),
        )?);
        let derived = Zeroizing::new(suite.derive_secret(&handshake_secret, "derived", &[])?);
        let master_secret = Zeroizing::new(suite.hkdf_extract(&derived, &zeros));
        Ok(Self {
            suite,
            client_handshake: RecordCipher::new(suite, &client_handshake_secret)?,
            server_handshake: RecordCipher::new(suite, &server_handshake_secret)?,
            client_application: RecordCipher::zero(suite),
            server_application: RecordCipher::zero(suite),
            client_handshake_secret,
            server_handshake_secret,
            client_application_secret: Zeroizing::new(Vec::new()),
            server_application_secret: Zeroizing::new(Vec::new()),
            master_secret,
            negotiated_alpn: None,
        })
    }

    fn install_application_keys(
        &mut self,
        transcript: &HandshakeTranscript,
    ) -> Result<(), Safari27TlsError> {
        let client_application_secret = Zeroizing::new(self.suite.derive_secret(
            &self.master_secret,
            "c ap traffic",
            transcript.bytes(),
        )?);
        let server_application_secret = Zeroizing::new(self.suite.derive_secret(
            &self.master_secret,
            "s ap traffic",
            transcript.bytes(),
        )?);
        self.client_application = RecordCipher::new(self.suite, &client_application_secret)?;
        self.server_application = RecordCipher::new(self.suite, &server_application_secret)?;
        self.client_application_secret = client_application_secret;
        self.server_application_secret = server_application_secret;
        Ok(())
    }

    fn update_server_application_keys(&mut self) -> Result<(), Safari27TlsError> {
        update_application_traffic_keys(
            self.suite,
            &mut self.server_application_secret,
            &mut self.server_application,
        )
    }

    fn update_client_application_keys(&mut self) -> Result<(), Safari27TlsError> {
        update_application_traffic_keys(
            self.suite,
            &mut self.client_application_secret,
            &mut self.client_application,
        )
    }

    fn server_finished_verify_data(
        &self,
        transcript: &HandshakeTranscript,
    ) -> Result<Vec<u8>, Safari27TlsError> {
        finished_verify_data(
            self.suite,
            &self.server_handshake_secret,
            transcript.bytes(),
        )
    }

    fn client_finished_verify_data(
        &self,
        transcript: &HandshakeTranscript,
    ) -> Result<Vec<u8>, Safari27TlsError> {
        finished_verify_data(
            self.suite,
            &self.client_handshake_secret,
            transcript.bytes(),
        )
    }

    fn negotiated_h2(&self) -> bool {
        matches!(self.negotiated_alpn.as_deref(), Some(b"h2"))
    }
}

fn update_application_traffic_keys(
    suite: TlsCipherSuite,
    secret: &mut Zeroizing<Vec<u8>>,
    cipher: &mut RecordCipher,
) -> Result<(), Safari27TlsError> {
    let next =
        Zeroizing::new(suite.hkdf_expand_label(secret, "traffic upd", &[], suite.hash_len())?);
    let next_cipher = RecordCipher::new(suite, &next)?;
    // Replacement scrubs the old secret/key/IV; the new cipher starts at seq 0.
    *secret = next;
    *cipher = next_cipher;
    Ok(())
}

fn finished_verify_data(
    suite: TlsCipherSuite,
    traffic_secret: &[u8],
    transcript: &[u8],
) -> Result<Vec<u8>, Safari27TlsError> {
    // The finished_key is a transient derivation of the (secret) traffic secret;
    // scrub it on drop so it does not linger in freed heap.
    let finished_key = Zeroizing::new(suite.hkdf_expand_label(
        traffic_secret,
        "finished",
        &[],
        suite.hash_len(),
    )?);
    let transcript_hash = suite.digest(transcript);
    suite.hmac(&finished_key, &transcript_hash)
}

struct RecordCipher {
    suite: TlsCipherSuite,
    // Camouflage AEAD key, scrubbed on drop (see `Tls13Keys`).
    key: Zeroizing<Vec<u8>>,
    iv: Zeroizing<[u8; TLS13_IV_LEN]>,
    seq: u64,
}

impl RecordCipher {
    fn zero(suite: TlsCipherSuite) -> Self {
        Self {
            suite,
            key: Zeroizing::new(vec![0_u8; suite.key_len()]),
            iv: Zeroizing::new([0_u8; TLS13_IV_LEN]),
            seq: 0,
        }
    }

    fn new(suite: TlsCipherSuite, traffic_secret: &[u8]) -> Result<Self, Safari27TlsError> {
        let key =
            Zeroizing::new(suite.hkdf_expand_label(traffic_secret, "key", &[], suite.key_len())?);
        // The expanded IV bytes are key material; scrub the transient Vec on drop
        // (the [u8; 12] copy lives on in `self.iv`, which is wiped with the cipher).
        let iv_vec =
            Zeroizing::new(suite.hkdf_expand_label(traffic_secret, "iv", &[], TLS13_IV_LEN)?);
        let mut iv = Zeroizing::new([0_u8; TLS13_IV_LEN]);
        iv.copy_from_slice(&iv_vec);
        Ok(Self {
            suite,
            key,
            iv,
            seq: 0,
        })
    }

    fn encrypt_record(
        &mut self,
        inner_type: u8,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Safari27TlsError> {
        if plaintext.len() > super::record::MAX_TLS_RECORD_PAYLOAD {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_RECORD_OVERFLOW,
                "TLS record plaintext exceeds 16384-byte RFC 8446 limit",
            ));
        }
        let next_seq = self.seq.checked_add(1).ok_or(Safari27TlsError::Aead)?;
        let mut payload = Vec::with_capacity(plaintext.len() + 1 + AEAD_TAG_LEN);
        payload.extend_from_slice(plaintext);
        payload.push(inner_type);
        let encrypted_len = payload.len() + AEAD_TAG_LEN;
        let mut record = Vec::with_capacity(5 + encrypted_len);
        record.push(TLS_RECORD_APPLICATION_DATA);
        record.extend_from_slice(&TLS_RECORD_VERSION_TLS13);
        push_u16_len(&mut record, encrypted_len)?;
        let aad = record.clone();
        let nonce = self.nonce();
        match self.suite {
            TlsCipherSuite::Aes128GcmSha256 => {
                let cipher =
                    Aes128Gcm::new_from_slice(&self.key).map_err(|_| Safari27TlsError::Aead)?;
                let tag = cipher
                    .encrypt_in_place_detached((&nonce).into(), &aad, &mut payload)
                    .map_err(|_| Safari27TlsError::Aead)?;
                record.extend_from_slice(&payload);
                record.extend_from_slice(&tag);
            }
            TlsCipherSuite::Aes256GcmSha384 => {
                let cipher =
                    Aes256Gcm::new_from_slice(&self.key).map_err(|_| Safari27TlsError::Aead)?;
                let tag = cipher
                    .encrypt_in_place_detached((&nonce).into(), &aad, &mut payload)
                    .map_err(|_| Safari27TlsError::Aead)?;
                record.extend_from_slice(&payload);
                record.extend_from_slice(&tag);
            }
            TlsCipherSuite::Chacha20Poly1305Sha256 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| Safari27TlsError::Aead)?;
                let tag = cipher
                    .encrypt_in_place_detached((&nonce).into(), &aad, &mut payload)
                    .map_err(|_| Safari27TlsError::Aead)?;
                record.extend_from_slice(&payload);
                record.extend_from_slice(&tag);
            }
        }
        self.seq = next_seq;
        Ok(record)
    }

    fn decrypt_record(&mut self, record: &[u8]) -> Result<PlainRecord, Safari27TlsError> {
        let header =
            parse_header(record).map_err(|err| Safari27TlsError::Handshake(err.to_string()))?;
        if header.content_type != TLS_CONTENT_APPLICATION_DATA {
            return Err(Safari27TlsError::Handshake(
                "expected encrypted TLS application record".to_owned(),
            ));
        }
        // A TLS 1.3 ciphertext must contain a 16-byte tag AND at least one
        // encrypted inner content-type byte. This is exactly <= TAG_LEN,
        // without an arithmetic expression whose mutations are equivalent
        // after AEAD rejects the same malformed inputs.
        if record.len() < header.total_len || header.payload_len <= AEAD_TAG_LEN {
            return Err(Safari27TlsError::Aead);
        }
        let next_seq = self.seq.checked_add(1).ok_or(Safari27TlsError::Aead)?;
        let aad = &record[..super::record::TLS_HEADER_LEN];
        let mut payload = record[super::record::TLS_HEADER_LEN..header.total_len].to_vec();
        let tag_start = payload.len() - AEAD_TAG_LEN;
        let tag = payload.split_off(tag_start);
        let nonce = self.nonce();
        match self.suite {
            TlsCipherSuite::Aes128GcmSha256 => {
                let cipher =
                    Aes128Gcm::new_from_slice(&self.key).map_err(|_| Safari27TlsError::Aead)?;
                cipher
                    .decrypt_in_place_detached((&nonce).into(), aad, &mut payload, (&*tag).into())
                    .map_err(|_| Safari27TlsError::Aead)?;
            }
            TlsCipherSuite::Aes256GcmSha384 => {
                let cipher =
                    Aes256Gcm::new_from_slice(&self.key).map_err(|_| Safari27TlsError::Aead)?;
                cipher
                    .decrypt_in_place_detached((&nonce).into(), aad, &mut payload, (&*tag).into())
                    .map_err(|_| Safari27TlsError::Aead)?;
            }
            TlsCipherSuite::Chacha20Poly1305Sha256 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
                    .map_err(|_| Safari27TlsError::Aead)?;
                cipher
                    .decrypt_in_place_detached((&nonce).into(), aad, &mut payload, (&*tag).into())
                    .map_err(|_| Safari27TlsError::Aead)?;
            }
        }
        self.seq = next_seq;

        let content_type_pos = payload
            .iter()
            .rposition(|b| *b != 0)
            .ok_or(Safari27TlsError::Aead)?;
        let content_type = payload[content_type_pos];
        if content_type == TLS_RECORD_CHANGE_CIPHER_SPEC {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                "protected ChangeCipherSpec is forbidden in TLS 1.3",
            ));
        }
        payload.truncate(content_type_pos);
        // RFC 8446 §5.2: decrypted content (excluding inner content type and
        // zero padding) MUST NOT exceed 2^14 bytes.
        if payload.len() > super::record::MAX_TLS_RECORD_PAYLOAD {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_RECORD_OVERFLOW,
                "decrypted TLS record plaintext exceeds 16384-byte limit",
            ));
        }
        Ok(PlainRecord {
            content_type,
            plaintext: payload,
        })
    }

    fn nonce(&self) -> [u8; TLS13_IV_LEN] {
        let mut nonce = *self.iv;
        let seq = self.seq.to_be_bytes();
        for (dst, src) in nonce[4..].iter_mut().zip(seq) {
            *dst ^= src;
        }
        nonce
    }
}

struct PlainRecord {
    content_type: u8,
    plaintext: Vec<u8>,
}

#[derive(Default)]
struct ServerFlight {
    encrypted_extensions_seen: bool,
    certificate_request_seen: bool,
    certificates: Vec<Vec<u8>>,
    certificate_verify_seen: bool,
    finished: bool,
}

/// Rejects a Certificate/CompressedCertificate that is a duplicate or arrives
/// after CertificateVerify. This binds the leaf that CertificateVerify proves
/// possession of to the leaf that is finally validated: without it, a second
/// Certificate could overwrite `flight.certificates` while `certificate_verify_seen`
/// stays true, letting an active MITM prove possession of an attacker key
/// (Certificate#1 + CV) and then present the real chain (Certificate#2) before
/// Finished — defeating the cover-origin TLS authentication.
fn reject_out_of_order_certificate(flight: &ServerFlight) -> Result<(), Safari27TlsError> {
    if !flight.encrypted_extensions_seen
        || !flight.certificates.is_empty()
        || flight.certificate_verify_seen
    {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
            "duplicate or out-of-order Certificate message in server flight",
        ));
    }
    Ok(())
}

// Pause after Certificate so the reader validates its chain before consuming
// buffered CertificateVerify/Finished or waiting for another record.
fn process_server_handshake_messages(
    buf: &mut Vec<u8>,
    flight: &mut ServerFlight,
    transcript: &mut HandshakeTranscript,
    keys: &mut Tls13Keys,
) -> Result<(), Safari27TlsError> {
    loop {
        if buf.len() < 4 {
            return Ok(());
        }
        let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
        // Reject on the FIRST record carrying an oversized length header, before
        // the buffer can accumulate toward the declared target — this bounds the
        // handshake buffer to ~MAX_ENCRYPTED_HANDSHAKE_MESSAGE plus one in-flight
        // record, closing the memory-amplification vector from an unauthenticated
        // cover origin.
        if len > MAX_ENCRYPTED_HANDSHAKE_MESSAGE {
            return Err(Safari27TlsError::Handshake(
                "encrypted handshake message length exceeds maximum".to_owned(),
            ));
        }
        if buf.len() < 4 + len {
            return Ok(());
        }
        let message = buf[..4 + len].to_vec();
        buf.drain(..4 + len);
        let body = &message[4..];
        match message[0] {
            HANDSHAKE_ENCRYPTED_EXTENSIONS => {
                if flight.encrypted_extensions_seen
                    || !flight.certificates.is_empty()
                    || flight.certificate_verify_seen
                {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                        "duplicate or out-of-order EncryptedExtensions in server flight",
                    ));
                }
                parse_encrypted_extensions(body, keys)?;
                flight.encrypted_extensions_seen = true;
                transcript.push(&message);
            }
            HANDSHAKE_CERTIFICATE => {
                reject_out_of_order_certificate(flight)?;
                flight.certificates = parse_certificate_body(body)?;
                transcript.push(&message);
                return Ok(());
            }
            HANDSHAKE_CERTIFICATE_REQUEST => {
                if !flight.encrypted_extensions_seen
                    || flight.certificate_request_seen
                    || !flight.certificates.is_empty()
                    || flight.certificate_verify_seen
                {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                        "duplicate or out-of-order CertificateRequest",
                    ));
                }
                parse_certificate_request(body)?;
                flight.certificate_request_seen = true;
                transcript.push(&message);
            }
            HANDSHAKE_COMPRESSED_CERTIFICATE => {
                reject_out_of_order_certificate(flight)?;
                flight.certificates = parse_compressed_certificate_body(body)?;
                transcript.push(&message);
                return Ok(());
            }
            HANDSHAKE_CERTIFICATE_VERIFY => {
                if !flight.encrypted_extensions_seen
                    || flight.certificates.is_empty()
                    || flight.certificate_verify_seen
                {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                        "duplicate or out-of-order CertificateVerify in server flight",
                    ));
                }
                verify_certificate_verify(body, flight, transcript, keys)?;
                flight.certificate_verify_seen = true;
                transcript.push(&message);
            }
            HANDSHAKE_FINISHED => {
                if !flight.encrypted_extensions_seen
                    || flight.certificates.is_empty()
                    || !flight.certificate_verify_seen
                {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                        "server Finished arrived before the authenticated flight",
                    ));
                }
                let expected = keys.server_finished_verify_data(transcript)?;
                // Constant-time compare: no per-byte timing distinguisher on the
                // verify_data.
                if !bool::from(body.ct_eq(&expected)) {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_DECRYPT_ERROR,
                        "server Finished verify_data mismatch",
                    ));
                }
                // Finished immediately precedes a key change and must end its
                // record (RFC 8446 section 5.1). TLS padding is already removed.
                if !buf.is_empty() {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_UNEXPECTED_MESSAGE,
                        "server flight carried trailing handshake bytes after Finished",
                    ));
                }
                transcript.push(&message);
                flight.finished = true;
                return Ok(());
            }
            _ => {
                return Err(Safari27TlsError::Unsupported(
                    "unexpected encrypted TLS handshake message",
                ));
            }
        }
    }
}

fn parse_certificate_request(body: &[u8]) -> Result<(), Safari27TlsError> {
    let mut request = TlsCursor::new(body);
    if !request.vec_u8()?.is_empty() {
        return Err(Safari27TlsError::Handshake(
            "initial CertificateRequest context is not empty".to_owned(),
        ));
    }
    let mut extensions = TlsCursor::new(request.vec_u16()?);
    if request.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after CertificateRequest".to_owned(),
        ));
    }
    let mut seen = Vec::new();
    while extensions.remaining() > 0 {
        let kind = extensions.u16()?;
        let data = extensions.vec_u16()?;
        if seen.contains(&kind) {
            return Err(Safari27TlsError::Handshake(
                "duplicate CertificateRequest extension".to_owned(),
            ));
        }
        seen.push(kind);
        if matches!(kind, EXT_SIGNATURE_ALGORITHMS | 0x0032) {
            let mut algorithms = TlsCursor::new(data);
            let schemes = algorithms.vec_u16()?;
            if schemes.is_empty() || schemes.len() % 2 != 0 || algorithms.remaining() != 0 {
                return Err(Safari27TlsError::Handshake(
                    "malformed CertificateRequest signature algorithms".to_owned(),
                ));
            }
        }
    }
    if !seen.contains(&EXT_SIGNATURE_ALGORITHMS) {
        return Err(Safari27TlsError::Handshake(
            "CertificateRequest missing signature_algorithms".to_owned(),
        ));
    }
    Ok(())
}

/// Parse the server's EncryptedExtensions.
///
/// Strict because silently accepting a message a real client rejects is an
/// active-probe distinguisher. Strictness costs no interop —
/// anything rejected here (trailing bytes, a duplicate extension, an unsolicited
/// extension, an unoffered ALPN) would equally fail against Safari, Chrome and
/// Firefox, so no reachable origin can depend on it.
fn parse_encrypted_extensions(body: &[u8], keys: &mut Tls13Keys) -> Result<(), Safari27TlsError> {
    let mut c = TlsCursor::new(body);
    let extensions = c.vec_u16()?;
    if c.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after EncryptedExtensions".to_owned(),
        ));
    }
    let mut e = TlsCursor::new(extensions);
    // RFC 8446 §4.2: at most one extension of a given type per block.
    let mut seen: std::collections::HashSet<u16> = std::collections::HashSet::new();
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let data = e.vec_u16()?;
        if !seen.insert(ext_type) {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                "duplicate extension in EncryptedExtensions",
            ));
        }
        match ext_type {
            EXT_ALPN => {
                let selected = parse_selected_alpn(data)?;
                // RFC 7301 §3.2: the server MUST select a protocol we offered.
                if !OFFERED_ALPN.contains(&selected) {
                    return Err(Safari27TlsError::protocol(
                        TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                        "server selected an ALPN protocol the client did not offer",
                    ));
                }
                keys.negotiated_alpn = Some(selected.to_vec());
            }
            // RFC 6066 §3 / RFC 8446 §4.2: server_name in EncryptedExtensions
            // MUST be empty.
            EXT_SERVER_NAME => {
                if !data.is_empty() {
                    return Err(Safari27TlsError::Handshake(
                        "non-empty server_name in EncryptedExtensions".to_owned(),
                    ));
                }
            }
            // RFC 8446 §4.2.7: supported_groups in EncryptedExtensions carries a
            // non-empty NamedGroupList (`NamedGroup named_group_list<2..2^16-2>`).
            EXT_SUPPORTED_GROUPS => {
                let mut g = TlsCursor::new(data);
                let groups = g.vec_u16()?;
                if groups.is_empty() || groups.len() % 2 != 0 || g.remaining() != 0 {
                    return Err(Safari27TlsError::Handshake(
                        "malformed supported_groups in EncryptedExtensions".to_owned(),
                    ));
                }
            }
            _ => {
                return Err(Safari27TlsError::protocol(
                    TLS_ALERT_DESC_UNSUPPORTED_EXTENSION,
                    "unsolicited extension in EncryptedExtensions",
                ));
            }
        }
    }
    Ok(())
}

fn parse_selected_alpn(data: &[u8]) -> Result<&[u8], Safari27TlsError> {
    let mut c = TlsCursor::new(data);
    let list = c.vec_u16()?;
    if c.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after ALPN protocol list".to_owned(),
        ));
    }
    let mut l = TlsCursor::new(list);
    let proto = l.vec_u8()?;
    if proto.is_empty() || l.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "server ALPN must select exactly one non-empty protocol".to_owned(),
        ));
    }
    Ok(proto)
}

fn parse_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, Safari27TlsError> {
    let mut c = TlsCursor::new(body);
    if !c.vec_u8()?.is_empty() {
        return Err(Safari27TlsError::Handshake(
            "non-empty certificate_request_context in server Certificate".to_owned(),
        ));
    }
    let list = c.vec_u24()?;
    if c.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after the certificate list".to_owned(),
        ));
    }
    let mut l = TlsCursor::new(list);
    let mut certs = Vec::new();
    while l.remaining() > 0 {
        let cert = l.vec_u24()?;
        if cert.is_empty() {
            return Err(Safari27TlsError::Handshake(
                "empty certificate entry".to_owned(),
            ));
        }
        certs.push(cert.to_vec());
        let extensions = l.vec_u16()?;
        validate_certificate_entry_extensions(extensions)?;
    }
    if certs.is_empty() {
        return Err(Safari27TlsError::Handshake(
            "empty server certificate chain".to_owned(),
        ));
    }
    Ok(certs)
}

/// Validate one `CertificateEntry.extensions` block per RFC 8446 §§4.2 & 4.4.2.
/// Only extensions this client offered that are permitted in `Certificate`
/// (`status_request` and `signed_certificate_timestamp`) may appear, at most
/// once per entry, with exact framing.
fn validate_certificate_entry_extensions(extensions: &[u8]) -> Result<(), Safari27TlsError> {
    let mut e = TlsCursor::new(extensions);
    let mut saw_status_request = false;
    let mut saw_sct = false;
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let _data = e.vec_u16()?;
        let seen = match ext_type {
            EXT_STATUS_REQUEST => &mut saw_status_request,
            EXT_SIGNED_CERTIFICATE_TIMESTAMP => &mut saw_sct,
            _ => {
                return Err(Safari27TlsError::protocol(
                    TLS_ALERT_DESC_UNSUPPORTED_EXTENSION,
                    "unsolicited extension in Certificate entry",
                ));
            }
        };
        if *seen {
            return Err(Safari27TlsError::protocol(
                TLS_ALERT_DESC_ILLEGAL_PARAMETER,
                "duplicate extension in Certificate entry",
            ));
        }
        *seen = true;
    }
    Ok(())
}

fn parse_compressed_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, Safari27TlsError> {
    let mut c = TlsCursor::new(body);
    let algorithm = c.u16()?;
    let uncompressed_len = c.u24()? as usize;
    let compressed = c.vec_u24()?;
    if c.remaining() != 0 || compressed.is_empty() {
        return Err(Safari27TlsError::Handshake(
            "malformed compressed certificate vector".to_owned(),
        ));
    }
    if algorithm != CERT_COMPRESSION_ZLIB {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_ILLEGAL_PARAMETER,
            "unsupported compressed_certificate algorithm",
        ));
    }
    // Reject an oversized declared length BEFORE allocating: a real server
    // certificate chain is a few KiB, and zlib's ~1000:1 ratio means a tiny
    // attacker-supplied blob can declare (and inflate to) gigabytes. Without this
    // an on-path attacker — reachable here BEFORE certificate verification, since
    // the handshake keys come from the still-unauthenticated server key_share —
    // could OOM-kill the client/prober with one small CompressedCertificate.
    if uncompressed_len > MAX_DECOMPRESSED_CERT_CHAIN {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_ILLEGAL_PARAMETER,
            "compressed_certificate uncompressed_length exceeds maximum",
        ));
    }
    // The declared length is also the inflation budget (RFC 8879 section 5).
    // One spare byte detects an understated length; require the zlib trailer
    // and consume the full compressed vector before accepting its output.
    let mut decompressed = vec![0; uncompressed_len + 1];
    let mut decoder = Decompress::new(true);
    let status = decoder
        .decompress(compressed, &mut decompressed, FlushDecompress::Finish)
        .map_err(|_| {
            Safari27TlsError::protocol(TLS_ALERT_DESC_BAD_CERTIFICATE, "zlib decompression failed")
        })?;
    if decoder.total_out() > uncompressed_len as u64 {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_BAD_CERTIFICATE,
            "compressed_certificate inflates beyond maximum",
        ));
    }
    if status != Status::StreamEnd || decoder.total_in() != compressed.len() as u64 {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_BAD_CERTIFICATE,
            "compressed_certificate incomplete or trailing zlib stream",
        ));
    }
    if decoder.total_out() != uncompressed_len as u64 {
        return Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_BAD_CERTIFICATE,
            "compressed_certificate length mismatch",
        ));
    }
    decompressed.truncate(uncompressed_len);
    parse_certificate_body(&decompressed)
}

fn verify_certificate_verify(
    body: &[u8],
    flight: &ServerFlight,
    transcript: &HandshakeTranscript,
    keys: &Tls13Keys,
) -> Result<(), Safari27TlsError> {
    let leaf = flight
        .certificates
        .first()
        .ok_or_else(|| Safari27TlsError::Handshake("missing server certificate".to_owned()))?;
    let mut c = TlsCursor::new(body);
    let scheme = c.u16()?;
    let signature = c.vec_u16()?;
    if c.remaining() != 0 {
        return Err(Safari27TlsError::Handshake(
            "trailing bytes after CertificateVerify signature".to_owned(),
        ));
    }
    let alg = certificate_verify_algorithm(scheme)?;
    let cert_der = CertificateDer::from(leaf.as_slice());
    let cert = webpki::EndEntityCert::try_from(&cert_der)
        .map_err(|err| Safari27TlsError::Certificate(err.to_string()))?;
    let transcript_hash = keys.suite.digest(transcript.bytes());
    let mut signed = Vec::with_capacity(64 + 34 + transcript_hash.len());
    signed.extend_from_slice(&[0x20; 64]);
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    signed.push(0);
    signed.extend_from_slice(&transcript_hash);
    cert.verify_signature(alg, &signed, signature)
        .map_err(|err| Safari27TlsError::protocol(TLS_ALERT_DESC_DECRYPT_ERROR, err.to_string()))
}

fn certificate_verify_algorithm(
    scheme: u16,
) -> Result<&'static dyn rustls_pki_types::SignatureVerificationAlgorithm, Safari27TlsError> {
    match scheme {
        SIG_ECDSA_SECP256R1_SHA256 => Ok(webpki::aws_lc_rs::ECDSA_P256_SHA256),
        SIG_RSA_PSS_RSAE_SHA256 => Ok(webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA256_LEGACY_KEY),
        SIG_RSA_PKCS1_SHA256 => Ok(webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256),
        SIG_ECDSA_SECP384R1_SHA384 => Ok(webpki::aws_lc_rs::ECDSA_P384_SHA384),
        SIG_RSA_PSS_RSAE_SHA384 => Ok(webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY),
        SIG_RSA_PKCS1_SHA384 => Ok(webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384),
        SIG_RSA_PSS_RSAE_SHA512 => Ok(webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY),
        SIG_RSA_PKCS1_SHA512 => Ok(webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512),
        _ => Err(Safari27TlsError::protocol(
            TLS_ALERT_DESC_ILLEGAL_PARAMETER,
            "unsupported CertificateVerify signature scheme",
        )),
    }
}

fn verify_server_certificate(
    sni: &str,
    flight: &ServerFlight,
    transcript: &HandshakeTranscript,
) -> Result<(), Safari27TlsError> {
    let _ = transcript;
    let leaf = flight
        .certificates
        .first()
        .ok_or_else(|| Safari27TlsError::Certificate("missing server certificate".to_owned()))?;
    #[cfg(test)]
    if is_loopback_test_certificate(sni, &Sha256::digest(leaf)) {
        return Ok(());
    }

    let leaf_der = CertificateDer::from(leaf.as_slice());
    let cert = webpki::EndEntityCert::try_from(&leaf_der)
        .map_err(|err| Safari27TlsError::Certificate(err.to_string()))?;
    let intermediates = flight
        .certificates
        .iter()
        .skip(1)
        .map(|cert| CertificateDer::from(cert.as_slice()))
        .collect::<Vec<_>>();
    let server_name = ServerName::try_from(sni)
        .map_err(|_| Safari27TlsError::InvalidServerName(sni.to_owned()))?;
    cert.verify_is_valid_for_subject_name(&server_name)
        .map_err(|err| Safari27TlsError::Certificate(err.to_string()))?;

    let anchors = native_roots()?;
    let now = UnixTime::since_unix_epoch(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|err| Safari27TlsError::Certificate(err.to_string()))?,
    );
    cert.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        &intermediates,
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|err| Safari27TlsError::Certificate(err.to_string()))?;
    Ok(())
}

/// Chain validation through an injected [`ServerCertVerifier`]. Runs at the same
/// point as [`verify_server_certificate`] (on Certificate, before CertificateVerify
/// or Finished is parsed); there is deliberately no test-only bypass here.
fn verify_server_certificate_with(
    verifier: &dyn ServerCertVerifier,
    sni: &str,
    flight: &ServerFlight,
) -> Result<(), Safari27TlsError> {
    let leaf = flight
        .certificates
        .first()
        .ok_or_else(|| Safari27TlsError::Certificate("missing server certificate".to_owned()))?;
    let intermediates = flight
        .certificates
        .iter()
        .skip(1)
        .map(Vec::as_slice)
        .collect::<Vec<_>>();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| Safari27TlsError::Certificate(err.to_string()))?
        .as_secs();
    verifier
        .verify(leaf, &intermediates, sni, now)
        .map_err(Safari27TlsError::Certificate)
}

/// The certificate pin is a test-only bypass. Keep BOTH conditions independently
/// testable: a matching name must not waive a wrong certificate, and a matching
/// digest must not waive a wrong name.
#[cfg(test)]
fn is_loopback_test_certificate(sni: &str, digest: &[u8]) -> bool {
    sni == "example.com" && digest == LOOPBACK_CAMOUFLAGE_CERT_SHA256
}

fn native_roots() -> Result<&'static [TrustAnchor<'static>], Safari27TlsError> {
    // Cache only the SUCCESS value: a transient empty/error load (boot-time
    // trust-store rotation, a momentary sandbox denial) must NOT be memoized, or
    // it would poison certificate verification for the whole process lifetime.
    // Each failed load returns an error and the next handshake retries.
    // Pre-parsing each root DER into a `TrustAnchor<'static>` once avoids
    // re-parsing ~150-300 system CA certificates on every TLS handshake.
    static ROOTS: OnceLock<Vec<TrustAnchor<'static>>> = OnceLock::new();
    if let Some(roots) = ROOTS.get() {
        return Ok(roots.as_slice());
    }
    let loaded = rustls_native_certs::load_native_certs();
    let anchors: Vec<TrustAnchor<'static>> = loaded
        .certs
        .iter()
        .filter_map(|root| {
            webpki::anchor_from_trusted_cert(root)
                .ok()
                .map(|anchor| anchor.to_owned())
        })
        .collect();
    if anchors.is_empty() {
        let detail = loaded
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "platform root store returned no certificates".to_owned());
        return Err(Safari27TlsError::Certificate(detail));
    }
    // Another thread may win the init race; both then observe the winner's value.
    let _ = ROOTS.set(anchors);
    Ok(ROOTS.get().expect("ROOTS populated above").as_slice())
}

struct HandshakeTranscript {
    bytes: Vec<u8>,
}

impl HandshakeTranscript {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn push(&mut self, message: &[u8]) {
        self.bytes.extend_from_slice(message);
    }

    fn push_handshake_record(&mut self, record: &[u8]) -> Result<(), Safari27TlsError> {
        let mut remaining = record;
        while !remaining.is_empty() {
            let (header, payload) = super::record::parse_exact(remaining)
                .map_err(|err| Safari27TlsError::Handshake(err.to_string()))?;
            self.bytes.extend_from_slice(payload);
            remaining = &remaining[header.total_len..];
        }
        Ok(())
    }

    /// Collapse a first ClientHello into the synthetic `message_hash` message a
    /// HelloRetryRequest handshake hashes in its place (RFC 8446 §4.4.1):
    ///
    /// ```text
    /// Transcript-Hash(ClientHello1, HelloRetryRequest, ... Mn) =
    ///     Hash(message_hash        ||  /* handshake type 254 */
    ///          00 00 Hash.length   ||  /* u24 length          */
    ///          Hash(ClientHello1)  ||
    ///          HelloRetryRequest   || ... || Mn)
    /// ```
    ///
    /// Must run BEFORE the HelloRetryRequest itself is pushed, and replaces the
    /// whole accumulated transcript — at this point that is exactly ClientHello1.
    /// Getting this wrong does not fail loudly at the rewrite; it surfaces as a
    /// Finished-MAC mismatch at the very end of the handshake, so the unit test
    /// pins the byte layout directly.
    fn collapse_for_hello_retry(&mut self, suite: TlsCipherSuite) -> Result<(), Safari27TlsError> {
        let hash = suite.digest(&self.bytes);
        debug_assert_eq!(hash.len(), suite.hash_len());
        let mut collapsed = Vec::with_capacity(4 + hash.len());
        collapsed.push(HANDSHAKE_MESSAGE_HASH);
        push_u24(&mut collapsed, hash.len())?;
        collapsed.extend_from_slice(&hash);
        self.bytes = collapsed;
        Ok(())
    }
}

fn parse_alert<T>(record: &[u8]) -> Result<T, Safari27TlsError> {
    if record.len() >= 7 {
        Err(Safari27TlsError::Alert {
            level: record[5],
            description: record[6],
        })
    } else {
        Err(Safari27TlsError::Alert {
            level: 0,
            description: 0,
        })
    }
}

fn fatal_alert_description(error: &Safari27TlsError) -> Option<u8> {
    match error {
        Safari27TlsError::Protocol { description, .. } => Some(*description),
        Safari27TlsError::Aead => Some(20), // bad_record_mac
        // certificate_unknown, BoringSSL's default for a rejected chain
        Safari27TlsError::Certificate(_) => Some(46),
        Safari27TlsError::ServerHello(
            ServerHelloError::NotServerHello | ServerHelloError::NotHandshakeRecord,
        ) => Some(10), // unexpected_message
        Safari27TlsError::Handshake(_) | Safari27TlsError::ServerHello(_) => Some(50), // decode_error
        Safari27TlsError::MissingServerHello | Safari27TlsError::Unsupported(_) => Some(10), // unexpected_message
        Safari27TlsError::Hkdf | Safari27TlsError::MlKem => Some(80), // internal_error
        // record_overflow, the only record header error of the reader
        Safari27TlsError::Io(error) if error.kind() == io::ErrorKind::InvalidData => Some(22),
        // A peer alert is terminal already; transport/local-configuration failures
        // do not represent a TLS protocol error to report back to the peer.
        _ => None,
    }
}

/// A warning-level close_notify (level 1, description 0) is the origin's graceful
/// end-of-stream. It is tolerated as a clean close only on the AEAD-authenticated
/// post-handshake alert branches; every fatal alert (level 2) and every other
/// warning (e.g. user_canceled, desc 90) still aborts. Scoped precisely per
/// RFC 8446 6.1 so real handshake failures are never masked.
fn is_warning_close_notify(level: u8, description: u8) -> bool {
    level == TLS_ALERT_LEVEL_WARNING && description == TLS_ALERT_DESC_CLOSE_NOTIFY
}

fn is_clean_close(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
    )
}

struct TlsCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> TlsCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, Safari27TlsError> {
        if self.remaining() < 1 {
            return Err(Safari27TlsError::Handshake("TLS data truncated".to_owned()));
        }
        let value = self.data[self.pos];
        self.pos += 1;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16, Safari27TlsError> {
        if self.remaining() < 2 {
            return Err(Safari27TlsError::Handshake("TLS data truncated".to_owned()));
        }
        let value = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(value)
    }

    fn u24(&mut self) -> Result<u32, Safari27TlsError> {
        if self.remaining() < 3 {
            return Err(Safari27TlsError::Handshake("TLS data truncated".to_owned()));
        }
        let value = u32::from_be_bytes([
            0,
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
        ]);
        self.pos += 3;
        Ok(value)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], Safari27TlsError> {
        if self.remaining() < len {
            return Err(Safari27TlsError::Handshake("TLS data truncated".to_owned()));
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.data[start..start + len])
    }

    fn vec_u8(&mut self) -> Result<&'a [u8], Safari27TlsError> {
        let len = self.u8()? as usize;
        self.bytes(len)
    }

    fn vec_u16(&mut self) -> Result<&'a [u8], Safari27TlsError> {
        let len = self.u16()? as usize;
        self.bytes(len)
    }

    fn vec_u24(&mut self) -> Result<&'a [u8], Safari27TlsError> {
        let len = self.u24()? as usize;
        self.bytes(len)
    }
}

/// Fuzz-only entry points for internal handshake parsers. Built for fuzz targets
/// or unit tests (to ensure the wrappers actually preserve parser results);
/// absent from ordinary production builds, so they cannot widen its API.
/// These are thin wrappers (not `pub use`, which hits E0364 for private fns)
/// and intentionally erase the crate-internal error type.
#[cfg(any(fuzzing, test))]
#[allow(clippy::result_unit_err)] // fuzz-only wrappers intentionally erase the crate error type
pub mod fuzz {
    pub fn parse_compressed_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
        super::parse_compressed_certificate_body(body).map_err(|_| ())
    }

    pub fn parse_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
        super::parse_certificate_body(body).map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Parser/signature fixtures deliberately use untrusted self-signed leaves.
    // Production drains these steps only after native chain verification.
    fn process_unverified_server_flight(
        buf: &mut Vec<u8>,
        flight: &mut ServerFlight,
        transcript: &mut HandshakeTranscript,
        keys: &mut Tls13Keys,
    ) -> Result<(), Safari27TlsError> {
        loop {
            let buffered = buf.len();
            process_server_handshake_messages(buf, flight, transcript, keys)?;
            if flight.finished || buf.len() == buffered {
                return Ok(());
            }
        }
    }
    use crate::crypto::{
        auth::{derive_server_auth_key, verify_masked_stateful_client_hello_auth_with_material},
        session::X25519KeyPair,
    };
    use crate::tls::client_hello::parse_client_hello;
    // AsyncWriteExt, TcpStream, and Zeroizing are already in scope via `use
    // super::*` (parent imports at the top of this file); only TcpListener is new.
    use tokio::net::TcpListener;

    fn build_compressed_cert_body(declared_uncompressed_len: usize, plaintext: &[u8]) -> Vec<u8> {
        use flate2::{write::ZlibEncoder, Compression};
        use std::io::Write;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(plaintext).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&CERT_COMPRESSION_ZLIB.to_be_bytes());
        push_u24(&mut body, declared_uncompressed_len).unwrap();
        push_u24(&mut body, compressed.len()).unwrap();
        body.extend_from_slice(&compressed);
        body
    }

    #[test]
    fn compressed_certificate_rejects_oversized_declared_length_before_allocating() {
        // A declared uncompressed length above the cap must be refused outright
        // (no multi-GiB Vec::with_capacity), regardless of the compressed body.
        let body = build_compressed_cert_body(MAX_DECOMPRESSED_CERT_CHAIN + 1, b"hi");
        let err = parse_compressed_certificate_body(&body).unwrap_err();
        assert!(
            matches!(err, Safari27TlsError::Protocol { description: 47, ref message } if message.contains("exceeds maximum")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn compressed_certificate_rejects_inflation_beyond_cap_with_lying_header() {
        // Declared length is small (passes the pre-check), but the stream inflates
        // far beyond the cap. The bounded reader must stop and reject rather than
        // inflating gigabytes.
        let plaintext = vec![0_u8; MAX_DECOMPRESSED_CERT_CHAIN + 4096];
        let body = build_compressed_cert_body(64, &plaintext);
        let err = parse_compressed_certificate_body(&body).unwrap_err();
        assert!(
            matches!(err, Safari27TlsError::Protocol { description: 42, ref message } if message.contains("beyond maximum")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn compressed_certificate_rejects_unsupported_algorithm() {
        // Only zlib (0x0001) is accepted. Any other CompressedCertificate
        // algorithm must be refused on the still-unauthenticated server flight
        // rather than fed to the zlib decoder. The existing tests only build zlib
        // bodies. A valid TLS vector with an unoffered algorithm is an illegal
        // parameter; a truncated outer vector is still a decode error.
        let mut body = build_compressed_cert_body(5, b"hello");
        body[..2].copy_from_slice(&0x0002_u16.to_be_bytes());
        let err = parse_compressed_certificate_body(&body).unwrap_err();
        assert!(
            matches!(err, Safari27TlsError::Protocol { description: 47, ref message } if message.contains("algorithm")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn compressed_certificate_rejects_length_mismatch() {
        // A well-formed zlib body whose declared uncompressed_length disagrees with
        // the actual inflated length (both within the cap) must be rejected. This
        // is distinct from the two cap guards above: here nothing is oversized, the
        // header simply lies about the length. Declare 6, inflate to 5.
        let body = build_compressed_cert_body(6, b"hello");
        let err = parse_compressed_certificate_body(&body).unwrap_err();
        assert!(
            matches!(err, Safari27TlsError::Protocol { description: 42, ref message } if message.contains("length mismatch")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn compressed_certificate_requires_complete_zlib_stream_and_exact_input_consumption() {
        let plain = certificate_body(&[&[0x30, 3, 2, 1, 0]]);
        let body = build_compressed_cert_body(plain.len(), &plain);
        assert_eq!(
            parse_compressed_certificate_body(&body).unwrap(),
            vec![vec![0x30, 3, 2, 1, 0]]
        );
        // Keep the TLS vector length self-consistent while removing bytes of the
        // zlib checksum. Producing all Certificate bytes is not stream completion.
        for removed in 1..=4 {
            let mut truncated = body[..body.len() - removed].to_vec();
            let length = (truncated.len() - 8) as u32;
            truncated[5..8].copy_from_slice(&length.to_be_bytes()[1..]);
            assert!(
                parse_compressed_certificate_body(&truncated).is_err(),
                "missing {removed} checksum bytes"
            );
        }
        let mut trailing = body;
        trailing.push(0);
        let length = (trailing.len() - 8) as u32;
        trailing[5..8].copy_from_slice(&length.to_be_bytes()[1..]);
        assert!(
            parse_compressed_certificate_body(&trailing).is_err(),
            "bytes after the zlib stream are not certificate compression output"
        );
    }

    #[test]
    fn compressed_certificate_rejects_trailing_bytes_after_its_tls_vector() {
        let plain = certificate_body(&[&[0x30, 3, 2, 1, 0]]);
        let mut body = build_compressed_cert_body(plain.len(), &plain);
        assert!(parse_compressed_certificate_body(&body).is_ok());
        body.push(0);
        assert!(parse_compressed_certificate_body(&body).is_err());
    }

    #[test]
    fn certificate_body_requires_exact_consumption_in_raw_and_compressed_paths() {
        let mut plain = certificate_body(&[&[0x30, 3, 2, 1, 0]]);
        assert_eq!(
            parse_certificate_body(&plain).unwrap(),
            vec![vec![0x30, 3, 2, 1, 0]]
        );
        plain.push(0);
        assert!(
            parse_certificate_body(&plain).is_err(),
            "bytes after Certificate.certificate_list"
        );
        let compressed = build_compressed_cert_body(plain.len(), &plain);
        assert!(parse_compressed_certificate_body(&compressed).is_err());
    }

    #[test]
    fn safari27_camouflage_emits_authenticated_client_hello() {
        let server = X25519KeyPair::generate();
        let psk = b"0123456789abcdef0123456789abcdef";
        let session = Safari27TlsCamouflage
            .start("example.com".to_owned(), psk, &server.public)
            .unwrap();

        let parsed = parse_client_hello(&session.client_hello).unwrap();
        let mask_ecdh = x25519_shared_secret(
            &server.private,
            &parsed
                .x25519_key_share
                .expect("Safari27 carries a standalone X25519 key_share"),
        );
        let material = recover_stateful_auth_material(&session.client_hello, psk, &mask_ecdh)
            .unwrap()
            .unwrap();
        let auth_key =
            *derive_server_auth_key(psk, &server.private, &material.x25519_public).unwrap();
        let auth = verify_masked_stateful_client_hello_auth_with_material(
            &session.client_hello,
            &auth_key,
            &material,
        )
        .unwrap();

        assert_ne!(parsed.client_random, session.parallax_x25519.public);
        assert!(auth.authenticated);
        assert_eq!(auth.sni.as_deref(), Some("example.com"));
        assert_eq!(auth.x25519_key_share, Some(session.parallax_x25519.public));
    }

    #[test]
    fn handwritten_client_hello_uses_safari_wire_order() {
        let server = X25519KeyPair::generate();
        let psk = b"0123456789abcdef0123456789abcdef";
        let session = Safari27TlsCamouflage
            .start("apple.com".to_owned(), psk, &server.public)
            .unwrap();
        let (_, payload) = super::super::record::parse_exact(&session.client_hello).unwrap();
        assert_eq!(session.client_hello[0], TLS_RECORD_HANDSHAKE);
        assert_eq!(
            &session.client_hello[1..3],
            &TLS_RECORD_VERSION_CLIENT_HELLO
        );
        assert_eq!(payload[0], HANDSHAKE_CLIENT_HELLO);

        let mut c = TlsCursor::new(&payload[4..]);
        assert_eq!(c.u16().unwrap(), TLS12);
        let _random = c.bytes(32).unwrap();
        assert_eq!(c.vec_u8().unwrap().len(), 32);
        let ciphers = c.vec_u16().unwrap();
        assert_eq!(&ciphers[2..8], &[0x13, 0x02, 0x13, 0x03, 0x13, 0x01]);
        assert!(ciphers.windows(2).any(|w| w == [0x00, 0x0a]));
        assert_eq!(c.vec_u8().unwrap(), &[0]);
        let extensions = c.vec_u16().unwrap();
        let mut e = TlsCursor::new(extensions);
        let mut order = Vec::new();
        while e.remaining() > 0 {
            let ext = e.u16().unwrap();
            let _ = e.vec_u16().unwrap();
            order.push(ext);
        }
        assert!(is_grease(order[0]));
        assert!(is_grease(*order.last().unwrap()));
        assert_eq!(
            &order[1..order.len() - 1],
            &[
                EXT_SERVER_NAME,
                EXT_EXTENDED_MASTER_SECRET,
                EXT_RENEGOTIATION_INFO,
                EXT_SUPPORTED_GROUPS,
                EXT_EC_POINT_FORMATS,
                EXT_ALPN,
                EXT_STATUS_REQUEST,
                EXT_SIGNATURE_ALGORITHMS,
                EXT_SIGNED_CERTIFICATE_TIMESTAMP,
                EXT_KEY_SHARE,
                EXT_PSK_KEY_EXCHANGE_MODES,
                EXT_SUPPORTED_VERSIONS,
                EXT_COMPRESS_CERTIFICATE,
            ]
        );
    }

    #[test]
    fn vec_record_tap_records_events_in_order() {
        let mut tap = VecRecordTap::default();
        assert!(tap.events().is_empty());

        tap.on_record(RecordEvent {
            direction: RecordDirection::Outbound,
            content_type: 0x16,
            len: 512,
        });
        tap.on_record(RecordEvent {
            direction: RecordDirection::Inbound,
            content_type: 0x17,
            len: 42,
        });

        assert_eq!(tap.events().len(), 2);
        assert!(matches!(
            tap.events()[0].direction,
            RecordDirection::Outbound
        ));
        assert!(matches!(
            tap.events()[1].direction,
            RecordDirection::Inbound
        ));
    }

    fn is_grease(value: u16) -> bool {
        value & 0x0f0f == 0x0a0a && (value >> 8) == (value & 0xff)
    }

    // ---- Helpers for the HTTP/2 camouflage tail tests ----

    fn test_session() -> Safari27TlsSession {
        let server = X25519KeyPair::generate();
        let psk = b"0123456789abcdef0123456789abcdef";
        Safari27TlsCamouflage
            .start("example.com".to_owned(), psk, &server.public)
            .unwrap()
    }

    /// The client's SECOND flight, in order, MUST be the TLS 1.3 middlebox-
    /// compatibility ChangeCipherSpec (`14 03 03 00 01 01`) immediately followed by
    /// the encrypted (application-data record type) Finished. Per RFC 8446 §D.4 a
    /// client offering neither early_data nor a PSK (our full-handshake CH) sends the
    /// dummy CCS immediately before its second flight — i.e. AFTER the ServerHello —
    /// not after the ClientHello (that earlier position only matches a 0-RTT
    /// handshake and is itself a distinguisher). `write_client_finished` is the second
    /// flight, so we drive it directly and assert the two records.
    #[tokio::test]
    async fn client_second_flight_emits_compat_ccs_then_encrypted_finished() {
        let mut session = test_session();
        let mut keys = app_keys();
        let mut transcript = HandshakeTranscript::new();
        let (mut client, mut peer) = loopback().await;

        session
            .write_client_finished(&mut client, &mut keys, &mut transcript, false)
            .await
            .expect("write_client_finished");
        drop(client);

        let read_timeout = Duration::from_secs(5);
        let mut first = Vec::new();
        let mut second = Vec::new();
        let mut reader = TlsRecordReader::new(&mut peer);
        timeout(read_timeout, reader.read_record_into(&mut first))
            .await
            .expect("timed out reading the compat CCS record")
            .unwrap();
        timeout(read_timeout, reader.read_record_into(&mut second))
            .await
            .expect("timed out reading the encrypted Finished record")
            .unwrap();

        // First record of the second flight: the exact TLS 1.3 compat CCS.
        assert_eq!(
            first,
            change_cipher_spec(),
            "second flight must lead with `14 03 03 00 01 01` (compat CCS)"
        );
        // Second record: the encrypted Finished, carried as an application-data record.
        assert_eq!(
            second[0], TLS_RECORD_APPLICATION_DATA,
            "the Finished must be an encrypted application-data record, after the CCS"
        );
    }

    /// A keyed peer that trickles AEAD-valid records, each decrypting to a 0-byte
    /// handshake fragment, must not stall `read_encrypted_server_flight` forever:
    /// `flight.finished` never flips, so the per-flight record cap has to make the
    /// loop fail closed. `peer_keys` and `session_keys` are the two
    /// independently-seq'd sets derived from identical inputs (see `app_keys`), so
    /// each side's server-handshake cipher stays in lockstep across the records.
    #[tokio::test]
    async fn read_encrypted_server_flight_bounds_zero_byte_record_trickle() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();
        let mut transcript = HandshakeTranscript::new();

        // Exactly MAX_SERVER_FLIGHT_RECORDS empty-plaintext handshake records: the
        // loop consumes all of them (each is AEAD-valid and decrypts to 0 bytes, so
        // `flight.finished` stays false and the buffer never grows) and then trips
        // the record cap on the next iteration without reading further.
        let mut wire = Vec::new();
        for _ in 0..MAX_SERVER_FLIGHT_RECORDS {
            let record = peer_keys
                .server_handshake
                .encrypt_record(TLS_RECORD_HANDSHAKE, &[])
                .unwrap();
            wire.extend_from_slice(&record);
        }
        peer.write_all(&wire).await.unwrap();
        drop(peer);

        let result = timeout(
            Duration::from_secs(5),
            session.read_encrypted_server_flight(&mut stream, &mut session_keys, &mut transcript),
        )
        .await
        .expect("the record cap must fire without blocking on a further read");
        // Match on the borrowed Result so the (never-taken) Ok(ServerFlight) arm
        // does not require ServerFlight: Debug.
        assert!(
            matches!(&result, Err(Safari27TlsError::Handshake(m)) if m.contains("maximum record count")),
            "expected the per-flight record-count bound",
        );
    }

    async fn loopback() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    // Two independently-seq'd key sets derived from identical, deterministic
    // inputs: records encrypted with one decrypt cleanly under the other, which
    // lets a test "server" feed encrypted records the session decrypts.
    fn app_keys() -> Tls13Keys {
        app_keys_for(TlsCipherSuite::Aes128GcmSha256)
    }

    fn app_keys_for(suite: TlsCipherSuite) -> Tls13Keys {
        let transcript = HandshakeTranscript::new();
        let mut keys = Tls13Keys::new(suite, &[7_u8; 32], &transcript).unwrap();
        keys.install_application_keys(&transcript).unwrap();
        keys
    }

    fn tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut record = vec![content_type, 0x03, 0x03];
        record.push((payload.len() >> 8) as u8);
        record.push(payload.len() as u8);
        record.extend_from_slice(payload);
        record
    }

    fn h2_frame(frame_type: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(Http2FrameHeader::SIZE + payload.len());
        frame.push((payload.len() >> 16) as u8);
        frame.push((payload.len() >> 8) as u8);
        frame.push(payload.len() as u8);
        frame.push(frame_type);
        frame.push(flags);
        frame.extend_from_slice(&[0, 0, 0, 0]); // stream id 0
        frame.extend_from_slice(payload);
        frame
    }

    fn sample_handshake(shared_secret: [u8; 32]) -> CompletedSafari27Handshake {
        CompletedSafari27Handshake {
            client_hello: vec![1, 2, 3],
            // Deterministic so the Debug-redaction test never scans random public
            // bytes: X25519KeyPair's Debug prints `public` verbatim, so a random
            // keypair could coincidentally render the secret's byte sentinel.
            client_x25519: X25519KeyPair {
                private: [1_u8; 32],
                public: [1_u8; 32],
            },
            server_hello_record: vec![4, 5, 6],
            hrr_exchange: None,
            record_events: Vec::new(),
            negotiated_alpn: Some(b"h2".to_vec()),
            post_handshake_records: 2,
            x25519_shared_secret: Zeroizing::new(shared_secret),
        }
    }

    // ---- tap_records ----

    #[test]
    fn tap_records_emits_one_event_per_complete_record() {
        let mut session = test_session();
        let mut buf = tls_record(0x17, &[0xaa, 0xbb, 0xcc]); // payload len 3
        buf.extend_from_slice(&tls_record(0x16, &[0xdd])); // payload len 1, ends at buf end

        let before = session.tap.events().len();
        session.tap_records(RecordDirection::Inbound, &buf);
        let events = &session.tap.events()[before..];

        // Exact counts and lengths pin the offset arithmetic and the loop/boundary
        // guards: the second record ends exactly at buf.len(), so an off-by-one in
        // the `offset + total > len` guard would drop it.
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].content_type, 0x17);
        assert_eq!(events[0].len, 3);
        assert!(matches!(events[0].direction, RecordDirection::Inbound));
        assert_eq!(events[1].content_type, 0x16);
        assert_eq!(events[1].len, 1);
        assert!(matches!(events[1].direction, RecordDirection::Inbound));
    }

    #[test]
    fn tap_records_ignores_truncated_trailing_record() {
        let mut session = test_session();
        let mut buf = tls_record(0x17, &[0x01, 0x02]);
        // Header announces 4 payload bytes but only 1 is present: incomplete.
        buf.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x99]);

        let before = session.tap.events().len();
        session.tap_records(RecordDirection::Outbound, &buf);
        let events = &session.tap.events()[before..];

        assert_eq!(events.len(), 1);
        assert_eq!(events[0].len, 2);
        assert!(matches!(events[0].direction, RecordDirection::Outbound));
    }

    #[test]
    fn tap_records_counts_zero_payload_record_ending_on_boundary() {
        let mut session = test_session();
        let mut buf = tls_record(0x17, &[0xaa, 0xbb]); // payload len 2
        buf.extend_from_slice(&tls_record(0x17, &[])); // zero-payload header only

        let before = session.tap.events().len();
        session.tap_records(RecordDirection::Inbound, &buf);
        let events = &session.tap.events()[before..];

        // The trailing record starts at offset 7 and is header-only, so it ends
        // exactly at `offset + TLS_HEADER_LEN == buf.len()`. The loop-entry guard
        // must use `<=`; a mutation to `<` would skip this final record.
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].content_type, 0x17);
        assert_eq!(events[1].len, 0);
    }

    // ---- process_http2_frames ----

    #[tokio::test]
    async fn process_http2_frames_detects_ack_and_drains_consumed_frames() {
        let mut session = test_session();
        let (mut stream, _peer) = loopback().await;
        let mut keys = app_keys();

        let ack = h2_frame(0x4, 0x1, &[]); // SETTINGS with ACK flag, empty payload
        let mut plaintext = ack.clone();
        plaintext.extend_from_slice(&ack); // two complete frames: offset must advance twice
        plaintext.extend_from_slice(&[0x00, 0x00, 0x05, 0x04]); // partial trailing header

        let saw_ack = session
            .process_http2_frames(&mut plaintext, &mut stream, &mut keys)
            .await
            .unwrap();

        assert!(saw_ack);
        // Both complete frames drained; only the partial header is retained.
        assert_eq!(plaintext, vec![0x00, 0x00, 0x05, 0x04]);
    }

    #[tokio::test]
    async fn process_http2_frames_returns_false_without_ack() {
        let mut session = test_session();
        let (mut stream, _peer) = loopback().await;
        let mut keys = app_keys();

        // WINDOW_UPDATE (type 0x8): neither a SETTINGS nor an ACK, so no peer write.
        let mut plaintext = h2_frame(0x8, 0x0, &[0, 0, 0, 1]);
        let saw_ack = session
            .process_http2_frames(&mut plaintext, &mut stream, &mut keys)
            .await
            .unwrap();

        assert!(!saw_ack);
        assert!(plaintext.is_empty());
    }

    #[tokio::test]
    async fn process_http2_frames_acks_a_plain_settings_frame() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // A plain (non-ACK) SETTINGS frame drives the `else if header.is_settings()`
        // arm and the `should_ack_peer_settings` write block: the session must
        // encrypt and send a SETTINGS-ACK back to the peer.
        let mut plaintext = h2_frame(0x4, 0x0, &[0x00, 0x03, 0x00, 0x00, 0x00, 0x64]);
        let saw_settings = session
            .process_http2_frames(&mut plaintext, &mut stream, &mut session_keys)
            .await
            .unwrap();

        assert!(saw_settings);
        assert!(plaintext.is_empty()); // the complete frame was drained

        // The reply is written via client_application.encrypt_record, so decrypt it
        // with the matching (identical, deterministic) peer key set and confirm the
        // inner bytes are exactly an HTTP/2 SETTINGS-ACK frame.
        let mut record = Vec::new();
        let mut reader = TlsRecordReader::new(&mut peer);
        reader.read_record_into(&mut record).await.unwrap();
        let chunk = peer_keys
            .client_application
            .decrypt_record(&record)
            .unwrap();
        assert_eq!(
            chunk.plaintext,
            Http2Fingerprint::settings_ack_frame().unwrap()
        );
    }

    #[tokio::test]
    async fn process_http2_frames_acks_each_settings_in_one_batch() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();
        let settings = h2_frame(0x4, 0x0, &[]);
        let mut plaintext = settings.repeat(2);
        plaintext.extend_from_slice(&h2_frame(0x4, 0x1, &[]));

        assert!(session
            .process_http2_frames(&mut plaintext, &mut stream, &mut session_keys)
            .await
            .unwrap());
        assert!(plaintext.is_empty());

        let mut reader = TlsRecordReader::new(&mut peer);
        let mut record = Vec::new();
        for _ in 0..2 {
            timeout(Duration::from_secs(1), reader.read_record_into(&mut record))
                .await
                .expect("each SETTINGS needs its own ACK")
                .unwrap();
            let chunk = peer_keys
                .client_application
                .decrypt_record(&record)
                .unwrap();
            assert_eq!(chunk.plaintext, h2_frame(0x4, 0x1, &[]));
        }
    }

    /// Safari's H2 opening flight is ONE TLS record: preface + SETTINGS +
    /// WINDOW_UPDATE + HEADERS (frame types 4,8,1), not a preface record followed
    /// by a separate HEADERS record.
    #[tokio::test]
    async fn http2_opening_flight_is_one_record_with_settings_window_update_headers() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        session_keys.negotiated_alpn = Some(b"h2".to_vec());
        let mut peer_keys = app_keys();

        // Read the first record, then drop the peer: the close ends the client's
        // wait for the server SETTINGS.
        let read_first = async move {
            let mut record = Vec::new();
            TlsRecordReader::new(&mut peer)
                .read_record_into(&mut record)
                .await
                .unwrap();
            record
        };
        let open = session.open_http2_connection(&mut stream, &mut session_keys);
        let (opened, record) = tokio::join!(
            timeout(Duration::from_secs(5), open),
            timeout(Duration::from_secs(5), read_first)
        );
        let record = record.expect("the opening flight record arrives");
        opened
            .expect("open_http2_connection returns once the peer closes")
            .unwrap();

        let plaintext = peer_keys
            .client_application
            .decrypt_record(&record)
            .unwrap()
            .plaintext;
        let fingerprint = Http2Fingerprint::safari27();
        let mut expected = fingerprint.connection_preface().unwrap();
        expected.extend_from_slice(
            &fingerprint
                .headers_frame_with_language(&session.sni, &session.accept_language)
                .unwrap(),
        );
        assert_eq!(plaintext, expected);
    }

    // ---- drain_post_handshake ----

    fn post_handshake_ticket(nonce: &[u8], ticket: &[u8], extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0; 8];
        body.push(nonce.len() as u8);
        body.extend_from_slice(nonce);
        body.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        body.extend_from_slice(ticket);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);
        let mut message = vec![HANDSHAKE_NEW_SESSION_TICKET];
        push_u24(&mut message, body.len()).unwrap();
        message.extend_from_slice(&body);
        message
    }

    #[test]
    fn post_handshake_ticket_accepts_exact_minimum_and_maximum_lengths() {
        let minimum = post_handshake_ticket(&[], &[0], &[]);
        assert_eq!(minimum.len(), 4 + 14);
        assert_eq!(
            parse_post_handshake_message(&minimum),
            Ok(Some(PostHandshakeMessage::NewSessionTicket(minimum.len())))
        );

        // Exercise both nonzero high length bytes, the inclusive message cap,
        // and the largest allowed extension vector using one opaque extension.
        for body_len in [256, MAX_POST_HANDSHAKE_MESSAGE] {
            let ticket = vec![0; body_len - 13];
            let message = post_handshake_ticket(&[], &ticket, &[]);
            assert_eq!(
                parse_post_handshake_message(&message),
                Ok(Some(PostHandshakeMessage::NewSessionTicket(4 + body_len)))
            );
        }
        assert_eq!(
            parse_post_handshake_message(&[HANDSHAKE_NEW_SESSION_TICKET, 1, 0, 1]),
            Err("post-handshake message length exceeds maximum")
        );
        for length in [65_534, 65_535] {
            let mut extensions = vec![0xfe, 0xed];
            extensions.extend_from_slice(&((length - 4) as u16).to_be_bytes());
            extensions.resize(length, 0);
            let message = post_handshake_ticket(&[], &[0], &extensions);
            assert_eq!(
                validate_new_session_ticket(&message[4..]).is_ok(),
                length == 65_534
            );
        }
    }

    #[tokio::test]
    async fn post_handshake_buffer_accepts_exact_cap_and_rejects_one_extra_byte() {
        // Two complete tickets, each within the message cap, fill the aggregate cap.
        let mut messages = post_handshake_ticket(&[], &vec![0; 65_523], &[]);
        messages.extend_from_slice(&post_handshake_ticket(&[], &vec![0; 16_623], &[]));
        assert_eq!(messages.len(), POST_HANDSHAKE_BUFFER_LIMIT);

        let mut session = test_session();
        let (mut stream, _peer) = loopback().await;
        let mut keys = app_keys();
        session
            .pending_post_handshake
            .extend_from_slice(&messages[..3]);
        let pending = session.pending_post_handshake.clone();
        let mut oversized = messages[3..].to_vec();
        oversized.push(0);
        assert!(matches!(
            session
                .process_post_handshake_record(&mut stream, &mut keys, &oversized)
                .await,
            Err(Safari27TlsError::Handshake(ref message))
                if message == "empty or oversized post-handshake fragment"
        ));
        assert_eq!(session.pending_post_handshake, pending);

        session
            .process_post_handshake_record(&mut stream, &mut keys, &messages[3..])
            .await
            .unwrap();
        session.ensure_post_handshake_boundary().unwrap();
    }

    #[test]
    fn post_handshake_ticket_rejects_malformed_body_and_extensions() {
        let valid = post_handshake_ticket(&[], b"ticket", &[]);
        for len in 0..14 {
            let mut message = vec![HANDSHAKE_NEW_SESSION_TICKET];
            push_u24(&mut message, len).unwrap();
            message.extend_from_slice(&valid[4..4 + len]);
            assert!(
                parse_post_handshake_message(&message).is_err(),
                "body length {len}"
            );
        }
        let mut bad_nonce = valid.clone();
        bad_nonce[12] = u8::MAX;
        let mut bad_ticket = valid.clone();
        bad_ticket[13..15].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut bad_extensions = valid.clone();
        let end = bad_extensions.len();
        bad_extensions[end - 2..].copy_from_slice(&1_u16.to_be_bytes());
        let mut trailing_body = valid;
        trailing_body.push(0);
        let len = trailing_body.len() - 4;
        trailing_body[1..4].copy_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        for message in [
            bad_nonce,
            bad_ticket,
            bad_extensions,
            trailing_body,
            post_handshake_ticket(&[], &[], &[]),
            post_handshake_ticket(&[], b"ticket", &[0]),
            post_handshake_ticket(&[], b"ticket", &[0xfe, 0xed, 0, 1]),
            post_handshake_ticket(&[], b"ticket", &[0xfe, 0xed, 0, 0, 0xfe, 0xed, 0, 0]),
            post_handshake_ticket(&[], b"ticket", &[0, 0x2a, 0, 3, 0, 0, 0]),
        ] {
            assert!(parse_post_handshake_message(&message).is_err());
        }
    }

    #[test]
    fn post_handshake_ticket_preserves_fragments_and_ignores_unknown_extensions() {
        let opaque = [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1];
        let message = post_handshake_ticket(&opaque, &opaque, &[0xfe, 0xed, 0, 2, 0xaa, 0xbb]);
        for split in 0..message.len() {
            assert_eq!(parse_post_handshake_message(&message[..split]), Ok(None));
        }
        assert_eq!(
            parse_post_handshake_message(&message),
            Ok(Some(PostHandshakeMessage::NewSessionTicket(message.len())))
        );
        assert!(parse_post_handshake_message(&post_handshake_ticket(
            &[],
            b"ticket",
            &[0, 0x2a, 0, 4, 0, 0, 0, 7]
        ))
        .is_ok());
    }

    #[test]
    fn post_handshake_parser_rejects_bad_key_update_and_bounds_ticket_lengths() {
        for request in 0..=u8::MAX {
            let result = parse_post_handshake_message(&[HANDSHAKE_KEY_UPDATE, 0, 0, 1, request]);
            assert_eq!(result.is_ok(), request <= 1);
        }
        for message in [
            vec![HANDSHAKE_KEY_UPDATE, 0, 0, 0],
            vec![HANDSHAKE_KEY_UPDATE, 0, 0, 2, 0, 0],
            vec![
                HANDSHAKE_KEY_UPDATE,
                0,
                0,
                1,
                0,
                HANDSHAKE_NEW_SESSION_TICKET,
            ],
            vec![HANDSHAKE_NEW_SESSION_TICKET, 0xff, 0xff, 0xff],
            vec![HANDSHAKE_FINISHED, 0, 0, 0],
        ] {
            assert!(parse_post_handshake_message(&message).is_err());
        }
        assert_eq!(
            parse_post_handshake_message(&[HANDSHAKE_KEY_UPDATE, 0, 0, 1]),
            Ok(None)
        );
        let ticket = post_handshake_ticket(&[], &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1], &[]);
        assert_eq!(
            parse_post_handshake_message(&ticket),
            Ok(Some(PostHandshakeMessage::NewSessionTicket(ticket.len())))
        );
    }

    #[tokio::test]
    async fn key_update_rotates_only_the_requested_directions_and_responds_with_old_keys() {
        for suite in [
            TlsCipherSuite::Aes128GcmSha256,
            TlsCipherSuite::Aes256GcmSha384,
            TlsCipherSuite::Chacha20Poly1305Sha256,
        ] {
            let mut session = test_session();
            let (mut stream, mut peer) = loopback().await;
            let mut keys = app_keys_for(suite);
            let mut peer_keys = app_keys_for(suite);
            for request in [0, 1, 1] {
                let old_server_record = peer_keys
                    .server_application
                    .encrypt_record(TLS_RECORD_APPLICATION_DATA, b"retired server generation")
                    .unwrap();
                let expected_server_secret = Zeroizing::new(
                    suite
                        .hkdf_expand_label(
                            &keys.server_application_secret,
                            "traffic upd",
                            &[],
                            suite.hash_len(),
                        )
                        .unwrap(),
                );
                let old_client_secret = Zeroizing::new(keys.client_application_secret.to_vec());
                session
                    .process_post_handshake_record(
                        &mut stream,
                        &mut keys,
                        &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, request],
                    )
                    .await
                    .unwrap();
                assert_eq!(*keys.server_application_secret, *expected_server_secret);
                assert_eq!(keys.server_application.seq, 0);
                assert!(
                    keys.server_application
                        .decrypt_record(&old_server_record)
                        .is_err(),
                    "retired receive key"
                );
                peer_keys.update_server_application_keys().unwrap();
                let next = peer_keys
                    .server_application
                    .encrypt_record(TLS_RECORD_APPLICATION_DATA, b"next server generation")
                    .unwrap();
                assert_eq!(
                    keys.server_application
                        .decrypt_record(&next)
                        .unwrap()
                        .plaintext,
                    b"next server generation"
                );
                assert!(
                    keys.server_application.decrypt_record(&next).is_err(),
                    "sequence replay"
                );
                if request == 0 {
                    assert_eq!(*keys.client_application_secret, *old_client_secret);
                    assert_eq!(keys.client_application.seq, 0);
                    assert_eq!(session.tap.events().len(), 0, "no unsolicited response");
                    continue;
                }
                let mut response = Vec::new();
                timeout(
                    Duration::from_secs(1),
                    TlsRecordReader::new(&mut peer).read_record_into(&mut response),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(
                    peer_keys
                        .client_application
                        .decrypt_record(&response)
                        .unwrap()
                        .plaintext,
                    [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0]
                );
                assert_eq!(
                    keys.client_application.seq, 0,
                    "response must precede send-key reset"
                );
                let mut next_receiver =
                    RecordCipher::new(suite, &keys.client_application_secret).unwrap();
                assert!(
                    next_receiver.decrypt_record(&response).is_err(),
                    "old response is not a new-key record"
                );
                session
                    .write_application_data(&mut stream, &mut keys, b"next client generation")
                    .await
                    .unwrap();
                let mut application = Vec::new();
                TlsRecordReader::new(&mut peer)
                    .read_record_into(&mut application)
                    .await
                    .unwrap();
                assert!(
                    peer_keys
                        .client_application
                        .decrypt_record(&application)
                        .is_err(),
                    "old key retired"
                );
                peer_keys.update_client_application_keys().unwrap();
                assert_eq!(
                    peer_keys
                        .client_application
                        .decrypt_record(&application)
                        .unwrap()
                        .plaintext,
                    b"next client generation"
                );
            }
        }
    }

    #[tokio::test]
    async fn key_update_fragments_survive_drain_to_h2_and_ack_each_settings() {
        for split in 1..5 {
            let mut session = test_session();
            let (mut stream, mut peer) = loopback().await;
            let mut keys = app_keys();
            keys.negotiated_alpn = Some(b"h2".to_vec());
            let mut peer_keys = app_keys();
            let update = [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1];
            // Embedded KU bytes are only opaque ticket body, followed by the
            // actual KU prefix that ends in the H2 phase's next handshake record.
            let mut prefix = post_handshake_ticket(&[], &update, &[]);
            prefix.extend_from_slice(&update[..split]);
            let first = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_HANDSHAKE, &prefix)
                .unwrap();
            peer.write_all(&first).await.unwrap();
            stream.readable().await.unwrap();
            assert_eq!(
                session
                    .drain_post_handshake(&mut stream, &mut keys)
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(session.pending_post_handshake, update[..split]);
            let exchange = async {
                let mut record = Vec::new();
                TlsRecordReader::new(&mut peer)
                    .read_record_into(&mut record)
                    .await
                    .unwrap();
                assert!(peer_keys
                    .client_application
                    .decrypt_record(&record)
                    .unwrap()
                    .plaintext
                    .starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
                let rest = peer_keys
                    .server_application
                    .encrypt_record(TLS_RECORD_HANDSHAKE, &update[split..])
                    .unwrap();
                peer.write_all(&rest).await.unwrap();
                peer_keys.update_server_application_keys().unwrap();
                let mut frames = h2_frame(0x4, 0, &[]).repeat(2);
                frames.extend_from_slice(&h2_frame(0x4, 1, &[]));
                let settings = peer_keys
                    .server_application
                    .encrypt_record(TLS_RECORD_APPLICATION_DATA, &frames)
                    .unwrap();
                peer.write_all(&settings).await.unwrap();
                TlsRecordReader::new(&mut peer)
                    .read_record_into(&mut record)
                    .await
                    .unwrap();
                assert_eq!(
                    peer_keys
                        .client_application
                        .decrypt_record(&record)
                        .unwrap()
                        .plaintext,
                    [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0]
                );
                peer_keys.update_client_application_keys().unwrap();
                for _ in 0..2 {
                    TlsRecordReader::new(&mut peer)
                        .read_record_into(&mut record)
                        .await
                        .unwrap();
                    assert_eq!(
                        peer_keys
                            .client_application
                            .decrypt_record(&record)
                            .unwrap()
                            .plaintext,
                        h2_frame(0x4, 1, &[])
                    );
                }
            };
            let (opened, exchanged) = tokio::join!(
                session.open_http2_connection(&mut stream, &mut keys),
                timeout(Duration::from_secs(5), exchange)
            );
            opened.unwrap();
            exchanged.expect("peer must receive KeyUpdate and SETTINGS acknowledgements");
            session.ensure_post_handshake_boundary().unwrap();
        }
    }

    #[tokio::test]
    async fn ready_key_update_response_precedes_new_key_opening() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();
        keys.negotiated_alpn = Some(b"h2".to_vec());
        let mut peer_keys = app_keys();
        let update = [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1];
        let mut messages = post_handshake_ticket(&[], &update, &[]);
        messages.extend_from_slice(&update);
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_RECORD_HANDSHAKE, &messages)
            .unwrap();
        peer.write_all(&record).await.unwrap();
        stream.readable().await.unwrap();
        assert_eq!(
            session
                .drain_post_handshake(&mut stream, &mut keys)
                .await
                .unwrap(),
            1
        );
        peer_keys.update_server_application_keys().unwrap();
        let mut response = Vec::new();
        timeout(
            Duration::from_secs(5),
            TlsRecordReader::new(&mut peer).read_record_into(&mut response),
        )
        .await
        .expect("ready KeyUpdate must receive a response before the opening flight")
        .unwrap();
        assert_eq!(
            peer_keys
                .client_application
                .decrypt_record(&response)
                .unwrap()
                .plaintext,
            [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0]
        );
        peer_keys.update_client_application_keys().unwrap();
        let exchange = async {
            timeout(
                Duration::from_secs(5),
                TlsRecordReader::new(&mut peer).read_record_into(&mut response),
            )
            .await
            .expect("HTTP/2 opening flight must follow the KeyUpdate response")
            .unwrap();
            assert!(peer_keys
                .client_application
                .decrypt_record(&response)
                .unwrap()
                .plaintext
                .starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
            let ack = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, &h2_frame(0x4, 1, &[]))
                .unwrap();
            peer.write_all(&ack).await.unwrap();
        };
        let (opened, ()) = tokio::join!(
            session.open_http2_connection(&mut stream, &mut keys),
            exchange
        );
        opened.unwrap();
    }

    #[tokio::test]
    async fn malformed_key_updates_never_rotate_or_respond() {
        for message in [
            vec![HANDSHAKE_KEY_UPDATE, 0, 0, 0],
            vec![HANDSHAKE_KEY_UPDATE, 0, 0, 2, 0, 0],
            vec![HANDSHAKE_KEY_UPDATE, 0, 0, 1, 2],
            vec![HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0, 0],
        ] {
            let mut session = test_session();
            let (mut stream, _peer) = loopback().await;
            let mut keys = app_keys();
            let server_before = Zeroizing::new(keys.server_application_secret.to_vec());
            let client_before = Zeroizing::new(keys.client_application_secret.to_vec());
            assert!(session
                .process_post_handshake_record(&mut stream, &mut keys, &message)
                .await
                .is_err());
            assert_eq!(*keys.server_application_secret, *server_before);
            assert_eq!(*keys.client_application_secret, *client_before);
            assert!(session.tap.events().is_empty());
        }
    }

    #[tokio::test]
    async fn key_update_response_write_failure_propagates_before_send_key_rotation() {
        let mut session = test_session();
        let (mut stream, _peer) = loopback().await;
        let mut keys = app_keys();
        let old_client_secret = Zeroizing::new(keys.client_application_secret.to_vec());
        stream.shutdown().await.unwrap();
        let error = session
            .process_post_handshake_record(
                &mut stream,
                &mut keys,
                &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 1],
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Safari27TlsError::Io(_)));
        assert_eq!(*keys.client_application_secret, *old_client_secret);
    }

    #[tokio::test]
    async fn key_update_rejects_interleaving_and_truncated_handoff() {
        for next_type in [TLS_RECORD_APPLICATION_DATA, TLS_CONTENT_ALERT] {
            let mut session = test_session();
            let (mut stream, mut peer) = loopback().await;
            let mut keys = app_keys();
            let mut peer_keys = app_keys();
            let prefix = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_HANDSHAKE, &[HANDSHAKE_KEY_UPDATE, 0, 0, 1])
                .unwrap();
            peer.write_all(&prefix).await.unwrap();
            let next = peer_keys
                .server_application
                .encrypt_record(next_type, &[1, 0])
                .unwrap();
            peer.write_all(&next).await.unwrap();
            assert!(session
                .await_http2_peer_settings(&mut stream, &mut keys)
                .await
                .is_err());
        }
        let mut session = test_session();
        let (mut stream, _peer) = loopback().await;
        let mut keys = app_keys();
        session
            .process_post_handshake_record(&mut stream, &mut keys, &[HANDSHAKE_KEY_UPDATE])
            .await
            .unwrap();
        assert!(session.ensure_post_handshake_boundary().is_err());
        assert!(session
            .process_post_handshake_record(&mut stream, &mut keys, &[])
            .await
            .is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn drain_post_handshake_does_not_wait_at_empty_boundary() {
        let mut session = test_session();
        let (mut stream, _peer) = loopback().await;
        let mut keys = app_keys();
        let observed = timeout(
            Duration::from_millis(100),
            session.drain_post_handshake(&mut stream, &mut keys),
        )
        .await
        .expect("absent tickets must not delay the opening flight")
        .unwrap();
        assert_eq!(observed, 0);
    }

    #[tokio::test]
    async fn drain_post_handshake_resumes_partial_header_and_payload() {
        for split in [1, 3, 5, 9] {
            let mut session = test_session();
            let (mut stream, mut peer) = loopback().await;
            let mut keys = app_keys();
            let mut peer_keys = app_keys();
            let message = post_handshake_ticket(&[], b"ticket", &[]);
            let ticket = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_HANDSHAKE, &message)
                .unwrap();
            peer.write_all(&ticket[..split]).await.unwrap();
            stream.readable().await.unwrap();
            let tail = async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                peer.write_all(&ticket[split..]).await.unwrap();
            };
            let (drained, ()) =
                tokio::join!(session.drain_post_handshake(&mut stream, &mut keys), tail);
            assert_eq!(drained.unwrap(), 1, "record split at {split}");
            // The resumed record must advance the shared application-key sequence
            // exactly once, including when the next record arrives after draining.
            let next = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_HANDSHAKE, &message)
                .unwrap();
            assert_eq!(
                keys.server_application
                    .decrypt_record(&next)
                    .unwrap()
                    .plaintext,
                message
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn drain_post_handshake_rejects_partial_record_timeout_and_eof() {
        // A real TCP FIN needs physical I/O polling; automatic virtual-clock
        // advancement can otherwise turn the EOF case into a timeout.
        for split in [2, 7] {
            for close in [false, true] {
                let mut session = test_session();
                let (mut stream, mut peer) = loopback().await;
                let mut keys = app_keys();
                let record = tls_record(TLS_RECORD_APPLICATION_DATA, &[0; 20]);
                peer.write_all(&record[..split]).await.unwrap();
                stream.readable().await.unwrap();
                if close {
                    peer.shutdown().await.unwrap();
                    tokio::time::resume();
                }
                let err = session
                    .drain_post_handshake(&mut stream, &mut keys)
                    .await
                    .expect_err("a consumed TLS prefix must never be discarded");
                if close {
                    tokio::time::pause();
                }
                if !close {
                    assert!(matches!(err, Safari27TlsError::Handshake(ref message)
                        if message == "post-handshake drain timed out mid-record"));
                } else {
                    assert!(matches!(err, Safari27TlsError::Io(ref err)
                        if err.kind() == std::io::ErrorKind::UnexpectedEof));
                }
            }
        }
    }

    async fn assert_early_h2_settings_are_acked(split: Option<usize>) {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        session_keys.negotiated_alpn = Some(b"h2".to_vec());
        let mut peer_keys = app_keys();
        let settings = h2_frame(0x4, 0x0, &[0, 3, 0, 0, 0, 100]);
        let split = split.unwrap_or(settings.len());
        // An NST uses the same application traffic keys, but its inner handshake
        // bytes must never enter the HTTP/2 frame buffer.
        let ticket = peer_keys
            .server_application
            .encrypt_record(
                TLS_RECORD_HANDSHAKE,
                &post_handshake_ticket(&[], b"ticket", &[]),
            )
            .unwrap();
        let early = peer_keys
            .server_application
            .encrypt_record(TLS_RECORD_APPLICATION_DATA, &settings[..split])
            .unwrap();
        // One socket write makes both records ready together. Separate small
        // writes can leave the second one behind TCP's delayed-ACK/Nagle timer.
        let mut wire = ticket;
        wire.extend_from_slice(&early);
        peer.write_all(&wire).await.unwrap();
        stream.readable().await.unwrap();
        assert_eq!(
            session
                .drain_post_handshake(&mut stream, &mut session_keys)
                .await
                .unwrap(),
            2
        );

        let peer_exchange = async move {
            let mut record = Vec::new();
            TlsRecordReader::new(&mut peer)
                .read_record_into(&mut record)
                .await
                .unwrap();
            let opening = peer_keys
                .client_application
                .decrypt_record(&record)
                .unwrap();
            assert!(opening
                .plaintext
                .starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"));
            let mut tail = settings[split..].to_vec();
            tail.extend_from_slice(&h2_frame(0x4, 0x1, &[]));
            let response = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, &tail)
                .unwrap();
            peer.write_all(&response).await.unwrap();
            timeout(
                Duration::from_secs(1),
                TlsRecordReader::new(&mut peer).read_record_into(&mut record),
            )
            .await
            .expect("SETTINGS read during the ticket drain must still be ACKed")
            .unwrap();
            let ack = peer_keys
                .client_application
                .decrypt_record(&record)
                .unwrap();
            assert_eq!(ack.plaintext, h2_frame(0x4, 0x1, &[]));
        };
        let (opened, ()) = tokio::join!(
            session.open_http2_connection(&mut stream, &mut session_keys),
            peer_exchange
        );
        opened.unwrap();
    }

    #[tokio::test]
    async fn drain_post_handshake_preserves_early_h2_settings() {
        assert_early_h2_settings_are_acked(None).await;
    }

    #[tokio::test]
    async fn drain_post_handshake_buffers_only_negotiated_h2_application_data() {
        for (content_type, alpn) in [
            (TLS_RECORD_APPLICATION_DATA, None),
            (TLS_RECORD_CHANGE_CIPHER_SPEC, Some(b"h2".to_vec())),
        ] {
            let mut session = test_session();
            let (mut stream, mut peer) = loopback().await;
            let mut keys = app_keys();
            keys.negotiated_alpn = alpn;
            let mut peer_keys = app_keys();
            let record = peer_keys
                .server_application
                .encrypt_record(content_type, b"not an HTTP/2 preface")
                .unwrap();
            peer.write_all(&record).await.unwrap();
            drop(peer);
            stream.readable().await.unwrap();
            let result = session.drain_post_handshake(&mut stream, &mut keys).await;
            if content_type == TLS_RECORD_CHANGE_CIPHER_SPEC {
                assert_eq!(fatal_alert_description(&result.unwrap_err()), Some(10));
            } else {
                assert_eq!(result.unwrap(), 1);
            }
            assert!(session.pending_http2_plaintext.is_empty());
        }
    }

    #[tokio::test]
    async fn drain_post_handshake_preserves_h2_frame_split_across_phases() {
        assert_early_h2_settings_are_acked(Some(5)).await;
        assert_early_h2_settings_are_acked(Some(12)).await;
    }

    #[tokio::test]
    async fn drain_post_handshake_tolerates_encrypted_close_notify() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // The real TLS 1.3 origin close_notify: an AEAD-wrapped warning alert
        // [level 1, close_notify 0]. It must resolve to a clean end-of-drain (Ok),
        // exactly as the bare-FIN path does.
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_CONTENT_ALERT, &[0x01, 0x00])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);
        stream.readable().await.unwrap();

        let observed = session
            .drain_post_handshake(&mut stream, &mut session_keys)
            .await
            .unwrap();
        // The close_notify is an end-of-stream terminator, not a post-handshake
        // data record: it must NOT be counted, matching the bare-FIN path (which
        // returns without incrementing). A single close_notify => 0 observed
        // records, so `plx probe` cannot score a clean close as a ticket signal.
        assert_eq!(observed, 0);
    }

    #[tokio::test]
    async fn drain_post_handshake_errors_on_encrypted_fatal_alert() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // A fatal alert (level 2) must still abort even at drain time so real
        // handshake failures are never swallowed.
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_CONTENT_ALERT, &[0x02, 0x28])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);
        stream.readable().await.unwrap();

        let err = session
            .drain_post_handshake(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x02,
                description: 0x28
            }
        ));
    }

    #[tokio::test]
    async fn drain_post_handshake_errors_on_plaintext_close_notify() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();

        // Tolerance is scoped to the AEAD-authenticated branch only. A plaintext
        // post-handshake close_notify is unauthenticated and not real-origin
        // behavior, so it must still surface as an error.
        peer.write_all(&tls_record(TLS_CONTENT_ALERT, &[0x01, 0x00]))
            .await
            .unwrap();
        drop(peer);
        stream.readable().await.unwrap();

        let err = session
            .drain_post_handshake(&mut stream, &mut keys)
            .await
            .unwrap_err();
        assert!(matches!(err, Safari27TlsError::Alert { .. }));
    }

    // ---- await_http2_peer_settings ----

    #[tokio::test]
    async fn await_http2_settings_ack_propagates_outer_alert() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();

        peer.write_all(&tls_record(TLS_CONTENT_ALERT, &[0x02, 0x28]))
            .await
            .unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x02,
                description: 0x28
            }
        ));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_surfaces_encrypted_alert() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        let record = peer_keys
            .server_application
            .encrypt_record(TLS_CONTENT_ALERT, &[0x02, 0x2a])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x02,
                description: 0x2a
            }
        ));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_tolerates_encrypted_close_notify() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // Origin closes before ACKing SETTINGS by sending an encrypted warning
        // close_notify [1, 0]. The client must treat it as a clean close (Ok), the
        // core fix for the pre-existing client-side race.
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_CONTENT_ALERT, &[0x01, 0x00])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);

        session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn await_http2_settings_ack_rejects_encrypted_fatal_close_notify() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // A close_notify wrongly marked fatal (level 2, desc 0) must still abort:
        // the predicate keys on level==1, so this is not a benign close.
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_CONTENT_ALERT, &[0x02, 0x00])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x02,
                description: 0x00
            }
        ));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_rejects_encrypted_warning_user_canceled() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // A warning alert that is NOT close_notify (user_canceled, desc 0x5a) must
        // still abort: the predicate keys on desc==0, pinning the scope precisely.
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_CONTENT_ALERT, &[0x01, 0x5a])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x01,
                description: 0x5a
            }
        ));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_rejects_plaintext_close_notify() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();

        // Tolerance is encrypted-only; an unauthenticated plaintext close_notify
        // must still error (documents the intentional scope boundary).
        peer.write_all(&tls_record(TLS_CONTENT_ALERT, &[0x01, 0x00]))
            .await
            .unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut keys)
            .await
            .unwrap_err();
        assert!(matches!(err, Safari27TlsError::Alert { .. }));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_rejects_truncated_inner_handshake() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // A truncated handshake header must not be mis-read as an alert or
        // silently discarded as an ignorable session ticket.
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_RECORD_HANDSHAKE, &[0xaa, 0xbb])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);

        let error = session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(error, Safari27TlsError::Handshake(_)));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_skips_short_inner_alert() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // A 1-byte inner ALERT: too short to carry level+description. The
        // `chunk.plaintext.len() >= 2` guard must skip it via `continue`; without
        // that guard, indexing `plaintext[1]` would panic.
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_CONTENT_ALERT, &[0x02])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);

        session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn await_http2_settings_ack_returns_via_inner_appdata_ack() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // An inner application-data record carrying an HTTP/2 SETTINGS-ACK frame
        // drives the APPDATA -> process_http2_frames -> `return Ok(())` path.
        let ack = h2_frame(0x4, 0x1, &[]);
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_RECORD_APPLICATION_DATA, &ack)
            .unwrap();
        peer.write_all(&record).await.unwrap();
        // A trailing outer alert that must NOT be reached: if the ACK path failed
        // to return early, the loop would consume this and surface an Alert error.
        peer.write_all(&tls_record(TLS_CONTENT_ALERT, &[0x02, 0x28]))
            .await
            .unwrap();
        drop(peer);

        session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn http2_bootstrap_hands_off_after_acknowledging_origin_settings() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();
        let mut peer_keys = app_keys();
        let settings = h2_frame(0x4, 0x0, &[]);
        let record = peer_keys
            .server_application
            .encrypt_record(TLS_RECORD_APPLICATION_DATA, &settings)
            .unwrap();
        peer.write_all(&record).await.unwrap();

        // The origin keeps its connection open. It has sent its SETTINGS and
        // can accept the request, but has not ACKed the client's SETTINGS.
        let mut ack = Vec::new();
        let mut reader = TlsRecordReader::new(&mut peer);
        let (open, read) = tokio::join!(
            timeout(
                H2_SETTINGS_TIMEOUT / 2,
                session.await_http2_peer_settings(&mut stream, &mut keys),
            ),
            reader.read_record_into(&mut ack),
        );
        open.expect("origin SETTINGS should suffice for handoff")
            .unwrap();
        read.unwrap();
        assert_eq!(
            peer_keys
                .client_application
                .decrypt_record(&ack)
                .unwrap()
                .plaintext,
            Http2Fingerprint::settings_ack_frame().unwrap(),
        );
    }

    #[tokio::test(start_paused = true)]
    async fn await_http2_settings_ack_times_out_cleanly_at_record_boundary() {
        let mut session = test_session();
        let (mut stream, _peer) = loopback().await; // peer stays open and silent
        let mut keys = app_keys();

        // Nothing is ever sent: the read times out at a clean record boundary and
        // must resolve to Ok rather than a mid-record error.
        let start = tokio::time::Instant::now();
        session
            .await_http2_peer_settings(&mut stream, &mut keys)
            .await
            .unwrap();
        // PX1Q follows this wait. A server whose origin has closed gives it up
        // that long after the client's last record, less the jitter of the path.
        let grace = crate::handshake::server::PX1Q_AFTER_ORIGIN_CLOSE_GRACE;
        assert!(start.elapsed() + Duration::from_millis(400) < grace);
    }

    /// Lets `duration` pass at once. The clock runs again before any socket is used,
    /// so it cannot get ahead of one.
    async fn skip_time(duration: Duration) {
        tokio::time::pause();
        tokio::time::sleep(duration).await;
        tokio::time::resume();
    }

    #[tokio::test]
    async fn settings_that_arrive_a_second_later_are_acknowledged() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();
        let mut peer_keys = app_keys();
        let origin = async {
            skip_time(Duration::from_secs(1)).await;
            let settings = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, &h2_frame(0x4, 0x0, &[]))
                .unwrap();
            peer.write_all(&settings).await.unwrap();
            let ack = read_record(&mut peer).await.unwrap();
            peer_keys.client_application.decrypt_record(&ack).unwrap()
        };
        let client = async {
            let result = session.await_http2_peer_settings(&mut stream, &mut keys);
            result.await.unwrap();
            drop(stream);
        };
        let ((), ack) = tokio::join!(client, origin);
        assert_eq!(
            ack.plaintext,
            Http2Fingerprint::settings_ack_frame().unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn await_http2_settings_ack_errors_on_mid_record_timeout() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();

        // A header announcing 16 payload bytes, but only 4 sent, then silence:
        // the timeout fires mid-record and must surface as an error.
        peer.write_all(&[
            TLS_CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            0x00,
            0x10,
            1,
            2,
            3,
            4,
        ])
        .await
        .unwrap();

        // Synchronize real socket readiness before arming a paused-clock timer.
        // Otherwise automatic time advancement can win before the OS read event.
        stream.readable().await.unwrap();

        let err = session
            .await_http2_peer_settings(&mut stream, &mut keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Handshake(ref m) if m.contains("mid-record")
        ));
        drop(peer);
    }

    #[tokio::test]
    async fn await_http2_settings_ack_rejects_transport_close_mid_record() {
        let record = tls_record(TLS_RECORD_APPLICATION_DATA, &[0; 20]);
        for split in [2, 7] {
            let mut session = test_session();
            let (mut stream, mut peer) = loopback().await;
            let mut keys = app_keys();
            peer.write_all(&record[..split]).await.unwrap();
            peer.shutdown().await.unwrap();
            let err = session
                .await_http2_peer_settings(&mut stream, &mut keys)
                .await
                .unwrap_err();
            assert!(matches!(err, Safari27TlsError::Io(ref err)
                if err.kind() == std::io::ErrorKind::UnexpectedEof));
        }
    }

    #[tokio::test]
    async fn await_http2_settings_ack_propagates_non_clean_read_error() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut keys = app_keys();

        // A complete outer record HEADER whose declared payload length is far above
        // the TLS record ceiling (0xffff): `read_record_into` reads the 5-byte header
        // in full, then `parse_header` rejects it as PayloadTooLarge, which surfaces
        // as an `io::ErrorKind::InvalidData`. That is NOT a clean-close kind, so the
        // `is_clean_close(&err)` guard is false and the loop must propagate `Err`.
        // (Kills the guard->true mutant, which would swallow it as `Ok(())`.)
        peer.write_all(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03, 0xff, 0xff])
            .await
            .unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut keys)
            .await
            .unwrap_err();
        assert!(
            matches!(err, Safari27TlsError::Io(_)),
            "a non-clean read error must propagate, got {err:?}"
        );
    }

    /// An encrypted application-data record carrying `plaintext_len` bytes that begin
    /// with an HTTP/2 frame header declaring the maximum 24-bit length (0xff_ffff).
    /// `parse_complete` can never satisfy that length, so the frame stays unconsumed
    /// and the bytes accumulate in the settings-ack buffer verbatim.
    fn incomplete_giant_h2_frame_record(
        peer_keys: &mut Tls13Keys,
        plaintext_len: usize,
    ) -> Vec<u8> {
        let mut body = vec![0xff, 0xff, 0xff, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0];
        body.resize(plaintext_len, 0x0);
        peer_keys
            .server_application
            .encrypt_record(TLS_RECORD_APPLICATION_DATA, &body)
            .unwrap()
    }

    #[tokio::test]
    async fn await_http2_settings_ack_below_buffer_limit_keeps_reading() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // One record of unconsumable frame bytes leaves the buffer well BELOW
        // H2_FRAME_BUFFER_LIMIT, so the loop must NOT bail — it must keep reading and
        // reach the following outer fatal alert, surfacing it as an error.
        // (Kills the `>`->`<` mutant, which would bail early and return `Ok(())`.)
        let record = incomplete_giant_h2_frame_record(
            &mut peer_keys,
            crate::tls::record::MAX_TLS_RECORD_PAYLOAD,
        );
        assert!(record.len() <= H2_FRAME_BUFFER_LIMIT);
        peer.write_all(&record).await.unwrap();
        peer.write_all(&tls_record(TLS_CONTENT_ALERT, &[0x02, 0x28]))
            .await
            .unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x02,
                description: 0x28
            }
        ));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_at_buffer_limit_keeps_reading() {
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // Accumulate EXACTLY H2_FRAME_BUFFER_LIMIT (65536) bytes of unconsumable
        // frame across four 16 KiB records. The bound is `len > LIMIT`, so at exactly
        // the limit the loop must NOT bail and must go on to read the trailing outer
        // fatal alert. (Kills both the `>`->`==` and `>`->`>=` mutants, each of which
        // would bail at exactly 65536 and return `Ok(())` instead of erroring.)
        let chunk = H2_FRAME_BUFFER_LIMIT / 4;
        assert_eq!(chunk * 4, H2_FRAME_BUFFER_LIMIT);
        assert!(chunk <= crate::tls::record::MAX_TLS_RECORD_PAYLOAD);
        for _ in 0..4 {
            let record = incomplete_giant_h2_frame_record(&mut peer_keys, chunk);
            peer.write_all(&record).await.unwrap();
        }
        peer.write_all(&tls_record(TLS_CONTENT_ALERT, &[0x02, 0x28]))
            .await
            .unwrap();
        drop(peer);

        let err = session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x02,
                description: 0x28
            }
        ));
    }

    #[tokio::test]
    async fn await_http2_settings_ack_keeps_reading_at_exactly_the_buffer_limit() {
        let mut session = test_session();
        let (mut stream, peer) = loopback().await;
        let mut session_keys = app_keys();
        let mut peer_keys = app_keys();

        // Accumulate EXACTLY H2_FRAME_BUFFER_LIMIT (64 KiB) of inner application-data
        // that never completes a single HTTP/2 frame: the first 9 bytes are a header
        // announcing a ~16 MiB DATA frame (type 0x0, not SETTINGS) and the rest is
        // filler, so `process_http2_frames` consumes nothing and `plaintext` grows to
        // exactly the limit. At the limit the guard `plaintext.len() > LIMIT` is FALSE,
        // so the real code keeps reading and surfaces the trailing alert as an error.
        // This pins the STRICT `>`: a `<`, `==`, or `>=` there would instead return Ok
        // early and never read the alert (verified against all three by manual mutation),
        // so this one case kills every comparison mutant cargo-mutants flagged here.
        const CHUNK: usize = 16_000;
        let sizes = [
            CHUNK,
            CHUNK,
            CHUNK,
            CHUNK,
            H2_FRAME_BUFFER_LIMIT - 4 * CHUNK,
        ];
        let mut records = Vec::new();
        for (i, &size) in sizes.iter().enumerate() {
            let mut inner = vec![0_u8; size];
            if i == 0 {
                // 3-byte length = 0x00FF_FFFF, then frame type 0x0 (DATA).
                inner[0..4].copy_from_slice(&[0xff, 0xff, 0xff, 0x00]);
            }
            records.push(
                peer_keys
                    .server_application
                    .encrypt_record(TLS_RECORD_APPLICATION_DATA, &inner)
                    .unwrap(),
            );
        }
        // The trailing outer alert is reached ONLY if the guard did not stop the loop.
        let trailing_alert = tls_record(TLS_CONTENT_ALERT, &[0x02, 0x28]);

        // Feed concurrently: 64 KB can exceed the loopback socket buffer, so a
        // sequential write-then-read would deadlock; the reader drains as we fill.
        let writer = tokio::spawn(async move {
            let mut peer = peer;
            for record in records {
                if peer.write_all(&record).await.is_err() {
                    return;
                }
            }
            let _ = peer.write_all(&trailing_alert).await;
        });

        let err = session
            .await_http2_peer_settings(&mut stream, &mut session_keys)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Alert {
                level: 0x02,
                description: 0x28
            }
        ));
        let _ = writer.await;
    }

    // ---- CompletedSafari27Handshake accessors ----

    #[test]
    fn completed_handshake_exposes_stored_shared_secret() {
        let mut secret = [0_u8; 32];
        for (i, byte) in secret.iter_mut().enumerate() {
            *byte = i as u8; // distinct from both [0; 32] and [1; 32]
        }
        let handshake = sample_handshake(secret);
        assert_eq!(handshake.x25519_shared_secret(), &secret);
    }

    #[test]
    fn completed_handshake_debug_redacts_secret_and_lists_fields() {
        let handshake = sample_handshake([9_u8; 32]);
        let rendered = format!("{handshake:?}");
        assert!(rendered.contains("CompletedSafari27Handshake"));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("negotiated_alpn"));
        assert!(!rendered.contains("9, 9, 9")); // raw secret bytes never printed
    }

    // ---- Issue #54: tls_shared_secret group dispatch + length guards ----

    fn server_hello_with(group: u16, key_share: Vec<u8>) -> ParsedServerHello {
        ParsedServerHello {
            cipher_suite: TlsCipherSuite::Aes128GcmSha256,
            key_share_group: group,
            key_share,
        }
    }

    #[test]
    fn tls_shared_secret_x25519_returns_a_deterministic_32_byte_secret() {
        // Kills the GROUP_X25519 delete-arm, the constant-return mutants
        // (Ok(vec![])/[0]/[1]), and the length-guard `!=`->`==`: a valid 32-byte
        // server share yields a 32-byte secret that depends on the share.
        let session = test_session();
        let server_a = X25519KeyPair::generate();
        let server_b = X25519KeyPair::generate();
        let sa = session
            .tls_shared_secret(&server_hello_with(GROUP_X25519, server_a.public.to_vec()))
            .unwrap();
        assert_eq!(sa.len(), 32, "X25519 shared secret is 32 bytes (not empty)");
        assert_ne!(&sa[..], &[0_u8; 32], "secret is not the all-zero mutant");
        // The same share is deterministic; a different share gives a different secret.
        let sa2 = session
            .tls_shared_secret(&server_hello_with(GROUP_X25519, server_a.public.to_vec()))
            .unwrap();
        assert_eq!(sa, sa2, "deterministic for a fixed server share");
        let sb = session
            .tls_shared_secret(&server_hello_with(GROUP_X25519, server_b.public.to_vec()))
            .unwrap();
        assert_ne!(sa, sb, "the secret binds the server key_share");
    }

    #[test]
    fn tls_shared_secret_rejects_wrong_length_and_unknown_groups() {
        // Kills the length-guard `!=`->`==` for BOTH groups, the `+`->`-`/`*`
        // mutants on `MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN`, and proves the
        // group match is exhaustive (an unknown group is Unsupported, not silently
        // accepted by a deleted arm).
        let session = test_session();
        // X25519 with a 31-byte (wrong) share is rejected.
        assert!(matches!(
            session.tls_shared_secret(&server_hello_with(GROUP_X25519, vec![0u8; 31])),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            })
        ));
        // X25519MLKEM768 requires exactly 1088 + 32 bytes; one short is rejected.
        assert!(matches!(
            session.tls_shared_secret(&server_hello_with(
                GROUP_X25519_MLKEM768,
                vec![0u8; MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN - 1],
            )),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            } | Safari27TlsError::MlKem)
        ));
        // An unknown group is Unsupported.
        assert!(matches!(
            session.tls_shared_secret(&server_hello_with(0x4242, vec![0u8; 32])),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            })
        ));
    }

    // ---- Issue #54: byte-limit constants (kill the `*`->`+`/`/` mutants) ----

    #[test]
    fn handshake_byte_limit_constants_are_exact() {
        // The `* 1024` / `* 1024` factors define memory bounds; a `*`->`+` or `*`->`/`
        // mutation would silently shrink them. Pin the exact values.
        assert_eq!(H2_FRAME_BUFFER_LIMIT, 64 * 1024);
        assert_eq!(MAX_POST_HANDSHAKE_MESSAGE, 65_536);
        assert_eq!(POST_HANDSHAKE_BUFFER_LIMIT, 82_180);
        assert_eq!(MAX_DECOMPRESSED_CERT_CHAIN, 256 * 1024);
        assert_eq!(MAX_ENCRYPTED_HANDSHAKE_MESSAGE, 512 * 1024);
        assert_eq!(MAX_SERVER_FLIGHT_DECRYPTED_BYTES, 576 * 1024);
    }

    // ---- push_u24 ----

    #[test]
    fn push_u24_accepts_max_three_byte_length() {
        // 0x00ff_ffff is the largest value encodable in 24 bits and must be
        // accepted: a `>`->`==` or `>`->`>=` mutation of the bound would reject
        // this boundary value.
        let mut out = Vec::new();
        push_u24(&mut out, 0x00ff_ffff).unwrap();
        assert_eq!(out, vec![0xff, 0xff, 0xff]);
    }

    #[test]
    fn push_u24_rejects_oversized_length() {
        let mut out = Vec::new();
        let err = push_u24(&mut out, 0x0100_0000).unwrap_err();
        assert!(matches!(err, Safari27TlsError::Handshake(_)));
    }

    // ---- HelloRetryRequest retry path (#198) ----

    /// A first ClientHello built by the real Safari 27 builder, so the retry
    /// tests operate on the exact bytes the fingerprint was validated against.
    fn hrr_test_client_hello() -> Vec<u8> {
        build_safari_client_hello(
            "example.com",
            [0x5a; 32],
            [0x6b; 32],
            &[0x7b; 32],
            &[0x7c; 32],
            &[0x8d; MLKEM768_PUBLIC_KEY_LEN],
            GreaseSet::from_seed([1, 2, 3, 4, 5, 6]),
        )
        .expect("the Safari ClientHello fixture must build")
    }

    /// Split a ClientHello record into (bytes-before-extensions, [(type, body)]).
    fn split_client_hello(record: &[u8]) -> (Vec<u8>, Vec<(u16, Vec<u8>)>) {
        let (_, payload) = crate::tls::record::parse_exact(record).unwrap();
        let mut c = TlsCursor::new(payload);
        assert_eq!(c.u8().unwrap(), HANDSHAKE_CLIENT_HELLO);
        let body_len = c.u24().unwrap() as usize;
        let body = c.bytes(body_len).unwrap();
        let mut b = TlsCursor::new(body);
        b.u16().unwrap();
        b.bytes(32).unwrap();
        b.vec_u8().unwrap();
        b.vec_u16().unwrap();
        b.vec_u8().unwrap();
        let prefix = body[..body.len() - b.remaining()].to_vec();
        let mut e = TlsCursor::new(b.vec_u16().unwrap());
        let mut exts = Vec::new();
        while e.remaining() > 0 {
            let t = e.u16().unwrap();
            exts.push((t, e.vec_u16().unwrap().to_vec()));
        }
        (prefix, exts)
    }

    /// Build a HelloRetryRequest record selecting `group`, optionally with a cookie.
    fn hrr_record(group: u16, session_id: &[u8; 32], cookie: Option<&[u8]>) -> Vec<u8> {
        let mut exts = Vec::new();
        push_extension(&mut exts, EXT_SUPPORTED_VERSIONS, &TLS13.to_be_bytes()).unwrap();
        push_extension(&mut exts, EXT_KEY_SHARE, &group.to_be_bytes()).unwrap();
        if let Some(cookie) = cookie {
            let mut body = Vec::new();
            push_vec_u16(&mut body, cookie).unwrap();
            push_extension(&mut exts, EXT_COOKIE, &body).unwrap();
        }
        let mut body = Vec::new();
        body.extend_from_slice(&TLS12.to_be_bytes());
        body.extend_from_slice(hrr_random());
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        body.push(0);
        push_vec_u16(&mut body, &exts).unwrap();
        handshake_record(TLS12.to_be_bytes(), HANDSHAKE_SERVER_HELLO, &body).unwrap()
    }

    #[test]
    fn hello_retry_request_is_distinguished_from_a_real_server_hello() {
        let hrr = hrr_record(GROUP_SECP256R1, &[0x6b; 32], None);
        assert!(is_hello_retry_request(&hrr));

        // A normal ServerHello differs from an HRR only in the random, so the
        // detector must key on exactly that and nothing else.
        let mut normal = hrr.clone();
        let random_offset = 5 + 1 + 3 + 2;
        normal[random_offset] ^= 0x01;
        assert!(!is_hello_retry_request(&normal));
    }

    // THE fingerprint-safety invariant of #198: the second ClientHello must differ
    // from the first ONLY in the fields RFC 8446 4.1.2 permits. Anything else that
    // drifted here would be a passive tell — strictly worse than the active-probe
    // tell the retry path exists to close.
    #[test]
    fn retry_client_hello_differs_from_the_first_only_in_key_share() {
        let first = hrr_test_client_hello();
        let share = generate_retry_key_share(GROUP_SECP256R1).unwrap();
        let body = single_key_share_extension(share.group, &share.public).unwrap();
        let second = rewrite_client_hello_for_retry(&first, Some(&body), None).unwrap();

        let (first_prefix, first_exts) = split_client_hello(&first);
        let (second_prefix, second_exts) = split_client_hello(&second);

        // legacy_version, random, session_id, cipher_suites, compression: verbatim.
        assert_eq!(first_prefix, second_prefix);
        // Same extensions, same order, same count — only key_share's body moved.
        assert_eq!(
            first_exts.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            second_exts.iter().map(|(t, _)| *t).collect::<Vec<_>>()
        );
        for ((ty, before), (_, after)) in first_exts.iter().zip(&second_exts) {
            if *ty == EXT_KEY_SHARE {
                assert_ne!(
                    before, after,
                    "the key_share must be the field that changed"
                );
            } else {
                assert_eq!(before, after, "extension {ty:#06x} must survive verbatim");
            }
        }
    }

    #[test]
    fn retry_client_hello_carries_exactly_one_key_share_for_the_selected_group() {
        for (group, point_len) in [
            (GROUP_SECP256R1, 65_usize),
            (GROUP_SECP384R1, 97),
            (GROUP_SECP521R1, 133),
        ] {
            let first = hrr_test_client_hello();
            let share = generate_retry_key_share(group).unwrap();
            assert_eq!(share.public.len(), point_len, "uncompressed point size");
            let body = single_key_share_extension(share.group, &share.public).unwrap();
            let second = rewrite_client_hello_for_retry(&first, Some(&body), None).unwrap();

            let (_, exts) = split_client_hello(&second);
            let key_share = exts
                .iter()
                .find(|(t, _)| *t == EXT_KEY_SHARE)
                .map(|(_, b)| b.clone())
                .expect("retry ClientHello must carry a key_share");
            let mut c = TlsCursor::new(&key_share);
            let shares = c.vec_u16().unwrap();
            assert_eq!(c.remaining(), 0);
            let mut s = TlsCursor::new(shares);
            assert_eq!(s.u16().unwrap(), group);
            assert_eq!(s.vec_u16().unwrap(), share.public.as_slice());
            assert_eq!(s.remaining(), 0, "exactly one KeyShareEntry, per RFC 8446");
        }
    }

    #[test]
    fn retry_client_hello_echoes_the_cookie_after_supported_versions() {
        let first = hrr_test_client_hello();
        let cookie = b"opaque-hrr-cookie".to_vec();
        let share = generate_retry_key_share(GROUP_SECP384R1).unwrap();
        let body = single_key_share_extension(share.group, &share.public).unwrap();
        // BoringSSL's order, the same for a retry with and without a new group.
        for key_share in [Some(body.as_slice()), None] {
            let second = rewrite_client_hello_for_retry(&first, key_share, Some(&cookie)).unwrap();
            let (_, exts) = split_client_hello(&second);
            let order: Vec<u16> = exts.iter().map(|(ty, _)| *ty).collect();
            let tail = [
                EXT_KEY_SHARE,
                EXT_PSK_KEY_EXCHANGE_MODES,
                EXT_SUPPORTED_VERSIONS,
                EXT_COOKIE,
                EXT_COMPRESS_CERTIFICATE,
            ];
            assert!(order.windows(tail.len()).any(|w| w == tail), "{order:04x?}");
            let cookie_body = &exts.iter().find(|(ty, _)| *ty == EXT_COOKIE).unwrap().1;
            let mut c = TlsCursor::new(cookie_body);
            assert_eq!(c.vec_u16().unwrap(), cookie.as_slice());
            assert_eq!(c.remaining(), 0);
        }

        // With no cookie offered, none is invented.
        let plain = rewrite_client_hello_for_retry(&first, Some(&body), None).unwrap();
        let (_, plain_exts) = split_client_hello(&plain);
        assert!(plain_exts.iter().all(|(t, _)| *t != EXT_COOKIE));
    }

    /// Drive the retry against a peer that sends an HRR selecting `group` and then
    /// goes away, returning (the session afterwards, everything the client wrote).
    ///
    /// The HRR is built from the session's OWN `sent_session_id`: the parser
    /// enforces the RFC 8446 echo, so a mismatched id would be rejected before
    /// anything reached the wire and every downstream assertion would pass
    /// vacuously.
    async fn run_retry_and_capture_wire(group: u16) -> (Safari27TlsSession, Vec<u8>) {
        use tokio::io::AsyncReadExt as _;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_key = X25519KeyPair::generate();
        let mut session = Safari27TlsCamouflage
            .start(
                "example.com".to_owned(),
                b"0123456789abcdef0123456789abcdef",
                &server_key.public,
            )
            .unwrap();

        let hrr = hrr_record(group, &session.sent_session_id, None);
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let mut transcript = HandshakeTranscript::new();
            transcript
                .push_handshake_record(&session.client_hello)
                .unwrap();
            // The peer hangs up instead of answering, so this errors — the point
            // is what the client WROTE before that.
            let _ = session
                .retry_after_hello_retry_request(&mut stream, &mut transcript, &hrr)
                .await;
            session
        });

        let (mut peer, _) = listener.accept().await.unwrap();
        let mut wire = Vec::new();
        // Read until the client blocks waiting for a ServerHello, then close.
        let mut buf = [0_u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(300), peer.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => wire.extend_from_slice(&buf[..n]),
                Ok(Err(_)) => break,
            }
        }
        drop(peer);
        (client.await.unwrap(), wire)
    }

    /// Split a byte stream into whole TLS records as (content_type, full_record).
    fn split_records(mut wire: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        const HEADER: usize = 5;
        while wire.len() >= HEADER {
            let len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
            let total = HEADER + len;
            if wire.len() < total {
                break;
            }
            out.push((wire[0], wire[..total].to_vec()));
            wire = &wire[total..];
        }
        out
    }

    // The retry must put EXACTLY ONE middlebox-compat ChangeCipherSpec on the wire
    // (RFC 8446 D.4), immediately before ClientHello2 — the client's second flight.
    // `write_client_finished` sends the same CCS on the non-HRR path, so without
    // the `sent_compat_ccs` gate an HRR handshake emitted two, a wire shape no real
    // client produces and a distinguisher in its own right.
    #[tokio::test]
    async fn hello_retry_emits_exactly_one_change_cipher_spec_before_client_hello2() {
        let (session, wire) = run_retry_and_capture_wire(GROUP_SECP256R1).await;
        let records = split_records(&wire);
        assert!(
            !records.is_empty(),
            "the retry must have written something to the wire"
        );

        let ccs_count = records
            .iter()
            .filter(|(ty, _)| *ty == TLS_RECORD_CHANGE_CIPHER_SPEC)
            .count();
        assert_eq!(
            ccs_count, 1,
            "exactly one middlebox-compat CCS, got {ccs_count}"
        );
        assert_eq!(
            records[0].0, TLS_RECORD_CHANGE_CIPHER_SPEC,
            "the CCS must come first, immediately before ClientHello2"
        );
        assert_eq!(
            records[1].0, TLS_RECORD_HANDSHAKE,
            "ClientHello2 must follow the CCS"
        );
        assert!(
            session.sent_compat_ccs,
            "the flag that suppresses the second CCS in write_client_finished must be set"
        );
    }

    // The other half of the invariant: once the retry has sent the CCS, the emitter
    // that `write_client_finished` uses must be a no-op. Tested on the shared
    // `send_compat_ccs_once` rather than through `write_client_finished` (which
    // needs a full key schedule), which is precisely why the emission was collapsed
    // into one function — the "exactly once" rule is now checkable in isolation.
    #[tokio::test]
    async fn compat_ccs_is_emitted_at_most_once_per_connection() {
        use tokio::io::AsyncReadExt as _;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut session = Safari27TlsCamouflage
            .start(
                "example.com".to_owned(),
                b"0123456789abcdef0123456789abcdef",
                &X25519KeyPair::generate().public,
            )
            .unwrap();

        let writer = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            session.send_compat_ccs_once(&mut stream).await.unwrap();
            // Every later call — including the one inside write_client_finished on
            // a post-HRR handshake — must put nothing further on the wire.
            for _ in 0..3 {
                session.send_compat_ccs_once(&mut stream).await.unwrap();
            }
            stream.shutdown().await.unwrap();
            session
        });

        let (mut peer, _) = listener.accept().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        let session = writer.await.unwrap();

        assert_eq!(
            wire,
            change_cipher_spec(),
            "four calls must yield exactly one CCS record and nothing else"
        );
        assert!(session.sent_compat_ccs);
    }

    #[test]
    fn hello_retry_request_parses_group_and_cookie() {
        let session_id = [0x6b; 32];
        let hrr = hrr_record(GROUP_SECP521R1, &session_id, Some(b"c00kie"));
        let parsed = parse_hello_retry_request(&hrr, &session_id).unwrap();
        assert_eq!(parsed.selected_group, Some(GROUP_SECP521R1));
        assert_eq!(parsed.cookie.as_deref(), Some(b"c00kie".as_slice()));

        // A mismatched session_id echo is fatal, exactly as for a real ServerHello.
        assert!(parse_hello_retry_request(&hrr, &[0x00; 32]).is_err());
    }

    #[test]
    fn hello_retry_request_requires_exact_record_message_and_extension_framing() {
        let session_id = [0x6b; 32];
        let valid = hrr_record(GROUP_SECP256R1, &session_id, Some(b"cookie"));
        assert!(parse_hello_retry_request(&valid, &session_id).is_ok());
        for included_lengths in 0..3 {
            let mut trailing = valid.clone();
            trailing.push(0xff);
            if included_lengths >= 1 {
                let record_len = u16::from_be_bytes([trailing[3], trailing[4]]) + 1;
                trailing[3..5].copy_from_slice(&record_len.to_be_bytes());
            }
            if included_lengths >= 2 {
                let body_len = u32::from_be_bytes([0, trailing[6], trailing[7], trailing[8]]) + 1;
                trailing[6..9].copy_from_slice(&body_len.to_be_bytes()[1..]);
            }
            let error = parse_hello_retry_request(&trailing, &session_id)
                .err()
                .unwrap();
            assert_eq!(fatal_alert_description(&error), Some(50));
        }
    }

    /// Answers the ClientHello with `reply` and returns the client's error and all
    /// that it wrote in response.
    async fn rejected_handshake(
        session: Safari27TlsSession,
        reply: &[u8],
    ) -> (Safari27TlsError, Vec<u8>) {
        use tokio::io::AsyncReadExt as _;

        let (mut stream, mut peer) = loopback().await;
        let client = async move { session.complete(&mut stream).await.err().unwrap() };
        let exchange = async {
            let client_hello = TlsRecordReader::new(&mut peer).read_record().await;
            assert_eq!(client_hello.unwrap()[0], TLS_RECORD_HANDSHAKE);
            peer.write_all(reply).await.unwrap();
            let mut wire = Vec::new();
            peer.read_to_end(&mut wire).await.unwrap();
            wire
        };
        timeout(Duration::from_secs(2), async {
            tokio::join!(client, exchange)
        })
        .await
        .expect("a protocol rejection must produce an alert promptly")
    }

    #[tokio::test]
    async fn server_hello_and_retry_send_protocol_specific_plaintext_alerts() {
        // The first message that selects TLS 1.3 queues the ChangeCipherSpec, so an
        // alert about that same message already follows one.
        for (retry, extra_extension, description) in [
            (false, EXT_KEY_SHARE, 47),
            (false, 0xbeef, 110),
            (true, EXT_KEY_SHARE, 47),
            (true, EXT_ALPN, 110),
            (true, 0xbeef, 110),
        ] {
            let session = test_session();
            let mut extensions = if retry {
                let mut extensions = Vec::new();
                push_extension(
                    &mut extensions,
                    EXT_SUPPORTED_VERSIONS,
                    &TLS13.to_be_bytes(),
                )
                .unwrap();
                push_extension(
                    &mut extensions,
                    EXT_KEY_SHARE,
                    &GROUP_SECP256R1.to_be_bytes(),
                )
                .unwrap();
                extensions
            } else {
                valid_sh_extensions()
            };
            let data = if extra_extension == EXT_ALPN {
                vec![0, 3, 2, b'h', b'2']
            } else {
                Vec::new()
            };
            push_extension(&mut extensions, extra_extension, &data).unwrap();
            let mut random = [0x11; 32];
            if retry {
                random.copy_from_slice(hrr_random());
            }
            let mut record = build_safari_server_hello(
                HANDSHAKE_SERVER_HELLO,
                TLS12,
                &random,
                32,
                TLS_AES_128_GCM_SHA256,
                0,
                &extensions,
            );
            let session_id = parse_server_hello(&record).unwrap().session_id_range;
            record[session_id].copy_from_slice(&session.sent_session_id);
            let (error, wire) = rejected_handshake(session, &record).await;
            assert_eq!(fatal_alert_description(&error), Some(description));
            let alert = tls_record(TLS_CONTENT_ALERT, &[2, description]);
            assert_eq!(wire, [change_cipher_spec(), alert].concat());
        }
    }

    #[tokio::test]
    async fn header_fields_that_tls13_fixes_are_decode_errors() {
        // legacy_version, the echoed session ID and the compression method.
        for retry in [false, true] {
            for offset in [10, 44, 78] {
                let session = test_session();
                let mut record = if retry {
                    hrr_record(GROUP_SECP256R1, &session.sent_session_id, None)
                } else {
                    let mut record = valid_safari_server_hello();
                    let session_id = parse_server_hello(&record).unwrap().session_id_range;
                    record[session_id].copy_from_slice(&session.sent_session_id);
                    record
                };
                record[offset] ^= 7;
                let (_, wire) = rejected_handshake(session, &record).await;
                let alert = tls_record(TLS_CONTENT_ALERT, &[2, 50]);
                assert_eq!(wire, [change_cipher_spec(), alert].concat());
            }
        }
    }

    #[tokio::test]
    async fn alert_after_a_retry_does_not_repeat_the_compat_ccs() {
        for description in [10, 22, 47] {
            let session = test_session();
            let hrr = hrr_record(GROUP_SECP256R1, &session.sent_session_id, None);
            let second = match description {
                10 => hrr.clone(),
                22 => vec![TLS_RECORD_HANDSHAKE, 3, 3, 0xff, 0xff],
                _ => {
                    let without_supported_versions = &valid_sh_extensions()[6..];
                    let mut record = build_safari_server_hello(
                        HANDSHAKE_SERVER_HELLO,
                        TLS12,
                        &[0x11; 32],
                        32,
                        TLS_AES_128_GCM_SHA256,
                        0,
                        without_supported_versions,
                    );
                    let session_id = parse_server_hello(&record).unwrap().session_id_range;
                    record[session_id].copy_from_slice(&session.sent_session_id);
                    record
                }
            };
            let (_, wire) = rejected_handshake(session, &[hrr, second].concat()).await;
            let records = split_records(&wire);
            assert_eq!(records.len(), 3);
            assert_eq!(records[0].1, change_cipher_spec());
            assert_eq!(records[1].0, TLS_RECORD_HANDSHAKE);
            assert_eq!(
                records[2].1,
                tls_record(TLS_CONTENT_ALERT, &[2, description])
            );
        }
    }

    // The cookie is echoed verbatim into ClientHello2, so a lax parse here would
    // let the server place a malformed extension on the wire under our
    // fingerprint. RFC 8446 §4.2.2: `opaque cookie<1..2^16-1>`.
    #[test]
    fn hello_retry_request_rejects_a_malformed_cookie() {
        let session_id = [0x6b; 32];
        let with_cookie_body = |body: &[u8]| {
            let mut exts = Vec::new();
            push_extension(&mut exts, EXT_SUPPORTED_VERSIONS, &TLS13.to_be_bytes()).unwrap();
            push_extension(&mut exts, EXT_KEY_SHARE, &GROUP_SECP256R1.to_be_bytes()).unwrap();
            push_extension(&mut exts, EXT_COOKIE, body).unwrap();
            let mut hs = Vec::new();
            hs.extend_from_slice(&TLS12.to_be_bytes());
            hs.extend_from_slice(hrr_random());
            hs.push(session_id.len() as u8);
            hs.extend_from_slice(&session_id);
            hs.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
            hs.push(0);
            push_vec_u16(&mut hs, &exts).unwrap();
            handshake_record(TLS12.to_be_bytes(), HANDSHAKE_SERVER_HELLO, &hs).unwrap()
        };

        // Zero-length cookie: violates the <1..> lower bound.
        let mut empty = Vec::new();
        push_vec_u16(&mut empty, b"").unwrap();
        assert!(parse_hello_retry_request(&with_cookie_body(&empty), &session_id).is_err());

        // Trailing bytes after the length-prefixed body.
        let mut trailing = Vec::new();
        push_vec_u16(&mut trailing, b"c00kie").unwrap();
        trailing.push(0xff);
        assert!(parse_hello_retry_request(&with_cookie_body(&trailing), &session_id).is_err());

        // A well-formed cookie still parses, so the above are about malformation.
        let mut good = Vec::new();
        push_vec_u16(&mut good, b"c00kie").unwrap();
        assert_eq!(
            parse_hello_retry_request(&with_cookie_body(&good), &session_id)
                .unwrap()
                .cookie
                .as_deref(),
            Some(b"c00kie".as_slice())
        );
    }

    // RFC 8446 §4.2 bans a repeated extension type. The check must cover EVERY
    // type, not only the two this parser reads: an earlier revision special-cased
    // key_share/cookie while its own comment claimed the general rule, so a second
    // supported_versions still sailed through.
    #[test]
    fn hello_retry_request_rejects_any_repeated_extension() {
        let session_id = [0x6b; 32];

        // Hand-build an HRR whose extension block repeats a type. `hrr_record`
        // cannot express this, so assemble the block directly.
        let malformed = |repeat: u16, payload: &[u8]| {
            let mut exts = Vec::new();
            push_extension(&mut exts, EXT_SUPPORTED_VERSIONS, &TLS13.to_be_bytes()).unwrap();
            push_extension(&mut exts, EXT_KEY_SHARE, &GROUP_SECP256R1.to_be_bytes()).unwrap();
            push_extension(&mut exts, repeat, payload).unwrap();
            let mut body = Vec::new();
            body.extend_from_slice(&TLS12.to_be_bytes());
            body.extend_from_slice(hrr_random());
            body.push(session_id.len() as u8);
            body.extend_from_slice(&session_id);
            body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
            body.push(0);
            push_vec_u16(&mut body, &exts).unwrap();
            handshake_record(TLS12.to_be_bytes(), HANDSHAKE_SERVER_HELLO, &body).unwrap()
        };

        for (label, repeat, payload) in [
            (
                "supported_versions",
                EXT_SUPPORTED_VERSIONS,
                TLS13.to_be_bytes().to_vec(),
            ),
            (
                "key_share",
                EXT_KEY_SHARE,
                GROUP_SECP384R1.to_be_bytes().to_vec(),
            ),
        ] {
            let record = malformed(repeat, &payload);
            assert!(
                parse_hello_retry_request(&record, &session_id).is_err(),
                "a repeated {label} extension must be rejected"
            );
        }

        // The same block without the repeat is accepted, so the assertions above
        // are about the duplicate and not about some unrelated malformation.
        let mut exts = Vec::new();
        push_extension(&mut exts, EXT_SUPPORTED_VERSIONS, &TLS13.to_be_bytes()).unwrap();
        push_extension(&mut exts, EXT_KEY_SHARE, &GROUP_SECP256R1.to_be_bytes()).unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&TLS12.to_be_bytes());
        body.extend_from_slice(hrr_random());
        body.push(session_id.len() as u8);
        body.extend_from_slice(&session_id);
        body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        body.push(0);
        push_vec_u16(&mut body, &exts).unwrap();
        let clean = handshake_record(TLS12.to_be_bytes(), HANDSHAKE_SERVER_HELLO, &body).unwrap();
        assert_eq!(
            parse_hello_retry_request(&clean, &session_id)
                .unwrap()
                .selected_group,
            Some(GROUP_SECP256R1)
        );
    }

    #[test]
    fn retry_rejects_groups_that_were_never_offered_or_already_shared() {
        // Already shared as key_shares => retrying is a protocol violation. These
        // are rejected in `retry_after_hello_retry_request` before key generation;
        // here we pin that the generator itself also refuses them, so neither layer
        // can silently start supporting an infinite retry loop.
        for group in [GROUP_X25519, GROUP_X25519_MLKEM768] {
            assert!(matches!(
                generate_retry_key_share(group),
                Err(Safari27TlsError::Protocol {
                    description: 47,
                    ..
                })
            ));
        }
        // Never advertised at all.
        assert!(matches!(
            generate_retry_key_share(0x1234),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            })
        ));
    }

    // RFC 8446 4.4.1: ClientHello1 is replaced in the transcript by a synthetic
    // `message_hash` message. A mistake here does not fail loudly — it surfaces as
    // a Finished MAC mismatch at the very end of the handshake — so pin the bytes.
    #[test]
    fn transcript_collapses_client_hello1_into_message_hash() {
        let first = hrr_test_client_hello();
        let mut transcript = HandshakeTranscript::new();
        transcript.push_handshake_record(&first).unwrap();
        let hashed_input = transcript.bytes().to_vec();

        let suite = TlsCipherSuite::Aes256GcmSha384;
        transcript.collapse_for_hello_retry(suite).unwrap();

        let digest = suite.digest(&hashed_input);
        let mut expected = vec![HANDSHAKE_MESSAGE_HASH, 0x00, 0x00, digest.len() as u8];
        expected.extend_from_slice(&digest);
        assert_eq!(transcript.bytes(), expected.as_slice());
        assert_eq!(digest.len(), suite.hash_len());
    }

    // ---- hrr_random ----

    #[test]
    fn hrr_random_returns_known_sentinel() {
        // Pins the full 32-byte HelloRetryRequest sentinel; the empty / [0] / [1]
        // return mutants and any interior-byte mutation all fail this comparison.
        assert_eq!(
            hrr_random(),
            &[
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
                0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                0xc8, 0xa8, 0x33, 0x9c,
            ]
        );
    }

    // ---- TlsCipherSuite ----

    #[test]
    fn cipher_suite_from_u16_maps_each_registered_suite() {
        assert!(matches!(
            TlsCipherSuite::from_u16(TLS_AES_128_GCM_SHA256).unwrap(),
            TlsCipherSuite::Aes128GcmSha256
        ));
        assert!(matches!(
            TlsCipherSuite::from_u16(TLS_AES_256_GCM_SHA384).unwrap(),
            TlsCipherSuite::Aes256GcmSha384
        ));
        assert!(matches!(
            TlsCipherSuite::from_u16(TLS_CHACHA20_POLY1305_SHA256).unwrap(),
            TlsCipherSuite::Chacha20Poly1305Sha256
        ));
        assert!(TlsCipherSuite::from_u16(0x0000).is_err());
    }

    #[test]
    fn cipher_suite_hash_and_key_lengths_are_exact() {
        assert_eq!(TlsCipherSuite::Aes128GcmSha256.hash_len(), 32);
        assert_eq!(TlsCipherSuite::Aes256GcmSha384.hash_len(), 48);
        assert_eq!(TlsCipherSuite::Chacha20Poly1305Sha256.hash_len(), 32);
        assert_eq!(TlsCipherSuite::Aes128GcmSha256.key_len(), 16);
        assert_eq!(TlsCipherSuite::Aes256GcmSha384.key_len(), 32);
        assert_eq!(TlsCipherSuite::Chacha20Poly1305Sha256.key_len(), 32);
    }

    #[test]
    fn cipher_suite_digest_uses_the_suite_hash() {
        // Known SHA-256("") / SHA-384("") prefixes: the vec![] / vec![0] / vec![1]
        // mutants fail on both length and leading byte.
        let sha256 = TlsCipherSuite::Aes128GcmSha256.digest(b"");
        assert_eq!(sha256.len(), 32);
        assert_eq!(sha256[0], 0xe3);
        let sha384 = TlsCipherSuite::Aes256GcmSha384.digest(b"");
        assert_eq!(sha384.len(), 48);
        assert_eq!(sha384[0], 0x38);
    }

    #[test]
    fn hmac_matches_rfc4231() {
        // RFC 4231 §4.2 and §4.7: https://www.rfc-editor.org/rfc/rfc4231.html
        for suite in [
            TlsCipherSuite::Aes128GcmSha256,
            TlsCipherSuite::Chacha20Poly1305Sha256,
        ] {
            assert_eq!(
                hex::encode(suite.hmac(&[0x0b; 20], b"Hi There").unwrap()),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
            );
            assert_eq!(
                hex::encode(
                    suite
                        .hmac(
                            &[0xaa; 131],
                            b"Test Using Larger Than Block-Size Key - Hash Key First"
                        )
                        .unwrap()
                ),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
            );
        }
        assert_eq!(
            hex::encode(
                TlsCipherSuite::Aes256GcmSha384
                    .hmac(&[0x0b; 20], b"Hi There")
                    .unwrap()
            ),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
             faea9ea9076ede7f4af152e8b2fa9cb6"
        );
    }

    #[test]
    fn hkdf_extract_matches_rfc5869() {
        // RFC 5869 Appendix A.1 to A.3: https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A
        let cases = [
            (
                (0..13).collect::<Vec<u8>>(),
                vec![0x0b; 22],
                "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            ),
            (
                (0x60..=0xaf).collect(),
                (0..=0x4f).collect(),
                "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
            ),
            (
                vec![],
                vec![0x0b; 22],
                "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
            ),
        ];
        for suite in [
            TlsCipherSuite::Aes128GcmSha256,
            TlsCipherSuite::Chacha20Poly1305Sha256,
        ] {
            for (salt, ikm, expected) in &cases {
                assert_eq!(&hex::encode(suite.hkdf_extract(salt, ikm)), expected);
            }
        }
    }

    #[test]
    fn derive_secret_matches_rfc8448() {
        // RFC 8448 §3: the early secret and the "derived" secret after it.
        let suite = TlsCipherSuite::Aes128GcmSha256;
        let early = suite.hkdf_extract(&[0; 32], &[0; 32]);
        assert_eq!(
            hex::encode(&early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        assert_eq!(
            hex::encode(suite.derive_secret(&early, "derived", &[]).unwrap()),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );
    }

    #[test]
    fn cipher_suite_hmac_is_keyed_hash_of_expected_length() {
        let mac = TlsCipherSuite::Aes128GcmSha256
            .hmac(b"key", b"data")
            .unwrap();
        assert_eq!(mac.len(), 32); // kills Ok(vec![]) / Ok(vec![0]) / Ok(vec![1])
                                   // The MAC actually depends on the key, not a constant.
        let other = TlsCipherSuite::Aes128GcmSha256
            .hmac(b"other-key", b"data")
            .unwrap();
        assert_ne!(mac, other);
        let mac384 = TlsCipherSuite::Aes256GcmSha384
            .hmac(b"key", b"data")
            .unwrap();
        assert_eq!(mac384.len(), 48);
    }

    // ---- parse_safari_server_hello ----

    // Extensions a valid Safari ServerHello must carry: supported_versions=TLS1.3
    // plus a key_share group/key. Returned separately so negative tests can drop
    // or corrupt one arm without rebuilding the rest.
    fn valid_sh_extensions() -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        ext.extend_from_slice(&2_u16.to_be_bytes());
        ext.extend_from_slice(&TLS13.to_be_bytes());

        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x001d_u16.to_be_bytes()); // x25519 group id
        key_share.extend_from_slice(&32_u16.to_be_bytes());
        key_share.extend_from_slice(&[0x42; 32]);
        ext.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        ext.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&key_share);
        ext
    }

    fn build_safari_server_hello(
        handshake_type: u8,
        legacy_version: u16,
        random: &[u8; 32],
        session_id_len: usize,
        cipher: u16,
        compression: u8,
        extensions: &[u8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&legacy_version.to_be_bytes());
        body.extend_from_slice(random);
        body.push(session_id_len as u8);
        body.extend(std::iter::repeat_n(0x55, session_id_len));
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(compression);
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);

        let mut handshake = vec![handshake_type];
        push_u24(&mut handshake, body.len()).unwrap();
        handshake.extend_from_slice(&body);

        let mut record = vec![TLS_RECORD_HANDSHAKE, 0x03, 0x03];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn valid_safari_server_hello() -> Vec<u8> {
        build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &valid_sh_extensions(),
        )
    }

    #[test]
    fn server_hello_rejects_duplicate_unsolicited_and_trailing_extensions() {
        let valid = valid_sh_extensions();
        let mut cases = Vec::new();
        for duplicate in [&valid[..6], &valid[6..]] {
            cases.push([valid.as_slice(), duplicate].concat());
        }
        for kind in [EXT_ALPN, 0xbeef] {
            let mut extensions = valid.clone();
            push_extension(&mut extensions, kind, &[]).unwrap();
            cases.push(extensions);
        }
        let mut trailing_share = valid.clone();
        trailing_share[8..10].copy_from_slice(&37_u16.to_be_bytes());
        trailing_share.push(0);
        cases.push(trailing_share);
        for extensions in cases {
            let record = build_safari_server_hello(
                HANDSHAKE_SERVER_HELLO,
                TLS12,
                &[0x11; 32],
                32,
                TLS_AES_128_GCM_SHA256,
                0,
                &extensions,
            );
            assert!(parse_safari_server_hello(&record, &[0x55; 32]).is_err());
        }
        let mut trailing_body = valid_safari_server_hello();
        trailing_body.push(0);
        let length = trailing_body.len();
        trailing_body[3..5].copy_from_slice(&((length - 5) as u16).to_be_bytes());
        trailing_body[6..9].copy_from_slice(&[0, 0, (length - 9) as u8]);
        assert!(parse_safari_server_hello(&trailing_body, &[0x55; 32]).is_err());
    }

    #[test]
    fn parse_safari_server_hello_accepts_a_valid_record() {
        // A fully valid record must parse. This single happy-path assertion kills a
        // large family of mutants that flip an acceptance check into a rejection:
        // the `!=`->`==` guards on handshake_type / legacy_version / session_id /
        // compression, the `==`->`!=` HRR-random check, the deletion of either the
        // supported_versions or key_share match arm, and the `>` mutations of the
        // `e.remaining() > 0` extension-loop guard (all of which would make this
        // valid record error out).
        let parsed = parse_safari_server_hello(&valid_safari_server_hello(), &[0x55; 32]).unwrap();
        assert!(matches!(
            parsed.cipher_suite,
            TlsCipherSuite::Aes128GcmSha256
        ));
        assert_eq!(parsed.key_share_group, 0x001d);
        assert_eq!(parsed.key_share, vec![0x42; 32]);
    }

    #[test]
    fn parse_safari_server_hello_rejects_wrong_handshake_type() {
        let record = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO + 1,
            TLS12,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &valid_sh_extensions(),
        );
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x55; 32]),
            Err(Safari27TlsError::ServerHello(
                ServerHelloError::NotServerHello
            ))
        ));
    }

    #[test]
    fn parse_safari_server_hello_rejects_non_tls12_legacy_version() {
        let record = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS13,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &valid_sh_extensions(),
        );
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x55; 32]),
            Err(Safari27TlsError::Protocol {
                description: 50,
                ..
            })
        ));
    }

    #[test]
    fn parse_safari_server_hello_rejects_hello_retry_request() {
        // random == hrr_random() must be rejected as HRR; kills the `==`->`!=`
        // mutation of that comparison.
        //
        // NOTE (#198): this is now a defense-in-depth invariant, not the client's
        // outward behavior. `complete()` intercepts a HelloRetryRequest before this
        // parser sees it and answers with a second ClientHello, and it refuses a
        // SECOND retry, so by construction no HRR ever reaches here. Keeping the
        // guard means a future refactor that lost the interception fails loudly
        // instead of feeding an HRR into the ServerHello path as if it were real.
        let mut hrr = [0_u8; 32];
        hrr.copy_from_slice(hrr_random());
        let record = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &hrr,
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &valid_sh_extensions(),
        );
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x55; 32]),
            Err(Safari27TlsError::Unsupported("HelloRetryRequest"))
        ));
    }

    #[test]
    fn parse_safari_server_hello_rejects_short_session_id() {
        let record = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x11; 32],
            31,
            TLS_AES_128_GCM_SHA256,
            0,
            &valid_sh_extensions(),
        );
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x55; 32]),
            Err(Safari27TlsError::Protocol {
                description: 50,
                ..
            })
        ));
    }

    #[test]
    fn parse_safari_server_hello_rejects_mismatched_session_id_echo() {
        // A well-formed 32-byte session_id that differs from the one the client
        // sent must be rejected: RFC 8446 §4.1.3 requires an exact echo, and the
        // client we imitate aborts on mismatch. The record is otherwise valid —
        // only the echoed value differs — so this isolates the equality check from
        // the length/shape guards. `valid_safari_server_hello` fills the session_id
        // with 0x55, so a `0x11` expectation is a clean mismatch.
        let record = valid_safari_server_hello();
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x11; 32]),
            Err(Safari27TlsError::Protocol { description: 50, message: ref m })
                if m.contains("did not echo the ClientHello legacy_session_id")
        ));
        // The exact echo is accepted, pinning the `!=`->`==` mutant on the guard.
        assert!(parse_safari_server_hello(&record, &[0x55; 32]).is_ok());
    }

    #[test]
    fn parse_safari_server_hello_rejects_nonzero_compression() {
        let record = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            1,
            &valid_sh_extensions(),
        );
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x55; 32]),
            Err(Safari27TlsError::Protocol {
                description: 50,
                ..
            })
        ));
    }

    #[test]
    fn parse_safari_server_hello_rejects_supported_versions_not_tls13() {
        // supported_versions present and 2 bytes long, but announcing TLS 1.2.
        // The present extension must select TLS 1.3; selecting another version
        // is a parameter violation rather than a missing message.
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        ext.extend_from_slice(&2_u16.to_be_bytes());
        ext.extend_from_slice(&TLS12.to_be_bytes());
        // include a key_share so only the version selection is at fault
        let mut key_share = Vec::new();
        key_share.extend_from_slice(&0x001d_u16.to_be_bytes());
        key_share.extend_from_slice(&32_u16.to_be_bytes());
        key_share.extend_from_slice(&[0x42; 32]);
        ext.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        ext.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
        ext.extend_from_slice(&key_share);

        let record = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &ext,
        );
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x55; 32]),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            })
        ));
    }

    #[test]
    fn parse_safari_server_hello_rejects_tls13_without_key_share() {
        // supported_versions selects TLS 1.3, but the ServerHello carries no
        // key_share extension. A real TLS 1.3 ServerHello always echoes a
        // key_share, so this must be rejected rather than proceeding with an
        // absent group. Sibling reject branches (HRR, short session_id, non-zero
        // compression, non-TLS1.3) are pinned above; this one had no test.
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        ext.extend_from_slice(&2_u16.to_be_bytes());
        ext.extend_from_slice(&TLS13.to_be_bytes());
        let record = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &ext,
        );
        assert!(matches!(
            parse_safari_server_hello(&record, &[0x55; 32]),
            Err(Safari27TlsError::Protocol { description: 109, message: ref m }) if m.contains("missing key_share")
        ));
    }

    // ---- Tls13Keys::negotiated_h2 ----

    #[test]
    fn tls13_keys_negotiated_h2_reflects_alpn() {
        let mut keys = app_keys();
        assert!(!keys.negotiated_h2()); // no ALPN negotiated yet
        keys.negotiated_alpn = Some(b"h2".to_vec());
        assert!(keys.negotiated_h2()); // kills the `-> false` mutant
        keys.negotiated_alpn = Some(b"http/1.1".to_vec());
        assert!(!keys.negotiated_h2());
    }

    // ---- finished_verify_data ----

    #[test]
    fn finished_verify_data_is_a_nonempty_keyed_hash() {
        let out = finished_verify_data(TlsCipherSuite::Aes128GcmSha256, &[3_u8; 32], b"transcript")
            .unwrap();
        assert_eq!(out.len(), 32); // kills Ok(vec![]) / Ok(vec![0]) / Ok(vec![1])
        assert_ne!(out, vec![0_u8; out.len()]);
        // Depends on the traffic secret.
        let other =
            finished_verify_data(TlsCipherSuite::Aes128GcmSha256, &[4_u8; 32], b"transcript")
                .unwrap();
        assert_ne!(out, other);
    }

    // ---- RecordCipher ----

    #[test]
    fn record_cipher_keeps_key_and_iv_in_zeroizing_storage() {
        fn requires_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

        let cipher = RecordCipher::new(TlsCipherSuite::Aes128GcmSha256, &[5_u8; 32]).unwrap();
        requires_zeroize_on_drop(&cipher.key);
        requires_zeroize_on_drop(&cipher.iv);
    }

    #[test]
    fn record_cipher_nonce_xors_sequence_into_iv() {
        let mut cipher = RecordCipher::zero(TlsCipherSuite::Aes128GcmSha256);
        *cipher.iv = [0xff; TLS13_IV_LEN];
        cipher.seq = 0x01;
        let nonce = cipher.nonce();
        // The high 4 bytes are never XORed; replacing the whole nonce with
        // [0; _] or [1; _] would change them.
        assert_eq!(&nonce[..4], &[0xff; 4]);
        // 0xff ^ 0x01 = 0xfe in the last byte distinguishes `^=` from `|=` (0xff).
        assert_eq!(nonce[TLS13_IV_LEN - 1], 0xfe);
        // With seq == 0 the iv must be returned unchanged: `&=` would zero the low
        // 8 bytes (0xff & 0 == 0), so this pins `^=` against `&=`.
        cipher.seq = 0;
        assert_eq!(cipher.nonce(), [0xff; TLS13_IV_LEN]);
    }

    #[test]
    fn record_cipher_round_trips_through_encrypt_decrypt() {
        let mut enc = RecordCipher::new(TlsCipherSuite::Aes128GcmSha256, &[5_u8; 32]).unwrap();
        let mut dec = RecordCipher::new(TlsCipherSuite::Aes128GcmSha256, &[5_u8; 32]).unwrap();

        let r1 = enc
            .encrypt_record(TLS_RECORD_HANDSHAKE, b"hello world")
            .unwrap();
        // An empty inner payload yields payload_len == AEAD_TAG_LEN + 1: this exact
        // minimum must still decrypt, killing the `<`->`<=` mutant of the
        // `payload_len < AEAD_TAG_LEN + 1` length guard.
        let r2 = enc.encrypt_record(TLS_RECORD_HANDSHAKE, b"").unwrap();

        let p1 = dec.decrypt_record(&r1).unwrap();
        assert_eq!(p1.content_type, TLS_RECORD_HANDSHAKE);
        assert_eq!(p1.plaintext, b"hello world");
        let p2 = dec.decrypt_record(&r2).unwrap();
        assert_eq!(p2.content_type, TLS_RECORD_HANDSHAKE);
        assert!(p2.plaintext.is_empty());
    }

    #[test]
    fn record_cipher_decrypt_rejects_truncated_record() {
        let mut enc = RecordCipher::new(TlsCipherSuite::Aes128GcmSha256, &[5_u8; 32]).unwrap();
        let mut dec = RecordCipher::new(TlsCipherSuite::Aes128GcmSha256, &[5_u8; 32]).unwrap();
        let mut record = enc.encrypt_record(TLS_RECORD_HANDSHAKE, b"hello").unwrap();
        record.pop(); // record.len() now < header.total_len
        assert!(matches!(
            dec.decrypt_record(&record),
            Err(Safari27TlsError::Aead)
        ));
    }

    #[test]
    fn record_cipher_decrypt_rejects_undersized_payload() {
        let mut dec = RecordCipher::new(TlsCipherSuite::Aes128GcmSha256, &[5_u8; 32]).unwrap();
        // application-data record whose payload (4 bytes) is shorter than
        // AEAD_TAG_LEN + 1: must be rejected before any AEAD work.
        let mut record = vec![TLS_RECORD_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x04];
        record.extend_from_slice(&[0xaa; 4]);
        assert!(matches!(
            dec.decrypt_record(&record),
            Err(Safari27TlsError::Aead)
        ));
    }

    // ---- reject_out_of_order_certificate ----

    #[test]
    fn reject_out_of_order_certificate_accepts_first_certificate() {
        // EncryptedExtensions seen, no CertificateVerify yet: must be accepted. Kills the
        // `delete !` mutant (which would reject the first, in-order Certificate).
        reject_out_of_order_certificate(&ServerFlight {
            encrypted_extensions_seen: true,
            ..ServerFlight::default()
        })
        .unwrap();
    }

    #[test]
    fn reject_out_of_order_certificate_rejects_duplicate_certificate() {
        let flight = ServerFlight {
            encrypted_extensions_seen: true,
            certificates: vec![vec![0xaa]],
            ..ServerFlight::default()
        };
        assert!(reject_out_of_order_certificate(&flight).is_err());
    }

    #[test]
    fn reject_out_of_order_certificate_rejects_after_certificate_verify() {
        let flight = ServerFlight {
            encrypted_extensions_seen: true,
            certificate_verify_seen: true,
            ..ServerFlight::default()
        };
        // This covers the post-CertificateVerify guard term; the duplicate case
        // above is the single-condition witness for a repeated certificate.
        assert!(reject_out_of_order_certificate(&flight).is_err());
    }

    // ---- process_server_handshake_messages ----

    #[test]
    fn process_server_handshake_messages_waits_for_a_full_header() {
        // Fewer than 4 bytes: must return Ok and leave the buffer untouched. Kills
        // the `<`->`==`/`>` mutants of the `buf.len() < 4` guard (which would index
        // past the end and panic).
        let mut buf = vec![0x08, 0x00];
        let mut flight = ServerFlight::default();
        let mut transcript = HandshakeTranscript::new();
        let mut keys = app_keys();
        process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
            .unwrap();
        assert_eq!(buf, vec![0x08, 0x00]);
    }

    #[test]
    fn process_server_handshake_messages_processes_a_complete_zero_body_message() {
        // A complete 4-byte message (declared body length 0) of an unknown type
        // must be *processed* (and rejected as unsupported), not treated as a
        // too-short header. Kills the `<`->`<=`/`==` mutants of `buf.len() < 4`.
        let mut buf = vec![0xff, 0x00, 0x00, 0x00];
        let mut flight = ServerFlight::default();
        let mut transcript = HandshakeTranscript::new();
        let mut keys = app_keys();
        let err =
            process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
                .unwrap_err();
        assert!(matches!(err, Safari27TlsError::Unsupported(_)));
        assert!(buf.is_empty()); // the complete 4-byte frame was consumed before rejection
    }

    #[test]
    fn process_server_handshake_messages_rejects_oversized_length() {
        // Declared length 0x080100 (524544) is just above MAX_ENCRYPTED_HANDSHAKE_
        // MESSAGE (524288). The non-zero high and middle length bytes pin the
        // `<< 16` / `<< 8` shifts and the `|` merges, and the value being strictly
        // greater than the cap pins `>` against `==`/`<`.
        let mut buf = vec![HANDSHAKE_ENCRYPTED_EXTENSIONS, 0x08, 0x01, 0x00];
        let mut flight = ServerFlight::default();
        let mut transcript = HandshakeTranscript::new();
        let mut keys = app_keys();
        let err =
            process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
                .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Handshake(ref m) if m.contains("exceeds maximum")
        ));
    }

    #[test]
    fn process_server_handshake_messages_allows_length_exactly_at_cap() {
        // A declared length equal to the cap is allowed (the body may still
        // arrive): with only the header buffered the call returns Ok and retains
        // the bytes. Kills the `>`->`>=` mutant of the oversize check.
        let max = MAX_ENCRYPTED_HANDSHAKE_MESSAGE;
        let mut buf = vec![
            HANDSHAKE_ENCRYPTED_EXTENSIONS,
            ((max >> 16) & 0xff) as u8,
            ((max >> 8) & 0xff) as u8,
            (max & 0xff) as u8,
        ];
        let mut flight = ServerFlight::default();
        let mut transcript = HandshakeTranscript::new();
        let mut keys = app_keys();
        process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
            .unwrap();
        assert_eq!(buf.len(), 4); // header retained, nothing drained
    }

    fn expect_unexpected_server_flight(mut wire: Vec<u8>, mut flight: ServerFlight, needle: &str) {
        let err = process_unverified_server_flight(
            &mut wire,
            &mut flight,
            &mut HandshakeTranscript::new(),
            &mut app_keys(),
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                Safari27TlsError::Protocol {
                    description: 10,
                    message
                } if message.contains(needle)
            ),
            "expected an unexpected-message protocol error containing {needle:?}, got {err:?}"
        );
    }

    #[test]
    fn encrypted_extensions_order_rejects_each_single_bad_state() {
        // Each state makes exactly one guard term true. A `||`->`&&` mutant then
        // accepts the duplicate/out-of-order EncryptedExtensions instead of raising
        // the pinned protocol error.
        let wire = handshake_message(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0, 0]);
        for flight in [
            ServerFlight {
                encrypted_extensions_seen: true,
                ..ServerFlight::default()
            },
            ServerFlight {
                certificates: vec![vec![0xaa]],
                ..ServerFlight::default()
            },
            ServerFlight {
                certificate_verify_seen: true,
                ..ServerFlight::default()
            },
        ] {
            expect_unexpected_server_flight(wire.clone(), flight, "EncryptedExtensions");
        }
    }

    #[test]
    fn certificate_verify_order_rejects_each_single_bad_state() {
        // Each state makes exactly one guard term true, including the defensive
        // duplicate-CertificateVerify state. A mutant which accepts one falls into
        // verify_certificate_verify and fails differently, so the exact protocol
        // error assertion catches it.
        let wire = handshake_message(HANDSHAKE_CERTIFICATE_VERIFY, &[]);
        for flight in [
            ServerFlight {
                certificates: vec![vec![0xaa]],
                ..ServerFlight::default()
            },
            ServerFlight {
                encrypted_extensions_seen: true,
                ..ServerFlight::default()
            },
            ServerFlight {
                encrypted_extensions_seen: true,
                certificates: vec![vec![0xaa]],
                certificate_verify_seen: true,
                ..ServerFlight::default()
            },
        ] {
            expect_unexpected_server_flight(wire.clone(), flight, "CertificateVerify");
        }
    }

    // ---- shard 6/8: EncryptedExtensions / Certificate / verify path ----

    fn u8_len_prefixed(data: &[u8]) -> Vec<u8> {
        assert!(
            u8::try_from(data.len()).is_ok(),
            "u8 length prefix overflow"
        );
        let mut out = vec![data.len() as u8];
        out.extend_from_slice(data);
        out
    }

    fn u16_len_prefixed(data: &[u8]) -> Vec<u8> {
        assert!(
            u16::try_from(data.len()).is_ok(),
            "u16 length prefix overflow"
        );
        let mut out = (data.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(data);
        out
    }

    fn u24_len_prefixed(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_u24(&mut out, data.len()).unwrap();
        out.extend_from_slice(data);
        out
    }

    /// `ProtocolNameList`: a u16-length-prefixed list of u8-length-prefixed names.
    fn alpn_selection(proto: &[u8]) -> Vec<u8> {
        u16_len_prefixed(&u8_len_prefixed(proto))
    }

    #[test]
    fn parse_selected_alpn_returns_the_negotiated_protocol() {
        // A concrete protocol name must be returned verbatim, which kills the
        // `-> Ok(Vec::leak(empty/[0]/[1]))` body mutants.
        let data = alpn_selection(b"h2");
        assert_eq!(parse_selected_alpn(&data).unwrap(), b"h2");
    }

    #[test]
    fn parse_encrypted_extensions_records_the_negotiated_alpn() {
        // One ALPN extension carrying "h2". The original parses it and stores the
        // protocol; the `-> Ok(())` body mutant, the `ext_type == EXT_ALPN`->`!=`
        // mutant, and every `e.remaining() > 0` loop-guard mutant either skip the
        // store (alpn stays None) or run the cursor off the end (Err) — both fail
        // the assertion below.
        let mut ext = EXT_ALPN.to_be_bytes().to_vec();
        ext.extend_from_slice(&u16_len_prefixed(&alpn_selection(b"h2")));
        let body = u16_len_prefixed(&ext);

        let mut keys = app_keys();
        parse_encrypted_extensions(&body, &mut keys).unwrap();
        assert_eq!(keys.negotiated_alpn.as_deref(), Some(b"h2".as_slice()));
    }

    #[test]
    fn offered_alpn_matches_the_clienthello_extension() {
        // OFFERED_ALPN gates what the server may select, so it must stay exactly what
        // the ClientHello advertises or a legitimate selection would be rejected.
        let mut expected = Vec::new();
        for proto in OFFERED_ALPN {
            expected.push(proto.len() as u8);
            expected.extend_from_slice(proto);
        }
        assert_eq!(alpn_extension().unwrap(), u16_len_prefixed(&expected));
    }

    #[test]
    fn encrypted_extensions_rejects_unsolicited_and_malformed() {
        // RFC 8446 §4.2 / RFC 7301 §3.2: a real client rejects every one of these,
        // so tolerating them is an active-probe distinguisher on the plane that
        // carries most traffic.
        let alpn_ext = {
            let mut ext = EXT_ALPN.to_be_bytes().to_vec();
            ext.extend_from_slice(&u16_len_prefixed(&alpn_selection(b"h2")));
            ext
        };

        // An extension we never offered (record_size_limit).
        let mut ext = alpn_ext.clone();
        ext.extend_from_slice(&0x001c_u16.to_be_bytes());
        ext.extend_from_slice(&u16_len_prefixed(&[0x40, 0x01]));
        assert!(parse_encrypted_extensions(&u16_len_prefixed(&ext), &mut app_keys()).is_err());

        // A duplicate extension.
        let mut ext = alpn_ext.clone();
        ext.extend_from_slice(&alpn_ext);
        assert!(parse_encrypted_extensions(&u16_len_prefixed(&ext), &mut app_keys()).is_err());

        // An ALPN protocol we did not offer.
        let mut ext = EXT_ALPN.to_be_bytes().to_vec();
        ext.extend_from_slice(&u16_len_prefixed(&alpn_selection(b"h3")));
        assert!(parse_encrypted_extensions(&u16_len_prefixed(&ext), &mut app_keys()).is_err());

        // Trailing bytes after the extensions block.
        let mut body = u16_len_prefixed(&alpn_ext);
        body.push(0x00);
        assert!(parse_encrypted_extensions(&body, &mut app_keys()).is_err());
    }

    #[test]
    fn encrypted_extensions_accepts_what_a_real_server_answers() {
        // The strict catch-all must not break ordinary origins: an empty server_name
        // acknowledging our SNI and supported_groups are both EE-legal answers to
        // extensions we offer, and a server may omit ALPN entirely.
        let mut ext = EXT_SERVER_NAME.to_be_bytes().to_vec();
        ext.extend_from_slice(&u16_len_prefixed(&[]));
        ext.extend_from_slice(&EXT_SUPPORTED_GROUPS.to_be_bytes());
        ext.extend_from_slice(&u16_len_prefixed(&[0x00, 0x02, 0x00, 0x1d]));
        ext.extend_from_slice(&EXT_ALPN.to_be_bytes());
        ext.extend_from_slice(&u16_len_prefixed(&alpn_selection(b"http/1.1")));

        let mut keys = app_keys();
        parse_encrypted_extensions(&u16_len_prefixed(&ext), &mut keys).unwrap();
        assert_eq!(
            keys.negotiated_alpn.as_deref(),
            Some(b"http/1.1".as_slice())
        );

        // No ALPN at all: legal over TCP, leaves the negotiation unset.
        let mut keys = app_keys();
        parse_encrypted_extensions(&u16_len_prefixed(&[]), &mut keys).unwrap();
        assert_eq!(keys.negotiated_alpn, None);
    }

    fn certificate_entry(cert: &[u8]) -> Vec<u8> {
        let mut entry = u24_len_prefixed(cert);
        entry.extend_from_slice(&u16_len_prefixed(&[])); // empty cert extensions
        entry
    }

    fn certificate_body(certs: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for cert in certs {
            list.extend_from_slice(&certificate_entry(cert));
        }
        let mut body = u8_len_prefixed(&[]); // empty certificate_request_context
        body.extend_from_slice(&u24_len_prefixed(&list));
        body
    }

    #[test]
    fn parse_certificate_body_returns_each_certificate_in_order() {
        // Two distinct certs pin the `-> Ok(vec![...])` body mutants (none of the
        // constant replacements equal this list) and force the
        // `l.remaining() > 0` loop to iterate exactly twice, killing the
        // ==/</>= guard mutants (which would read zero certs or run off the end).
        let body = certificate_body(&[&[0xAA, 0xBB], &[0xCC]]);
        let certs = parse_certificate_body(&body).unwrap();
        assert_eq!(certs, vec![vec![0xAA, 0xBB], vec![0xCC]]);
    }

    #[test]
    fn fuzz_parser_entry_points_preserve_success_and_failure_results() {
        let body = certificate_body(&[&[0xaa, 0xbb], &[0xcc]]);
        let compressed = build_compressed_cert_body(body.len(), &body);
        let expected = vec![vec![0xaa, 0xbb], vec![0xcc]];
        assert_eq!(fuzz::parse_certificate_body(&body), Ok(expected.clone()));
        assert_eq!(
            fuzz::parse_compressed_certificate_body(&compressed),
            Ok(expected)
        );
        // Broken/truncated data must still fail rather than being replaced with
        // a constant, seemingly successful certificate chain.
        assert!(fuzz::parse_certificate_body(&[1]).is_err());
        assert!(fuzz::parse_compressed_certificate_body(&[1]).is_err());
    }

    #[test]
    fn parse_compressed_certificate_body_accepts_a_chain_exactly_at_the_cap() {
        // Build a valid certificate body whose total length is EXACTLY
        // MAX_DECOMPRESSED_CERT_CHAIN and declare that same length. The original's
        // bounds are strict `>`, so a chain sitting on the boundary is accepted;
        // the `>`->`>=` mutants at the declared-length (1499) and inflated-length
        // (1513) guards would wrongly reject it, and the `!=`->`==` length-match
        // mutant (1518) would reject the matching lengths.
        let max = MAX_DECOMPRESSED_CERT_CHAIN;
        let cert = vec![0_u8; max - 9];
        let plaintext = certificate_body(&[&cert]);
        assert_eq!(plaintext.len(), max); // exactly on the boundary

        let body = build_compressed_cert_body(max, &plaintext);
        let certs = parse_compressed_certificate_body(&body).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].len(), max - 9);
    }

    fn finished_message(verify_data: &[u8]) -> Vec<u8> {
        let mut msg = vec![HANDSHAKE_FINISHED];
        push_u24(&mut msg, verify_data.len()).unwrap();
        msg.extend_from_slice(verify_data);
        msg
    }

    fn authenticated_flight() -> ServerFlight {
        ServerFlight {
            encrypted_extensions_seen: true,
            certificate_request_seen: false,
            certificates: vec![vec![1]],
            certificate_verify_seen: true,
            finished: false,
        }
    }

    #[test]
    fn process_handshake_rejects_finished_before_encrypted_extensions() {
        // Only `encrypted_extensions_seen` is missing. The original's
        // `!encrypted_extensions_seen` term makes the guard fire; deleting that
        // `!` (mutant 1421) lets the Finished through to the verify_data check,
        // which then reports a *different* error — so the message assertion fails.
        let mut buf = finished_message(&[0_u8; 32]);
        let mut flight = ServerFlight {
            encrypted_extensions_seen: false,
            ..authenticated_flight()
        };
        let mut transcript = HandshakeTranscript::new();
        let mut keys = app_keys();
        let err =
            process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
                .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Protocol { description: 10, ref message }
                if message.contains("before the authenticated flight")
        ));
    }

    #[test]
    fn process_handshake_rejects_finished_before_certificate_verify() {
        // Symmetric to the test above, isolating the `!certificate_verify_seen`
        // term so deleting its `!` (mutant 1423) is observable.
        let mut buf = finished_message(&[0_u8; 32]);
        let mut flight = ServerFlight {
            certificate_verify_seen: false,
            ..authenticated_flight()
        };
        let mut transcript = HandshakeTranscript::new();
        let mut keys = app_keys();
        let err =
            process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
                .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Protocol { description: 10, ref message }
                if message.contains("before the authenticated flight")
        ));
    }

    #[test]
    fn process_handshake_accepts_finished_with_correct_verify_data() {
        // A fully authenticated flight plus the *correct* server verify_data must
        // be accepted. The `body != expected`->`==` mutant (1430) would reject
        // matching data, so `.unwrap()` would panic.
        let mut flight = authenticated_flight();
        let mut transcript = HandshakeTranscript::new();
        transcript.push(&[HANDSHAKE_ENCRYPTED_EXTENSIONS, 0, 0, 0]);
        let mut keys = app_keys();
        let expected = keys.server_finished_verify_data(&transcript).unwrap();
        let mut buf = finished_message(&expected);

        process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
            .unwrap();
        assert!(flight.finished);
        assert!(buf.is_empty());
    }

    #[test]
    fn process_handshake_rejects_finished_with_wrong_verify_data() {
        // The other direction of the `!=` comparison: bogus verify_data must be
        // rejected. The `==` mutant (1430) would accept it and mark the flight
        // finished.
        let mut flight = authenticated_flight();
        let mut transcript = HandshakeTranscript::new();
        let mut keys = app_keys();
        let mut buf = finished_message(&[0xAB; 32]);

        let err =
            process_unverified_server_flight(&mut buf, &mut flight, &mut transcript, &mut keys)
                .unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Protocol { description: 51, message: ref m } if m.contains("verify_data mismatch")
        ));
        assert!(!flight.finished);
    }

    #[test]
    fn verify_certificate_verify_requires_a_leaf_certificate() {
        // With no certificate in the flight the function must error out before any
        // signature work. The whole-body `-> Ok(())` mutant (1532) would silently
        // accept an unauthenticated flight.
        let flight = ServerFlight::default();
        let transcript = HandshakeTranscript::new();
        let keys = app_keys();
        let err = verify_certificate_verify(&[], &flight, &transcript, &keys).unwrap_err();
        assert!(matches!(
            err,
            Safari27TlsError::Handshake(ref m) if m.contains("missing server certificate")
        ));
    }

    #[test]
    fn certificate_verify_algorithm_maps_every_supported_scheme() {
        // Each registered signature scheme must resolve to a verification
        // algorithm; an unknown scheme must not. Deleting any match arm
        // (mutants 1557–1564) drops that scheme to the `_ => Err` fallback.
        for scheme in [
            SIG_ECDSA_SECP256R1_SHA256,
            SIG_RSA_PSS_RSAE_SHA256,
            SIG_RSA_PKCS1_SHA256,
            SIG_ECDSA_SECP384R1_SHA384,
            SIG_RSA_PSS_RSAE_SHA384,
            SIG_RSA_PKCS1_SHA384,
            SIG_RSA_PSS_RSAE_SHA512,
            SIG_RSA_PKCS1_SHA512,
        ] {
            assert!(
                certificate_verify_algorithm(scheme).is_ok(),
                "scheme {scheme:#06x} must be supported"
            );
        }
        assert!(certificate_verify_algorithm(0x0000).is_err());
    }

    #[test]
    fn tls_cursor_rejects_truncation_and_consumes_exact_u8_u24_boundaries() {
        let mut empty = TlsCursor::new(&[]);
        assert!(empty.u8().is_err());
        assert!(empty.u24().is_err());

        let mut one = TlsCursor::new(&[0xa5]);
        assert_eq!(one.u8().unwrap(), 0xa5);
        assert_eq!(one.remaining(), 0);
        assert!(one.u8().is_err());
        assert!(one.u24().is_err());

        let mut two = TlsCursor::new(&[0x12, 0x34]);
        assert!(two.u24().is_err());
        assert_eq!(two.remaining(), 2);

        let mut three = TlsCursor::new(&[0x12, 0x34, 0x56]);
        assert_eq!(three.u24().unwrap(), 0x123456);
        assert_eq!(three.remaining(), 0);
        assert!(three.u24().is_err());

        // A nonzero starting position and nonzero bytes in all three length
        // octets distinguish mistaken shifts, arithmetic, and cursor advances.
        let mut mixed = TlsCursor::new(&[0x99, 0xab, 0xcd, 0xef, 0x42]);
        assert_eq!(mixed.u8().unwrap(), 0x99);
        assert_eq!(mixed.u24().unwrap(), 0xabcdef);
        assert_eq!(mixed.u8().unwrap(), 0x42);
        assert_eq!(mixed.remaining(), 0);
    }

    #[test]
    fn tls_cursor_u16_and_byte_slice_advance_exactly_and_fail_closed() {
        let mut empty = TlsCursor::new(&[]);
        assert!(empty.u16().is_err());
        assert!(empty.bytes(1).is_err());

        let mut short = TlsCursor::new(&[0xaa]);
        assert!(short.u16().is_err());
        assert_eq!(short.remaining(), 1);
        assert!(short.bytes(2).is_err());
        assert_eq!(short.remaining(), 1);

        let mut cursor = TlsCursor::new(&[0x99, 0x12, 0x34, 0xde, 0xad, 0x42]);
        assert_eq!(cursor.u8().unwrap(), 0x99);
        assert_eq!(cursor.u16().unwrap(), 0x1234);
        assert_eq!(cursor.bytes(2).unwrap(), &[0xde, 0xad]);
        assert_eq!(cursor.u8().unwrap(), 0x42);
        assert_eq!(cursor.remaining(), 0);
        assert!(cursor.bytes(1).is_err());

        let mut exact = TlsCursor::new(&[0xcc, 0xdd]);
        assert_eq!(exact.bytes(2).unwrap(), &[0xcc, 0xdd]);
        assert_eq!(exact.remaining(), 0);
    }

    #[test]
    fn hello_retry_request_rejects_tls12_in_supported_versions() {
        let id = [0x6b; 32];
        let mut record = hrr_record(GROUP_SECP256R1, &id, None);
        let marker = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        let pos = record
            .windows(marker.len())
            .position(|bytes| bytes == marker)
            .expect("the HRR contains the TLS 1.3 supported_versions extension");
        record[pos + marker.len() - 1] = 0x03; // TLS 1.2, still a two-byte version.
        assert!(matches!(
            parse_hello_retry_request(&record, &id),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            })
        ));
    }

    #[test]
    fn tls13_keys_finished_mac_is_transcript_and_direction_bound() {
        let mut transcript = HandshakeTranscript::new();
        transcript.push(&[HANDSHAKE_CLIENT_HELLO, 0, 0, 1, 0x5a]);
        let suite = TlsCipherSuite::Aes128GcmSha256;
        let keys = Tls13Keys::new(suite, &[0x37; 32], &transcript).unwrap();
        let server = keys.server_finished_verify_data(&transcript).unwrap();
        let client = keys.client_finished_verify_data(&transcript).unwrap();
        assert_eq!(server.len(), suite.hash_len());
        assert_eq!(client.len(), suite.hash_len());
        assert_eq!(
            server,
            finished_verify_data(suite, &keys.server_handshake_secret, transcript.bytes()).unwrap()
        );
        assert_eq!(
            client,
            finished_verify_data(suite, &keys.client_handshake_secret, transcript.bytes()).unwrap()
        );
        assert_ne!(server, client);
        transcript.push(&[0x08, 0, 0, 0]);
        assert_ne!(
            server,
            keys.server_finished_verify_data(&transcript).unwrap()
        );
        assert_ne!(
            client,
            keys.client_finished_verify_data(&transcript).unwrap()
        );
    }

    #[test]
    fn tls13_keys_install_real_application_ciphers() {
        let mut transcript = HandshakeTranscript::new();
        let mut sender =
            Tls13Keys::new(TlsCipherSuite::Aes128GcmSha256, &[0x4a; 32], &transcript).unwrap();
        let mut receiver =
            Tls13Keys::new(TlsCipherSuite::Aes128GcmSha256, &[0x4a; 32], &transcript).unwrap();
        assert_eq!(&*sender.client_application.key, &[0_u8; 16]);
        assert_eq!(&*sender.server_application.key, &[0_u8; 16]);
        transcript.push(&[HANDSHAKE_FINISHED, 0, 0, 0]);
        sender.install_application_keys(&transcript).unwrap();
        receiver.install_application_keys(&transcript).unwrap();
        assert_ne!(&*sender.client_application.key, &[0_u8; 16]);
        assert_ne!(&*sender.server_application.key, &[0_u8; 16]);
        assert_ne!(sender.client_application.key, sender.server_application.key);
        let server_record = sender
            .server_application
            .encrypt_record(TLS_RECORD_APPLICATION_DATA, b"server payload")
            .unwrap();
        assert_eq!(
            receiver
                .server_application
                .decrypt_record(&server_record)
                .unwrap()
                .plaintext,
            b"server payload"
        );
    }

    #[test]
    fn handshake_transcript_push_and_record_push_preserve_exact_bytes() {
        let mut transcript = HandshakeTranscript::new();
        let first = [HANDSHAKE_CLIENT_HELLO, 0, 0, 1, 0xaa];
        let second = [HANDSHAKE_SERVER_HELLO, 0, 0, 2, 0xbb, 0xcc];
        transcript.push(&first);
        assert_eq!(transcript.bytes(), first);
        transcript
            .push_handshake_record(&tls_record(TLS_RECORD_HANDSHAKE, &second))
            .unwrap();
        assert_eq!(transcript.bytes(), [first.as_slice(), &second].concat());
    }

    #[test]
    fn certificate_verification_fails_closed_for_missing_and_malformed_leaf() {
        let transcript = HandshakeTranscript::new();
        assert!(matches!(
            verify_server_certificate("example.com", &ServerFlight::default(), &transcript),
            Err(Safari27TlsError::Certificate(_))
        ));
        let flight = ServerFlight {
            certificates: vec![vec![0x30, 0x00]], // DER SEQUENCE with no certificate fields.
            ..ServerFlight::default()
        };
        // The test-only pin bypass requires BOTH matching SNI and a specific
        // certificate digest. A wrong digest must not bypass verification.
        for sni in ["example.com", "other.example"] {
            assert!(matches!(
                verify_server_certificate(sni, &flight, &transcript),
                Err(Safari27TlsError::Certificate(_))
            ));
        }
    }

    /// Leaf, intermediates, server name and time, as one `verify` call got them.
    type VerifierCall = (Vec<u8>, Vec<Vec<u8>>, String, u64);

    /// Records what it was asked to verify and answers with `verdict`.
    #[derive(Debug)]
    struct RecordingVerifier {
        verdict: Result<(), String>,
        calls: std::sync::Mutex<Vec<VerifierCall>>,
    }

    impl ServerCertVerifier for RecordingVerifier {
        fn verify(
            &self,
            end_entity: &[u8],
            intermediates: &[&[u8]],
            server_name: &str,
            now_unix_secs: u64,
        ) -> Result<(), String> {
            self.calls.lock().unwrap().push((
                end_entity.to_vec(),
                intermediates.iter().map(|der| der.to_vec()).collect(),
                server_name.to_owned(),
                now_unix_secs,
            ));
            self.verdict.clone()
        }
    }

    #[test]
    fn injected_verifier_decides_on_the_presented_chain() {
        let flight = ServerFlight {
            certificates: vec![b"leaf".to_vec(), b"issuer".to_vec(), b"cross".to_vec()],
            ..ServerFlight::default()
        };
        for verdict in [Ok(()), Err("rejected by the host trust policy".to_owned())] {
            let verifier = RecordingVerifier {
                verdict: verdict.clone(),
                calls: std::sync::Mutex::default(),
            };
            let before = current_unix_timestamp().unwrap();
            let outcome = verify_server_certificate_with(&verifier, "cover.example", &flight);
            let after = current_unix_timestamp().unwrap();

            match verdict {
                Ok(()) => outcome.unwrap(),
                Err(reason) => assert!(
                    matches!(outcome, Err(Safari27TlsError::Certificate(got)) if got == reason)
                ),
            }
            let calls = verifier.calls.into_inner().unwrap();
            let [(leaf, intermediates, name, now)] = calls.as_slice() else {
                panic!("the verifier must be asked exactly once, got {calls:?}");
            };
            assert_eq!(leaf, b"leaf");
            assert_eq!(intermediates, &[b"issuer".to_vec(), b"cross".to_vec()]);
            assert_eq!(name, "cover.example");
            assert!((before..=after).contains(now));
        }
    }

    #[test]
    fn injected_verifier_is_not_asked_without_a_leaf() {
        let verifier = RecordingVerifier {
            verdict: Ok(()),
            calls: std::sync::Mutex::default(),
        };
        assert!(matches!(
            verify_server_certificate_with(&verifier, "cover.example", &ServerFlight::default()),
            Err(Safari27TlsError::Certificate(_))
        ));
        assert!(verifier.calls.into_inner().unwrap().is_empty());
    }

    #[test]
    fn loopback_certificate_exception_requires_exact_domain_and_digest() {
        let pinned = LOOPBACK_CAMOUFLAGE_CERT_SHA256;
        let other = [0x42; 32];
        assert!(is_loopback_test_certificate("example.com", &pinned));
        for (name, digest) in [
            ("other.example", pinned),
            ("example.com", other),
            ("other.example", other),
        ] {
            assert!(
                !is_loopback_test_certificate(name, &digest),
                "test-only certificate exception must require both pin and SNI"
            );
        }
    }

    #[test]
    fn native_root_loader_never_accepts_an_empty_trust_store() {
        match native_roots() {
            Ok(roots) => assert!(
                !roots.is_empty(),
                "an empty root set must never be accepted"
            ),
            // Sandboxes legitimately may have no host roots. In that case
            // fail-closed is correct; fabricating Ok(empty) is not.
            Err(Safari27TlsError::Certificate(_)) => {}
            Err(_) => panic!("unexpected trust-store error variant"),
        }
    }

    #[test]
    fn tls_shared_secret_rejects_retried_group_mismatch_and_accepts_matching_group() {
        let mut session = test_session();
        let peer = generate_retry_key_share(GROUP_SECP256R1).unwrap();
        session.retry_key_share = Some(generate_retry_key_share(GROUP_SECP256R1).unwrap());
        let mismatch = server_hello_with(GROUP_X25519, vec![0x01; X25519_KEY_LEN]);
        assert!(matches!(
            session.tls_shared_secret(&mismatch),
            Err(Safari27TlsError::Protocol { description: 47, message: ref m }) if m.contains("retried group")
        ));
        let matched = server_hello_with(GROUP_SECP256R1, peer.public);
        assert_eq!(session.tls_shared_secret(&matched).unwrap().len(), 32);
    }

    #[test]
    fn tls_shared_secret_accepts_exact_hybrid_ciphertext_and_key_share_length() {
        let session = test_session();
        let mut share = vec![0_u8; MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN];
        let peer = X25519KeyPair::generate();
        share[MLKEM768_CIPHERTEXT_LEN..].copy_from_slice(&peer.public);
        let hello = server_hello_with(GROUP_X25519_MLKEM768, share);
        assert_eq!(session.tls_shared_secret(&hello).unwrap().len(), 64);
    }

    #[test]
    fn decrypted_server_flight_budget_is_inclusive_at_its_exact_limit() {
        let cap = MAX_SERVER_FLIGHT_DECRYPTED_BYTES;
        assert!(!server_flight_exceeds_decrypted_budget(0));
        assert!(!server_flight_exceeds_decrypted_budget(cap - 1));
        assert!(!server_flight_exceeds_decrypted_budget(cap));
        assert!(server_flight_exceeds_decrypted_budget(cap + 1));
        assert!(server_flight_exceeds_decrypted_budget(usize::MAX));
    }

    #[test]
    fn own_client_hello_authentication_requires_both_mac_and_exact_share() {
        let expected = [0x55; 32];
        let different = [0x77; 32];
        assert!(own_client_hello_is_authenticated(
            true,
            Some(expected),
            expected
        ));
        for (authenticated, recovered) in [
            (false, Some(expected)),
            (true, Some(different)),
            (true, None),
            (false, Some(different)),
            (false, None),
        ] {
            assert!(
                !own_client_hello_is_authenticated(authenticated, recovered, expected),
                "neither a bad MAC nor a mismatched/missing share may be accepted"
            );
        }
    }

    async fn retry_with_server_cipher_suite(
        cipher_suite: u16,
    ) -> Result<Vec<u8>, Safari27TlsError> {
        let mut session = test_session();
        let hrr = hrr_record(GROUP_SECP256R1, &session.sent_session_id, None);
        let mut transcript = HandshakeTranscript::new();
        transcript.push_handshake_record(&session.client_hello)?;
        let (mut client, mut peer) = loopback().await;
        let mut response = valid_safari_server_hello();
        // Adapt the fixed ServerHello fixture to the live ClientHello's random
        // session_id. The parser must reach the cipher-suite consistency check,
        // not fail earlier at the mandatory session_id echo.
        let session_id_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2 + 32 + 1;
        let suite_offset = session_id_offset + session.sent_session_id.len();
        response[session_id_offset..suite_offset].copy_from_slice(&session.sent_session_id);
        response[suite_offset..suite_offset + 2].copy_from_slice(&cipher_suite.to_be_bytes());
        peer.write_all(&response).await.unwrap();
        session
            .retry_after_hello_retry_request(&mut client, &mut transcript, &hrr)
            .await
            .map(|(_second_ch, next_sh)| next_sh)
    }

    #[tokio::test]
    async fn hello_retry_requires_same_cipher_suite_in_final_server_hello() {
        assert!(
            retry_with_server_cipher_suite(TLS_AES_128_GCM_SHA256)
                .await
                .is_ok(),
            "the HRR cipher suite must remain acceptable in the final ServerHello"
        );
        assert!(matches!(
            retry_with_server_cipher_suite(TLS_AES_256_GCM_SHA384).await,
            Err(Safari27TlsError::Protocol { description: 47, message: ref m }) if m.contains("does not match the HelloRetryRequest")
        ));
    }

    #[tokio::test]
    async fn fragmented_server_hello_preserves_wire_bytes_and_tls_transcript() {
        let mut session = test_session();
        let mut record = valid_safari_server_hello();
        let session_id = parse_server_hello(&record).unwrap().session_id_range;
        record[session_id].copy_from_slice(&session.sent_session_id);
        let wire =
            crate::tls::server_hello::tests::fragment_handshake_record(&record, &[1, 3, 40, 55]);
        let (mut client, mut peer) = loopback().await;
        peer.write_all(&change_cipher_spec()).await.unwrap();
        peer.write_all(&wire).await.unwrap();
        drop(peer);
        let received = session.read_server_hello_record(&mut client).await.unwrap();
        assert_eq!(received, wire);
        let mut actual = HandshakeTranscript::new();
        actual.push_handshake_record(&received).unwrap();
        assert_eq!(
            actual.bytes(),
            &record[super::super::record::TLS_HEADER_LEN..]
        );
        let parsed = parse_safari_server_hello(&received, &session.sent_session_id).unwrap();
        assert_eq!(parsed.key_share, vec![0x42; 32]);
        assert_eq!(session.tap.events.len(), 6);
        assert_eq!(
            session.tap.events[0].content_type,
            TLS_RECORD_CHANGE_CIPHER_SPEC
        );
        assert!(session
            .tap
            .events
            .iter()
            .all(|event| matches!(event.direction, RecordDirection::Inbound)));
        let lengths: Vec<_> = session.tap.events[1..]
            .iter()
            .map(|event| event.len)
            .collect();
        assert_eq!(lengths, [1, 2, 37, 15, record.len() - 5 - 55]);

        let (mut fallback, mut origin) = loopback().await;
        origin.write_all(&wire).await.unwrap();
        drop(origin);
        let forwarded =
            crate::handshake::server::read_forwarded_server_hello_for_test(&mut fallback)
                .await
                .unwrap();
        assert_eq!(forwarded.raw_record, received);
        assert_eq!(forwarded.parsed.record_len, wire.len());
        let psk = [0x5a; 32];
        let shared = [0x42; 32];
        let client_keys = crate::handshake::client::derive_session_keys_from_shared(
            &psk,
            &shared,
            &session.client_hello,
            &received,
        )
        .unwrap();
        let server_context = crate::handshake::transcript::transcript_hash(
            &session.client_hello,
            &forwarded.raw_record,
        );
        let server_keys =
            crate::crypto::session::derive_server_keys_from_shared(&psk, &shared, &server_context)
                .unwrap();
        assert_eq!(client_keys.transcript_hash, server_context);
        assert_eq!(client_keys.client_key, server_keys.client_key);
        assert_eq!(client_keys.server_key, server_keys.server_key);
    }

    #[tokio::test]
    async fn fragmented_server_hello_retry_preserves_tls_transcript_and_ccs() {
        let mut session = test_session();
        let hrr = hrr_record(
            GROUP_SECP256R1,
            &session.sent_session_id,
            Some(b"retry-cookie"),
        );
        let fragmented_hrr =
            crate::tls::server_hello::tests::fragment_handshake_record(&hrr, &[1, 3, 20, 50]);
        let server_share = generate_retry_key_share(GROUP_SECP256R1).unwrap();
        let mut extensions = Vec::new();
        push_extension(
            &mut extensions,
            EXT_SUPPORTED_VERSIONS,
            &TLS13.to_be_bytes(),
        )
        .unwrap();
        let mut key_share = GROUP_SECP256R1.to_be_bytes().to_vec();
        push_vec_u16(&mut key_share, &server_share.public).unwrap();
        push_extension(&mut extensions, EXT_KEY_SHARE, &key_share).unwrap();
        let mut final_hello = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &extensions,
        );
        let session_id = parse_server_hello(&final_hello).unwrap().session_id_range;
        final_hello[session_id].copy_from_slice(&session.sent_session_id);
        let fragmented_final = crate::tls::server_hello::tests::fragment_handshake_record(
            &final_hello,
            &[2, 4, 35, 60],
        );
        let (mut client, mut peer) = loopback().await;
        peer.write_all(
            &[
                fragmented_hrr.clone(),
                change_cipher_spec(),
                fragmented_final.clone(),
            ]
            .concat(),
        )
        .await
        .unwrap();
        let received_hrr = session.read_server_hello_record(&mut client).await.unwrap();
        assert_eq!(received_hrr, fragmented_hrr);
        assert!(is_hello_retry_request(&received_hrr));
        let mut transcript = HandshakeTranscript::new();
        transcript
            .push_handshake_record(&session.client_hello)
            .unwrap();
        let (_second_client_hello, received_final) = session
            .retry_after_hello_retry_request(&mut client, &mut transcript, &received_hrr)
            .await
            .unwrap();
        assert_eq!(received_final, fragmented_final);
        assert!(!is_hello_retry_request(&received_final));
        assert_eq!(read_record(&mut peer).await.unwrap(), change_cipher_spec());
        let second_client_hello = read_record(&mut peer).await.unwrap();
        transcript.push_handshake_record(&received_final).unwrap();
        let digest = TlsCipherSuite::Aes128GcmSha256.digest(&session.client_hello[5..]);
        let mut expected = vec![HANDSHAKE_MESSAGE_HASH, 0, 0, digest.len() as u8];
        expected.extend_from_slice(&digest);
        expected.extend_from_slice(&hrr[5..]);
        expected.extend_from_slice(&second_client_hello[5..]);
        expected.extend_from_slice(&final_hello[5..]);
        assert_eq!(transcript.bytes(), expected);
        let parsed = parse_safari_server_hello(&received_final, &session.sent_session_id).unwrap();
        assert_eq!(session.tls_shared_secret(&parsed).unwrap().len(), 32);
        assert!(session.sent_compat_ccs);
        assert_eq!(
            session
                .tap
                .events
                .iter()
                .filter(|event| matches!(event.direction, RecordDirection::Inbound))
                .count(),
            11
        );
    }

    #[tokio::test]
    async fn fragmented_server_hello_rejects_bad_fragments_without_waiting() {
        let record = valid_safari_server_hello();
        let fragmented = crate::tls::server_hello::tests::fragment_handshake_record(&record, &[2]);
        let first_len = super::super::record::TLS_HEADER_LEN + 2;
        let mut interleaved = fragmented[..first_len].to_vec();
        interleaved.extend_from_slice(&change_cipher_spec());
        interleaved.extend_from_slice(&fragmented[first_len..]);
        let empty_records = tls_record(TLS_RECORD_HANDSHAKE, &[]).repeat(256);
        let oversized = tls_record(TLS_RECORD_HANDSHAKE, &[HANDSHAKE_SERVER_HELLO, 1, 0, 72]);
        let record_oversized = vec![TLS_RECORD_HANDSHAKE, 3, 3, 0x41, 1];
        for wire in [interleaved, empty_records, oversized, record_oversized] {
            let mut session = test_session();
            let (mut client, mut peer) = loopback().await;
            peer.write_all(&wire).await.unwrap();
            // Keep the writer open: bounds must fire without requesting a tail.
            let result = timeout(
                Duration::from_secs(2),
                session.read_server_hello_record(&mut client),
            )
            .await
            .expect("client fragment rejection must be bounded");
            assert!(result.is_err());
            let (mut fallback, mut origin) = loopback().await;
            origin.write_all(&wire).await.unwrap();
            let result = timeout(
                Duration::from_secs(2),
                crate::handshake::server::read_forwarded_server_hello_for_test(&mut fallback),
            )
            .await
            .expect("server fragment rejection must be bounded");
            assert!(result.is_err());
        }
        let mut truncated = fragmented;
        truncated.pop();
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        peer.write_all(&truncated).await.unwrap();
        drop(peer);
        assert!(
            matches!(session.read_server_hello_record(&mut client).await,
            Err(Safari27TlsError::Io(ref error)) if error.kind() == io::ErrorKind::UnexpectedEof)
        );
        let (mut fallback, mut origin) = loopback().await;
        origin.write_all(&truncated).await.unwrap();
        drop(origin);
        assert!(
            matches!(crate::handshake::server::read_forwarded_server_hello_for_test(&mut fallback).await,
            Err(crate::handshake::server::HandshakeServerError::Io(ref error)) if error.kind() == io::ErrorKind::UnexpectedEof)
        );
    }

    #[tokio::test]
    async fn prefix_ccs_rejects_bad_values_and_record_budget() {
        let mut cases = Vec::new();
        for payload in [&[][..], &[0][..], &[2][..], &[1, 1][..], &[1, 0][..]] {
            cases.push((tls_record(TLS_RECORD_CHANGE_CIPHER_SPEC, payload), false));
        }
        cases.push((
            change_cipher_spec().repeat(MAX_CHANGE_CIPHER_SPEC_RECORDS + 1),
            true,
        ));
        for (mut wire, over_budget) in cases {
            wire.extend_from_slice(&valid_safari_server_hello());
            let mut session = test_session();
            let (mut client, mut peer) = loopback().await;
            peer.write_all(&wire).await.unwrap();
            let result = session.read_server_hello_record(&mut client).await;
            if over_budget {
                assert!(
                    matches!(result, Err(Safari27TlsError::Handshake(ref message)) if message.contains("too many ChangeCipherSpec"))
                );
            } else {
                assert!(matches!(
                    result,
                    Err(Safari27TlsError::Protocol {
                        description: 10,
                        ..
                    })
                ));
            }
            let (mut fallback, mut origin) = loopback().await;
            origin.write_all(&wire).await.unwrap();
            assert!(
                crate::handshake::server::read_forwarded_server_hello_for_test(&mut fallback)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn read_server_hello_accepts_maximum_compat_ccs_then_handshake() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        let mut wire = Vec::new();
        for _ in 0..MAX_CHANGE_CIPHER_SPEC_RECORDS {
            wire.extend_from_slice(&change_cipher_spec());
        }
        let server_hello = valid_safari_server_hello();
        wire.extend_from_slice(&server_hello);
        peer.write_all(&wire).await.unwrap();
        drop(peer);

        assert_eq!(
            session.read_server_hello_record(&mut client).await.unwrap(),
            server_hello
        );
    }

    #[tokio::test]
    async fn read_server_hello_rejects_ccs_beyond_limit() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        let mut wire = Vec::new();
        for _ in 0..=MAX_CHANGE_CIPHER_SPEC_RECORDS {
            wire.extend_from_slice(&change_cipher_spec());
        }
        peer.write_all(&wire).await.unwrap();
        drop(peer);

        assert!(matches!(
            session.read_server_hello_record(&mut client).await,
            Err(Safari27TlsError::Handshake(ref m)) if m.contains("too many ChangeCipherSpec")
        ));
    }

    #[tokio::test]
    async fn read_server_hello_surfaces_plaintext_alert() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        peer.write_all(&tls_record(TLS_CONTENT_ALERT, &[2, 40]))
            .await
            .unwrap();
        drop(peer);
        assert!(matches!(
            session.read_server_hello_record(&mut client).await,
            Err(Safari27TlsError::Alert {
                level: 2,
                description: 40
            })
        ));
    }

    #[tokio::test]
    async fn read_encrypted_flight_accepts_max_ccs_and_partial_handshake_before_alert() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        let mut keys = app_keys();
        let mut peer_keys = app_keys();
        let mut transcript = HandshakeTranscript::new();
        let mut wire = Vec::new();
        for _ in 0..MAX_CHANGE_CIPHER_SPEC_RECORDS {
            wire.extend_from_slice(&change_cipher_spec());
        }
        // Two valid decrypted handshake bytes are a partial header, not an
        // alert. This also pins the inner-type AND length check: an OR here
        // would read these as a bogus alert.
        wire.extend_from_slice(
            &peer_keys
                .server_handshake
                .encrypt_record(TLS_RECORD_HANDSHAKE, &[0x08, 0x00])
                .unwrap(),
        );
        wire.extend_from_slice(&tls_record(TLS_CONTENT_ALERT, &[2, 40]));
        peer.write_all(&wire).await.unwrap();
        drop(peer);

        assert!(matches!(
            session
                .read_encrypted_server_flight(&mut client, &mut keys, &mut transcript)
                .await,
            Err(Safari27TlsError::Alert {
                level: 2,
                description: 40
            })
        ));
    }

    #[tokio::test]
    async fn read_encrypted_flight_rejects_ccs_beyond_limit() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        let mut keys = app_keys();
        let mut transcript = HandshakeTranscript::new();
        let mut wire = Vec::new();
        for _ in 0..=MAX_CHANGE_CIPHER_SPEC_RECORDS {
            wire.extend_from_slice(&change_cipher_spec());
        }
        peer.write_all(&wire).await.unwrap();
        drop(peer);
        assert!(matches!(
            session
                .read_encrypted_server_flight(&mut client, &mut keys, &mut transcript)
                .await,
            Err(Safari27TlsError::Handshake(ref m)) if m.contains("too many ChangeCipherSpec")
        ));
    }

    #[tokio::test]
    async fn read_encrypted_flight_surfaces_authenticated_alert() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        let mut keys = app_keys();
        let mut peer_keys = app_keys();
        let mut transcript = HandshakeTranscript::new();
        let record = peer_keys
            .server_handshake
            .encrypt_record(TLS_CONTENT_ALERT, &[2, 42])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);
        assert!(matches!(
            session
                .read_encrypted_server_flight(&mut client, &mut keys, &mut transcript)
                .await,
            Err(Safari27TlsError::Alert {
                level: 2,
                description: 42
            })
        ));
    }

    #[tokio::test]
    async fn read_encrypted_flight_rejects_short_authenticated_alert_without_panicking() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        let mut keys = app_keys();
        let mut peer_keys = app_keys();
        let mut transcript = HandshakeTranscript::new();
        let record = peer_keys
            .server_handshake
            .encrypt_record(TLS_CONTENT_ALERT, &[2])
            .unwrap();
        peer.write_all(&record).await.unwrap();
        drop(peer);
        assert!(matches!(
            session
                .read_encrypted_server_flight(&mut client, &mut keys, &mut transcript)
                .await,
            Err(Safari27TlsError::Handshake(ref m)) if m.contains("expected encrypted handshake")
        ));
    }

    #[tokio::test]
    async fn drain_post_handshake_accepts_clean_transport_close() {
        let mut session = test_session();
        let (mut client, peer) = loopback().await;
        let mut keys = app_keys();
        drop(peer);
        client.readable().await.unwrap();
        assert_eq!(
            session
                .drain_post_handshake(&mut client, &mut keys)
                .await
                .unwrap(),
            0
        );
    }

    #[test]
    fn clean_close_classification_rejects_other_io_errors() {
        use std::io::ErrorKind;

        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
        ] {
            assert!(is_clean_close(&std::io::Error::from(kind)), "{kind:?}");
        }
        for kind in [
            ErrorKind::InvalidData,
            ErrorKind::TimedOut,
            ErrorKind::PermissionDenied,
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::ConnectionAborted,
            ErrorKind::Other,
        ] {
            assert!(!is_clean_close(&std::io::Error::from(kind)), "{kind:?}");
        }
    }

    #[tokio::test]
    async fn drain_post_handshake_propagates_invalid_record_header() {
        let mut session = test_session();
        let (mut client, mut peer) = loopback().await;
        let mut keys = app_keys();
        // Too large for a TLS record, producing io::ErrorKind::InvalidData;
        // unlike EOF this is not a clean close.
        peer.write_all(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03, 0xff, 0xff])
            .await
            .unwrap();
        drop(peer);
        // The drain polls only ready data at a record boundary. Wait for the
        // injected header to reach this socket before exercising its rejection.
        client.readable().await.unwrap();
        assert!(matches!(
            session.drain_post_handshake(&mut client, &mut keys).await,
            Err(Safari27TlsError::Io(ref err)) if err.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn drain_post_handshake_timeout_requires_record_boundary() {
        let mut session = test_session();
        let (mut client, _silent_peer) = loopback().await;
        let mut keys = app_keys();
        assert_eq!(
            session
                .drain_post_handshake(&mut client, &mut keys)
                .await
                .unwrap(),
            0
        );

        let mut session = test_session();
        let (mut client, mut silent_peer) = loopback().await;
        let mut keys = app_keys();
        silent_peer
            .write_all(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03, 0x00, 0x10, 1])
            .await
            .unwrap();
        // Ensure the ready-only drain consumes the prefix so the outstanding
        // payload must time out rather than ending at an untouched boundary.
        client.readable().await.unwrap();
        assert!(matches!(
            session.drain_post_handshake(&mut client, &mut keys).await,
            Err(Safari27TlsError::Handshake(ref m))
                if m == "post-handshake drain timed out mid-record"
        ));
    }

    fn handshake_message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut message = vec![kind];
        push_u24(&mut message, body.len()).unwrap();
        message.extend_from_slice(body);
        message
    }

    fn certificate_request_body_with_signature_algorithms(data: &[u8]) -> Vec<u8> {
        let mut extensions = Vec::new();
        push_extension(&mut extensions, EXT_SIGNATURE_ALGORITHMS, data).unwrap();
        let mut request = vec![0];
        push_vec_u16(&mut request, &extensions).unwrap();
        request
    }

    fn certificate_request_body() -> Vec<u8> {
        certificate_request_body_with_signature_algorithms(&[0, 2, 4, 3])
    }

    #[tokio::test]
    async fn alert_before_a_server_hello_keeps_the_client_hello_record_version() {
        for (reply, description) in [
            (tls_record(TLS_RECORD_HANDSHAKE, &[2, 0, 0, 1, 0]), 50),
            (tls_record(TLS_RECORD_HANDSHAKE, &[1, 0, 0, 1, 0]), 10),
            (tls_record(TLS_RECORD_APPLICATION_DATA, &[1, 1]), 10),
            (vec![TLS_RECORD_HANDSHAKE, 3, 3, 0xff, 0xff], 22),
        ] {
            let (_, wire) = rejected_handshake(test_session(), &reply).await;
            assert_eq!(wire, [TLS_CONTENT_ALERT, 3, 1, 0, 2, 2, description]);
        }
    }

    #[tokio::test]
    async fn complete_sends_handshake_key_alert_on_corrupted_server_flight() {
        assert_encrypted_server_flight_alert(None, 20).await;
    }

    #[tokio::test]
    async fn complete_rejects_untrusted_chain_before_invalid_certificate_verify_and_finished() {
        // The generated self-signed chain is not trusted. Certificate failure
        // must take precedence over either later cryptographic error.
        for kind in [HANDSHAKE_CERTIFICATE_VERIFY, HANDSHAKE_FINISHED] {
            assert_encrypted_server_flight_alert(Some(kind), 46).await;
        }
    }

    async fn assert_encrypted_server_flight_alert(invalid_message: Option<u8>, description: u8) {
        let session = test_session();
        let server_key = X25519KeyPair::generate();
        let mut extensions = Vec::new();
        push_extension(
            &mut extensions,
            EXT_SUPPORTED_VERSIONS,
            &TLS13.to_be_bytes(),
        )
        .unwrap();
        let mut share = GROUP_X25519.to_be_bytes().to_vec();
        push_vec_u16(&mut share, &server_key.public).unwrap();
        push_extension(&mut extensions, EXT_KEY_SHARE, &share).unwrap();
        let mut server_hello = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x11; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &extensions,
        );
        let session_id = parse_server_hello(&server_hello).unwrap().session_id_range;
        server_hello[session_id].copy_from_slice(&session.sent_session_id);
        let mut transcript = HandshakeTranscript::new();
        transcript
            .push_handshake_record(&session.client_hello)
            .unwrap();
        transcript.push_handshake_record(&server_hello).unwrap();
        let shared = x25519_shared_secret(&server_key.private, &session.tls_x25519.public);
        let mut peer_keys =
            Tls13Keys::new(TlsCipherSuite::Aes128GcmSha256, &shared, &transcript).unwrap();
        let plaintext = if let Some(kind) = invalid_message {
            let (mut flight, _) =
                signed_server_flight_with_transcript(false, false, &peer_keys, &transcript);
            let mut offset = 0;
            loop {
                let length = u32::from_be_bytes([
                    0,
                    flight[offset + 1],
                    flight[offset + 2],
                    flight[offset + 3],
                ]) as usize;
                if flight[offset] == kind {
                    flight[offset + 4 + length - 1] ^= 1;
                    break;
                }
                offset += 4 + length;
            }
            flight
        } else {
            vec![0; 4]
        };
        let mut corrupted = peer_keys
            .server_handshake
            .encrypt_record(TLS_RECORD_HANDSHAKE, &plaintext)
            .unwrap();
        if invalid_message.is_none() {
            *corrupted.last_mut().unwrap() ^= 1;
        }
        let (error, wire) = rejected_handshake(session, &[server_hello, corrupted].concat()).await;
        assert_eq!(fatal_alert_description(&error), Some(description));
        let alert = wire.strip_prefix(change_cipher_spec().as_slice()).unwrap();
        assert_eq!(wire.len(), 30);
        let alert = peer_keys.client_handshake.decrypt_record(alert).unwrap();
        assert_eq!(alert.content_type, TLS_CONTENT_ALERT);
        assert_eq!(alert.plaintext, [2, description]);
    }

    #[test]
    fn fatal_alerts_do_not_respond_to_peer_alerts_or_transport_close() {
        assert_eq!(
            fatal_alert_description(&Safari27TlsError::Alert {
                level: 2,
                description: 40
            }),
            None
        );
        assert_eq!(
            fatal_alert_description(&Safari27TlsError::Io(io::Error::from(
                io::ErrorKind::UnexpectedEof
            ))),
            None
        );
        assert_eq!(
            fatal_alert_description(&Safari27TlsError::Certificate("untrusted".to_owned())),
            Some(46)
        );
    }

    #[test]
    fn fatal_alerts_map_protocol_decode_and_internal_failure_classes() {
        // These are terminal local TLS failures which must be reported to the
        // peer. Deleting either grouped match arm, or weakening the InvalidData
        // guard, makes the corresponding case fall through to `None`.
        for (error, expected) in [
            (Safari27TlsError::MissingServerHello, Some(10)),
            (Safari27TlsError::Unsupported("unsupported path"), Some(10)),
            (Safari27TlsError::Hkdf, Some(80)),
            (Safari27TlsError::MlKem, Some(80)),
            (
                Safari27TlsError::Io(io::Error::from(io::ErrorKind::InvalidData)),
                Some(22),
            ),
            (ServerHelloError::NotServerHello.into(), Some(10)),
            (ServerHelloError::NotHandshakeRecord.into(), Some(10)),
            (ServerHelloError::Truncated.into(), Some(50)),
        ] {
            assert_eq!(fatal_alert_description(&error), expected, "{error}");
        }
    }

    #[tokio::test]
    async fn delayed_http2_record_tail_survives_optional_first_byte_timeout() {
        for split in [2, 8] {
            let mut session = test_session();
            let mut keys = app_keys();
            let mut peer_keys = app_keys();
            let record = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, &h2_frame(0x4, 0x1, &[]))
                .unwrap();
            let (mut stream, mut peer) = loopback().await;
            peer.write_all(&record[..split]).await.unwrap();
            stream.readable().await.unwrap();
            let tail = async {
                skip_time(H2_SETTINGS_TIMEOUT + Duration::from_millis(100)).await;
                peer.write_all(&record[split..]).await.unwrap();
            };
            let (result, ()) = tokio::join!(
                session.await_http2_peer_settings(&mut stream, &mut keys),
                tail
            );
            result.unwrap();
            let next = peer_keys
                .server_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, b"sequence preserved")
                .unwrap();
            assert_eq!(
                keys.server_application
                    .decrypt_record(&next)
                    .unwrap()
                    .plaintext,
                b"sequence preserved"
            );
        }
    }

    #[test]
    fn certificate_request_rejects_bad_context_vectors_duplicates_and_order() {
        let valid = certificate_request_body();
        assert!(parse_certificate_request(&valid).is_ok());
        let mut nonempty_context = valid.clone();
        nonempty_context.splice(..1, [1, 0]);
        let mut trailing = valid.clone();
        trailing.push(0);
        let mut duplicate = valid.clone();
        duplicate.extend_from_slice(&valid[3..]);
        duplicate[1..3].copy_from_slice(&16_u16.to_be_bytes());
        for invalid in [vec![0, 0, 0], nonempty_context, trailing, duplicate] {
            assert!(parse_certificate_request(&invalid).is_err());
        }
        for flight in [
            ServerFlight::default(),
            ServerFlight {
                encrypted_extensions_seen: true,
                certificate_request_seen: true,
                ..ServerFlight::default()
            },
            ServerFlight {
                encrypted_extensions_seen: true,
                certificates: vec![vec![0xaa]],
                ..ServerFlight::default()
            },
            ServerFlight {
                encrypted_extensions_seen: true,
                certificate_verify_seen: true,
                ..ServerFlight::default()
            },
            authenticated_flight(),
        ] {
            let request = handshake_message(HANDSHAKE_CERTIFICATE_REQUEST, &valid);
            expect_unexpected_server_flight(request, flight, "CertificateRequest");
        }
    }

    #[test]
    fn certificate_request_rejects_each_malformed_signature_algorithm_shape() {
        // Empty, odd-length, and trailing-byte algorithm lists each make exactly
        // one malformed-shape guard term true. This pins both `||` operators:
        // replacing either with `&&` accepts one of these single-condition cases.
        for data in [vec![0, 0], vec![0, 1, 4], vec![0, 2, 4, 3, 0]] {
            let request = certificate_request_body_with_signature_algorithms(&data);
            let err = parse_certificate_request(&request).unwrap_err();
            assert!(
                matches!(
                    err,
                    Safari27TlsError::Handshake(ref message)
                        if message.contains("malformed CertificateRequest signature algorithms")
                ),
                "signature algorithms {data:?} must fail as malformed"
            );
        }
    }

    #[tokio::test]
    async fn requested_empty_client_certificate_is_hashed_before_finished() {
        let mut session = test_session();
        let mut keys = app_keys();
        let mut peer_keys = app_keys();
        let mut transcript = HandshakeTranscript::new();
        let server_finished_transcript = b"authenticated server flight";
        transcript.push(server_finished_transcript);
        let (mut stream, mut peer) = loopback().await;
        session
            .write_client_finished(&mut stream, &mut keys, &mut transcript, true)
            .await
            .unwrap();
        let mut reader = TlsRecordReader::new(&mut peer);
        assert_eq!(reader.read_record().await.unwrap(), change_cipher_spec());
        let certificate = peer_keys
            .client_handshake
            .decrypt_record(&reader.read_record().await.unwrap())
            .unwrap();
        assert_eq!(certificate.content_type, TLS_RECORD_HANDSHAKE);
        assert_eq!(
            certificate.plaintext,
            [HANDSHAKE_CERTIFICATE, 0, 0, 4, 0, 0, 0, 0]
        );
        let mut expected = HandshakeTranscript::new();
        expected.push(server_finished_transcript);
        expected.push(&certificate.plaintext);
        let finished = peer_keys
            .client_handshake
            .decrypt_record(&reader.read_record().await.unwrap())
            .unwrap();
        assert_eq!(
            finished.plaintext,
            finished_message(&peer_keys.client_finished_verify_data(&expected).unwrap())
        );
        expected.push(&finished.plaintext);
        assert_eq!(transcript.bytes(), expected.bytes());
    }

    /// Build a genuine TLS 1.3 signed server flight. The CertificateVerify
    /// signature covers the transcript at the precise pre-CV boundary; the
    /// Finished MAC covers the transcript including CV. This is an independent
    /// acceptance oracle, not just an error-path assertion.
    fn signed_server_flight(compressed: bool, request_certificate: bool) -> (Vec<u8>, Vec<u8>) {
        signed_server_flight_with_transcript(
            compressed,
            request_certificate,
            &app_keys(),
            &HandshakeTranscript::new(),
        )
    }

    fn signed_server_flight_with_transcript(
        compressed: bool,
        request_certificate: bool,
        keys: &Tls13Keys,
        initial_transcript: &HandshakeTranscript,
    ) -> (Vec<u8>, Vec<u8>) {
        use aws_lc_rs::{rand::SystemRandom, signature};
        let certified = rcgen::generate_simple_self_signed(vec!["example.com".to_owned()]).unwrap();
        let leaf = certified.cert.der().as_ref().to_vec();
        let mut transcript = HandshakeTranscript::new();
        transcript.push(initial_transcript.bytes());

        let ee = handshake_message(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0, 0]);
        transcript.push(&ee);
        let request = if request_certificate {
            handshake_message(HANDSHAKE_CERTIFICATE_REQUEST, &certificate_request_body())
        } else {
            Vec::new()
        };
        transcript.push(&request);
        let cert_body = certificate_body(&[&leaf]);
        let certificate = if compressed {
            let body = build_compressed_cert_body(cert_body.len(), &cert_body);
            handshake_message(HANDSHAKE_COMPRESSED_CERTIFICATE, &body)
        } else {
            handshake_message(HANDSHAKE_CERTIFICATE, &cert_body)
        };
        transcript.push(&certificate);

        let mut signed = vec![0x20; 64];
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        signed.push(0);
        signed.extend_from_slice(&keys.suite.digest(transcript.bytes()));
        let signer = signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &certified.key_pair.serialize_der(),
        )
        .unwrap();
        let sig = signer.sign(&SystemRandom::new(), &signed).unwrap();
        let mut verify_body = SIG_ECDSA_SECP256R1_SHA256.to_be_bytes().to_vec();
        push_vec_u16(&mut verify_body, sig.as_ref()).unwrap();
        let cert_verify = handshake_message(HANDSHAKE_CERTIFICATE_VERIFY, &verify_body);
        transcript.push(&cert_verify);
        let finished = finished_message(&keys.server_finished_verify_data(&transcript).unwrap());
        (
            [ee, request, certificate, cert_verify, finished].concat(),
            leaf,
        )
    }

    #[test]
    fn accepts_real_signed_uncompressed_and_compressed_server_flights() {
        for (compressed, requested) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let (mut wire, leaf) = signed_server_flight(compressed, requested);
            let mut transcript = HandshakeTranscript::new();
            let mut flight = ServerFlight::default();
            let mut keys = app_keys();
            let expected_transcript = wire.clone();
            process_unverified_server_flight(&mut wire, &mut flight, &mut transcript, &mut keys)
                .unwrap();
            assert!(flight.encrypted_extensions_seen);
            assert!(flight.certificate_verify_seen);
            assert!(flight.finished);
            assert_eq!(flight.certificate_request_seen, requested);
            assert_eq!(flight.certificates, vec![leaf]);
            assert!(wire.is_empty());
            assert_eq!(transcript.bytes(), expected_transcript);
        }
    }

    #[test]
    fn review_server_alpn_requires_exact_nonempty_selection() {
        for data in [
            vec![0, 3, 2, b'h', b'2', 0xff],
            vec![0, 6, 2, b'h', b'2', 2, b'h', b'3'],
            vec![0, 0],
            vec![0, 1, 0],
            vec![0, 3, 2, b'h'],
        ] {
            let mut extension = EXT_ALPN.to_be_bytes().to_vec();
            push_vec_u16(&mut extension, &data).unwrap();
            let mut keys = app_keys();
            let error = parse_encrypted_extensions(&u16_len_prefixed(&extension), &mut keys)
                .expect_err("malformed server ALPN must fail at its parsing boundary");
            assert_eq!(fatal_alert_description(&error), Some(50), "{data:?}");
            assert!(keys.negotiated_alpn.is_none());
        }
        for selected in [b"h2".as_slice(), b"http/1.1".as_slice()] {
            assert_eq!(
                parse_selected_alpn(&alpn_selection(selected)).unwrap(),
                selected
            );
        }
    }

    #[test]
    fn review_server_flight_requires_encrypted_extensions_before_certificates() {
        let body = certificate_body(&[&[0x30, 3, 2, 1, 0]]);
        for compressed in [false, true] {
            let mut message = if compressed {
                handshake_message(
                    HANDSHAKE_COMPRESSED_CERTIFICATE,
                    &build_compressed_cert_body(body.len(), &body),
                )
            } else {
                handshake_message(HANDSHAKE_CERTIFICATE, &body)
            };
            let mut flight = ServerFlight::default();
            let mut transcript = HandshakeTranscript::new();
            let error = process_unverified_server_flight(
                &mut message,
                &mut flight,
                &mut transcript,
                &mut app_keys(),
            )
            .expect_err("Certificate before EncryptedExtensions must fail immediately");
            assert_eq!(fatal_alert_description(&error), Some(10));
            assert!(flight.certificates.is_empty());
            assert!(transcript.bytes().is_empty());
        }
    }

    #[tokio::test]
    async fn review_server_chain_is_validated_before_waiting_for_certificate_verify() {
        for compressed in [false, true] {
            let (flight, _) = signed_server_flight(compressed, false);
            let mut certificate_end = 0;
            for _ in 0..2 {
                let length = u32::from_be_bytes([
                    0,
                    flight[certificate_end + 1],
                    flight[certificate_end + 2],
                    flight[certificate_end + 3],
                ]) as usize;
                certificate_end += 4 + length;
            }
            let mut session = test_session();
            let (mut stream, mut peer) = loopback().await;
            let mut peer_keys = app_keys();
            peer.write_all(
                &peer_keys
                    .server_handshake
                    .encrypt_record(TLS_RECORD_HANDSHAKE, &flight[..certificate_end])
                    .unwrap(),
            )
            .await
            .unwrap();
            let error = timeout(
                Duration::from_secs(2),
                session.read_encrypted_server_flight(
                    &mut stream,
                    &mut app_keys(),
                    &mut HandshakeTranscript::new(),
                ),
            )
            .await
            .expect("an untrusted chain must fail while the peer is silent")
            .err()
            .expect("the random self-signed chain is not trusted");
            assert!(matches!(error, Safari27TlsError::Certificate(_)));
            assert_eq!(fatal_alert_description(&error), Some(46));
        }
    }

    #[test]
    fn server_finished_rejects_complete_and_partial_same_record_tail() {
        for compressed in [false, true] {
            let (wire, _) = signed_server_flight(compressed, false);
            let mut clean = wire.clone();
            let mut flight = ServerFlight::default();
            process_unverified_server_flight(
                &mut clean,
                &mut flight,
                &mut HandshakeTranscript::new(),
                &mut app_keys(),
            )
            .unwrap();
            assert!(flight.finished && clean.is_empty());
            for tail in [
                vec![HANDSHAKE_NEW_SESSION_TICKET],
                post_handshake_ticket(&[], b"ticket", &[]),
            ] {
                let mut keys = app_keys();
                let mut peer_keys = app_keys();
                let record = peer_keys
                    .server_handshake
                    .encrypt_record(TLS_RECORD_HANDSHAKE, &[wire.clone(), tail].concat())
                    .unwrap();
                let mut plaintext = keys
                    .server_handshake
                    .decrypt_record(&record)
                    .unwrap()
                    .plaintext;
                let mut rejected = ServerFlight::default();
                let mut transcript = HandshakeTranscript::new();
                let error = process_unverified_server_flight(
                    &mut plaintext,
                    &mut rejected,
                    &mut transcript,
                    &mut keys,
                )
                .expect_err("Finished must end the encrypted record before the key change");
                assert_eq!(fatal_alert_description(&error), Some(10));
                assert!(!rejected.finished);
                assert!(transcript.bytes().len() < wire.len());
            }
        }
    }

    #[tokio::test]
    async fn ccs_records_reject_invalid_shapes_and_invalid_epochs() {
        for stage in 0..3 {
            for (body, protected) in [
                (vec![], false),
                (vec![2], false),
                (vec![1, 1], false),
                (vec![1], true),
                (vec![1], false),
            ] {
                if stage == 0 && !protected && body == [1] {
                    continue; // Valid compatibility CCS before peer Finished.
                }
                let mut session = test_session();
                let (mut stream, mut peer) = loopback().await;
                let mut keys = app_keys();
                let mut peer_keys = app_keys();
                let record = if protected {
                    let cipher = if stage == 0 {
                        &mut peer_keys.server_handshake
                    } else {
                        &mut peer_keys.server_application
                    };
                    cipher
                        .encrypt_record(TLS_RECORD_CHANGE_CIPHER_SPEC, &body)
                        .unwrap()
                } else {
                    tls_record(TLS_RECORD_CHANGE_CIPHER_SPEC, &body)
                };
                peer.write_all(&record).await.unwrap();
                drop(peer);
                stream.readable().await.unwrap();
                let error = timeout(Duration::from_secs(2), async {
                    if stage == 0 {
                        session
                            .read_encrypted_server_flight(
                                &mut stream,
                                &mut keys,
                                &mut HandshakeTranscript::new(),
                            )
                            .await
                            .err()
                    } else if stage == 1 {
                        session
                            .drain_post_handshake(&mut stream, &mut keys)
                            .await
                            .err()
                    } else {
                        keys.negotiated_alpn = Some(b"h2".to_vec());
                        session
                            .await_http2_peer_settings(&mut stream, &mut keys)
                            .await
                            .err()
                    }
                })
                .await
                .expect("invalid CCS must fail without another record")
                .expect("CCS cannot be accepted outside its compatibility window");
                assert_eq!(
                    fatal_alert_description(&error),
                    Some(10),
                    "stage={stage}, protected={protected}, body={body:?}"
                );
            }
        }
        let mut session = test_session();
        let (mut stream, mut peer) = loopback().await;
        let mut peer_keys = app_keys();
        let partial = peer_keys
            .server_handshake
            .encrypt_record(TLS_RECORD_HANDSHAKE, &[8, 0])
            .unwrap();
        peer.write_all(&[partial, change_cipher_spec()].concat())
            .await
            .unwrap();
        drop(peer);
        let error = session
            .read_encrypted_server_flight(
                &mut stream,
                &mut app_keys(),
                &mut HandshakeTranscript::new(),
            )
            .await
            .err()
            .expect("CCS cannot interrupt a fragmented handshake");
        assert_eq!(fatal_alert_description(&error), Some(10));
    }

    fn assert_rejected_server_certificate_body(body: &[u8]) {
        for compressed in [false, true] {
            let ee = handshake_message(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0, 0]);
            let certificate = if compressed {
                handshake_message(
                    HANDSHAKE_COMPRESSED_CERTIFICATE,
                    &build_compressed_cert_body(body.len(), body),
                )
            } else {
                handshake_message(HANDSHAKE_CERTIFICATE, body)
            };
            let mut wire = [ee.clone(), certificate].concat();
            let mut flight = ServerFlight::default();
            let mut transcript = HandshakeTranscript::new();
            let error = process_unverified_server_flight(
                &mut wire,
                &mut flight,
                &mut transcript,
                &mut app_keys(),
            )
            .expect_err("invalid Certificate must fail before storing or hashing it");
            assert_eq!(fatal_alert_description(&error), Some(50));
            assert!(flight.certificates.is_empty());
            assert!(!flight.certificate_verify_seen && !flight.finished);
            assert_eq!(transcript.bytes(), ee);
        }
    }

    #[test]
    fn review_server_certificate_rejects_context_in_both_encodings() {
        let valid = certificate_body(&[&[0x30, 3, 2, 1, 0]]);
        assert!(parse_certificate_body(&valid).is_ok());
        for context in [vec![0x61], vec![0x62; 255]] {
            let mut body = u8_len_prefixed(&context);
            body.extend_from_slice(&valid[1..]);
            assert_rejected_server_certificate_body(&body);
        }
    }

    #[test]
    fn review_server_certificate_rejects_empty_chain_and_entries() {
        for body in [certificate_body(&[]), certificate_body(&[&[]])] {
            assert_rejected_server_certificate_body(&body);
        }
    }

    #[test]
    fn review_certificate_verify_rejects_trailing_bytes_before_state_commit() {
        for compressed in [false, true] {
            let (wire, _) = signed_server_flight(compressed, false);
            let mut offset = 0;
            for _ in 0..2 {
                let length =
                    u32::from_be_bytes([0, wire[offset + 1], wire[offset + 2], wire[offset + 3]])
                        as usize;
                offset += 4 + length;
            }
            assert_eq!(wire[offset], HANDSHAKE_CERTIFICATE_VERIFY);
            let length =
                u32::from_be_bytes([0, wire[offset + 1], wire[offset + 2], wire[offset + 3]])
                    as usize;
            let end = offset + 4 + length;
            let mut valid = wire[..end].to_vec();
            let mut flight = ServerFlight::default();
            process_unverified_server_flight(
                &mut valid,
                &mut flight,
                &mut HandshakeTranscript::new(),
                &mut app_keys(),
            )
            .unwrap();
            assert!(flight.certificate_verify_seen && !flight.finished);
            for tail in [vec![0], vec![0xff; 17]] {
                let mut body = wire[offset + 4..end].to_vec();
                body.extend_from_slice(&tail);
                // Stop at CV: a later Finished MAC mismatch must not mask a
                // parser which accepted the signed prefix and ignored its tail.
                let mut malformed = [
                    wire[..offset].to_vec(),
                    handshake_message(HANDSHAKE_CERTIFICATE_VERIFY, &body),
                ]
                .concat();
                let mut transcript = HandshakeTranscript::new();
                let mut rejected = ServerFlight::default();
                let error = process_unverified_server_flight(
                    &mut malformed,
                    &mut rejected,
                    &mut transcript,
                    &mut app_keys(),
                )
                .expect_err("trailing CV input must fail before CV state is committed");
                assert_eq!(fatal_alert_description(&error), Some(50));
                assert!(!rejected.certificate_verify_seen && !rejected.finished);
                assert_eq!(transcript.bytes(), &wire[..offset]);
            }
        }
    }

    #[test]
    fn signed_server_flight_rejects_tampered_certificate_verify_signature() {
        let (mut wire, _) = signed_server_flight(false, false);
        let mut offset = 0;
        // Skip EncryptedExtensions and Certificate, then corrupt one byte of
        // CertificateVerify's DER signature while leaving all lengths intact.
        for _ in 0..2 {
            let len = ((wire[offset + 1] as usize) << 16)
                | ((wire[offset + 2] as usize) << 8)
                | wire[offset + 3] as usize;
            offset += 4 + len;
        }
        assert_eq!(wire[offset], HANDSHAKE_CERTIFICATE_VERIFY);
        wire[offset + 8] ^= 1; // first signature byte (after type, len, scheme, siglen)

        let mut transcript = HandshakeTranscript::new();
        let mut flight = ServerFlight::default();
        let mut keys = app_keys();
        assert!(matches!(
            process_unverified_server_flight(&mut wire, &mut flight, &mut transcript, &mut keys),
            Err(Safari27TlsError::Protocol {
                description: 51,
                ..
            })
        ));
        assert!(flight.encrypted_extensions_seen);
        assert!(!flight.certificates.is_empty());
        assert!(!flight.certificate_verify_seen);
        assert!(!flight.finished);
    }

    #[test]
    fn client_hello_uses_independent_x25519_keys_for_hybrid_and_standalone_shares() {
        // Real Safari 27 generates two independent X25519 keypairs for the
        // X25519MLKEM768 hybrid share and the standalone X25519 share. Reusing
        // the same 32 bytes in both is a 100%-TPR single-packet DPI tell.
        let server = X25519KeyPair::generate();
        let psk = b"0123456789abcdef0123456789abcdef";
        for _ in 0..8 {
            let session = Safari27TlsCamouflage
                .start("apple.com".to_owned(), psk, &server.public)
                .unwrap();

            let (_, exts) = split_client_hello(&session.client_hello);
            let ks_body = exts
                .iter()
                .find(|(ty, _)| *ty == EXT_KEY_SHARE)
                .map(|(_, body)| body.as_slice())
                .expect("ClientHello carries key_share");
            let mut c = TlsCursor::new(ks_body);
            let mut shares = TlsCursor::new(c.vec_u16().unwrap());
            assert_eq!(c.remaining(), 0);

            let mut hybrid_share = None;
            let mut standalone_share = None;
            while shares.remaining() > 0 {
                let group = shares.u16().unwrap();
                let data = shares.vec_u16().unwrap();
                if group == GROUP_X25519_MLKEM768 {
                    hybrid_share = Some(data.to_vec());
                } else if group == GROUP_X25519 {
                    standalone_share = Some(data.to_vec());
                }
            }
            let hybrid = hybrid_share.expect("X25519MLKEM768 share");
            let standalone = standalone_share.expect("standalone X25519 share");
            assert_eq!(hybrid.len(), MLKEM768_PUBLIC_KEY_LEN + X25519_KEY_LEN);
            assert_eq!(standalone.len(), X25519_KEY_LEN);

            let hybrid_x25519 = &hybrid[MLKEM768_PUBLIC_KEY_LEN..];
            assert_ne!(
                hybrid_x25519,
                standalone.as_slice(),
                "hybrid X25519MLKEM768 and standalone X25519 shares must use independent keys"
            );
            assert_eq!(hybrid_x25519, &session.tls_hybrid_x25519.public);
            assert_eq!(standalone.as_slice(), &session.tls_x25519.public);

            // ML-KEM-768 public key (first 1152 bytes) must carry valid FIPS 203
            // 12-bit polynomial coefficients strictly < 3329 (matching Safari 27).
            for triple in hybrid[..1152].as_chunks::<3>().0 {
                let c0 = u16::from(triple[0]) | ((u16::from(triple[1]) & 0x0f) << 8);
                let c1 = (u16::from(triple[1]) >> 4) | (u16::from(triple[2]) << 4);
                assert!(c0 < 3329 && c1 < 3329, "invalid ML-KEM-768 coefficient");
            }

            // Server-side ClientHello parser must still extract the standalone
            // X25519 key_share for v4 mask_ecdh recovery.
            let parsed = parse_client_hello(&session.client_hello).unwrap();
            assert_eq!(parsed.x25519_key_share, Some(session.tls_x25519.public));

            // Key agreement uses the matching private key for each group.
            let peer = X25519KeyPair::generate();
            let standalone_secret = session
                .tls_shared_secret(&server_hello_with(GROUP_X25519, peer.public.to_vec()))
                .unwrap();
            assert_eq!(
                &standalone_secret[..],
                &x25519_shared_secret(&peer.private, &session.tls_x25519.public)
            );

            let mut hybrid_server_share = vec![0_u8; MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN];
            hybrid_server_share[MLKEM768_CIPHERTEXT_LEN..].copy_from_slice(&peer.public);
            let hybrid_secret = session
                .tls_shared_secret(&server_hello_with(
                    GROUP_X25519_MLKEM768,
                    hybrid_server_share,
                ))
                .unwrap();
            assert_eq!(
                &hybrid_secret[32..64],
                &x25519_shared_secret(&peer.private, &session.tls_hybrid_x25519.public),
                "X25519MLKEM768 must agree using the hybrid share's own X25519 private key"
            );
            assert_ne!(
                &hybrid_secret[32..64],
                &x25519_shared_secret(&peer.private, &session.tls_x25519.public)
            );
        }
    }

    #[tokio::test]
    async fn write_client_finished_coalesces_ccs_and_finished_into_single_tcp_write() {
        use tokio::io::AsyncReadExt as _;

        // Production sockets enable TCP_NODELAY before handshake; real Safari 27
        // emits CCS (6B) + Finished (58B for SHA-256) as ONE 64-byte TCP write,
        // never a standalone 6-byte CCS packet.
        for (cert_requested, expected_records) in [(false, 2_usize), (true, 3_usize)] {
            let mut session = test_session();
            let mut keys = app_keys();
            let mut transcript = HandshakeTranscript::new();
            let (mut client, mut peer) = loopback().await;
            client.set_nodelay(true).unwrap();

            session
                .write_client_finished(&mut client, &mut keys, &mut transcript, cert_requested)
                .await
                .unwrap();

            let mut buf = [0_u8; 256];
            let n = timeout(Duration::from_secs(2), peer.read(&mut buf))
                .await
                .expect("coalesced second flight arrives promptly")
                .unwrap();
            let records = split_records(&buf[..n]);
            assert_eq!(
                records.len(),
                expected_records,
                "CCS and Finished must arrive coalesced in one write (got {n}B)"
            );
            assert_eq!(records[0].1, change_cipher_spec());
            if !cert_requested {
                // SHA-256 Finished = 5B hdr + (4 + 32 + 1 + 16) = 58B; + 6B CCS = 64B.
                assert_eq!(n, 64, "exact Safari 27 SHA-256 CCS+Finished segment length");
            }
            assert_eq!(session.tap.events.len(), expected_records);
        }
    }

    #[tokio::test]
    async fn hello_retry_coalesces_ccs_and_client_hello2_with_tls13_record_version() {
        use tokio::io::AsyncReadExt as _;

        let mut session = test_session();
        let hrr = hrr_record(GROUP_SECP256R1, &session.sent_session_id, Some(b"c00kie"));
        let mut transcript = HandshakeTranscript::new();
        transcript
            .push_handshake_record(&session.client_hello)
            .unwrap();
        let (mut client, mut peer) = loopback().await;
        client.set_nodelay(true).unwrap();

        let client_task = tokio::spawn(async move {
            let _ = session
                .retry_after_hello_retry_request(&mut client, &mut transcript, &hrr)
                .await;
            session
        });

        let mut buf = [0_u8; 4096];
        let n = timeout(Duration::from_secs(2), peer.read(&mut buf))
            .await
            .expect("coalesced HRR second flight arrives promptly")
            .unwrap();
        drop(peer);
        let _ = client_task.await.unwrap();

        let records = split_records(&buf[..n]);
        assert_eq!(
            records.len(),
            2,
            "CCS and ClientHello2 must arrive coalesced in one TCP write (got {n}B)"
        );
        assert_eq!(records[0].1, change_cipher_spec());
        assert_eq!(records[1].0, TLS_RECORD_HANDSHAKE);
        assert_eq!(
            &records[1].1[1..3],
            &TLS_RECORD_VERSION_TLS13,
            "RFC 8446 §5.1 requires legacy_record_version 0x0303 on ClientHello2 after HRR"
        );
    }

    #[tokio::test]
    async fn hello_retry_supports_cookie_only_and_rejects_no_change_hrr() {
        let mut session = test_session();
        let session_id = session.sent_session_id;

        // 1. HRR with neither key_share nor cookie causes no change -> alert 47.
        let mut no_change_exts = Vec::new();
        push_extension(
            &mut no_change_exts,
            EXT_SUPPORTED_VERSIONS,
            &TLS13.to_be_bytes(),
        )
        .unwrap();
        let mut no_change_body = Vec::new();
        no_change_body.extend_from_slice(&TLS12.to_be_bytes());
        no_change_body.extend_from_slice(hrr_random());
        no_change_body.push(session_id.len() as u8);
        no_change_body.extend_from_slice(&session_id);
        no_change_body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        no_change_body.push(0);
        push_vec_u16(&mut no_change_body, &no_change_exts).unwrap();
        let no_change_hrr =
            handshake_record(TLS12.to_be_bytes(), HANDSHAKE_SERVER_HELLO, &no_change_body).unwrap();
        assert!(matches!(
            parse_hello_retry_request(&no_change_hrr, &session_id),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            })
        ));

        // 2. Cookie-only HRR (no key_share) echoes cookie and preserves ClientHello1 key_share.
        let mut cookie_exts = Vec::new();
        push_extension(
            &mut cookie_exts,
            EXT_SUPPORTED_VERSIONS,
            &TLS13.to_be_bytes(),
        )
        .unwrap();
        let mut cookie_payload = Vec::new();
        push_vec_u16(&mut cookie_payload, b"stateless-cookie").unwrap();
        push_extension(&mut cookie_exts, EXT_COOKIE, &cookie_payload).unwrap();
        let mut cookie_body = Vec::new();
        cookie_body.extend_from_slice(&TLS12.to_be_bytes());
        cookie_body.extend_from_slice(hrr_random());
        cookie_body.push(session_id.len() as u8);
        cookie_body.extend_from_slice(&session_id);
        cookie_body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
        cookie_body.push(0);
        push_vec_u16(&mut cookie_body, &cookie_exts).unwrap();
        let cookie_hrr =
            handshake_record(TLS12.to_be_bytes(), HANDSHAKE_SERVER_HELLO, &cookie_body).unwrap();

        let parsed = parse_hello_retry_request(&cookie_hrr, &session_id).unwrap();
        assert_eq!(parsed.selected_group, None);
        assert_eq!(
            parsed.cookie.as_deref(),
            Some(b"stateless-cookie".as_slice())
        );

        // Drive retry against a ServerHello selecting standalone X25519 (from CH1).
        let peer_x25519 = X25519KeyPair::generate();
        let mut sh_exts = Vec::new();
        push_extension(&mut sh_exts, EXT_SUPPORTED_VERSIONS, &TLS13.to_be_bytes()).unwrap();
        let mut ks = GROUP_X25519.to_be_bytes().to_vec();
        push_vec_u16(&mut ks, &peer_x25519.public).unwrap();
        push_extension(&mut sh_exts, EXT_KEY_SHARE, &ks).unwrap();
        let mut final_sh = build_safari_server_hello(
            HANDSHAKE_SERVER_HELLO,
            TLS12,
            &[0x33; 32],
            32,
            TLS_AES_128_GCM_SHA256,
            0,
            &sh_exts,
        );
        let sid_range = parse_server_hello(&final_sh).unwrap().session_id_range;
        final_sh[sid_range].copy_from_slice(&session_id);

        let (mut client, mut peer) = loopback().await;
        peer.write_all(&final_sh).await.unwrap();
        let mut transcript = HandshakeTranscript::new();
        transcript
            .push_handshake_record(&session.client_hello)
            .unwrap();
        let (ch2, next_sh) = session
            .retry_after_hello_retry_request(&mut client, &mut transcript, &cookie_hrr)
            .await
            .unwrap();
        assert_eq!(next_sh, final_sh);
        assert!(session.retry_key_share.is_none());

        // Original key_share survived verbatim and the cookie was added.
        let (_, ch1_exts) = split_client_hello(&session.client_hello);
        let (_, ch2_exts) = split_client_hello(&ch2);
        let ch1_ks = ch1_exts.iter().find(|(t, _)| *t == EXT_KEY_SHARE).unwrap();
        let ch2_ks = ch2_exts.iter().find(|(t, _)| *t == EXT_KEY_SHARE).unwrap();
        assert_eq!(ch1_ks.1, ch2_ks.1);
        assert!(ch2_exts.iter().any(|(t, _)| *t == EXT_COOKIE));

        let parsed_sh = parse_safari_server_hello(&next_sh, &session_id).unwrap();
        assert_eq!(
            &session.tls_shared_secret(&parsed_sh).unwrap()[..],
            &x25519_shared_secret(&peer_x25519.private, &session.tls_x25519.public)
        );
    }

    #[test]
    fn tls_shared_secret_rejects_degenerate_zero_order_x25519_server_shares() {
        let session = test_session();
        // Low-order Curve25519 points that produce an all-zero X25519 shared secret.
        let small_order_points: [[u8; 32]; 3] = [
            [0_u8; 32],
            {
                let mut p = [0_u8; 32];
                p[0] = 1;
                p
            },
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
        ];
        for bad in small_order_points {
            assert!(
                matches!(
                    session.tls_shared_secret(&server_hello_with(GROUP_X25519, bad.to_vec())),
                    Err(Safari27TlsError::Protocol {
                        description: 47,
                        ..
                    })
                ),
                "standalone X25519 must reject low-order server share with illegal_parameter"
            );
            let mut hybrid = vec![0_u8; MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN];
            hybrid[MLKEM768_CIPHERTEXT_LEN..].copy_from_slice(&bad);
            assert!(
                matches!(
                    session.tls_shared_secret(&server_hello_with(GROUP_X25519_MLKEM768, hybrid)),
                    Err(Safari27TlsError::Protocol {
                        description: 47,
                        ..
                    })
                ),
                "X25519MLKEM768 must reject low-order X25519 half with illegal_parameter"
            );
        }
    }

    #[test]
    fn encrypted_extensions_validates_server_name_and_supported_groups_bodies() {
        // Non-empty server_name in EncryptedExtensions violates RFC 6066 §3.
        let mut bad_sni = EXT_SERVER_NAME.to_be_bytes().to_vec();
        bad_sni.extend_from_slice(&u16_len_prefixed(&[0x00]));
        assert!(parse_encrypted_extensions(&u16_len_prefixed(&bad_sni), &mut app_keys()).is_err());

        // Malformed supported_groups: empty list, odd list length, trailing byte.
        for bad_body in [
            vec![0x00, 0x00],
            vec![0x00, 0x03, 0x00, 0x1d, 0x00],
            vec![0x00, 0x02, 0x00, 0x1d, 0xff],
        ] {
            let mut ext = EXT_SUPPORTED_GROUPS.to_be_bytes().to_vec();
            ext.extend_from_slice(&u16_len_prefixed(&bad_body));
            assert!(
                parse_encrypted_extensions(&u16_len_prefixed(&ext), &mut app_keys()).is_err(),
                "malformed supported_groups {bad_body:?} must be rejected"
            );
        }
    }

    #[test]
    fn certificate_entry_extensions_accept_offered_and_reject_bad_or_unsolicited() {
        let cert_with_exts = |exts: &[u8]| {
            let mut entry = u24_len_prefixed(&[0x30, 3, 2, 1, 0]);
            entry.extend_from_slice(&u16_len_prefixed(exts));
            let mut body = u8_len_prefixed(&[]);
            body.extend_from_slice(&u24_len_prefixed(&entry));
            body
        };

        // Offered extensions (OCSP status_request + SCT) are accepted.
        let mut valid_exts = Vec::new();
        push_extension(&mut valid_exts, EXT_STATUS_REQUEST, &[1, 0, 0, 1, 0xaa]).unwrap();
        push_extension(
            &mut valid_exts,
            EXT_SIGNED_CERTIFICATE_TIMESTAMP,
            &[0, 2, 1, 2],
        )
        .unwrap();
        assert!(parse_certificate_body(&cert_with_exts(&valid_exts)).is_ok());

        // Duplicate status_request -> illegal_parameter (47).
        let mut dup_exts = Vec::new();
        push_extension(&mut dup_exts, EXT_STATUS_REQUEST, &[1]).unwrap();
        push_extension(&mut dup_exts, EXT_STATUS_REQUEST, &[1]).unwrap();
        assert!(matches!(
            parse_certificate_body(&cert_with_exts(&dup_exts)),
            Err(Safari27TlsError::Protocol {
                description: 47,
                ..
            })
        ));

        // Unsolicited extension (0xbeef / ALPN) -> unsupported_extension (110).
        for bad_ext in [0xbeef_u16, EXT_ALPN] {
            let mut unsolicited = Vec::new();
            push_extension(&mut unsolicited, bad_ext, &[]).unwrap();
            assert!(matches!(
                parse_certificate_body(&cert_with_exts(&unsolicited)),
                Err(Safari27TlsError::Protocol {
                    description: 110,
                    ..
                })
            ));
        }

        // Truncated extension framing inside CertificateEntry -> decode_error (50).
        let err = parse_certificate_body(&cert_with_exts(&[0x00, 0x05, 0x00, 0x10])).unwrap_err();
        assert_eq!(fatal_alert_description(&err), Some(50));
    }

    #[test]
    fn record_cipher_rejects_oversized_plaintext_and_seq_overflow() {
        let mut keys = app_keys();
        // Plaintext > 16384 -> record_overflow (22).
        let oversized = vec![0x42_u8; crate::tls::record::MAX_TLS_RECORD_PAYLOAD + 1];
        assert!(matches!(
            keys.client_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, &oversized),
            Err(Safari27TlsError::Protocol {
                description: 22,
                ..
            })
        ));

        // Craft an AEAD-valid TLS 1.3 record whose decrypted plaintext is 16385B
        // (16385 + 1 + 16 = 16402B <= 16640B ciphertext cap): decrypt_record must
        // reject with record_overflow (22) per RFC 8446 §5.2.
        let mut payload = vec![0x41_u8; crate::tls::record::MAX_TLS_RECORD_PAYLOAD + 1];
        payload.push(TLS_RECORD_APPLICATION_DATA);
        let encrypted_len = payload.len() + AEAD_TAG_LEN;
        let mut wire = Vec::with_capacity(5 + encrypted_len);
        wire.push(TLS_RECORD_APPLICATION_DATA);
        wire.extend_from_slice(&TLS_RECORD_VERSION_TLS13);
        wire.extend_from_slice(&(encrypted_len as u16).to_be_bytes());
        let aad = wire.clone();
        let nonce = keys.server_application.nonce();
        let cipher = Aes128Gcm::new_from_slice(&keys.server_application.key).unwrap();
        let tag = cipher
            .encrypt_in_place_detached((&nonce).into(), &aad, &mut payload)
            .unwrap();
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(&tag);
        assert!(matches!(
            keys.server_application.decrypt_record(&wire),
            Err(Safari27TlsError::Protocol {
                description: 22,
                ..
            })
        ));

        // Sequence counter at u64::MAX must fail closed rather than wrapping to 0.
        keys.client_application.seq = u64::MAX;
        assert!(matches!(
            keys.client_application
                .encrypt_record(TLS_RECORD_APPLICATION_DATA, b"hi"),
            Err(Safari27TlsError::Aead)
        ));
    }
}
