//! The hand-written TLS 1.3 client handshake state machine for QUIC.
//!
//! Transport-agnostic: it consumes/produces raw CRYPTO-stream handshake bytes and
//! emits [`KeyChange`]s with ParallaX-owned [`Keys`]. The hand-written QUIC
//! transport ([`crate::transport::udp::quic`]) drives it through this API.
//!
//! Flow (cold-start, no client auth, no 0-RTT):
//! 1. [`ClientHandshake::new`] generates the X25519 + ML-KEM-768 hybrid key share
//!    and the Safari-27 H3 ClientHello.
//! 2. [`write_handshake`] emits the ClientHello (Initial CRYPTO).
//! 3. [`read_handshake_at`] consumes the ServerHello (Initial), derives the handshake
//!    secrets; the next [`write_handshake`] returns [`KeyChange::Handshake`].
//! 4. [`read_handshake_at`] consumes EE / Certificate / CertificateVerify / Finished
//!    (Handshake CRYPTO), verifies the server Finished MAC, derives the 1-RTT and
//!    exporter secrets; the next [`write_handshake`] emits the client Finished and
//!    returns [`KeyChange::OneRtt`].
//!
//! [`write_handshake`]: ClientHandshake::write_handshake
//! [`read_handshake_at`]: ClientHandshake::read_handshake_at

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, ML_KEM_768};
use flate2::{Decompress, FlushDecompress, Status};
use rand::{rngs::OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::session::{x25519_shared_secret, X25519KeyPair};
use crate::tls::safari_shape::{GreaseSet, GROUP_X25519, GROUP_X25519_MLKEM768, X25519_KEY_LEN};

use super::client_hello::{build_client_hello, ClientHelloParams, ResumptionParams};
use super::keys::{DirectionalKeys, KeyPair, Keys, PacketKey};
use super::schedule::{
    binder_finished_key, client_early_traffic_secret, early_secret_from_psk, initial_keys,
    psk_binder, resumption_psk, KeySchedule,
};
use super::suite::CipherSuite;
use super::ticket::{decode_new_session_ticket, ClientTicket};
use super::{
    ClientConfig, CryptoLevel, QuicTlsError, Side, ALERT_BAD_CERTIFICATE, ALERT_DECODE_ERROR,
    ALERT_DECRYPT_ERROR, ALERT_ILLEGAL_PARAMETER, ALERT_MISSING_EXTENSION,
    ALERT_UNEXPECTED_MESSAGE, ALERT_UNSUPPORTED_EXTENSION, QUIC_VERSION_V1,
};

const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HANDSHAKE_CERTIFICATE: u8 = 0x0b;
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 0x0f;
const HANDSHAKE_FINISHED: u8 = 0x14;
const HANDSHAKE_COMPRESSED_CERTIFICATE: u8 = 0x19;
const HANDSHAKE_NEW_SESSION_TICKET: u8 = 0x04;

const EXT_ALPN: u16 = 0x0010;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
const EXT_EARLY_DATA: u16 = 0x002a;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_COOKIE: u16 = 0x002c;

const TLS13_LEGACY_VERSION: u16 = 0x0303;
const TLS13_SELECTED_VERSION: u16 = 0x0304;
const CERT_COMPRESSION_ZLIB: u16 = 0x0001;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// Cap on one (unauthenticated, at this stage) handshake message. Must exceed the
/// decompressed-cert cap plus framing while bounding the memory a malicious cover
/// origin can force from a single length field. Mirrors the TCP path.
const MAX_HANDSHAKE_MESSAGE: usize = 512 * 1024;
/// Cap on a decompressed certificate chain (RFC 8879). Real chains are a few KiB.
const MAX_DECOMPRESSED_CERT_CHAIN: usize = 256 * 1024;

/// HelloRetryRequest sentinel random (RFC 8446 §4.1.3).
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// A change of QUIC packet-protection keys, emitted by [`ClientHandshake::write_handshake`].
pub enum KeyChange {
    /// A HelloRetryRequest rejects previously queued 0-RTT data.
    RejectZeroRtt,
    /// Install 0-RTT (early-data) write keys. Emitted right after the resumption
    /// ClientHello so the transport can send 0-RTT application data before the
    /// handshake completes. Only `keys.local` is meaningful on the client (0-RTT is
    /// client→server only); the server installs `keys.remote` to open it.
    ZeroRtt { keys: Keys },
    /// Install Handshake-space keys.
    Handshake { keys: Keys },
    /// Install 1-RTT (Data-space) keys; the handshake is now complete.
    OneRtt { keys: Keys },
}

/// What the inbound state machine expects next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadState {
    ServerHello,
    EncryptedExtensions,
    Certificate,
    CertificateVerify,
    Finished,
    Complete,
}

/// The TLS 1.3 client handshake.
pub struct ClientHandshake {
    config: Arc<ClientConfig>,
    server_name: String,

    // Client key-exchange material: independent X25519 keypairs for the hybrid
    // `X25519MLKEM768` share (also bound to the auth marker) and standalone `X25519`.
    x25519: X25519KeyPair,
    standalone_x25519: X25519KeyPair,
    mlkem_secret: Zeroizing<Vec<u8>>,

    // Outbound sequencing.
    client_hello: Vec<u8>,
    client_hello_sent: bool,
    pending_handshake_keys: Option<Keys>,
    pending_client_finished: Option<Vec<u8>>,
    pending_1rtt_keys: Option<Keys>,
    handshake_complete: bool,

    // Inbound, strictly isolated per QUIC encryption level (RFC 9001 §4.1.3).
    inbound: [Vec<u8>; 3],
    read_state: ReadState,
    failed_alert: Option<u8>,
    notified_handshake_data: bool,

    // Negotiated state.
    suite: Option<CipherSuite>,
    schedule: Option<KeySchedule>,
    transcript: Vec<u8>,
    server_certs: Vec<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    peer_transport_params: Option<Vec<u8>>,

    // 0-RTT resumption state (all inert for a cold-start handshake).
    /// The resumption PSK offered in `pre_shared_key`; `Some` only when resuming.
    /// Fed into the key schedule iff the server accepts the PSK (`psk_accepted`).
    resumption_psk: Option<Zeroizing<Vec<u8>>>,
    /// A retry binder uses the ticket's hash even if HRR chooses another hash.
    resumption_suite: Option<CipherSuite>,
    /// The original obfuscated age and monotonic epoch used to age a retry offer.
    resumption_age: Option<(u32, std::time::Instant)>,
    /// 0-RTT write keys, queued to emit as [`KeyChange::ZeroRtt`] after the CH.
    pending_0rtt_keys: Option<Keys>,
    /// The server echoed `pre_shared_key` in ServerHello — the PSK was accepted, so
    /// the handshake is a resumption (no Certificate / CertificateVerify follow).
    psk_accepted: bool,
    /// The server echoed `early_data` in EncryptedExtensions — 0-RTT was accepted.
    early_data_accepted: bool,
    /// A resumption ticket parsed from a post-handshake NewSessionTicket, awaiting
    /// [`Self::take_session_ticket`]. `None` until one arrives.
    pending_session_ticket: Option<ClientTicket>,
    retry_suite: Option<CipherSuite>,
    retry_key: Option<(u16, aws_lc_rs::agreement::PrivateKey)>,
    reject_0rtt: bool,
}

impl ClientHandshake {
    /// Build a fresh (cold-start) client handshake for `server_name`, carrying
    /// `transport_params` (the opaque QUIC 0x39 blob). See [`Self::new_resumption`]
    /// for the 0-RTT variant.
    pub fn new(
        config: Arc<ClientConfig>,
        version: u32,
        server_name: &str,
        transport_params: Vec<u8>,
        marker_dcid: &[u8],
    ) -> Result<Self, QuicTlsError> {
        Self::new_inner(
            config,
            version,
            server_name,
            transport_params,
            marker_dcid,
            None,
            0,
        )
    }

    /// Build a 0-RTT resumption client handshake: it offers `ticket` via
    /// `pre_shared_key` + `early_data` and derives the 0-RTT write keys (emitted as
    /// [`KeyChange::ZeroRtt`] after the ClientHello). `now_ms` is the current Unix
    /// time in milliseconds, for `obfuscated_ticket_age`.
    pub(crate) fn new_resumption(
        config: Arc<ClientConfig>,
        version: u32,
        server_name: &str,
        transport_params: Vec<u8>,
        marker_dcid: &[u8],
        ticket: &ClientTicket,
        now_ms: u64,
    ) -> Result<Self, QuicTlsError> {
        Self::new_inner(
            config,
            version,
            server_name,
            transport_params,
            marker_dcid,
            Some(ticket),
            now_ms,
        )
    }

    fn new_inner(
        config: Arc<ClientConfig>,
        version: u32,
        server_name: &str,
        transport_params: Vec<u8>,
        marker_dcid: &[u8],
        ticket: Option<&ClientTicket>,
        now_ms: u64,
    ) -> Result<Self, QuicTlsError> {
        if version != QUIC_VERSION_V1 {
            return Err(QuicTlsError::UnsupportedVersion);
        }
        if server_name.is_empty() {
            return Err(QuicTlsError::InvalidServerName("empty SNI".into()));
        }

        let x25519 = X25519KeyPair::generate();
        let standalone_x25519 = X25519KeyPair::generate();
        let mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| QuicTlsError::Crypto("ML-KEM-768 keygen".into()))?;
        let mlkem_public = mlkem_dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .map_err(|_| QuicTlsError::Crypto("ML-KEM-768 public key".into()))?
            .as_ref()
            .to_vec();
        let mlkem_secret = Zeroizing::new(
            mlkem_dk
                .key_bytes()
                .map_err(|_| QuicTlsError::Crypto("ML-KEM-768 secret key".into()))?
                .as_ref()
                .to_vec(),
        );

        let mut grease_seed = [0_u8; 6];
        OsRng.fill_bytes(&mut grease_seed);
        let grease = GreaseSet::from_seed(grease_seed);
        // `ClientHello.random`: a covert auth marker when a marker config is present
        // (so the server's datagram-zero fork recognises a real ParallaX client and
        // terminates locally, splicing everything else to the origin), otherwise a
        // pure-random value (the cold-start shape). The marker is itself uniformly
        // pseudo-random, so the wire shape is identical either way. ECDH binds the
        // per-connection ephemeral key share; `marker_dcid` (the first Initial's
        // Destination Connection ID, == the carrier `offer_id`) binds the marker to
        // this connection's routing identity, so a captured marker lifted onto a
        // different DCID fails to verify (issue #74).
        let mut random = [0_u8; 32];
        match &config.marker {
            Some(m) => {
                let ss = zeroize::Zeroizing::new(crate::crypto::session::x25519_shared_secret(
                    &x25519.private,
                    &m.server_static_public,
                ));
                let mut nonce = [0_u8; 12];
                OsRng.fill_bytes(&mut nonce);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                random = crate::crypto::quic_marker::seal(
                    &m.psk,
                    &ss,
                    server_name.as_bytes(),
                    marker_dcid,
                    now,
                    &nonce,
                );
            }
            None => OsRng.fill_bytes(&mut random),
        }

        let mut resumption_psk = None;
        let mut resumption_suite = None;
        let resumption_age = ticket.map(|ticket| {
            (
                ticket.obfuscated_ticket_age(now_ms),
                std::time::Instant::now(),
            )
        });
        let mut pending_0rtt_keys = None;
        let client_hello = if let Some(t) = ticket {
            // 0-RTT: derive the early secret + binder finished key, build the
            // resumption ClientHello (early_data + trailing pre_shared_key with a
            // valid binder), then derive the 0-RTT write keys from
            // client_early_traffic_secret over that exact ClientHello.
            let suite = CipherSuite::from_u16(t.suite)?;
            let early = early_secret_from_psk(suite, &t.psk);
            let fk = binder_finished_key(suite, &early)?;
            let ch = build_client_hello(&ClientHelloParams {
                server_name,
                alpn_protocols: &config.alpn_protocols,
                x25519_public: &x25519.public,
                standalone_x25519_public: &standalone_x25519.public,
                mlkem768_public: &mlkem_public,
                transport_params: &transport_params,
                grease,
                random: &random,
                resumption: Some(ResumptionParams {
                    ticket: t.ticket.as_slice(),
                    obfuscated_ticket_age: t.obfuscated_ticket_age(now_ms),
                    binder_finished_key: fk.as_slice(),
                    suite,
                }),
            })?;
            let cet = client_early_traffic_secret(suite, &early, &suite.digest(&ch))?;
            pending_0rtt_keys = Some(Keys {
                local: DirectionalKeys::from_secret(suite, &cet)?,
                remote: DirectionalKeys::from_secret(suite, &cet)?,
            });
            resumption_psk = Some(Zeroizing::new(t.psk.to_vec()));
            resumption_suite = Some(suite);
            ch
        } else {
            build_client_hello(&ClientHelloParams {
                server_name,
                alpn_protocols: &config.alpn_protocols,
                x25519_public: &x25519.public,
                standalone_x25519_public: &standalone_x25519.public,
                mlkem768_public: &mlkem_public,
                transport_params: &transport_params,
                grease,
                random: &random,
                resumption: None,
            })?
        };

        let transcript = client_hello.clone();

        Ok(Self {
            config,
            server_name: server_name.to_owned(),
            x25519,
            standalone_x25519,
            mlkem_secret,
            client_hello,
            client_hello_sent: false,
            pending_handshake_keys: None,
            pending_client_finished: None,
            pending_1rtt_keys: None,
            handshake_complete: false,
            inbound: [Vec::new(), Vec::new(), Vec::new()],
            read_state: ReadState::ServerHello,
            failed_alert: None,
            notified_handshake_data: false,
            suite: None,
            schedule: None,
            transcript,
            server_certs: Vec::new(),
            alpn: None,
            peer_transport_params: None,
            resumption_psk,
            resumption_suite,
            resumption_age,
            pending_0rtt_keys,
            psk_accepted: false,
            early_data_accepted: false,
            pending_session_ticket: None,
            retry_suite: None,
            retry_key: None,
            reject_0rtt: false,
        })
    }

    /// Derive the Initial-space keys for `dst_cid` (RFC 9001 §5.2).
    pub fn initial_keys(&self, dst_cid: &[u8], side: Side) -> Keys {
        initial_keys(dst_cid, side)
    }

    /// Whether the handshake is still in progress (false once the client Finished
    /// + 1-RTT keys have been emitted).
    pub fn is_handshaking(&self) -> bool {
        !self.handshake_complete
    }

    /// The negotiated ALPN protocol, once EncryptedExtensions has been processed.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The peer's raw QUIC transport-parameters blob, once EE has been processed.
    pub fn peer_transport_parameters(&self) -> Option<&[u8]> {
        self.peer_transport_params.as_deref()
    }

    /// Whether the server accepted 0-RTT (echoed `early_data` in EncryptedExtensions).
    /// Meaningful only on a resumption handshake; always false for cold-start.
    pub fn is_early_data_accepted(&self) -> bool {
        self.early_data_accepted
    }

    /// The server certificate chain (DER), once Certificate has been processed.
    pub fn peer_certificates(&self) -> Option<&[Vec<u8>]> {
        if self.server_certs.is_empty() {
            None
        } else {
            Some(&self.server_certs)
        }
    }

    /// Append outgoing CRYPTO bytes to `out`; return a [`KeyChange`] when crossing
    /// into the next packet-number space (Handshake, then 1-RTT), else `None`.
    pub fn write_handshake(&mut self, out: &mut Vec<u8>) -> Option<KeyChange> {
        if self.failed_alert.is_some() {
            return None;
        }
        if self.reject_0rtt {
            self.reject_0rtt = false;
            return Some(KeyChange::RejectZeroRtt);
        }
        if !self.client_hello_sent {
            out.extend_from_slice(&self.client_hello);
            self.client_hello_sent = true;
            // Initial keys are derived via `initial_keys`, not returned here.
            return None;
        }
        if let Some(keys) = self.pending_0rtt_keys.take() {
            // 0-RTT write keys, emitted right after the resumption ClientHello so
            // the transport can send early data before the handshake completes.
            return Some(KeyChange::ZeroRtt { keys });
        }
        if let Some(keys) = self.pending_handshake_keys.take() {
            return Some(KeyChange::Handshake { keys });
        }
        if let Some(finished) = self.pending_client_finished.take() {
            out.extend_from_slice(&finished);
            let keys = self
                .pending_1rtt_keys
                .take()
                .expect("1-RTT keys are derived together with the client Finished");
            self.handshake_complete = true;
            return Some(KeyChange::OneRtt { keys });
        }
        None
    }

    /// Return the next 1-RTT packet-key generation for a key update (RFC 9001 §6).
    pub fn next_1rtt_keys(&mut self) -> Result<KeyPair<PacketKey>, QuicTlsError> {
        self.schedule
            .as_mut()
            .ok_or_else(|| QuicTlsError::Crypto("key update before key schedule".into()))?
            .next_1rtt_packet_keys()
    }

    /// RFC 5705 exporter; available once the handshake completes.
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), QuicTlsError> {
        self.schedule
            .as_ref()
            .ok_or_else(|| QuicTlsError::Crypto("exporter before handshake".into()))?
            .export_keying_material(out, label, context)
    }

    /// `resumption_master_secret` over the transcript through the client Finished
    /// (RFC 8446 §7.1). Available only after [`Self::write_handshake`] has emitted
    /// the client Finished (already included in the cached transcript). The per-ticket PSK
    /// the client stores is [`super::schedule::resumption_psk`] of this secret.
    pub fn resumption_master_secret(&self) -> Result<Zeroizing<Vec<u8>>, QuicTlsError> {
        if !self.handshake_complete {
            return Err(QuicTlsError::Crypto(
                "resumption master before client Finished".into(),
            ));
        }
        let schedule = self
            .schedule
            .as_ref()
            .ok_or_else(|| QuicTlsError::Crypto("resumption master before schedule".into()))?;
        schedule.resumption_master_secret()
    }

    /// Parse a post-handshake NewSessionTicket and store a [`ClientTicket`] for a
    /// future 0-RTT resumption. A ticket without early-data permission is ignored
    /// because this cache is only used for 0-RTT. Invalid QUIC early-data limits
    /// are a connection error (RFC 9001 §4.6.1).
    fn store_session_ticket(&mut self, body: &[u8]) -> Result<(), QuicTlsError> {
        let nst = decode_new_session_ticket(body)?;
        if nst.max_early_data.is_none() {
            return Ok(());
        }
        let (Some(suite), Some(alpn)) = (self.suite, self.alpn.clone()) else {
            return Ok(());
        };
        let Ok(res_master) = self.resumption_master_secret() else {
            return Ok(());
        };
        let Ok(psk) = resumption_psk(suite, &res_master, &nst.nonce) else {
            return Ok(());
        };
        self.pending_session_ticket = Some(ClientTicket {
            ticket: nst.ticket,
            psk,
            suite: suite.to_u16(),
            alpn,
            peer_transport_params: self.peer_transport_params.clone().unwrap_or_default(),
            age_add: nst.age_add,
            lifetime_secs: nst.lifetime_secs,
            received_at_ms: 0,
        });
        Ok(())
    }

    /// Take the stored resumption ticket (if a NewSessionTicket was received),
    /// stamping `now_ms` (Unix ms) as its ticket-age epoch.
    pub(crate) fn take_session_ticket(&mut self, now_ms: u64) -> Option<ClientTicket> {
        let mut t = self.pending_session_ticket.take()?;
        t.received_at_ms = now_ms;
        Some(t)
    }

    fn expected_crypto_level(&self) -> CryptoLevel {
        match self.read_state {
            ReadState::ServerHello => CryptoLevel::Initial,
            ReadState::EncryptedExtensions
            | ReadState::Certificate
            | ReadState::CertificateVerify
            | ReadState::Finished => CryptoLevel::Handshake,
            ReadState::Complete => CryptoLevel::OneRtt,
        }
    }

    /// Feed reassembled CRYPTO-stream bytes carrying the QUIC encryption level
    /// of the packet that delivered them (RFC 9001 §4.1.3). Returns `Ok(true)`
    /// the first time handshake data (ALPN / completion) becomes available.
    pub fn read_handshake_at(
        &mut self,
        level: CryptoLevel,
        data: &[u8],
    ) -> Result<bool, QuicTlsError> {
        if let Some(description) = self.failed_alert {
            return Err(QuicTlsError::alert(
                description,
                "TLS session already failed",
            ));
        }
        let result = self.read_handshake_at_inner(level, data);
        if let Err(error) = &result {
            self.failed_alert = Some(error.alert_description().unwrap_or(80));
            for buf in &mut self.inbound {
                buf.clear();
            }
            self.pending_0rtt_keys = None;
            self.pending_handshake_keys = None;
            self.pending_client_finished = None;
            self.pending_1rtt_keys = None;
            self.pending_session_ticket = None;
        }
        result
    }

    /// Test-only helper for unit tests that pass combined handshake flights
    /// without QUIC packet-space framing. Routes each message at the current
    /// state's expected encryption level.
    #[cfg(test)]
    pub fn read_handshake(&mut self, data: &[u8]) -> Result<bool, QuicTlsError> {
        let mut remaining = data;
        let mut newly_ready = false;
        while !remaining.is_empty() {
            let level = self.expected_crypto_level();
            let idx = level as usize;
            let buffered = self.inbound[idx].len();
            let take = if buffered >= 4 {
                let len = ((self.inbound[idx][1] as usize) << 16)
                    | ((self.inbound[idx][2] as usize) << 8)
                    | (self.inbound[idx][3] as usize);
                (4 + len).saturating_sub(buffered).min(remaining.len())
            } else if buffered + remaining.len() >= 4 {
                let mut hdr = [0u8; 4];
                hdr[..buffered].copy_from_slice(&self.inbound[idx]);
                hdr[buffered..].copy_from_slice(&remaining[..4 - buffered]);
                let len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | (hdr[3] as usize);
                if len > MAX_HANDSHAKE_MESSAGE {
                    remaining.len()
                } else {
                    (4 + len).saturating_sub(buffered).min(remaining.len())
                }
            } else {
                remaining.len()
            };
            newly_ready |= self.read_handshake_at(level, &remaining[..take])?;
            remaining = &remaining[take..];
        }
        Ok(newly_ready)
    }

    fn read_handshake_at_inner(
        &mut self,
        level: CryptoLevel,
        data: &[u8],
    ) -> Result<bool, QuicTlsError> {
        if data.is_empty() {
            return Ok(false);
        }
        let idx = level as usize;
        if self.inbound[..idx].iter().any(|buf| !buf.is_empty()) {
            return Err(QuicTlsError::alert(
                ALERT_UNEXPECTED_MESSAGE,
                "incomplete handshake message across encryption levels",
            ));
        }
        if level != self.expected_crypto_level() {
            return Err(QuicTlsError::alert(
                ALERT_UNEXPECTED_MESSAGE,
                format!(
                    "unexpected CRYPTO data at {level:?}, expected {:?}",
                    self.expected_crypto_level()
                ),
            ));
        }
        self.inbound[idx].extend_from_slice(data);
        let mut newly_ready = false;
        loop {
            if self.inbound[idx].is_empty() {
                break;
            }
            if level != self.expected_crypto_level() {
                return Err(QuicTlsError::alert(
                    ALERT_UNEXPECTED_MESSAGE,
                    format!(
                        "unexpected trailing CRYPTO bytes at {level:?}, expected {:?}",
                        self.expected_crypto_level()
                    ),
                ));
            }
            if self.inbound[idx].len() < 4 {
                break;
            }
            let len = ((self.inbound[idx][1] as usize) << 16)
                | ((self.inbound[idx][2] as usize) << 8)
                | (self.inbound[idx][3] as usize);
            if len > MAX_HANDSHAKE_MESSAGE {
                return Err(QuicTlsError::alert(
                    ALERT_DECODE_ERROR,
                    "handshake message exceeds maximum",
                ));
            }
            if self.inbound[idx].len() < 4 + len {
                break;
            }
            let message = self.inbound[idx][..4 + len].to_vec();
            self.inbound[idx].drain(..4 + len);
            self.process_message(&message)?;
            // Handshake data is "ready" once EncryptedExtensions has been processed
            // (the negotiated ALPN + peer transport parameters are then available),
            // or once the handshake completes. Keyed on `peer_transport_params`
            // rather than ALPN so the signal still fires if no ALPN was offered.
            if !self.notified_handshake_data
                && (self.peer_transport_params.is_some() || !self.is_handshaking())
            {
                self.notified_handshake_data = true;
                newly_ready = true;
            }
        }
        Ok(newly_ready)
    }

    fn process_message(&mut self, message: &[u8]) -> Result<(), QuicTlsError> {
        let msg_type = message[0];
        let body = &message[4..];
        match (self.read_state, msg_type) {
            (ReadState::ServerHello, HANDSHAKE_SERVER_HELLO) => {
                if body.get(2..34) == Some(HRR_RANDOM.as_slice()) {
                    return self.handle_hello_retry_request(message);
                }
                // Append BEFORE deriving: the handshake secrets hash over
                // ClientHello..ServerHello (ServerHello included).
                self.transcript.extend_from_slice(message);
                self.handle_server_hello(body)?;
                self.read_state = ReadState::EncryptedExtensions;
                Ok(())
            }
            (ReadState::EncryptedExtensions, HANDSHAKE_ENCRYPTED_EXTENSIONS) => {
                self.handle_encrypted_extensions(body)?;
                self.transcript.extend_from_slice(message);
                // A resumed handshake (PSK accepted) sends no Certificate /
                // CertificateVerify — the next message is the server Finished.
                self.read_state = if self.psk_accepted {
                    ReadState::Finished
                } else {
                    ReadState::Certificate
                };
                Ok(())
            }
            (ReadState::Certificate, HANDSHAKE_CERTIFICATE) => {
                self.server_certs = parse_certificate_body(body)?;
                self.verify_cert_chain()?;
                self.transcript.extend_from_slice(message);
                self.read_state = ReadState::CertificateVerify;
                Ok(())
            }
            (ReadState::Certificate, HANDSHAKE_COMPRESSED_CERTIFICATE) => {
                self.server_certs = parse_compressed_certificate_body(body)?;
                self.verify_cert_chain()?;
                self.transcript.extend_from_slice(message);
                self.read_state = ReadState::CertificateVerify;
                Ok(())
            }
            (ReadState::CertificateVerify, HANDSHAKE_CERTIFICATE_VERIFY) => {
                // The CertificateVerify signature is over ClientHello..Certificate
                // (CertificateVerify EXCLUDED), so verify BEFORE appending.
                self.handle_certificate_verify(body)?;
                self.transcript.extend_from_slice(message);
                self.read_state = ReadState::Finished;
                Ok(())
            }
            (ReadState::Finished, HANDSHAKE_FINISHED) => {
                // The server Finished MAC is over ClientHello..CertificateVerify
                // (server Finished EXCLUDED); the handler verifies, then appends it
                // and derives the 1-RTT/exporter secrets over the included hash.
                self.handle_server_finished(body, message)?;
                self.read_state = ReadState::Complete;
                Ok(())
            }
            // Post-handshake NewSessionTicket (1-RTT CRYPTO): parse + store a
            // resumption ticket for a future 0-RTT connection.
            (ReadState::Complete, HANDSHAKE_NEW_SESSION_TICKET) => self.store_session_ticket(body),
            (state, ty) => Err(QuicTlsError::alert(
                ALERT_UNEXPECTED_MESSAGE,
                format!("unexpected handshake message {ty:#04x} in state {state:?}"),
            )),
        }
    }

    fn handle_hello_retry_request(&mut self, message: &[u8]) -> Result<(), QuicTlsError> {
        use crate::tls::safari_shape::{GROUP_SECP256R1, GROUP_SECP384R1, GROUP_SECP521R1};
        use aws_lc_rs::agreement;
        if self.retry_suite.is_some() {
            return Err(QuicTlsError::alert(
                ALERT_UNEXPECTED_MESSAGE,
                "second HelloRetryRequest",
            ));
        }
        let hrr = parse_server_hello_body(&message[4..], self.resumption_psk.is_some())?;
        let mut replacement = None;
        if hrr.key_share_group != 0 {
            let algorithm = match hrr.key_share_group {
                GROUP_SECP256R1 => &agreement::ECDH_P256,
                GROUP_SECP384R1 => &agreement::ECDH_P384,
                GROUP_SECP521R1 => &agreement::ECDH_P521,
                _ => {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "retry selected an unoffered or already shared group",
                    ))
                }
            };
            let private = agreement::PrivateKey::generate(algorithm)
                .map_err(|_| QuicTlsError::Crypto("retry key generation".into()))?;
            let public = private
                .compute_public_key()
                .map_err(|_| QuicTlsError::Crypto("retry public key".into()))?;
            let mut entry = hrr.key_share_group.to_be_bytes().to_vec();
            entry.extend_from_slice(&(public.as_ref().len() as u16).to_be_bytes());
            entry.extend_from_slice(public.as_ref());
            let mut share = (entry.len() as u16).to_be_bytes().to_vec();
            share.extend_from_slice(&entry);
            replacement = Some(share);
            self.retry_key = Some((hrr.key_share_group, private));
        }
        let hash = hrr.suite.digest(&self.client_hello);
        self.transcript = vec![0xfe, 0, 0, hash.len() as u8];
        self.transcript.extend_from_slice(&hash);
        self.transcript.extend_from_slice(message);
        // Preserve all ClientHello1 bytes except the RFC-defined retry edits.
        let mut second = rewrite_client_hello_retry(
            &self.client_hello,
            replacement.as_deref(),
            hrr.cookie.as_deref(),
            self.resumption_age
                .map(|(age, started)| age.wrapping_add(started.elapsed().as_millis() as u32)),
        )?;
        if let Some(psk) = self.resumption_psk.as_ref() {
            // Preserve the offer for peers requiring the extension in CH2.
            // A peer choosing another hash cannot accept this PSK; its binder
            // still uses the ticket's hash, independently of the main transcript.
            let suite = self
                .resumption_suite
                .expect("offered PSK retains its suite");
            let hash_len = suite.hash_len();
            let mut binder_transcript = vec![0xfe, 0, 0, hash_len as u8];
            binder_transcript.extend_from_slice(&suite.digest(&self.client_hello));
            binder_transcript.extend_from_slice(message);
            binder_transcript.extend_from_slice(&second[..second.len() - hash_len - 3]);
            let early = early_secret_from_psk(suite, psk);
            let key = binder_finished_key(suite, &early)?;
            let binder = psk_binder(suite, &key, &suite.digest(&binder_transcript))?;
            let start = second.len() - hash_len;
            second[start..].copy_from_slice(&binder);
        }
        self.transcript.extend_from_slice(&second);
        self.client_hello = second;
        self.client_hello_sent = false;
        self.pending_0rtt_keys = None;
        self.reject_0rtt = true;
        self.retry_suite = Some(hrr.suite);
        Ok(())
    }

    fn handle_server_hello(&mut self, body: &[u8]) -> Result<(), QuicTlsError> {
        let parsed = parse_server_hello_body(body, self.resumption_psk.is_some())?;
        if self.retry_suite.is_some_and(|suite| suite != parsed.suite) {
            return Err(QuicTlsError::alert(
                ALERT_ILLEGAL_PARAMETER,
                "ServerHello changed the retry cipher suite",
            ));
        }
        let suite = parsed.suite;
        let group = parsed.key_share_group;
        let share = parsed.key_share;
        self.psk_accepted = parsed.psk_selected;

        self.suite = Some(suite);
        let shared_secret = self.compute_shared_secret(group, &share)?;
        // The transcript already includes this ServerHello (appended by
        // process_message before this handler), so the snapshot is over
        // ClientHello..ServerHello as the handshake-secret derivation requires.
        let transcript_hash = suite.digest(&self.transcript);

        // On a resumed handshake (the server accepted our PSK) the key schedule
        // chains from the ticket PSK; otherwise it uses the cold-start all-zero PSK.
        let resumption_psk = self.resumption_psk.as_ref().map(|p| p.as_slice());
        let psk = if self.psk_accepted {
            let psk = resumption_psk.ok_or_else(|| {
                QuicTlsError::alert(
                    ALERT_ILLEGAL_PARAMETER,
                    "server selected pre_shared_key we did not offer",
                )
            })?;
            if psk.len() != suite.hash_len() {
                return Err(QuicTlsError::alert(
                    ALERT_ILLEGAL_PARAMETER,
                    "resumed suite hash does not match the ticket PSK",
                ));
            }
            Some(psk)
        } else {
            None
        };
        let (schedule, keys) =
            KeySchedule::after_server_hello(suite, psk, &shared_secret, &transcript_hash)?;
        self.x25519.private.zeroize();
        self.standalone_x25519.private.zeroize();
        self.mlkem_secret.zeroize();
        self.retry_key = None;
        self.resumption_psk = None;
        self.resumption_suite = None;
        self.resumption_age = None;
        self.schedule = Some(schedule);
        self.pending_handshake_keys = Some(keys);
        Ok(())
    }

    fn compute_shared_secret(
        &self,
        group: u16,
        share: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, QuicTlsError> {
        if let Some((retry_group, private)) = &self.retry_key {
            if group != *retry_group {
                return Err(QuicTlsError::alert(
                    ALERT_ILLEGAL_PARAMETER,
                    "ServerHello changed the retry group",
                ));
            }
            let peer = aws_lc_rs::agreement::UnparsedPublicKey::new(private.algorithm(), share);
            return aws_lc_rs::agreement::agree(
                private,
                peer,
                QuicTlsError::alert(ALERT_ILLEGAL_PARAMETER, "invalid retry key share"),
                |secret| Ok(Zeroizing::new(secret.to_vec())),
            );
        }
        match group {
            GROUP_X25519 => {
                // Accepted trade-off: a server selecting plain X25519 (dropping the
                // ML-KEM hybrid) is honoured for Safari-27 parity (the ClientHello
                // offers X25519 as a group). This is sound against an active MITM
                // (the QUIC leg's TLS auth is off by design; trust is the
                // exporter-bound token), but it silently forgoes post-quantum
                // harvest-now/decrypt-later protection. The production peer is
                // ParallaX's own server, which always selects X25519MLKEM768, so a
                // downgrade only occurs against a non-ParallaX origin.
                if share.len() != X25519_KEY_LEN {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "invalid X25519 server key_share length",
                    ));
                }
                let mut server_public = [0_u8; X25519_KEY_LEN];
                server_public.copy_from_slice(share);
                let shared = Zeroizing::new(x25519_shared_secret(
                    &self.standalone_x25519.private,
                    &server_public,
                ));
                reject_degenerate_x25519(&shared)?;
                Ok(Zeroizing::new(shared.to_vec()))
            }
            GROUP_X25519_MLKEM768 => {
                if share.len() != MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "invalid X25519MLKEM768 server key_share length",
                    ));
                }
                let (mlkem_ciphertext, server_x25519) = share.split_at(MLKEM768_CIPHERTEXT_LEN);
                let dk = DecapsulationKey::new(&ML_KEM_768, &self.mlkem_secret)
                    .map_err(|_| QuicTlsError::Crypto("ML-KEM-768 decap key".into()))?;
                // Copy the decapsulated secret into Zeroizing immediately so the
                // combined IKM is scrubbed on drop regardless of the aws-lc-rs
                // SharedSecret's own drop behaviour.
                let mlkem_shared = Zeroizing::new(
                    dk.decapsulate(Ciphertext::from(mlkem_ciphertext))
                        .map_err(|_| QuicTlsError::Crypto("ML-KEM-768 decapsulation".into()))?
                        .as_ref()
                        .to_vec(),
                );
                let mut server_public = [0_u8; X25519_KEY_LEN];
                server_public.copy_from_slice(server_x25519);
                let x25519_shared =
                    Zeroizing::new(x25519_shared_secret(&self.x25519.private, &server_public));
                reject_degenerate_x25519(&x25519_shared)?;
                // IETF X25519MLKEM768 combiner: ML-KEM shared secret first, then
                // the X25519 shared secret.
                let mut combined = Zeroizing::new(Vec::with_capacity(64));
                combined.extend_from_slice(mlkem_shared.as_ref());
                combined.extend_from_slice(x25519_shared.as_ref());
                Ok(combined)
            }
            _ => Err(QuicTlsError::alert(
                ALERT_ILLEGAL_PARAMETER,
                "unsupported server key_share group",
            )),
        }
    }

    fn handle_encrypted_extensions(&mut self, body: &[u8]) -> Result<(), QuicTlsError> {
        // Gate on the PSK the server actually ACCEPTED, not merely on having offered
        // one: a server that answers a ticket-bearing ClientHello with a ServerHello
        // carrying no pre_shared_key has rejected 0-RTT, and RFC 8446 §4.2.10 then
        // forbids an early_data echo. `psk_accepted` is set by `handle_server_hello`,
        // which always runs first.
        let parsed =
            parse_encrypted_extensions_body(body, &self.config.alpn_protocols, self.psk_accepted)?;
        if parsed.early_data && self.retry_suite.is_some() {
            return Err(QuicTlsError::alert(
                ALERT_ILLEGAL_PARAMETER,
                "early_data after HelloRetryRequest",
            ));
        }
        self.alpn = parsed.alpn;
        self.peer_transport_params = parsed.transport_params;
        self.early_data_accepted = parsed.early_data;
        Ok(())
    }

    fn verify_cert_chain(&self) -> Result<(), QuicTlsError> {
        let leaf = self
            .server_certs
            .first()
            .ok_or_else(|| QuicTlsError::alert(ALERT_BAD_CERTIFICATE, "empty certificate chain"))?;
        let intermediates: Vec<&[u8]> = self
            .server_certs
            .iter()
            .skip(1)
            .map(|c| c.as_slice())
            .collect();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.config
            .verifier
            .verify_cert(leaf, &intermediates, &self.server_name, now)
            .map_err(|e| QuicTlsError::Certificate(e.to_string()))
    }

    fn handle_certificate_verify(&mut self, body: &[u8]) -> Result<(), QuicTlsError> {
        let suite = self.suite.expect("suite set at ServerHello");
        let leaf = self
            .server_certs
            .first()
            .ok_or_else(|| {
                QuicTlsError::alert(
                    ALERT_BAD_CERTIFICATE,
                    "CertificateVerify without certificate",
                )
            })?
            .clone();
        let (scheme, signature) = parse_certificate_verify_body(body)?;

        // Signed content: 64 spaces || "TLS 1.3, server CertificateVerify" || 0x00
        // || Transcript-Hash(ClientHello..Certificate). The transcript hash is
        // taken BEFORE the CertificateVerify message is added (RFC 8446 §4.4.3).
        let transcript_hash = suite.digest(&self.transcript);
        let mut signed = Vec::with_capacity(64 + 34 + transcript_hash.len());
        signed.extend_from_slice(&[0x20; 64]);
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        signed.push(0);
        signed.extend_from_slice(&transcript_hash);

        self.config
            .verifier
            .verify_signature(&signed, &leaf, scheme, signature)
            .map_err(|e| QuicTlsError::Certificate(e.to_string()))
    }

    fn handle_server_finished(&mut self, body: &[u8], message: &[u8]) -> Result<(), QuicTlsError> {
        let suite = self.suite.expect("suite set at ServerHello");
        let schedule = self.schedule.as_mut().expect("schedule set at ServerHello");

        // Server Finished MAC is over the transcript through CertificateVerify
        // (BEFORE the server Finished is added).
        let transcript_hash = suite.digest(&self.transcript);
        let expected = schedule.server_finished_verify_data(&transcript_hash)?;
        if !bool::from(body.ct_eq(&expected)) {
            return Err(QuicTlsError::alert(
                ALERT_DECRYPT_ERROR,
                "server Finished verify_data mismatch",
            ));
        }

        // Add the server Finished to the transcript, then derive 1-RTT + exporter
        // and the client Finished (both over ClientHello..server Finished).
        self.transcript.extend_from_slice(message);
        let th_sf = suite.digest(&self.transcript);
        let onertt = schedule.derive_application(&th_sf)?;
        let client_verify_data = schedule.client_finished_verify_data(&th_sf)?;

        let mut finished = Vec::with_capacity(4 + client_verify_data.len());
        finished.push(HANDSHAKE_FINISHED);
        let len = client_verify_data.len();
        finished.push((len >> 16) as u8);
        finished.push((len >> 8) as u8);
        finished.push(len as u8);
        finished.extend_from_slice(&client_verify_data);

        // Cache resumption material over client Finished before retiring the
        // handshake/master ancestors. The pending Finished is emitted next.
        self.transcript.extend_from_slice(&finished);
        schedule.finish_handshake(&suite.digest(&self.transcript))?;
        self.pending_client_finished = Some(finished);
        self.pending_1rtt_keys = Some(onertt);
        Ok(())
    }
}

/// Reject an all-zero X25519 shared secret in constant time.
///
/// `x25519-dalek` does not reject small-order peer public keys (RFC 7748 leaves
/// the all-zero-output check to the caller). On the REALITY-style QUIC leg the
/// server key_share is unauthenticated until Finished, so a peer could force the
/// X25519 half to zero; rejecting restores X25519's contributory guarantee (and
/// matches `crypto::session` / `crypto::pq`, which guard the same way).
fn reject_degenerate_x25519(secret: &[u8; X25519_KEY_LEN]) -> Result<(), QuicTlsError> {
    if bool::from(secret.ct_eq(&[0_u8; X25519_KEY_LEN])) {
        return Err(QuicTlsError::alert(
            ALERT_ILLEGAL_PARAMETER,
            "degenerate (all-zero) X25519 shared secret",
        ));
    }
    Ok(())
}

/// The fields a ServerHello body parses down to, before the (self-dependent) key
/// exchange + schedule derivation in [`ClientHandshake::handle_server_hello`].
struct ServerHelloParsed {
    suite: CipherSuite,
    key_share_group: u16,
    key_share: Vec<u8>,
    /// The server echoed our (single) offered `pre_shared_key` — a resumption.
    psk_selected: bool,
    cookie: Option<Vec<u8>>,
}

/// Parse a TLS 1.3 ServerHello body (the handshake-message payload, WITHOUT the
/// 4-byte type+length header) into [`ServerHelloParsed`]. This is the entire
/// hand-written, pre-authentication byte walk over an impersonating/MITM
/// upstream's ServerHello; the key exchange it feeds runs in the caller.
///
/// `offered_resumption_psk` is whether this handshake offered a `pre_shared_key`
/// (i.e. `self.resumption_psk.is_some()`): the server may only echo one back if we
/// offered it, so the check is threaded in rather than reaching into `self`.
fn parse_server_hello_body(
    body: &[u8],
    offered_resumption_psk: bool,
) -> Result<ServerHelloParsed, QuicTlsError> {
    let mut c = Cursor::new(body);
    let legacy_version = c.u16()?;
    if legacy_version != TLS13_LEGACY_VERSION {
        return Err(QuicTlsError::alert(
            ALERT_ILLEGAL_PARAMETER,
            "ServerHello legacy_version is not 0x0303",
        ));
    }
    let random = c.bytes(32)?;
    let retry = random == HRR_RANDOM;
    // legacy_session_id_echo: our QUIC ClientHello sends an EMPTY session id,
    // so RFC 8446 §4.1.3 requires the echo to be empty too. A non-empty echo
    // is a lenient behavioural tell vs rustls/Safari; reject it.
    if !c.vec_u8()?.is_empty() {
        return Err(QuicTlsError::alert(
            ALERT_ILLEGAL_PARAMETER,
            "ServerHello legacy_session_id_echo is not empty",
        ));
    }
    let suite = CipherSuite::from_u16(c.u16()?)?;
    if c.u8()? != 0 {
        return Err(QuicTlsError::alert(
            ALERT_ILLEGAL_PARAMETER,
            "ServerHello compression_method is not null",
        ));
    }

    let extensions = c.vec_u16()?;
    let mut e = Cursor::new(extensions);
    let mut tls13_selected = false;
    let mut key_share_group = None;
    let mut key_share = None;
    let mut psk_selected = false;
    let mut cookie = None;
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let data = e.vec_u16()?;
        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if tls13_selected {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "duplicate supported_versions in ServerHello",
                    ));
                }
                if data.len() == 2
                    && u16::from_be_bytes([data[0], data[1]]) == TLS13_SELECTED_VERSION
                {
                    tls13_selected = true;
                } else {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "ServerHello supported_versions did not select TLS 1.3",
                    ));
                }
            }
            EXT_KEY_SHARE => {
                if key_share_group.is_some() {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "duplicate key_share in ServerHello",
                    ));
                }
                let mut ks = Cursor::new(data);
                key_share_group = Some(ks.u16()?);
                key_share = Some(if retry {
                    Vec::new()
                } else {
                    ks.vec_u16()?.to_vec()
                });
                if ks.remaining() != 0 {
                    return Err(QuicTlsError::alert(
                        ALERT_DECODE_ERROR,
                        "trailing bytes after ServerHello key_share",
                    ));
                }
            }
            // RFC 8446 §4.2: a TLS 1.3 ServerHello carries only
            // supported_versions + key_share (plus pre_shared_key when the
            // client offered one — handled above). Reject anything else rather
            // than silently tolerating it — silent leniency is an active-probe
            // tell.
            EXT_PRE_SHARED_KEY => {
                if retry {
                    return Err(QuicTlsError::alert(
                        ALERT_UNSUPPORTED_EXTENSION,
                        "PSK selection in HelloRetryRequest",
                    ));
                }
                if psk_selected {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "duplicate pre_shared_key in ServerHello",
                    ));
                }
                // The server selects one of the PSK identities we offered. We
                // offer exactly one (index 0), so this is illegal unless we
                // resumed, and the selected_identity must be 0.
                if !offered_resumption_psk {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "ServerHello pre_shared_key we did not offer",
                    ));
                }
                if data.len() != 2 || u16::from_be_bytes([data[0], data[1]]) != 0 {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "ServerHello selected_identity is not our offered PSK",
                    ));
                }
                psk_selected = true;
            }
            EXT_COOKIE if retry => {
                if cookie.is_some() {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "duplicate retry cookie",
                    ));
                }
                let mut value = Cursor::new(data);
                let bytes = value.vec_u16()?;
                if bytes.is_empty() || value.remaining() != 0 {
                    return Err(QuicTlsError::alert(
                        ALERT_DECODE_ERROR,
                        "invalid retry cookie",
                    ));
                }
                cookie = Some(bytes.to_vec());
            }
            other => {
                return Err(QuicTlsError::alert(
                    ALERT_UNSUPPORTED_EXTENSION,
                    format!("unexpected ServerHello extension {other:#06x}"),
                ));
            }
        }
    }
    if !tls13_selected {
        return Err(QuicTlsError::alert(
            ALERT_MISSING_EXTENSION,
            "ServerHello did not select TLS 1.3 (no supported_versions)",
        ));
    }
    // A real TLS stack rejects trailing bytes after the extensions block; silent
    // tolerance is an active-probe distinguisher (same posture as the unknown-
    // extension rejection above).
    if c.remaining() != 0 {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "trailing bytes after ServerHello extensions",
        ));
    }
    if retry && key_share_group == Some(0) {
        return Err(QuicTlsError::alert(
            ALERT_ILLEGAL_PARAMETER,
            "retry selected an unoffered group",
        ));
    }
    if retry && key_share_group.is_none() && cookie.is_some() {
        key_share_group = Some(0);
        key_share = Some(Vec::new());
    }
    let group = key_share_group.ok_or_else(|| {
        QuicTlsError::alert(ALERT_MISSING_EXTENSION, "ServerHello missing key_share")
    })?;
    let share = key_share.ok_or_else(|| {
        QuicTlsError::alert(
            ALERT_MISSING_EXTENSION,
            "ServerHello missing key_share data",
        )
    })?;
    Ok(ServerHelloParsed {
        suite,
        key_share_group: group,
        key_share: share,
        psk_selected,
        cookie,
    })
}

fn rewrite_client_hello_retry(
    first: &[u8],
    share: Option<&[u8]>,
    cookie: Option<&[u8]>,
    ticket_age: Option<u32>,
) -> Result<Vec<u8>, QuicTlsError> {
    let body = &first[4..];
    let mut cursor = Cursor::new(body);
    cursor.bytes(34)?;
    cursor.vec_u8()?;
    cursor.vec_u16()?;
    cursor.vec_u8()?;
    let prefix_len = body.len() - cursor.remaining();
    let mut input = Cursor::new(cursor.vec_u16()?);
    let mut extensions = Vec::new();
    while input.remaining() != 0 {
        let ty = input.u16()?;
        let data = input.vec_u16()?;
        if ty == EXT_EARLY_DATA {
            continue;
        }
        let updated_psk = if ty == EXT_PRE_SHARED_KEY {
            if let Some(age) = ticket_age {
                let mut psk = Cursor::new(data);
                let mut identities = Cursor::new(psk.vec_u16()?);
                let identity = identities.vec_u16()?;
                identities.bytes(4)?;
                let age_offset = 4 + identity.len();
                let mut updated = data.to_vec();
                updated[age_offset..age_offset + 4].copy_from_slice(&age.to_be_bytes());
                Some(updated)
            } else {
                None
            }
        } else {
            None
        };
        let data = if ty == EXT_KEY_SHARE {
            share.unwrap_or(data)
        } else {
            updated_psk.as_deref().unwrap_or(data)
        };
        extensions.extend_from_slice(&ty.to_be_bytes());
        extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(data);
        // Where BoringSSL's extension table has the cookie.
        if ty == EXT_SUPPORTED_VERSIONS {
            if let Some(cookie) = cookie {
                extensions.extend_from_slice(&EXT_COOKIE.to_be_bytes());
                extensions.extend_from_slice(&((cookie.len() + 2) as u16).to_be_bytes());
                extensions.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
                extensions.extend_from_slice(cookie);
            }
        }
    }
    let len = prefix_len + 2 + extensions.len();
    if extensions.len() > u16::MAX as usize {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "retry ClientHello too large",
        ));
    }
    let mut second = vec![1, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    second.extend_from_slice(&body[..prefix_len]);
    second.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    second.extend_from_slice(&extensions);
    Ok(second)
}

/// The fields an EncryptedExtensions body parses down to.
struct EncryptedExtensionsParsed {
    alpn: Option<Vec<u8>>,
    transport_params: Option<Vec<u8>>,
    early_data: bool,
}

/// Parse a TLS 1.3 EncryptedExtensions body (WITHOUT the 4-byte handshake header).
/// This is the pre-authentication byte walk over the server's EncryptedExtensions;
/// `offered_alpn` is the client's offered ALPN list (`self.config.alpn_protocols`),
/// used to reject an unoffered / missing selection exactly as the handshake does.
/// `offered_early_data` is whether 0-RTT is actually live for this handshake (the
/// client offered a ticket AND the server accepted the PSK): the server may only
/// echo `early_data` back when that holds.
fn parse_encrypted_extensions_body(
    body: &[u8],
    offered_alpn: &[Vec<u8>],
    offered_early_data: bool,
) -> Result<EncryptedExtensionsParsed, QuicTlsError> {
    let mut c = Cursor::new(body);
    let extensions = c.vec_u16()?;
    let mut e = Cursor::new(extensions);
    let mut alpn = None;
    let mut transport_params = None;
    let mut early_data = false;
    // RFC 8446 §4.2: at most one extension of a given type per block. Mirrors the
    // ClientHello parser's guard (`server.rs`), HashSet-based for the same reason —
    // repeated Vec scans would be quadratic in a pre-authentication byte walk.
    let mut seen_extensions: std::collections::HashSet<u16> = std::collections::HashSet::new();
    while e.remaining() > 0 {
        let ext_type = e.u16()?;
        let data = e.vec_u16()?;
        if !seen_extensions.insert(ext_type) {
            return Err(QuicTlsError::alert(
                ALERT_ILLEGAL_PARAMETER,
                "duplicate extension in EncryptedExtensions",
            ));
        }
        match ext_type {
            EXT_ALPN => {
                let selected = parse_selected_alpn(data)?;
                // RFC 7301 §3.2: the server MUST select a protocol the client
                // offered. Reject an unoffered (or empty) selection rather than
                // completing the handshake on a protocol we never advertised.
                if !offered_alpn
                    .iter()
                    .any(|offered| offered.as_slice() == selected)
                {
                    return Err(QuicTlsError::alert(
                        ALERT_ILLEGAL_PARAMETER,
                        "server selected an ALPN protocol the client did not offer",
                    ));
                }
                alpn = Some(selected.to_vec());
            }
            EXT_QUIC_TRANSPORT_PARAMETERS => {
                transport_params = Some(data.to_vec());
            }
            EXT_EARLY_DATA => {
                // The server echoing `early_data` accepts 0-RTT (RFC 8446
                // §4.2.10); its EncryptedExtensions body is empty. It may only echo
                // one back if we offered it — a handshake with no ticket never sent
                // `early_data`, so accepting it here both records a 0-RTT state we
                // never entered and is the silent leniency a real client does not
                // have (RFC 8446 §4.2: an unsolicited extension is
                // unsupported_extension), i.e. an active-probe tell.
                if !offered_early_data {
                    return Err(QuicTlsError::alert(
                        ALERT_UNSUPPORTED_EXTENSION,
                        "EncryptedExtensions early_data we did not offer",
                    ));
                }
                if !data.is_empty() {
                    return Err(QuicTlsError::alert(
                        ALERT_DECODE_ERROR,
                        "EncryptedExtensions early_data must be empty",
                    ));
                }
                early_data = true;
            }
            // RFC 8446 §4.2: a client MUST abort with unsupported_extension on an
            // extension it did not request. Silently ignoring everything else left
            // ParallaX completing EncryptedExtensions a conformant client rejects —
            // a behavioral fingerprint a censor can select on. The two tolerated
            // types below are ones we DO offer in the ClientHello and that RFC 8446
            // permits the server to answer in EncryptedExtensions: an empty
            // `server_name` acknowledging our SNI, and `supported_groups`. Neither
            // carries state we act on, so they are accepted and ignored.
            EXT_SERVER_NAME | EXT_SUPPORTED_GROUPS => {}
            _ => {
                return Err(QuicTlsError::alert(
                    ALERT_UNSUPPORTED_EXTENSION,
                    "unsolicited extension in EncryptedExtensions",
                ));
            }
        }
    }
    // Reject trailing bytes after the extensions block (active-probe distinguisher).
    if c.remaining() != 0 {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "trailing bytes after EncryptedExtensions",
        ));
    }
    // ALPN is mandatory for QUIC: if we offered ALPN the server must select one.
    if !offered_alpn.is_empty() && alpn.is_none() {
        return Err(QuicTlsError::alert(
            super::ALERT_NO_APPLICATION_PROTOCOL,
            "server selected no ALPN protocol",
        ));
    }
    if transport_params.is_none() {
        return Err(QuicTlsError::alert(
            ALERT_MISSING_EXTENSION,
            "EncryptedExtensions missing quic_transport_parameters",
        ));
    }
    Ok(EncryptedExtensionsParsed {
        alpn,
        transport_params,
        early_data,
    })
}

/// Parse a TLS 1.3 CertificateVerify body (WITHOUT the 4-byte handshake header)
/// into its `(signature_scheme, signature)` — the pre-authentication byte walk
/// over an unauthenticated upstream's CertificateVerify. The signature itself is
/// checked by the caller against the transcript + leaf certificate.
fn parse_certificate_verify_body(body: &[u8]) -> Result<(u16, &[u8]), QuicTlsError> {
    let mut c = Cursor::new(body);
    let scheme = c.u16()?;
    let signature = c.vec_u16()?;
    // A real TLS stack rejects trailing bytes after the signature; tolerating
    // them is an active-probe distinguisher (matches the sibling parsers).
    if c.remaining() != 0 {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "trailing bytes after CertificateVerify signature",
        ));
    }
    Ok((scheme, signature))
}

/// Parse the selected ALPN protocol from an ALPN extension body.
fn parse_selected_alpn(data: &[u8]) -> Result<&[u8], QuicTlsError> {
    let mut c = Cursor::new(data);
    let list = c.vec_u16()?;
    if c.remaining() != 0 {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "trailing bytes after ALPN protocol list",
        ));
    }
    let mut l = Cursor::new(list);
    let proto = l.vec_u8()?;
    // RFC 7301 §3.2: the server selects exactly one protocol.
    if proto.is_empty() || l.remaining() != 0 {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "server ALPN must select exactly one non-empty protocol",
        ));
    }
    Ok(proto)
}

/// Parse a TLS 1.3 Certificate message body into the DER chain.
fn parse_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, QuicTlsError> {
    let mut c = Cursor::new(body);
    if !c.vec_u8()?.is_empty() {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "non-empty certificate_request_context in server Certificate",
        ));
    }
    let list = c.vec_u24()?;
    if c.remaining() != 0 {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "trailing bytes after the certificate list",
        ));
    }
    let mut l = Cursor::new(list);
    let mut certs = Vec::new();
    while l.remaining() > 0 {
        let cert = l.vec_u24()?;
        if cert.is_empty() {
            return Err(QuicTlsError::alert(
                ALERT_DECODE_ERROR,
                "empty certificate entry",
            ));
        }
        certs.push(cert.to_vec());
        let _extensions = l.vec_u16()?;
    }
    if certs.is_empty() {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "empty certificate chain",
        ));
    }
    Ok(certs)
}

/// Parse a CompressedCertificate (RFC 8879) body: decompress then parse as a
/// Certificate. Bounds both the declared and actual inflation to defend against a
/// malicious (pre-authentication) cover origin's zlib bomb.
fn parse_compressed_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, QuicTlsError> {
    let mut c = Cursor::new(body);
    let algorithm = c.u16()?;
    let uncompressed_len = c.u24()? as usize;
    let compressed = c.vec_u24()?;
    if c.remaining() != 0 || compressed.is_empty() {
        return Err(QuicTlsError::alert(
            ALERT_DECODE_ERROR,
            "malformed compressed certificate vector",
        ));
    }
    if algorithm != CERT_COMPRESSION_ZLIB {
        return Err(QuicTlsError::alert(
            ALERT_ILLEGAL_PARAMETER,
            "unsupported certificate compression algorithm",
        ));
    }
    if uncompressed_len > MAX_DECOMPRESSED_CERT_CHAIN {
        return Err(QuicTlsError::alert(
            ALERT_ILLEGAL_PARAMETER,
            "compressed_certificate uncompressed_length exceeds maximum",
        ));
    }
    // One spare output byte detects an understated length without inflating an
    // unbounded stream. Require the zlib trailer and consume the entire vector.
    let mut decompressed = vec![0; uncompressed_len + 1];
    let mut decoder = Decompress::new(true);
    let status = decoder
        .decompress(compressed, &mut decompressed, FlushDecompress::Finish)
        .map_err(|_| QuicTlsError::alert(ALERT_BAD_CERTIFICATE, "zlib decompression failed"))?;
    if status != Status::StreamEnd || decoder.total_in() != compressed.len() as u64 {
        return Err(QuicTlsError::alert(
            ALERT_BAD_CERTIFICATE,
            "compressed_certificate incomplete or trailing zlib stream",
        ));
    }
    if decoder.total_out() != uncompressed_len as u64 {
        return Err(QuicTlsError::alert(
            ALERT_BAD_CERTIFICATE,
            "compressed_certificate length mismatch",
        ));
    }
    decompressed.truncate(uncompressed_len);
    parse_certificate_body(&decompressed)
}

/// Minimal big-endian TLS reader with bounds checks; every short read is a fatal
/// decode_error alert.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], QuicTlsError> {
        if self.remaining() < len {
            return Err(QuicTlsError::alert(
                ALERT_DECODE_ERROR,
                "handshake data truncated",
            ));
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.data[start..start + len])
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], QuicTlsError> {
        self.take(len)
    }

    fn u8(&mut self) -> Result<u8, QuicTlsError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, QuicTlsError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Result<u32, QuicTlsError> {
        let b = self.take(3)?;
        Ok((u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]))
    }

    fn vec_u8(&mut self) -> Result<&'a [u8], QuicTlsError> {
        let len = self.u8()? as usize;
        self.take(len)
    }

    fn vec_u16(&mut self) -> Result<&'a [u8], QuicTlsError> {
        let len = self.u16()? as usize;
        self.take(len)
    }

    fn vec_u24(&mut self) -> Result<&'a [u8], QuicTlsError> {
        let len = self.u24()? as usize;
        self.take(len)
    }
}

/// Fuzz-only, panic-safe wrappers over the hand-written, PRE-AUTHENTICATION QUIC
/// TLS 1.3 parsers: the client parses an impersonating/MITM upstream's
/// ServerHello / EncryptedExtensions / Certificate / CertificateVerify (and the
/// RFC 8879 compressed-certificate zlib path) BEFORE any certificate check, so
/// every one of these walks attacker-controlled bytes. These are thin wrappers
/// (not `pub use`, which would hit E0364 on the private fns) that erase the
/// crate-internal error type; they take the raw handshake-message BODY (no 4-byte
/// type+length header). See `fuzz/fuzz_targets/quic_*.rs`.
#[cfg(fuzzing)]
#[allow(clippy::result_unit_err)] // fuzz-only wrappers intentionally erase the crate error type
pub mod fuzz {
    /// Parse a ServerHello body. Runs both the cold-start (no PSK offered) and the
    /// resumption (PSK offered) arm so the `pre_shared_key` branch is reachable.
    pub fn parse_server_hello(body: &[u8]) -> Result<(), ()> {
        let cold = super::parse_server_hello_body(body, false);
        let resumed = super::parse_server_hello_body(body, true);
        // The offered-PSK flag only gates the pre_shared_key extension arm, so a
        // body carrying no pre_shared_key must parse identically either way.
        if let (Ok(c), Ok(r)) = (&cold, &resumed) {
            assert_eq!(
                c.suite, r.suite,
                "offered-PSK flag changed the parsed suite of a PSK-free ServerHello"
            );
            assert_eq!(
                c.key_share, r.key_share,
                "offered-PSK flag changed the parsed key_share of a PSK-free ServerHello"
            );
        }
        cold.map(|_| ()).map_err(|_| ())?;
        resumed.map(|_| ()).map_err(|_| ())
    }

    /// Parse an EncryptedExtensions body against the production offered-ALPN list.
    /// Run in both 0-RTT states: they differ only in whether an `early_data` echo is
    /// legal, so exercising both covers the accept branch as well as the reject one.
    /// (No cross-state assertion: the cold parse is strictly the stricter of the two,
    /// so any relation between the outcomes holds trivially and would not be an
    /// oracle.)
    pub fn parse_encrypted_extensions(body: &[u8]) -> Result<(), ()> {
        let offered_alpn = [b"h3".to_vec()];
        let _ = super::parse_encrypted_extensions_body(body, &offered_alpn, true);
        super::parse_encrypted_extensions_body(body, &offered_alpn, false)
            .map(|_| ())
            .map_err(|_| ())
    }

    /// Parse a Certificate body into the DER chain.
    pub fn parse_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
        super::parse_certificate_body(body).map_err(|_| ())
    }

    /// Parse a CompressedCertificate body (the zlib decompression + cert parse).
    pub fn parse_compressed_certificate_body(body: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
        super::parse_compressed_certificate_body(body).map_err(|_| ())
    }

    /// Parse a CertificateVerify body into `(scheme, signature_len)`.
    pub fn parse_certificate_verify(body: &[u8]) -> Result<(u16, usize), ()> {
        super::parse_certificate_verify_body(body)
            .map(|(scheme, sig)| (scheme, sig.len()))
            .map_err(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::quic::AcceptAnyServerCert;
    use crate::transport::udp::zero_rtt::test_replay_guard;

    fn handshake() -> ClientHandshake {
        let config = Arc::new(ClientConfig::new(
            Arc::new(AcceptAnyServerCert),
            vec![b"h3".to_vec()],
        ));
        ClientHandshake::new(
            config,
            QUIC_VERSION_V1,
            "example.com",
            vec![0x0f, 0x00],
            &[],
        )
        .unwrap()
    }

    #[test]
    fn successful_server_hello_retires_client_kex_inputs() {
        use aws_lc_rs::{
            rand::SystemRandom,
            signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
        };
        let mut client = handshake();
        let signing =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let mut server = super::super::ServerHandshake::new(
            Arc::new(vec![vec![0x30, 3, 2, 1, 0]]),
            signing.as_ref(),
            vec![b"h3".to_vec()],
            vec![0x0f, 0],
            None,
        )
        .unwrap();
        let mut hello = Vec::new();
        client.write_handshake(&mut hello);
        assert!(client.x25519.private.iter().any(|byte| *byte != 0));
        assert!(client
            .standalone_x25519
            .private
            .iter()
            .any(|byte| *byte != 0));
        assert!(!client.mlkem_secret.is_empty());
        server.read_handshake(&hello).unwrap();
        let mut server_hello = Vec::new();
        server.write_handshake(&mut server_hello);
        client.read_handshake(&server_hello).unwrap();
        assert!(client.x25519.private.iter().all(|byte| *byte == 0));
        assert!(client
            .standalone_x25519
            .private
            .iter()
            .all(|byte| *byte == 0));
        assert!(client.mlkem_secret.is_empty());
        assert!(client.resumption_master_secret().is_err());
    }

    #[test]
    fn resumed_server_hello_retires_offered_psk_whether_accepted_or_rejected() {
        use aws_lc_rs::{
            rand::SystemRandom,
            signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
        };

        fn drain(mut write: impl FnMut(&mut Vec<u8>) -> Option<KeyChange>) -> Vec<u8> {
            let mut all = Vec::new();
            loop {
                let mut bytes = Vec::new();
                let change = write(&mut bytes);
                if bytes.is_empty() && change.is_none() {
                    return all;
                }
                all.extend_from_slice(&bytes);
            }
        }

        let signing =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let cert_chain = Arc::new(vec![vec![0x30, 3, 2, 1, 0]]);
        let stek = Zeroizing::new([0x5c; 32]);
        let guard = test_replay_guard();
        let mut client = handshake();
        let config = client.config.clone();
        let mut server = super::super::ServerHandshake::new(
            cert_chain.clone(),
            signing.as_ref(),
            vec![b"h3".to_vec()],
            vec![0x0f, 0],
            Some(stek.clone()),
        )
        .unwrap();
        server.set_zero_rtt_guard(guard.clone());
        server
            .read_handshake(&drain(|bytes| client.write_handshake(bytes)))
            .unwrap();
        client
            .read_handshake(&drain(|bytes| server.write_handshake(bytes)))
            .unwrap();
        server
            .read_handshake(&drain(|bytes| client.write_handshake(bytes)))
            .unwrap();
        client
            .read_handshake(&drain(|bytes| server.write_handshake(bytes)))
            .unwrap();
        let ticket = client.take_session_ticket(1_000_000).unwrap();

        for accept_psk in [true, false] {
            let mut resumed = ClientHandshake::new_resumption(
                config.clone(),
                QUIC_VERSION_V1,
                "example.com",
                vec![0x0f, 0],
                &[],
                &ticket,
                1_005_000,
            )
            .unwrap();
            assert_eq!(resumed.resumption_psk.as_deref(), Some(ticket.psk.as_ref()));
            let mut server = super::super::ServerHandshake::new(
                cert_chain.clone(),
                signing.as_ref(),
                vec![b"h3".to_vec()],
                vec![0x0f, 0],
                accept_psk.then(|| stek.clone()),
            )
            .unwrap();
            server.set_zero_rtt_guard(guard.clone());
            server
                .read_handshake(&drain(|bytes| resumed.write_handshake(bytes)))
                .unwrap();
            let mut server_hello = Vec::new();
            while server_hello.is_empty() {
                let change = server.write_handshake(&mut server_hello);
                assert!(change.is_some() || !server_hello.is_empty());
            }
            resumed.read_handshake(&server_hello).unwrap();
            assert_eq!(resumed.psk_accepted, accept_psk);
            assert!(resumed.resumption_psk.is_none());
            assert!(resumed.x25519.private.iter().all(|byte| *byte == 0));
            assert!(resumed
                .standalone_x25519
                .private
                .iter()
                .all(|byte| *byte == 0));
            assert!(resumed.mlkem_secret.is_empty());
            resumed
                .read_handshake(&drain(|bytes| server.write_handshake(bytes)))
                .unwrap();
            server
                .read_handshake(&drain(|bytes| resumed.write_handshake(bytes)))
                .unwrap();
            assert!(!resumed.is_handshaking());
            assert!(!server.is_handshaking());
        }
    }

    /// Extract the client's hybrid (`0x11ec[-32:]`) and standalone (`0x001d`)
    /// X25519 key shares from a ClientHello handshake message.
    fn x25519_key_shares(ch: &[u8]) -> ([u8; 32], [u8; 32]) {
        let mut p = 38usize; // msg type(1) + len(3) + legacy_version(2) + random(32)
        let sid = ch[p] as usize;
        p += 1 + sid;
        let cs = u16::from_be_bytes([ch[p], ch[p + 1]]) as usize;
        p += 2 + cs;
        let comp = ch[p] as usize;
        p += 1 + comp;
        p += 2; // extensions total length
        let mut hybrid = None;
        let mut standalone = None;
        while p + 4 <= ch.len() {
            let et = u16::from_be_bytes([ch[p], ch[p + 1]]);
            let el = u16::from_be_bytes([ch[p + 2], ch[p + 3]]) as usize;
            let data = &ch[p + 4..p + 4 + el];
            if et == 0x0033 {
                let mut q = 2usize; // client_shares length
                while q + 4 <= data.len() {
                    let group = u16::from_be_bytes([data[q], data[q + 1]]);
                    let kl = u16::from_be_bytes([data[q + 2], data[q + 3]]) as usize;
                    if group == GROUP_X25519_MLKEM768 && kl >= 32 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&data[q + 4 + kl - 32..q + 4 + kl]);
                        hybrid = Some(k);
                    } else if group == GROUP_X25519 && kl == 32 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&data[q + 4..q + 4 + 32]);
                        standalone = Some(k);
                    }
                    q += 4 + kl;
                }
            }
            p += 4 + el;
        }
        (
            hybrid.expect("no hybrid x25519 key_share in ClientHello"),
            standalone.expect("no standalone x25519 key_share in ClientHello"),
        )
    }

    /// With a marker config the client hides a valid auth marker in
    /// `ClientHello.random` that the server recovers from the same PSK + the static
    /// private key matching the configured public, recomputing the ECDH from the
    /// client's on-wire hybrid X25519 share. A no-marker client's random does NOT
    /// verify, and the hybrid (`0x11ec[-32:]`) and standalone (`0x001d`) shares are
    /// independent keypairs (matching real Safari).
    #[test]
    fn marker_config_emits_a_verifiable_clienthello_random() {
        use crate::crypto::quic_marker;
        use crate::crypto::session::{x25519_shared_secret, X25519KeyPair};

        let server_kp = X25519KeyPair::generate();
        let psk = zeroize::Zeroizing::new(b"parallax-quic-marker-emit-test--!".to_vec());
        let config = Arc::new(
            ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                crate::tls::quic::QuicMarkerConfig {
                    psk: psk.clone(),
                    server_static_public: server_kp.public,
                },
            ),
        );
        let mut ch = ClientHandshake::new(
            config,
            QUIC_VERSION_V1,
            "example.com",
            vec![0x0f, 0x00],
            &[],
        )
        .unwrap();
        let mut out = Vec::new();
        ch.write_handshake(&mut out);

        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&out[6..38]);
        let (client_share, standalone_share) = x25519_key_shares(&out);
        assert_ne!(
            client_share, standalone_share,
            "hybrid 0x11ec[-32:] and standalone 0x001d must use independent X25519 keys"
        );
        let ss = x25519_shared_secret(&server_kp.private, &client_share);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            quic_marker::open(&psk, &ss, b"example.com", &[], &client_random, now, 604_800)
                .is_some(),
            "marker config must emit a server-verifiable ClientHello.random"
        );

        // A cold-start (no-marker) client's random must NOT verify as a marker.
        let mut cold = handshake();
        let mut cold_out = Vec::new();
        cold.write_handshake(&mut cold_out);
        let mut cold_random = [0u8; 32];
        cold_random.copy_from_slice(&cold_out[6..38]);
        let (cold_share, cold_standalone) = x25519_key_shares(&cold_out);
        assert_ne!(cold_share, cold_standalone);
        let cold_ss = x25519_shared_secret(&server_kp.private, &cold_share);
        assert!(
            quic_marker::open(
                &psk,
                &cold_ss,
                b"example.com",
                &[],
                &cold_random,
                now,
                604_800
            )
            .is_none(),
            "a no-marker client's random must not verify"
        );
    }

    /// Wrap a body as a handshake message (`type || u24 len || body`).
    fn msg(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![
            ty,
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ];
        m.extend_from_slice(body);
        m
    }

    /// A ServerHello body; `random` lets the HRR sentinel be injected, and the
    /// extensions are appended raw (empty here unless the caller adds them).
    fn server_hello_body(random: [u8; 32], extensions: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&TLS13_LEGACY_VERSION.to_be_bytes());
        b.extend_from_slice(&random);
        b.push(0); // empty legacy_session_id_echo
        b.extend_from_slice(&0x1301_u16.to_be_bytes()); // cipher suite
        b.push(0); // null compression
        b.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        b.extend_from_slice(extensions);
        b
    }

    fn retry_message(group: Option<u16>, cookie: Option<&[u8]>) -> Vec<u8> {
        let mut extensions = vec![0, 0x2b, 0, 2, 3, 4];
        if let Some(group) = group {
            extensions.extend_from_slice(&[0, 0x33, 0, 2]);
            extensions.extend_from_slice(&group.to_be_bytes());
        }
        if let Some(cookie) = cookie {
            extensions.extend_from_slice(&EXT_COOKIE.to_be_bytes());
            extensions.extend_from_slice(&((cookie.len() + 2) as u16).to_be_bytes());
            extensions.extend_from_slice(&(cookie.len() as u16).to_be_bytes());
            extensions.extend_from_slice(cookie);
        }
        msg(
            HANDSHAKE_SERVER_HELLO,
            &server_hello_body(HRR_RANDOM, &extensions),
        )
    }

    fn hello_extensions(hello: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut cursor = Cursor::new(&hello[4..]);
        cursor.bytes(34).unwrap();
        cursor.vec_u8().unwrap();
        cursor.vec_u16().unwrap();
        cursor.vec_u8().unwrap();
        let mut extensions = Cursor::new(cursor.vec_u16().unwrap());
        let mut result = Vec::new();
        while extensions.remaining() != 0 {
            result.push((
                extensions.u16().unwrap(),
                extensions.vec_u16().unwrap().to_vec(),
            ));
        }
        result
    }

    #[test]
    fn retry_preserves_client_hello_and_hashes_both_flights_and_cookie() {
        for group in [None, Some(crate::tls::safari_shape::GROUP_SECP256R1)] {
            let mut client = handshake();
            let first = client.client_hello.clone();
            let retry = retry_message(group, Some(b"opaque cookie"));
            client.read_handshake(&retry).unwrap();
            let second = client.client_hello.clone();
            assert_eq!(&first[4..38], &second[4..38]);
            let original: Vec<_> = hello_extensions(&first)
                .into_iter()
                .filter(|(kind, _)| *kind != EXT_KEY_SHARE)
                .collect();
            let rewritten: Vec<_> = hello_extensions(&second)
                .into_iter()
                .filter(|(kind, _)| !matches!(*kind, EXT_KEY_SHARE | EXT_COOKIE))
                .collect();
            assert_eq!(original, rewritten);
            let order: Vec<_> = hello_extensions(&second)
                .into_iter()
                .map(|(kind, _)| kind)
                .collect();
            let cookie = [EXT_SUPPORTED_VERSIONS, EXT_COOKIE];
            assert!(order.windows(2).any(|pair| pair == cookie), "{order:04x?}");
            let mut expected = vec![0xfe, 0, 0, 32];
            expected.extend_from_slice(&CipherSuite::Aes128GcmSha256.digest(&first));
            expected.extend_from_slice(&retry);
            expected.extend_from_slice(&second);
            assert_eq!(client.transcript, expected);
            let mut outbound = Vec::new();
            assert!(matches!(
                client.write_handshake(&mut outbound),
                Some(KeyChange::RejectZeroRtt)
            ));
            assert!(outbound.is_empty());
            assert!(client.write_handshake(&mut outbound).is_none());
            assert_eq!(outbound, second);
            if group.is_none() {
                assert_eq!(
                    hello_extensions(&first)
                        .into_iter()
                        .find(|(kind, _)| *kind == EXT_KEY_SHARE),
                    hello_extensions(&second)
                        .into_iter()
                        .find(|(kind, _)| *kind == EXT_KEY_SHARE)
                );
            }
        }
    }

    #[test]
    fn retry_rejects_repeated_retry_illegal_groups_and_changed_server_selection() {
        for group in [0, GROUP_X25519, GROUP_X25519_MLKEM768, 0x1234] {
            let error = handshake()
                .read_handshake(&retry_message(Some(group), Some(b"cookie")))
                .unwrap_err();
            assert_eq!(error.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
        }
        let retry = retry_message(Some(crate::tls::safari_shape::GROUP_SECP256R1), None);
        let mut client = handshake();
        client.read_handshake(&retry).unwrap();
        assert_eq!(
            client
                .read_handshake(&retry)
                .unwrap_err()
                .alert_description(),
            Some(ALERT_UNEXPECTED_MESSAGE)
        );
        for changed_suite in [false, true] {
            let mut client = handshake();
            client.read_handshake(&retry).unwrap();
            let mut server = server_hello_with_extra_extensions(&[]);
            if changed_suite {
                server[35..37].copy_from_slice(&0x1302_u16.to_be_bytes());
            }
            assert_eq!(
                client
                    .read_handshake(&msg(HANDSHAKE_SERVER_HELLO, &server))
                    .unwrap_err()
                    .alert_description(),
                Some(ALERT_ILLEGAL_PARAMETER)
            );
        }
    }

    fn rustls_retry_config(suite: rustls::CipherSuite) -> Arc<rustls::ServerConfig> {
        let certified = rcgen::generate_simple_self_signed(vec!["example.com".to_owned()]).unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
        provider
            .cipher_suites
            .retain(|candidate| candidate.suite() == suite);
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
                    certified.key_pair.serialize_der(),
                )),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h3".to_vec()];
        config.max_early_data_size = u32::MAX;
        config.send_tls13_tickets = 1;
        Arc::new(config)
    }

    fn complete_rustls_retry(
        client: &mut ClientHandshake,
        config: Arc<rustls::ServerConfig>,
    ) -> ClientTicket {
        let mut server: rustls::quic::Connection =
            rustls::quic::ServerConnection::new(config, rustls::quic::Version::V1, vec![0x0f, 0])
                .unwrap()
                .into();
        let mut first = Vec::new();
        client.write_handshake(&mut first);
        let mut empty = Vec::new();
        client.write_handshake(&mut empty); // Install any initially offered 0-RTT keys.
        server.read_hs(&first).unwrap();
        let mut retry = Vec::new();
        assert!(server.write_hs(&mut retry).is_none());
        assert_eq!(retry.get(6..38), Some(HRR_RANDOM.as_slice()));
        client.read_handshake(&retry).unwrap();
        assert!(client.pending_0rtt_keys.is_none());
        let mut second = Vec::new();
        assert!(matches!(
            client.write_handshake(&mut second),
            Some(KeyChange::RejectZeroRtt)
        ));
        assert!(client.write_handshake(&mut second).is_none());
        assert!(!hello_extensions(&second)
            .iter()
            .any(|(kind, _)| *kind == EXT_EARLY_DATA));
        server.read_hs(&second).unwrap();
        for _ in 0..4 {
            let mut flight = Vec::new();
            let change = server.write_hs(&mut flight);
            if !flight.is_empty() {
                client.read_handshake(&flight).unwrap();
            }
            if change.is_none() && flight.is_empty() {
                break;
            }
        }
        for _ in 0..4 {
            let mut flight = Vec::new();
            let change = client.write_handshake(&mut flight);
            if !flight.is_empty() {
                server.read_hs(&flight).unwrap();
            }
            if change.is_none() && flight.is_empty() {
                break;
            }
        }
        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        assert!(client.retry_key.is_none());
        let mut ours = [0; 32];
        let mut peer = [0; 32];
        client
            .export_keying_material(&mut ours, b"retry interop", b"context")
            .unwrap();
        server
            .export_keying_material(&mut peer, b"retry interop", Some(b"context"))
            .unwrap();
        assert_eq!(ours, peer);
        let mut tickets = Vec::new();
        server.write_hs(&mut tickets);
        client.read_handshake(&tickets).unwrap();
        client
            .take_session_ticket(1_000_000)
            .expect("rustls issued a QUIC resumption ticket")
    }

    #[test]
    fn retry_completes_with_real_rustls_peer_for_all_suites_and_resumed_binders() {
        for suite in [
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let config = rustls_retry_config(suite);
            let mut client = handshake();
            let ticket = complete_rustls_retry(&mut client, config.clone());
            let mut resumed = ClientHandshake::new_resumption(
                client.config.clone(),
                QUIC_VERSION_V1,
                "example.com",
                vec![0x0f, 0],
                &[],
                &ticket,
                1_000_001,
            )
            .unwrap();
            complete_rustls_retry(&mut resumed, config);
            assert!(
                resumed.psk_accepted,
                "rustls accepted the recomputed retry binder"
            );
            assert!(!resumed.is_early_data_accepted());
        }
    }

    #[test]
    fn retry_with_incompatible_psk_hash_completes_a_certificate_handshake() {
        let mut client = handshake();
        let config = rustls_retry_config(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
        let ticket = complete_rustls_retry(&mut client, config.clone());
        let mut other =
            (*rustls_retry_config(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)).clone();
        other.session_storage = config.session_storage.clone();
        let mut resumed = ClientHandshake::new_resumption(
            client.config.clone(),
            QUIC_VERSION_V1,
            "example.com",
            vec![0x0f, 0],
            &[],
            &ticket,
            1_000_001,
        )
        .unwrap();
        complete_rustls_retry(&mut resumed, Arc::new(other));
        assert!(!resumed.psk_accepted);
        assert!(hello_extensions(&resumed.client_hello)
            .iter()
            .any(|(kind, _)| *kind == EXT_PRE_SHARED_KEY));
    }

    #[test]
    fn delayed_retry_updates_wrapping_ticket_age_before_rebinding() {
        let base = handshake();
        let ticket = ClientTicket {
            ticket: b"test-ticket".to_vec(),
            psk: Zeroizing::new(vec![7; 32]),
            suite: 0x1301,
            alpn: b"h3".to_vec(),
            peer_transport_params: vec![0x0f, 0],
            age_add: u32::MAX - 1000,
            lifetime_secs: 7200,
            received_at_ms: 1000,
        };
        let mut client = ClientHandshake::new_resumption(
            base.config.clone(),
            QUIC_VERSION_V1,
            "example.com",
            vec![0x0f, 0],
            &[],
            &ticket,
            1001,
        )
        .unwrap();
        let original_age = ticket.obfuscated_ticket_age(1001);
        client.resumption_age.as_mut().unwrap().1 =
            std::time::Instant::now() - std::time::Duration::from_secs(2);
        let first = client.client_hello.clone();
        let retry = retry_message(Some(crate::tls::safari_shape::GROUP_SECP256R1), None);
        client.read_handshake(&retry).unwrap();
        let second = &client.client_hello;
        let (_, psk) = hello_extensions(second)
            .into_iter()
            .find(|(kind, _)| *kind == EXT_PRE_SHARED_KEY)
            .unwrap();
        let age_offset = 4 + ticket.ticket.len();
        let new_age = u32::from_be_bytes(psk[age_offset..age_offset + 4].try_into().unwrap());
        assert!(new_age.wrapping_sub(original_age) >= 2000);
        assert!(
            new_age < original_age,
            "obfuscated ticket age wraps as a u32"
        );
        let suite = CipherSuite::Aes128GcmSha256;
        let mut binder_transcript = vec![0xfe, 0, 0, 32];
        binder_transcript.extend_from_slice(&suite.digest(&first));
        binder_transcript.extend_from_slice(&retry);
        binder_transcript.extend_from_slice(&second[..second.len() - 35]);
        let early = early_secret_from_psk(suite, &ticket.psk);
        let key = binder_finished_key(suite, &early).unwrap();
        let expected = psk_binder(suite, &key, &suite.digest(&binder_transcript)).unwrap();
        assert_eq!(&second[second.len() - 32..], expected);
    }

    #[test]
    fn unexpected_message_before_server_hello_is_rejected() {
        let mut hs = handshake();
        // EncryptedExtensions (0x08) while expecting ServerHello.
        let err = hs
            .read_handshake(&msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &[0, 0]))
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_UNEXPECTED_MESSAGE));
    }

    #[test]
    fn session_ticket_requires_quic_early_data_sentinel() {
        use super::super::ticket::{
            encode_new_session_ticket, NewSessionTicket, QUIC_MAX_EARLY_DATA,
        };

        for max_early_data in [
            None,
            Some(0),
            Some(1),
            Some(QUIC_MAX_EARLY_DATA - 1),
            Some(QUIC_MAX_EARLY_DATA),
        ] {
            let mut hs = handshake();
            // Set up the completed connection's resumption key schedule so a
            // valid ticket reaches the cache rather than an earlier return.
            let suite = CipherSuite::Aes128GcmSha256;
            let (mut schedule, _) =
                KeySchedule::after_server_hello(suite, None, &[0x11; 32], &[0x22; 32]).unwrap();
            schedule.derive_application(&[0x33; 32]).unwrap();
            schedule
                .finish_handshake(&suite.digest(&hs.transcript))
                .unwrap();
            hs.suite = Some(suite);
            hs.schedule = Some(schedule);
            hs.alpn = Some(b"h3".to_vec());
            hs.read_state = ReadState::Complete;
            hs.handshake_complete = true;
            let nst = encode_new_session_ticket(&NewSessionTicket {
                lifetime_secs: 7200,
                age_add: 1,
                nonce: vec![2],
                ticket: vec![3; 160],
                max_early_data,
            })
            .unwrap();

            let result = hs.read_handshake(&nst);
            if max_early_data.is_some_and(|max| max != QUIC_MAX_EARLY_DATA) {
                assert!(
                    matches!(result, Err(QuicTlsError::Protocol(_))),
                    "{max_early_data:?}: {result:?}"
                );
                assert!(hs.take_session_ticket(1_000_000).is_none());
            } else {
                result.unwrap();
                assert_eq!(
                    hs.take_session_ticket(1_000_000).is_some(),
                    max_early_data.is_some()
                );
                assert!(!hs.is_handshaking());
            }
        }
    }

    #[test]
    fn malformed_session_ticket_is_not_silently_ignored() {
        use super::super::ticket::{encode_new_session_ticket, NewSessionTicket};

        let nst = encode_new_session_ticket(&NewSessionTicket {
            lifetime_secs: 7200,
            age_add: 1,
            nonce: Vec::new(),
            ticket: vec![3],
            max_early_data: None,
        })
        .unwrap();
        let mut hs = handshake();
        hs.read_state = ReadState::Complete;
        let truncated_body = &nst[4..nst.len() - 1];
        let error = hs
            .read_handshake(&msg(HANDSHAKE_NEW_SESSION_TICKET, truncated_body))
            .expect_err("malformed NewSessionTicket must fail the connection");
        assert_eq!(error.alert_description(), Some(ALERT_DECODE_ERROR));
        assert!(hs.take_session_ticket(1_000_000).is_none());
    }

    #[test]
    fn incomplete_hello_retry_request_is_rejected() {
        let mut hs = handshake();
        let err = hs
            .read_handshake(&msg(
                HANDSHAKE_SERVER_HELLO,
                &server_hello_body(HRR_RANDOM, &[]),
            ))
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_MISSING_EXTENSION));
    }

    #[test]
    fn oversized_handshake_message_is_rejected_before_buffering() {
        let mut hs = handshake();
        let big = (MAX_HANDSHAKE_MESSAGE + 1) as u32;
        let header = [
            HANDSHAKE_SERVER_HELLO,
            (big >> 16) as u8,
            (big >> 8) as u8,
            big as u8,
        ];
        let err = hs.read_handshake(&header).unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_DECODE_ERROR));
    }

    #[test]
    fn server_hello_without_tls13_supported_versions_is_rejected() {
        let mut hs = handshake();
        // No supported_versions=0x0304 extension → required extension missing.
        let err = hs
            .read_handshake(&msg(
                HANDSHAKE_SERVER_HELLO,
                &server_hello_body([0x22; 32], &[]),
            ))
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_MISSING_EXTENSION));
    }

    fn server_hello_with_extra_extensions(extra: &[(u16, &[u8])]) -> Vec<u8> {
        let mut extensions = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        extensions.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        extensions.extend_from_slice(&36_u16.to_be_bytes());
        extensions.extend_from_slice(&GROUP_X25519.to_be_bytes());
        extensions.extend_from_slice(&32_u16.to_be_bytes());
        extensions.extend_from_slice(&[0x22; 32]);
        for (ty, data) in extra {
            extensions.extend_from_slice(&ty.to_be_bytes());
            extensions.extend_from_slice(&(data.len() as u16).to_be_bytes());
            extensions.extend_from_slice(data);
        }
        server_hello_body([0x33; 32], &extensions)
    }

    #[test]
    fn server_hello_duplicate_pre_shared_key_is_rejected() {
        let body = server_hello_with_extra_extensions(&[
            (EXT_PRE_SHARED_KEY, &[0x00, 0x00]),
            (EXT_PRE_SHARED_KEY, &[0x00, 0x00]),
        ]);
        let err = parse_server_hello_body(&body, true)
            .err()
            .expect("duplicate pre_shared_key must be rejected");
        assert_eq!(err.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
    }

    #[test]
    fn server_hello_duplicate_key_share_and_supported_versions_are_rejected() {
        let mut key_share = vec![0x00, 0x1d, 0x00, 0x20];
        key_share.extend_from_slice(&[0x22; 32]);
        for (ty, data) in [
            (EXT_SUPPORTED_VERSIONS, &[0x03, 0x04][..]),
            (EXT_KEY_SHARE, key_share.as_slice()),
        ] {
            let body = server_hello_with_extra_extensions(&[(ty, data)]);
            let err = parse_server_hello_body(&body, false)
                .err()
                .expect("duplicate ServerHello extension must be rejected");
            assert_eq!(err.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
        }
    }

    #[test]
    fn server_hello_unknown_and_grease_extensions_are_rejected_even_if_repeated() {
        // Unknown extensions already fail on their first occurrence. GREASE is
        // an offer, never a valid ServerHello selection (RFC 8701 section 3.1).
        for ty in [0xbeef, 0x0a0a] {
            for count in [1, 2] {
                let extra = vec![(ty, &[][..]); count];
                let body = server_hello_with_extra_extensions(&extra);
                let err = parse_server_hello_body(&body, true)
                    .err()
                    .expect("unknown ServerHello extension must be rejected");
                assert_eq!(err.alert_description(), Some(ALERT_UNSUPPORTED_EXTENSION));
            }
        }
    }

    #[test]
    fn server_hello_valid_cold_and_resumed_extensions_are_accepted() {
        let cold = server_hello_with_extra_extensions(&[]);
        for offered_psk in [false, true] {
            // A server may decline resumption and return a cold ServerHello.
            let parsed = parse_server_hello_body(&cold, offered_psk).unwrap();
            assert_eq!(parsed.suite, CipherSuite::Aes128GcmSha256);
            assert_eq!(parsed.key_share_group, GROUP_X25519);
            assert_eq!(parsed.key_share, [0x22; 32]);
            assert!(!parsed.psk_selected);
        }
        let resumed = server_hello_with_extra_extensions(&[(EXT_PRE_SHARED_KEY, &[0x00, 0x00])]);
        let parsed = parse_server_hello_body(&resumed, true).unwrap();
        assert!(parsed.psk_selected);
        assert_eq!(parsed.key_share, [0x22; 32]);
    }

    #[test]
    fn partial_message_buffers_across_reads() {
        let mut hs = handshake();
        let m = msg(HANDSHAKE_SERVER_HELLO, &server_hello_body([0x33; 32], &[]));
        let (first, second) = m.split_at(10);
        // The incomplete prefix yields neither readiness nor an error.
        assert!(!hs.read_handshake(first).unwrap());
        // Completing the message then surfaces the rejection (the test SH carries
        // no supported_versions), proving the two halves were reassembled.
        assert!(hs.read_handshake(second).is_err());
    }

    /// An ALPN extension body selecting a single `proto`.
    fn alpn_ext_body(proto: &[u8]) -> Vec<u8> {
        let mut list = vec![proto.len() as u8];
        list.extend_from_slice(proto);
        let mut out = (list.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&list);
        out
    }

    /// An EncryptedExtensions body from `(ext_type, ext_body)` pairs.
    fn encrypted_extensions(exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut ext = Vec::new();
        for (ty, body) in exts {
            ext.extend_from_slice(&ty.to_be_bytes());
            ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
            ext.extend_from_slice(body);
        }
        let mut ee = (ext.len() as u16).to_be_bytes().to_vec();
        ee.extend_from_slice(&ext);
        ee
    }

    #[test]
    fn server_alpn_not_offered_is_rejected() {
        // The client offers only h3; a server selecting h2 must be rejected
        // (RFC 7301 §3.2) rather than completing on an unoffered protocol.
        let mut hs = handshake();
        hs.read_state = ReadState::EncryptedExtensions;
        let alpn = alpn_ext_body(b"h2");
        let ee = encrypted_extensions(&[(EXT_ALPN, alpn.as_slice())]);
        let err = hs
            .read_handshake(&msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee))
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
    }

    #[test]
    fn server_alpn_offered_is_accepted() {
        let mut hs = handshake();
        hs.read_state = ReadState::EncryptedExtensions;
        let alpn = alpn_ext_body(b"h3");
        let ee = encrypted_extensions(&[
            (EXT_ALPN, alpn.as_slice()),
            (EXT_QUIC_TRANSPORT_PARAMETERS, &[0x0f, 0x00][..]),
        ]);
        hs.read_handshake(&msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee))
            .unwrap();
        assert_eq!(hs.alpn_protocol(), Some(&b"h3"[..]));
    }

    #[test]
    fn duplicate_alpn_extension_is_rejected() {
        // A second ALPN extension is a malformed message a real stack rejects;
        // tolerating it is an active-probe distinguisher.
        let mut hs = handshake();
        hs.read_state = ReadState::EncryptedExtensions;
        let alpn = alpn_ext_body(b"h3");
        let ee = encrypted_extensions(&[(EXT_ALPN, alpn.as_slice()), (EXT_ALPN, alpn.as_slice())]);
        let err = hs
            .read_handshake(&msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee))
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
    }

    #[test]
    fn unsolicited_encrypted_extension_is_rejected() {
        // RFC 8446 §4.2: a client MUST abort with unsupported_extension on an
        // extension it did not request. Silently ignoring it completed handshakes a
        // conformant client rejects — an active-probe distinguisher.
        let mut hs = handshake();
        hs.read_state = ReadState::EncryptedExtensions;
        let alpn = alpn_ext_body(b"h3");
        // padding(21): legal in a ClientHello, never in EncryptedExtensions.
        let ee = encrypted_extensions(&[
            (EXT_ALPN, alpn.as_slice()),
            (EXT_QUIC_TRANSPORT_PARAMETERS, &[0x0f, 0x00][..]),
            (0x0015, &[][..]),
        ]);
        let err = hs
            .read_handshake(&msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee))
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_UNSUPPORTED_EXTENSION));
    }

    #[test]
    fn early_data_without_a_0rtt_offer_is_rejected() {
        // The server may echo early_data only if we offered 0-RTT. A cold-start
        // handshake never sent it, so accepting the echo would record an accepted
        // 0-RTT state that never existed, and is leniency a real client lacks.
        let mut hs = handshake();
        assert!(
            hs.resumption_psk.is_none(),
            "the cold-start fixture must offer no 0-RTT"
        );
        hs.read_state = ReadState::EncryptedExtensions;
        let alpn = alpn_ext_body(b"h3");
        let ee = encrypted_extensions(&[
            (EXT_ALPN, alpn.as_slice()),
            (EXT_QUIC_TRANSPORT_PARAMETERS, &[0x0f, 0x00][..]),
            (EXT_EARLY_DATA, &[][..]),
        ]);
        let err = hs
            .read_handshake(&msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee))
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_UNSUPPORTED_EXTENSION));
    }

    #[test]
    fn hrr_forbids_early_data_even_when_the_psk_is_accepted() {
        let alpn = alpn_ext_body(b"h3");
        let ee = encrypted_extensions(&[
            (EXT_ALPN, alpn.as_slice()),
            (EXT_QUIC_TRANSPORT_PARAMETERS, &[0x0f, 0x00][..]),
            (EXT_EARLY_DATA, &[][..]),
        ]);
        let mut hs = handshake();
        hs.psk_accepted = true;
        hs.handle_encrypted_extensions(&ee).unwrap();
        assert!(hs.is_early_data_accepted());

        let mut hs = handshake();
        hs.psk_accepted = true;
        hs.retry_suite = Some(CipherSuite::Aes128GcmSha256);
        let error = hs.handle_encrypted_extensions(&ee).unwrap_err();
        assert_eq!(error.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
        assert!(!hs.is_early_data_accepted());
    }

    #[test]
    fn offered_extensions_answered_in_encrypted_extensions_are_accepted() {
        // The strict catch-all must not reject what a REAL server legitimately
        // answers: we offer server_name and supported_groups, and RFC 8446 §4.2
        // permits both in EncryptedExtensions. Rejecting an SNI acknowledgement
        // would break interop with ordinary TLS servers.
        let mut hs = handshake();
        hs.read_state = ReadState::EncryptedExtensions;
        let alpn = alpn_ext_body(b"h3");
        let ee = encrypted_extensions(&[
            (EXT_SERVER_NAME, &[][..]),
            (EXT_SUPPORTED_GROUPS, &[0x00, 0x02, 0x00, 0x1d][..]),
            (EXT_ALPN, alpn.as_slice()),
            (EXT_QUIC_TRANSPORT_PARAMETERS, &[0x0f, 0x00][..]),
        ]);
        hs.read_handshake(&msg(HANDSHAKE_ENCRYPTED_EXTENSIONS, &ee))
            .unwrap();
        assert_eq!(hs.alpn_protocol(), Some(&b"h3"[..]));
    }

    #[test]
    fn alpn_list_with_more_than_one_protocol_is_rejected() {
        // RFC 7301 §3.2: the server selects exactly one protocol.
        let mut list = Vec::new();
        for p in [b"h3".as_slice(), b"h2".as_slice()] {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        let err = parse_selected_alpn(&data).unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_DECODE_ERROR));
    }

    #[test]
    fn certificate_verify_trailing_bytes_rejected() {
        // scheme (0x0403) + u16-length signature; exact body parses...
        let mut body = vec![0x04, 0x03, 0x00, 0x03, 0xaa, 0xbb, 0xcc];
        let (scheme, sig) = parse_certificate_verify_body(&body).unwrap();
        assert_eq!(scheme, 0x0403);
        assert_eq!(sig, &[0xaa, 0xbb, 0xcc]);
        // ...but bytes after the signature are rejected, matching the sibling
        // parsers' strictness (fail closed on trailing garbage).
        body.push(0x00);
        let err = parse_certificate_verify_body(&body).unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_DECODE_ERROR));
    }

    // --- compute_shared_secret: server key_share validation ----------------
    // This is the QUIC client's key-exchange validator over an unauthenticated
    // (pre-Finished) server key_share, yet none of its fail-closed arms had a
    // test. Each case pins one arm; all are pure test calls, no wire change.

    #[test]
    fn x25519_key_share_wrong_length_rejected() {
        let hs = handshake();
        for bad in [
            vec![0_u8; X25519_KEY_LEN - 1],
            vec![0_u8; X25519_KEY_LEN + 1],
            Vec::new(),
        ] {
            let err = hs.compute_shared_secret(GROUP_X25519, &bad).unwrap_err();
            assert_eq!(err.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
        }
    }

    #[test]
    fn x25519_key_share_valid_length_is_accepted() {
        use crate::crypto::session::X25519KeyPair;
        // A well-formed, non-degenerate peer share must compute a secret, so the
        // length guard is not accidentally over-rejecting the happy path.
        let hs = handshake();
        let peer = X25519KeyPair::generate();
        let shared = hs
            .compute_shared_secret(GROUP_X25519, &peer.public)
            .expect("valid X25519 share computes a shared secret");
        assert_eq!(shared.len(), X25519_KEY_LEN);
    }

    #[test]
    fn hybrid_key_share_wrong_length_rejected() {
        let hs = handshake();
        let good = MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN;
        for bad in [vec![0_u8; good - 1], vec![0_u8; good + 1], Vec::new()] {
            let err = hs
                .compute_shared_secret(GROUP_X25519_MLKEM768, &bad)
                .unwrap_err();
            assert_eq!(err.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
        }
    }

    #[test]
    fn unsupported_key_share_group_rejected() {
        let hs = handshake();
        // secp256r1 (0x0017) and a GREASE value are both groups the client never
        // offers; a server selecting one must be rejected, not silently used.
        for group in [0x0017_u16, 0x0a0a] {
            let err = hs
                .compute_shared_secret(group, &[0_u8; X25519_KEY_LEN])
                .unwrap_err();
            assert_eq!(err.alert_description(), Some(ALERT_ILLEGAL_PARAMETER));
        }
    }

    #[test]
    fn degenerate_x25519_shared_secret_rejected() {
        // The anti-small-order guard: an all-zero ECDH output is rejected, a
        // non-zero one passes. Pins the contributory-behaviour check directly.
        assert_eq!(
            reject_degenerate_x25519(&[0_u8; X25519_KEY_LEN])
                .unwrap_err()
                .alert_description(),
            Some(ALERT_ILLEGAL_PARAMETER),
        );
        let mut nonzero = [0_u8; X25519_KEY_LEN];
        nonzero[0] = 1;
        reject_degenerate_x25519(&nonzero).unwrap();
    }

    fn drain_authentication_flight(
        mut write: impl FnMut(&mut Vec<u8>) -> Option<KeyChange>,
    ) -> (Vec<u8>, Vec<&'static str>) {
        let mut flight = Vec::new();
        let mut changes = Vec::new();
        for _ in 0..8 {
            let mut bytes = Vec::new();
            let change = write(&mut bytes);
            let done = bytes.is_empty() && change.is_none();
            if let Some(change) = change {
                changes.push(match change {
                    KeyChange::RejectZeroRtt => "reject_early",
                    KeyChange::ZeroRtt { .. } => "early",
                    KeyChange::Handshake { .. } => "handshake",
                    KeyChange::OneRtt { .. } => "application",
                });
            }
            flight.extend_from_slice(&bytes);
            if done {
                return (flight, changes);
            }
        }
        panic!("handshake output did not quiesce");
    }

    fn authentication_test_server() -> super::super::ServerHandshake {
        use aws_lc_rs::{
            rand::SystemRandom,
            signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
        };
        let signing =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let mut server = super::super::ServerHandshake::new(
            Arc::new(vec![vec![0x30, 3, 2, 1, 0]]),
            signing.as_ref(),
            vec![b"h3".to_vec()],
            vec![0x0f, 0],
            Some(Zeroizing::new([0x55; 32])),
        )
        .unwrap();
        server.set_zero_rtt_guard(test_replay_guard());
        server
    }

    // Drive the actual cold handshake up to, but not including, a selected
    // server message. Every MAC below is initially produced by the real peer.
    fn client_before_server_message(
        kind: u8,
    ) -> (ClientHandshake, super::super::ServerHandshake, Vec<Vec<u8>>) {
        let mut client = handshake();
        let mut server = authentication_test_server();
        let (hello, _) = drain_authentication_flight(|bytes| client.write_handshake(bytes));
        server.read_handshake(&hello).unwrap();
        let (flight, changes) = drain_authentication_flight(|bytes| server.write_handshake(bytes));
        assert_eq!(changes, ["handshake", "application"]);
        let mut rest = Vec::new();
        let mut cursor = 0;
        while cursor < flight.len() {
            let length = ((flight[cursor + 1] as usize) << 16)
                | ((flight[cursor + 2] as usize) << 8)
                | flight[cursor + 3] as usize;
            let message = &flight[cursor..cursor + 4 + length];
            if !rest.is_empty() || message[0] == kind {
                rest.push(message.to_vec());
            } else {
                client.read_handshake(message).unwrap();
            }
            cursor += message.len();
        }
        assert_eq!(rest.first().map(|message| message[0]), Some(kind));
        let (bytes, changes) = drain_authentication_flight(|bytes| client.write_handshake(bytes));
        assert!(bytes.is_empty());
        assert_eq!(changes, ["handshake"]);
        (client, server, rest)
    }

    fn assert_client_has_no_application_flight(client: &mut ClientHandshake) {
        assert!(client.is_handshaking());
        assert!(client.pending_client_finished.is_none());
        assert!(client.pending_1rtt_keys.is_none());
        assert!(client.pending_session_ticket.is_none());
        assert!(client.resumption_master_secret().is_err());
        assert!(client
            .export_keying_material(&mut [0; 32], b"unfinished", b"")
            .is_err());
        let (bytes, changes) = drain_authentication_flight(|bytes| client.write_handshake(bytes));
        assert!(bytes.is_empty() && changes.is_empty());
    }

    #[test]
    fn server_finished_mac_or_length_failure_does_not_commit_client_application_state() {
        for variant in 0..4 {
            let (mut client, server, flight) = client_before_server_message(HANDSHAKE_FINISHED);
            assert_eq!(client.read_state, ReadState::Finished);
            let transcript = client.transcript.clone();
            let mut body = flight[0][4..].to_vec();
            match variant {
                0 => body[0] ^= 1,
                1 => {
                    body.pop();
                }
                2 => body.push(0),
                _ => body.clear(),
            }
            let error = client
                .read_handshake(&msg(HANDSHAKE_FINISHED, &body))
                .unwrap_err();
            assert_eq!(error.alert_description(), Some(ALERT_DECRYPT_ERROR));
            assert_eq!(client.read_state, ReadState::Finished);
            assert_eq!(client.transcript, transcript);
            assert_client_has_no_application_flight(&mut client);
            assert!(
                server.is_handshaking(),
                "no client Finished or ticket was produced"
            );
        }
    }

    #[test]
    fn fragmented_server_finished_installs_application_keys_only_after_complete_verified_message() {
        for cut in [0, 1, 3, 4, 35] {
            let (mut client, mut server, flight) = client_before_server_message(HANDSHAKE_FINISHED);
            let finished = &flight[0];
            assert_eq!(finished.len(), 36);
            client.read_handshake(&finished[..cut]).unwrap();
            assert_eq!(client.read_state, ReadState::Finished);
            assert_client_has_no_application_flight(&mut client);
            client.read_handshake(&finished[cut..]).unwrap();
            assert_eq!(client.read_state, ReadState::Complete);
            let (client_finished, changes) =
                drain_authentication_flight(|bytes| client.write_handshake(bytes));
            assert_eq!(changes, ["application"]);
            assert!(!client.is_handshaking());
            server.read_handshake(&client_finished).unwrap();
            assert!(!server.is_handshaking());
            let (ticket, changes) =
                drain_authentication_flight(|bytes| server.write_handshake(bytes));
            assert!(changes.is_empty());
            assert_eq!(ticket[0], HANDSHAKE_NEW_SESSION_TICKET);
            client.read_handshake(&ticket).unwrap();
            assert!(client.take_session_ticket(1_000_000).is_some());
        }
    }

    fn zlib_bytes(plain: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut compressor =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        compressor.write_all(plain).unwrap();
        compressor.finish().unwrap()
    }

    fn compressed_certificate_body(algorithm: u16, declared: usize, compressed: &[u8]) -> Vec<u8> {
        let mut body = algorithm.to_be_bytes().to_vec();
        body.extend_from_slice(&(declared as u32).to_be_bytes()[1..]);
        body.extend_from_slice(&(compressed.len() as u32).to_be_bytes()[1..]);
        body.extend_from_slice(compressed);
        body
    }

    #[test]
    fn compressed_certificate_real_state_path_preserves_wire_transcript_and_exact_cap() {
        for at_cap in [false, true] {
            let (mut client, _, remaining) = client_before_server_message(HANDSHAKE_CERTIFICATE);
            let (certificate, expected) = if at_cap {
                let der = vec![0; MAX_DECOMPRESSED_CERT_CHAIN - 9];
                let mut body = vec![0]; // empty certificate_request_context
                body.extend_from_slice(&((der.len() + 5) as u32).to_be_bytes()[1..]);
                body.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
                body.extend_from_slice(&der);
                body.extend_from_slice(&[0, 0]); // empty per-certificate extensions
                assert_eq!(body.len(), MAX_DECOMPRESSED_CERT_CHAIN);
                (body, vec![der])
            } else {
                (remaining[0][4..].to_vec(), vec![vec![0x30, 3, 2, 1, 0]])
            };
            let body = compressed_certificate_body(1, certificate.len(), &zlib_bytes(&certificate));
            let message = msg(HANDSHAKE_COMPRESSED_CERTIFICATE, &body);
            let mut transcript = client.transcript.clone();
            transcript.extend_from_slice(&message);
            client.read_handshake(&message).unwrap();
            assert_eq!(client.read_state, ReadState::CertificateVerify);
            assert_eq!(client.server_certs, expected);
            assert_eq!(
                client.transcript, transcript,
                "hash compressed wire bytes, not inflated bytes"
            );
            // This test stops at CertificateVerify: the modified server flight
            // deliberately has no peer signature/Finished over its new transcript.
            assert_client_has_no_application_flight(&mut client);
        }
    }

    #[test]
    fn malformed_compressed_certificates_cannot_advance_the_real_client_state() {
        let (_, _, remaining) = client_before_server_message(HANDSHAKE_CERTIFICATE);
        let certificate = &remaining[0][4..];
        let compressed = zlib_bytes(certificate);
        let good = compressed_certificate_body(1, certificate.len(), &compressed);
        let mut vector_truncated = good.clone();
        vector_truncated.pop();
        let mut outer_trailing = good.clone();
        outer_trailing.push(0);
        let mut stream_trailing = compressed.clone();
        stream_trailing.push(0);
        let cases = [
            (
                "algorithm",
                compressed_certificate_body(2, certificate.len(), &compressed),
                ALERT_ILLEGAL_PARAMETER,
            ),
            (
                "declared cap",
                compressed_certificate_body(1, MAX_DECOMPRESSED_CERT_CHAIN + 1, &compressed),
                ALERT_ILLEGAL_PARAMETER,
            ),
            (
                "inflation cap",
                compressed_certificate_body(
                    1,
                    1,
                    &zlib_bytes(&vec![0; MAX_DECOMPRESSED_CERT_CHAIN + 1]),
                ),
                ALERT_BAD_CERTIFICATE,
            ),
            (
                "length mismatch",
                compressed_certificate_body(1, certificate.len() + 1, &compressed),
                ALERT_BAD_CERTIFICATE,
            ),
            (
                "invalid zlib",
                compressed_certificate_body(1, certificate.len(), &[0xff, 0xff]),
                ALERT_BAD_CERTIFICATE,
            ),
            ("truncated vector", vector_truncated, ALERT_DECODE_ERROR),
            (
                "truncated zlib checksum",
                compressed_certificate_body(
                    1,
                    certificate.len(),
                    &compressed[..compressed.len() - 1],
                ),
                ALERT_BAD_CERTIFICATE,
            ),
            ("outer trailing", outer_trailing, ALERT_DECODE_ERROR),
            (
                "stream trailing",
                compressed_certificate_body(1, certificate.len(), &stream_trailing),
                ALERT_BAD_CERTIFICATE,
            ),
        ];
        for (label, body, alert) in cases {
            let (mut client, _, _) = client_before_server_message(HANDSHAKE_CERTIFICATE);
            let transcript = client.transcript.clone();
            let error = client
                .read_handshake(&msg(HANDSHAKE_COMPRESSED_CERTIFICATE, &body))
                .expect_err(label);
            assert_eq!(error.alert_description(), Some(alert), "{label}");
            assert_eq!(client.read_state, ReadState::Certificate, "{label}");
            assert!(client.server_certs.is_empty(), "{label}");
            assert_eq!(client.transcript, transcript, "{label}");
            assert_client_has_no_application_flight(&mut client);
        }
    }

    #[test]
    fn review_server_certificate_rejects_context_and_empty_chain_before_state_commit() {
        let (_, _, remaining) = client_before_server_message(HANDSHAKE_CERTIFICATE);
        let valid = &remaining[0][4..];
        let mut with_context = vec![1, 0x61];
        with_context.extend_from_slice(&valid[1..]);
        let mut long_context = vec![255];
        long_context.extend_from_slice(&[0x62; 255]);
        long_context.extend_from_slice(&valid[1..]);
        for body in [
            with_context,
            long_context,
            vec![0, 0, 0, 0],
            vec![0, 0, 0, 5, 0, 0, 0, 0, 0],
        ] {
            for compressed in [false, true] {
                let (mut client, _, remaining) =
                    client_before_server_message(HANDSHAKE_CERTIFICATE);
                let transcript = client.transcript.clone();
                let message = if compressed {
                    msg(
                        HANDSHAKE_COMPRESSED_CERTIFICATE,
                        &compressed_certificate_body(1, body.len(), &zlib_bytes(&body)),
                    )
                } else {
                    msg(HANDSHAKE_CERTIFICATE, &body)
                };
                let error = client
                    .read_handshake(&message)
                    .expect_err("invalid Certificate cannot advance the real client");
                assert_eq!(error.alert_description(), Some(ALERT_DECODE_ERROR));
                assert_eq!(client.read_state, ReadState::Certificate);
                assert!(client.server_certs.is_empty());
                assert_eq!(client.transcript, transcript);
                assert_client_has_no_application_flight(&mut client);
                for valid_message in remaining {
                    let error = client
                        .read_handshake(&valid_message)
                        .expect_err("a later valid flight cannot revive failed TLS");
                    assert_eq!(error.alert_description(), Some(ALERT_DECODE_ERROR));
                    assert_eq!(client.transcript, transcript);
                    assert_client_has_no_application_flight(&mut client);
                }
            }
        }
    }

    #[test]
    fn review_server_alpn_name_must_not_be_empty() {
        let error =
            parse_selected_alpn(&[0, 1, 0]).expect_err("RFC 7301 protocol names are nonempty");
        assert_eq!(error.alert_description(), Some(ALERT_DECODE_ERROR));
        assert_eq!(parse_selected_alpn(&[0, 3, 2, b'h', b'3']).unwrap(), b"h3");
    }

    #[test]
    fn compressed_certificate_alerts_match_tcp_rfc_boundaries() {
        let (_, _, remaining) = client_before_server_message(HANDSHAKE_CERTIFICATE);
        let plain = &remaining[0][4..];
        let compressed = zlib_bytes(plain);
        let body = compressed_certificate_body(1, plain.len(), &compressed);
        assert!(parse_compressed_certificate_body(&body).is_ok());
        assert_eq!(
            crate::tls::safari27::compressed_certificate_alert_for_test(&body),
            None
        );
        let mut stream_tail = compressed.clone();
        stream_tail.push(0);
        let mut outer_tail = body.clone();
        outer_tail.push(0);
        let mut truncated_vector = body;
        truncated_vector.pop();
        let cases = [
            (
                compressed_certificate_body(2, plain.len(), &compressed),
                ALERT_ILLEGAL_PARAMETER,
            ),
            (
                compressed_certificate_body(1, MAX_DECOMPRESSED_CERT_CHAIN + 1, &[0xff]),
                ALERT_ILLEGAL_PARAMETER,
            ),
            (
                compressed_certificate_body(1, plain.len(), &[0xff]),
                ALERT_BAD_CERTIFICATE,
            ),
            (
                compressed_certificate_body(1, plain.len(), &compressed[..compressed.len() - 1]),
                ALERT_BAD_CERTIFICATE,
            ),
            (
                compressed_certificate_body(1, plain.len(), &stream_tail),
                ALERT_BAD_CERTIFICATE,
            ),
            (
                compressed_certificate_body(1, plain.len() + 1, &compressed),
                ALERT_BAD_CERTIFICATE,
            ),
            (
                compressed_certificate_body(1, plain.len() - 1, &compressed),
                ALERT_BAD_CERTIFICATE,
            ),
            (outer_tail, ALERT_DECODE_ERROR),
            (truncated_vector, ALERT_DECODE_ERROR),
            (
                compressed_certificate_body(1, plain.len(), &[]),
                ALERT_DECODE_ERROR,
            ),
            (vec![0, 2], ALERT_DECODE_ERROR),
        ];
        for (body, expected) in cases {
            assert_eq!(
                parse_compressed_certificate_body(&body)
                    .unwrap_err()
                    .alert_description(),
                Some(expected)
            );
            assert_eq!(
                crate::tls::safari27::compressed_certificate_alert_for_test(&body),
                Some(expected)
            );
        }
    }

    #[test]
    fn valid_psk_without_early_data_skips_guard_and_completes_certificate_fallback() {
        use super::super::ticket::{seal_ticket, TicketState};
        use super::super::ZeroRttGuard;
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct SpyGuard(AtomicUsize);
        impl ZeroRttGuard for SpyGuard {
            fn accept_ticket(&self, _: &[u8], _: u64) -> bool {
                self.0.fetch_add(1, Ordering::SeqCst);
                true
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let state = TicketState {
            suite: 0x1301,
            alpn: b"h3".to_vec(),
            psk: Zeroizing::new(vec![0x34; 32]),
            issued_at: now - 1,
            lifetime_secs: 3600,
        };
        let ticket = ClientTicket {
            ticket: seal_ticket(&[0x55; 32], &state).unwrap(),
            psk: state.psk.clone(),
            suite: state.suite,
            alpn: state.alpn.clone(),
            peer_transport_params: vec![0x0f, 0],
            age_add: 0,
            lifetime_secs: 3600,
            received_at_ms: now * 1000,
        };
        let mut client = ClientHandshake::new_resumption(
            handshake().config.clone(),
            QUIC_VERSION_V1,
            "example.com",
            vec![0x0f, 0],
            &[],
            &ticket,
            now * 1000,
        )
        .unwrap();
        // Only this test fixture's pre-emission offer/transcript changes. The
        // shared test helper uses the production server parser to assert that
        // the actual wire retains PSK identity/binder while omitting early_data.
        let hello = super::super::server::tests::psk_offer_without_early_data(
            &client.client_hello,
            &ticket.psk,
        );
        client.client_hello = hello.clone();
        client.transcript = hello;
        client.pending_0rtt_keys = None;
        let guard = Arc::new(SpyGuard(AtomicUsize::new(0)));
        let mut server = authentication_test_server();
        server.set_zero_rtt_guard(guard.clone());
        let (hello, changes) = drain_authentication_flight(|bytes| client.write_handshake(bytes));
        assert!(changes.is_empty());
        server.read_handshake(&hello).unwrap();
        assert_eq!(guard.0.load(Ordering::SeqCst), 0);
        let (flight, changes) = drain_authentication_flight(|bytes| server.write_handshake(bytes));
        assert_eq!(changes, ["handshake", "application"]);
        assert!(!server.is_early_data_accepted());
        client.read_handshake(&flight).unwrap();
        assert!(!client.psk_accepted);
        assert!(!client.is_early_data_accepted());
        assert!(client.peer_certificates().is_some());
        let (finished, _) = drain_authentication_flight(|bytes| client.write_handshake(bytes));
        server.read_handshake(&finished).unwrap();
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(guard.0.load(Ordering::SeqCst), 0);
        let (mut client_exporter, mut server_exporter) = ([0; 32], [0; 32]);
        client
            .export_keying_material(&mut client_exporter, b"no early", b"context")
            .unwrap();
        server
            .export_keying_material(&mut server_exporter, b"no early", b"context")
            .unwrap();
        assert_eq!(client_exporter, server_exporter);
    }

    #[test]
    fn rejects_forged_initial_and_cross_level_new_session_ticket() {
        // Regression test for F-029: NewSessionTicket must be accepted ONLY at
        // CryptoLevel::OneRtt; Initial / Handshake / cross-level split bytes
        // must fail closed with ALERT_UNEXPECTED_MESSAGE and never store a ticket.
        use super::super::ticket::{
            encode_new_session_ticket, NewSessionTicket, QUIC_MAX_EARLY_DATA,
        };

        let make_completed_client = || {
            let mut client = ClientHandshake::new(
                Arc::new(ClientConfig::new(
                    Arc::new(super::super::AcceptAnyServerCert),
                    vec![b"h3".to_vec()],
                )),
                QUIC_VERSION_V1,
                "example.com",
                vec![0x0f, 0],
                &[],
            )
            .unwrap();
            let mut server = authentication_test_server();
            let mut hello = Vec::new();
            assert!(client.write_handshake(&mut hello).is_none());
            server
                .read_handshake_at(CryptoLevel::Initial, &hello)
                .unwrap();

            let mut server_hello = Vec::new();
            assert!(matches!(
                server.write_handshake(&mut server_hello),
                Some(KeyChange::Handshake { .. }) | None
            ));
            if server_hello.is_empty() {
                panic!("server must emit ServerHello");
            }
            let mut handshake_flight = Vec::new();
            let mut saw_one_rtt = false;
            while let Some(kc) = server.write_handshake(&mut handshake_flight) {
                if matches!(kc, KeyChange::OneRtt { .. }) {
                    saw_one_rtt = true;
                }
            }
            assert!(saw_one_rtt);

            client
                .read_handshake_at(CryptoLevel::Initial, &server_hello)
                .unwrap();
            client
                .read_handshake_at(CryptoLevel::Handshake, &handshake_flight)
                .unwrap();
            let mut client_fin = Vec::new();
            let _ = client.write_handshake(&mut client_fin);
            let _ = client.write_handshake(&mut client_fin);
            assert!(!client.is_handshaking());
            client
        };

        let forged_ticket = encode_new_session_ticket(&NewSessionTicket {
            lifetime_secs: 600,
            age_add: 0x11223344,
            nonce: vec![0xaa; 8],
            ticket: vec![0xbb; 32],
            max_early_data: Some(QUIC_MAX_EARLY_DATA),
        })
        .unwrap();

        // 1. Forged Initial-level NewSessionTicket is rejected and never stored.
        let mut client = make_completed_client();
        let err = client
            .read_handshake_at(CryptoLevel::Initial, &forged_ticket)
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_UNEXPECTED_MESSAGE));
        assert!(client.take_session_ticket(1_000).is_none());

        // 2. Forged Handshake-level NewSessionTicket is rejected and never stored.
        let mut client = make_completed_client();
        let err = client
            .read_handshake_at(CryptoLevel::Handshake, &forged_ticket)
            .unwrap_err();
        assert_eq!(err.alert_description(), Some(ALERT_UNEXPECTED_MESSAGE));
        assert!(client.take_session_ticket(1_000).is_none());

        // 3. Cross-level split: buffer a valid partial Handshake-level message
        //    at Handshake level (accepted into self.inbound[Handshake]), then
        //    deliver OneRtt CRYPTO bytes — the lower-level residual guard must
        //    reject with ALERT_UNEXPECTED_MESSAGE.
        let mut partial_client = ClientHandshake::new(
            Arc::new(ClientConfig::new(
                Arc::new(super::super::AcceptAnyServerCert),
                vec![b"h3".to_vec()],
            )),
            QUIC_VERSION_V1,
            "example.com",
            vec![0x0f, 0],
            &[],
        )
        .unwrap();
        let mut partial_server = authentication_test_server();
        let mut partial_ch = Vec::new();
        assert!(partial_client.write_handshake(&mut partial_ch).is_none());
        partial_server
            .read_handshake_at(CryptoLevel::Initial, &partial_ch)
            .unwrap();
        let mut partial_sh = Vec::new();
        let _ = partial_server.write_handshake(&mut partial_sh);
        let mut partial_hs = Vec::new();
        while partial_server.write_handshake(&mut partial_hs).is_some() {}
        partial_client
            .read_handshake_at(CryptoLevel::Initial, &partial_sh)
            .unwrap();
        // Feed only a partial Handshake-level prefix (buffers cleanly without error).
        partial_client
            .read_handshake_at(CryptoLevel::Handshake, &partial_hs[..6])
            .unwrap();
        assert!(!partial_client.inbound[CryptoLevel::Handshake as usize].is_empty());
        // Attempting to continue at OneRtt while Handshake has buffered partial bytes fails.
        let err_split = partial_client
            .read_handshake_at(CryptoLevel::OneRtt, &partial_hs[6..])
            .unwrap_err();
        assert_eq!(
            err_split.alert_description(),
            Some(ALERT_UNEXPECTED_MESSAGE)
        );
        assert!(err_split.to_string().contains("across encryption levels"));

        // 4. Genuine 1-RTT NewSessionTicket is accepted and stored.
        let mut client = make_completed_client();
        client
            .read_handshake_at(CryptoLevel::OneRtt, &forged_ticket)
            .unwrap();
        let stored = client
            .take_session_ticket(1_000)
            .expect("genuine 1-RTT NewSessionTicket must be accepted");
        assert_eq!(stored.ticket, vec![0xbb; 32]);
    }

    #[test]
    fn standalone_x25519_selection_uses_independent_keypair() {
        let mut client = ClientHandshake::new(
            Arc::new(ClientConfig::new(
                Arc::new(super::super::AcceptAnyServerCert),
                vec![b"h3".to_vec()],
            )),
            QUIC_VERSION_V1,
            "example.com",
            vec![0x0f, 0x00],
            &[],
        )
        .unwrap();
        let mut ch = Vec::new();
        client.write_handshake(&mut ch);
        let (hybrid_pub, standalone_pub) = x25519_key_shares(&ch);
        assert_ne!(
            hybrid_pub, standalone_pub,
            "0x11ec[-32:] and 0x001d must carry independent ephemeral X25519 keys"
        );

        let server_x = X25519KeyPair::generate();
        let derived = client
            .compute_shared_secret(GROUP_X25519, &server_x.public)
            .expect("standalone X25519 key agreement must succeed");
        let expected_standalone = x25519_shared_secret(&server_x.private, &standalone_pub);
        let wrong_hybrid = x25519_shared_secret(&server_x.private, &hybrid_pub);
        assert_eq!(derived.as_slice(), expected_standalone.as_slice());
        assert_ne!(derived.as_slice(), wrong_hybrid.as_slice());
    }
}
