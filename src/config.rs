use std::{
    fmt, fs, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use crate::crypto::{
    identity,
    pq::{self, PqMode},
    session::CipherSuite,
};
use crate::util::fs::{open_file_for_reading, require_regular_file};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{de, Deserialize};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type AbsoluteSecret = Zeroizing<[u8; 32]>;
const ABSOLUTE_ENTROPY_SOURCE: &str = "physical-trng";
const ABSOLUTE_KEY_FIELD: &str = "crypto.absolute_key";
const MAX_ABSOLUTE_KEY_FILE_BYTES: u64 = 4096;
/// Maximum decoded byte length accepted for an ordinary Standard/Fortress PSK.
/// Keeps base64 decoding and entropy validation strictly bounded while leaving
/// ample headroom above standard 32-byte keys.
pub const MAX_PSK_LEN: usize = 4096;
const MAX_PSK_BASE64_LEN: usize = MAX_PSK_LEN.div_ceil(3) * 4;
pub(crate) const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) const DEFAULT_REPLAY_CACHE_PATH: &str = "/var/lib/parallax/parallax-replay.cache";
/// Default authenticated-replay-cache capacity. Sized against the freshness
/// window: entries are retained for `replay_freshness_window_secs()` (= the
/// pre-PQ deadline + skew, ~720s with the default `fallback_idle_floor_ms`), so
/// the cache fills at roughly `capacity / window` sustained handshakes/sec before
/// it fail-CLOSES with `CacheFull` (sheds new handshakes — never a replay hole).
/// 49152 / 720s ≈ 68 conn/s of headroom; this scales with the window so widening
/// the pre-PQ deadline did not silently lower the throughput cliff. A busy shared
/// bridge above that rate (or one that raises `fallback_idle_floor_ms` further)
/// should raise `replay_cache_capacity` proportionally.
pub(crate) const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 49152;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config: {0}")]
    Read(#[from] std::io::Error),
    #[error("failed to parse TOML at line {line}, column {column} (content redacted)")]
    Toml { line: usize, column: usize },
    #[error("missing [client] section for client mode")]
    MissingClient,
    #[error("missing [server] section for server mode")]
    MissingServer,
    #[error("invalid socket address in {field}: {value}")]
    InvalidSocket { field: &'static str, value: String },
    #[error("invalid base64 in {field}: {source}")]
    InvalidBase64 {
        field: &'static str,
        source: base64::DecodeError,
    },
    #[error("invalid base64 in {field}: {detail} (value redacted)")]
    InvalidBase64Secret {
        field: &'static str,
        /// Position-only description built by [`invalid_base64_secret`]; never
        /// contains bytes of the malformed secret.
        detail: String,
    },
    #[error("{field} must decode to exactly 32 bytes")]
    InvalidKeyLen { field: &'static str },
    #[error("{field} must be valid base64")]
    InvalidBytes { field: &'static str },
    #[error("{field} must decode to exactly {expected} bytes, got {actual}")]
    InvalidBytesLen {
        field: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("crypto.psk must decode to at least 32 bytes")]
    WeakPsk,
    #[error("crypto.psk must decode to at most {max} bytes")]
    PskTooLong { max: usize },
    #[error("crypto.absolute_key is required in Absolute mode")]
    MissingAbsoluteKey,
    #[error("crypto.absolute_key is only accepted in Absolute mode")]
    UnexpectedAbsoluteKey,
    #[error("Absolute mode requires ChaCha20-Poly1305 for inner TCP data")]
    AbsoluteDataAead,
    #[error("set udp.enabled = false when data_aead = \"aes-256-gcm\" because experimental QUIC substreams use ChaCha20-Poly1305")]
    AesDataAeadWithQuic,
    #[error("crypto.absolute_key must be a separate {{ file = \"...\" }} reference")]
    AbsoluteKeyFileRequired,
    #[error("the Absolute key package must contain entropy_source = \"physical-trng\" and an absolute_key entry")]
    InvalidAbsoluteKeyPackage,
    #[error("the Absolute key package must be a regular file")]
    AbsoluteKeyNotRegularFile,
    #[cfg(target_os = "linux")]
    #[error("the Absolute key package must have exactly one hard link: {path:?}")]
    AbsoluteKeyHardLinks { path: PathBuf },
    #[cfg(target_os = "linux")]
    #[error("unsafe directory in Absolute key path {path:?}: use real directories owned by root or the current user, with no group/world write access except in sticky directories")]
    AbsoluteKeyDirectory { path: PathBuf },
    #[error("the Absolute entropy input must be a regular file containing exactly 32 raw bytes")]
    InvalidAbsoluteEntropyFile,
    #[error("crypto.absolute_key cannot share a file with the configuration or its other secrets")]
    SharedAbsoluteKeyFile,
    #[error("{field} looks guessable; Absolute mode requires two independently generated 32-byte secrets")]
    LowEntropyAbsoluteSecret { field: &'static str },
    #[error(
        "crypto.psk and crypto.absolute_key must be different, independently generated secrets"
    )]
    IdenticalAbsoluteSecrets,
    #[error("an embedded Absolute profile needs the separate physical-TRNG key package supplied in memory")]
    EmbeddedAbsoluteKeyRequired,
    #[error("{field}: a secret reference must set exactly one of `file`, `env`, or `sealed`")]
    SecretReference { field: &'static str },
    #[error("{field}: the referenced secret file or environment variable is missing")]
    SecretRead { field: &'static str },
    #[error(
        "{field}: the referenced secret cannot be read or does not contain the requested entry"
    )]
    InvalidSecretSource { field: &'static str },
    #[error("{field}: failed to open the sealed secret (wrong host key, tampered bundle, or missing entry)")]
    SecretSeal { field: &'static str },
    #[error("{field}: cannot open the sealed secret because the host keyfile is missing; set $PARALLAX_HOST_KEY_FILE (or place the keyfile at /var/lib/parallax/host.key) to the host key used by `plx seal`")]
    SecretHostKey { field: &'static str },
    #[error("{field}: the host keyfile has insecure permissions or ownership")]
    SecretHostKeyPermissions { field: &'static str },
    #[error(
        "crypto.psk appears to have low entropy; a server refuses to start with a \
         guessable PSK. Generate a CSPRNG key with `plx init` or \
         `openssl rand -base64 32`"
    )]
    LowEntropyPsk,
    #[error("traffic.max_padding must be >= traffic.min_padding")]
    InvalidPaddingRange,
    #[error("traffic.max_padding leaves too little room for encrypted payload")]
    ExcessivePadding,
    #[error("traffic.max_delay_ms must be >= traffic.min_delay_ms")]
    InvalidDelayRange,
    #[error("traffic.cover_max_interval_ms must be >= traffic.cover_min_interval_ms")]
    InvalidCoverIntervalRange,
    #[error(
        "traffic cover traffic requires a non-degenerate padding range \
         (max_padding > min_padding) so cover records vary in size; otherwise \
         every cover record is an identical-length beacon"
    )]
    CoverRequiresVariablePadding,
    #[error("traffic.cover_min_interval_ms must be at least {min_ms} ms when cover traffic is enabled (cover_max_interval_ms > 0); near-zero intervals hot-spin the cover loop and emit a high-rate, fingerprintable beacon")]
    CoverIntervalTooSmall { min_ms: u16 },
    #[error("traffic.max_concurrent_streams must be at least 1")]
    InvalidMaxConcurrentStreams,
    #[error("traffic.tcp_mux_record_profile: {0}")]
    InvalidTcpMuxRecordProfile(&'static str),
    #[error("udp.probe_timeout_ms must be at least 1")]
    InvalidUdpProbeTimeout,
    #[error(
        "udp.cc = \"brutal\" requires udp.brutal_up_mbps and udp.brutal_down_mbps > 0 \
         unless udp.ignore_client_bandwidth is set"
    )]
    UdpBrutalMissingBandwidth,
    #[error("udp.max_udp_payload_bytes must be at least {MIN_UDP_PAYLOAD_BYTES} (the RFC 9000 §14.1 Initial minimum)")]
    UdpMaxPayloadTooSmall,
    #[error("udp.max_udp_payload_bytes must be at most {MAX_UDP_PAYLOAD_BYTES} (the maximum UDP datagram payload)")]
    UdpMaxPayloadTooLarge,
    #[error(
        "client.listen must bind to a loopback address because SOCKS5 has no authentication: {0}"
    )]
    UnsafeClientListen(SocketAddr),
    #[error("server.authorized_sni must not be empty")]
    EmptyAuthorizedSni,
    #[error(
        "server must declare a forwarding policy: set either server.data_target (fixed target) \
         or non-empty server.allowed_targets (e.g. [\"*:80\", \"*:443\"])"
    )]
    EmptyForwardingPolicy,
    #[error(
        "server.data_target and server.allowed_targets cannot both be set \
         (data_target overrides every client-requested target)"
    )]
    ConflictingForwardingPolicy,
    #[error("server.replay_cache_capacity must be at least 1")]
    InvalidReplayCacheCapacity,
    #[error("server.max_concurrent_per_source_v4/v6 must be at least 1")]
    InvalidSourceConcurrencyLimit,
    #[error("server.source_ipv6_prefix_len must be between 1 and 128")]
    InvalidSourceIpv6Prefix,
    #[error("server timeout floors must be at least 250ms")]
    InvalidTimeoutFloor,
    #[error("server.first_record_wait_floor_ms must not exceed 300000ms (it is a short give-up backstop for the first client record, not the idle cap)")]
    InvalidTimeoutCeiling,
    #[error("server.fallback_idle_floor_ms must be at least 5000ms (it resets on every byte; a tiny value closes active relays)")]
    InvalidIdleBackstop,
    #[error("server timeout jitter must not exceed 300000ms")]
    InvalidTimeoutJitter,
    #[error("server.tcp_congestion must be a short algorithm name (letters, digits, '_' or '-'), e.g. \"bbr\"")]
    InvalidCongestionControl,
    #[error("client.accept_language must be a non-empty, single-line ASCII header value (no control characters), e.g. \"en-US,en;q=0.9\"")]
    InvalidAcceptLanguage,
    #[error("an embedded profile must be a client-mode config (mode = \"client\")")]
    EmbeddedRequiresClientMode,
    #[error("{field}: an embedded profile must carry this secret inline; file, env, and sealed references would read the host's filesystem or environment")]
    EmbeddedSecretReference { field: &'static str },
    #[error("invalid field type, missing field, or unsupported value in embedded profile")]
    EmbeddedProfileShape,
    #[error("invalid address in {field}")]
    EmbeddedInvalidAddress { field: &'static str },
    #[error("client.listen must bind to a loopback address")]
    EmbeddedUnsafeListen,
    #[cfg(unix)]
    #[error(
        "config file permissions are insecure for {path:?}: mode {mode:o}, owner uid {uid}, \
         current uid {euid}; expected owner=current user and no group/world permission bits"
    )]
    InsecureConfigPermissions {
        path: PathBuf,
        mode: u32,
        uid: u32,
        euid: u32,
    },
}

impl ConfigError {
    /// Keep input values and decoder sources out of embedded profile diagnostics.
    pub(crate) fn redact_embedded(self) -> Self {
        match self {
            Self::InvalidSocket { field, .. } => Self::EmbeddedInvalidAddress { field },
            Self::UnsafeClientListen(_) => Self::EmbeddedUnsafeListen,
            Self::InvalidBase64 { field, .. } => Self::InvalidBytes { field },
            other => other,
        }
    }

    /// True when secret resolution failed *because the source is unavailable* on
    /// this host (missing host key, sidecar file, bundle, or env var).
    /// `plx check` treats
    /// these as "cannot decrypt here" and degrades to a structure-only check.
    fn is_secret_unavailable(&self) -> bool {
        matches!(
            self,
            ConfigError::SecretHostKey { .. } | ConfigError::SecretRead { .. }
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    pub crypto: CryptoConfig,
    #[serde(default)]
    pub traffic: TrafficConfig,
    #[serde(default)]
    pub udp: UdpConfig,
    #[serde(default)]
    pub transport: TransportConfig,
    pub client: Option<ClientConfig>,
    pub server: Option<ServerConfig>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Client,
    Server,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client => f.write_str("client"),
            Self::Server => f.write_str("server"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    /// Pre-shared secret (≥32 bytes after base64 decode). May be inline base64 or
    /// an indirect [`SecretSource`] reference (`file`/`env`/`sealed`).
    ///
    /// The PSK is one of the two secrets the auth scheme and the initial session
    /// key derivation rest on, so it MUST be CSPRNG-generated (`plx init` or
    /// `openssl rand -base64 32`). A low-entropy / guessable PSK is rejected at
    /// startup on a server in any build profile (`ConfigError::LowEntropyPsk`);
    /// Standard and Fortress clients warn. Absolute always checks two
    /// independently generated, exactly 32-byte inputs at startup.
    pub psk: SecretSource,
    /// Separate offline secret required for Absolute mode and withheld from sealing.
    #[serde(default)]
    pub absolute_key: Option<SecretSource>,
}

/// Where a long-lived secret's bytes come from. Deserializes from **either** an
/// inline base64 string (back-compat, discouraged — makes the config a bearer
/// credential) **or** an indirection table:
///
/// ```toml
/// psk = "base64=="                                   # inline
/// psk = { file = "parallax.secrets.toml#psk" }       # 0600 sidecar file
/// psk = { env = "PARALLAX_PSK" }                      # environment / systemd cred
/// psk = { sealed = "parallax.secrets.enc#psk" }      # machine-bound encrypted
/// ```
///
/// `Config::load` resolves every source to its base64 text once, up front, so the
/// rest of the runtime keeps consuming the same bytes regardless of where they
/// came from. After resolution the variant is [`SecretSource::Resolved`].
#[derive(Clone)]
pub enum SecretSource {
    /// Literal base64 written straight into the config.
    Inline(String),
    /// An unresolved indirection (`file`/`env`/`sealed`); resolved at load time.
    Reference(SecretRef),
    /// The resolved base64 text plus whether it originated inline (for warnings).
    Resolved(ResolvedSecret),
}

/// Resolved secret text and provenance. The base64 lives in `Zeroizing` so it is
/// scrubbed on drop.
#[derive(Clone)]
pub struct ResolvedSecret {
    b64: Zeroizing<String>,
    was_inline: bool,
    physical_trng: bool,
}

/// Indirection table for a secret: exactly one of the fields must be set.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    sealed: Option<String>,
}

impl Drop for SecretSource {
    fn drop(&mut self) {
        if let Self::Inline(secret) = self {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}

impl fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never render secret bytes through Debug — only the shape.
        match self {
            Self::Inline(_) => f.write_str("Inline(<redacted>)"),
            Self::Resolved(r) => f
                .debug_struct("Resolved")
                .field("was_inline", &r.was_inline)
                .finish_non_exhaustive(),
            Self::Reference(r) => f.debug_tuple("Reference").field(r).finish(),
        }
    }
}

impl From<String> for SecretSource {
    fn from(value: String) -> Self {
        Self::Inline(value)
    }
}

impl From<&str> for SecretSource {
    fn from(value: &str) -> Self {
        Self::Inline(value.to_owned())
    }
}

impl<'de> Deserialize<'de> for SecretSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct SecretVisitor;

        impl<'de> de::Visitor<'de> for SecretVisitor {
            type Value = SecretSource;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64 string or a { file | env | sealed } table")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(SecretSource::Inline(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(SecretSource::Inline(v))
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: de::MapAccess<'de>,
            {
                let reference = SecretRef::deserialize(de::value::MapAccessDeserializer::new(map))?;
                Ok(SecretSource::Reference(reference))
            }
        }

        deserializer.deserialize_any(SecretVisitor)
    }
}

impl SecretSource {
    /// The resolved base64 secret text. Inline/Resolved variants return their
    /// bytes; an unresolved `Reference` returns `""` (it is always resolved
    /// before any consumer reads it — see `Config::load`).
    pub fn as_b64(&self) -> &str {
        match self {
            Self::Inline(s) => s,
            Self::Resolved(r) => &r.b64,
            Self::Reference(_) => "",
        }
    }

    /// Whether this secret is (or was) stored inline in the config file, i.e. the
    /// config file itself carries the secret. Drives the `plx check` warning.
    pub fn is_inline_secret(&self) -> bool {
        match self {
            Self::Inline(_) => true,
            Self::Resolved(r) => r.was_inline,
            Self::Reference(_) => false,
        }
    }

    pub(crate) fn file_reference(&self) -> Option<&str> {
        match self {
            Self::Reference(SecretRef {
                file: Some(spec),
                env: None,
                sealed: None,
            }) => Some(spec),
            _ => None,
        }
    }

    pub(crate) fn sealed_reference(&self) -> Option<&str> {
        match self {
            Self::Reference(SecretRef {
                file: None,
                env: None,
                sealed: Some(spec),
            }) => Some(spec),
            _ => None,
        }
    }

    /// If this secret is an unresolved `{ file = "<path>#<frag>" }` reference, the
    /// sidecar path part (without the `#fragment`). `plx seal` uses this to report
    /// retained sidecars and identify the sidecar eligible for explicit cleanup.
    /// Only meaningful before resolution, which discards the original reference.
    pub(crate) fn file_reference_path(&self) -> Option<&str> {
        self.file_reference()
            .map(|spec| crate::secret_store::split_fragment(spec).0)
    }

    fn sealed_reference_path(&self) -> Option<&str> {
        self.sealed_reference()
            .map(|spec| crate::secret_store::split_fragment(spec).0)
    }

    /// Resolve any indirection in place, reading `file`/`env`/`sealed` sources.
    /// `base` is the config directory used to resolve relative reference paths.
    fn resolve_in_place(&mut self, field: &'static str, base: &Path) -> Result<(), ConfigError> {
        let resolved = match self {
            Self::Resolved(_) => return Ok(()),
            Self::Inline(s) => ResolvedSecret {
                // Move the inline string out rather than cloning it, so we don't
                // leave a second, non-zeroized heap copy of the secret behind.
                b64: Zeroizing::new(std::mem::take(s)),
                was_inline: true,
                physical_trng: false,
            },
            Self::Reference(reference) => ResolvedSecret {
                b64: reference.resolve(field, base)?,
                was_inline: false,
                physical_trng: false,
            },
        };
        *self = Self::Resolved(resolved);
        Ok(())
    }
}

/// One long-lived secret field of a [`Config`], with every name a secret-handling
/// site needs. This is the single authoritative description of a secret: the
/// resolution, inline-detection, memory-protection, and `plx seal` paths all
/// enumerate ordinary secrets through [`Config::secret_sources`]. The Absolute
/// key is provisioned and resolved independently.
pub(crate) struct SecretFieldRef<'a> {
    /// Dotted config path (`crypto.psk`): resolution-error field, inline warning.
    pub dotted: &'static str,
    /// Bare TOML key (`psk`): the sealed-bundle entry key / reference `#fragment`
    /// and the assignment the config rewriter targets.
    pub seal_key: &'static str,
    /// Static label for `protect_secret_bytes` (`config.crypto.psk`).
    pub mem_label: &'static str,
    pub source: &'a SecretSource,
}

impl SecretRef {
    fn resolve(&self, field: &'static str, base: &Path) -> Result<Zeroizing<String>, ConfigError> {
        match (
            self.file.as_deref(),
            self.env.as_deref(),
            self.sealed.as_deref(),
        ) {
            (Some(spec), None, None) => resolve_file_secret(base, spec, field),
            (None, Some(name), None) => resolve_env_secret(name, field),
            (None, None, Some(spec)) => {
                crate::secret_store::open_sealed_reference(base, spec, None).map_err(|err| {
                    tracing::debug!(%field, error = %err, "failed to open sealed secret");
                    match err {
                        // A missing/locked host keyfile is the common misconfig
                        // (e.g. `plx seal --host-key <custom>` not mirrored in the
                        // runtime env); surface that distinctly from a real
                        // decrypt failure so the operator looks in the right place.
                        crate::secret_store::SealError::HostKeyMissing { .. } => {
                            ConfigError::SecretHostKey { field }
                        }
                        crate::secret_store::SealError::HostKeyPermissions { .. } => {
                            ConfigError::SecretHostKeyPermissions { field }
                        }
                        crate::secret_store::SealError::Io(err)
                            if err.kind() == io::ErrorKind::NotFound =>
                        {
                            ConfigError::SecretRead { field }
                        }
                        _ => ConfigError::SecretSeal { field },
                    }
                })
            }
            _ => Err(ConfigError::SecretReference { field }),
        }
    }
}

/// Read a base64 secret from a 0600 sidecar file. The spec may carry a
/// `#<key>` fragment selecting one entry from a TOML key/value file; without a
/// fragment the whole (trimmed) file content is the secret.
fn resolve_file_secret(
    base: &Path,
    spec: &str,
    field: &'static str,
) -> Result<Zeroizing<String>, ConfigError> {
    let (path_part, fragment) = crate::secret_store::split_fragment(spec);
    let path = crate::secret_store::resolve_path(base, path_part);
    let text = read_secret_config_file(&path).map_err(|err| match err {
        // A world-readable / foreign-owned sidecar is NOT "the secret is unavailable
        // on this host": the file is right there and readable, it is simply exposed.
        // Collapsing it into `SecretRead` made `is_secret_unavailable` true, so
        // `plx check` degraded to a structure-only pass and printed `ok: ... valid`
        // while saying nothing about the exposed secret file. Propagate it verbatim
        // so the check fails loudly. (`Config::load` already fails closed here, so
        // this only ever masked the *diagnostic*.)
        //
        // `#[cfg(unix)]`: the variant itself is Unix-only (the 0600/owner check is),
        // so an ungated arm fails to compile on Windows with E0599 — the same trap
        // already documented at `secret_store.rs`'s equivalent arm.
        #[cfg(unix)]
        err @ ConfigError::InsecureConfigPermissions { .. } => err,
        ConfigError::Read(err) if err.kind() == io::ErrorKind::NotFound => {
            ConfigError::SecretRead { field }
        }
        _ => ConfigError::InvalidSecretSource { field },
    })?;
    match fragment {
        None => Ok(Zeroizing::new(text.trim().to_owned())),
        Some(key) => {
            let mut table: toml::Table = toml::from_str(text.as_str())
                .map_err(|_| ConfigError::InvalidSecretSource { field })?;
            let result = table
                .get(key)
                .and_then(toml::Value::as_str)
                .map(|value| Zeroizing::new(value.to_owned()))
                .ok_or(ConfigError::InvalidSecretSource { field });
            zeroize_toml_table(&mut table);
            result
        }
    }
}

fn zeroize_toml_value(value: &mut toml::Value) {
    match value {
        toml::Value::String(s) => zeroize::Zeroize::zeroize(s),
        toml::Value::Array(items) => {
            for item in items {
                zeroize_toml_value(item);
            }
        }
        toml::Value::Table(table) => zeroize_toml_table(table),
        _ => {}
    }
}

fn zeroize_toml_table(table: &mut toml::Table) {
    for (_key, value) in table.iter_mut() {
        zeroize_toml_value(value);
    }
}

fn resolve_env_secret(name: &str, field: &'static str) -> Result<Zeroizing<String>, ConfigError> {
    // Hold the raw env value in Zeroizing so the (untrimmed) copy is scrubbed on
    // drop rather than left in the heap after we copy the trimmed text out.
    let value = Zeroizing::new(std::env::var(name).map_err(|err| match err {
        std::env::VarError::NotPresent => ConfigError::SecretRead { field },
        std::env::VarError::NotUnicode(_) => ConfigError::InvalidSecretSource { field },
    })?);
    Ok(Zeroizing::new(value.trim().to_owned()))
}

/// Local policy for the algorithm carried in the authenticated TCP rekey response.
#[derive(Debug, Default, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DataAeadPolicy {
    #[default]
    Auto,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-poly1305")]
    ChaCha20Poly1305,
}

impl DataAeadPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    pub const fn pinned_suite(self) -> Option<CipherSuite> {
        match self {
            Self::Auto => None,
            Self::Aes256Gcm => Some(CipherSuite::Aes256Gcm),
            Self::ChaCha20Poly1305 => Some(CipherSuite::ChaCha20Poly1305),
        }
    }

    pub(crate) fn validate_for(self, mode: PqMode) -> Result<(), ConfigError> {
        if let Some(suite) = self.pinned_suite() {
            mode.check_data_cipher_suite(suite)
                .map_err(|_| ConfigError::AbsoluteDataAead)?;
        }
        Ok(())
    }

    pub(crate) fn validate_transport(self, udp_enabled: bool) -> Result<(), ConfigError> {
        if self == Self::Aes256Gcm && udp_enabled {
            return Err(ConfigError::AesDataAeadWithQuic);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub listen: SocketAddr,
    pub server_addr: String,
    pub sni: String,
    pub server_public_key: String,
    pub server_identity_public_key: String,
    /// Post-quantum handshake mode. Must match the server's configuration.
    #[serde(default)]
    pub pq_mode: PqMode,
    /// Accepted inner TCP data cipher. `auto` allows every cipher in the PQ mode.
    #[serde(default)]
    pub data_aead: DataAeadPolicy,
    /// Optional `accept-language` header value advertised in the camouflage H2/H3
    /// request. Defaults (when unset) to the Safari en-US string
    /// [`crate::fingerprint::http2::SAFARI27_ACCEPT_LANGUAGE`]. Operators in a
    /// region whose real Safari population is dominated by another locale can set
    /// their plausible value here so the fleet is not a single fixed `en-US`
    /// cross-connection invariant. The H2 business request (always-on TCP plane)
    /// and the H3 business substreams both use this value, so they never diverge.
    /// (The QUIC *establishment probe* request keeps the default en-US — it is
    /// shared with the standalone `plx probe` origin check, which mimics a generic
    /// fresh Safari; the QUIC fast plane is experimental / off by default.)
    #[serde(default)]
    pub accept_language: Option<String>,
}

/// An operator's RFC 6052 network-specific translator prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nat64Prefix {
    network: Ipv6Addr,
    length: u8,
}

impl std::str::FromStr for Nat64Prefix {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (network, length) = value.split_once('/').ok_or("expected IPv6 CIDR")?;
        let network: Ipv6Addr = network.parse().map_err(|_| "invalid IPv6 prefix")?;
        let length: u8 = length.parse().map_err(|_| "invalid prefix length")?;
        if !matches!(length, 32 | 40 | 48 | 56 | 64 | 96) {
            return Err("NAT64 prefix length must be 32, 40, 48, 56, 64 or 96");
        }
        if u128::from(network) & (u128::MAX >> length) != 0 {
            return Err("NAT64 prefix must have zero host bits");
        }
        Ok(Self { network, length })
    }
}

impl<'de> Deserialize<'de> for Nat64Prefix {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

impl Nat64Prefix {
    pub(crate) fn embedded_ipv4(self, address: Ipv6Addr) -> Option<Ipv4Addr> {
        let mask = u128::MAX << (128 - self.length);
        if u128::from(address) & mask != u128::from(self.network) {
            return None;
        }
        // RFC 6052 section 2.2 reserves bits 64..71 (the u octet).
        let bytes = address.octets();
        let mut offset = usize::from(self.length / 8);
        let mut embedded = [0; 4];
        for byte in &mut embedded {
            if offset == 8 {
                offset += 1;
            }
            *byte = bytes[offset];
            offset += 1;
        }
        Some(Ipv4Addr::from(embedded))
    }
}

/// Authorized client-requested forwarding target rule (`<host-pattern>:<port-spec>`).
///
/// Used in `server.allowed_targets` when `server.data_target` is unset. Never weakens
/// the runtime public-IP SSRF screen (`is_denied_outbound_ip_with_nat64`).
///
/// Supported patterns:
/// - Exact host/IP: `"example.com:443"`, `"203.0.113.10:8443"`, `"[2001:db8::1]:443"`
/// - Subdomain wildcard: `"*.example.com:443"` (matches `a.example.com`, not `example.com`)
/// - IPv4/IPv6 CIDR: `"203.0.113.0/24:443"`, `"[2001:db8::/32]:443"`
/// - Host wildcard: `"*:443"`, `"*:8000-8080"`, `"*:*"`
/// - Port spec: single port (`443`), inclusive range (`8000-8080`), or `*` (1..=65535)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedTarget {
    host: AllowedHost,
    port: AllowedPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AllowedHost {
    Any,
    Exact(String),
    Subdomain(String),
    CidrV4 { network: Ipv4Addr, prefix_len: u8 },
    CidrV6 { network: Ipv6Addr, prefix_len: u8 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllowedPort {
    Any,
    Range(u16, u16),
}

fn parse_ascii_u16(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn parse_ascii_u8(raw: &str) -> Option<u8> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok()
}

fn normalize_allowed_hostname(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 255 {
        return Err("target host must be 1..=255 ASCII characters");
    }
    if !raw.is_ascii()
        || raw.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'*' | b'/' | b':' | b'[' | b']')
        })
    {
        return Err("target host contains invalid characters");
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err("target host must not contain empty labels");
    }
    Ok(raw.to_ascii_lowercase())
}

impl std::str::FromStr for AllowedTarget {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (host_raw, port_raw) = value
            .rsplit_once(':')
            .ok_or("expected <host-pattern>:<port-spec>")?;
        if host_raw.is_empty() || port_raw.is_empty() {
            return Err("expected non-empty <host-pattern>:<port-spec>");
        }
        let port = if port_raw == "*" {
            AllowedPort::Any
        } else if let Some((start, end)) = port_raw.split_once('-') {
            let start = parse_ascii_u16(start).ok_or("invalid port range start")?;
            let end = parse_ascii_u16(end).ok_or("invalid port range end")?;
            if start == 0 || start > end {
                return Err("port range must satisfy 1 <= start <= end <= 65535");
            }
            AllowedPort::Range(start, end)
        } else {
            let port = parse_ascii_u16(port_raw).ok_or("invalid port number")?;
            if port == 0 {
                return Err("target port must be 1..=65535");
            }
            AllowedPort::Range(port, port)
        };

        let host = if host_raw == "*" {
            AllowedHost::Any
        } else if let Some(suffix) = host_raw.strip_prefix("*.") {
            let normalized = normalize_allowed_hostname(suffix)?;
            if normalized.parse::<Ipv4Addr>().is_ok() {
                return Err("subdomain wildcard cannot wrap an IPv4 literal");
            }
            AllowedHost::Subdomain(normalized)
        } else if host_raw.starts_with('[') || host_raw.ends_with(']') {
            let inner = host_raw
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or("malformed bracketed IPv6 host or CIDR")?;
            if let Some((addr_str, len_str)) = inner.split_once('/') {
                let network: Ipv6Addr =
                    addr_str.parse().map_err(|_| "invalid IPv6 CIDR address")?;
                let prefix_len = parse_ascii_u8(len_str).ok_or("invalid IPv6 prefix length")?;
                if prefix_len > 128 {
                    return Err("IPv6 prefix length must be 0..=128");
                }
                let host_bits = if prefix_len == 0 {
                    u128::from(network)
                } else if prefix_len == 128 {
                    0
                } else {
                    u128::from(network) & (u128::MAX >> prefix_len)
                };
                if host_bits != 0 {
                    return Err("IPv6 CIDR must have zero host bits");
                }
                // Canonicalize IPv4-mapped IPv6 CIDRs (`::ffff:0:0/96..128`) into IPv4
                // CIDRs so IPv4 and `::ffff:<ipv4>` targets match symmetrically.
                if prefix_len >= 96 {
                    if let Some(v4) = network.to_ipv4_mapped() {
                        AllowedHost::CidrV4 {
                            network: v4,
                            prefix_len: prefix_len - 96,
                        }
                    } else {
                        AllowedHost::CidrV6 {
                            network,
                            prefix_len,
                        }
                    }
                } else {
                    AllowedHost::CidrV6 {
                        network,
                        prefix_len,
                    }
                }
            } else {
                let network: Ipv6Addr = inner.parse().map_err(|_| "invalid IPv6 address")?;
                if let Some(v4) = network.to_ipv4_mapped() {
                    AllowedHost::CidrV4 {
                        network: v4,
                        prefix_len: 32,
                    }
                } else {
                    AllowedHost::CidrV6 {
                        network,
                        prefix_len: 128,
                    }
                }
            }
        } else if host_raw.contains(':') {
            return Err("IPv6 host or CIDR must be enclosed in brackets");
        } else if let Some((addr_str, len_str)) = host_raw.split_once('/') {
            let network: Ipv4Addr = addr_str.parse().map_err(|_| "invalid IPv4 CIDR address")?;
            let prefix_len = parse_ascii_u8(len_str).ok_or("invalid IPv4 prefix length")?;
            if prefix_len > 32 {
                return Err("IPv4 prefix length must be 0..=32");
            }
            let host_bits = if prefix_len == 0 {
                u32::from(network)
            } else if prefix_len == 32 {
                0
            } else {
                u32::from(network) & (u32::MAX >> prefix_len)
            };
            if host_bits != 0 {
                return Err("IPv4 CIDR must have zero host bits");
            }
            AllowedHost::CidrV4 {
                network,
                prefix_len,
            }
        } else if let Ok(ip) = host_raw.parse::<Ipv4Addr>() {
            AllowedHost::CidrV4 {
                network: ip,
                prefix_len: 32,
            }
        } else {
            AllowedHost::Exact(normalize_allowed_hostname(host_raw)?)
        };

        Ok(Self { host, port })
    }
}

impl fmt::Display for AllowedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            AllowedHost::Any => f.write_str("*")?,
            AllowedHost::Exact(host) => f.write_str(host)?,
            AllowedHost::Subdomain(suffix) => write!(f, "*.{suffix}")?,
            AllowedHost::CidrV4 {
                network,
                prefix_len: 32,
            } => write!(f, "{network}")?,
            AllowedHost::CidrV4 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}")?,
            AllowedHost::CidrV6 {
                network,
                prefix_len: 128,
            } => write!(f, "[{network}]")?,
            AllowedHost::CidrV6 {
                network,
                prefix_len,
            } => write!(f, "[{network}/{prefix_len}]")?,
        }
        f.write_str(":")?;
        match self.port {
            AllowedPort::Any => f.write_str("*"),
            AllowedPort::Range(start, end) if start == end => write!(f, "{start}"),
            AllowedPort::Range(start, end) => write!(f, "{start}-{end}"),
        }
    }
}

impl<'de> Deserialize<'de> for AllowedTarget {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(de::Error::custom)
    }
}

impl AllowedTarget {
    /// Explicit wildcard rule (`"*:*"`), authorizing any public destination/port
    /// subject to the server's runtime SSRF denylist.
    pub fn any() -> Self {
        Self {
            host: AllowedHost::Any,
            port: AllowedPort::Any,
        }
    }

    /// Safe default web-proxy allowlist emitted by `plx init` (`["*:80", "*:443"]`).
    pub fn default_web_targets() -> Vec<Self> {
        vec![
            Self {
                host: AllowedHost::Any,
                port: AllowedPort::Range(80, 80),
            },
            Self {
                host: AllowedHost::Any,
                port: AllowedPort::Range(443, 443),
            },
        ]
    }

    /// True when this rule authorizes all ports (`*` or `1-65535`) across all
    /// hosts (`*`), all IPv4 (`0.0.0.0/0`), or all IPv6 (`[::/0]`).
    pub fn is_unrestricted_wildcard(&self) -> bool {
        let all_hosts = matches!(
            self.host,
            AllowedHost::Any
                | AllowedHost::CidrV4 { prefix_len: 0, .. }
                | AllowedHost::CidrV6 { prefix_len: 0, .. }
        );
        let all_ports = matches!(
            self.port,
            AllowedPort::Any | AllowedPort::Range(1, u16::MAX)
        );
        all_hosts && all_ports
    }

    pub(crate) fn is_ip_or_cidr(&self) -> bool {
        matches!(
            self.host,
            AllowedHost::CidrV4 { .. } | AllowedHost::CidrV6 { .. }
        )
    }

    /// Validates a client-requested host before DNS lookup: accepts either a
    /// bracketed IPv6 literal, a bare IPv4/IPv6 literal, or a valid ASCII
    /// hostname (optionally with a single trailing root dot).
    pub(crate) fn is_valid_target_host(host: &str) -> bool {
        if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return inner.parse::<Ipv6Addr>().is_ok();
        }
        if host.contains('[') || host.contains(']') {
            return false;
        }
        if host.parse::<std::net::IpAddr>().is_ok() {
            return true;
        }
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        normalize_allowed_hostname(trimmed).is_ok()
    }

    pub fn matches_port(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self.port {
            AllowedPort::Any => true,
            AllowedPort::Range(start, end) => (start..=end).contains(&port),
        }
    }

    pub fn matches_ip(&self, ip: std::net::IpAddr) -> bool {
        match (&self.host, ip) {
            (AllowedHost::Any, _) => true,
            (
                AllowedHost::CidrV4 {
                    network,
                    prefix_len,
                },
                std::net::IpAddr::V4(v4),
            ) => cidr_v4_contains(*network, *prefix_len, v4),
            (
                AllowedHost::CidrV4 {
                    network,
                    prefix_len,
                },
                std::net::IpAddr::V6(v6),
            ) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| cidr_v4_contains(*network, *prefix_len, v4)),
            // Exclude IPv4-mapped IPv6 (`::ffff:0:0/96`) from IPv6 CIDR rules so
            // an IPv6-only allowlist (e.g. `[::/0]:443`) cannot reach IPv4 hosts
            // over dual-stack sockets.
            (
                AllowedHost::CidrV6 {
                    network,
                    prefix_len,
                },
                std::net::IpAddr::V6(v6),
            ) => v6.to_ipv4_mapped().is_none() && cidr_v6_contains(*network, *prefix_len, v6),
            _ => false,
        }
    }

    pub fn matches_host(&self, host: &str) -> bool {
        if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return inner
                .parse::<Ipv6Addr>()
                .is_ok_and(|v6| self.matches_ip(std::net::IpAddr::V6(v6)));
        }
        if host.contains('[') || host.contains(']') {
            return false;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return self.matches_ip(ip);
        }
        let trimmed = host.strip_suffix('.').unwrap_or(host);
        let Ok(normalized) = normalize_allowed_hostname(trimmed) else {
            return false;
        };
        match &self.host {
            AllowedHost::Any => true,
            AllowedHost::Exact(expected) => normalized == *expected,
            AllowedHost::Subdomain(suffix) => {
                normalized.len() > suffix.len() + 1
                    && normalized.ends_with(suffix.as_str())
                    && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.'
            }
            AllowedHost::CidrV4 { .. } | AllowedHost::CidrV6 { .. } => false,
        }
    }
}

fn cidr_v4_contains(network: Ipv4Addr, prefix_len: u8, ip: Ipv4Addr) -> bool {
    if prefix_len == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix_len);
    (u32::from(ip) & mask) == u32::from(network)
}

fn cidr_v6_contains(network: Ipv6Addr, prefix_len: u8, ip: Ipv6Addr) -> bool {
    if prefix_len == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix_len);
    (u128::from(ip) & mask) == u128::from(network)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub fallback_addr: String,
    #[serde(default)]
    pub data_target: Option<String>,
    /// Explicit forwarding-target allowlist used when `data_target` is unset.
    /// A server config MUST declare either `data_target` or a non-empty
    /// `allowed_targets` list (fail-closed against accidental open proxying).
    #[serde(default)]
    pub allowed_targets: Vec<AllowedTarget>,
    /// Every routed translator prefix, including more-specific prefixes inside
    /// 64:ff9b:1::/48. Explicit matches supersede the built-in layout defaults.
    #[serde(default)]
    pub nat64_prefixes: Vec<Nat64Prefix>,
    pub private_key: SecretSource,
    pub identity_secret_key: SecretSource,
    /// Post-quantum handshake mode. Must match the client's configuration.
    #[serde(default)]
    pub pq_mode: PqMode,
    /// Inner TCP data cipher. `auto` selects a cipher for the PQ mode and CPU.
    #[serde(default)]
    pub data_aead: DataAeadPolicy,
    #[serde(default = "default_replay_cache_path")]
    pub replay_cache_path: PathBuf,
    #[serde(default = "default_replay_cache_capacity")]
    pub replay_cache_capacity: usize,
    #[serde(default)]
    pub authorized_sni: Vec<String>,
    #[serde(default = "default_true")]
    pub strict_tls13: bool,
    /// Max concurrent connections from one IPv4 /32 source. A concurrency cap,
    /// not a rate limit; defaults high so legitimate shared/CGNAT addresses are
    /// not throttled (the global limit is the real backstop).
    #[serde(default = "default_max_concurrent_per_source")]
    pub max_concurrent_per_source_v4: u32,
    /// Max concurrent connections from one IPv6 prefix (see
    /// `source_ipv6_prefix_len`). Independent of the v4 cap because a prefix
    /// aggregates many more endpoints (carrier NAT64/464XLAT, /64-per-VM).
    #[serde(default = "default_max_concurrent_per_source")]
    pub max_concurrent_per_source_v6: u32,
    /// IPv6 prefix length used to group sources for the per-source cap.
    #[serde(default = "default_source_ipv6_prefix_len")]
    pub source_ipv6_prefix_len: u8,
    /// Floor (ms) for the client-facing first-record wait. Default 8000.
    #[serde(default = "default_first_record_wait_floor_ms")]
    pub first_record_wait_floor_ms: u64,
    /// Upward jitter (ms) added to the first-record wait floor. Default 7000.
    #[serde(default = "default_first_record_wait_jitter_ms")]
    pub first_record_wait_jitter_ms: u64,
    /// Floor (ms) for the camouflage relay idle backstop. A resource backstop,
    /// not a behavioral policy. NOTE: the idle timer RESETS on every byte in
    /// either direction, so this is a per-gap cap, not a total-session cap -- it
    /// only fires on a connection that goes fully silent. Keep it well above any
    /// plausible inter-packet gap of a real relay (min enforced 5000ms) so
    /// ParallaX does not originate closes on active-but-bursty connections.
    /// Default 600000 (10 min).
    #[serde(default = "default_fallback_idle_floor_ms")]
    pub fallback_idle_floor_ms: u64,
    /// Upward jitter (ms) on the idle backstop: the all-silent connection close
    /// is spread uniformly into [floor, floor+jitter] per connection. Default
    /// 60000 (60s) to break the fixed ~600s close tell -- a round, fixed close
    /// is a synthetic signature no real origin produces (see
    /// FALLBACK_IDLE_TIMEOUT_JITTER in handshake/server.rs).
    #[serde(default = "default_fallback_idle_jitter_ms")]
    pub fallback_idle_jitter_ms: u64,
    /// Optional TCP congestion-control algorithm to request on relay sockets, to
    /// match the camouflage origin's CDN (e.g. "bbr", "cubic"). Linux only; a
    /// no-op on other platforms. `None` keeps the built-in default. The kernel
    /// must have the algorithm available or the request is logged and ignored
    /// (verified via getsockopt read-back).
    #[serde(default)]
    pub tcp_congestion: Option<String>,
}

/// Explicit experiment for the outer TCP mux data phase. It never selects a
/// profile from a SOCKS target and does not shape QUIC or setup records.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TcpMuxRecordProfile {
    Off,
    CloudflareDynamic,
}

// Keep the fail-safe default visible to the blocking Rust AST rule: the pinned
// Semgrep parser does not retain enum-variant #[default] attributes.
#[allow(clippy::derivable_impls)]
impl Default for TcpMuxRecordProfile {
    fn default() -> Self {
        Self::Off
    }
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrafficConfig {
    #[serde(default)]
    pub min_padding: u16,
    #[serde(default = "default_max_padding")]
    pub max_padding: u16,
    #[serde(default)]
    pub min_delay_ms: u16,
    #[serde(default = "default_max_delay_ms")]
    pub max_delay_ms: u16,
    #[serde(default = "default_cover_min_interval_ms")]
    pub cover_min_interval_ms: u16,
    #[serde(default = "default_cover_max_interval_ms")]
    pub cover_max_interval_ms: u16,
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: u8,
    /// Experimental server TCP mux profile; requires zero padding, jitter and
    /// cover. Select explicitly for a suitable outer fallback origin. Default
    /// off preserves the codec's existing maximum record budget.
    #[serde(default)]
    pub tcp_mux_record_profile: TcpMuxRecordProfile,
    /// Handshake-only anti-TLS-in-TLS shaping (USENIX Security 2024 defense):
    /// expands only the 2–3 outer data records carrying an inner TLS handshake
    /// (`ClientHello`, `ServerHello+Cert`, `ClientFinished`) into browser-like
    /// HTTP/2 size bands while leaving non-TLS traffic and all post-handshake
    /// bulk records completely unpadded at native `16401`-byte framing.
    /// Decode-transparent via the existing 2-byte per-record padding trailer.
    #[serde(default = "default_true")]
    pub tls_in_tls_shaping: bool,
}

impl Default for TrafficConfig {
    fn default() -> Self {
        Self {
            min_padding: 0,
            max_padding: default_max_padding(),
            min_delay_ms: 0,
            max_delay_ms: default_max_delay_ms(),
            cover_min_interval_ms: default_cover_min_interval_ms(),
            cover_max_interval_ms: default_cover_max_interval_ms(),
            max_concurrent_streams: default_max_concurrent_streams(),
            tcp_mux_record_profile: TcpMuxRecordProfile::Off,
            tls_in_tls_shaping: default_true(),
        }
    }
}

/// Transport-layer tuning shared by client and server (the `[transport]` config
/// section). Kernel/relay tuning that does not change any handshake/record bytes.
/// `tcp_send_buffer_bytes` is fully wire-invisible; `tcp_recv_buffer_bytes` is NOT
/// (it affects the advertised TCP window) and is applied only post-connect so the
/// camouflage SYN stays Safari-identical — see its field doc. All fields default
/// off (kernel autotuning = full Safari parity).
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    /// Explicit SO_SNDBUF for relay sockets, in bytes. `None`/`0` keeps kernel
    /// autotuning (the safe default). Setting it DISABLES send-buffer autotuning
    /// for the socket and is clamped by the OS maximum (`net.core.wmem_max` on
    /// Linux, `kern.ipc.maxsockbuf` on macOS), so only raise it once that maximum
    /// has been raised — otherwise the kernel may clamp BELOW what autotuning would
    /// have reached (a logged warning surfaces such a clamp). Sized to the path
    /// bandwidth-delay product, this lifts the client→server upload window on
    /// high-RTT links where autotuning under-provisions it.
    #[serde(default)]
    pub tcp_send_buffer_bytes: Option<u32>,
    /// Explicit SO_RCVBUF for relay sockets, in bytes. `None`/`0` keeps kernel
    /// autotuning. Same clamp/maximum caveat as `tcp_send_buffer_bytes`
    /// (`net.core.rmem_max` / `kern.ipc.maxsockbuf`). On the server this is the
    /// upload SINK window; sizing it to the BDP helps asymmetric (slow-upload)
    /// high-RTT links. COVERTNESS: unlike the send buffer, an explicit recv buffer
    /// affects the advertised TCP window, so it is applied ONLY post-connect/accept
    /// (never on the camouflage SYN) and a fixed value flattens the window curve vs
    /// Safari's autotuning — prefer it on the server data-sink side; leave it `None`
    /// on the client to keep full browser parity.
    #[serde(default)]
    pub tcp_recv_buffer_bytes: Option<u32>,
}

/// User-space congestion controller for the UDP fast plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpCongestionControl {
    /// BBRv3-style controller: blends in with ordinary traffic; the safe default.
    #[default]
    Bbr,
    /// Hysteria-style brute-force rate controller; opt-in only (detectable, unfair).
    Brutal,
}

/// Forward-error-correction profile for the unreliable datagram fast path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UdpFecProfile {
    /// No FEC.
    Off,
    /// Sliding-window FEC, gated on measured loss x RTT.
    #[default]
    Adaptive,
    /// Reed-Solomon block codes for a bulk / high-loss profile.
    Rs,
}

/// UDP fast-plane configuration. **Experimental, disabled by default**: with
/// `enabled = false` the runtime behaves exactly like today's TCP-only transport
/// (byte-identical). All knobs have safe defaults so an operator never has to
/// choose TCP vs UDP.
///
/// LIVE knobs in this version (QUIC reliable-stream fast plane for relay/mux/speed
/// paths): `enabled`, `probe_timeout_ms`,
/// `max_udp_payload_bytes`, and the wire-invisible carrier-socket buffer knobs
/// `send_buffer_bytes` / `recv_buffer_bytes`. Enabling requires matched binaries
/// on both ends.
///
/// RESERVED knobs (parsed + validated for forward-compatibility but NOT
/// honored): `cc` / `brutal_*` / `ignore_client_bandwidth` (congestion control —
/// Phase 3, deferred), `fec_profile` (FEC — Phase 3, deferred), `port_hop` /
/// `masque_front` / `ech` (camouflage — dropped, not planned; kept as inert
/// no-ops only so existing configs still parse). Setting one today is a no-op;
/// the runtime logs a warning at startup so it is not mistaken for active.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpConfig {
    /// LIVE. Turn the experimental UDP/QUIC fast plane on (default off).
    #[serde(default)]
    pub enabled: bool,
    /// RESERVED (congestion control, Phase 3) — not yet honored.
    #[serde(default)]
    pub cc: UdpCongestionControl,
    /// RESERVED. Declared uplink bandwidth (Mbps) for Brutal; 0 means unset.
    #[serde(default)]
    pub brutal_up_mbps: u32,
    /// RESERVED. Declared downlink bandwidth (Mbps) for Brutal; 0 means unset.
    #[serde(default)]
    pub brutal_down_mbps: u32,
    /// RESERVED. Let the server override the client-declared Brutal bandwidth.
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    /// RESERVED (forward error correction, Phase 3) — not yet honored.
    #[serde(default)]
    pub fec_profile: UdpFecProfile,
    /// LIVE. Happy-Eyeballs UDP probe timeout before committing to TCP-only.
    #[serde(default = "default_udp_probe_timeout_ms")]
    pub probe_timeout_ms: u16,
    /// LIVE on servers. Maximum UDP payload the server QUIC carrier parses
    /// locally. The default is 2048 bytes. The origin relay can forward larger
    /// datagrams without parsing them. The minimum is the 1200-byte Initial size
    /// from RFC 9000 §14.1. Clients use the default parse limit.
    #[serde(default)]
    pub max_udp_payload_bytes: Option<u32>,
    /// LIVE. Explicit SO_SNDBUF for the UDP carrier socket, in bytes. `None`/`0`
    /// keeps kernel autotuning (the safe default; byte-identical to today). Setting
    /// it DISABLES send-buffer autotuning for the socket and is clamped by the OS
    /// maximum (`net.core.wmem_max` on Linux, `kern.ipc.maxsockbuf` on macOS), so
    /// only raise it once that maximum has been raised — otherwise the kernel may
    /// clamp BELOW what autotuning would have reached (a logged warning surfaces
    /// such a clamp). Sized to the path bandwidth-delay product, this lifts the
    /// upload window on high-RTT links where autotuning under-provisions it.
    /// COVERTNESS: unlike TCP, a UDP socket has no advertised receive window or
    /// window scale, so SO_SNDBUF/SO_RCVBUF are entirely wire-invisible here.
    #[serde(default)]
    pub send_buffer_bytes: Option<u32>,
    /// LIVE. Explicit SO_RCVBUF for the UDP carrier socket, in bytes. `None`/`0`
    /// keeps kernel autotuning. Same clamp/maximum caveat as `send_buffer_bytes`
    /// (`net.core.rmem_max` / `kern.ipc.maxsockbuf`). A larger kernel recv buffer
    /// lets the single-threaded driver absorb inbound bursts without socket-layer
    /// drops while it is busy; it is independent of `max_udp_payload_bytes` (the
    /// per-datagram read ceiling). Wire-invisible (see `send_buffer_bytes`).
    #[serde(default)]
    pub recv_buffer_bytes: Option<u32>,
    /// RESERVED (UDP port hopping — dropped Phase 2 camouflage, not planned).
    /// Inert no-op kept only so existing configs still parse.
    #[serde(default)]
    pub port_hop: bool,
    /// RESERVED (dropped Phase 2 camouflage, not planned). SNI/host to front the
    /// masquerading HTTP/3 face on; `None` keeps the TCP `sni`. Inert no-op.
    #[serde(default)]
    pub masque_front: Option<String>,
    /// RESERVED (Encrypted ClientHello — dropped Phase 2 camouflage, not planned).
    /// Inert no-op kept only so existing configs still parse.
    #[serde(default)]
    pub ech: bool,
}

impl Default for UdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cc: UdpCongestionControl::Bbr,
            brutal_up_mbps: 0,
            brutal_down_mbps: 0,
            ignore_client_bandwidth: false,
            fec_profile: UdpFecProfile::Adaptive,
            probe_timeout_ms: default_udp_probe_timeout_ms(),
            max_udp_payload_bytes: None,
            send_buffer_bytes: None,
            recv_buffer_bytes: None,
            port_hop: false,
            masque_front: None,
            ech: false,
        }
    }
}

/// Maximum UDP payload accepted by the client QUIC parser and by the server
/// QUIC parser when `udp.max_udp_payload_bytes` is unset.
pub const DEFAULT_MAX_UDP_PAYLOAD_BYTES: u32 = 2048;

/// Lower bound for `udp.max_udp_payload_bytes`: the RFC 9000 §14.1 minimum Initial
/// datagram size. A cap below this could not receive a legal client Initial.
pub const MIN_UDP_PAYLOAD_BYTES: u32 = 1200;

/// Upper bound for `udp.max_udp_payload_bytes`: the largest a single UDP datagram
/// payload can be (65535 - 8-byte UDP header). The recv buffer is sized from this
/// value, so a ceiling bounds the per-endpoint allocation — an operator typo cannot
/// request a multi-GB buffer.
pub const MAX_UDP_PAYLOAD_BYTES: u32 = 65_527;

impl UdpConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        // RESERVED/LIVE knobs only take effect when the plane is on; with
        // `enabled = false` the runtime is byte-identical to TCP-only (see struct
        // docs) and the startup reserved-knob warning is likewise gated on
        // `enabled`, so skip validation entirely when off — a pre-staged but inert
        // knob must not block startup.
        if !self.enabled {
            return Ok(());
        }
        if self.probe_timeout_ms == 0 {
            return Err(ConfigError::InvalidUdpProbeTimeout);
        }
        if let Some(cap) = self.max_udp_payload_bytes {
            if cap < MIN_UDP_PAYLOAD_BYTES {
                return Err(ConfigError::UdpMaxPayloadTooSmall);
            }
            if cap > MAX_UDP_PAYLOAD_BYTES {
                return Err(ConfigError::UdpMaxPayloadTooLarge);
            }
        }
        if self.cc == UdpCongestionControl::Brutal
            && !self.ignore_client_bandwidth
            && (self.brutal_up_mbps == 0 || self.brutal_down_mbps == 0)
        {
            return Err(ConfigError::UdpBrutalMissingBandwidth);
        }
        if let Some(front) = &self.masque_front {
            require_non_empty("udp.masque_front", front)?;
        }
        Ok(())
    }

    /// The server's effective per-datagram QUIC parse limit, resolving
    /// `max_udp_payload_bytes` to its default when unset. Always
    /// `>= MIN_UDP_PAYLOAD_BYTES` (enforced by [`Self::validate`]).
    pub fn effective_max_udp_payload(&self) -> usize {
        self.max_udp_payload_bytes
            .unwrap_or(DEFAULT_MAX_UDP_PAYLOAD_BYTES) as usize
    }

    /// Names of RESERVED knobs (see the struct docs) that an operator has set away
    /// from their default but which this version does NOT yet honor. The runtime
    /// logs these at startup so a no-op setting is not mistaken for an active one.
    pub fn reserved_knobs_in_use(&self) -> Vec<&'static str> {
        let d = Self::default();
        let mut set = Vec::new();
        if self.cc != d.cc {
            set.push("cc");
        }
        if self.brutal_up_mbps != d.brutal_up_mbps || self.brutal_down_mbps != d.brutal_down_mbps {
            set.push("brutal_up_mbps/brutal_down_mbps");
        }
        if self.ignore_client_bandwidth != d.ignore_client_bandwidth {
            set.push("ignore_client_bandwidth");
        }
        if self.fec_profile != d.fec_profile {
            set.push("fec_profile");
        }
        if self.port_hop != d.port_hop {
            set.push("port_hop");
        }
        if self.masque_front != d.masque_front {
            set.push("masque_front");
        }
        if self.ech != d.ech {
            set.push("ech");
        }
        set
    }
}

/// Convert a TOML parse error into a sanitized `ConfigError` exposing ONLY the
/// line/column — never the offending source content. We must not let
/// `toml::de::Error`'s `Display` (which renders the source line via toml_edit),
/// its retained raw-document copy, OR its `message()` reach stderr/logs: config
/// lines carry long-lived secrets (`crypto.psk`, `server.private_key`,
/// `identity_secret_key`), and `message()` is NOT value-free —
/// a type-mismatch (e.g. a secret string pasted onto a numeric field) yields
/// `invalid type: string "<the secret>", expected usize`. So we drop the message
/// entirely and report only the position; the operator finds the typo by line.
fn toml_error(raw: &str, err: toml::de::Error) -> ConfigError {
    let mut off = err.span().map(|s| s.start).unwrap_or(0).min(raw.len());
    // `off` is a raw byte offset; if it lands inside a multi-byte UTF-8 sequence
    // (a non-ASCII char near the syntax error) then `raw[..off]` would panic on a
    // non-char-boundary index. Clamp down to the nearest boundary first.
    while off > 0 && !raw.is_char_boundary(off) {
        off -= 1;
    }
    let line = raw[..off].bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = raw[..off].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let column = off - line_start + 1;
    ConfigError::Toml { line, column }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        // Read the secret config through a single opened fd whose permissions are
        // verified on the fd itself (fstat), before parsing. This closes the
        // symlink / TOCTOU window that exists when a path-based permission check
        // and a separate path-based read can resolve to different inodes.
        let raw = read_secret_config_file(path)?;
        Self::from_file_contents(path, &raw)
    }

    /// Validates and resolves the config from an already permission-checked
    /// snapshot, so callers that rewrite it use the same bytes they validated.
    pub(crate) fn from_file_contents(path: &Path, raw: &str) -> Result<Self, ConfigError> {
        let mut cfg = toml::from_str::<Self>(raw).map_err(|e| toml_error(raw, e))?;
        cfg.resolve_paths_relative_to(path);
        cfg.resolve_absolute_key(path)?;
        cfg.resolve_secrets(path, false)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load + validate as thoroughly as the host allows, for `plx check`. Always
    /// enforces file permissions (the hardened reader), TOML structure, and every
    /// non-secret field. If the secrets resolve (host key / sidecar / env present),
    /// it also validates the secret bytes — identical to [`Config::load`]. If they
    /// cannot resolve *because the source is unavailable* (missing host key,
    /// sidecar, or env var), it degrades to structure-only and reports that via the
    /// returned flag instead of failing, so a sealed config is still checkable on a
    /// machine without the key. Invalid references still fail, including those
    /// encountered after an unavailable source. Returns `(config, secrets_validated)`.
    pub fn load_for_check(path: impl AsRef<Path>) -> Result<(Self, bool), ConfigError> {
        let path = path.as_ref();
        let raw = read_secret_config_file(path)?;
        let mut cfg =
            toml::from_str::<Self>(raw.as_str()).map_err(|e| toml_error(raw.as_str(), e))?;
        cfg.resolve_paths_relative_to(path);
        cfg.resolve_absolute_key(path)?;
        let fully_resolved = cfg.resolve_secrets(path, true)?;
        cfg.validate_structure()?;
        if fully_resolved {
            cfg.validate_secret_bytes()?;
        }
        Ok((cfg, fully_resolved))
    }

    /// Parses and validates a client-mode config held in memory, for an embedder
    /// (see `parallax::embed`). It never touches the filesystem or the
    /// environment. Ordinary secrets must be inline. Absolute mode receives its
    /// separate key package in memory and ignores an optional file placeholder.
    /// `client.listen` may be omitted because an embedded client has no listener.
    pub(crate) fn from_embedded_client_toml(
        raw: &str,
        absolute_key: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let mut table: toml::Table = toml::from_str(raw).map_err(|e| toml_error(raw, e))?;
        if let Some(toml::Value::Table(client)) = table.get_mut("client") {
            client
                .entry("listen")
                .or_insert_with(|| toml::Value::String("127.0.0.1:0".to_owned()));
        }
        let mut cfg = Self::deserialize(toml::Value::Table(table))
            .map_err(|_| ConfigError::EmbeddedProfileShape)?;
        if cfg.mode != Mode::Client || cfg.server.is_some() {
            return Err(ConfigError::EmbeddedRequiresClientMode);
        }
        // Before asking for an Absolute key: no key makes a sidecar secret usable.
        for (field, source) in cfg.secret_sources_mut() {
            if !source.is_inline_secret() {
                return Err(ConfigError::EmbeddedSecretReference { field });
            }
            // Inline sources resolve without I/O: the text moves into `Zeroizing`.
            source.resolve_in_place(field, Path::new("."))?;
        }
        if cfg.pq_mode() == PqMode::High {
            if cfg.crypto.absolute_key.is_some() && cfg.absolute_key_file().is_none() {
                return Err(ConfigError::AbsoluteKeyFileRequired);
            }
            let key = absolute_key.ok_or(ConfigError::EmbeddedAbsoluteKeyRequired)?;
            cfg.crypto.absolute_key = Some(parse_absolute_key_file(key)?);
        } else if absolute_key.is_some() || cfg.crypto.absolute_key.is_some() {
            return Err(ConfigError::UnexpectedAbsoluteKey);
        }
        cfg.validate().map_err(ConfigError::redact_embedded)?;
        Ok(cfg)
    }

    /// True when the resolved PSK looks low-entropy (guessable).
    ///
    /// A server refuses to start on this ([`ConfigError::LowEntropyPsk`]); client
    /// mode only warns, and that warning goes to `tracing::warn!`, which the default
    /// log filter drops — so a guessable client PSK used to pass `plx check` with a
    /// clean `ok: ... valid`. `plx check` calls this to print the verdict on stdout
    /// alongside its other advisories.
    pub fn has_low_entropy_psk(&self) -> bool {
        decode_psk(self.crypto.psk.as_b64())
            .map(|psk| psk_looks_low_entropy(&psk))
            .unwrap_or(false)
    }

    pub fn protect_secret_memory(&self) {
        for field in self.secret_sources() {
            crate::process_hardening::protect_secret_bytes(
                field.mem_label,
                field.source.as_b64().as_bytes(),
            );
        }
        if let Some(SecretSource::Resolved(key)) = &self.crypto.absolute_key {
            crate::process_hardening::protect_secret_bytes(
                "config.crypto.absolute_key",
                key.b64.as_bytes(),
            );
        }
    }

    fn pq_mode(&self) -> PqMode {
        match self.mode {
            Mode::Client => self.client.as_ref().map(|config| config.pq_mode),
            Mode::Server => self.server.as_ref().map(|config| config.pq_mode),
        }
        .unwrap_or_default()
    }

    /// Returns the unresolved file path for the independently provisioned key.
    /// The optional `#absolute_key` selector is stripped from the path.
    pub(crate) fn absolute_key_file(&self) -> Option<&str> {
        let spec = self.crypto.absolute_key.as_ref()?.file_reference()?;
        let (path, field) = crate::secret_store::split_fragment(spec);
        (!path.trim().is_empty() && matches!(field, None | Some("absolute_key"))).then_some(path)
    }

    fn validate_absolute_key_source(&self) -> Result<(), ConfigError> {
        match (self.pq_mode() == PqMode::High, &self.crypto.absolute_key) {
            (false, None) => Ok(()),
            (false, Some(_)) => Err(ConfigError::UnexpectedAbsoluteKey),
            (true, None) => Err(ConfigError::MissingAbsoluteKey),
            (true, Some(SecretSource::Resolved(key))) if key.physical_trng => Ok(()),
            (true, Some(_)) if self.absolute_key_file().is_some() => Ok(()),
            (true, Some(_)) => Err(ConfigError::AbsoluteKeyFileRequired),
        }
    }

    fn resolve_absolute_key(&mut self, config_path: &Path) -> Result<(), ConfigError> {
        self.validate_absolute_key_source()?;
        let Some(spec) = self.absolute_key_file() else {
            return Ok(());
        };
        let base = config_path.parent().unwrap_or_else(|| Path::new("."));
        let key_path = crate::secret_store::resolve_path(base, spec);
        let ordinary_secrets = self.secret_sources();
        let uses_sealed_storage = ordinary_secrets
            .iter()
            .any(|field| field.source.sealed_reference_path().is_some());
        if same_file(&key_path, config_path)
            || uses_sealed_storage
                && same_file(&key_path, &crate::secret_store::host_key_path(None))
            || ordinary_secrets.iter().any(|field| {
                [
                    field.source.file_reference_path(),
                    field.source.sealed_reference_path(),
                ]
                .into_iter()
                .flatten()
                .any(|path| same_file(&key_path, &crate::secret_store::resolve_path(base, path)))
            })
        {
            return Err(ConfigError::SharedAbsoluteKeyFile);
        }
        if !fs::symlink_metadata(&key_path)?.is_file() {
            return Err(ConfigError::AbsoluteKeyNotRegularFile);
        }
        #[cfg(target_os = "linux")]
        let file = open_absolute_key_linux(&key_path)?;
        #[cfg(not(target_os = "linux"))]
        let file = open_file_for_reading(&key_path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(ConfigError::AbsoluteKeyNotRegularFile);
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.nlink() != 1 {
                return Err(ConfigError::AbsoluteKeyHardLinks { path: key_path });
            }
        }
        check_secret_permissions(&key_path, &metadata)?;
        let raw = read_limited_file(file, MAX_ABSOLUTE_KEY_FILE_BYTES)?;
        self.crypto.absolute_key = Some(parse_absolute_key_file(raw.as_str())?);
        Ok(())
    }

    /// Returns the PSK supplied to the runtime's authentication and key schedule.
    /// Absolute combines independently provisioned inputs. Other modes use the
    /// configured PSK directly. A file-backed configuration must be loaded first.
    pub fn effective_psk(&self) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
        self.validate_absolute_key_source()?;
        if self.pq_mode() == PqMode::High {
            let (psk, absolute_key) = self.absolute_psk_inputs()?;
            Ok(pq::absolute_psk(&psk, &absolute_key))
        } else {
            decode_psk(self.crypto.psk.as_b64())
        }
    }

    fn absolute_psk_inputs(&self) -> Result<(AbsoluteSecret, AbsoluteSecret), ConfigError> {
        let psk = decode_absolute_secret("crypto.psk", self.crypto.psk.as_b64())?;
        let source = self
            .crypto
            .absolute_key
            .as_ref()
            .ok_or(ConfigError::MissingAbsoluteKey)?;
        let absolute_key = decode_absolute_secret("crypto.absolute_key", source.as_b64())?;
        if bool::from(psk.as_slice().ct_eq(absolute_key.as_slice())) {
            return Err(ConfigError::IdenticalAbsoluteSecrets);
        }
        Ok((psk, absolute_key))
    }

    /// The long-lived secret fields managed by ordinary provisioning and sealing.
    /// Absolute's independently provisioned key has its own lifecycle.
    ///
    /// NOTE: Rust's borrow model can't express a single iterator yielding both
    /// shared and `&mut` views, so [`Config::secret_sources_mut`] mirrors this
    /// list for in-place resolution. The two MUST stay in sync — add new secrets
    /// to both (a test asserts they have equal length).
    pub(crate) fn secret_sources(&self) -> Vec<SecretFieldRef<'_>> {
        let mut fields = vec![SecretFieldRef {
            dotted: "crypto.psk",
            seal_key: "psk",
            mem_label: "config.crypto.psk",
            source: &self.crypto.psk,
        }];
        if let Some(server) = &self.server {
            fields.push(SecretFieldRef {
                dotted: "server.private_key",
                seal_key: "private_key",
                mem_label: "config.server.private_key",
                source: &server.private_key,
            });
            fields.push(SecretFieldRef {
                dotted: "server.identity_secret_key",
                seal_key: "identity_secret_key",
                mem_label: "config.server.identity_secret_key",
                source: &server.identity_secret_key,
            });
        }
        fields
    }

    /// Mutable view of the same authoritative secret set, for in-place
    /// resolution. MUST stay in sync with [`Config::secret_sources`] (see the
    /// note there); a test asserts the two yield the same number of fields.
    fn secret_sources_mut(&mut self) -> Vec<(&'static str, &mut SecretSource)> {
        let mut fields: Vec<(&'static str, &mut SecretSource)> =
            vec![("crypto.psk", &mut self.crypto.psk)];
        if let Some(server) = self.server.as_mut() {
            fields.push(("server.private_key", &mut server.private_key));
            fields.push((
                "server.identity_secret_key",
                &mut server.identity_secret_key,
            ));
        }
        fields
    }

    /// Names of the secret fields whose bytes are stored inline in the config
    /// file (so the file itself is a bearer credential). Empty once every secret
    /// is referenced or sealed. Used by `plx check` to warn operators.
    pub fn inline_secret_fields(&self) -> Vec<&'static str> {
        self.secret_sources()
            .into_iter()
            .filter(|field| field.source.is_inline_secret())
            .map(|field| field.dotted)
            .collect()
    }

    /// Server-mode outbound targets (`fallback_addr`, and `data_target` when set)
    /// whose host is an internal/special IP literal (loopback, private, link-local
    /// incl. the cloud metadata endpoint, or unspecified). Reuses the same
    /// classification as the load-time warning ([`outbound_literal_internal_ip`]),
    /// but returns the findings so `plx check` can surface them on stdout — the
    /// load-time `tracing::warn!` is swallowed unless `RUST_LOG` selects `warn`, so
    /// an operator running `plx check` would otherwise never see this footgun.
    ///
    /// Empty for a client-mode config or when every literal target is public.
    /// Hostnames are intentionally not resolved (an offline `plx check` must not
    /// perform blocking DNS), matching the load-time warning.
    pub fn internal_outbound_targets(&self) -> Vec<(&'static str, std::net::IpAddr)> {
        let mut out = Vec::new();
        if let Some(server) = &self.server {
            if let Some(ip) = outbound_literal_internal_ip(&server.fallback_addr) {
                out.push(("server.fallback_addr", ip));
            }
            if let Some(data_target) = &server.data_target {
                if let Some(ip) = outbound_literal_internal_ip(data_target) {
                    out.push(("server.data_target", ip));
                }
            }
        }
        out
    }

    /// True when a server config explicitly allows unrestricted wildcard
    /// forwarding (`"*:*"`). `plx check` surfaces an advisory warning so operators
    /// do not accidentally run an all-ports forward proxy when a narrower
    /// allowlist or fixed `data_target` was intended.
    pub fn has_unrestricted_forwarding_target(&self) -> bool {
        self.mode == Mode::Server
            && self.server.as_ref().is_some_and(|server| {
                server
                    .allowed_targets
                    .iter()
                    .any(AllowedTarget::is_unrestricted_wildcard)
            })
    }

    /// Path parts of plaintext sidecars referenced via `{ file = "..." }` (the
    /// `#fragment` stripped), deduplicated. `plx seal` reports retained sidecars
    /// or selects the sidecar for explicit cleanup. Only meaningful on a freshly
    /// parsed (unresolved) config.
    pub(crate) fn referenced_secret_files(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |path: Option<&str>| {
            if let Some(path) = path {
                if !out.iter().any(|existing| existing == path) {
                    out.push(path.to_owned());
                }
            }
        };
        add(self.crypto.psk.file_reference_path());
        if let Some(server) = self.server.as_ref().filter(|_| self.mode == Mode::Server) {
            add(server.private_key.file_reference_path());
            add(server.identity_secret_key.file_reference_path());
        }
        out
    }
    /// Resolve every secret field's `file`/`env`/`sealed` indirection to its
    /// value, in place, relative to the config file's directory.
    fn resolve_secrets(
        &mut self,
        config_path: &Path,
        allow_unavailable: bool,
    ) -> Result<bool, ConfigError> {
        let base = config_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut fully_resolved = true;
        for (field, source) in self.secret_sources_mut() {
            match source.resolve_in_place(field, base) {
                Ok(()) => {}
                Err(err) if allow_unavailable && err.is_secret_unavailable() => {
                    fully_resolved = false;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(fully_resolved)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_structure()?;
        self.validate_secret_bytes()
    }

    fn validate_data_aead(&self, policy: DataAeadPolicy, mode: PqMode) -> Result<(), ConfigError> {
        policy.validate_for(mode)?;
        policy.validate_transport(self.udp.enabled)
    }

    /// Validate everything that does NOT require the resolved secret bytes:
    /// traffic/udp parameters, addresses, public keys, and mode invariants.
    /// `plx check` runs only this layer when the host key/sidecar is unavailable,
    /// so a sealed config can still be structurally validated on a machine that
    /// lacks the key.
    pub fn validate_structure(&self) -> Result<(), ConfigError> {
        self.traffic.validate()?;
        self.udp.validate()?;
        if self.traffic.tcp_mux_record_profile != TcpMuxRecordProfile::Off
            && self.mode != Mode::Server
        {
            return Err(ConfigError::InvalidTcpMuxRecordProfile(
                "experimental profiles require server mode",
            ));
        }
        self.validate_absolute_key_source()?;

        match self.mode {
            Mode::Client => {
                let client = self.client.as_ref().ok_or(ConfigError::MissingClient)?;
                self.validate_data_aead(client.data_aead, client.pq_mode)?;
                if !client.listen.ip().is_loopback() {
                    return Err(ConfigError::UnsafeClientListen(client.listen));
                }
                require_host_port("client.server_addr", &client.server_addr)?;
                require_non_empty("client.sni", &client.sni)?;
                if let Some(al) = &client.accept_language {
                    // A header value: reject empty/whitespace-only (matching the
                    // require_non_empty discipline used for other fields), any control
                    // char (incl. CR/LF), and non-ASCII, so a misconfigured value
                    // cannot become its own distinguishing tell or a framing oddity.
                    if al.trim().is_empty()
                        || !al.is_ascii()
                        || al.bytes().any(|b| b.is_ascii_control())
                    {
                        return Err(ConfigError::InvalidAcceptLanguage);
                    }
                }
                decode_key32("client.server_public_key", &client.server_public_key)?;
                decode_base64_bytes_exact(
                    "client.server_identity_public_key",
                    &client.server_identity_public_key,
                    identity::public_key_bytes_for(client.pq_mode),
                )?;
            }
            Mode::Server => {
                let server = self.server.as_ref().ok_or(ConfigError::MissingServer)?;
                self.validate_data_aead(server.data_aead, server.pq_mode)?;
                require_host_port("server.fallback_addr", &server.fallback_addr)?;
                warn_if_outbound_literal_is_internal("server.fallback_addr", &server.fallback_addr);
                if let Some(data_target) = &server.data_target {
                    require_host_port("server.data_target", data_target)?;
                    warn_if_outbound_literal_is_internal("server.data_target", data_target);
                    if !server.allowed_targets.is_empty() {
                        return Err(ConfigError::ConflictingForwardingPolicy);
                    }
                } else if server.allowed_targets.is_empty() {
                    return Err(ConfigError::EmptyForwardingPolicy);
                }
                if server.authorized_sni.is_empty() {
                    return Err(ConfigError::EmptyAuthorizedSni);
                }
                for sni in &server.authorized_sni {
                    require_non_empty("server.authorized_sni", sni)?;
                }
                if server.replay_cache_capacity == 0 {
                    return Err(ConfigError::InvalidReplayCacheCapacity);
                }
                if server.max_concurrent_per_source_v4 == 0
                    || server.max_concurrent_per_source_v6 == 0
                {
                    return Err(ConfigError::InvalidSourceConcurrencyLimit);
                }
                if server.source_ipv6_prefix_len == 0 || server.source_ipv6_prefix_len > 128 {
                    return Err(ConfigError::InvalidSourceIpv6Prefix);
                }
                // The first-record wait is a one-shot give-up; 250ms is a safe
                // lower bound. The idle backstop resets on every byte, so a tiny
                // value would close active-but-bursty relays on any short gap --
                // ParallaX originating the close is exactly the tell we avoid --
                // hence a much higher minimum.
                if server.first_record_wait_floor_ms < 250 {
                    return Err(ConfigError::InvalidTimeoutFloor);
                }
                // Cap the floor too: it is a short one-shot give-up for the first
                // client record, not the idle backstop. 300000ms matches the jitter
                // cap below, so floor + jitter stays within the deliberate 600s
                // idle window and a fat-fingered value cannot pin a slot/fd for
                // hours per silent connection.
                if server.first_record_wait_floor_ms > 300_000 {
                    return Err(ConfigError::InvalidTimeoutCeiling);
                }
                if server.fallback_idle_floor_ms < 5_000 {
                    return Err(ConfigError::InvalidIdleBackstop);
                }
                // Cap jitter so a fat-fingered value cannot extend a relay's
                // fd-hold unboundedly (or, on the idle path, paint a very wide
                // synthetic close band).
                if server.first_record_wait_jitter_ms > 300_000
                    || server.fallback_idle_jitter_ms > 300_000
                {
                    return Err(ConfigError::InvalidTimeoutJitter);
                }
                if let Some(algorithm) = &server.tcp_congestion {
                    let valid = !algorithm.is_empty()
                        && algorithm.len() <= 15
                        && algorithm
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                    if !valid {
                        return Err(ConfigError::InvalidCongestionControl);
                    }
                }
            }
        }

        Ok(())
    }

    /// Validate the resolved secret bytes (PSK + server key lengths). Requires the
    /// secrets to have been resolved (see [`Config::resolve_secrets`]); on an
    /// unresolved `Reference` the bytes are empty and this fails.
    fn validate_secret_bytes(&self) -> Result<(), ConfigError> {
        // The PSK is one of the two secrets the whole auth scheme rests on (it
        // salts the carrier-mask and auth-key HKDFs, the initial session key, and
        // keys replay/AEAD derivation). A low-entropy / human-chosen PSK is
        // guessable, so a server must refuse to start; client mode only warns. The
        // policy is keyed on the mode alone, NOT the build profile, so `plx check`
        // gives the same verdict regardless of how the binary was compiled and the
        // strict reject path is exercised by the default `cargo test`.
        if self.pq_mode() == PqMode::High {
            self.absolute_psk_inputs()?;
        } else {
            let psk = decode_psk(self.crypto.psk.as_b64())?;
            check_psk_strength(&psk, matches!(self.mode, Mode::Server))?;
        }
        if let Mode::Server = self.mode {
            if let Some(server) = self.server.as_ref() {
                decode_key32_secret("server.private_key", server.private_key.as_b64())?;
                decode_base64_secret_exact(
                    "server.identity_secret_key",
                    server.identity_secret_key.as_b64(),
                    identity::secret_key_bytes_for(server.pq_mode),
                )?;
            }
        }
        Ok(())
    }

    fn resolve_paths_relative_to(&mut self, config_path: &Path) {
        let Some(server) = self.server.as_mut() else {
            return;
        };
        if server.replay_cache_path.is_absolute() {
            return;
        }

        let config_dir = config_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        server.replay_cache_path = config_dir.join(&server.replay_cache_path);
    }

    /// Preflight the writability of the server's replay-cache directory, for
    /// `plx check`. The server writes three sibling cache files (the auth cache
    /// and its `.0rtt` / `.marker` siblings) under `replay_cache_path`'s parent,
    /// and `create_dir_all`s that parent at startup — so a config whose default
    /// path (`/var/lib/parallax/...`) is not writable by the checking user fails
    /// only when the server first runs. This surfaces that footgun at check time.
    ///
    /// Call AFTER path resolution (paths are resolved by [`Config::load_for_check`]
    /// / [`Config::load`]). Returns [`ReplayCacheWritability::NotServer`] for a
    /// client-mode config. The probe never touches the real cache files: it
    /// creates and immediately removes a uniquely-named probe file in the nearest
    /// existing ancestor directory.
    pub fn replay_cache_writability(&self) -> ReplayCacheWritability {
        let Some(server) = self.server.as_ref() else {
            return ReplayCacheWritability::NotServer;
        };
        let parent = server
            .replay_cache_path
            .parent()
            .unwrap_or_else(|| Path::new("."));
        probe_dir_writable(parent)
    }
}

/// The result of [`Config::replay_cache_writability`]: whether the server's
/// replay-cache directory can actually be written at check time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayCacheWritability {
    /// The config is client-mode; the replay cache does not apply.
    NotServer,
    /// The replay-cache parent directory exists and is writable.
    Writable,
    /// The parent directory does not exist yet, but the nearest existing
    /// ancestor IS writable — the server can `create_dir_all` it at startup.
    ParentMissingCreatable {
        /// The missing replay-cache parent directory.
        missing: PathBuf,
    },
    /// The parent (or, if it is missing, the nearest existing ancestor) is not
    /// writable by the current user — the server will fail to open the cache.
    NotWritable {
        /// The directory whose write access was actually denied (the nearest
        /// existing ancestor of the intended parent).
        dir: PathBuf,
        /// The replay-cache parent directory the server actually needs (equal to
        /// `dir` when that directory itself exists but is read-only).
        intended_parent: PathBuf,
    },
}

/// Probe whether `dir` (or, if it does not exist, the nearest existing ancestor)
/// can be written by the current user, by creating and immediately removing a
/// uniquely-named probe file. Side-effect-free on success or failure.
fn probe_dir_writable(dir: &Path) -> ReplayCacheWritability {
    // Walk up to the nearest existing directory. The server `create_dir_all`s the
    // parent, so a missing parent whose closest existing ancestor is writable is
    // fine — the create will succeed at startup.
    let mut existing = dir;
    let mut missing_parent = false;
    loop {
        if existing.is_dir() {
            break;
        }
        if existing.exists() {
            // A path component exists but is NOT a directory (e.g. a regular
            // file). `create_dir_all` will fail on it at startup, so report it as
            // not writable rather than as a creatable-parent — otherwise `plx
            // check` says "ok, creatable" for a config the server cannot start.
            return ReplayCacheWritability::NotWritable {
                dir: existing.to_path_buf(),
                intended_parent: dir.to_path_buf(),
            };
        }
        missing_parent = true;
        match existing.parent() {
            Some(p) if !p.as_os_str().is_empty() => existing = p,
            // Reached the root (or a relative path with no more components)
            // without finding an existing directory: treat "." as the base.
            _ => {
                existing = Path::new(".");
                break;
            }
        }
    }

    if !dir_accepts_probe_file(existing) {
        return ReplayCacheWritability::NotWritable {
            dir: existing.to_path_buf(),
            intended_parent: dir.to_path_buf(),
        };
    }
    if missing_parent {
        ReplayCacheWritability::ParentMissingCreatable {
            missing: dir.to_path_buf(),
        }
    } else {
        ReplayCacheWritability::Writable
    }
}

/// Attempt to create and immediately remove a uniquely-named probe file in `dir`.
/// Returns `true` iff the create succeeded (the directory is writable). The probe
/// file name combines the process id with a per-call sequence number, so it never
/// collides with a real cache file and stays unique even when several checks run
/// concurrently in one process (e.g. parallel test threads share a pid).
fn dir_accepts_probe_file(dir: &Path) -> bool {
    static PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let probe = dir.join(format!(
        ".parallax-check-probe.{}.{seq}",
        std::process::id()
    ));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Identifies aliased secret paths, including hard links on Unix.
pub(crate) fn same_file(left: &Path, right: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(left), Ok(right)) = (fs::metadata(left), fs::metadata(right)) {
            if left.dev() == right.dev() && left.ino() == right.ino() {
                return true;
            }
        }
    }
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

fn check_secret_permissions(_path: &Path, _metadata: &fs::Metadata) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let mode = _metadata.mode() & 0o777;
        let uid = _metadata.uid();
        let euid = rustix::process::geteuid().as_raw();
        if mode & 0o077 != 0 || uid != euid {
            return Err(ConfigError::InsecureConfigPermissions {
                path: _path.to_path_buf(),
                mode,
                uid,
                euid,
            });
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_absolute_key_linux(path: &Path) -> Result<fs::File, ConfigError> {
    use std::{borrow::Cow, os::unix::fs::MetadataExt};

    use rustix::fs::{openat, Mode, OFlags, CWD};

    let absolute = if path.is_absolute() {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(std::env::current_dir()?.join(path))
    };
    let name = absolute
        .file_name()
        .ok_or(ConfigError::AbsoluteKeyNotRegularFile)?;
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory =
        fs::File::from(openat(CWD, "/", flags, Mode::empty()).map_err(io::Error::from)?);
    let euid = rustix::process::geteuid().as_raw();
    let mut components = absolute
        .parent()
        .ok_or(ConfigError::AbsoluteKeyNotRegularFile)?
        .components()
        .skip(1);
    loop {
        let metadata = directory.metadata()?;
        // Sticky directories such as /tmp prevent other users from replacing an
        // entry owned by us or root. Each child is checked on its own descriptor.
        if (metadata.uid() != 0 && metadata.uid() != euid)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & libc::S_ISVTX == 0)
        {
            return Err(ConfigError::AbsoluteKeyDirectory {
                path: path.to_path_buf(),
            });
        }
        let Some(component) = components.next() else {
            break;
        };
        directory = fs::File::from(
            openat(&directory, component.as_os_str(), flags, Mode::empty())
                .map_err(io::Error::from)?,
        );
    }
    // Keep the entire walk descriptor-relative. This works without openat2,
    // including under older kernels and systemd syscall restrictions.
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    Ok(fs::File::from(
        openat(directory, name, flags, Mode::empty()).map_err(io::Error::from)?,
    ))
}

pub(crate) fn read_limited_file(file: fs::File, limit: u64) -> io::Result<Zeroizing<String>> {
    use std::io::Read;

    let mut raw = Zeroizing::new(String::new());
    file.take(limit + 1).read_to_string(&mut raw)?;
    if raw.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds the {limit}-byte limit"),
        ));
    }
    Ok(raw)
}

pub(crate) fn read_secret_config_file(path: &Path) -> Result<Zeroizing<String>, ConfigError> {
    let file = open_file_for_reading(path)?;
    let metadata = file.metadata()?;
    require_regular_file(&metadata)?;
    check_secret_permissions(path, &metadata)?;
    Ok(read_limited_file(file, MAX_CONFIG_FILE_BYTES)?)
}

pub(crate) fn read_absolute_entropy_file(path: &Path) -> Result<AbsoluteSecret, ConfigError> {
    use std::io::Read;

    // A hardware capture is a fixed-size regular file, not a streaming source.
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(ConfigError::InvalidAbsoluteEntropyFile);
    }
    // A concurrent replacement by a FIFO must not block before fstat.
    let mut file = open_file_for_reading(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != 32 {
        return Err(ConfigError::InvalidAbsoluteEntropyFile);
    }
    check_secret_permissions(path, &metadata)?;
    let mut key = Zeroizing::new([0; 32]);
    file.read_exact(key.as_mut())?;
    let mut extra = Zeroizing::new([0; 1]);
    if file.read(extra.as_mut())? != 0 {
        return Err(ConfigError::InvalidAbsoluteEntropyFile);
    }
    check_absolute_entropy(ABSOLUTE_KEY_FIELD, &key)?;
    Ok(key)
}

impl TrafficConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.tcp_mux_record_profile != TcpMuxRecordProfile::Off {
            if self.max_concurrent_streams <= 1 {
                return Err(ConfigError::InvalidTcpMuxRecordProfile(
                    "experimental profiles require max_concurrent_streams greater than one",
                ));
            }
            if self.min_padding != 0
                || self.max_padding != 0
                || self.min_delay_ms != 0
                || self.max_delay_ms != 0
                || self.cover_min_interval_ms != 0
                || self.cover_max_interval_ms != 0
            {
                return Err(ConfigError::InvalidTcpMuxRecordProfile(
                    "experimental profiles require zero padding, delay and cover",
                ));
            }
        }
        if self.max_padding < self.min_padding {
            return Err(ConfigError::InvalidPaddingRange);
        }
        if crate::protocol::data::max_plaintext_len(self.max_padding)
            < crate::protocol::data::MIN_USABLE_PLAINTEXT_LEN
        {
            return Err(ConfigError::ExcessivePadding);
        }
        if self.max_delay_ms < self.min_delay_ms {
            return Err(ConfigError::InvalidDelayRange);
        }
        if self.cover_max_interval_ms < self.cover_min_interval_ms {
            return Err(ConfigError::InvalidCoverIntervalRange);
        }
        // Floor the cover interval when cover is enabled. `sample_interval` draws
        // `gen_range(min..=max)` ms and the loop re-arms a timer for that long, so
        // a near-zero `cover_min_interval_ms` (e.g. 0) makes the cover loop spin at
        // thousands of empty records/s — a CPU hog and a trivially fingerprintable
        // high-rate beacon. 50ms caps the worst case at ~20 records/s, far below
        // any realistic cover cadence. Bound the floor (`min`); the range check
        // above then forces `max >= min >= 50` too. A fixed universal floor, no new
        // knob.
        const MIN_COVER_INTERVAL_MS: u16 = 50;
        if self.cover_max_interval_ms > 0 && self.cover_min_interval_ms < MIN_COVER_INTERVAL_MS {
            return Err(ConfigError::CoverIntervalTooSmall {
                min_ms: MIN_COVER_INTERVAL_MS,
            });
        }
        // If cover traffic is enabled it seals empty payloads whose record size
        // is driven entirely by the padding sampler. With a degenerate padding
        // range (max_padding == min_padding, e.g. padding disabled) every cover
        // record is an identical-length record emitted at quasi-periodic
        // intervals — a constant-size beacon a censor can fingerprint, which is
        // worse than sending no cover at all. Require variable padding so cover
        // record sizes are randomized.
        if self.cover_max_interval_ms > 0 && self.max_padding <= self.min_padding {
            return Err(ConfigError::CoverRequiresVariablePadding);
        }
        if self.max_concurrent_streams == 0 {
            return Err(ConfigError::InvalidMaxConcurrentStreams);
        }
        Ok(())
    }
}

/// Build a VALUE-FREE base64 error for a SECRET field. `base64::DecodeError`'s
/// `Display` (and `Debug`) echo the offending input byte (e.g. "Invalid symbol
/// 45, offset 3."), which for a malformed secret puts a fragment of the secret
/// on stderr/logs — the exact channel [`toml_error`] strictly redacts. Keep only
/// the error kind and position; non-secret fields (public keys) may keep the
/// full [`ConfigError::InvalidBase64`] detail.
fn invalid_base64_secret(field: &'static str, source: &base64::DecodeError) -> ConfigError {
    use base64::DecodeError;
    let detail = match source {
        DecodeError::InvalidByte(offset, _) => format!("invalid symbol at offset {offset}"),
        DecodeError::InvalidLength(len) => format!("invalid length {len}"),
        DecodeError::InvalidLastSymbol(offset, _) => {
            format!("invalid last symbol at offset {offset}")
        }
        DecodeError::InvalidPadding => "invalid padding".to_owned(),
    };
    ConfigError::InvalidBase64Secret { field, detail }
}

pub fn decode_psk(value: &str) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    if value.len() > MAX_PSK_BASE64_LEN {
        return Err(ConfigError::PskTooLong { max: MAX_PSK_LEN });
    }
    let decoded = Zeroizing::new(
        STANDARD
            .decode(value)
            .map_err(|source| invalid_base64_secret("crypto.psk", &source))?,
    );
    if decoded.len() < 32 {
        return Err(ConfigError::WeakPsk);
    }
    if decoded.len() > MAX_PSK_LEN {
        return Err(ConfigError::PskTooLong { max: MAX_PSK_LEN });
    }
    Ok(decoded)
}

fn decode_absolute_secret(field: &'static str, value: &str) -> Result<AbsoluteSecret, ConfigError> {
    let decoded = decode_key32_secret(field, value)?;
    check_absolute_entropy(field, &decoded)?;
    Ok(decoded)
}

fn check_absolute_entropy(field: &'static str, key: &[u8; 32]) -> Result<(), ConfigError> {
    if psk_looks_low_entropy(key) {
        return Err(ConfigError::LowEntropyAbsoluteSecret { field });
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AbsoluteKeyFile {
    entropy_source: String,
    #[serde(deserialize_with = "deserialize_absolute_key_text")]
    absolute_key: Zeroizing<String>,
}

fn deserialize_absolute_key_text<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

fn parse_absolute_key_file(raw: &str) -> Result<SecretSource, ConfigError> {
    let package = toml::from_str::<AbsoluteKeyFile>(raw)
        .map_err(|_| ConfigError::InvalidAbsoluteKeyPackage)?;
    // This checks the operator's declaration, not the provenance of the bytes.
    if package.entropy_source != ABSOLUTE_ENTROPY_SOURCE {
        return Err(ConfigError::InvalidAbsoluteKeyPackage);
    }
    decode_absolute_secret(ABSOLUTE_KEY_FIELD, package.absolute_key.as_str())?;
    Ok(SecretSource::Resolved(ResolvedSecret {
        b64: package.absolute_key,
        was_inline: false,
        physical_trng: true,
    }))
}

pub(crate) fn encode_absolute_key_file(key: &[u8; 32]) -> Zeroizing<String> {
    let mut record = Zeroizing::new(format!(
        "entropy_source = \"{ABSOLUTE_ENTROPY_SOURCE}\"\nabsolute_key = \""
    ));
    // 44 Base64 characters, closing quote and newline.
    record.reserve(46);
    STANDARD.encode_string(key, &mut record);
    record.push_str("\"\n");
    record
}

/// Heuristic, conservative low-entropy check for a decoded PSK.
///
/// Three independent rejects, each chosen so that CSPRNG output essentially never
/// trips it (a false positive would lock an operator out of a *good* key, which is
/// worse than the weak key this gates):
///
/// 1. **Byte cardinality.** A CSPRNG-derived 32-byte key spans ~30 distinct byte
///    values, so requiring at least 16 flags repeated characters and short
///    passphrases.
/// 2. **Periodicity.** Cardinality alone passes a repeated block such as
///    `0123456789abcdef` twice over: 16 distinct bytes, yet only 16 bytes of real
///    material and trivially guessable. A random 32-byte string has period `p`
///    with probability `256^-(32-p)`, so for every `p <= len/2` this is
///    unreachable by chance.
/// 3. **Arithmetic progression.** Catches `0,1,2,...,31` and any constant-stride
///    ramp — 32 distinct bytes, so cardinality waves it through, but fully
///    predictable. A random string is a progression with probability `256^-(n-2)`.
///
/// This remains a heuristic, not an entropy estimator: a dictionary passphrase
/// with enough byte diversity and no periodic structure still passes. The real
/// defense is generated material (`plx init` / `openssl rand -base64 32`), which
/// the warning in [`check_psk_strength`] points operators to.
fn psk_looks_low_entropy(decoded: &[u8]) -> bool {
    const MIN_DISTINCT_BYTES: usize = 16;
    let mut seen = [false; 256];
    let mut distinct = 0_usize;
    for &b in decoded {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
    }
    distinct < MIN_DISTINCT_BYTES
        || has_repeating_period(decoded)
        || is_arithmetic_progression(decoded)
}

/// True if `bytes` repeats with any period `p <= len / 2`, i.e. it is a short
/// block tiled to length. Also covers the all-same-byte case (`p == 1`).
///
/// Uses the KMP prefix function in O(n) time: a slice of length `n` has a
/// period `p` iff it has a border of length `n - p`, so the shortest period is
/// `n - pi[n - 1]` and a period `<= n / 2` exists iff `n - pi[n - 1] <= n / 2`.
fn has_repeating_period(bytes: &[u8]) -> bool {
    let n = bytes.len();
    if n < 2 {
        return false;
    }
    let mut pi = vec![0usize; n];
    let mut k = 0usize;
    for i in 1..n {
        while k > 0 && bytes[k] != bytes[i] {
            k = pi[k - 1];
        }
        if bytes[k] == bytes[i] {
            k += 1;
        }
        pi[i] = k;
    }
    let shortest_period = n - pi[n - 1];
    shortest_period <= n / 2
}

/// True if every adjacent byte pair differs by the same (wrapping) stride, i.e.
/// the key is a constant-step ramp such as `0,1,2,...,31`.
fn is_arithmetic_progression(bytes: &[u8]) -> bool {
    if bytes.len() < 3 {
        return false;
    }
    let stride = bytes[1].wrapping_sub(bytes[0]);
    bytes
        .windows(2)
        .all(|pair| pair[1].wrapping_sub(pair[0]) == stride)
}

/// Enforces PSK strength. In `strict` mode (a server) a low-entropy PSK is a hard
/// error; otherwise (client mode) it is a warning. Strictness is keyed on the mode
/// alone, never on the build profile, so the verdict is reproducible. The minimum
/// length (>= 32 bytes) is already enforced by [`decode_psk`] before this runs —
/// this only gates entropy.
fn check_psk_strength(psk: &[u8], strict: bool) -> Result<(), ConfigError> {
    if !psk_looks_low_entropy(psk) {
        return Ok(());
    }
    if strict {
        return Err(ConfigError::LowEntropyPsk);
    }
    tracing::warn!(
        "crypto.psk appears to have low entropy; use a CSPRNG-generated 32-byte key \
         (e.g. `plx init` / `openssl rand -base64 32`). This is a hard error on a \
         server."
    );
    Ok(())
}

pub fn decode_key32(field: &'static str, value: &str) -> Result<[u8; 32], ConfigError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|source| ConfigError::InvalidBase64 { field, source })?;
    decoded
        .try_into()
        .map_err(|_| ConfigError::InvalidKeyLen { field })
}

pub fn decode_key32_secret(
    field: &'static str,
    value: &str,
) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let decoded = Zeroizing::new(
        STANDARD
            .decode(value)
            .map_err(|source| invalid_base64_secret(field, &source))?,
    );
    if decoded.len() != 32 {
        return Err(ConfigError::InvalidKeyLen { field });
    }
    // Build directly into the `Zeroizing` so there is no separate un-scrubbed
    // `[u8; 32]` stack copy of the (X25519 static private) key left behind by a
    // `Zeroizing::new(out)` move of a `Copy` array.
    let mut out = Zeroizing::new([0_u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn decode_base64_bytes(field: &'static str, value: &str) -> Result<Vec<u8>, ConfigError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| ConfigError::InvalidBytes { field })?;
    if decoded.is_empty() {
        return Err(ConfigError::InvalidBytes { field });
    }
    Ok(decoded)
}

pub fn decode_base64_secret(
    field: &'static str,
    value: &str,
) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| ConfigError::InvalidBytes { field })?;
    if decoded.is_empty() {
        return Err(ConfigError::InvalidBytes { field });
    }
    Ok(Zeroizing::new(decoded))
}

pub fn decode_base64_bytes_exact(
    field: &'static str,
    value: &str,
    expected: usize,
) -> Result<Vec<u8>, ConfigError> {
    let decoded = decode_base64_bytes(field, value)?;
    if decoded.len() != expected {
        return Err(ConfigError::InvalidBytesLen {
            field,
            expected,
            actual: decoded.len(),
        });
    }
    Ok(decoded)
}

pub fn decode_base64_secret_exact(
    field: &'static str,
    value: &str,
    expected: usize,
) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    let decoded = decode_base64_secret(field, value)?;
    if decoded.len() != expected {
        return Err(ConfigError::InvalidBytesLen {
            field,
            expected,
            actual: decoded.len(),
        });
    }
    Ok(decoded)
}

pub(crate) fn require_host_port(field: &'static str, value: &str) -> Result<(), ConfigError> {
    let Some((host, port)) = value.rsplit_once(':') else {
        return Err(ConfigError::InvalidSocket {
            field,
            value: value.to_owned(),
        });
    };
    if host.trim().is_empty() || !matches!(port.parse::<u16>(), Ok(port) if port != 0) {
        return Err(ConfigError::InvalidSocket {
            field,
            value: value.to_owned(),
        });
    }
    let bracketed = host.starts_with('[') || host.ends_with(']');
    if bracketed && !(host.starts_with('[') && host.ends_with(']') && host.len() > 2) {
        return Err(ConfigError::InvalidSocket {
            field,
            value: value.to_owned(),
        });
    }
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        return Err(ConfigError::InvalidSocket {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

/// Classifies an `host:port` outbound literal as internal/special, returning the
/// offending IP, or `None` when the host is not an IP literal (a hostname, left to
/// runtime resolution) or is a normal public address. Split out from the warning so
/// the classification is unit-testable. Covers loopback, private, link-local (which
/// includes the cloud metadata endpoint 169.254.169.254), and unspecified.
fn is_internal_ipv4_literal(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip == std::net::Ipv4Addr::new(168, 63, 129, 16) // Azure WireServer
        || (octets[0] == 100 && (64..=127).contains(&octets[1])) // CGNAT RFC 6598
}

fn outbound_literal_internal_ip(value: &str) -> Option<std::net::IpAddr> {
    let (host, _port) = value.rsplit_once(':')?;
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    let ip = host.parse::<std::net::IpAddr>().ok()?;
    let internal = match ip {
        std::net::IpAddr::V4(ip) => is_internal_ipv4_literal(ip),
        std::net::IpAddr::V6(ip) => {
            ip.to_ipv4().is_some_and(is_internal_ipv4_literal)
                || ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xffc0) == 0xfe80 // unicast link-local
                || (ip.segments()[0] & 0xfe00) == 0xfc00 // unique-local
        }
    };
    internal.then_some(ip)
}

/// Warn (never fail) when an operator-configured outbound target is an internal IP
/// literal (C-1). Unlike a client-selected forward target (screened and hard-denied
/// at runtime by `is_denied_outbound_ip`), `fallback_addr` / `data_target` are
/// operator-chosen and a client can never influence them, so this is not a remotely
/// reachable SSRF — it is a consistency / footgun guard. It stays a WARNING, not a
/// hard error, because a private/LAN value can be a deliberate, valid deployment (a
/// co-located camouflage origin or an internal `data_target`); failing the load
/// would break those. Hostnames are left to runtime resolution (resolving them here
/// would need blocking DNS in config validation and break an offline `plx check`).
fn warn_if_outbound_literal_is_internal(field: &str, value: &str) {
    if let Some(ip) = outbound_literal_internal_ip(value) {
        tracing::warn!(
            %field,
            %ip,
            "configured outbound target is an internal/special IP literal (loopback, \
             private, link-local incl. the cloud metadata endpoint, or unspecified); \
             ensure this is intentional — for the camouflage origin this should \
             normally be a public address"
        );
    }
}

fn require_non_empty(field: &'static str, value: &str) -> Result<(), ConfigError> {
    if value.trim().is_empty() {
        Err(ConfigError::InvalidSocket {
            field,
            value: value.to_owned(),
        })
    } else {
        Ok(())
    }
}

const fn default_true() -> bool {
    true
}

const fn default_max_padding() -> u16 {
    0
}

const fn default_max_delay_ms() -> u16 {
    0
}

const fn default_cover_min_interval_ms() -> u16 {
    0
}

const fn default_cover_max_interval_ms() -> u16 {
    0
}

const fn default_max_concurrent_streams() -> u8 {
    16
}

const fn default_udp_probe_timeout_ms() -> u16 {
    // Floor for the UDP-probe budget. The effective budget is RTT-aware
    // (`udp_probe_budget` = max(this, 6 × observed control-plane RTT), PAR-11), so on
    // a fast path it stays near this value and on a high-RTT path it grows with the
    // path. The floor is set above a single transcontinental RTT (~300ms) with margin,
    // so even before the RTT sample is applied the probe is not starved mid-handshake.
    1000
}

fn default_replay_cache_path() -> PathBuf {
    PathBuf::from(DEFAULT_REPLAY_CACHE_PATH)
}

const fn default_replay_cache_capacity() -> usize {
    DEFAULT_REPLAY_CACHE_CAPACITY
}

const fn default_max_concurrent_per_source() -> u32 {
    // Shared v4/v6 starting point on purpose: 256 is generous enough not to
    // throttle real shared/CGNAT sources while still bounding single-source
    // monopolization (the global limit is the real backstop). Operators behind
    // heavy carrier-NAT or running /64-per-VM fleets can raise the v6 cap.
    256
}

const fn default_source_ipv6_prefix_len() -> u8 {
    64
}

const fn default_first_record_wait_floor_ms() -> u64 {
    8_000
}

const fn default_first_record_wait_jitter_ms() -> u64 {
    7_000
}

const fn default_fallback_idle_floor_ms() -> u64 {
    600_000
}

const fn default_fallback_idle_jitter_ms() -> u64 {
    60_000
}

/// Fuzz-only seam into the embedding profile parser. The function itself stays
/// `pub(crate)` in production; exposing it here under `--cfg fuzzing` adds no
/// production API surface while letting the fuzz workspace reach the same code
/// path Apple embedders use.
#[cfg(fuzzing)]
pub mod fuzz {
    use super::{Config, ConfigError};

    pub fn validate_embedded_client_toml(raw: &str) -> Result<(), ConfigError> {
        Config::from_embedded_client_toml(raw, None).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::mldsa;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    /// A 32-byte, high-entropy (32 distinct bytes) PSK for configs that must
    /// validate: server mode now hard-rejects a low-entropy PSK in every build
    /// profile, so the all-zero `KEY` cannot be reused for the `psk` field there.
    const STRONG_PSK: &str = "MDEyMzQ1Njc4OWFiY2RlZmdoaWprbG1ub3BxcnN0dXY=";

    #[test]
    fn validates_client_config() {
        let server_identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{server_identity_public_key}"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert_eq!(cfg.client.as_ref().unwrap().data_aead, DataAeadPolicy::Auto);
        cfg.validate().unwrap();
    }

    #[test]
    fn tcp_data_aead_config_uses_explicit_names_and_rejects_absolute_aes() {
        for policy in [
            DataAeadPolicy::Auto,
            DataAeadPolicy::Aes256Gcm,
            DataAeadPolicy::ChaCha20Poly1305,
        ] {
            let raw = format!(
                r#"mode = "client"
[crypto]
psk = "{STRONG_PSK}"
[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{}"
data_aead = "{}"
"#,
                STANDARD.encode(vec![0_u8; identity::public_key_bytes_for(PqMode::Legacy)]),
                policy.as_str(),
            );
            let config = toml::from_str::<Config>(&raw).unwrap();
            assert_eq!(config.client.as_ref().unwrap().data_aead, policy);
            config.validate().unwrap();
            assert!(toml::from_str::<Config>(&raw.replace(policy.as_str(), "unknown")).is_err());
        }

        let server_raw = format!(
            r#"mode = "server"
[crypto]
psk = "{STRONG_PSK}"
absolute_key = {{ file = "absolute.toml#absolute_key" }}
[server]
listen = "127.0.0.1:443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
pq_mode = "absolute"
data_aead = "aes-256-gcm"
"#,
            STANDARD.encode(vec![0_u8; identity::secret_key_bytes_for(PqMode::High)]),
        );
        let config = toml::from_str::<Config>(&server_raw).unwrap();
        assert!(matches!(
            config.validate_structure(),
            Err(ConfigError::AbsoluteDataAead)
        ));
    }

    #[test]
    fn validates_client_and_server_configs() {
        let identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let client_raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity_public_key}"
"#
        );
        let server_raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        for (section, raw) in [("client", client_raw), ("server", server_raw)] {
            toml::from_str::<Config>(&raw).unwrap().validate().unwrap();
            let header = format!("[{section}]");
            for policy in [
                DataAeadPolicy::Auto,
                DataAeadPolicy::Aes256Gcm,
                DataAeadPolicy::ChaCha20Poly1305,
            ] {
                let with_policy = raw.replace(
                    &header,
                    &format!("{header}\ndata_aead = \"{}\"", policy.as_str()),
                );
                let mut config = toml::from_str::<Config>(&with_policy).unwrap();
                config.validate().unwrap();
                config.udp.enabled = true;
                if policy == DataAeadPolicy::Aes256Gcm {
                    assert!(matches!(
                        config.validate_structure(),
                        Err(ConfigError::AesDataAeadWithQuic)
                    ));
                } else {
                    config.validate().unwrap();
                }
            }
        }
    }

    #[test]
    fn secret_sources_views_stay_in_sync() {
        // `secret_sources` and `secret_sources_mut` are two hand-maintained lists
        // (Rust can't yield shared + `&mut` views from one fn). Guard against one
        // drifting from the other when a future secret field is added.
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let server_raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{KEY}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        let mut cfg = toml::from_str::<Config>(&server_raw).unwrap();
        let shared = cfg.secret_sources().len();
        let mutable = cfg.secret_sources_mut().len();
        assert_eq!(shared, mutable);
        assert_eq!(shared, 3, "server config exposes psk + 2 server keys");
    }

    #[test]
    fn traffic_defaults_are_speed_first() {
        let traffic = TrafficConfig::default();

        assert_eq!(traffic.min_padding, 0);
        assert_eq!(traffic.max_padding, 0);
        assert_eq!(traffic.min_delay_ms, 0);
        assert_eq!(traffic.max_delay_ms, 0);
        assert_eq!(traffic.cover_min_interval_ms, 0);
        assert_eq!(traffic.cover_max_interval_ms, 0);
        assert_eq!(traffic.max_concurrent_streams, 16);
        assert_eq!(traffic.tcp_mux_record_profile, TcpMuxRecordProfile::Off);
        assert!(traffic.tls_in_tls_shaping);
        let disabled: TrafficConfig = toml::from_str("tls_in_tls_shaping = false").unwrap();
        assert!(!disabled.tls_in_tls_shaping);
    }

    #[test]
    fn tcp_mux_record_profile_is_typed_and_rejects_incompatible_traffic() {
        let omitted: TrafficConfig = toml::from_str("").unwrap();
        assert_eq!(omitted.tcp_mux_record_profile, TcpMuxRecordProfile::Off);
        let profile: TrafficConfig =
            toml::from_str("tcp_mux_record_profile = 'cloudflare_dynamic'").unwrap();
        assert_eq!(
            profile.tcp_mux_record_profile,
            TcpMuxRecordProfile::CloudflareDynamic
        );
        profile.validate().unwrap();
        assert!(toml::from_str::<TrafficConfig>("tcp_mux_record_profile = 'automatic'").is_err());
        let incompatible = [
            TrafficConfig {
                max_concurrent_streams: 1,
                ..profile
            },
            TrafficConfig {
                min_padding: 1,
                max_padding: 1,
                ..profile
            },
            TrafficConfig {
                max_padding: 32,
                ..profile
            },
            TrafficConfig {
                min_delay_ms: 1,
                max_delay_ms: 1,
                ..profile
            },
            TrafficConfig {
                max_delay_ms: 3,
                ..profile
            },
            TrafficConfig {
                cover_min_interval_ms: 50,
                ..profile
            },
            TrafficConfig {
                cover_max_interval_ms: 50,
                ..profile
            },
        ];
        for traffic in incompatible {
            assert!(matches!(
                traffic.validate(),
                Err(ConfigError::InvalidTcpMuxRecordProfile(_))
            ));
        }
        TrafficConfig {
            min_padding: 7,
            max_padding: 32,
            max_delay_ms: 3,
            ..TrafficConfig::default()
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn tcp_mux_record_profile_requires_server_mode_but_allows_udp_coexistence() {
        let identity_secret_key = STANDARD.encode(vec![0; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"
[crypto]
psk = "{KEY}"
[traffic]
tcp_mux_record_profile = "cloudflare_dynamic"
[udp]
enabled = true
[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        let mut config: Config = toml::from_str(&raw).unwrap();
        config.validate_structure().unwrap();
        config.mode = Mode::Client;
        assert!(matches!(
            config.validate_structure(),
            Err(ConfigError::InvalidTcpMuxRecordProfile(_))
        ));
    }

    #[test]
    fn udp_defaults_are_disabled_and_safe() {
        let udp = UdpConfig::default();
        assert!(!udp.enabled);
        assert_eq!(udp.cc, UdpCongestionControl::Bbr);
        assert_eq!(udp.fec_profile, UdpFecProfile::Adaptive);
        assert_eq!(udp.probe_timeout_ms, 1000);
        assert_eq!(udp.brutal_up_mbps, 0);
        assert_eq!(udp.brutal_down_mbps, 0);
        assert!(!udp.ignore_client_bandwidth);
        assert!(udp.send_buffer_bytes.is_none());
        assert!(udp.recv_buffer_bytes.is_none());
        assert!(!udp.port_hop);
        assert!(udp.masque_front.is_none());
        assert!(!udp.ech);
        udp.validate().unwrap();
    }

    #[test]
    fn config_without_udp_section_defaults_to_disabled() {
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.udp.enabled);
        assert_eq!(cfg.udp, UdpConfig::default());
    }

    #[test]
    fn udp_section_parses_overrides() {
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"

[udp]
enabled = true
cc = "brutal"
brutal_up_mbps = 50
brutal_down_mbps = 200
fec_profile = "rs"
probe_timeout_ms = 250
max_udp_payload_bytes = 4096
port_hop = true
masque_front = "cdn.example.com"
ech = true
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.udp.enabled);
        assert_eq!(cfg.udp.cc, UdpCongestionControl::Brutal);
        assert_eq!(cfg.udp.brutal_up_mbps, 50);
        assert_eq!(cfg.udp.brutal_down_mbps, 200);
        assert_eq!(cfg.udp.fec_profile, UdpFecProfile::Rs);
        assert_eq!(cfg.udp.probe_timeout_ms, 250);
        assert_eq!(cfg.udp.max_udp_payload_bytes, Some(4096));
        assert_eq!(cfg.udp.effective_max_udp_payload(), 4096);
        assert!(cfg.udp.port_hop);
        assert_eq!(cfg.udp.masque_front.as_deref(), Some("cdn.example.com"));
        assert!(cfg.udp.ech);
    }

    #[test]
    fn udp_max_payload_defaults_and_validates() {
        // Unset => the conservative built-in default.
        let d = UdpConfig::default();
        assert_eq!(d.max_udp_payload_bytes, None);
        assert_eq!(
            d.effective_max_udp_payload(),
            DEFAULT_MAX_UDP_PAYLOAD_BYTES as usize
        );

        // At / above the §14.1 floor is accepted.
        let ok = UdpConfig {
            enabled: true,
            max_udp_payload_bytes: Some(MIN_UDP_PAYLOAD_BYTES),
            ..UdpConfig::default()
        };
        ok.validate().unwrap();
        assert_eq!(
            ok.effective_max_udp_payload(),
            MIN_UDP_PAYLOAD_BYTES as usize
        );

        // Below the floor (a cap that could not receive a legal Initial) is rejected.
        let too_small = UdpConfig {
            enabled: true,
            max_udp_payload_bytes: Some(MIN_UDP_PAYLOAD_BYTES - 1),
            ..UdpConfig::default()
        };
        assert!(matches!(
            too_small.validate().unwrap_err(),
            ConfigError::UdpMaxPayloadTooSmall
        ));

        // At the ceiling is accepted; above it (an operator typo that would size a
        // multi-GB recv buffer) is rejected.
        let at_max = UdpConfig {
            enabled: true,
            max_udp_payload_bytes: Some(MAX_UDP_PAYLOAD_BYTES),
            ..UdpConfig::default()
        };
        at_max.validate().unwrap();
        let too_large = UdpConfig {
            enabled: true,
            max_udp_payload_bytes: Some(MAX_UDP_PAYLOAD_BYTES + 1),
            ..UdpConfig::default()
        };
        assert!(matches!(
            too_large.validate().unwrap_err(),
            ConfigError::UdpMaxPayloadTooLarge
        ));
    }

    #[test]
    fn rejects_zero_udp_probe_timeout() {
        let udp = UdpConfig {
            enabled: true,
            probe_timeout_ms: 0,
            ..UdpConfig::default()
        };
        assert!(matches!(
            udp.validate().unwrap_err(),
            ConfigError::InvalidUdpProbeTimeout
        ));
    }

    #[test]
    fn rejects_brutal_without_declared_bandwidth() {
        let udp = UdpConfig {
            enabled: true,
            cc: UdpCongestionControl::Brutal,
            ..UdpConfig::default()
        };
        assert!(matches!(
            udp.validate().unwrap_err(),
            ConfigError::UdpBrutalMissingBandwidth
        ));
    }

    #[test]
    fn accepts_brutal_with_declared_bandwidth() {
        let udp = UdpConfig {
            enabled: true,
            cc: UdpCongestionControl::Brutal,
            brutal_up_mbps: 50,
            brutal_down_mbps: 200,
            ..UdpConfig::default()
        };
        udp.validate().unwrap();
    }

    #[test]
    fn accepts_brutal_when_ignoring_client_bandwidth() {
        let udp = UdpConfig {
            enabled: true,
            cc: UdpCongestionControl::Brutal,
            ignore_client_bandwidth: true,
            ..UdpConfig::default()
        };
        udp.validate().unwrap();
    }

    #[test]
    fn rejects_brutal_with_partial_bandwidth() {
        let up_only = UdpConfig {
            enabled: true,
            cc: UdpCongestionControl::Brutal,
            brutal_up_mbps: 50,
            brutal_down_mbps: 0,
            ..UdpConfig::default()
        };
        assert!(matches!(
            up_only.validate().unwrap_err(),
            ConfigError::UdpBrutalMissingBandwidth
        ));
        let down_only = UdpConfig {
            enabled: true,
            cc: UdpCongestionControl::Brutal,
            brutal_up_mbps: 0,
            brutal_down_mbps: 200,
            ..UdpConfig::default()
        };
        assert!(matches!(
            down_only.validate().unwrap_err(),
            ConfigError::UdpBrutalMissingBandwidth
        ));
    }

    #[test]
    fn rejects_empty_masque_front() {
        let udp = UdpConfig {
            enabled: true,
            masque_front: Some("  ".to_owned()),
            ..UdpConfig::default()
        };
        assert!(matches!(
            udp.validate().unwrap_err(),
            ConfigError::InvalidSocket { .. }
        ));
    }

    #[test]
    fn reserved_knobs_in_use_flags_only_non_default_reserved_fields() {
        // Default + the two LIVE knobs flipped => nothing reserved is in use.
        let live = UdpConfig {
            enabled: true,
            probe_timeout_ms: 250,
            ..UdpConfig::default()
        };
        assert!(live.reserved_knobs_in_use().is_empty());

        // A reserved knob set away from default IS flagged.
        let reserved = UdpConfig {
            enabled: true,
            port_hop: true,
            fec_profile: UdpFecProfile::Rs,
            masque_front: Some("cdn.example.com".to_owned()),
            ..UdpConfig::default()
        };
        let flagged = reserved.reserved_knobs_in_use();
        assert!(flagged.contains(&"port_hop"));
        assert!(flagged.contains(&"fec_profile"));
        assert!(flagged.contains(&"masque_front"));
        // LIVE knobs never appear.
        assert!(!flagged
            .iter()
            .any(|k| k.contains("probe") || k.contains("enabled")));
    }

    #[test]
    fn udp_partial_section_uses_field_defaults() {
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"

[udp]
enabled = true
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.udp,
            UdpConfig {
                enabled: true,
                ..UdpConfig::default()
            }
        );
    }

    #[test]
    fn udp_enum_wire_spellings_round_trip() {
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"

[udp]
cc = "bbr"
fec_profile = "off"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.udp.cc, UdpCongestionControl::Bbr);
        assert_eq!(cfg.udp.fec_profile, UdpFecProfile::Off);
    }

    #[test]
    fn server_mode_accepts_udp_section() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]

[udp]
enabled = true
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.udp.enabled);
    }

    #[test]
    fn rejects_non_loopback_client_listener() {
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "0.0.0.0:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{KEY}"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();

        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::UnsafeClientListen(_)
        ));
    }

    #[test]
    fn rejects_weak_psk() {
        let err = decode_psk("AA==").unwrap_err();
        assert!(matches!(err, ConfigError::WeakPsk));
    }

    #[test]
    fn low_entropy_psk_hard_fails_in_strict_mode() {
        // A 32-byte all-same-byte PSK passes the length floor but is low entropy.
        let weak = [0x41_u8; 32];
        assert!(psk_looks_low_entropy(&weak));
        assert!(matches!(
            check_psk_strength(&weak, true),
            Err(ConfigError::LowEntropyPsk)
        ));
    }

    #[test]
    fn low_entropy_psk_only_warns_in_non_strict_mode() {
        let weak = [0x41_u8; 32];
        assert!(check_psk_strength(&weak, false).is_ok());
    }

    #[test]
    fn strong_psk_passes_strict_mode() {
        // 32 distinct bytes, no periodicity, no constant stride => not flagged.
        // NOTE: the previous fixture here was `0123456789abcdef` repeated twice,
        // which clears the cardinality bar but is a tiled 16-byte block — exactly
        // the predictable-yet-diverse shape the periodicity check now rejects.
        let strong = b"0123456789abcdefzyxwvutsrqponmlk";
        assert!(!psk_looks_low_entropy(strong));
        assert!(check_psk_strength(strong, true).is_ok());
    }

    #[test]
    fn incrementing_ramp_psk_is_low_entropy() {
        // 32 distinct bytes, so the cardinality check alone passes it, yet the key
        // is fully predictable. The arithmetic-progression check is what rejects it.
        let ramp: Vec<u8> = (0_u8..32).collect();
        assert_eq!(distinct_byte_count(&ramp), 32);
        assert!(psk_looks_low_entropy(&ramp));
        assert!(matches!(
            check_psk_strength(&ramp, true),
            Err(ConfigError::LowEntropyPsk)
        ));
    }

    #[test]
    fn descending_ramp_psk_is_low_entropy() {
        // Same shape, negative stride — the wrapping subtraction must catch it too.
        let ramp: Vec<u8> = (0_u8..32).rev().collect();
        assert!(psk_looks_low_entropy(&ramp));
    }

    #[test]
    fn repeated_block_psk_is_low_entropy() {
        // A tiled 16-byte block: 16 distinct bytes clears the cardinality bar, but
        // it carries only 16 bytes of material.
        let block = b"0123456789abcdef";
        let mut tiled = Vec::with_capacity(32);
        tiled.extend_from_slice(block);
        tiled.extend_from_slice(block);
        assert_eq!(distinct_byte_count(&tiled), 16);
        assert!(psk_looks_low_entropy(&tiled));
        assert!(matches!(
            check_psk_strength(&tiled, true),
            Err(ConfigError::LowEntropyPsk)
        ));

        // Shorter period, and a period that does not divide the length evenly
        // (truncated final block) must both be caught.
        let mut tiled4 = Vec::new();
        for _ in 0..8 {
            tiled4.extend_from_slice(b"\x01\x7f\xa3\xdd");
        }
        assert!(psk_looks_low_entropy(&tiled4));
        let mut ragged = Vec::new();
        while ragged.len() < 34 {
            ragged.extend_from_slice(b"0123456789abcdefz");
        }
        ragged.truncate(34);
        assert!(psk_looks_low_entropy(&ragged));
    }

    #[test]
    fn csprng_psks_are_not_flagged_as_low_entropy() {
        // The false-positive guard: a heuristic that rejects good keys would lock
        // operators out of CSPRNG material, which is worse than the weak keys it
        // gates. Every reject above is unreachable by chance at 32 bytes
        // (periodicity <= 256^-16, progression <= 256^-30, cardinality by
        // coupon-collector), so a large sample must come back completely clean.
        use rand::RngCore;
        let mut rng = rand::rngs::OsRng;
        let mut key = [0_u8; 32];
        for _ in 0..10_000 {
            rng.fill_bytes(&mut key);
            assert!(
                !psk_looks_low_entropy(&key),
                "false positive on CSPRNG key: {key:02x?}"
            );
        }
    }

    /// Test-only helper mirroring the cardinality half of `psk_looks_low_entropy`,
    /// so the tests above can assert that a fixture clears the distinct-byte bar
    /// and is therefore rejected by one of the newer structural checks.
    fn distinct_byte_count(bytes: &[u8]) -> usize {
        let mut seen = [false; 256];
        let mut distinct = 0_usize;
        for &b in bytes {
            if !seen[b as usize] {
                seen[b as usize] = true;
                distinct += 1;
            }
        }
        distinct
    }

    #[test]
    fn server_validate_hard_fails_low_entropy_psk() {
        // The strict weak-PSK reject path is reached through the public validate()
        // entry point (not just the helper) and is uniform across build profiles,
        // so it runs and passes under the default `cargo test`. `KEY` is a 32-byte
        // but all-zero (low-entropy) PSK that clears the length floor.
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{KEY}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::LowEntropyPsk
        ));
    }

    #[test]
    fn client_validate_accepts_low_entropy_psk_with_warning() {
        // Client mode only warns on a low-entropy PSK, so validate() still
        // succeeds with the same all-zero `KEY`.
        let server_identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{KEY}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{server_identity_public_key}"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn rejects_bad_padding_range() {
        let traffic = TrafficConfig {
            min_padding: 10,
            max_padding: 1,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            traffic.validate().unwrap_err(),
            ConfigError::InvalidPaddingRange
        ));
    }

    #[test]
    fn rejects_padding_that_leaves_no_payload_room() {
        let traffic = TrafficConfig {
            max_padding: u16::MAX,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            traffic.validate().unwrap_err(),
            ConfigError::ExcessivePadding
        ));
    }

    #[test]
    fn rejects_padding_below_min_usable_plaintext_floor() {
        use crate::protocol::data::{max_plaintext_len, MIN_USABLE_PLAINTEXT_LEN};
        // The first max_padding that pushes usable plaintext under the floor: a
        // config there would let a single relay read explode into tens of
        // thousands of records and reserve ~1 GiB, so it must be rejected even
        // though it leaves a few non-zero plaintext bytes.
        let below = (0..=u16::MAX)
            .find(|&p| max_plaintext_len(p) < MIN_USABLE_PLAINTEXT_LEN)
            .expect("some padding drops plaintext below the floor");
        assert!(below > 0);
        let bad = TrafficConfig {
            max_padding: below,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            bad.validate().unwrap_err(),
            ConfigError::ExcessivePadding
        ));
        // One less padding stays at/above the floor and validates.
        assert!(max_plaintext_len(below - 1) >= MIN_USABLE_PLAINTEXT_LEN);
        let ok = TrafficConfig {
            max_padding: below - 1,
            ..TrafficConfig::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn accepts_multiplexing_stream_count() {
        let traffic = TrafficConfig {
            max_concurrent_streams: 2,
            ..TrafficConfig::default()
        };
        traffic.validate().unwrap();
    }

    #[test]
    fn rejects_zero_multiplexing_stream_count() {
        let traffic = TrafficConfig {
            max_concurrent_streams: 0,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            traffic.validate().unwrap_err(),
            ConfigError::InvalidMaxConcurrentStreams
        ));
    }

    #[test]
    fn rejects_bad_cover_interval_range() {
        let traffic = TrafficConfig {
            cover_min_interval_ms: 100,
            cover_max_interval_ms: 10,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            traffic.validate().unwrap_err(),
            ConfigError::InvalidCoverIntervalRange
        ));
    }

    #[test]
    fn rejects_cover_traffic_with_degenerate_padding() {
        // Cover traffic enabled but padding is degenerate (max == min == 0):
        // every cover record would be an identical-length beacon. Validation must
        // reject this combination.
        let traffic = TrafficConfig {
            cover_min_interval_ms: 50,
            cover_max_interval_ms: 200,
            min_padding: 0,
            max_padding: 0,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            traffic.validate().unwrap_err(),
            ConfigError::CoverRequiresVariablePadding
        ));

        // The same cover config with a non-degenerate padding range is accepted.
        let ok = TrafficConfig {
            cover_min_interval_ms: 50,
            cover_max_interval_ms: 200,
            min_padding: 0,
            max_padding: 256,
            ..TrafficConfig::default()
        };
        ok.validate().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn server_config_load_enforces_secret_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        fs::write(&path, raw).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::InsecureConfigPermissions { .. })
        ));

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        Config::load(&path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn client_config_load_enforces_secret_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let server_identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{server_identity_public_key}"
"#
        );
        fs::write(&path, raw).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::InsecureConfigPermissions { .. })
        ));

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        Config::load(&path).unwrap();
    }

    #[test]
    fn server_replay_cache_default_uses_writable_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.toml");
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        fs::write(&path, raw).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let cfg = Config::load(&path).unwrap();
        let server = cfg.server.unwrap();

        assert_eq!(
            server.replay_cache_path,
            PathBuf::from(DEFAULT_REPLAY_CACHE_PATH)
        );
    }

    #[test]
    fn rejects_malformed_host_port() {
        let err = require_host_port("client.server_addr", "example.com:").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidSocket { .. }));

        let err = require_host_port("client.server_addr", ":443").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidSocket { .. }));

        let err = require_host_port("client.server_addr", "::1:443").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidSocket { .. }));

        let err = require_host_port("client.server_addr", "example.com:0").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidSocket { .. }));

        require_host_port("client.server_addr", "[::1]:443").unwrap();
        require_host_port("client.server_addr", "example.com:443").unwrap();
    }

    #[test]
    fn rejects_wrong_identity_key_length_during_validation() {
        let err = decode_base64_bytes_exact(
            "client.server_identity_public_key",
            KEY,
            mldsa::public_key_bytes(),
        )
        .unwrap_err();
        match err {
            ConfigError::InvalidBytesLen {
                field,
                expected,
                actual,
            } => {
                assert_eq!(field, "client.server_identity_public_key");
                assert_eq!(expected, mldsa::public_key_bytes());
                assert_eq!(actual, 32);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn mode_display_is_serde_consistent() {
        assert_eq!(Mode::Client.to_string(), "client");
        assert_eq!(Mode::Server.to_string(), "server");
    }

    #[test]
    fn decode_key32_rejects_invalid_base64_and_wrong_length() {
        let err = decode_key32("client.server_public_key", "***not-base64***").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidBase64 {
                field: "client.server_public_key",
                ..
            }
        ));

        // Two valid base64 bytes -> length mismatch.
        let err = decode_key32("client.server_public_key", "AAA=").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidKeyLen {
                field: "client.server_public_key"
            }
        ));
    }

    #[test]
    fn decode_key32_secret_rejects_invalid_base64_and_wrong_length() {
        let err = decode_key32_secret("server.private_key", "***not-base64***").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidBase64Secret {
                field: "server.private_key",
                ..
            }
        ));
        let err = decode_key32_secret("server.private_key", "AAA=").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidKeyLen {
                field: "server.private_key"
            }
        ));

        let key = decode_key32_secret("server.private_key", KEY).unwrap();
        assert_eq!(key.len(), 32);
    }

    #[test]
    fn secret_field_base64_errors_are_value_free() {
        // `base64::DecodeError`'s Display/Debug echo the offending input byte
        // ("Invalid symbol 33, offset 4."); for a SECRET field the error must be
        // position-only so no fragment of the secret reaches stderr/logs.
        let bad_secret = "AAAA!AAAAsecretsecretsecretsecret";
        for err in [
            decode_psk(bad_secret).unwrap_err(),
            decode_key32_secret("server.private_key", bad_secret).unwrap_err(),
        ] {
            assert!(matches!(err, ConfigError::InvalidBase64Secret { .. }));
            let rendered = err.to_string();
            let debugged = format!("{err:?}");
            for text in [&rendered, &debugged] {
                assert!(
                    !text.contains('!') && !text.contains("33"),
                    "secret base64 error must not echo the offending byte"
                );
                assert!(
                    !text.contains("secret") && !text.contains("AAAA"),
                    "secret base64 error must not echo the input"
                );
            }
            // Position info is retained so the operator can still find the typo.
            assert!(rendered.contains("offset 4"), "missing error position");
        }
    }

    #[test]
    fn decode_base64_bytes_rejects_invalid_base64_and_empty_value() {
        let err = decode_base64_bytes("crypto.psk", "***").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidBytes {
                field: "crypto.psk"
            }
        ));
        let err = decode_base64_bytes("crypto.psk", "").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidBytes {
                field: "crypto.psk"
            }
        ));
    }

    #[test]
    fn decode_base64_secret_rejects_invalid_base64_and_empty_value() {
        let err = decode_base64_secret("server.identity_secret_key", "***").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidBytes {
                field: "server.identity_secret_key"
            }
        ));
        let err = decode_base64_secret("server.identity_secret_key", "").unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidBytes {
                field: "server.identity_secret_key"
            }
        ));
    }

    #[test]
    fn require_non_empty_rejects_whitespace_only() {
        assert!(matches!(
            require_non_empty("client.sni", "   ").unwrap_err(),
            ConfigError::InvalidSocket { .. }
        ));
        assert!(require_non_empty("client.sni", "example.com").is_ok());
    }

    #[test]
    fn outbound_literal_internal_ip_flags_internal_literals_only() {
        // Internal / special literals are flagged (incl. the cloud metadata endpoint).
        for v in [
            "127.0.0.1:443",
            "10.0.0.5:443",
            "192.168.1.1:8443",
            "169.254.169.254:80", // cloud metadata
            "0.0.0.0:443",
            "[::1]:443",
            "[fe80::1]:443",
            "[fc00::1]:443",
        ] {
            assert!(
                outbound_literal_internal_ip(v).is_some(),
                "{v} must be flagged as internal",
            );
        }
        // Public literals and hostnames are not flagged (hostnames -> runtime).
        for v in [
            "1.1.1.1:443",
            "93.184.216.34:443",
            "[2606:4700:4700::1111]:443",
            "cloudflare.com:443",
            "example.com:8443",
        ] {
            assert!(
                outbound_literal_internal_ip(v).is_none(),
                "{v} must NOT be flagged",
            );
        }
    }

    fn server_config_with_targets(fallback_addr: &str, data_target: Option<&str>) -> Config {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let data_target_line = data_target
            .map(|t| format!("data_target = \"{t}\"\n"))
            .unwrap_or_else(|| "allowed_targets = [\"*:443\"]\n".to_owned());
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "{fallback_addr}"
{data_target_line}private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
"#
        );
        toml::from_str::<Config>(&raw).unwrap()
    }

    #[test]
    fn internal_outbound_targets_flags_internal_fallback_and_data_target() {
        let cfg = server_config_with_targets("127.0.0.1:443", Some("10.1.2.3:9000"));
        let findings = cfg.internal_outbound_targets();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].0, "server.fallback_addr");
        assert_eq!(findings[1].0, "server.data_target");
    }

    #[test]
    fn internal_outbound_targets_empty_for_public_targets() {
        let cfg = server_config_with_targets("cloudflare.com:443", Some("1.1.1.1:443"));
        assert!(cfg.internal_outbound_targets().is_empty());
    }

    #[test]
    fn internal_outbound_targets_flags_only_the_internal_one() {
        // A public fallback but an internal data_target: only the latter is flagged.
        let cfg = server_config_with_targets("example.com:443", Some("192.168.0.10:8080"));
        let findings = cfg.internal_outbound_targets();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].0, "server.data_target");
    }

    #[test]
    fn internal_outbound_targets_empty_for_client_config() {
        let server_identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let cfg = toml::from_str::<Config>(&format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{server_identity_public_key}"
"#
        ))
        .unwrap();
        assert!(cfg.internal_outbound_targets().is_empty());
    }

    #[test]
    fn rejects_bad_delay_range() {
        let traffic = TrafficConfig {
            min_delay_ms: 50,
            max_delay_ms: 1,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            traffic.validate().unwrap_err(),
            ConfigError::InvalidDelayRange
        ));
    }

    #[test]
    fn server_replay_cache_path_is_resolved_relative_to_config() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("conf");
        fs::create_dir(&nested).unwrap();
        let path = nested.join("server.toml");
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
replay_cache_path = "state/replay.cache"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        fs::write(&path, raw).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let cfg = Config::load(&path).unwrap();
        let server = cfg.server.unwrap();
        assert_eq!(server.replay_cache_path, nested.join("state/replay.cache"));
    }

    #[test]
    fn probe_dir_writable_reports_writable_for_existing_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            probe_dir_writable(dir.path()),
            ReplayCacheWritability::Writable
        );
        // The probe leaves no artifact behind.
        let leftovers: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert!(leftovers.is_empty(), "probe file must be removed");
    }

    #[test]
    fn probe_dir_writable_reports_creatable_for_missing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does/not/exist/yet");
        match probe_dir_writable(&missing) {
            ReplayCacheWritability::ParentMissingCreatable { missing: m } => {
                assert_eq!(m, missing);
            }
            other => panic!("expected ParentMissingCreatable, got {other:?}"),
        }
    }

    #[test]
    fn client_accept_language_defaults_to_none_and_accepts_a_plausible_value() {
        let server_identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let base = format!(
            r#"
mode = "client"
[crypto]
psk = "{}"
[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
server_identity_public_key = "{server_identity_public_key}"
"#,
            STANDARD.encode([0x5a_u8; 32])
        );
        // Unset -> None (defaults to the en-US constant at use sites).
        let cfg = toml::from_str::<Config>(&base).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.client.unwrap().accept_language, None);

        // A plausible regional value is accepted.
        let with_lang = base.replace(
            "sni = \"example.com\"",
            "sni = \"example.com\"\naccept_language = \"zh-CN,zh;q=0.9\"",
        );
        let cfg = toml::from_str::<Config>(&with_lang).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.client.unwrap().accept_language.as_deref(),
            Some("zh-CN,zh;q=0.9")
        );
    }

    #[test]
    fn client_accept_language_rejects_control_chars_and_empty() {
        let server_identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let base = format!(
            r#"
mode = "client"
[crypto]
psk = "{}"
[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
server_identity_public_key = "{server_identity_public_key}"
"#,
            STANDARD.encode([0x5a_u8; 32])
        );
        // Set the field directly (a control char / non-ASCII value cannot be
        // written as a TOML basic-string escape) and assert validate() rejects it.
        for bad in [
            "",
            "   ",
            "en-US\r\nX-Injected: 1",
            "en\u{0000}US",
            "\u{d55c}\u{ae00}",
        ] {
            let mut cfg = toml::from_str::<Config>(&base).unwrap();
            cfg.client.as_mut().unwrap().accept_language = Some(bad.to_string());
            assert!(
                matches!(cfg.validate(), Err(ConfigError::InvalidAcceptLanguage)),
                "accept_language {bad:?} must be rejected"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn probe_dir_writable_reports_not_writable_for_readonly_dir() {
        use std::os::unix::fs::PermissionsExt;
        // A directory with no write permission for the owner cannot accept the
        // probe file. Skip when running as root, which bypasses DAC checks.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ro = dir.path().join("readonly");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();

        match probe_dir_writable(&ro) {
            ReplayCacheWritability::NotWritable {
                dir: d,
                intended_parent,
            } => {
                assert_eq!(d, ro);
                // The dir exists but is read-only, so the intended parent IS it.
                assert_eq!(intended_parent, ro);
            }
            other => panic!("expected NotWritable, got {other:?}"),
        }

        // Restore write perms so the tempdir cleans up.
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn probe_dir_writable_reports_not_writable_when_a_component_is_a_file() {
        // A path component that already exists as a regular file (not a
        // directory) makes `create_dir_all` fail at startup, so the preflight
        // must report NotWritable rather than "creatable" — otherwise `plx check`
        // greenlights a config the server cannot start on.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("iam-a-file");
        fs::write(&file, b"not a directory").unwrap();
        // Intended replay-cache parent sits *under* the file component.
        let intended = file.join("state");
        match probe_dir_writable(&intended) {
            ReplayCacheWritability::NotWritable {
                dir: d,
                intended_parent,
            } => {
                assert_eq!(d, file);
                assert_eq!(intended_parent, intended);
            }
            other => panic!("expected NotWritable for a non-directory component, got {other:?}"),
        }
    }

    #[test]
    #[cfg(unix)]
    fn probe_dir_writable_walks_to_nearest_existing_ancestor_for_readonly() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ro = dir.path().join("readonly");
        fs::create_dir(&ro).unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();

        // A missing subdirectory under a read-only ancestor: the nearest existing
        // dir (`ro`) is not writable, so create_dir_all would fail at startup.
        let under_ro = ro.join("state/replay.cache");
        let intended = under_ro.parent().unwrap().to_path_buf();
        match probe_dir_writable(&intended) {
            ReplayCacheWritability::NotWritable {
                dir: d,
                intended_parent,
            } => {
                // Denied on the nearest existing ancestor (`ro`)...
                assert_eq!(d, ro);
                // ...but the remediation names the directory the server needs.
                assert_eq!(intended_parent, intended);
            }
            other => panic!("expected NotWritable for nearest ancestor, got {other:?}"),
        }

        fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn replay_cache_writability_is_not_server_for_client_config() {
        let server_identity_public_key = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let cfg = toml::from_str::<Config>(&format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{server_identity_public_key}"
"#
        ))
        .unwrap();
        assert_eq!(
            cfg.replay_cache_writability(),
            ReplayCacheWritability::NotServer
        );
    }

    #[test]
    fn replay_cache_writability_reports_writable_for_resolved_server_path() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("conf");
        fs::create_dir(&nested).unwrap();
        let path = nested.join("server.toml");
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        // A relative replay_cache_path resolves under the (writable) config dir.
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
replay_cache_path = "replay.cache"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        fs::write(&path, raw).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let cfg = Config::load(&path).unwrap();
        assert_eq!(
            cfg.replay_cache_writability(),
            ReplayCacheWritability::Writable
        );
    }

    #[test]
    fn server_validate_rejects_empty_authorized_sni_entry() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["  "]
allowed_targets = ["*:443"]
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::InvalidSocket { .. }
        ));
    }

    #[test]
    fn server_replay_cache_capacity_defaults_when_omitted() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.server.unwrap().replay_cache_capacity,
            DEFAULT_REPLAY_CACHE_CAPACITY
        );
    }

    #[test]
    fn server_timeout_fields_default_when_omitted() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        let server = cfg.server.unwrap();
        assert_eq!(server.first_record_wait_floor_ms, 8_000);
        assert_eq!(server.first_record_wait_jitter_ms, 7_000);
        assert_eq!(server.fallback_idle_floor_ms, 600_000);
        assert_eq!(server.fallback_idle_jitter_ms, 60_000);
        assert!(server.tcp_congestion.is_none());
    }

    #[test]
    fn server_validate_rejects_sub_minimum_timeout_floor() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
first_record_wait_floor_ms = 100
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::InvalidTimeoutFloor
        ));
    }

    #[test]
    fn server_validate_rejects_excessive_first_record_floor() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let make = |floor: u64| {
            format!(
                r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
first_record_wait_floor_ms = {floor}
"#
            )
        };
        // Above the 300_000ms ceiling: rejected.
        let cfg = toml::from_str::<Config>(&make(400_000)).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::InvalidTimeoutCeiling
        ));
        // Exactly at the ceiling: accepted (guards > vs >=).
        let cfg = toml::from_str::<Config>(&make(300_000)).unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn unknown_config_key_is_rejected() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        // A misspelled safety key under [server] must now hard-fail at parse
        // (deny_unknown_fields) instead of being silently dropped to the default.
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
max_pading = 1500
"#
        );
        let err = toml::from_str::<Config>(&raw).unwrap_err();
        assert!(
            err.to_string().contains("max_pading"),
            "error should name the unknown key, got: {err}"
        );

        // Same for the highest-stakes struct: a typo'd padding key under [traffic].
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{KEY}"

[traffic]
max_padd = 1500
"#
        );
        let err = toml::from_str::<Config>(&raw).unwrap_err();
        assert!(
            err.to_string().contains("max_padd"),
            "error should name the unknown traffic key, got: {err}"
        );
    }

    #[test]
    fn udp_validate_skips_reserved_checks_when_disabled() {
        // Every individual rule deliberately violated, but the plane is OFF: the
        // disabled guard short-circuits all checks, matching the documented
        // "byte-identical to TCP-only" contract.
        let disabled = UdpConfig {
            enabled: false,
            cc: UdpCongestionControl::Brutal,
            brutal_up_mbps: 0,
            brutal_down_mbps: 0,
            probe_timeout_ms: 0,
            masque_front: Some("  ".to_owned()),
            ..UdpConfig::default()
        };
        disabled.validate().unwrap();

        // The same struct with the plane ON is rejected by the first check, proving
        // the guard does not mask validation when UDP is live.
        let enabled = UdpConfig {
            enabled: true,
            ..disabled
        };
        assert!(matches!(
            enabled.validate().unwrap_err(),
            ConfigError::InvalidUdpProbeTimeout
        ));
    }

    #[test]
    fn rejects_near_zero_cover_interval() {
        // The exact footgun: cover enabled with a near-zero floor hot-spins the
        // cover loop. Variable padding so it passes the CoverRequiresVariablePadding
        // gate and reaches the interval-floor check.
        let footgun = TrafficConfig {
            cover_min_interval_ms: 0,
            cover_max_interval_ms: 1,
            min_padding: 0,
            max_padding: 64,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            footgun.validate().unwrap_err(),
            ConfigError::CoverIntervalTooSmall { .. }
        ));
        // Just below the 50ms floor is still rejected (pins the boundary).
        let just_under = TrafficConfig {
            cover_min_interval_ms: 49,
            cover_max_interval_ms: 100,
            min_padding: 0,
            max_padding: 64,
            ..TrafficConfig::default()
        };
        assert!(matches!(
            just_under.validate().unwrap_err(),
            ConfigError::CoverIntervalTooSmall { .. }
        ));
        // Smallest accepted enabled config validates.
        let ok = TrafficConfig {
            cover_min_interval_ms: 50,
            cover_max_interval_ms: 200,
            min_padding: 0,
            max_padding: 256,
            ..TrafficConfig::default()
        };
        ok.validate().unwrap();
        // Disabled cover (both 0) is unaffected by the floor.
        let disabled = TrafficConfig {
            cover_min_interval_ms: 0,
            cover_max_interval_ms: 0,
            ..TrafficConfig::default()
        };
        disabled.validate().unwrap();
    }

    #[test]
    fn server_validate_rejects_tiny_idle_backstop() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
fallback_idle_floor_ms = 1000
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::InvalidIdleBackstop
        ));
    }

    #[test]
    fn server_validate_rejects_excessive_timeout_jitter() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
fallback_idle_jitter_ms = 999999999
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::InvalidTimeoutJitter
        ));
    }

    #[test]
    fn server_validate_rejects_bogus_tcp_congestion() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        for bogus in ["\"\"", "\"bbr xtls\"", "\"a;b\""] {
            let raw = format!(
                r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
tcp_congestion = {bogus}
"#
            );
            let cfg = toml::from_str::<Config>(&raw).unwrap();
            assert!(
                matches!(
                    cfg.validate().unwrap_err(),
                    ConfigError::InvalidCongestionControl
                ),
                "expected rejection for tcp_congestion = {bogus}"
            );
        }
    }

    #[test]
    fn server_validate_accepts_plausible_tcp_congestion() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
tcp_congestion = "cubic"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.server.unwrap().tcp_congestion.as_deref(), Some("cubic"));
    }

    #[test]
    fn server_replay_cache_capacity_parses_override() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
replay_cache_capacity = 65536
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.server.unwrap().replay_cache_capacity, 65536);
    }

    #[test]
    fn server_validate_rejects_zero_replay_cache_capacity() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
allowed_targets = ["*:443"]
replay_cache_capacity = 0
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::InvalidReplayCacheCapacity
        ));
    }

    #[test]
    fn server_validate_rejects_bad_data_target() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
data_target = "not-a-host-port"
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::InvalidSocket { .. }
        ));
    }

    #[test]
    fn missing_server_section_in_server_mode_is_rejected() {
        let raw = format!(
            r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::MissingServer
        ));
    }

    #[test]
    fn missing_client_section_in_client_mode_is_rejected() {
        let raw = format!(
            r#"
mode = "client"

[crypto]
psk = "{STRONG_PSK}"
"#
        );
        let cfg = toml::from_str::<Config>(&raw).unwrap();
        assert!(matches!(
            cfg.validate().unwrap_err(),
            ConfigError::MissingClient
        ));
    }

    #[test]
    fn config_load_propagates_toml_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.toml");
        fs::write(&path, "this is = not valid = toml").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(Config::load(&path), Err(ConfigError::Toml { .. })));
    }

    /// M-12: a TOML syntax error on or near a secret line must NOT leak the
    /// offending source line (which carries `crypto.psk` / `server.private_key`
    /// etc.) through the error's Display or Debug — only line/column/kind.
    #[test]
    fn toml_parse_error_never_leaks_secret_value() {
        let secret = "S3CR3T-DO-NOT-LEAK-0123456789abcdef";
        // Two operator-typo classes that historically leaked the secret:
        //  (1) an unterminated string on the psk line (toml_edit's Display renders
        //      the whole source line, secret included);
        //  (2) a secret string transposed onto a NUMERIC field, whose toml
        //      type-mismatch message() echoes the value verbatim
        //      (invalid type: string "<secret>", expected usize).
        // Neither may surface in Display or Debug of the resulting error.
        for body in [
            format!("mode = \"server\"\n[crypto]\npsk = \"{secret}\n"),
            format!("mode = \"server\"\n[server]\nreplay_cache_capacity = \"{secret}\"\n"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("leaky.toml");
            fs::write(&path, &body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let err = Config::load(&path).unwrap_err();
            let rendered = format!("{err}");
            let debugged = format!("{err:?}");
            assert!(
                !rendered.contains(secret) && !debugged.contains(secret),
                "TOML parse error must not contain the secret (Display={rendered:?}, Debug={debugged:?})",
            );
            assert!(matches!(err, ConfigError::Toml { .. }));
        }
    }

    /// `toml_error` slices the raw config at the error's byte span; a multi-byte
    /// UTF-8 char (e.g. a non-ASCII value near the syntax error) must not make the
    /// `raw[..off]` index land on a non-char-boundary and panic. The result should
    /// still be a sanitized `ConfigError::Toml { line, column }`.
    #[test]
    fn toml_error_tolerates_non_char_boundary_span() {
        // The unterminated string puts a multi-byte character in the reported
        // span, exercising the boundary clamp.
        for body in [
            "mode = \"server\"\nsni = \"café\n",
            "mode = \"server\"\nsni = \"\u{d55c}\u{ae00}\n",
        ] {
            let err = toml_error(body, toml::from_str::<Config>(body).unwrap_err());
            assert!(matches!(err, ConfigError::Toml { .. }));
        }
    }

    #[test]
    fn config_load_propagates_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist.toml");
        assert!(matches!(Config::load(&missing), Err(ConfigError::Read(_))));
    }

    #[cfg(unix)]
    fn write_0600(path: &Path, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn config_and_secret_checks_reject_nonregular_sources() {
        use rustix::fs::{mkfifoat, Mode as FileMode, CWD};

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("secret.fifo");
        mkfifoat(CWD, &fifo, FileMode::RUSR | FileMode::WUSR).unwrap();
        assert!(matches!(
            Config::load(&fifo),
            Err(ConfigError::Read(err)) if err.kind() == io::ErrorKind::InvalidData
        ));

        let path = dir.path().join("client.toml");
        let identity = STANDARD.encode(vec![0_u8; identity::public_key_bytes_for(PqMode::Legacy)]);
        let config = |secret| {
            format!(
                r#"mode = "client"
[crypto]
psk = {secret}
[client]
listen = "127.0.0.1:1080"
server_addr = "example.invalid:443"
sni = "example.invalid"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#
            )
        };
        write_0600(&path, &config(r#"{ file = "secret.fifo" }"#));
        assert!(matches!(
            Config::load_for_check(&path),
            Err(ConfigError::InvalidSecretSource { .. })
        ));
        write_0600(&path, &config(r#"{ sealed = "secret.fifo#psk" }"#));
        assert!(matches!(
            Config::load_for_check(&path),
            Err(ConfigError::SecretSeal { .. })
        ));
        write_0600(&path, &config(r#"{ file = "missing.toml" }"#));
        assert!(!Config::load_for_check(&path).unwrap().1);

        write_0600(
            &path,
            r#"mode = "server"
[crypto]
psk = { file = "missing.toml" }
[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.invalid:443"
private_key = { file = "secret.fifo" }
identity_secret_key = "{unused}"
authorized_sni = ["example.invalid"]
"#,
        );
        assert!(matches!(
            Config::load_for_check(&path),
            Err(ConfigError::InvalidSecretSource {
                field: "server.private_key"
            })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn absolute_disk_profile_rejects_an_unmarked_offline_key() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("client.toml");
        let key_path = dir.path().join("absolute.toml");
        // Synthetic fixture values. Real key provisioning supplies TRNG output.
        use sha2::{Digest, Sha256};
        let psk: [u8; 32] = Sha256::digest(b"regular credential fixture").into();
        let key: [u8; 32] = Sha256::digest(b"offline credential fixture").into();
        let identity = STANDARD.encode(vec![0; identity::public_key_bytes_for(PqMode::High)]);
        write_0600(
            &path,
            &format!(
                r#"mode = "client"
[crypto]
psk = "{}"
absolute_key = {{ file = "absolute.toml#absolute_key" }}
[client]
pq_mode = "absolute"
listen = "127.0.0.1:1080"
server_addr = "example.invalid:443"
sni = "example.invalid"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#,
                STANDARD.encode(psk)
            ),
        );
        write_0600(
            &key_path,
            &format!("absolute_key = \"{}\"\n", STANDARD.encode(key)),
        );
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::InvalidAbsoluteKeyPackage)
        ));
        assert!(matches!(
            Config::load_for_check(&path),
            Err(ConfigError::InvalidAbsoluteKeyPackage)
        ));
        write_0600(&key_path, &encode_absolute_key_file(&key));
        let (config, validated) = Config::load_for_check(&path).unwrap();
        assert!(validated);
        assert_eq!(
            *config.effective_psk().unwrap(),
            *pq::absolute_psk(&psk, &key)
        );
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::symlink;

            let alias = dir.path().join("alias.toml");
            fs::hard_link(&key_path, &alias).unwrap();
            assert!(matches!(
                Config::load(&path),
                Err(ConfigError::AbsoluteKeyHardLinks { .. })
            ));
            fs::remove_file(alias).unwrap();

            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
            assert!(matches!(
                Config::load(&path),
                Err(ConfigError::AbsoluteKeyDirectory { .. })
            ));
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

            let linked = dir.path().join("alias-dir");
            symlink(dir.path(), &linked).unwrap();
            assert!(Config::load(linked.join("client.toml")).is_err());
        }
        write_0600(
            &key_path,
            &format!(
                "{}# {}",
                encode_absolute_key_file(&key).as_str(),
                " ".repeat(MAX_ABSOLUTE_KEY_FILE_BYTES as usize)
            ),
        );
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::Read(err)) if err.kind() == io::ErrorKind::InvalidData
        ));
        fs::remove_file(&key_path).unwrap();
        fs::create_dir(&key_path).unwrap();
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::AbsoluteKeyNotRegularFile)
        ));
        assert!(matches!(
            Config::load_for_check(&path),
            Err(ConfigError::AbsoluteKeyNotRegularFile)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn inline_secret_is_parsed_and_flagged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        write_0600(
            &path,
            &format!(
                r#"
mode = "client"

[crypto]
psk = "{KEY}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#
            ),
        );
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.crypto.psk.as_b64(), KEY);
        assert!(cfg.crypto.psk.is_inline_secret());
        assert_eq!(cfg.inline_secret_fields(), vec!["crypto.psk"]);
    }

    #[cfg(unix)]
    #[test]
    fn psk_resolves_from_file_reference_and_is_not_flagged_inline() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = dir.path().join("parallax.client.secrets.toml");
        write_0600(&secrets, &format!("psk = \"{KEY}\"\n"));
        let path = dir.path().join("client.toml");
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        write_0600(
            &path,
            &format!(
                r#"
mode = "client"

[crypto]
psk = {{ file = "parallax.client.secrets.toml#psk" }}

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#
            ),
        );
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.crypto.psk.as_b64(), KEY);
        assert!(!cfg.crypto.psk.is_inline_secret());
        assert!(cfg.inline_secret_fields().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn psk_resolves_from_env_reference() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let var = "PARALLAX_TEST_PSK_ENV_REF";
        std::env::set_var(var, KEY);
        write_0600(
            &path,
            &format!(
                r#"
mode = "client"

[crypto]
psk = {{ env = "{var}" }}

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#
            ),
        );
        let cfg = Config::load(&path).unwrap();
        std::env::remove_var(var);
        assert_eq!(cfg.crypto.psk.as_b64(), KEY);
        assert!(!cfg.crypto.psk.is_inline_secret());
    }

    #[cfg(unix)]
    #[test]
    fn secret_reference_with_two_sources_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("client.toml");
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        write_0600(
            &path,
            &format!(
                r#"
mode = "client"

[crypto]
psk = {{ file = "a", env = "B" }}

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#
            ),
        );
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::SecretReference {
                field: "crypto.psk"
            })
        ));
    }
    #[test]
    fn nat64_prefix_requires_canonical_rfc6052_cidr() {
        for invalid in [
            "2606:4700::",
            "10.0.0.0/32",
            "2606:4700::/0",
            "2606:4700::/72",
            "2606:4700::1/96",
            "2606:4700::/129",
            "2606:4700::/64/96",
        ] {
            assert!(invalid.parse::<Nat64Prefix>().is_err(), "{invalid}");
        }
        #[derive(Deserialize)]
        struct Prefixes {
            nat64_prefixes: Vec<Nat64Prefix>,
        }
        assert!(toml::from_str::<Prefixes>("nat64_prefixes = ['2606:4700::1/96']").is_err());
        let prefixes: Prefixes = toml::from_str("nat64_prefixes = ['2606:4700::/96']").unwrap();
        assert_eq!(prefixes.nat64_prefixes.len(), 1);
    }

    #[test]
    fn cargo_manifest_excludes_rustls_from_production_dependencies() {
        let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let raw = fs::read_to_string(&manifest_path).unwrap();
        let doc: toml::Value = toml::from_str(&raw).unwrap();

        let deps = doc["dependencies"].as_table().unwrap();
        assert!(
            !deps.contains_key("rustls"),
            "production [dependencies] must stay rustls-free (rustls belongs in [dev-dependencies] only)"
        );
        let dev_deps = doc["dev-dependencies"].as_table().unwrap();
        assert!(
            dev_deps.contains_key("rustls"),
            "rustls must remain in [dev-dependencies] for loopback/HRR server oracles"
        );
    }

    #[test]
    fn repeating_period_linear_kmp_matches_quadratic_oracle_and_bounds_psk_length() {
        // F-010 regression: KMP periodicity check must match the brute-force
        // definition across edge cases, run linearly on pathological inputs,
        // and decode_psk/config loading must reject oversized PSKs before decode.
        fn oracle(bytes: &[u8]) -> bool {
            (1..=bytes.len() / 2).any(|p| bytes[p..].iter().zip(bytes).all(|(a, b)| a == b))
        }

        let cases: &[&[u8]] = &[
            b"",
            b"a",
            b"aa",
            b"ab",
            b"aba",
            b"abab",
            b"ababa",
            b"abcab",
            b"abcabc",
            b"0123456789abcdef0123456789abcdef",
            b"0123456789abcdef0123456789abcdee",
            b"aaaaaaaabbbbbbbb",
            b"aaaaaaaaaaaaaaa0123456789abcdef",
        ];
        for &sample in cases {
            assert_eq!(has_repeating_period(sample), oracle(sample), "{sample:?}");
        }

        // Pathological inputs that triggered quadratic O(n^2) scans before KMP.
        let mut const_prefix = vec![0x41u8; 65_536];
        for (i, b) in const_prefix[65_500..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let started = std::time::Instant::now();
        assert!(!has_repeating_period(&const_prefix));
        let mut flipped_tail = (0u8..16).cycle().take(65_536).collect::<Vec<u8>>();
        *flipped_tail.last_mut().unwrap() ^= 0xff;
        assert!(!has_repeating_period(&flipped_tail));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "periodicity check took {:?}",
            started.elapsed()
        );

        // decode_psk accepts MAX_PSK_LEN and rejects MAX_PSK_LEN + 1 cleanly.
        let max_bytes: Vec<u8> = (0..MAX_PSK_LEN)
            .map(|i| ((i * 131 + 17) ^ (i >> 3)) as u8)
            .collect();
        let max_b64 = STANDARD.encode(&max_bytes);
        assert_eq!(decode_psk(&max_b64).unwrap().len(), MAX_PSK_LEN);

        let over_bytes = vec![0x5Au8; MAX_PSK_LEN + 1];
        let over_b64 = STANDARD.encode(&over_bytes);
        assert!(matches!(
            decode_psk(&over_b64),
            Err(ConfigError::PskTooLong { max }) if max == MAX_PSK_LEN
        ));

        // Embedded ClientProfile::from_toml_str and file Config::load both reject oversized PSKs.
        let identity = STANDARD.encode(vec![0_u8; mldsa::public_key_bytes()]);
        let toml_text = format!(
            r#"
mode = "client"

[crypto]
psk = "{over_b64}"

[client]
listen = "127.0.0.1:1080"
server_addr = "example.com:443"
sni = "example.com"
server_public_key = "{KEY}"
server_identity_public_key = "{identity}"
"#
        );
        assert!(matches!(
            Config::from_embedded_client_toml(&toml_text, None),
            Err(ConfigError::PskTooLong { max }) if max == MAX_PSK_LEN
        ));
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("client.toml");
        fs::write(&cfg_path, &toml_text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            Config::load(&cfg_path),
            Err(ConfigError::PskTooLong { max }) if max == MAX_PSK_LEN
        ));
        assert!(matches!(
            Config::load_for_check(&cfg_path),
            Err(ConfigError::PskTooLong { max }) if max == MAX_PSK_LEN
        ));
    }

    #[test]
    fn outbound_literal_internal_ip_flags_ipv4_mapped_cgnat_and_azure_wireserver() {
        for internal in [
            "[::ffff:127.0.0.1]:443",
            "[::ffff:169.254.169.254]:443",
            "[::ffff:10.0.0.1]:443",
            "100.64.0.1:443",
            "100.127.255.254:443",
            "168.63.129.16:443",
            "[::ffff:168.63.129.16]:443",
        ] {
            assert!(
                outbound_literal_internal_ip(internal).is_some(),
                "expected {internal} to be flagged as internal/special"
            );
        }
        for public in [
            "[::ffff:1.1.1.1]:443",
            "100.63.255.254:443",
            "100.128.0.1:443",
            "1.1.1.1:443",
        ] {
            assert!(
                outbound_literal_internal_ip(public).is_none(),
                "expected public literal {public} not to be flagged"
            );
        }
    }

    #[test]
    fn resolve_file_secret_toml_fragment_and_inline_secret_source_drop_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let sidecar = dir.path().join("secrets.toml");
        fs::write(
            &sidecar,
            "psk = \"dGVzdC1wc2s=\"\nother = \"unused-secret\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let resolved = resolve_file_secret(dir.path(), "secrets.toml#psk", "crypto.psk").unwrap();
        assert_eq!(resolved.as_str(), "dGVzdC1wc2s=");

        let inline = SecretSource::Inline(String::from("sensitive-inline-secret"));
        assert!(inline.is_inline_secret());
        drop(inline);
    }

    #[test]
    fn allowed_target_parses_and_matches_hosts_domains_cidrs_and_ports() {
        let exact: AllowedTarget = "Example.COM:443".parse().unwrap();
        assert_eq!(exact.to_string(), "example.com:443");
        assert!(exact.matches_host("example.com") && exact.matches_port(443));
        assert!(exact.matches_host("EXAMPLE.COM.") && !exact.matches_port(80));
        assert!(!exact.matches_host("sub.example.com"));
        assert!(!exact.is_unrestricted_wildcard());

        let sub: AllowedTarget = "*.example.com:8000-8080".parse().unwrap();
        assert!(sub.matches_host("api.example.com") && sub.matches_port(8000));
        assert!(sub.matches_host("a.b.example.com") && sub.matches_port(8080));
        assert!(!sub.matches_host("example.com"));
        assert!(!sub.matches_host("badexample.com"));
        assert!(!sub.matches_port(7999) && !sub.matches_port(8081));

        let cidr4: AllowedTarget = "203.0.113.0/24:443".parse().unwrap();
        assert!(cidr4.is_ip_or_cidr());
        assert!(cidr4.matches_ip("203.0.113.42".parse().unwrap()));
        assert!(cidr4.matches_ip("::ffff:203.0.113.42".parse().unwrap()));
        assert!(!cidr4.matches_ip("203.0.114.1".parse().unwrap()));
        assert!(cidr4.matches_host("203.0.113.5"));
        assert!(!cidr4.matches_host("example.com"));

        let cidr6: AllowedTarget = "[2001:db8::/32]:*".parse().unwrap();
        assert!(cidr6.is_ip_or_cidr());
        assert!(cidr6.matches_ip("2001:db8:abcd::1".parse().unwrap()) && cidr6.matches_port(22));
        assert!(!cidr6.matches_ip("2001:db9::1".parse().unwrap()));
        assert!(!cidr6.matches_port(0));

        let any = AllowedTarget::any();
        assert_eq!(any.to_string(), "*:*");
        assert!(any.is_unrestricted_wildcard());
        assert!(any.matches_host("anything.example") && any.matches_port(12345));

        for bad in [
            "",
            "example.com",
            "example.com:0",
            "example.com:+443",
            "example.com:+80-+443",
            "example.com:443-80",
            "example.com:0-80",
            ":443",
            "example.com:",
            "*example.com:443",
            "*.*.example.com:443",
            "*.203.0.113.1:443",
            "203.0.113.1/24:443",
            "203.0.113.0/+24:443",
            "203.0.113.0/33:443",
            "2001:db8::1:443",
            "[2001:db8::1/32]:443",
            "[2001:db8::/+32]:443",
            "[2001:db8::/129]:443",
            "example..com:443",
            ".example.com:443",
        ] {
            assert!(
                bad.parse::<AllowedTarget>().is_err(),
                "malformed allowed_target `{bad}` must be rejected"
            );
        }

        // Fix #1: IPv6-only CIDRs must NOT match IPv4-mapped IPv6 addresses, while
        // explicit `[::ffff:...]` literals/CIDRs canonicalize symmetrically to IPv4.
        let v6_all: AllowedTarget = "[::/0]:443".parse().unwrap();
        assert!(v6_all.matches_ip("2606:4700:4700::1111".parse().unwrap()));
        assert!(!v6_all.matches_ip("::ffff:1.1.1.1".parse().unwrap()));
        assert!(!v6_all.matches_host("[::ffff:1.1.1.1]"));

        let v6_prefix64: AllowedTarget = "[::/64]:443".parse().unwrap();
        assert!(!v6_prefix64.matches_ip("::ffff:1.1.1.1".parse().unwrap()));

        let mapped_lit: AllowedTarget = "[::ffff:203.0.113.10]:443".parse().unwrap();
        assert_eq!(mapped_lit.to_string(), "203.0.113.10:443");
        assert!(mapped_lit.matches_ip("203.0.113.10".parse().unwrap()));
        assert!(mapped_lit.matches_ip("::ffff:203.0.113.10".parse().unwrap()));

        let mapped_cidr: AllowedTarget = "[::ffff:203.0.113.0/120]:443".parse().unwrap();
        assert_eq!(mapped_cidr.to_string(), "203.0.113.0/24:443");
        assert!(mapped_cidr.matches_ip("203.0.113.77".parse().unwrap()));
        assert!(mapped_cidr.matches_ip("::ffff:203.0.113.77".parse().unwrap()));
        assert!(!mapped_cidr.matches_ip("203.0.114.1".parse().unwrap()));

        // Fix #2: equivalent all-ports wildcards are flagged as unrestricted.
        for unrestricted in [
            "*:*",
            "*:1-65535",
            "0.0.0.0/0:*",
            "0.0.0.0/0:1-65535",
            "[::/0]:*",
            "[::/0]:1-65535",
            "[::ffff:0:0/96]:*",
        ] {
            let parsed: AllowedTarget = unrestricted.parse().unwrap();
            assert!(
                parsed.is_unrestricted_wildcard(),
                "`{unrestricted}` must be flagged as unrestricted"
            );
        }
        for bounded in [
            "*:80",
            "*:443",
            "0.0.0.0/0:443",
            "[::/0]:443",
            "example.com:*",
        ] {
            let parsed: AllowedTarget = bounded.parse().unwrap();
            assert!(
                !parsed.is_unrestricted_wildcard(),
                "`{bounded}` must not be flagged as unrestricted"
            );
        }

        // Fix #3: malformed hostnames and bracketed non-IPv6 inputs never match.
        let any_https: AllowedTarget = "*:443".parse().unwrap();
        for bad_host in [
            "..example.com",
            ".sub.example.com",
            "a..example.com",
            "foo bar.example.com",
            "foo:25.example.com",
            "example.com..",
            "...",
            "foo bar",
            "[example.com]",
            "[203.0.113.10]",
            "[2001:db8::1",
        ] {
            assert!(
                !AllowedTarget::is_valid_target_host(bad_host),
                "malformed host `{bad_host}` must fail validation"
            );
            assert!(
                !sub.matches_host(bad_host),
                "malformed host `{bad_host}` must not match subdomain rule"
            );
            assert!(
                !exact.matches_host(bad_host),
                "malformed host `{bad_host}` must not match exact rule"
            );
            assert!(
                !any_https.matches_host(bad_host),
                "malformed host `{bad_host}` must not match wildcard host rule"
            );
            assert!(
                !cidr4.matches_host(bad_host),
                "malformed host `{bad_host}` must not match CIDR rule"
            );
        }
    }

    #[test]
    fn server_validate_requires_explicit_forwarding_policy_and_rejects_conflict() {
        let identity_secret_key = STANDARD.encode(vec![0_u8; mldsa::secret_key_bytes()]);
        let make = |extra: &str| {
            format!(
                r#"
mode = "server"

[crypto]
psk = "{STRONG_PSK}"

[server]
listen = "127.0.0.1:8443"
fallback_addr = "example.com:443"
{extra}
private_key = "{KEY}"
identity_secret_key = "{identity_secret_key}"
authorized_sni = ["example.com"]
"#
            )
        };

        // Neither data_target nor allowed_targets -> fail-closed.
        let empty_cfg = toml::from_str::<Config>(&make("")).unwrap();
        assert!(matches!(
            empty_cfg.validate().unwrap_err(),
            ConfigError::EmptyForwardingPolicy
        ));

        // Both data_target and allowed_targets -> ambiguous conflict rejected.
        let conflict_cfg = toml::from_str::<Config>(&make(
            "data_target = \"127.0.0.1:9000\"\nallowed_targets = [\"*:443\"]",
        ))
        .unwrap();
        assert!(matches!(
            conflict_cfg.validate().unwrap_err(),
            ConfigError::ConflictingForwardingPolicy
        ));

        // Explicit allowlist passes; wildcard detection reports accurately.
        let web_cfg =
            toml::from_str::<Config>(&make("allowed_targets = [\"*:80\", \"*:443\"]")).unwrap();
        web_cfg.validate().unwrap();
        assert!(!web_cfg.has_unrestricted_forwarding_target());

        for rule in ["*:*", "*:1-65535", "0.0.0.0/0:*", "[::/0]:1-65535"] {
            let wild_cfg =
                toml::from_str::<Config>(&make(&format!("allowed_targets = [\"{rule}\"]")))
                    .unwrap();
            wild_cfg.validate().unwrap();
            assert!(
                wild_cfg.has_unrestricted_forwarding_target(),
                "expected `{rule}` to trip unrestricted forwarding warning"
            );
        }
    }
}
