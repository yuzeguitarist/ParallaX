//! Contract tests for `parallax::embed`, the API an iOS packet tunnel (or any
//! other host process) uses instead of the CLI. See `EMBEDDING.md`.
//!
//! What is pinned here:
//!   * profile parsing: inline secrets only, `client.listen` optional, CLI
//!     validation otherwise, no secret in `Debug`;
//!   * the relay works on a current-thread runtime with the constrained memory
//!     profile, trusting the camouflage origin ONLY through the injected
//!     verifier (no native root store, no `SSL_CERT_FILE`);
//!   * the constrained client can relay concurrent streams over QUIC mux;
//!   * a `LocalWriter` with a direct handle gets every byte once, counted;
//!   * 64 concurrent streams keep their bytes apart;
//!   * a rejecting verifier fails the relay;
//!   * `network_changed` ends live sessions and the client keeps working;
//!   * `shutdown` leaves no task alive on the host runtime;
//!   * cancelling a relay while its session is still being built does not wedge
//!     the pool (the build finishes and the next relay reuses it).
//!
//! The ParallaX server and its fixtures run on their own runtime so the client
//! runtime's task count measures only the embedded client.
//!
//! Loopback tests are `#[ignore]`d like the rest of the suite's socket tests:
//!   cargo test --locked --test embed_contract -- --ignored --test-threads=1

use std::io::{self, Cursor, ErrorKind};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use parallax::client::runtime::ClientRuntimeError;
use parallax::config::{
    decode_base64_bytes, decode_base64_secret, Config, ConfigError, DataAeadPolicy, ServerConfig,
    TrafficConfig, UdpConfig,
};
use parallax::crypto::session::X25519KeyPair;
use parallax::crypto::{identity, mldsa, pq::PqMode};
use parallax::embed::{
    Client, ClientOptions, ClientProfile, DirectWriter, EmbedError, LocalWriter, MemoryProfile,
    RelayReport, ServerCertVerifier, Target, API_VERSION,
};
use parallax::handshake::{client::ClientHandshakeError, server};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::Zeroizing;

const PSK: &[u8; 32] = b"embed-contract-0123456789abcdef!";
// Synthetic test-only bytes exercise the package syntax and handshake.
const ABSOLUTE_TEST_KEY: &[u8; 32] = b"offline-test-1Te4+_aZ=69Rs2^V:Fi";
const SNI: &str = "example.com";

// ---------------------------------------------------------------------------
// Profiles.
// ---------------------------------------------------------------------------

fn physical_key_toml(key: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "entropy_source = \"physical-trng\"\nabsolute_key = \"{}\"\n",
        STANDARD.encode(key)
    ))
}

fn absolute_fixture_dir() -> tempfile::TempDir {
    let builder = &mut tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().unwrap()
}

fn profile_toml(server_addr: &str, server: &ServerKeys, max_streams: u8) -> String {
    let pq_mode_line = match server.pq_mode {
        PqMode::Legacy => "",
        PqMode::Frodo => "pq_mode = \"fortress\"\n",
        PqMode::High => "pq_mode = \"absolute\"\n",
    };
    format!(
        "mode = \"client\"\n\
         [crypto]\n\
         psk = \"{psk}\"\n\
         [traffic]\n\
         max_concurrent_streams = {max_streams}\n\
         [client]\n\
         {pq_mode_line}server_addr = \"{server_addr}\"\n\
         sni = \"{SNI}\"\n\
         server_public_key = \"{public}\"\n\
         server_identity_public_key = \"{identity}\"\n",
        psk = server.primary_psk.as_str(),
        public = STANDARD.encode(server.x25519.public),
        identity = STANDARD.encode(&server.identity_public),
    )
}

struct ServerKeys {
    x25519: X25519KeyPair,
    identity_public: Vec<u8>,
    identity_secret: Zeroizing<Vec<u8>>,
    primary_psk: Zeroizing<String>,
    effective_psk: Zeroizing<Vec<u8>>,
    pq_mode: PqMode,
}

impl ServerKeys {
    fn generate() -> Self {
        Self::generate_for(PqMode::Legacy)
    }

    fn generate_for(pq_mode: PqMode) -> Self {
        if pq_mode == PqMode::High {
            return Self::generate_absolute();
        }
        let mut keys = identity::keypair();
        Self {
            x25519: X25519KeyPair::generate(),
            identity_public: std::mem::take(&mut keys.public),
            identity_secret: Zeroizing::new(std::mem::take(&mut keys.secret)),
            primary_psk: Zeroizing::new(STANDARD.encode(PSK)),
            effective_psk: Zeroizing::new(PSK.to_vec()),
            pq_mode,
        }
    }

    fn generate_absolute() -> Self {
        let dir = absolute_fixture_dir();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_plx"))
            .args([
                "init",
                SNI,
                "--pq-mode",
                "absolute",
                "--inline-secrets",
                "--server-addr",
                "127.0.0.1:443",
                "--output",
            ])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "plx init failed");
        let key_text = physical_key_toml(ABSOLUTE_TEST_KEY);
        write_private_file(
            &dir.path().join("parallax.absolute.secrets.toml"),
            key_text.as_bytes(),
        );
        let server_config = Config::load(dir.path().join("parallax.server.toml")).unwrap();
        let client_config = Config::load(dir.path().join("parallax.client.toml")).unwrap();
        let effective_psk = server_config.effective_psk().unwrap();
        assert!(effective_psk == client_config.effective_psk().unwrap());
        let primary_psk = Zeroizing::new(client_config.crypto.psk.as_b64().to_owned());
        let server = server_config.server.unwrap();
        let client = client_config.client.unwrap();
        assert_eq!(server.pq_mode, PqMode::High);
        assert_eq!(client.pq_mode, PqMode::High);
        Self {
            x25519: X25519KeyPair::generate(),
            identity_public: decode_base64_bytes(
                "client.server_identity_public_key",
                &client.server_identity_public_key,
            )
            .unwrap(),
            identity_secret: decode_base64_secret(
                "server.identity_secret_key",
                server.identity_secret_key.as_b64(),
            )
            .unwrap(),
            primary_psk,
            effective_psk,
            pq_mode: PqMode::High,
        }
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).unwrap();
    std::io::Write::write_all(&mut file, bytes).unwrap();
}

#[test]
fn api_version_is_pinned() {
    assert_eq!(
        API_VERSION, 13,
        "bump EMBEDDING.md's changelog with this value"
    );
}

#[test]
fn profiles_accept_inline_secrets_without_a_listener() {
    let keys = ServerKeys::generate();
    let profile = ClientProfile::from_toml_str(&profile_toml("198.51.100.7:443", &keys, 4))
        .expect("a plx-init client profile without `listen` parses");
    assert_eq!(profile.server_addr(), "198.51.100.7:443");
    assert_eq!(profile.sni(), SNI);
    assert_eq!(profile.max_concurrent_streams(), 4);
    assert_eq!(profile.pq_mode(), PqMode::Legacy);
    assert_eq!(profile.data_aead(), DataAeadPolicy::Auto);
    let debug = format!("{profile:?}");
    assert!(
        !debug.contains(&STANDARD.encode(PSK)),
        "profile debug output must redact the PSK"
    );

    let default_streams_toml = profile_toml("198.51.100.7:443", &keys, 4)
        .replace("[traffic]\nmax_concurrent_streams = 4\n", "");
    let default_profile = ClientProfile::from_toml_str(&default_streams_toml)
        .expect("a profile omitting traffic.max_concurrent_streams parses");
    assert_eq!(default_profile.max_concurrent_streams(), 16);

    let with_listen = profile_toml("198.51.100.7:443", &keys, 4)
        .replace("[client]\n", "[client]\nlisten = \"127.0.0.1:1080\"\n");
    ClientProfile::from_toml_str(&with_listen).expect("the CLI's own client file also parses");
}

#[test]
fn absolute_profile_rejects_an_aes_pin() {
    let keys = ServerKeys::generate_for(PqMode::High);
    let text = profile_toml("198.51.100.7:443", &keys, 4)
        .replace("[client]\n", "[client]\ndata_aead = \"aes-256-gcm\"\n");
    assert!(matches!(
        ClientProfile::from_toml_str_with_absolute_key(
            &text,
            &physical_key_toml(ABSOLUTE_TEST_KEY)
        ),
        Err(EmbedError::Profile(ConfigError::AbsoluteDataAead))
    ));
}

#[test]
fn profiles_reject_secret_references_and_non_client_configs() {
    let keys = ServerKeys::generate();
    let base = profile_toml("198.51.100.7:443", &keys, 4);
    let psk_line = format!("psk = \"{}\"", STANDARD.encode(PSK));
    for (kind, reference) in [
        ("file", "psk = { file = \"secrets.toml#psk\" }"),
        ("environment", "psk = { env = \"PARALLAX_PSK\" }"),
        ("sealed", "psk = { sealed = \"bundle.enc#psk\" }"),
    ] {
        let text = base.replace(&psk_line, reference);
        assert!(
            matches!(
                ClientProfile::from_toml_str(&text),
                Err(EmbedError::Profile(ConfigError::EmbeddedSecretReference {
                    field: "crypto.psk"
                }))
            ),
            "embedded profiles must reject {kind} PSK references"
        );
    }

    let server_mode = base.replace("mode = \"client\"", "mode = \"server\"");
    assert!(ClientProfile::from_toml_str(&server_mode).is_err());
    assert!(matches!(
        ClientProfile::from_toml_str("mode = [").unwrap_err(),
        EmbedError::Profile(_)
    ));
    let bad_key = base.replace(&STANDARD.encode(keys.x25519.public), "AAAA");
    assert!(ClientProfile::from_toml_str(&bad_key).is_err());
}

#[test]
fn profile_errors_keep_invalid_input_out_of_diagnostics() {
    const VALUE: &str = "test-profile-value";
    let keys = ServerKeys::generate();
    let base = profile_toml("198.51.100.7:443", &keys, 4);
    let cases = [
        (
            base.replace(
                "max_concurrent_streams = 4",
                &format!("max_concurrent_streams = \"{VALUE}\""),
            ),
            ConfigError::EmbeddedProfileShape,
            VALUE,
        ),
        (
            base.replace("198.51.100.7:443", VALUE),
            ConfigError::EmbeddedInvalidAddress {
                field: "client.server_addr",
            },
            VALUE,
        ),
        (
            base.replace("[client]\n", "[client]\nlisten = \"192.0.2.2:8080\"\n"),
            ConfigError::EmbeddedUnsafeListen,
            "192.0.2.2",
        ),
        (
            base.replace(&STANDARD.encode(keys.x25519.public), VALUE),
            ConfigError::InvalidBytes {
                field: "client.server_public_key",
            },
            VALUE,
        ),
    ];
    for (profile, expected, input) in cases {
        let error = ClientProfile::from_toml_str(&profile).expect_err("invalid profile");
        assert!(matches!(&error, EmbedError::Profile(_)));
        assert_eq!(
            error.to_string(),
            format!("invalid client profile: {expected}")
        );
        assert!(!format!("{error:?}").contains(input));
        let source = std::error::Error::source(&error).expect("sanitized configuration error");
        assert!(source.source().is_none());
    }
}

#[test]
fn high_security_profile_requires_both_identity_pins() {
    let keys = ServerKeys::generate();
    let profile = profile_toml("198.51.100.7:443", &keys, 4)
        .replace("[client]\n", "[client]\npq_mode = \"absolute\"\n");
    assert!(matches!(
        ClientProfile::from_toml_str_with_absolute_key(
            &profile,
            &physical_key_toml(ABSOLUTE_TEST_KEY)
        ),
        Err(EmbedError::Profile(ConfigError::InvalidBytesLen {
            field: "client.server_identity_public_key",
            ..
        }))
    ));
}

#[test]
fn absolute_profiles_validate_the_injected_key_without_opening_a_file() {
    let mut keys = ServerKeys::generate();
    keys.pq_mode = PqMode::High;
    keys.identity_public
        .resize(identity::public_key_bytes_for(PqMode::High), 0);
    let base = profile_toml("198.51.100.7:443", &keys, 4);
    let placeholder = base.replace(
        "[crypto]\n",
        "[crypto]\nabsolute_key = { file = \"/does-not-exist/absolute.toml#absolute_key\" }\n",
    );
    let key_package = physical_key_toml(ABSOLUTE_TEST_KEY);
    // No key could make a sidecar PSK usable, so that is reported first.
    let psk_line = format!("psk = \"{}\"", STANDARD.encode(PSK));
    let sidecar = base.replace(&psk_line, "psk = { file = \"secrets.toml#psk\" }");
    assert_ne!(sidecar, base);
    assert!(matches!(
        ClientProfile::from_toml_str(&sidecar),
        Err(EmbedError::Profile(ConfigError::EmbeddedSecretReference {
            field: "crypto.psk"
        }))
    ));
    for profile in [&base, &placeholder] {
        assert!(matches!(
            ClientProfile::from_toml_str(profile),
            Err(EmbedError::Profile(
                ConfigError::EmbeddedAbsoluteKeyRequired
            ))
        ));
        let parsed = ClientProfile::from_toml_str_with_absolute_key(profile, &key_package).unwrap();
        assert_eq!(parsed.pq_mode(), PqMode::High);
        assert!(matches!(
            ClientProfile::from_toml_str_with_absolute_key(profile, &physical_key_toml(PSK)),
            Err(EmbedError::Profile(ConfigError::IdenticalAbsoluteSecrets))
        ));
        assert!(matches!(
            ClientProfile::from_toml_str_with_absolute_key(profile, &physical_key_toml(&[0; 32])),
            Err(EmbedError::Profile(
                ConfigError::LowEntropyAbsoluteSecret { .. }
            ))
        ));
    }
    for source in [
        r#""invalid""#,
        r#"{ env = "ABSOLUTE_KEY" }"#,
        r#"{ sealed = "vault#key" }"#,
    ] {
        let profile = base.replace(
            "[crypto]\n",
            &format!("[crypto]\nabsolute_key = {source}\n"),
        );
        assert!(matches!(
            ClientProfile::from_toml_str_with_absolute_key(&profile, &key_package),
            Err(EmbedError::Profile(ConfigError::AbsoluteKeyFileRequired))
        ));
    }
    let oversized_psk = base.replace(
        keys.primary_psk.as_str(),
        &STANDARD.encode([PSK.as_slice(), b"!"].concat()),
    );
    assert!(matches!(
        ClientProfile::from_toml_str_with_absolute_key(&oversized_psk, &key_package),
        Err(EmbedError::Profile(ConfigError::InvalidKeyLen {
            field: "crypto.psk"
        }))
    ));

    for mode in [PqMode::Legacy, PqMode::Frodo] {
        let keys = ServerKeys::generate_for(mode);
        let profile = profile_toml("198.51.100.7:443", &keys, 4);
        assert!(matches!(
            ClientProfile::from_toml_str_with_absolute_key(&profile, &key_package),
            Err(EmbedError::Profile(ConfigError::UnexpectedAbsoluteKey))
        ));
    }
}

#[test]
fn absolute_profiles_require_the_physical_entropy_key_package() {
    let mut keys = ServerKeys::generate();
    keys.pq_mode = PqMode::High;
    keys.identity_public
        .resize(identity::public_key_bytes_for(PqMode::High), 0);
    let profile = profile_toml("198.51.100.7:443", &keys, 4);
    let raw_key = STANDARD.encode(ABSOLUTE_TEST_KEY);
    let key_package = physical_key_toml(ABSOLUTE_TEST_KEY);
    for rejected in [
        raw_key.clone(),
        format!("absolute_key = \"{raw_key}\"\n"),
        key_package.replace("physical-trng", "os-csprng"),
        format!(
            "{key_package}extra = true\n",
            key_package = key_package.as_str()
        ),
    ] {
        let error = ClientProfile::from_toml_str_with_absolute_key(&profile, &rejected)
            .expect_err("Absolute needs exactly the two hardware-key package fields");
        assert!(matches!(
            error,
            EmbedError::Profile(ConfigError::InvalidAbsoluteKeyPackage)
        ));
        assert!(!error.to_string().contains(&raw_key));
    }
}

#[cfg(unix)]
#[test]
fn disk_profile_checks_the_key_package_and_file_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = absolute_fixture_dir();
    let mut keys = ServerKeys::generate();
    keys.pq_mode = PqMode::High;
    keys.identity_public
        .resize(identity::public_key_bytes_for(PqMode::High), 0);
    let profile = profile_toml("198.51.100.7:443", &keys, 4)
        .replace(
            "[crypto]\n",
            "[crypto]\nabsolute_key = { file = \"absolute.toml#absolute_key\" }\n",
        )
        .replace("[client]\n", "[client]\nlisten = \"127.0.0.1:0\"\n");
    let config_file = dir.path().join("client.toml");
    write_private_file(&config_file, profile.as_bytes());
    let key_file = dir.path().join("absolute.toml");
    let legacy_key = format!(
        "absolute_key = \"{}\"\n",
        STANDARD.encode(ABSOLUTE_TEST_KEY)
    );
    write_private_file(&key_file, legacy_key.as_bytes());
    assert!(matches!(
        Config::load(&config_file),
        Err(ConfigError::InvalidAbsoluteKeyPackage)
    ));

    std::fs::write(&key_file, physical_key_toml(ABSOLUTE_TEST_KEY).as_bytes()).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Config::load(&config_file),
        Err(ConfigError::InsecureConfigPermissions { .. })
    ));
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o400)).unwrap();
    Config::load(&config_file).unwrap();
}

#[cfg(unix)]
#[test]
fn disk_profile_rejects_an_absolute_key_hard_link_to_the_host_wrapping_key() {
    let dir = absolute_fixture_dir();
    let host_key = dir.path().join("host.key");
    write_private_file(&host_key, STANDARD.encode(ABSOLUTE_TEST_KEY).as_bytes());
    std::fs::hard_link(&host_key, dir.path().join("absolute.key")).unwrap();
    let mut keys = ServerKeys::generate();
    keys.pq_mode = PqMode::High;
    keys.identity_public
        .resize(identity::public_key_bytes_for(PqMode::High), 0);
    let profile = profile_toml("198.51.100.7:443", &keys, 4)
        .replace(
            &format!("psk = \"{}\"", keys.primary_psk.as_str()),
            "psk = { sealed = \"bundle.enc#psk\" }\nabsolute_key = { file = \"absolute.key#absolute_key\" }",
        )
        .replace("[client]\n", "[client]\nlisten = \"127.0.0.1:0\"\n");
    let config_file = dir.path().join("client.toml");
    write_private_file(&config_file, profile.as_bytes());
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_plx"))
        .args(["check", "--config"])
        .arg(&config_file)
        .env("PARALLAX_HOST_KEY_FILE", &host_key)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("crypto.absolute_key cannot share a file")
    );
}

/// The numbers EMBEDDING.md promises an iOS packet tunnel.
#[test]
fn constrained_memory_budget_meets_the_contract() {
    let budget = MemoryProfile::Constrained.budget();
    assert!(budget.stream_steady_bytes <= 4 * 1024, "{budget:?}");
    assert!(budget.stream_peak_bytes <= 132 * 1024, "{budget:?}");
    assert!(budget.session_bytes <= 257 * 1024, "{budget:?}");
    assert_eq!(budget.idle_sessions, 1);
    assert!(
        !budget.crypto_pool_threads,
        "no crypto pool threads in an extension"
    );
    let standard = MemoryProfile::Standard.budget();
    assert!(standard.crypto_pool_threads);
    assert!(standard.stream_peak_bytes > budget.stream_peak_bytes);
}

#[test]
fn start_requires_a_tokio_runtime() {
    let keys = ServerKeys::generate();
    let profile =
        ClientProfile::from_toml_str(&profile_toml("198.51.100.7:443", &keys, 4)).unwrap();
    assert!(matches!(
        Client::start(profile, ClientOptions::default()),
        Err(EmbedError::NoRuntime)
    ));
}

// ---------------------------------------------------------------------------
// Loopback fixtures (server side, on their own runtime).
// ---------------------------------------------------------------------------

struct Pki {
    ca_der: CertificateDer<'static>,
    leaf_der: CertificateDer<'static>,
    leaf_key: PrivateKeyDer<'static>,
}

fn generate_pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(DnType::CommonName, "ParallaX embed contract CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec![SNI.to_owned()]).unwrap();
    leaf.distinguished_name.push(DnType::CommonName, SNI);
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    Pki {
        ca_der: ca_cert.der().clone(),
        leaf_der: leaf_cert.der().clone(),
        leaf_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

/// What an iOS host does with `SecTrust`: validate the chain against its own
/// trust anchors. Here the anchor is the test CA, checked with webpki.
#[derive(Debug)]
struct TestCaVerifier {
    ca_der: CertificateDer<'static>,
    calls: AtomicUsize,
}

impl ServerCertVerifier for TestCaVerifier {
    fn verify(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        server_name: &str,
        now_unix_secs: u64,
    ) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let anchor = webpki::anchor_from_trusted_cert(&self.ca_der).map_err(|e| e.to_string())?;
        let leaf = CertificateDer::from(end_entity);
        let cert = webpki::EndEntityCert::try_from(&leaf).map_err(|e| e.to_string())?;
        let intermediates: Vec<_> = intermediates
            .iter()
            .map(|der| CertificateDer::from(*der))
            .collect();
        cert.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &[anchor],
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(now_unix_secs)),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| e.to_string())?;
        let name = ServerName::try_from(server_name).map_err(|e| e.to_string())?;
        cert.verify_is_valid_for_subject_name(&name)
            .map_err(|e| e.to_string())
    }
}

#[derive(Debug)]
struct RejectingVerifier;

impl ServerCertVerifier for RejectingVerifier {
    fn verify(&self, _: &[u8], _: &[&[u8]], _: &str, _: u64) -> Result<(), String> {
        Err("rejected by the host trust policy".to_owned())
    }
}

struct Fixture {
    /// Keeps the fixtures' runtime (and every server task) alive.
    _runtime: tokio::runtime::Runtime,
    _replay_dir: tempfile::TempDir,
    server_addr: SocketAddr,
    keys: ServerKeys,
    pki: Pki,
    /// Opened by `gate_addr` connections once `release_gate` fires.
    gate_addr: SocketAddr,
    gate_seen: Arc<Notify>,
    gate_release: Arc<Notify>,
}

impl Fixture {
    fn start() -> Self {
        Self::start_with_pq_mode(PqMode::Legacy)
    }

    fn start_with_pq_mode(pq_mode: PqMode) -> Self {
        Self::start_with_crypto(pq_mode, DataAeadPolicy::Auto)
    }

    fn start_with_crypto(pq_mode: PqMode, data_aead: DataAeadPolicy) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let pki = generate_pki();
        let keys = ServerKeys::generate_for(pq_mode);
        let replay_dir = tempfile::tempdir().unwrap();
        let (server_addr, gate_addr, gate_seen, gate_release) = runtime.block_on(async {
            let origin = spawn_origin(rustls_config(&pki)).await;
            let echo = spawn_echo().await;
            let mut config = server_config(origin, echo, &keys, replay_dir.path().to_path_buf());
            config.data_aead = data_aead;
            let server_addr = spawn_parallax_server(config, keys.effective_psk.clone()).await;
            let gate_seen = Arc::new(Notify::new());
            let gate_release = Arc::new(Notify::new());
            let gate_addr = spawn_gate(
                server_addr,
                Arc::clone(&gate_seen),
                Arc::clone(&gate_release),
            )
            .await;
            (server_addr, gate_addr, gate_seen, gate_release)
        });
        Self {
            _runtime: runtime,
            _replay_dir: replay_dir,
            server_addr,
            keys,
            pki,
            gate_addr,
            gate_seen,
            gate_release,
        }
    }

    fn profile(&self, addr: SocketAddr, max_streams: u8) -> ClientProfile {
        let text = profile_toml(&addr.to_string(), &self.keys, max_streams);
        if self.keys.pq_mode == PqMode::High {
            ClientProfile::from_toml_str_with_absolute_key(
                &text,
                &physical_key_toml(ABSOLUTE_TEST_KEY),
            )
            .unwrap()
        } else {
            ClientProfile::from_toml_str(&text).unwrap()
        }
    }

    fn verifier(&self) -> Arc<TestCaVerifier> {
        Arc::new(TestCaVerifier {
            ca_der: self.pki.ca_der.clone(),
            calls: AtomicUsize::new(0),
        })
    }

    fn spawn_cuttable_proxy(&self, cut: Arc<Notify>) -> SocketAddr {
        self._runtime
            .block_on(spawn_cuttable_proxy(self.server_addr, cut))
    }
}

fn rustls_config(pki: &Pki) -> Arc<rustls::ServerConfig> {
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![pki.leaf_der.clone()], pki.leaf_key.clone_key())
        .unwrap(),
    )
}

/// The camouflage origin: completes TLS 1.3 for every spliced session, then
/// drains until the ParallaX server closes its side.
async fn spawn_origin(config: Arc<rustls::ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                let _ = serve_origin(stream, config).await;
            });
        }
    });
    addr
}

async fn serve_origin(
    mut stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
) -> std::io::Result<()> {
    let mut tls = rustls::ServerConnection::new(config).map_err(std::io::Error::other)?;
    let mut buf = vec![0_u8; 16 * 1024];
    loop {
        while tls.wants_write() {
            let mut out = Vec::new();
            tls.write_tls(&mut out)?;
            stream.write_all(&out).await?;
        }
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        tls.read_tls(&mut Cursor::new(&buf[..n]))?;
        tls.process_new_packets().map_err(std::io::Error::other)?;
    }
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    addr
}

fn server_config(
    origin: SocketAddr,
    echo: SocketAddr,
    keys: &ServerKeys,
    replay_dir: std::path::PathBuf,
) -> ServerConfig {
    ServerConfig {
        pq_mode: keys.pq_mode,
        data_aead: DataAeadPolicy::Auto,
        listen: "127.0.0.1:0".parse().unwrap(),
        fallback_addr: origin.to_string(),
        // Every stream reaches the loopback echo whatever target it names.
        data_target: Some(echo.to_string()),
        allowed_targets: vec![],
        nat64_prefixes: vec![],
        private_key: STANDARD.encode(keys.x25519.private).into(),
        identity_secret_key: STANDARD.encode(keys.identity_secret.as_slice()).into(),
        replay_cache_path: replay_dir.join("parallax-replay.cache"),
        replay_cache_capacity: 49_152,
        authorized_sni: vec![SNI.to_owned()],
        strict_tls13: true,
        max_concurrent_per_source_v4: 1024,
        max_concurrent_per_source_v6: 1024,
        source_ipv6_prefix_len: 64,
        first_record_wait_floor_ms: 8_000,
        first_record_wait_jitter_ms: 7_000,
        fallback_idle_floor_ms: 600_000,
        fallback_idle_jitter_ms: 0,
        tcp_congestion: None,
    }
}

async fn spawn_parallax_server(config: ServerConfig, psk: Zeroizing<Vec<u8>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Arc::new(config);
    let psk = Arc::new(psk);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            let psk = Arc::clone(&psk);
            tokio::spawn(async move {
                let traffic = TrafficConfig {
                    max_concurrent_streams: 64,
                    ..TrafficConfig::default()
                };
                let _ = server::handle_connection(
                    stream,
                    &config,
                    traffic,
                    &UdpConfig::default(),
                    &psk,
                )
                .await;
            });
        }
    });
    addr
}

/// A TCP forwarder in front of the server that reports each connection and
/// holds it until released: it freezes a session build mid-handshake.
async fn spawn_gate(target: SocketAddr, seen: Arc<Notify>, release: Arc<Notify>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            seen.notify_one();
            release.notified().await;
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    addr
}

/// A TCP forwarder whose active carrier connections can be aborted with TCP RST
/// on demand without killing the server.
async fn spawn_cuttable_proxy(target: SocketAddr, cut: Arc<Notify>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            let cut = Arc::clone(&cut);
            tokio::spawn(async move {
                if let Ok(mut outbound) = TcpStream::connect(target).await {
                    let _ = inbound.set_nodelay(true);
                    let _ = outbound.set_nodelay(true);
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        () = cut.notified() => {
                            let _ = socket2::SockRef::from(&inbound)
                                .set_linger(Some(Duration::ZERO));
                            let _ = socket2::SockRef::from(&outbound)
                                .set_linger(Some(Duration::ZERO));
                        }
                    }
                }
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Client side helpers (on the test's own runtime).
// ---------------------------------------------------------------------------

fn client_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Relays `payload` through the client and returns what the echo sent back.
async fn echo_through(client: &Client, payload: Vec<u8>) -> (Vec<u8>, RelayReport) {
    let (app, relay_side) = tokio::io::duplex(64 * 1024);
    let (relay_read, relay_write) = tokio::io::split(relay_side);
    let relay = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .relay_tcp(
                    Target::Domain("echo.invalid".to_owned(), 7),
                    relay_read,
                    relay_write,
                )
                .await
        }
    });
    let (mut app_read, mut app_write) = tokio::io::split(app);
    let writer = tokio::spawn(async move {
        app_write.write_all(&payload).await.unwrap();
        app_write.shutdown().await.unwrap();
    });
    let mut echoed = Vec::new();
    timeout(Duration::from_secs(30), app_read.read_to_end(&mut echoed))
        .await
        .expect("echo did not finish in time")
        .unwrap();
    writer.await.unwrap();
    let report = timeout(Duration::from_secs(30), relay)
        .await
        .expect("relay did not finish in time")
        .unwrap()
        .expect("relay failed");
    (echoed, report)
}

struct BackpressuredWriter {
    first: Option<oneshot::Sender<u8>>,
    blocked: Arc<Notify>,
    aborted: oneshot::Sender<()>,
}

impl AsyncWrite for BackpressuredWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(&first_byte) = buf.first() else {
            return Poll::Ready(Ok(0));
        };
        if let Some(first) = self.first.take() {
            let _ = first.send(first_byte);
            return Poll::Ready(Ok(1));
        }
        self.blocked.notify_one();
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl LocalWriter for BackpressuredWriter {
    fn abort(self: Box<Self>) {
        let _ = self.aborted.send(());
    }
}

/// Keep the upload open and idle, and let the download accept only one byte.
async fn start_backpressured_relay(
    client: &Client,
) -> (
    DuplexStream,
    JoinHandle<Result<RelayReport, EmbedError>>,
    oneshot::Receiver<()>,
) {
    let (mut app, relay_read) = tokio::io::duplex(512);
    let (first, first_byte) = oneshot::channel();
    let (aborted, writer_aborted) = oneshot::channel();
    let blocked = Arc::new(Notify::new());
    let writer = BackpressuredWriter {
        first: Some(first),
        blocked: Arc::clone(&blocked),
        aborted,
    };
    let relay = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .relay_tcp(
                    Target::Domain("echo.invalid".to_owned(), 7),
                    relay_read,
                    writer,
                )
                .await
        }
    });
    timeout(Duration::from_secs(5), async {
        app.write_all(&[0x5a; 512]).await.unwrap();
        assert_eq!(first_byte.await.unwrap(), 0x5a);
        blocked.notified().await;
    })
    .await
    .expect("live relay must reach local download backpressure");
    (app, relay, writer_aborted)
}

async fn assert_writer_aborted(writer_aborted: oneshot::Receiver<()>) {
    timeout(Duration::from_secs(2), writer_aborted)
        .await
        .expect("a backpressured local writer must receive an abort promptly")
        .expect("a backpressured local writer must be aborted before it is dropped");
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
}

async fn wait_for_no_alive_tasks() -> usize {
    let metrics = tokio::runtime::Handle::current().metrics();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while metrics.num_alive_tasks() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    metrics.num_alive_tasks()
}

// ---------------------------------------------------------------------------
// Loopback contract tests.
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires loopback TCP sockets"]
fn constrained_client_relays_on_a_current_thread_runtime_through_the_injected_verifier() {
    let fixture = Fixture::start();
    let verifier = fixture.verifier();
    client_runtime().block_on(async {
        let client = Client::start(
            fixture.profile(fixture.server_addr, 4),
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(verifier.clone()),
        )
        .unwrap();
        let sent = payload(256 * 1024, 0x11);
        let (echoed, report) = echo_through(&client, sent.clone()).await;
        assert_eq!(echoed, sent);
        assert_eq!(report.bytes_up, sent.len() as u64);
        assert_eq!(report.bytes_down, sent.len() as u64);
        assert!(
            verifier.calls.load(Ordering::Relaxed) >= 1,
            "the origin chain must be judged by the injected verifier"
        );
        client.shutdown();
    });
}

/// A local application that takes download bytes without waiting, like a flow in a
/// packet tunnel's own TCP stack. Every third offer it takes only half, so the
/// rest comes through the writer.
#[derive(Clone, Default)]
struct DirectApp {
    received: Arc<Mutex<Vec<u8>>>,
    offers: Arc<AtomicUsize>,
}

impl DirectApp {
    fn take(&self, bytes: &[u8]) -> usize {
        self.received.lock().unwrap().extend_from_slice(bytes);
        bytes.len()
    }
}

impl DirectWriter for DirectApp {
    fn write_now(&mut self, bytes: &[u8]) -> usize {
        let part = self.offers.fetch_add(1, Ordering::Relaxed) % 3 == 2;
        self.take(&bytes[..if part { bytes.len() / 2 } else { bytes.len() }])
    }
}

impl AsyncWrite for DirectApp {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(self.take(buf)))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl LocalWriter for DirectApp {
    fn direct(&self) -> Option<Box<dyn DirectWriter>> {
        Some(Box::new(self.clone()))
    }
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn a_direct_writer_gets_every_byte_once_and_the_report_counts_them() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        for memory in [MemoryProfile::Constrained, MemoryProfile::Standard] {
            let client = Client::start(
                fixture.profile(fixture.server_addr, 4),
                ClientOptions::default()
                    .with_memory(memory)
                    .with_cert_verifier(fixture.verifier()),
            )
            .unwrap();
            let sent = payload(1024 * 1024, 0x33);
            let (mut upload, relay_read) = tokio::io::duplex(64 * 1024);
            let app = DirectApp::default();
            let target = Target::Domain("echo.invalid".to_owned(), 7);
            let (report, ()) = timeout(Duration::from_secs(30), async {
                tokio::join!(client.relay_tcp(target, relay_read, app.clone()), async {
                    upload.write_all(&sent).await.unwrap();
                    upload.shutdown().await.unwrap();
                })
            })
            .await
            .expect("relay did not finish in time");
            assert_eq!(report.unwrap().bytes_down, sent.len() as u64);
            assert!(*app.received.lock().unwrap() == sent);
            assert!(app.offers.load(Ordering::Relaxed) > 3);
            client.shutdown();
        }
    });
}

#[test]
#[ignore = "requires loopback TCP/UDP sockets and a shipped server binary"]
fn constrained_client_relays_concurrent_streams_over_quic_mux() {
    use parallax::client::runtime::ClientRuntimeError;
    use std::process::{Child, Command, Stdio};

    struct ServerChild(Child);

    impl Drop for ServerChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let server_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let pki = generate_pki();
    let keys = ServerKeys::generate();
    let (origin, echo) = server_runtime
        .block_on(async { (spawn_origin(rustls_config(&pki)).await, spawn_echo().await) });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("server.toml");
    let replay_cache = toml::Value::String(
        dir.path()
            .join("parallax-replay.cache")
            .to_str()
            .unwrap()
            .to_owned(),
    );
    write_private_file(
        &config,
        format!(
            r#"mode = "server"
[crypto]
psk = "{}"
[traffic]
max_concurrent_streams = 4
[udp]
enabled = true
probe_timeout_ms = 3000
[server]
listen = "127.0.0.1:0"
fallback_addr = "{origin}"
data_target = "{echo}"
private_key = "{}"
identity_secret_key = "{}"
replay_cache_path = {replay_cache}
authorized_sni = ["{SNI}"]
"#,
            keys.primary_psk.as_str(),
            STANDARD.encode(keys.x25519.private),
            STANDARD.encode(keys.identity_secret.as_slice()),
        )
        .as_bytes(),
    );
    let log = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
    // The full server entry point binds the QUIC carrier in a separate process.
    // Its process-wide setup must stay out of the embedding host.
    let mut server = ServerChild(
        Command::new(env!("CARGO_BIN_EXE_plx"))
            .args(["serve", "--config"])
            .arg(config)
            .env("XDG_RUNTIME_DIR", dir.path())
            .env("RUST_LOG", "parallax::handshake::server=debug")
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.as_file().try_clone().unwrap()))
            .stderr(Stdio::from(log.as_file().try_clone().unwrap()))
            .spawn()
            .unwrap(),
    );
    let read_log = || std::fs::read_to_string(log.path()).unwrap();
    let verifier = Arc::new(TestCaVerifier {
        ca_der: pki.ca_der,
        calls: AtomicUsize::new(0),
    });
    client_runtime().block_on(async {
        let server_addr = timeout(Duration::from_secs(10), async {
            loop {
                let logs = read_log();
                if let Some(addr) = logs.lines().find_map(|line| {
                    line.split_once("ParallaX server listening on ")
                        .and_then(|(_, suffix)| suffix.split_whitespace().next())
                }) {
                    return addr.parse::<SocketAddr>().unwrap();
                }
                assert!(server.0.try_wait().unwrap().is_none(), "{logs}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("loopback server did not start: {}", read_log()));
        assert!(server_addr.ip().is_loopback());
        let profile = profile_toml(&server_addr.to_string(), &keys, 4)
            + "\n[udp]\nenabled = true\nprobe_timeout_ms = 3000\n";
        let client = Client::start(
            ClientProfile::from_toml_str(&profile).unwrap(),
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(verifier.clone()),
        )
        .unwrap();

        // Cross the constrained QUIC stream window while a smaller stream is active.
        let bulk = payload(2 * 1024 * 1024 + 37, 0x11);
        let small = payload(32 * 1024 + 5, 0x52);
        let (bulk_result, small_result) = tokio::join!(
            echo_through(&client, bulk.clone()),
            echo_through(&client, small.clone()),
        );
        for (sent, (echoed, report)) in [(bulk, bulk_result), (small, small_result)] {
            assert_eq!(echoed, sent);
            assert_eq!(report.bytes_up, sent.len() as u64);
            assert_eq!(report.bytes_down, sent.len() as u64);
        }
        let logs = read_log();
        assert!(
            logs.contains("ParallaX mux-over-QUIC data mode started"),
            "{logs}"
        );
        assert!(!logs.contains("ParallaX mux data mode started"), "{logs}");
        assert!(verifier.calls.load(Ordering::Relaxed) >= 1);

        let (mut app, relay_side) = tokio::io::duplex(128);
        let (relay_read, relay_write) = tokio::io::split(relay_side);
        let relay = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .relay_tcp(
                        Target::Domain("echo.invalid".to_owned(), 7),
                        relay_read,
                        relay_write,
                    )
                    .await
            }
        });
        app.write_all(b"open").await.unwrap();
        let mut echoed = [0; 4];
        timeout(Duration::from_secs(5), app.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"open");
        let log_start = read_log().len();
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(5), async {
            while !read_log()[log_start..].lines().any(|line| {
                line.contains("mux-over-QUIC substream ended") && line.contains("reset")
            }) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("canceling a live embedded QUIC relay must reset the server substream");

        for seed in [0x5b, 0x5c] {
            let (app, relay, writer_aborted) = start_backpressured_relay(&client).await;
            let quic_started = "ParallaX mux-over-QUIC data mode started";
            let carriers_before = read_log().matches(quic_started).count();
            std::thread::scope(|scope| {
                scope.spawn(|| client.network_changed()).join().unwrap();
            });
            let ended = timeout(Duration::from_secs(2), relay)
                .await
                .expect("a path change must wake the backpressured QUIC relay")
                .unwrap();
            assert!(
                matches!(&ended, Err(EmbedError::Relay(ClientRuntimeError::Io(err)))
                    if err.kind() == ErrorKind::ConnectionReset),
                "{ended:?}"
            );
            assert_writer_aborted(writer_aborted).await;
            drop(app);

            let sent = payload(32 * 1024 + 5, seed);
            let (echoed, report) = echo_through(&client, sent.clone()).await;
            assert_eq!(echoed, sent);
            assert_eq!(report.bytes_up, sent.len() as u64);
            assert_eq!(report.bytes_down, sent.len() as u64);
            let logs = read_log();
            assert!(
                logs.matches(quic_started).count() > carriers_before,
                "new traffic must use a replacement QUIC carrier: {logs}"
            );
            assert!(!logs.contains("ParallaX mux data mode started"), "{logs}");
        }

        let (app, relay, writer_aborted) = start_backpressured_relay(&client).await;
        let logs = read_log();
        assert!(!logs.contains("ParallaX mux data mode started"), "{logs}");
        server.0.kill().unwrap();
        let result = timeout(Duration::from_secs(2), relay)
            .await
            .expect("parked TCP control closure must wake the backpressured QUIC relay")
            .unwrap();
        assert!(
            matches!(&result, Err(EmbedError::Relay(ClientRuntimeError::Io(err)))
                if err.kind() == ErrorKind::ConnectionReset),
            "{result:?}"
        );
        assert_writer_aborted(writer_aborted).await;
        drop(app);
        client.shutdown();
        assert_eq!(wait_for_no_alive_tasks().await, 0);
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn constrained_client_relays_in_both_hardened_pq_modes() {
    for mode in [PqMode::Frodo, PqMode::High] {
        let fixture = Fixture::start_with_pq_mode(mode);
        client_runtime().block_on(async {
            let client = Client::start(
                fixture.profile(fixture.server_addr, 4),
                ClientOptions::default()
                    .with_memory(MemoryProfile::Constrained)
                    .with_cert_verifier(fixture.verifier()),
            )
            .unwrap();
            let sent = payload(32 * 1024, 0x54);
            let (echoed, report) = echo_through(&client, sent.clone()).await;
            assert_eq!(echoed, sent, "{mode:?}");
            assert_eq!(report.bytes_down, sent.len() as u64, "{mode:?}");
            client.shutdown();
        });
    }
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn tcp_data_aead_pin_accepts_the_selected_cipher_and_rejects_the_other() {
    for (selected, other) in [
        (DataAeadPolicy::Aes256Gcm, DataAeadPolicy::ChaCha20Poly1305),
        (DataAeadPolicy::ChaCha20Poly1305, DataAeadPolicy::Aes256Gcm),
    ] {
        let fixture = Fixture::start_with_crypto(PqMode::Legacy, selected);
        let text = profile_toml(&fixture.server_addr.to_string(), &fixture.keys, 4);
        client_runtime().block_on(async {
            let start_client = |data_aead: DataAeadPolicy| {
                let pinned = text.replace(
                    "[client]\n",
                    &format!("[client]\ndata_aead = \"{}\"\n", data_aead.as_str()),
                );
                Client::start(
                    ClientProfile::from_toml_str(&pinned).unwrap(),
                    ClientOptions::default().with_cert_verifier(fixture.verifier()),
                )
                .unwrap()
            };

            let client = start_client(selected);
            let sent = payload(32 * 1024, 0x54);
            let (echoed, report) = echo_through(&client, sent.clone()).await;
            assert_eq!(echoed, sent);
            assert_eq!(report.bytes_down, sent.len() as u64);
            client.shutdown();

            let client = start_client(other);
            let (_app, relay_side) = tokio::io::duplex(1024);
            let (read, write) = tokio::io::split(relay_side);
            let result = timeout(
                Duration::from_secs(30),
                client.relay_tcp(Target::Domain("echo.invalid".to_owned(), 7), read, write),
            )
            .await
            .expect("an AEAD policy mismatch must fail promptly");
            assert!(matches!(
                result,
                Err(EmbedError::Relay(ClientRuntimeError::Handshake(
                    ClientHandshakeError::DataAeadPolicy { selected: actual, required },
                ))) if Some(actual) == selected.pinned_suite() && Some(required) == other.pinned_suite()
            ), "{result:?}");
            client.shutdown();
        });
    }
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn high_security_server_rejects_a_frodo_client_with_the_same_mldsa_pin() {
    let fixture = Fixture::start_with_pq_mode(PqMode::High);
    let high_profile = profile_toml(&fixture.server_addr.to_string(), &fixture.keys, 4);
    let lower_profile = high_profile
        .replace("pq_mode = \"absolute\"", "pq_mode = \"fortress\"")
        // Give the lower-tier client the same effective PSK to exercise the
        // mode check after carrier authentication, rather than a PSK mismatch.
        .replace(
            fixture.keys.primary_psk.as_str(),
            &STANDARD.encode(fixture.keys.effective_psk.as_slice()),
        )
        .replace(
            &STANDARD.encode(&fixture.keys.identity_public),
            &STANDARD.encode(&fixture.keys.identity_public[..mldsa::public_key_bytes()]),
        );
    let verifier = fixture.verifier();
    client_runtime().block_on(async {
        let client = Client::start(
            ClientProfile::from_toml_str(&lower_profile).unwrap(),
            ClientOptions::default().with_cert_verifier(verifier.clone()),
        )
        .unwrap();
        let (_app, relay_side) = tokio::io::duplex(1024);
        let (read, write) = tokio::io::split(relay_side);
        let result = timeout(
            Duration::from_secs(30),
            client.relay_tcp(Target::Domain("echo.invalid".to_owned(), 7), read, write),
        )
        .await
        .expect("a mode mismatch must fail promptly");
        assert!(matches!(result, Err(EmbedError::Relay(_))), "{result:?}");
        assert!(verifier.calls.load(Ordering::Relaxed) >= 1);
        client.shutdown();
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn absolute_server_rejects_the_wrong_second_key() {
    let fixture = Fixture::start_with_pq_mode(PqMode::High);
    let profile = profile_toml(&fixture.server_addr.to_string(), &fixture.keys, 4);
    let mut wrong_key = *ABSOLUTE_TEST_KEY;
    wrong_key[0] ^= 1;
    let profile =
        ClientProfile::from_toml_str_with_absolute_key(&profile, &physical_key_toml(&wrong_key))
            .unwrap();
    client_runtime().block_on(async {
        let client = Client::start(
            profile,
            ClientOptions::default().with_cert_verifier(fixture.verifier()),
        )
        .unwrap();
        let (_app, relay_side) = tokio::io::duplex(1024);
        let (read, write) = tokio::io::split(relay_side);
        let result = timeout(
            Duration::from_secs(30),
            client.relay_tcp(Target::Domain("echo.invalid".to_owned(), 7), read, write),
        )
        .await
        .expect("a different second key must fail promptly");
        assert!(matches!(result, Err(EmbedError::Relay(_))), "{result:?}");
        client.shutdown();
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn sixty_four_concurrent_streams_keep_their_bytes_apart() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        let client = Client::start(
            fixture.profile(fixture.server_addr, 8),
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(fixture.verifier()),
        )
        .unwrap();
        let mut streams = tokio::task::JoinSet::new();
        for seed in 0..64_u8 {
            let client = client.clone();
            streams.spawn(async move {
                let sent = payload(24 * 1024 + seed as usize * 97, seed);
                let (echoed, _) = echo_through(&client, sent.clone()).await;
                assert_eq!(echoed, sent, "stream {seed} got another stream's bytes");
            });
        }
        while let Some(joined) = streams.join_next().await {
            joined.unwrap();
        }
        client.shutdown();
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn a_rejecting_verifier_fails_the_relay() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        let client = Client::start(
            fixture.profile(fixture.server_addr, 4),
            ClientOptions::default().with_cert_verifier(Arc::new(RejectingVerifier)),
        )
        .unwrap();
        let (_app, relay_side) = tokio::io::duplex(1024);
        let (read, write) = tokio::io::split(relay_side);
        let result = timeout(
            Duration::from_secs(30),
            client.relay_tcp(Target::Domain("echo.invalid".to_owned(), 7), read, write),
        )
        .await
        .expect("a rejected origin must fail promptly");
        let err = result.expect_err("an untrusted origin must not carry data");
        assert!(
            err.to_string()
                .contains("rejected by the host trust policy"),
            "{err}"
        );
        client.shutdown();
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn network_change_ends_live_sessions_and_the_client_keeps_working() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        let client = Client::start(
            fixture.profile(fixture.server_addr, 4),
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(fixture.verifier()),
        )
        .unwrap();
        // A stream that stays open across the change.
        let (mut app, relay_side) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(relay_side);
        let held = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .relay_tcp(Target::Domain("echo.invalid".to_owned(), 7), read, write)
                    .await
            }
        });
        app.write_all(b"before").await.unwrap();
        let mut echoed = [0_u8; 6];
        timeout(Duration::from_secs(30), app.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"before");

        client.network_changed();
        let ended = timeout(Duration::from_secs(5), held)
            .await
            .expect("a stream on a retired session must end promptly")
            .unwrap();
        assert!(
            ended.is_err(),
            "the held stream must fail, not finish cleanly"
        );

        let sent = payload(64 * 1024, 0x5C);
        let (echoed, _) = echo_through(&client, sent.clone()).await;
        assert_eq!(
            echoed, sent,
            "a new session serves traffic after the change"
        );
        client.shutdown();
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn network_change_ends_a_backpressured_tcp_relay() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        let client = Client::start(
            fixture.profile(fixture.server_addr, 4),
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(fixture.verifier()),
        )
        .unwrap();
        let (app, relay, writer_aborted) = start_backpressured_relay(&client).await;
        client.network_changed();
        let ended = timeout(Duration::from_secs(2), relay)
            .await
            .expect("a path change must wake the backpressured TCP relay")
            .unwrap();
        assert!(matches!(ended, Err(EmbedError::Relay(_))), "{ended:?}");
        assert_writer_aborted(writer_aborted).await;
        drop(app);

        let sent = payload(32 * 1024 + 5, 0x5d);
        let (echoed, report) = echo_through(&client, sent.clone()).await;
        assert_eq!(echoed, sent);
        assert_eq!(report.bytes_up, sent.len() as u64);
        assert_eq!(report.bytes_down, sent.len() as u64);

        client.shutdown();
        assert_eq!(wait_for_no_alive_tasks().await, 0);
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn shutdown_leaves_no_live_task_on_the_host_runtime() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        assert_eq!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks(),
            0
        );
        let client = Client::start(
            fixture.profile(fixture.server_addr, 4),
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(fixture.verifier()),
        )
        .unwrap();
        let (echoed, _) = echo_through(&client, b"ping".to_vec()).await;
        assert_eq!(echoed, b"ping");
        assert!(
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
                > 0,
            "a live session runs tasks"
        );

        client.shutdown();
        assert!(client.is_shut_down());
        assert_eq!(
            wait_for_no_alive_tasks().await,
            0,
            "nothing may survive shutdown"
        );
        let (_app, relay_side) = tokio::io::duplex(1024);
        let (read, write) = tokio::io::split(relay_side);
        let after = client
            .relay_tcp(Target::Domain("echo.invalid".to_owned(), 7), read, write)
            .await;
        assert!(matches!(after, Err(EmbedError::Shutdown)), "{after:?}");
        drop(client);
        assert_eq!(wait_for_no_alive_tasks().await, 0);
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn dropping_the_last_client_shuts_it_down() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        let client = Client::start(
            fixture.profile(fixture.server_addr, 4),
            ClientOptions::default().with_cert_verifier(fixture.verifier()),
        )
        .unwrap();
        let (echoed, _) = echo_through(&client, b"pong".to_vec()).await;
        assert_eq!(echoed, b"pong");
        drop(client);
        assert_eq!(
            wait_for_no_alive_tasks().await,
            0,
            "no client task outlives the client"
        );
    });
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn cancelling_a_relay_mid_build_does_not_wedge_the_pool() {
    let fixture = Fixture::start();
    client_runtime().block_on(async {
        let client = Client::start(
            fixture.profile(fixture.gate_addr, 4),
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(fixture.verifier()),
        )
        .unwrap();
        // The first relay starts the pool's only build, which the gate freezes
        // before the camouflage handshake.
        let (_app, relay_side) = tokio::io::duplex(1024);
        let (read, write) = tokio::io::split(relay_side);
        let cancelled = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .relay_tcp(Target::Domain("echo.invalid".to_owned(), 7), read, write)
                    .await
            }
        });
        timeout(Duration::from_secs(10), fixture.gate_seen.notified())
            .await
            .expect("the build reached the gate");
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());

        // Release the frozen build; the next relay must not be stuck behind a
        // leaked build counter.
        fixture.gate_release.notify_waiters();
        let release_more = {
            let release = Arc::clone(&fixture.gate_release);
            tokio::spawn(async move {
                loop {
                    release.notify_waiters();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let sent = payload(8 * 1024, 0x2A);
        let (echoed, _) = echo_through(&client, sent.clone()).await;
        assert_eq!(echoed, sent);
        release_more.abort();
        client.shutdown();
    });
}

struct PartialBackpressuredState {
    expected: Vec<u8>,
    received: Vec<u8>,
    direct_remaining: usize,
    direct_taken: usize,
    async_remaining: usize,
    blocked: Arc<Notify>,
    repolled_after_block: usize,
    duplicate_detected: bool,
}

struct PartialDirect(Arc<Mutex<PartialBackpressuredState>>);

impl DirectWriter for PartialDirect {
    fn write_now(&mut self, bytes: &[u8]) -> usize {
        let mut state = self.0.lock().unwrap();
        let take = bytes.len().min(state.direct_remaining);
        if take == 0 {
            return 0;
        }
        let offset = state.received.len();
        if !state.expected[offset..].starts_with(&bytes[..take]) {
            state.duplicate_detected = true;
        }
        state.received.extend_from_slice(&bytes[..take]);
        state.direct_remaining -= take;
        state.direct_taken += take;
        take
    }
}

struct PartialBackpressuredWriter {
    enable_direct: bool,
    state: Arc<Mutex<PartialBackpressuredState>>,
    aborted: Option<oneshot::Sender<()>>,
}

impl AsyncWrite for PartialBackpressuredWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = self.state.lock().unwrap();
        let offset = state.received.len();
        if !state.expected[offset..].starts_with(buf) {
            state.duplicate_detected = true;
        }
        let take = buf.len().min(state.async_remaining);
        if take > 0 {
            state.received.extend_from_slice(&buf[..take]);
            state.async_remaining -= take;
            return Poll::Ready(Ok(take));
        }
        state.repolled_after_block += 1;
        state.blocked.notify_one();
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl LocalWriter for PartialBackpressuredWriter {
    fn direct(&self) -> Option<Box<dyn DirectWriter>> {
        self.enable_direct
            .then(|| Box::new(PartialDirect(Arc::clone(&self.state))) as Box<dyn DirectWriter>)
    }

    fn abort(mut self: Box<Self>) {
        if let Some(aborted) = self.aborted.take() {
            let _ = aborted.send(());
        }
    }
}

struct PartialBackpressuredRelay {
    _app: DuplexStream,
    relay: JoinHandle<Result<RelayReport, EmbedError>>,
    writer_aborted: oneshot::Receiver<()>,
    state: Arc<Mutex<PartialBackpressuredState>>,
}

async fn start_partial_backpressured_relay(
    client: &Client,
    sent: Vec<u8>,
    direct_limit: usize,
    async_limit: usize,
) -> PartialBackpressuredRelay {
    let (mut app, relay_read) = tokio::io::duplex(sent.len().max(1024));
    let (aborted, writer_aborted) = oneshot::channel();
    let blocked = Arc::new(Notify::new());
    let state = Arc::new(Mutex::new(PartialBackpressuredState {
        expected: sent.clone(),
        received: Vec::new(),
        direct_remaining: direct_limit,
        direct_taken: 0,
        async_remaining: async_limit,
        blocked: Arc::clone(&blocked),
        repolled_after_block: 0,
        duplicate_detected: false,
    }));
    let writer = PartialBackpressuredWriter {
        enable_direct: direct_limit > 0,
        state: Arc::clone(&state),
        aborted: Some(aborted),
    };
    let relay = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .relay_tcp(
                    Target::Domain("echo.invalid".to_owned(), 7),
                    relay_read,
                    writer,
                )
                .await
        }
    });
    timeout(Duration::from_secs(5), async {
        app.write_all(&sent).await.unwrap();
        blocked.notified().await;
    })
    .await
    .expect("live relay must reach partial-write backpressure");
    PartialBackpressuredRelay {
        _app: app,
        relay,
        writer_aborted,
        state,
    }
}

#[test]
#[ignore = "requires loopback TCP sockets"]
fn constrained_default_sixteen_streams_and_backpressured_carrier_drop_abort_cleanly() {
    let fixture = Fixture::start();
    let cut = Arc::new(Notify::new());
    let proxy_addr = fixture.spawn_cuttable_proxy(Arc::clone(&cut));
    let default_toml = profile_toml(&proxy_addr.to_string(), &fixture.keys, 4)
        .replace("[traffic]\nmax_concurrent_streams = 4\n", "");
    let profile = ClientProfile::from_toml_str(&default_toml).unwrap();
    assert_eq!(profile.max_concurrent_streams(), 16);

    client_runtime().block_on(async {
        let client = Client::start(
            profile,
            ClientOptions::default()
                .with_memory(MemoryProfile::Constrained)
                .with_cert_verifier(fixture.verifier()),
        )
        .unwrap();

        // (a) Default 16 concurrent streams relay cleanly on current_thread + Constrained.
        let mut streams = tokio::task::JoinSet::new();
        for seed in 0..16_u8 {
            let client = client.clone();
            streams.spawn(async move {
                let sent = payload(16 * 1024 + seed as usize * 67, seed);
                let (echoed, report) = echo_through(&client, sent.clone()).await;
                assert_eq!(echoed, sent, "stream {seed} mismatch");
                assert_eq!(report.bytes_up, sent.len() as u64);
                assert_eq!(report.bytes_down, sent.len() as u64);
            });
        }
        while let Some(joined) = streams.join_next().await {
            joined.unwrap();
        }

        // (b) Carrier drop aborts both a plain backpressured LocalWriter and a
        // DirectWriter + partial queued tail within the 2 s Reset drain grace
        // with zero duplicate bytes.
        let sent_plain = payload(2048, 0xA1);
        let sent_direct = payload(2048, 0xB2);
        let plain = start_partial_backpressured_relay(&client, sent_plain.clone(), 0, 32).await;
        let direct = start_partial_backpressured_relay(&client, sent_direct.clone(), 64, 32).await;

        cut.notify_waiters();

        for (label, stream, sent, expected_direct, expected_total) in [
            ("plain LocalWriter", plain, &sent_plain, 0_usize, 32_usize),
            (
                "DirectWriter + queued tail",
                direct,
                &sent_direct,
                64_usize,
                96_usize,
            ),
        ] {
            let PartialBackpressuredRelay {
                _app,
                relay,
                writer_aborted,
                state,
            } = stream;
            let ended = timeout(Duration::from_secs(5), relay)
                .await
                .unwrap_or_else(|_| panic!("{label} must abort promptly after carrier drop"))
                .unwrap();
            assert!(
                matches!(ended, Err(EmbedError::Relay(_))),
                "{label}: {ended:?}"
            );
            assert_writer_aborted(writer_aborted).await;
            let snapshot = state.lock().unwrap();
            assert_eq!(snapshot.direct_taken, expected_direct, "{label}");
            assert_eq!(
                snapshot.received.as_slice(),
                &sent[..expected_total],
                "{label}"
            );
            assert!(
                !snapshot.duplicate_detected,
                "{label}: pinned write_all must not duplicate already-written bytes"
            );
            assert!(
                snapshot.repolled_after_block >= 2,
                "{label}: expected Reset grace to repoll pinned write_all without restarting"
            );
            drop(snapshot);
            drop(_app);
        }

        // Recovery onto a fresh carrier succeeds, and network_changed() still
        // aborts a backpressured DirectWriter immediately (< 2 s Reset grace).
        let sent_net = payload(2048, 0xC3);
        let net = start_partial_backpressured_relay(&client, sent_net.clone(), 64, 32).await;
        client.network_changed();
        let PartialBackpressuredRelay {
            _app,
            relay,
            writer_aborted,
            state,
        } = net;
        let ended = timeout(Duration::from_millis(1500), relay)
            .await
            .expect("network_changed must abort backpressured DirectWriter immediately")
            .unwrap();
        assert!(matches!(ended, Err(EmbedError::Relay(_))), "{ended:?}");
        assert_writer_aborted(writer_aborted).await;
        {
            let snapshot = state.lock().unwrap();
            assert_eq!(snapshot.direct_taken, 64);
            assert_eq!(snapshot.received.as_slice(), &sent_net[..96]);
            assert!(!snapshot.duplicate_detected);
        }
        drop(_app);

        // (c) Error-path teardown + shutdown leaves zero alive tasks on the host runtime.
        client.shutdown();
        assert!(client.is_shut_down());
        assert_eq!(
            wait_for_no_alive_tasks().await,
            0,
            "error-path teardown + shutdown must leave zero alive tasks"
        );
    });
}
