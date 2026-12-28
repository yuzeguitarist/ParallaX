//! Local, deterministic loopback tests for mid-download disconnect handling and
//! bounded recovery across `MemoryProfile::Standard` and
//! `MemoryProfile::Constrained` (iOS).
//!
//! No external network access: uses an in-process rustls camouflage origin with
//! a throwaway `rcgen` CA and injected `ServerCertVerifier`, a loopback
//! deterministic 4 MiB byte-generator target with Range offset support, and a
//! controllable loopback TCP fault-injector proxy between client and server.
//!
//! Loopback tests are `#[ignore]`d per repository convention:
//!   cargo test --locked --test mid_download_recovery -- --ignored --test-threads=1 --nocapture

use std::collections::VecDeque;
use std::io::{self, Cursor, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use parallax::config::{DataAeadPolicy, ServerConfig, TrafficConfig, UdpConfig};
use parallax::crypto::{identity, pq::PqMode, session::X25519KeyPair};
use parallax::embed::{
    Client, ClientOptions, ClientProfile, EmbedError, LocalWriter, MemoryProfile, RelayReport,
    ServerCertVerifier, Target,
};
use parallax::handshake::server;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::timeout;
use zeroize::Zeroizing;

const PSK: &[u8; 32] = b"mid-download-recovery-012345678!";
const SNI: &str = "example.com";
const DOWNLOAD_LEN: usize = 4 * 1024 * 1024; // 4 MiB
const DISCONNECT_AT_WIRE_BYTES: usize = 1_625_292; // ~1.55 MiB

/// Position-encoded byte stream: any drop, duplicate, or offset shift is
/// immediately detected.
fn expected_byte(offset: usize) -> u8 {
    (offset % 251) as u8
}

fn verify_slice_matches(offset: usize, data: &[u8]) {
    for (i, &b) in data.iter().enumerate() {
        let pos = offset + i;
        let want = expected_byte(pos);
        assert_eq!(
            b, want,
            "byte mismatch at stream offset {pos} (slice index {i}): got {b:#04x}, expected {want:#04x}"
        );
    }
}

fn encode_range_request(offset: u64, len: u64) -> [u8; 16] {
    let mut buf = [0_u8; 16];
    buf[..8].copy_from_slice(&offset.to_be_bytes());
    buf[8..].copy_from_slice(&len.to_be_bytes());
    buf
}

// ---------------------------------------------------------------------------
// Throwaway loopback PKI + injected verifier (no global SSL_CERT_FILE).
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
        .push(DnType::CommonName, "ParallaX Recovery Test CA");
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

#[derive(Debug)]
struct TestCaVerifier {
    ca_der: CertificateDer<'static>,
}

impl ServerCertVerifier for TestCaVerifier {
    fn verify(
        &self,
        end_entity: &[u8],
        intermediates: &[&[u8]],
        server_name: &str,
        now_unix_secs: u64,
    ) -> Result<(), String> {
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

async fn spawn_origin(config: Arc<rustls::ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                let Ok(mut tls) = rustls::ServerConnection::new(config) else {
                    return;
                };
                let mut buf = vec![0_u8; 16 * 1024];
                loop {
                    while tls.wants_write() {
                        let mut out = Vec::new();
                        if tls.write_tls(&mut out).is_err() || stream.write_all(&out).await.is_err()
                        {
                            return;
                        }
                    }
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    if tls.read_tls(&mut Cursor::new(&buf[..n])).is_err()
                        || tls.process_new_packets().is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// Deterministic loopback Range target: reads 16-byte `(offset: u64 BE, len: u64 BE)`
/// and streams `expected_byte(offset + i)` for `i in 0..len`, then closes cleanly.
async fn spawn_range_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = [0_u8; 16];
                if stream.read_exact(&mut req).await.is_err() {
                    return;
                }
                let offset = u64::from_be_bytes(req[..8].try_into().unwrap()) as usize;
                let total_len = u64::from_be_bytes(req[8..].try_into().unwrap()) as usize;
                let mut sent = 0_usize;
                let mut chunk = vec![0_u8; 32 * 1024];
                while sent < total_len {
                    let take = (total_len - sent).min(chunk.len());
                    for (i, slot) in chunk[..take].iter_mut().enumerate() {
                        *slot = expected_byte(offset + sent + i);
                    }
                    if stream.write_all(&chunk[..take]).await.is_err() {
                        return;
                    }
                    sent += take;
                }
                // Wait for client half-close before sending server FIN: callers
                // that closed upload finish immediately, while backpressure tests
                // can hold upload open to stay mid-stream (no server Fin yet).
                let mut eof = [0_u8; 1];
                let _ = stream.read(&mut eof).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------
// Controllable loopback TCP fault-injector proxy.
// ---------------------------------------------------------------------------

enum FaultAction {
    PassThrough,
    /// Forward up to `bytes` of server->client wire bytes, then disconnect with
    /// TCP RST (`reset = true`) or a record-aligned clean TCP FIN (`reset = false`).
    DisconnectAfterS2C {
        bytes: usize,
        reset: bool,
    },
    /// Forward normally until `trigger` fires, then disconnect with RST or FIN.
    DisconnectOnSignal {
        trigger: Arc<Notify>,
        reset: bool,
    },
    /// Forward complete TLS records on server->client until `bytes` have passed,
    /// then forward only a partial prefix (`header_only` = 3B TLS header; false =
    /// 5B header + partial payload) of the next TLS ApplicationData record and
    /// silently blackhole both directions (no FIN, no RST) until `release` turns true.
    MidRecordBlackholeAfterS2C {
        bytes: usize,
        header_only: bool,
        blackholed: Arc<Notify>,
        release: watch::Receiver<bool>,
    },
}

fn set_abortive_linger(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

async fn spawn_fault_proxy(
    server_addr: SocketAddr,
    actions: Vec<FaultAction>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let queue = Arc::new(Mutex::new(VecDeque::from(actions)));
    tokio::spawn({
        let accepted = Arc::clone(&accepted);
        async move {
            while let Ok((mut client_leg, _)) = listener.accept().await {
                accepted.fetch_add(1, Ordering::Relaxed);
                let action = queue
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or(FaultAction::PassThrough);
                tokio::spawn(async move {
                    let Ok(mut server_leg) = TcpStream::connect(server_addr).await else {
                        return;
                    };
                    let _ = client_leg.set_nodelay(true);
                    let _ = server_leg.set_nodelay(true);
                    match action {
                        FaultAction::PassThrough => {
                            let _ = tokio::io::copy_bidirectional(&mut client_leg, &mut server_leg)
                                .await;
                        }
                        FaultAction::DisconnectAfterS2C { bytes, reset } => {
                            let (mut c_r, mut c_w) = client_leg.into_split();
                            let (mut s_r, mut s_w) = server_leg.into_split();
                            if reset {
                                let c2s = tokio::io::copy(&mut c_r, &mut s_w);
                                let s2c = async {
                                    let mut buf = vec![0_u8; 16 * 1024];
                                    let mut forwarded = 0_usize;
                                    while forwarded < bytes {
                                        let want = (bytes - forwarded).min(buf.len());
                                        match s_r.read(&mut buf[..want]).await {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                if c_w.write_all(&buf[..n]).await.is_err() {
                                                    break;
                                                }
                                                forwarded += n;
                                            }
                                        }
                                    }
                                };
                                tokio::select! {
                                    _ = c2s => {}
                                    _ = s2c => {}
                                }
                                set_abortive_linger(c_w.as_ref());
                                set_abortive_linger(s_w.as_ref());
                                c_w.forget();
                                s_w.forget();
                                drop(c_r);
                                drop(s_r);
                            } else {
                                // Record-aligned clean TCP FIN: forward whole TLS records until
                                // `bytes` have passed, send FIN on `c_w`, and drain `c_r` so
                                // unread reverse bulk-feedback bytes never synthesize a TCP RST.
                                let c2s = tokio::spawn(async move {
                                    let _ = tokio::io::copy(&mut c_r, &mut s_w).await;
                                    let _ = s_w.shutdown().await;
                                });
                                let mut forwarded = 0_usize;
                                let mut hdr = [0_u8; 5];
                                let mut body = Vec::new();
                                while forwarded < bytes && s_r.read_exact(&mut hdr).await.is_ok() {
                                    let payload_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                                    body.resize(payload_len, 0);
                                    if s_r.read_exact(&mut body).await.is_err() {
                                        break;
                                    }
                                    if c_w.write_all(&hdr).await.is_err()
                                        || c_w.write_all(&body).await.is_err()
                                    {
                                        break;
                                    }
                                    forwarded += 5 + payload_len;
                                }
                                let _ = c_w.shutdown().await;
                                drop(s_r);
                                let _ = timeout(Duration::from_secs(2), c2s).await;
                            }
                        }
                        FaultAction::DisconnectOnSignal { trigger, reset } => {
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut client_leg, &mut server_leg) => {}
                                _ = trigger.notified() => {
                                    if reset {
                                        set_abortive_linger(&client_leg);
                                        set_abortive_linger(&server_leg);
                                    } else {
                                        let _ = client_leg.shutdown().await;
                                        let _ = server_leg.shutdown().await;
                                    }
                                    drop(client_leg);
                                    drop(server_leg);
                                }
                            }
                        }
                        FaultAction::MidRecordBlackholeAfterS2C {
                            bytes,
                            header_only,
                            blackholed,
                            mut release,
                        } => {
                            let (mut c_r, mut c_w) = client_leg.into_split();
                            let (mut s_r, mut s_w) = server_leg.into_split();
                            let stop_c2s = Arc::new(Notify::new());
                            let c2s_task = tokio::spawn({
                                let stop_c2s = Arc::clone(&stop_c2s);
                                let mut release = release.clone();
                                async move {
                                    tokio::select! {
                                        _ = tokio::io::copy(&mut c_r, &mut s_w) => {}
                                        _ = stop_c2s.notified() => {
                                            // Keep sockets alive and silent until test cleanup.
                                            let _ = release.wait_for(|&done| done).await;
                                        }
                                    }
                                    drop((c_r, s_w));
                                }
                            });

                            let mut forwarded = 0_usize;
                            let mut hdr = [0_u8; 5];
                            let mut body = Vec::new();
                            let mut entered_blackhole = false;
                            while s_r.read_exact(&mut hdr).await.is_ok() {
                                let payload_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                                body.resize(payload_len, 0);
                                if s_r.read_exact(&mut body).await.is_err() {
                                    break;
                                }
                                if forwarded >= bytes && hdr[0] == 0x17 && payload_len >= 64 {
                                    // Forward either a 3-byte partial TLS header OR 5-byte header +
                                    // partial payload, then silently blackhole both directions.
                                    if header_only {
                                        let _ = c_w.write_all(&hdr[..3]).await;
                                    } else {
                                        let cut = (payload_len / 2).clamp(32, 512);
                                        let _ = c_w.write_all(&hdr).await;
                                        let _ = c_w.write_all(&body[..cut]).await;
                                    }
                                    let _ = c_w.flush().await;
                                    entered_blackhole = true;
                                    stop_c2s.notify_one();
                                    blackholed.notify_one();
                                    let _ = release.wait_for(|&done| done).await;
                                    break;
                                }
                                if c_w.write_all(&hdr).await.is_err()
                                    || c_w.write_all(&body).await.is_err()
                                {
                                    break;
                                }
                                forwarded += 5 + payload_len;
                            }
                            if !entered_blackhole {
                                stop_c2s.notify_one();
                            }
                            let _ = c2s_task.await;
                        }
                    }
                });
            }
        }
    });
    (addr, accepted)
}

// ---------------------------------------------------------------------------
// Server fixture (localized single `ServerConfig` constructor).
// ---------------------------------------------------------------------------

struct ServerKeys {
    x25519: X25519KeyPair,
    identity_public: Vec<u8>,
    identity_secret: Zeroizing<Vec<u8>>,
}

impl ServerKeys {
    fn generate() -> Self {
        let mut keys = identity::keypair();
        Self {
            x25519: X25519KeyPair::generate(),
            identity_public: std::mem::take(&mut keys.public),
            identity_secret: Zeroizing::new(std::mem::take(&mut keys.secret)),
        }
    }
}

fn build_server_config(
    origin: SocketAddr,
    target: SocketAddr,
    keys: &ServerKeys,
    replay_dir: &std::path::Path,
) -> ServerConfig {
    ServerConfig {
        pq_mode: PqMode::Legacy,
        data_aead: DataAeadPolicy::Auto,
        listen: "127.0.0.1:0".parse().unwrap(),
        fallback_addr: origin.to_string(),
        data_target: Some(target.to_string()),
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

async fn spawn_parallax_server(config: ServerConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = Arc::new(config);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                let traffic = TrafficConfig {
                    max_concurrent_streams: 4,
                    ..TrafficConfig::default()
                };
                let _ =
                    server::handle_connection(stream, &config, traffic, &UdpConfig::default(), PSK)
                        .await;
            });
        }
    });
    addr
}

struct TestHarness {
    _server_rt: tokio::runtime::Runtime,
    _replay_dir: tempfile::TempDir,
    proxy_addr: SocketAddr,
    accepted_carriers: Arc<AtomicUsize>,
    keys: ServerKeys,
    pki: Pki,
}

impl TestHarness {
    fn start(actions: Vec<FaultAction>) -> Self {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let pki = generate_pki();
        let keys = ServerKeys::generate();
        let replay_dir = tempfile::tempdir().unwrap();
        let (proxy_addr, accepted_carriers) = server_rt.block_on(async {
            let origin = spawn_origin(rustls_config(&pki)).await;
            let target = spawn_range_target().await;
            let config = build_server_config(origin, target, &keys, replay_dir.path());
            let server_addr = spawn_parallax_server(config).await;
            spawn_fault_proxy(server_addr, actions).await
        });
        Self {
            _server_rt: server_rt,
            _replay_dir: replay_dir,
            proxy_addr,
            accepted_carriers,
            keys,
            pki,
        }
    }

    fn client_profile(&self) -> ClientProfile {
        let toml = format!(
            "mode = \"client\"\n\
             [crypto]\n\
             psk = \"{psk}\"\n\
             [traffic]\n\
             max_concurrent_streams = 4\n\
             [client]\n\
             server_addr = \"{addr}\"\n\
             sni = \"{SNI}\"\n\
             server_public_key = \"{public}\"\n\
             server_identity_public_key = \"{identity}\"\n",
            psk = STANDARD.encode(PSK),
            addr = self.proxy_addr,
            public = STANDARD.encode(self.keys.x25519.public),
            identity = STANDARD.encode(&self.keys.identity_public),
        );
        ClientProfile::from_toml_str(&toml).unwrap()
    }

    fn verifier(&self) -> Arc<TestCaVerifier> {
        Arc::new(TestCaVerifier {
            ca_der: self.pki.ca_der.clone(),
        })
    }
}

fn client_runtime(profile: MemoryProfile) -> tokio::runtime::Runtime {
    match profile {
        MemoryProfile::Constrained => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        _ => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap(),
    }
}

// ---------------------------------------------------------------------------
// Custom LocalWriter helpers for verifying abort vs clean shutdown & backpressure.
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct AbortTrackingWriter {
    received: Arc<Mutex<Vec<u8>>>,
    aborted: Arc<AtomicBool>,
    shutdown_clean: Arc<AtomicBool>,
}

impl AsyncWrite for AbortTrackingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.received.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown_clean.store(true, Ordering::Release);
        Poll::Ready(Ok(()))
    }
}

impl LocalWriter for AbortTrackingWriter {
    fn abort(self: Box<Self>) {
        self.aborted.store(true, Ordering::Release);
    }
}

struct BackpressuredDownloadWriter {
    accept_remaining: usize,
    stalled: Arc<Notify>,
    notified: bool,
    aborted: Option<oneshot::Sender<()>>,
}

impl AsyncWrite for BackpressuredDownloadWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.accept_remaining > 0 {
            let take = buf.len().min(self.accept_remaining);
            self.accept_remaining -= take;
            return Poll::Ready(Ok(take));
        }
        if !self.notified {
            self.notified = true;
            self.stalled.notify_one();
        }
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl LocalWriter for BackpressuredDownloadWriter {
    fn abort(mut self: Box<Self>) {
        if let Some(tx) = self.aborted.take() {
            let _ = tx.send(());
        }
    }
}

async fn run_range_download(
    client: &Client,
    offset: usize,
    len: usize,
    wait: Duration,
) -> Result<(Result<RelayReport, EmbedError>, Vec<u8>, bool, bool), tokio::time::error::Elapsed> {
    let (mut app_upload, relay_read) = tokio::io::duplex(1024);
    let writer = AbortTrackingWriter::default();
    let writer_handle = writer.clone();
    let req = encode_range_request(offset as u64, len as u64);
    app_upload.write_all(&req).await.unwrap();
    app_upload.shutdown().await.unwrap();
    let outcome = timeout(
        wait,
        client.relay_tcp(
            Target::Domain("range.invalid".to_owned(), 80),
            relay_read,
            writer,
        ),
    )
    .await?;
    let bytes = std::mem::take(&mut *writer_handle.received.lock().unwrap());
    let aborted = writer_handle.aborted.load(Ordering::Acquire);
    let shutdown_clean = writer_handle.shutdown_clean.load(Ordering::Acquire);
    Ok((outcome, bytes, aborted, shutdown_clean))
}

// ---------------------------------------------------------------------------
// Non-ignored sanity test (always runs in CI allowlist).
// ---------------------------------------------------------------------------

#[test]
fn range_pattern_and_constrained_memory_budget_sanity() {
    let sample: Vec<u8> = (0..1024).map(expected_byte).collect();
    verify_slice_matches(0, &sample);
    verify_slice_matches(512, &sample[512..]);
    let constrained = MemoryProfile::Constrained.budget();
    assert!(
        constrained.stream_steady_bytes <= 4 * 1024,
        "{constrained:?}"
    );
    assert!(
        constrained.stream_peak_bytes <= 132 * 1024,
        "{constrained:?}"
    );
    assert!(constrained.session_bytes <= 257 * 1024, "{constrained:?}");
}

// ---------------------------------------------------------------------------
// Loopback repro tests.
// ---------------------------------------------------------------------------

/// Scenario 1: Active carrier disconnect (TCP RST and TCP FIN) at ~1.55 MiB of a
/// 4 MiB download, across both `Standard` and `Constrained` profiles.
///
/// Verifies:
/// - Download halts cleanly around ~1.55 MiB with `Err(EmbedError::Relay(_))`
///   and invokes `LocalWriter::abort()` (never silent truncation / clean EOF).
/// - Zero duplicate or corrupted bytes in the partial prefix.
/// - Immediate Range continuation `[received..4 MiB]` opens a fresh carrier and
///   completes the exact 4 MiB download byte-for-byte.
/// - CLI `OwnedWriteHalf` surfaces TCP RST (`ConnectionReset`) to the local peer.
#[test]
#[ignore = "requires loopback TCP sockets"]
fn active_carrier_disconnect_mid_4mb_download_recovers_via_range_without_duplication_or_truncation()
{
    for profile in [MemoryProfile::Standard, MemoryProfile::Constrained] {
        for reset in [true, false] {
            let mode = if reset { "RST" } else { "FIN" };
            let harness = TestHarness::start(vec![
                FaultAction::DisconnectAfterS2C {
                    bytes: DISCONNECT_AT_WIRE_BYTES,
                    reset,
                },
                FaultAction::PassThrough,
            ]);
            client_runtime(profile).block_on(async {
                let client = Client::start(
                    harness.client_profile(),
                    ClientOptions::default()
                        .with_memory(profile)
                        .with_cert_verifier(harness.verifier()),
                )
                .unwrap();

                let t0 = Instant::now();
                let (res1, part1, aborted1, clean1) =
                    run_range_download(&client, 0, DOWNLOAD_LEN, Duration::from_secs(15))
                        .await
                        .expect("active disconnect must fail promptly, not hang");
                let dt1 = t0.elapsed();
                eprintln!(
                    "[active-disconnect] profile={profile:?} mode={mode} part1_bytes={} ({:.2} MiB) elapsed={dt1:?} err={res1:?} aborted={aborted1} clean_shutdown={clean1}",
                    part1.len(),
                    part1.len() as f64 / (1024.0 * 1024.0),
                );
                assert!(
                    matches!(res1, Err(EmbedError::Relay(_))),
                    "mid-download {mode} must return Err(EmbedError::Relay), got {res1:?}"
                );
                assert!(
                    aborted1 && !clean1,
                    "mid-download {mode} must invoke LocalWriter::abort() and NOT clean shutdown"
                );
                assert!(
                    !part1.is_empty() && part1.len() < DOWNLOAD_LEN,
                    "expected partial download around ~1.55 MiB, got {} bytes",
                    part1.len()
                );
                verify_slice_matches(0, &part1);

                // Range continuation over fresh carrier #2.
                let remaining = DOWNLOAD_LEN - part1.len();
                let t1 = Instant::now();
                let (res2, part2, aborted2, clean2) =
                    run_range_download(&client, part1.len(), remaining, Duration::from_secs(15))
                        .await
                        .expect("Range continuation must finish promptly");
                let report2 = res2.expect("Range continuation on fresh carrier must succeed");
                eprintln!(
                    "[active-disconnect] profile={profile:?} mode={mode} part2_bytes={} total={} elapsed={:?} carriers={}",
                    part2.len(),
                    part1.len() + part2.len(),
                    t1.elapsed(),
                    harness.accepted_carriers.load(Ordering::Relaxed),
                );
                assert!(!aborted2 && clean2, "resumed download must close cleanly");
                assert_eq!(part2.len(), remaining);
                assert_eq!(report2.bytes_down, remaining as u64);
                verify_slice_matches(part1.len(), &part2);
                assert_eq!(part1.len() + part2.len(), DOWNLOAD_LEN);
                assert!(
                    harness.accepted_carriers.load(Ordering::Relaxed) >= 2,
                    "recovery must establish a fresh carrier session"
                );
                client.shutdown();
            });
        }
    }

    // CLI OwnedWriteHalf check: local TCP app must observe ConnectionReset (RST),
    // never silent EOF, on a mid-4MiB carrier disconnect.
    let harness = TestHarness::start(vec![FaultAction::DisconnectAfterS2C {
        bytes: DISCONNECT_AT_WIRE_BYTES,
        reset: true,
    }]);
    client_runtime(MemoryProfile::Standard).block_on(async {
        let client = Client::start(
            harness.client_profile(),
            ClientOptions::default()
                .with_memory(MemoryProfile::Standard)
                .with_cert_verifier(harness.verifier()),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (app, proxy) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut app = app.unwrap();
        let (proxy_read, proxy_write) = proxy.unwrap().0.into_split();
        let relay = tokio::spawn({
            let client = client.clone();
            async move {
                client
                    .relay_tcp(
                        Target::Domain("range.invalid".to_owned(), 80),
                        proxy_read,
                        proxy_write,
                    )
                    .await
            }
        });
        app.write_all(&encode_range_request(0, DOWNLOAD_LEN as u64))
            .await
            .unwrap();
        let mut received = Vec::new();
        let read_res = timeout(Duration::from_secs(15), app.read_to_end(&mut received))
            .await
            .expect("local TCP read must finish promptly");
        let err = read_res.expect_err("local TCP peer must see RST error, never silent EOF");
        assert_eq!(
            err.kind(),
            ErrorKind::ConnectionReset,
            "expected ConnectionReset on local TCP socket, got {err:?} after {} bytes",
            received.len()
        );
        assert!(
            !received.is_empty() && received.len() < DOWNLOAD_LEN,
            "expected partial prefix before RST, got {} bytes",
            received.len()
        );
        verify_slice_matches(0, &received);
        let relay_res = timeout(Duration::from_secs(5), relay)
            .await
            .expect("CLI relay task must finish promptly after RST")
            .unwrap();
        assert!(relay_res.is_err());
        client.shutdown();
    });
}

/// Scenario 2 (RC3): Backpressured local writer during mid-download carrier
/// disconnect. Requests a 64 KiB transfer with a 32 KiB writer stall so the
/// per-stream channel (depth 4 Constrained / 32 Standard) is NOT full, proving
/// teardown is driven strictly by the carrier drop (not local-stall reset) and
/// finishes inside the single 2s `CLIENT_MUX_STALL_RESET_GRACE` instead of 600s.
#[test]
#[ignore = "requires loopback TCP sockets"]
fn backpressured_local_writer_aborts_promptly_on_carrier_drop() {
    for profile in [MemoryProfile::Standard, MemoryProfile::Constrained] {
        let trigger = Arc::new(Notify::new());
        let harness = TestHarness::start(vec![
            FaultAction::DisconnectOnSignal {
                trigger: Arc::clone(&trigger),
                reset: true,
            },
            FaultAction::PassThrough,
        ]);
        client_runtime(profile).block_on(async {
            let client = Client::start(
                harness.client_profile(),
                ClientOptions::default()
                    .with_memory(profile)
                    .with_cert_verifier(harness.verifier()),
            )
            .unwrap();

            let (mut app_upload, relay_read) = tokio::io::duplex(1024);
            let stalled = Arc::new(Notify::new());
            let (aborted_tx, aborted_rx) = oneshot::channel();
            let writer = BackpressuredDownloadWriter {
                accept_remaining: 32 * 1024,
                stalled: Arc::clone(&stalled),
                notified: false,
                aborted: Some(aborted_tx),
            };
            let relay = tokio::spawn({
                let client = client.clone();
                async move {
                    client
                        .relay_tcp(
                            Target::Domain("range.invalid".to_owned(), 80),
                            relay_read,
                            writer,
                        )
                        .await
                }
            });
            // Keep response small (64 KiB = ~4 frames total, 2 already consumed) so
            // `stream_channel` stays below capacity on Constrained (4) & Standard (32),
            // isolating carrier-drop Reset wake from local-stall reader timeout.
            app_upload
                .write_all(&encode_range_request(0, 64 * 1024))
                .await
                .unwrap();
            // Hold `app_upload` open (no shutdown yet) so the target cannot finish
            // before we stall on the partial write; range target writes full 64 KiB
            // after reading the 16-byte request.

            timeout(Duration::from_secs(10), stalled.notified())
                .await
                .expect("download must reach local writer backpressure");

            let drop_at = Instant::now();
            trigger.notify_one();

            let relay_outcome = timeout(Duration::from_secs(6), relay).await;
            let elapsed = drop_at.elapsed();
            eprintln!(
                "[backpressured-carrier-drop] profile={profile:?} elapsed={elapsed:?} timed_out={}",
                relay_outcome.is_err()
            );
            let ended = relay_outcome
                .expect(
                    "RC3: backpressured download hung past 6s after carrier RST (600s idle hang)",
                )
                .unwrap();
            assert!(
                matches!(ended, Err(EmbedError::Relay(_))),
                "expected Err(EmbedError::Relay), got {ended:?}"
            );
            timeout(Duration::from_secs(2), aborted_rx)
                .await
                .expect("LocalWriter::abort must fire promptly")
                .expect("LocalWriter::abort must be called, not dropped");
            drop(app_upload);

            // Verify client pool immediately recovers on fresh carrier #2.
            let (res2, data2, aborted2, clean2) =
                run_range_download(&client, 0, 128 * 1024, Duration::from_secs(10))
                    .await
                    .expect("post-drop stream must complete promptly");
            assert!(res2.is_ok() && !aborted2 && clean2);
            assert_eq!(data2.len(), 128 * 1024);
            verify_slice_matches(0, &data2);
            assert!(
                harness.accepted_carriers.load(Ordering::Relaxed) >= 2,
                "post-drop recovery must build a fresh carrier"
            );
            client.shutdown();
        });
    }
}

/// Scenario 3 (RC2): Silent mid-record carrier blackhole at ~1.55 MiB of a
/// 4 MiB download (no FIN, no RST; partial TLS ApplicationData record delivered,
/// then link goes completely silent). Tests BOTH `Standard` (partial payload cut)
/// and `Constrained` (3-byte partial TLS header cut) against production
/// `MUX_CARRIER_DEAD_AFTER` (25s, vs the 600–660s idle hang on baseline), plus
/// exact byte-for-byte Range continuation on fresh carrier #2.
#[test]
#[ignore = "requires loopback TCP sockets"]
fn silent_mid_record_blackhole_mid_4mb_download_is_detected_in_bounded_time() {
    for (profile, header_only) in [
        (MemoryProfile::Standard, false),
        (MemoryProfile::Constrained, true),
    ] {
        let blackholed = Arc::new(Notify::new());
        let (release_tx, release_rx) = watch::channel(false);
        let harness = TestHarness::start(vec![
            FaultAction::MidRecordBlackholeAfterS2C {
                bytes: DISCONNECT_AT_WIRE_BYTES,
                header_only,
                blackholed: Arc::clone(&blackholed),
                release: release_rx,
            },
            FaultAction::PassThrough,
        ]);
        client_runtime(profile).block_on(async {
            let client = Client::start(
                harness.client_profile(),
                ClientOptions::default()
                    .with_memory(profile)
                    .with_cert_verifier(harness.verifier()),
            )
            .unwrap();

            let download = tokio::spawn({
                let client = client.clone();
                async move {
                    run_range_download(&client, 0, DOWNLOAD_LEN, Duration::from_secs(60)).await
                }
            });

            timeout(Duration::from_secs(15), blackholed.notified())
                .await
                .expect("fault proxy must reach ~1.55 MiB and enter mid-record blackhole");
            let stall_started = Instant::now();

            // Production `MUX_CARRIER_DEAD_AFTER` is 25s; allow 32s wall-clock ceiling
            // (far below the 600–660s idle hang).
            let bounded = timeout(Duration::from_secs(32), download).await;
            let elapsed = stall_started.elapsed();
            eprintln!(
                "[silent-mid-record-blackhole] profile={profile:?} header_only={header_only} elapsed_since_blackhole={elapsed:?} timed_out={}",
                bounded.is_err()
            );
            let _ = release_tx.send(true);
            let (res1, part1, aborted1, clean1) = bounded
                .expect(
                    "RC2: silent mid-record blackhole hung past 32s (production deadline is 25s)",
                )
                .unwrap()
                .expect("inner timeout should not fire first");
            assert!(
                matches!(res1, Err(EmbedError::Relay(_))),
                "mid-record blackhole must return Err(EmbedError::Relay), got {res1:?}"
            );
            assert!(
                aborted1 && !clean1,
                "mid-record blackhole must abort LocalWriter, never clean EOF"
            );
            assert!(!part1.is_empty() && part1.len() < DOWNLOAD_LEN);
            verify_slice_matches(0, &part1);

            // Recovery via Range continuation on carrier #2.
            let remaining = DOWNLOAD_LEN - part1.len();
            let (res2, part2, aborted2, clean2) =
                run_range_download(&client, part1.len(), remaining, Duration::from_secs(15))
                    .await
                    .expect("Range recovery after blackhole must succeed promptly");
            assert!(res2.is_ok() && !aborted2 && clean2);
            assert_eq!(part2.len(), remaining);
            verify_slice_matches(part1.len(), &part2);
            assert!(
                harness.accepted_carriers.load(Ordering::Relaxed) >= 2,
                "Range recovery after blackhole must establish a fresh carrier"
            );
            client.shutdown();
        });
    }
}
