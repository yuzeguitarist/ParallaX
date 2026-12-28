//! Controlled high-concurrency, backpressure, memory, and disconnect evaluation
//! for `max_concurrent_streams` = 4 vs 16 vs 32 across `MemoryProfile::Standard`
//! and `MemoryProfile::Constrained`.
//!
//! Pure loopback, deterministic, no external hosts: uses an in-process rustls
//! TLS 1.3 camouflage origin with a throwaway `rcgen` CA and injected
//! `ServerCertVerifier`, loopback targets, and a controllable loopback TCP
//! proxy/breaker.
//!
//! Run the loopback matrix with:
//!   cargo test --locked --test mux_concurrency_eval -- --ignored --test-threads=1 --nocapture

use std::io::{self, Cursor};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use parallax::config::{DataAeadPolicy, ServerConfig, TrafficConfig, UdpConfig};
use parallax::crypto::{identity, pq::PqMode, session::X25519KeyPair};
use parallax::embed::{
    Client, ClientOptions, ClientProfile, MemoryProfile, ServerCertVerifier, Target,
};
use parallax::handshake::server;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Barrier, Notify};
use tokio::task::JoinSet;
use tokio::time::timeout;
use zeroize::Zeroizing;

const PSK: &[u8; 32] = b"mux-eval-0123456789abcdef012345!";
const SNI: &str = "example.com";

// ---------------------------------------------------------------------------
// Non-ignored contract checks (run in regular CI without loopback sockets).
// ---------------------------------------------------------------------------

#[test]
fn memory_profile_budgets_stay_bounded_for_standard_and_constrained() {
    let standard = MemoryProfile::Standard.budget();
    let constrained = MemoryProfile::Constrained.budget();

    assert_eq!(constrained.stream_steady_bytes, 4 * 1024);
    assert!(constrained.stream_peak_bytes <= 132 * 1024);
    assert!(constrained.session_bytes <= 257 * 1024);
    assert_eq!(constrained.idle_sessions, 1);
    assert!(!constrained.crypto_pool_threads);

    assert!(standard.stream_peak_bytes > constrained.stream_peak_bytes);
    assert!(standard.session_bytes > constrained.session_bytes);
    assert_eq!(standard.idle_sessions, 2);
    assert!(standard.crypto_pool_threads);
}

#[test]
fn profile_accepts_candidate_stream_caps_4_16_and_32() {
    let keys = ServerKeys::generate();
    for cap in [4_u8, 16, 32] {
        let profile =
            ClientProfile::from_toml_str(&profile_toml("127.0.0.1:443", &keys, cap)).unwrap();
        assert_eq!(profile.max_concurrent_streams(), cap);
    }
}

// ---------------------------------------------------------------------------
// Loopback fixture helpers (all ServerConfig construction localized here).
// ---------------------------------------------------------------------------

struct ServerKeys {
    x25519: X25519KeyPair,
    identity_public: Vec<u8>,
    identity_secret: Zeroizing<Vec<u8>>,
    primary_psk: Zeroizing<String>,
    effective_psk: Zeroizing<Vec<u8>>,
}

impl ServerKeys {
    fn generate() -> Self {
        let mut keys = identity::keypair();
        Self {
            x25519: X25519KeyPair::generate(),
            identity_public: std::mem::take(&mut keys.public),
            identity_secret: Zeroizing::new(std::mem::take(&mut keys.secret)),
            primary_psk: Zeroizing::new(STANDARD.encode(PSK)),
            effective_psk: Zeroizing::new(PSK.to_vec()),
        }
    }
}

fn profile_toml(server_addr: &str, keys: &ServerKeys, max_streams: u8) -> String {
    format!(
        "mode = \"client\"\n\
         [crypto]\n\
         psk = \"{psk}\"\n\
         [traffic]\n\
         max_concurrent_streams = {max_streams}\n\
         [client]\n\
         server_addr = \"{server_addr}\"\n\
         sni = \"{SNI}\"\n\
         server_public_key = \"{public}\"\n\
         server_identity_public_key = \"{identity}\"\n",
        psk = keys.primary_psk.as_str(),
        public = STANDARD.encode(keys.x25519.public),
        identity = STANDARD.encode(&keys.identity_public),
    )
}

/// Single localized `ServerConfig` constructor for this evaluation target.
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

struct Pki {
    ca_der: CertificateDer<'static>,
    leaf_der: CertificateDer<'static>,
    leaf_key: PrivateKeyDer<'static>,
}

fn generate_pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(DnType::CommonName, "ParallaX mux eval CA");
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
        while let Ok((stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                let _ = serve_origin(stream, config).await;
            });
        }
    });
    addr
}

async fn serve_origin(mut stream: TcpStream, config: Arc<rustls::ServerConfig>) -> io::Result<()> {
    let mut tls = rustls::ServerConnection::new(config).map_err(io::Error::other)?;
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
        tls.process_new_packets().map_err(io::Error::other)?;
    }
}

/// Multi-mode loopback target selected by the first 4 bytes:
/// - `ECHO`: echoes all remaining bytes until client EOF, then closes write half.
/// - `SINK`: reads and counts all remaining bytes until EOF, then writes `OK!<8-byte u64 len>`.
/// - `SEND`: reads `<8-byte u64 len>` and streams deterministic bytes `(offset % 251)` then closes.
/// - `HOLD`: writes `RDY!`, waits for 4-byte `GO!!` from client, then writes `DONE` and closes.
async fn spawn_multi_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut mode = [0_u8; 4];
                if stream.read_exact(&mut mode).await.is_err() {
                    return;
                }
                match &mode {
                    b"ECHO" => {
                        let (mut r, mut w) = stream.into_split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                        let _ = w.shutdown().await;
                    }
                    b"SINK" => {
                        let (mut r, mut w) = stream.into_split();
                        let mut buf = vec![0_u8; 32 * 1024];
                        let mut total = 0_u64;
                        loop {
                            match r.read(&mut buf).await {
                                Ok(0) => break,
                                Ok(n) => total += n as u64,
                                Err(_) => return,
                            }
                        }
                        let mut reply = [0_u8; 11];
                        reply[..3].copy_from_slice(b"OK!");
                        reply[3..].copy_from_slice(&total.to_be_bytes());
                        let _ = w.write_all(&reply).await;
                        let _ = w.shutdown().await;
                    }
                    b"SEND" => {
                        let mut len_buf = [0_u8; 8];
                        if stream.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let total = u64::from_be_bytes(len_buf) as usize;
                        let mut offset = 0_usize;
                        let mut chunk = vec![0_u8; 32 * 1024];
                        while offset < total {
                            let take = (total - offset).min(chunk.len());
                            for (i, slot) in chunk[..take].iter_mut().enumerate() {
                                *slot = ((offset + i) % 251) as u8;
                            }
                            if stream.write_all(&chunk[..take]).await.is_err() {
                                return;
                            }
                            offset += take;
                        }
                        let _ = stream.shutdown().await;
                    }
                    b"HOLD" => {
                        if stream.write_all(b"RDY!").await.is_err() {
                            return;
                        }
                        let mut go = [0_u8; 4];
                        if stream.read_exact(&mut go).await.is_err() {
                            return;
                        }
                        if &go == b"GO!!" {
                            let _ = stream.write_all(b"DONE").await;
                            let _ = stream.shutdown().await;
                        }
                    }
                    _ => {}
                }
            });
        }
    });
    addr
}

/// Controllable loopback TCP proxy between client and server:
/// - Counts total accepted carriers (`sessions_built`) and forwarded c2s/s2c bytes.
/// - Optionally paces client->server and/or server->client bytes once enabled
///   (so handshakes run at full speed, then steady-state link pacing engages).
///   A paced direction holds no more than the [`LINK_CHUNK`] it forwards next, so that
///   what a request waits for is the sender's queue. Left to itself, the kernel would
///   queue a different amount in front of the link on every run.
/// - Optionally drops a specific carrier index when `kill_carrier` is triggered.
struct CarrierBreaker {
    addr: SocketAddr,
    sessions_built: Arc<AtomicUsize>,
    pacing_enabled: Arc<AtomicBool>,
    c2s_bytes: Arc<AtomicUsize>,
    s2c_bytes: Arc<AtomicUsize>,
    bytes_notify: Arc<Notify>,
    kill_signals: Arc<Mutex<Vec<Arc<Notify>>>>,
}

impl CarrierBreaker {
    async fn spawn(
        upstream: SocketAddr,
        c2s_bytes_per_sec: Option<usize>,
        s2c_bytes_per_sec: Option<usize>,
    ) -> Self {
        // Accepted sockets inherit the size, so it holds from the first byte on.
        let socket = link_socket(c2s_bytes_per_sec);
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1024).unwrap();
        let addr = listener.local_addr().unwrap();
        let sessions_built = Arc::new(AtomicUsize::new(0));
        let pacing_enabled = Arc::new(AtomicBool::new(false));
        let c2s_bytes = Arc::new(AtomicUsize::new(0));
        let s2c_bytes = Arc::new(AtomicUsize::new(0));
        let bytes_notify = Arc::new(Notify::new());
        let kill_signals: Arc<Mutex<Vec<Arc<Notify>>>> = Arc::new(Mutex::new(Vec::new()));

        let sessions_ref = Arc::clone(&sessions_built);
        let pacing_ref = Arc::clone(&pacing_enabled);
        let c2s_ref = Arc::clone(&c2s_bytes);
        let s2c_ref = Arc::clone(&s2c_bytes);
        let notify_ref = Arc::clone(&bytes_notify);
        let kills_ref = Arc::clone(&kill_signals);

        tokio::spawn(async move {
            while let Ok((client_leg, _)) = listener.accept().await {
                let _ = client_leg.set_nodelay(true);
                sessions_ref.fetch_add(1, Ordering::Relaxed);
                let kill = Arc::new(Notify::new());
                kills_ref.lock().unwrap().push(Arc::clone(&kill));
                let pacing = Arc::clone(&pacing_ref);
                let c2s_counter = Arc::clone(&c2s_ref);
                let s2c_counter = Arc::clone(&s2c_ref);
                let bytes_notify = Arc::clone(&notify_ref);
                tokio::spawn(async move {
                    let Ok(server_leg) = link_socket(s2c_bytes_per_sec).connect(upstream).await
                    else {
                        return;
                    };
                    let _ = server_leg.set_nodelay(true);
                    let (mut cr, mut cw) = client_leg.into_split();
                    let (mut sr, mut sw) = server_leg.into_split();

                    let c2s = paced_copy(
                        &mut cr,
                        &mut sw,
                        c2s_bytes_per_sec,
                        &pacing,
                        &c2s_counter,
                        &bytes_notify,
                    );
                    let s2c = paced_copy(
                        &mut sr,
                        &mut cw,
                        s2c_bytes_per_sec,
                        &pacing,
                        &s2c_counter,
                        &bytes_notify,
                    );

                    tokio::select! {
                        _ = async { tokio::join!(c2s, s2c) } => {}
                        _ = kill.notified() => {}
                    }
                });
            }
        });

        Self {
            addr,
            sessions_built,
            pacing_enabled,
            c2s_bytes,
            s2c_bytes,
            bytes_notify,
            kill_signals,
        }
    }

    fn sessions(&self) -> usize {
        self.sessions_built.load(Ordering::Relaxed)
    }

    fn enable_pacing(&self) {
        self.pacing_enabled.store(true, Ordering::Release);
    }

    fn c2s_forwarded(&self) -> usize {
        self.c2s_bytes.load(Ordering::Acquire)
    }

    fn s2c_forwarded(&self) -> usize {
        self.s2c_bytes.load(Ordering::Acquire)
    }

    async fn wait_c2s_delta(&self, baseline: usize, delta: usize) {
        let target = baseline + delta;
        loop {
            let notified = self.bytes_notify.notified();
            if self.c2s_bytes.load(Ordering::Acquire) >= target {
                return;
            }
            notified.await;
        }
    }

    async fn wait_s2c_delta(&self, baseline: usize, delta: usize) {
        let target = baseline + delta;
        loop {
            let notified = self.bytes_notify.notified();
            if self.s2c_bytes.load(Ordering::Acquire) >= target {
                return;
            }
            notified.await;
        }
    }

    fn kill_carrier(&self, index: usize) {
        let guard = self.kill_signals.lock().unwrap();
        if let Some(notify) = guard.get(index) {
            notify.notify_one();
        }
    }
}

/// How much a paced link forwards at a time.
const LINK_CHUNK: usize = 16 * 1024;
/// The segment size of a network path with an MTU of 1500 bytes. A segment of Linux's
/// loopback interface (64 KiB) would not fit into the window of a paced link, and the
/// sender would wait for its probe timer. On macOS it fits.
#[cfg(target_os = "linux")]
const LINK_MSS: u32 = 1460;

/// The socket that receives one direction of the link; see [`CarrierBreaker`].
fn link_socket(bytes_per_sec: Option<usize>) -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    if bytes_per_sec.is_some() {
        socket.set_recv_buffer_size(LINK_CHUNK as u32).unwrap();
        #[cfg(target_os = "linux")]
        socket2::SockRef::from(&socket)
            .set_tcp_mss(LINK_MSS)
            .unwrap();
    }
    socket
}

/// Deterministic token-bucket copy used to simulate realistic broadband/mobile
/// uplink or downlink rates (e.g. 2 MiB/s) once `enabled` turns true.
async fn paced_copy<R, W>(
    reader: &mut R,
    writer: &mut W,
    bytes_per_sec: Option<usize>,
    enabled: &AtomicBool,
    counter: &AtomicUsize,
    notify: &Notify,
) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0_u8; LINK_CHUNK];
    let mut window_start: Option<Instant> = None;
    let mut sent_in_window = 0_usize;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        if let Some(rate) = bytes_per_sec {
            if enabled.load(Ordering::Acquire) {
                let start = *window_start.get_or_insert_with(Instant::now);
                sent_in_window += n;
                let expected = Duration::from_secs_f64(sent_in_window as f64 / rate as f64);
                let elapsed = start.elapsed();
                if expected > elapsed {
                    tokio::time::sleep(expected - elapsed).await;
                }
            }
        }
        writer.write_all(&buf[..n]).await?;
        counter.fetch_add(n, Ordering::Release);
        notify.notify_waiters();
    }
}

fn build_client_runtime(memory: MemoryProfile) -> tokio::runtime::Runtime {
    match memory {
        // Match real iOS NetworkExtension (`EMBEDDING.md §2`) for Constrained.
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

struct EvalFixture {
    _server_rt: tokio::runtime::Runtime,
    _replay_dir: tempfile::TempDir,
    breaker: CarrierBreaker,
    keys: ServerKeys,
    pki: Pki,
}

impl EvalFixture {
    fn start(
        server_max_streams: u8,
        c2s_bytes_per_sec: Option<usize>,
        s2c_bytes_per_sec: Option<usize>,
    ) -> Self {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let pki = generate_pki();
        let keys = ServerKeys::generate();
        let replay_dir = tempfile::tempdir().unwrap();

        let breaker = server_rt.block_on(async {
            let origin = spawn_origin(rustls_config(&pki)).await;
            let target = spawn_multi_target().await;
            let config = Arc::new(build_server_config(
                origin,
                target,
                &keys,
                replay_dir.path(),
            ));
            let psk = Arc::new(keys.effective_psk.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let config = Arc::clone(&config);
                    let psk = Arc::clone(&psk);
                    tokio::spawn(async move {
                        let traffic = TrafficConfig {
                            max_concurrent_streams: server_max_streams,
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
            CarrierBreaker::spawn(server_addr, c2s_bytes_per_sec, s2c_bytes_per_sec).await
        });

        Self {
            _server_rt: server_rt,
            _replay_dir: replay_dir,
            breaker,
            keys,
            pki,
        }
    }

    fn start_client(&self, client_max_streams: u8, memory: MemoryProfile) -> Client {
        let profile = ClientProfile::from_toml_str(&profile_toml(
            &self.breaker.addr.to_string(),
            &self.keys,
            client_max_streams,
        ))
        .unwrap();
        let verifier = Arc::new(TestCaVerifier {
            ca_der: self.pki.ca_der.clone(),
        });
        Client::start(
            profile,
            ClientOptions::default()
                .with_memory(memory)
                .with_cert_verifier(verifier),
        )
        .unwrap()
    }
}

fn current_rss_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return rest.split_whitespace().next()?.parse::<u64>().ok();
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn percentile(sorted: &[Duration], num: usize, den: usize) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = (sorted.len() * num)
        .div_ceil(den)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn profile_name(memory: MemoryProfile) -> &'static str {
    match memory {
        MemoryProfile::Standard => "Standard",
        MemoryProfile::Constrained => "Constrained",
        _ => "Other",
    }
}

async fn run_echo_stream(client: &Client, payload: Vec<u8>) -> Result<(Duration, usize), String> {
    let started = Instant::now();
    let (app, relay_side) = tokio::io::duplex(64 * 1024);
    let (relay_read, relay_write) = tokio::io::split(relay_side);
    let relay = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .relay_tcp(
                    Target::Domain("eval.invalid".to_owned(), 443),
                    relay_read,
                    relay_write,
                )
                .await
        }
    });

    let mut wire = Vec::with_capacity(4 + payload.len());
    wire.extend_from_slice(b"ECHO");
    wire.extend_from_slice(&payload);

    let (mut app_r, mut app_w) = tokio::io::split(app);
    let send = async {
        app_w.write_all(&wire).await.map_err(|e| e.to_string())?;
        app_w.shutdown().await.map_err(|e| e.to_string())
    };
    let mut got = Vec::with_capacity(payload.len());
    let recv = async {
        app_r
            .read_to_end(&mut got)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    };
    let (send_res, recv_res) = timeout(Duration::from_secs(30), async { tokio::join!(send, recv) })
        .await
        .map_err(|_| "stream timed out".to_owned())?;
    let relay_res = timeout(Duration::from_secs(30), relay)
        .await
        .map_err(|_| "relay join timed out".to_owned())?
        .map_err(|e| e.to_string())?;

    send_res?;
    recv_res?;
    relay_res.map_err(|e| e.to_string())?;

    if got != payload {
        return Err(format!(
            "echo payload mismatch: expected {} bytes, got {}",
            payload.len(),
            got.len()
        ));
    }
    Ok((started.elapsed(), payload.len()))
}

// ---------------------------------------------------------------------------
// (a) 64-stream mixed burst matrix: 4 vs 16 vs 32 x {Standard, Constrained}
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires loopback TCP sockets"]
fn mux_eval_matrix_4_vs_16_vs_32() {
    println!("\n=== (a) 64-stream mixed burst (48x 4KiB RPC + 16x 256KiB bulk, matching client==server cap) ===");
    println!(
        "{:<12} | {:>3} | {:>8} | {:>8} | {:>10} | {:>7} | {:>7} | {:>7} | {:>12} | {:>10}",
        "profile",
        "cap",
        "sessions",
        "failures",
        "MiB/s",
        "p50_ms",
        "p95_ms",
        "p99_ms",
        "rss_peak_KiB",
        "rss_d_KiB"
    );

    for memory in [MemoryProfile::Standard, MemoryProfile::Constrained] {
        for cap in [4_u8, 16, 32] {
            let fixture = EvalFixture::start(cap, None, None);
            let client_rt = build_client_runtime(memory);

            let rss_before = current_rss_kib().unwrap_or(0);
            let rss_peak = Arc::new(AtomicUsize::new(rss_before as usize));
            let rss_stop = Arc::new(AtomicBool::new(false));
            let wall_start = Instant::now();

            let (latencies, total_bytes, wave1_wall, wave1_sessions, failures, wave2_rss_peak) =
                client_rt.block_on(async {
                    let sampler = tokio::spawn({
                        let rss_peak = Arc::clone(&rss_peak);
                        let rss_stop = Arc::clone(&rss_stop);
                        async move {
                            while !rss_stop.load(Ordering::Relaxed) {
                                if let Some(rss) = current_rss_kib() {
                                    rss_peak.fetch_max(rss as usize, Ordering::Relaxed);
                                }
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    });

                    let client = fixture.start_client(cap, memory);
                    let run_wave = |client: Client, salt: usize| async move {
                        let mut set = JoinSet::new();
                        for i in 0..64_usize {
                            let client = client.clone();
                            let size = if i % 4 == 0 { 256 * 1024 } else { 4 * 1024 };
                            let payload: Vec<u8> = (0..size)
                                .map(|j: usize| ((j.wrapping_mul(31) ^ (i + salt)) & 0xff) as u8)
                                .collect();
                            set.spawn(async move { run_echo_stream(&client, payload).await });
                        }

                        let mut latencies = Vec::with_capacity(64);
                        let mut total_bytes = 0_usize;
                        let mut failures = Vec::new();
                        while let Some(joined) = set.join_next().await {
                            match joined.unwrap() {
                                Ok((dur, bytes)) => {
                                    latencies.push(dur);
                                    total_bytes += bytes * 2;
                                }
                                Err(err) => failures.push(err),
                            }
                        }
                        (latencies, total_bytes, failures)
                    };

                    let (latencies, total_bytes, mut failures) = run_wave(client.clone(), 0).await;
                    let wave1_wall = wall_start.elapsed();
                    let wave1_sessions = fixture.breaker.sessions();
                    let wave1_peak = rss_peak.load(Ordering::Relaxed) as u64;

                    // Second consecutive wave on the same client for cap=16 to verify RSS
                    // plateaus rather than growing across waves (bounded-memory check).
                    let wave2_rss_peak = if cap == 16 {
                        let (_, _, w2_failures) = run_wave(client.clone(), 64).await;
                        failures.extend(w2_failures);
                        Some((wave1_peak, rss_peak.load(Ordering::Relaxed) as u64))
                    } else {
                        None
                    };

                    rss_stop.store(true, Ordering::Relaxed);
                    let _ = sampler.await;
                    client.shutdown();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    (
                        latencies,
                        total_bytes,
                        wave1_wall,
                        wave1_sessions,
                        failures,
                        wave2_rss_peak,
                    )
                });

            let mut sorted = latencies;
            sorted.sort();
            let p50 = percentile(&sorted, 50, 100);
            let p95 = percentile(&sorted, 95, 100);
            let p99 = percentile(&sorted, 99, 100);
            let mib_s =
                (total_bytes as f64 / (1024.0 * 1024.0)) / wave1_wall.as_secs_f64().max(1e-6);
            let peak_kib = rss_peak.load(Ordering::Relaxed) as u64;
            let rss_delta = peak_kib.saturating_sub(rss_before);

            println!(
                "{:<12} | {:>3} | {:>8} | {:>8} | {:>10.2} | {:>7.1} | {:>7.1} | {:>7.1} | {:>12} | {:>10}",
                profile_name(memory),
                cap,
                wave1_sessions,
                failures.len(),
                mib_s,
                p50.as_secs_f64() * 1000.0,
                p95.as_secs_f64() * 1000.0,
                p99.as_secs_f64() * 1000.0,
                peak_kib,
                rss_delta,
            );

            assert!(
                failures.is_empty(),
                "profile={} cap={cap} had {} failures: {:?}",
                profile_name(memory),
                failures.len(),
                &failures[..failures.len().min(3)]
            );
            if current_rss_kib().is_none() {
                println!("  [plateau] not checked: RSS cannot be read on this platform");
            } else if let Some((w1, w2)) = wave2_rss_peak {
                println!(
                    "  [plateau] {} cap=16 wave1_peak={} KiB -> wave2_peak={} KiB (delta=+{} KiB)",
                    profile_name(memory),
                    w1,
                    w2,
                    w2.saturating_sub(w1),
                );
                // Wave 2 reuses pooled sessions and arenas; bounded growth (< 16 MiB)
                // verifies no per-stream leak across waves.
                assert!(
                    w2 <= w1 + 16 * 1024,
                    "profile={} cap=16 RSS grew unboundedly across waves: wave1={w1} KiB, wave2={w2} KiB",
                    profile_name(memory),
                );
            }
            drop(client_rt);
            drop(fixture);
        }
    }
}

// ---------------------------------------------------------------------------
// (b) Upload HoL saturation + mid-saturation cancel-purge (cap=16, 2 MiB/s c2s)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires loopback TCP sockets"]
fn mux_eval_upload_hol_saturation() {
    const CAP: u8 = 16;
    const UPLINK_BYTES_PER_SEC: usize = 2 * 1024 * 1024; // 2 MiB/s realistic uplink
    const BULK_UPLOAD_BYTES: usize = 3 * 1024 * 1024; // 3 MiB bulk upload (~1.5s on 2 MiB/s link)

    println!("\n=== (b) Upload HoL saturation & cancel-purge (cap=16, 2 MiB/s c2s uplink, 1x 3MiB uploader + 15 RPCs) ===");
    println!(
        "{:<12} | {:<11} | {:>8} | {:>8} | {:>7} | {:>7} | {:>7} | {:>7}",
        "profile", "phase", "sessions", "failures", "p50_ms", "p95_ms", "p99_ms", "max_ms"
    );

    let mut hol_violations = Vec::new();
    for memory in [MemoryProfile::Standard, MemoryProfile::Constrained] {
        // Phase 1: sustained 3 MiB bulk uploader + 15 interactive RPCs on 1 session.
        {
            let fixture = EvalFixture::start(CAP, Some(UPLINK_BYTES_PER_SEC), None);
            let client_rt = build_client_runtime(memory);

            let (latencies, failures, sessions) = client_rt.block_on(async {
                let client = fixture.start_client(CAP, memory);

                // Warm 1 single session at full speed before enabling uplink pacing.
                run_echo_stream(&client, b"warm".to_vec()).await.unwrap();
                assert_eq!(fixture.breaker.sessions(), 1);
                let c2s_baseline = fixture.breaker.c2s_forwarded();
                fixture.breaker.enable_pacing();

                // Launch 1 bulk uploader on the warmed session.
                let bulk_handle = tokio::spawn({
                    let client = client.clone();
                    async move {
                        let (app, relay_side) = tokio::io::duplex(64 * 1024);
                        let (relay_read, relay_write) = tokio::io::split(relay_side);
                        let relay = tokio::spawn({
                            let client = client.clone();
                            async move {
                                client
                                    .relay_tcp(
                                        Target::Domain("bulk.invalid".to_owned(), 443),
                                        relay_read,
                                        relay_write,
                                    )
                                    .await
                            }
                        });
                        let (mut app_r, mut app_w) = tokio::io::split(app);
                        let send = async {
                            app_w.write_all(b"SINK").await?;
                            let chunk = vec![0xA5_u8; 32 * 1024];
                            let mut rem = BULK_UPLOAD_BYTES;
                            while rem > 0 {
                                let take = rem.min(chunk.len());
                                app_w.write_all(&chunk[..take]).await?;
                                rem -= take;
                            }
                            app_w.shutdown().await
                        };
                        let mut reply = [0_u8; 11];
                        let recv = app_r.read_exact(&mut reply);
                        let (s_res, r_res) = tokio::join!(send, recv);
                        s_res.unwrap();
                        r_res.unwrap();
                        relay.await.unwrap().unwrap();
                        assert_eq!(&reply[..3], b"OK!");
                        let got_len = u64::from_be_bytes(reply[3..11].try_into().unwrap());
                        assert_eq!(got_len as usize, BULK_UPLOAD_BYTES);
                    }
                });

                // Wait deterministically until >= 256 KiB of bulk traffic has traversed the
                // paced uplink (ensuring queues & link-bound fair batching are engaged).
                timeout(
                    Duration::from_secs(10),
                    fixture.breaker.wait_c2s_delta(c2s_baseline, 256 * 1024),
                )
                .await
                .expect("bulk uploader failed to reach saturation threshold");

                // Fire 15 small interactive echo RPCs while the bulk uploader saturates the session.
                let mut set = JoinSet::new();
                for i in 0..15_usize {
                    let client = client.clone();
                    set.spawn(async move {
                        let payload = vec![(i as u8) ^ 0x55; 256];
                        run_echo_stream(&client, payload).await
                    });
                }

                let mut latencies = Vec::with_capacity(15);
                let mut failures = Vec::new();
                while let Some(joined) = set.join_next().await {
                    match joined.unwrap() {
                        Ok((dur, _)) => latencies.push(dur),
                        Err(err) => failures.push(err),
                    }
                }

                timeout(Duration::from_secs(30), bulk_handle)
                    .await
                    .expect("bulk uploader timed out")
                    .unwrap();
                let sessions = fixture.breaker.sessions();
                client.shutdown();
                tokio::time::sleep(Duration::from_millis(50)).await;
                (latencies, failures, sessions)
            });

            let mut sorted = latencies;
            sorted.sort();
            let p50 = percentile(&sorted, 50, 100);
            let p95 = percentile(&sorted, 95, 100);
            let p99 = percentile(&sorted, 99, 100);
            let max = sorted.last().copied().unwrap_or(Duration::ZERO);

            println!(
                "{:<12} | {:<11} | {:>8} | {:>8} | {:>7.1} | {:>7.1} | {:>7.1} | {:>7.1}",
                profile_name(memory),
                "saturated",
                sessions,
                failures.len(),
                p50.as_secs_f64() * 1000.0,
                p95.as_secs_f64() * 1000.0,
                p99.as_secs_f64() * 1000.0,
                max.as_secs_f64() * 1000.0,
            );

            assert_eq!(sessions, 1, "all 16 streams must share 1 session");
            assert!(failures.is_empty(), "failures: {failures:?}");
            // Both Standard and Constrained must stay well below 250 ms p95 under 2 MiB/s
            // saturation (down from 1,392 ms Standard / 365 ms Constrained on baseline).
            if p95 >= Duration::from_millis(250) {
                hol_violations.push(format!(
                    "{} saturated: interactive p95 = {:.1} ms (expected < 250 ms)",
                    profile_name(memory),
                    p95.as_secs_f64() * 1000.0,
                ));
            }
            drop(client_rt);
            drop(fixture);
        }

        // Phase 2: cancel a saturating bulk uploader mid-flight and verify queued upload
        // frames are purged instead of blocking subsequent RPCs on the slow uplink.
        {
            let fixture = EvalFixture::start(CAP, Some(UPLINK_BYTES_PER_SEC), None);
            let client_rt = build_client_runtime(memory);

            let (latencies, failures, sessions, extra_c2s_bytes) = client_rt.block_on(async {
                let client = fixture.start_client(CAP, memory);
                run_echo_stream(&client, b"warm".to_vec()).await.unwrap();
                assert_eq!(fixture.breaker.sessions(), 1);
                let c2s_baseline = fixture.breaker.c2s_forwarded();
                fixture.breaker.enable_pacing();

                let bulk = tokio::spawn({
                    let client = client.clone();
                    async move {
                        let (app, relay_side) = tokio::io::duplex(64 * 1024);
                        let (r, w) = tokio::io::split(relay_side);
                        let relay = client.relay_tcp(
                            Target::Domain("bulk-cancel.invalid".to_owned(), 443),
                            r,
                            w,
                        );
                        let feed = async move {
                            let (_ar, mut aw) = tokio::io::split(app);
                            let _ = aw.write_all(b"SINK").await;
                            let chunk = vec![0x5A_u8; 32 * 1024];
                            for _ in 0..96 {
                                if aw.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                            std::future::pending::<()>().await;
                        };
                        tokio::select! {
                            _ = relay => {}
                            _ = feed => {}
                        }
                    }
                });

                timeout(
                    Duration::from_secs(10),
                    fixture.breaker.wait_c2s_delta(c2s_baseline, 256 * 1024),
                )
                .await
                .expect("cancel-purge bulk uploader failed to saturate");

                // Cancel bulk uploader -> `PurgeAndReset` drops queued upload frames.
                let at_cancel = fixture.breaker.c2s_forwarded();
                bulk.abort();
                let _ = bulk.await;

                // Immediately run 8 interactive RPCs on the SAME carrier.
                let mut set = JoinSet::new();
                for i in 0..8_usize {
                    let client = client.clone();
                    set.spawn(async move {
                        let payload = vec![(i as u8) ^ 0x22; 256];
                        run_echo_stream(&client, payload).await
                    });
                }
                let mut latencies = Vec::with_capacity(8);
                let mut failures = Vec::new();
                while let Some(joined) = set.join_next().await {
                    match joined.unwrap() {
                        Ok((dur, _)) => latencies.push(dur),
                        Err(err) => failures.push(err),
                    }
                }
                let extra_c2s = fixture.breaker.c2s_forwarded().saturating_sub(at_cancel);
                let sessions = fixture.breaker.sessions();
                client.shutdown();
                tokio::time::sleep(Duration::from_millis(50)).await;
                (latencies, failures, sessions, extra_c2s)
            });

            let mut sorted = latencies;
            sorted.sort();
            let p50 = percentile(&sorted, 50, 100);
            let p95 = percentile(&sorted, 95, 100);
            let p99 = percentile(&sorted, 99, 100);
            let max = sorted.last().copied().unwrap_or(Duration::ZERO);

            println!(
                "{:<12} | {:<11} | {:>8} | {:>8} | {:>7.1} | {:>7.1} | {:>7.1} | {:>7.1}",
                profile_name(memory),
                "cancelpurge",
                sessions,
                failures.len(),
                p50.as_secs_f64() * 1000.0,
                p95.as_secs_f64() * 1000.0,
                p99.as_secs_f64() * 1000.0,
                max.as_secs_f64() * 1000.0,
            );

            assert_eq!(
                sessions, 1,
                "post-cancel RPCs must reuse session #1 (no false SUSPECT)"
            );
            assert!(failures.is_empty(), "cancel-purge failures: {failures:?}");
            // Purged upload queue must not drain anywhere near the 3 MiB bulk payload.
            assert!(
                extra_c2s_bytes < 1024 * 1024,
                "cancelled bulk uploader drained {extra_c2s_bytes} B after abort"
            );
            if p95 >= Duration::from_millis(300) {
                hol_violations.push(format!(
                    "{} cancel-purge: interactive p95 = {:.1} ms (expected < 300 ms)",
                    profile_name(memory),
                    p95.as_secs_f64() * 1000.0,
                ));
            }
            drop(client_rt);
            drop(fixture);
        }
    }
    assert!(
        hol_violations.is_empty(),
        "RC1 upload HoL detected under 2 MiB/s uplink saturation: {}",
        hol_violations.join("; ")
    );
}

// ---------------------------------------------------------------------------
// (c) Churn & cancellation storm under matching client == server caps (RC2)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires loopback TCP sockets"]
fn mux_eval_churn_cancellation_matching_caps() {
    println!(
        "\n=== (c) Churn & cancellation storm with MATCHING client==server caps (6 Reset + 2 Fin rounds, parallel aborts) ==="
    );
    println!(
        "{:<12} | {:>3} | {:>8} | {:>10} | {:>17}",
        "profile", "cap", "sessions", "survivors", "survivor_failures"
    );

    let mut churn_violations = Vec::new();
    for memory in [MemoryProfile::Standard, MemoryProfile::Constrained] {
        for cap in [4_u8, 16, 32] {
            let fixture = EvalFixture::start(cap, None, None);
            let client_rt = build_client_runtime(memory);

            let (survivor_total, survivor_failures, sessions) = client_rt.block_on(async {
                let client = fixture.start_client(cap, memory);
                // Warm session #1 so churn exercises immediate slot reuse on a full session.
                run_echo_stream(&client, b"warm".to_vec()).await.unwrap();

                let mut total_survivors = 0_usize;
                let mut failures = Vec::new();
                let cap_usize = usize::from(cap);

                // 6 tight parallel-abort rounds: saturate 1 session to `cap` with HOLD streams,
                // abort ALL `cancel_handles` concurrently BEFORE awaiting them (maximizing the
                // Reset-then-Open race at cap=4, 16, and 32), then immediately fire replacement
                // echo survivors onto those just-freed slots on the SAME session.
                for round in 0..6_usize {
                    let cancel_count = cap_usize / 2;
                    let keep_count = cap_usize - cancel_count;
                    let ready_barrier = Arc::new(Barrier::new(cap_usize + 1));

                    let mut cancel_handles = Vec::with_capacity(cancel_count);
                    let mut keep_go_notifies = Vec::with_capacity(keep_count);
                    let mut keep_handles = JoinSet::new();

                    for slot in 0..cap_usize {
                        let client = client.clone();
                        let barrier = Arc::clone(&ready_barrier);
                        if slot < cancel_count {
                            let handle = tokio::spawn(async move {
                                let (app, relay_side) = tokio::io::duplex(16 * 1024);
                                let (r, w) = tokio::io::split(relay_side);
                                let relay = client.relay_tcp(
                                    Target::Domain("hold.invalid".to_owned(), 443),
                                    r,
                                    w,
                                );
                                let app_drive = async move {
                                    let (mut ar, mut aw) = tokio::io::split(app);
                                    let _ = aw.write_all(b"HOLD").await;
                                    let mut rdy = [0_u8; 4];
                                    if ar.read_exact(&mut rdy).await.is_ok() && &rdy == b"RDY!" {
                                        barrier.wait().await;
                                        std::future::pending::<()>().await;
                                    }
                                };
                                tokio::select! {
                                    _ = relay => {}
                                    _ = app_drive => {}
                                }
                            });
                            cancel_handles.push(handle);
                        } else {
                            let go = Arc::new(Notify::new());
                            keep_go_notifies.push(Arc::clone(&go));
                            keep_handles.spawn(async move {
                                let (app, relay_side) = tokio::io::duplex(16 * 1024);
                                let (r, w) = tokio::io::split(relay_side);
                                let relay = tokio::spawn(async move {
                                    client
                                        .relay_tcp(
                                            Target::Domain("hold.invalid".to_owned(), 443),
                                            r,
                                            w,
                                        )
                                        .await
                                });
                                let (mut ar, mut aw) = tokio::io::split(app);
                                timeout(Duration::from_secs(15), aw.write_all(b"HOLD"))
                                    .await
                                    .map_err(|_| "keeper write HOLD timed out".to_owned())?
                                    .map_err(|e| e.to_string())?;
                                let mut rdy = [0_u8; 4];
                                timeout(Duration::from_secs(15), ar.read_exact(&mut rdy))
                                    .await
                                    .map_err(|_| "keeper read RDY! timed out".to_owned())?
                                    .map_err(|e| e.to_string())?;
                                if &rdy != b"RDY!" {
                                    return Err("missing RDY!".to_owned());
                                }
                                barrier.wait().await;
                                timeout(Duration::from_secs(15), go.notified())
                                    .await
                                    .map_err(|_| "keeper go signal timed out".to_owned())?;
                                timeout(Duration::from_secs(15), aw.write_all(b"GO!!"))
                                    .await
                                    .map_err(|_| "keeper write GO!! timed out".to_owned())?
                                    .map_err(|e| e.to_string())?;
                                timeout(Duration::from_secs(15), aw.shutdown())
                                    .await
                                    .map_err(|_| "keeper shutdown timed out".to_owned())?
                                    .map_err(|e| e.to_string())?;
                                let mut done = [0_u8; 4];
                                timeout(Duration::from_secs(15), ar.read_exact(&mut done))
                                    .await
                                    .map_err(|_| "keeper read DONE timed out".to_owned())?
                                    .map_err(|e| e.to_string())?;
                                timeout(Duration::from_secs(15), relay)
                                    .await
                                    .map_err(|_| "keeper relay timed out".to_owned())?
                                    .map_err(|e| e.to_string())?
                                    .map_err(|e| e.to_string())?;
                                if &done != b"DONE" {
                                    return Err("missing DONE".to_owned());
                                }
                                Ok::<(), String>(())
                            });
                        }
                    }

                    // Wait until all `cap` streams are simultaneously live on the server.
                    timeout(Duration::from_secs(15), ready_barrier.wait())
                        .await
                        .expect("churn barrier timed out");

                    // Parallel abort: trigger all `Reset`s together before awaiting drops.
                    for h in &cancel_handles {
                        h.abort();
                    }
                    for h in cancel_handles {
                        let _ = h.await;
                    }

                    // Immediately launch replacement echo survivors onto those just-freed slots.
                    let mut replacements = JoinSet::new();
                    for j in 0..cancel_count {
                        let client = client.clone();
                        let payload = vec![((round * 37 + j) & 0xff) as u8; 8 * 1024];
                        replacements.spawn(async move { run_echo_stream(&client, payload).await });
                    }
                    total_survivors += cancel_count + keep_count;

                    for go in keep_go_notifies {
                        go.notify_one();
                    }

                    while let Some(res) = timeout(Duration::from_secs(20), replacements.join_next())
                        .await
                        .expect("replacement join timed out")
                    {
                        if let Err(err) = res.unwrap() {
                            failures.push(format!("round={round} replacement: {err}"));
                        }
                    }
                    while let Some(res) = timeout(Duration::from_secs(20), keep_handles.join_next())
                        .await
                        .expect("keeper join timed out")
                    {
                        if let Err(err) = res.unwrap() {
                            failures.push(format!("round={round} keeper: {err}"));
                        }
                    }
                }

                // 2 tight Fin-then-Open rounds: fill session #1 to `cap` with clean
                // completing streams, then immediately fire another full wave of `cap`
                // streams back-to-back onto the same session.
                for fin_round in 0..2_usize {
                    let mut wave = JoinSet::new();
                    for j in 0..cap_usize {
                        let client = client.clone();
                        let payload = vec![((fin_round * 53 + j) & 0xff) as u8; 4 * 1024];
                        wave.spawn(async move { run_echo_stream(&client, payload).await });
                    }
                    total_survivors += cap_usize;
                    while let Some(res) = timeout(Duration::from_secs(20), wave.join_next())
                        .await
                        .expect("fin-reuse wave timed out")
                    {
                        if let Err(err) = res.unwrap() {
                            failures.push(format!("fin_round={fin_round}: {err}"));
                        }
                    }
                }

                let sessions = fixture.breaker.sessions();
                client.shutdown();
                tokio::time::sleep(Duration::from_millis(50)).await;
                (total_survivors, failures, sessions)
            });

            println!(
                "{:<12} | {:>3} | {:>8} | {:>10} | {:>17}",
                profile_name(memory),
                cap,
                sessions,
                survivor_total,
                survivor_failures.len(),
            );

            assert_eq!(
                sessions,
                1,
                "profile={} cap={cap}: churn must reuse session #1 (got {sessions})",
                profile_name(memory),
            );
            if !survivor_failures.is_empty() {
                churn_violations.push(format!(
                    "{} cap={cap}: {}/{survivor_total} failed ({:?})",
                    profile_name(memory),
                    survivor_failures.len(),
                    &survivor_failures[..survivor_failures.len().min(2)],
                ));
            }
            drop(client_rt);
            drop(fixture);
        }
    }
    assert!(
        churn_violations.is_empty(),
        "RC2 spurious Reset under matching caps: {}",
        churn_violations.join("; "),
    );
}

// ---------------------------------------------------------------------------
// (d) Controlled mid-flight carrier disconnect blast radius & recovery
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires loopback TCP sockets"]
fn mux_eval_controlled_disconnect_4_vs_16_vs_32() {
    const TOTAL_STREAMS: usize = 64;

    println!("\n=== (d) Controlled mid-flight disconnect of carrier #0 (64 active streams, matching client==server cap) ===");
    println!(
        "{:<12} | {:>3} | {:>8} | {:>12} | {:>9} | {:>10} | {:>12}",
        "profile", "cap", "carriers", "blast_failed", "blast_pct", "fail_ms", "post_rec_err"
    );

    for memory in [MemoryProfile::Standard, MemoryProfile::Constrained] {
        for cap in [4_u8, 16, 32] {
            let fixture = EvalFixture::start(cap, None, None);
            let client_rt = build_client_runtime(memory);

            let (carriers_before, failed_count, survived_count, drain_elapsed, recovery_failures) =
                client_rt.block_on(async {
                    let client = fixture.start_client(cap, memory);
                    let ready_barrier = Arc::new(Barrier::new(TOTAL_STREAMS + 1));
                    let go = Arc::new(Notify::new());
                    let mut set = JoinSet::new();

                    for _ in 0..TOTAL_STREAMS {
                        let client = client.clone();
                        let barrier = Arc::clone(&ready_barrier);
                        let go = Arc::clone(&go);
                        set.spawn(async move {
                            let (app, relay_side) = tokio::io::duplex(16 * 1024);
                            let (r, w) = tokio::io::split(relay_side);
                            let relay = tokio::spawn(async move {
                                client
                                    .relay_tcp(Target::Domain("hold.invalid".to_owned(), 443), r, w)
                                    .await
                            });
                            let (mut ar, mut aw) = tokio::io::split(app);
                            if aw.write_all(b"HOLD").await.is_err() {
                                let _ = relay.await;
                                return false;
                            }
                            let mut rdy = [0_u8; 4];
                            if ar.read_exact(&mut rdy).await.is_err() || &rdy != b"RDY!" {
                                let _ = relay.await;
                                return false;
                            }
                            barrier.wait().await;
                            go.notified().await;
                            let _ = aw.write_all(b"GO!!").await;
                            let _ = aw.shutdown().await;
                            let mut done = [0_u8; 4];
                            let read_ok =
                                ar.read_exact(&mut done).await.is_ok() && &done == b"DONE";
                            let relay_ok = relay.await.is_ok_and(|res| res.is_ok());
                            read_ok && relay_ok
                        });
                    }

                    // Wait until all 64 streams are live across `64 / cap` carriers.
                    timeout(Duration::from_secs(20), ready_barrier.wait())
                        .await
                        .expect("disconnect barrier timed out");
                    let carriers_before = fixture.breaker.sessions();

                    // Kill ONLY carrier #0 mid-flight, then release all streams.
                    let kill_start = Instant::now();
                    fixture.breaker.kill_carrier(0);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    go.notify_waiters();

                    let mut survived = 0_usize;
                    let mut failed = 0_usize;
                    while let Some(joined) = timeout(Duration::from_secs(10), set.join_next())
                        .await
                        .expect("stream hung after controlled carrier disconnect")
                    {
                        if joined.unwrap() {
                            survived += 1;
                        } else {
                            failed += 1;
                        }
                    }
                    let drain_elapsed = kill_start.elapsed();

                    // Immediate post-disconnect recovery wave: 16 fresh streams must all succeed.
                    let mut recovery = JoinSet::new();
                    for i in 0..16_usize {
                        let client = client.clone();
                        let payload = vec![(i as u8) ^ 0x33; 4 * 1024];
                        recovery.spawn(async move { run_echo_stream(&client, payload).await });
                    }
                    let mut rec_failures = Vec::new();
                    while let Some(res) = recovery.join_next().await {
                        if let Err(err) = res.unwrap() {
                            rec_failures.push(err);
                        }
                    }

                    client.shutdown();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    (
                        carriers_before,
                        failed,
                        survived,
                        drain_elapsed,
                        rec_failures,
                    )
                });

            let blast_pct = (failed_count as f64 / TOTAL_STREAMS as f64) * 100.0;
            println!(
                "{:<12} | {:>3} | {:>8} | {:>4}/{:<7} | {:>8.1}% | {:>10.1} | {:>12}",
                profile_name(memory),
                cap,
                carriers_before,
                failed_count,
                TOTAL_STREAMS,
                blast_pct,
                drain_elapsed.as_secs_f64() * 1000.0,
                recovery_failures.len(),
            );

            assert_eq!(failed_count + survived_count, TOTAL_STREAMS);
            assert!(
                failed_count >= 1 && failed_count <= usize::from(cap),
                "profile={} cap={cap}: expected blast radius in 1..={cap}, got {failed_count}",
                profile_name(memory),
            );
            assert!(
                drain_elapsed < Duration::from_secs(5),
                "dropped carrier streams took too long to fail: {drain_elapsed:?}"
            );
            assert!(
                recovery_failures.is_empty(),
                "post-disconnect recovery failed for {} cap={cap}: {recovery_failures:?}",
                profile_name(memory),
            );
            drop(client_rt);
            drop(fixture);
        }
    }
}

// ---------------------------------------------------------------------------
// (e) Download HoL fairness & stalled-reader isolation (cap=16, 2 MiB/s s2c)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires loopback TCP sockets"]
fn mux_eval_download_hol_and_stalled_reader_isolation() {
    const CAP: u8 = 16;
    const DOWNLINK_BYTES_PER_SEC: usize = 2 * 1024 * 1024;
    const BULK_DOWNLOAD_BYTES: usize = 2 * 1024 * 1024;

    println!("\n=== (e) Download HoL fairness & stalled-reader isolation (cap=16, 2 MiB/s s2c downlink) ===");
    println!(
        "{:<12} | {:<15} | {:>8} | {:>8} | {:>7} | {:>7}",
        "profile", "scenario", "sessions", "failures", "p50_ms", "p95_ms"
    );

    for memory in [MemoryProfile::Standard, MemoryProfile::Constrained] {
        // (i) Bulk 2 MiB downloader + 8 interactive RPCs on 1 session under 2 MiB/s s2c pacing.
        {
            let fixture = EvalFixture::start(CAP, None, Some(DOWNLINK_BYTES_PER_SEC));
            let client_rt = build_client_runtime(memory);

            let (latencies, failures, sessions) = client_rt.block_on(async {
                let client = fixture.start_client(CAP, memory);
                run_echo_stream(&client, b"warm".to_vec()).await.unwrap();
                assert_eq!(fixture.breaker.sessions(), 1);
                let s2c_baseline = fixture.breaker.s2c_forwarded();
                fixture.breaker.enable_pacing();

                let bulk_dl = tokio::spawn({
                    let client = client.clone();
                    async move {
                        let (app, relay_side) = tokio::io::duplex(64 * 1024);
                        let (r, w) = tokio::io::split(relay_side);
                        let relay = tokio::spawn({
                            let client = client.clone();
                            async move {
                                client
                                    .relay_tcp(Target::Domain("dl.invalid".to_owned(), 443), r, w)
                                    .await
                            }
                        });
                        let (mut ar, mut aw) = tokio::io::split(app);
                        let mut req = [0_u8; 12];
                        req[..4].copy_from_slice(b"SEND");
                        req[4..].copy_from_slice(&(BULK_DOWNLOAD_BYTES as u64).to_be_bytes());
                        aw.write_all(&req).await.unwrap();
                        aw.shutdown().await.unwrap();
                        let mut got = Vec::with_capacity(BULK_DOWNLOAD_BYTES);
                        ar.read_to_end(&mut got).await.unwrap();
                        relay.await.unwrap().unwrap();
                        assert_eq!(got.len(), BULK_DOWNLOAD_BYTES);
                    }
                });

                timeout(
                    Duration::from_secs(10),
                    fixture.breaker.wait_s2c_delta(s2c_baseline, 256 * 1024),
                )
                .await
                .expect("bulk downloader did not saturate s2c");

                let mut set = JoinSet::new();
                for i in 0..8_usize {
                    let client = client.clone();
                    set.spawn(async move {
                        let payload = vec![(i as u8) ^ 0x77; 256];
                        run_echo_stream(&client, payload).await
                    });
                }
                let mut latencies = Vec::with_capacity(8);
                let mut failures = Vec::new();
                while let Some(joined) = set.join_next().await {
                    match joined.unwrap() {
                        Ok((dur, _)) => latencies.push(dur),
                        Err(err) => failures.push(err),
                    }
                }
                timeout(Duration::from_secs(20), bulk_dl)
                    .await
                    .expect("bulk download timed out")
                    .unwrap();
                let sessions = fixture.breaker.sessions();
                client.shutdown();
                tokio::time::sleep(Duration::from_millis(50)).await;
                (latencies, failures, sessions)
            });

            let mut sorted = latencies;
            sorted.sort();
            let p50 = percentile(&sorted, 50, 100);
            let p95 = percentile(&sorted, 95, 100);
            println!(
                "{:<12} | {:<15} | {:>8} | {:>8} | {:>7.1} | {:>7.1}",
                profile_name(memory),
                "download_hol",
                sessions,
                failures.len(),
                p50.as_secs_f64() * 1000.0,
                p95.as_secs_f64() * 1000.0,
            );
            assert_eq!(sessions, 1);
            assert!(failures.is_empty(), "download HoL failures: {failures:?}");
            assert!(
                p95 < Duration::from_millis(500),
                "download HoL p95 too high for {}: {:.1} ms",
                profile_name(memory),
                p95.as_secs_f64() * 1000.0,
            );
            drop(client_rt);
            drop(fixture);
        }

        // (ii) One stalled (non-reading) download consumer is shed without poisoning
        //      concurrent interactive siblings on the same carrier.
        {
            let fixture = EvalFixture::start(CAP, None, None);
            let client_rt = build_client_runtime(memory);

            let (stalled_errored, sibling_latencies, sibling_failures, sessions) = client_rt
                .block_on(async {
                    let client = fixture.start_client(CAP, memory);
                    run_echo_stream(&client, b"warm".to_vec()).await.unwrap();
                    assert_eq!(fixture.breaker.sessions(), 1);

                    // Stalled consumer: requests 2 MiB download with tiny 4 KiB duplex
                    // buffer and NEVER reads from `_app_r`, forcing `stream_channel` full
                    // so the client sheds ONLY this substream after 2s grace.
                    let (stalled_app, stalled_relay) = tokio::io::duplex(4 * 1024);
                    let (_stalled_ar, mut stalled_aw) = tokio::io::split(stalled_app);
                    let (sr, sw) = tokio::io::split(stalled_relay);
                    let stalled_task = tokio::spawn({
                        let client = client.clone();
                        async move {
                            client
                                .relay_tcp(
                                    Target::Domain("stalled-dl.invalid".to_owned(), 443),
                                    sr,
                                    sw,
                                )
                                .await
                        }
                    });
                    let mut req = [0_u8; 12];
                    req[..4].copy_from_slice(b"SEND");
                    req[4..].copy_from_slice(&(BULK_DOWNLOAD_BYTES as u64).to_be_bytes());
                    stalled_aw.write_all(&req).await.unwrap();
                    stalled_aw.shutdown().await.unwrap();

                    // Let the stalled stream fill its download channel, then send 8 sibling RPCs.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let mut set = JoinSet::new();
                    for i in 0..8_usize {
                        let client = client.clone();
                        set.spawn(async move {
                            let payload = vec![(i as u8) ^ 0x99; 256];
                            run_echo_stream(&client, payload).await
                        });
                    }
                    let mut latencies = Vec::with_capacity(8);
                    let mut failures = Vec::new();
                    while let Some(joined) = timeout(Duration::from_secs(10), set.join_next())
                        .await
                        .expect("sibling RPC hung behind stalled download consumer")
                    {
                        match joined.unwrap() {
                            Ok((dur, _)) => latencies.push(dur),
                            Err(err) => failures.push(err),
                        }
                    }

                    let stalled_res = timeout(Duration::from_secs(10), stalled_task)
                        .await
                        .expect("stalled download consumer was not shed in bounded time")
                        .unwrap();
                    drop(_stalled_ar);
                    let sessions = fixture.breaker.sessions();
                    client.shutdown();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    (stalled_res.is_err(), latencies, failures, sessions)
                });

            let mut sorted = sibling_latencies;
            sorted.sort();
            let p50 = percentile(&sorted, 50, 100);
            let p95 = percentile(&sorted, 95, 100);
            println!(
                "{:<12} | {:<15} | {:>8} | {:>8} | {:>7.1} | {:>7.1}",
                profile_name(memory),
                "stalled_reader",
                sessions,
                sibling_failures.len(),
                p50.as_secs_f64() * 1000.0,
                p95.as_secs_f64() * 1000.0,
            );
            assert!(
                stalled_errored,
                "non-reading download consumer must be shed with Err"
            );
            assert!(
                sibling_failures.is_empty(),
                "stalled download consumer must not break healthy siblings: {sibling_failures:?}"
            );
            assert_eq!(
                sessions, 1,
                "shedding one stalled stream must keep carrier #1 alive"
            );
            drop(client_rt);
            drop(fixture);
        }
    }
}
