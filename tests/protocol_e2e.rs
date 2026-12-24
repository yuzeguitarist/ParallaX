//! Shipped-binary E2E: SOCKS5 -> authenticated TLS/PQ/identity -> TCP or
//! QUIC/H3 relay -> local target. By default every endpoint is loopback; only
//! the child client trusts the temporary CA. No cfg(test) certificate bypass is involved.
//!
//! Run: cargo test --locked --test protocol_e2e -- --ignored --test-threads=1
//! Set PARALLAX_TEST_BINARY to an absolute path to test a packaged executable.
//! QUIC assertions require both a Verified probe and the server's actual relay
//! selection, so silent TCP fallback cannot make a QUIC case pass. Two sequential
//! QUIC sessions also exercise ticket-cache reuse, but acceptance of 0-RTT is
//! asserted separately by the library's dedicated resumption test.
//! Successful loopback relays use the operator's fixed-target setting: client-
//! chosen loopback destinations are deliberately denied by the production SSRF
//! policy. A separate case omits that setting and verifies the denial after a
//! real encrypted ConnectRequest, without adding a test escape to that policy.
//! With PARALLAX_TEST_PUBLIC_TARGET=<IP>, only binary_tcp_socks_pq_identity_roundtrip
//! binds its echo target at that explicitly supplied IP and omits data_target.
//! Run that exact test with --ignored --nocapture inside an isolated Linux
//! network namespace where the public-shaped IP is already assigned. Only this
//! mode emits PUBLIC_ROUTE_VERIFIED after two actual client-selected relays.

#![cfg(unix)]

use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use parallax::crypto::{identity, session::X25519KeyPair};
use rand::{rngs::OsRng, RngCore};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

const SNI: &str = "example.com";
const STEP: Duration = Duration::from_secs(25);
const TARGET_QUIET_WINDOW: Duration = Duration::from_millis(250);
const INTERRUPTED_DOWNLOAD: &[u8] = b"target sends after UDP interruption";

fn write_private(path: &Path, contents: &[u8]) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(contents).unwrap();
    file.sync_all().unwrap();
}

struct Binary {
    child: Child,
    log: NamedTempFile,
}

impl Binary {
    fn spawn(command: &str, config: &Path, ca: &Path) -> Self {
        let log = NamedTempFile::new().unwrap();
        let binary_override = std::env::var_os("PARALLAX_TEST_BINARY");
        let binary = binary_override
            .as_deref()
            .map(Path::new)
            .unwrap_or_else(|| Path::new(env!("CARGO_BIN_EXE_parallax")));
        assert!(
            binary.is_absolute(),
            "PARALLAX_TEST_BINARY must be absolute"
        );
        let child = Command::new(binary)
            .args([command, "--config"])
            .arg(config)
            // Share the guard within this fixture without locking the host's
            // own client or an independent benchmark.
            .env("XDG_RUNTIME_DIR", config.parent().unwrap())
            .env("SSL_CERT_FILE", ca)
            .env(
                "RUST_LOG",
                "info,parallax::client::runtime=debug,parallax::handshake::server=debug",
            )
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.as_file().try_clone().unwrap()))
            .stderr(Stdio::from(log.as_file().try_clone().unwrap()))
            .spawn()
            .unwrap_or_else(|error| panic!("start ParallaX binary {}: {error}", binary.display()));
        Self { child, log }
    }

    fn logs(&self) -> String {
        let logs = fs::read_to_string(self.log.path()).unwrap();
        assert!(logs.len() < 1024 * 1024, "unexpected child log volume");
        logs
    }

    async fn wait_for(&mut self, marker: &str) {
        timeout(STEP, async {
            loop {
                if self.logs().contains(marker) {
                    return;
                }
                assert!(
                    self.child.try_wait().unwrap().is_none(),
                    "binary exited before lifecycle event {marker}:\n{}",
                    self.logs()
                );
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "binary lifecycle event timed out: {marker}:\n{}",
                self.logs()
            )
        });
    }

    async fn listening_addr(&mut self, marker: &str) -> SocketAddr {
        self.wait_for(marker).await;
        let logs = self.logs();
        let prefix = format!("{marker} on ");
        let address = logs
            .lines()
            .find_map(|line| line.split_once(&prefix))
            .and_then(|(_, suffix)| suffix.split_whitespace().next())
            .expect("startup log must report its actual bound address")
            .parse::<SocketAddr>()
            .expect("startup address must parse");
        assert!(address.ip().is_loopback());
        assert_ne!(address.port(), 0, "the child must report its assigned port");
        address
    }
}

impl Drop for Binary {
    fn drop(&mut self) {
        // Only these owned children are terminated; always reap, including panic.
        let _ = self.child.kill();
        self.child.wait().expect("reap the E2E child");
    }
}

struct TargetObserver {
    checks: mpsc::UnboundedSender<oneshot::Sender<usize>>,
}

impl TargetObserver {
    async fn snapshot(&self) -> usize {
        let (tx, rx) = oneshot::channel();
        self.checks
            .send(tx)
            .expect("target listener must stay alive");
        timeout(STEP, rx)
            .await
            .expect("target observation barrier must complete")
            .expect("target listener must acknowledge the observation")
    }

    async fn quiet_count(&self, expected: usize) -> Result<(), usize> {
        let initial = self.snapshot().await;
        if initial != expected {
            return Err(initial);
        }
        // Keep the listener accepting during the rejection tail. The second
        // barrier drains already-ready accepts before it samples the count.
        sleep(TARGET_QUIET_WINDOW).await;
        let final_count = self.snapshot().await;
        if final_count == expected {
            Ok(())
        } else {
            Err(final_count)
        }
    }

    async fn assert_quiet(&self, expected: usize) {
        assert_eq!(
            self.quiet_count(expected).await,
            Ok(()),
            "rejection must leave the target untouched throughout the bounded observation"
        );
    }
}

fn is_expected_target_reset(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
    )
}

async fn serve_target(
    target: TcpListener,
    accepts: Arc<AtomicUsize>,
    mut checks: mpsc::UnboundedReceiver<oneshot::Sender<usize>>,
    send_without_request: Option<Arc<Notify>>,
    received_bytes: Option<mpsc::UnboundedSender<Vec<u8>>>,
    allow_reset: bool,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            accepted = target.accept() => {
                let (mut stream, _) = accepted.unwrap();
                accepts.fetch_add(1, Ordering::SeqCst);
                let send_without_request = send_without_request.clone();
                let received_bytes = received_bytes.clone();
                connections.spawn(async move {
                    let (mut read, mut write) = stream.split();
                    if let Some(send_without_request) = send_without_request {
                        tokio::select! {
                            result = tokio::io::copy(&mut read, &mut write) => {
                                match result {
                                    Ok(_) => {
                                        if let Err(err) = write.shutdown().await {
                                            if !(allow_reset && is_expected_target_reset(&err)) {
                                                panic!("target shutdown failed: {err}");
                                            }
                                        }
                                    }
                                    Err(err) if allow_reset && is_expected_target_reset(&err) => {}
                                    Err(err) => panic!("target copy failed: {err}"),
                                }
                                return;
                            }
                            () = send_without_request.notified() => {
                                if let Err(err) = write.write_all(INTERRUPTED_DOWNLOAD).await {
                                    if allow_reset && is_expected_target_reset(&err) {
                                        return;
                                    }
                                    panic!("target download write failed: {err}");
                                }
                            }
                        }
                    }
                    if let Some(received_bytes) = received_bytes {
                        let mut buf = [0; 8192];
                        loop {
                            let n = match read.read(&mut buf).await {
                                Ok(n) => n,
                                Err(err) if allow_reset && is_expected_target_reset(&err) => return,
                                Err(err) => panic!("target read failed: {err}"),
                            };
                            if n == 0 {
                                break;
                            }
                            let _ = received_bytes.send(buf[..n].to_vec());
                            if let Err(err) = write.write_all(&buf[..n]).await {
                                if allow_reset && is_expected_target_reset(&err) {
                                    return;
                                }
                                panic!("target echo write failed: {err}");
                            }
                        }
                    } else if let Err(err) = tokio::io::copy(&mut read, &mut write).await {
                        if allow_reset && is_expected_target_reset(&err) {
                            return;
                        }
                        panic!("target copy failed: {err}");
                    }
                    if let Err(err) = write.shutdown().await {
                        if !(allow_reset && is_expected_target_reset(&err)) {
                            panic!("target shutdown failed: {err}");
                        }
                    }
                });
            }
            Some(check) = checks.recv() => {
                let _ = check.send(accepts.load(Ordering::SeqCst));
            }
            Some(result) = connections.join_next() => result.unwrap(),
        }
    }
}

async fn relay_udp_until_replies_blocked(
    front: UdpSocket,
    server: SocketAddr,
    block_replies: Arc<AtomicBool>,
    reply_bytes: Arc<AtomicUsize>,
    dropped_replies: Arc<AtomicUsize>,
) {
    let front = Arc::new(front);
    let mut peers = std::collections::HashMap::new();
    let mut pumps = JoinSet::new();
    let mut requests = [0; 4096];
    loop {
        let (len, from) = front.recv_from(&mut requests).await.unwrap();
        if let std::collections::hash_map::Entry::Vacant(entry) = peers.entry(from) {
            let back = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
            back.connect(server).await.unwrap();
            entry.insert(Arc::clone(&back));
            let front = Arc::clone(&front);
            let block_replies = Arc::clone(&block_replies);
            let reply_bytes = Arc::clone(&reply_bytes);
            let dropped_replies = Arc::clone(&dropped_replies);
            pumps.spawn(async move {
                let mut replies = [0; 4096];
                while let Ok(len) = back.recv(&mut replies).await {
                    if block_replies.load(Ordering::Acquire) {
                        dropped_replies.fetch_add(1, Ordering::Relaxed);
                    } else {
                        front.send_to(&replies[..len], from).await.unwrap();
                        reply_bytes.fetch_add(len, Ordering::Relaxed);
                    }
                }
            });
        }
        peers[&from].send(&requests[..len]).await.unwrap();
    }
}

async fn echo_on_open_stream(stream: &mut TcpStream, data: &[u8]) {
    timeout(STEP, async {
        stream.write_all(data).await.unwrap();
        let mut echoed = vec![0; data.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, data);
    })
    .await
    .expect("an open stream must deliver its echo");
}

fn local_pki(root_name: &str) -> (Arc<rustls::ServerConfig>, String, CertificateDer<'static>) {
    local_pki_with_policy(root_name, CertificatePolicy::Direct)
}

#[derive(Clone, Copy)]
enum CertificatePolicy {
    Direct,
    Expired,
    NotYetValid,
    ClientAuthOnly,
    ForgedIssuerSignature,
    Intermediate,
    MissingIntermediate,
}

fn local_pki_with_policy(
    root_name: &str,
    policy: CertificatePolicy,
) -> (Arc<rustls::ServerConfig>, String, CertificateDer<'static>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name.push(DnType::CommonName, root_name);
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = ca.self_signed(&ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec![SNI.to_owned()]).unwrap();
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    match policy {
        CertificatePolicy::Expired => {
            leaf.not_before = rcgen::date_time_ymd(2000, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        CertificatePolicy::NotYetValid => {
            leaf.not_before = rcgen::date_time_ymd(2099, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(2100, 1, 1);
        }
        CertificatePolicy::ClientAuthOnly => {
            leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        }
        _ => {}
    }
    let chain = if matches!(
        policy,
        CertificatePolicy::Intermediate | CertificatePolicy::MissingIntermediate
    ) {
        let intermediate_key = KeyPair::generate().unwrap();
        let mut intermediate = CertificateParams::new(Vec::<String>::new()).unwrap();
        intermediate
            .distinguished_name
            .push(DnType::CommonName, "ParallaX E2E Intermediate");
        intermediate.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        intermediate.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let intermediate = intermediate
            .signed_by(&intermediate_key, &ca, &ca_key)
            .unwrap();
        let leaf = leaf
            .signed_by(&leaf_key, &intermediate, &intermediate_key)
            .unwrap();
        let mut chain = vec![leaf.der().clone()];
        if matches!(policy, CertificatePolicy::Intermediate) {
            chain.push(intermediate.der().clone());
        }
        chain
    } else {
        let leaf = leaf.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let mut der = leaf.der().to_vec();
        if matches!(policy, CertificatePolicy::ForgedIssuerSignature) {
            // Corrupt a value byte of the issuer's final ECDSA signature while
            // preserving the leaf key, issuer name and DER framing. The TLS
            // CertificateVerify signature still uses the correct leaf key.
            *der.last_mut().unwrap() ^= 1;
        }
        vec![CertificateDer::from(der)]
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        chain,
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    (Arc::new(config), ca.pem(), ca.der().clone())
}

async fn serve_origin(mut stream: TcpStream, config: Arc<rustls::ServerConfig>) -> io::Result<()> {
    let mut tls = rustls::ServerConnection::new(config).map_err(io::Error::other)?;
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        while tls.wants_write() {
            let mut flight = Vec::new();
            tls.write_tls(&mut flight)?;
            stream.write_all(&flight).await?;
        }
        let n = stream.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        tls.read_tls(&mut Cursor::new(&buffer[..n]))?;
        tls.process_new_packets().map_err(io::Error::other)?;
        // Ordinary browsers must receive real TLS application traffic through
        // the unauthenticated splice. The authenticated path can abandon this
        // origin at PQ cutover, independently of this application echo.
        loop {
            match tls.reader().read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => tls.writer().write_all(&buffer[..n])?,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
    }
}

async fn browser_tls_echo(server: SocketAddr, ca: CertificateDer<'static>) {
    timeout(STEP, async {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut tls =
            rustls::ClientConnection::new(Arc::new(config), ServerName::try_from(SNI).unwrap())
                .unwrap();
        let mut wire = TcpStream::connect(server).await.unwrap();
        let payload = b"ordinary TLS application bytes through the origin splice";
        tls.writer().write_all(payload).unwrap();
        let mut echoed = Vec::new();
        let mut buffer = [0; 16 * 1024];
        while echoed.len() < payload.len() {
            while tls.wants_write() {
                let mut flight = Vec::new();
                tls.write_tls(&mut flight).unwrap();
                wire.write_all(&flight).await.unwrap();
            }
            let n = wire.read(&mut buffer).await.unwrap();
            assert_ne!(
                n, 0,
                "ordinary TLS splice closed before the application reply"
            );
            tls.read_tls(&mut Cursor::new(&buffer[..n])).unwrap();
            tls.process_new_packets().unwrap();
            loop {
                match tls.reader().read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => echoed.extend_from_slice(&buffer[..n]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) => panic!("ordinary TLS splice application read failed: {error}"),
                }
            }
        }
        assert_eq!(echoed, payload);
        tls.send_close_notify();
        let mut close = Vec::new();
        tls.write_tls(&mut close).unwrap();
        wire.write_all(&close).await.unwrap();
        wire.shutdown().await.unwrap();
    })
    .await
    .expect("unauthenticated TLS splice must complete with verified origin identity");
}

async fn connect_socks(local: SocketAddr, target: SocketAddr) -> TcpStream {
    timeout(STEP, connect_socks_inner(local, target, 3, &[]))
        .await
        .expect("SOCKS connect and negotiation must complete")
}

async fn connect_socks_inner(
    local: SocketAddr,
    target: SocketAddr,
    atyp: u8,
    initial_payload: &[u8],
) -> TcpStream {
    connect_socks_request(local, target, atyp, initial_payload, None).await
}

async fn connect_socks_request(
    local: SocketAddr,
    target: SocketAddr,
    atyp: u8,
    initial_payload: &[u8],
    domain: Option<&str>,
) -> TcpStream {
    let mut app = TcpStream::connect(local).await.unwrap();
    // Fragment negotiation and use the DOMAIN address form, rather than calling
    // a protocol helper. The actual SOCKS listener must parse these wire bytes.
    // Per-byte writes may coalesce in TCP; deterministic short reads are covered
    // separately by the generated SOCKS reader tests.
    for byte in [5, 1, 0] {
        app.write_all(&[byte]).await.unwrap();
    }
    let mut method = [0; 2];
    app.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, atyp];
    match atyp {
        1 => match target.ip() {
            std::net::IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
            std::net::IpAddr::V6(_) => unreachable!("IPv6 targets require SOCKS ATYP 4 or DOMAIN"),
        },
        3 => {
            let host = domain
                .map(str::to_owned)
                .unwrap_or_else(|| target.ip().to_string());
            request.push(u8::try_from(host.len()).unwrap());
            request.extend_from_slice(host.as_bytes());
        }
        4 => {
            let ip = match target.ip() {
                std::net::IpAddr::V6(ip) => ip,
                // Existing fixed-target mux cases intentionally test the IPv6
                // address form while the operator routes to the IPv4 fixture.
                std::net::IpAddr::V4(_) => std::net::Ipv6Addr::LOCALHOST,
            };
            request.extend_from_slice(&ip.octets());
        }
        _ => unreachable!("E2E driver only sends the three SOCKS address forms"),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(initial_payload);
    app.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    app.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    // This reply is optimistic; only target bytes below prove authentication.
    app
}

async fn roundtrip(local: SocketAddr, target: SocketAddr, stream: u8) {
    let payload: Vec<_> = (0..(256 * 1024 + 37))
        .map(|i| ((i * 37 + usize::from(stream)) % 251) as u8)
        .collect();
    let atyp = if target.is_ipv6() && stream == 1 {
        4
    } else {
        [1, 3, 4][usize::from(stream - 1) % 3]
    };
    let mut app = timeout(
        STEP,
        connect_socks_inner(local, target, atyp, &payload[..4096]),
    )
    .await
    .expect("SOCKS request pipelined with initial application payload must succeed");
    let (mut read, mut write) = app.split();
    let send = async {
        for chunk in payload[4096..].chunks(8191) {
            write.write_all(chunk).await.unwrap();
        }
        write.shutdown().await.unwrap();
    };
    let receive = async {
        let mut echoed = vec![0; payload.len()];
        read.read_exact(&mut echoed)
            .await
            .expect("receive complete target payload");
        assert_eq!(
            echoed, payload,
            "bytes must retain stream identity and ordering"
        );
        let mut tail = [0];
        assert_eq!(read.read(&mut tail).await.expect("clean FIN, not reset"), 0);
    };
    timeout(STEP, async { tokio::join!(send, receive) })
        .await
        .expect("SOCKS authenticated roundtrip and half-close must complete");
}

async fn malformed_socks(local: SocketAddr, client: &mut Binary) {
    for (greeting, reason) in [
        (&[4, 1, 0][..], "unsupported SOCKS version: 4"),
        (
            &[5, 0][..],
            "SOCKS client offered no authentication methods",
        ),
    ] {
        timeout(STEP, async {
            let mut app = TcpStream::connect(local).await.unwrap();
            app.write_all(greeting).await.unwrap();
            app.shutdown().await.unwrap();
            let mut byte = [0];
            assert!(matches!(app.read(&mut byte).await, Ok(0) | Err(_)));
        })
        .await
        .expect("invalid SOCKS greeting must close locally");
        client.wait_for(reason).await;
    }
    for (request, reason) in [
        (
            &[5, 2, 0, 1, 127, 0, 0, 1, 0, 80][..],
            "unsupported SOCKS command: 2",
        ),
        (
            &[5, 1, 1, 1, 127, 0, 0, 1, 0, 80][..],
            "SOCKS reserved byte must be zero",
        ),
        (&[5, 1, 0, 1, 127][..], "SOCKS error: I/O error:"),
        (&[5, 1, 0, 4, 0, 0, 0][..], "SOCKS error: I/O error:"),
        (&[5, 1, 0, 3, 3, b'a'][..], "SOCKS error: I/O error:"),
        (&[5, 1, 0, 3, 0, 0, 80][..], "SOCKS domain name is empty"),
        (
            &[5, 1, 0, 3, 1, 0xff, 0, 80][..],
            "SOCKS domain name is not valid UTF-8",
        ),
        (
            &[5, 1, 0, 1, 127, 0, 0, 1, 0, 0][..],
            "SOCKS target port must not be zero",
        ),
        (&[5, 1, 0, 9][..], "unsupported SOCKS address type: 9"),
    ] {
        timeout(STEP, async {
            let mut app = TcpStream::connect(local).await.unwrap();
            app.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0; 2];
            app.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            app.write_all(request).await.unwrap();
            app.shutdown().await.unwrap();
            let mut byte = [0];
            assert!(matches!(app.read(&mut byte).await, Ok(0) | Err(_)));
        })
        .await
        .expect("invalid SOCKS request must close locally");
        client.wait_for(reason).await;
    }
}

#[derive(Clone, Copy)]
enum Case {
    Tcp,
    TcpMux,
    Quic,
    QuicMux,
    StalledQuicMux,
    InterruptedQuicRelay {
        mux: bool,
        download_only: bool,
        brief_outage: bool,
    },
    BlackholeUdp,
    DeclineUdp,
    WrongIdentity,
    DeniedTarget,
    WrongPsk,
    WrongX25519,
    UntrustedOrigin,
    WrongOriginName,
    OriginSplice,
    SocksBoundaries,
    ExpiredCertificate,
    FutureCertificate,
    WrongCertificateEku,
    ForgedCertificate,
    MissingIntermediate,
    ValidIntermediate,
    InvalidDomain,
    ProxyUnavailable,
}

async fn scenario(case: Case) {
    let dir = tempfile::tempdir().unwrap();
    let certificate_policy = match case {
        Case::ExpiredCertificate => CertificatePolicy::Expired,
        Case::FutureCertificate => CertificatePolicy::NotYetValid,
        Case::WrongCertificateEku => CertificatePolicy::ClientAuthOnly,
        Case::ForgedCertificate => CertificatePolicy::ForgedIssuerSignature,
        Case::MissingIntermediate => CertificatePolicy::MissingIntermediate,
        Case::ValidIntermediate => CertificatePolicy::Intermediate,
        _ => CertificatePolicy::Direct,
    };
    let (origin_config, ca, ca_der) =
        local_pki_with_policy("ParallaX E2E Trusted Root", certificate_policy);
    let ca_path = dir.path().join("ca.pem");
    write_private(&ca_path, ca.as_bytes());
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let public_target = if matches!(case, Case::Tcp) {
        std::env::var_os("PARALLAX_TEST_PUBLIC_TARGET").map(|value| {
            value
                .into_string()
                .expect("PARALLAX_TEST_PUBLIC_TARGET must be an IP address")
                .parse::<std::net::IpAddr>()
                .expect("PARALLAX_TEST_PUBLIC_TARGET must be an IP address")
        })
    } else {
        None
    };
    let target_ip = public_target.unwrap_or(std::net::Ipv4Addr::LOCALHOST.into());
    let target = TcpListener::bind(SocketAddr::new(target_ip, 0))
        .await
        .expect("bind the exact requested E2E echo target address");
    let target_addr = target.local_addr().unwrap();
    assert_eq!(
        target_addr.ip(),
        target_ip,
        "fixture must bind the requested IP"
    );
    let target_accepts = Arc::new(AtomicUsize::new(0));
    let mut fixtures = JoinSet::new();
    fixtures.spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = origin.accept() => {
                    let (stream, _) = accepted.unwrap();
                    let config = Arc::clone(&origin_config);
                    connections.spawn(async move {
                        // Cancellation at the PQ handoff may close the origin
                        // mid-flight. The application roundtrip is the success oracle.
                        let _ = timeout(STEP, serve_origin(stream, config)).await;
                    });
                }
                Some(result) = connections.join_next() => result.unwrap(),
            }
        }
    });
    let (checks, requests) = mpsc::unbounded_channel();
    let observer = TargetObserver { checks };
    let download_trigger = matches!(
        case,
        Case::InterruptedQuicRelay {
            download_only: true,
            ..
        }
    )
    .then(|| Arc::new(Notify::new()));
    let (target_received, mut observed_bytes) = mpsc::unbounded_channel();
    fixtures.spawn(serve_target(
        target,
        Arc::clone(&target_accepts),
        requests,
        download_trigger.clone(),
        matches!(case, Case::StalledQuicMux).then_some(target_received),
        matches!(
            case,
            Case::StalledQuicMux | Case::InterruptedQuicRelay { .. }
        ),
    ));
    let session = X25519KeyPair::generate();
    let identity = identity::keypair();
    let pinned_identity = if matches!(case, Case::WrongIdentity) {
        identity::keypair().public.clone()
    } else {
        identity.public.clone()
    };
    let mut psk = [0; 32];
    OsRng.fill_bytes(&mut psk);
    let initial_blackhole = matches!(case, Case::BlackholeUdp);
    let interrupt_udp = matches!(
        case,
        Case::StalledQuicMux | Case::InterruptedQuicRelay { .. }
    );
    let udp_gate = if initial_blackhole || interrupt_udp {
        Some(UdpSocket::bind("127.0.0.1:0").await.unwrap())
    } else {
        None
    };
    // The TCP bridge reaches the IPv6 server. UDP uses the IPv4 TCP peer
    // with the server's advertised port, reaching only our test socket.
    let server_listen = udp_gate.as_ref().map_or_else(
        || "127.0.0.1:0".parse().unwrap(),
        |sink| {
            SocketAddr::new(
                std::net::Ipv6Addr::LOCALHOST.into(),
                sink.local_addr().unwrap().port(),
            )
        },
    );
    let server_udp = udp_gate.is_some() || matches!(case, Case::Quic | Case::QuicMux);
    let client_udp = server_udp || matches!(case, Case::DeclineUdp);
    let server_probe_ms = if initial_blackhole { 10_000 } else { 3000 };
    let client_probe_ms = if initial_blackhole { 1000 } else { 3000 };
    let mux = matches!(
        case,
        Case::TcpMux
            | Case::QuicMux
            | Case::StalledQuicMux
            | Case::InterruptedQuicRelay { mux: true, .. }
    );
    let server_path = dir.path().join("server.toml");
    let client_path = dir.path().join("client.toml");
    let traffic = if mux { 8 } else { 1 };
    let fixed_target = if matches!(case, Case::DeniedTarget) || public_target.is_some() {
        String::from("allowed_targets = [\"*:*\"]")
    } else {
        format!("data_target = \"{target_addr}\"")
    };
    let allowed_sni = if matches!(case, Case::WrongOriginName) {
        "\"example.com\", \"mismatch.example\""
    } else {
        "\"example.com\""
    };
    let server_text = format!(
        r#"mode = "server"
[crypto]
psk = "{}"
[traffic]
max_concurrent_streams = {traffic}
[udp]
enabled = {server_udp}
probe_timeout_ms = {server_probe_ms}
[server]
listen = "{server_listen}"
fallback_addr = "{origin_addr}"
{fixed_target}
private_key = "{}"
identity_secret_key = "{}"
replay_cache_path = {}
authorized_sni = [{allowed_sni}]
"#,
        STANDARD.encode(psk),
        STANDARD.encode(session.private),
        STANDARD.encode(&identity.secret),
        toml::Value::String(dir.path().join("replay.cache").to_str().unwrap().to_owned()),
    );
    write_private(&server_path, server_text.as_bytes());
    let mut server = Binary::spawn("serve", &server_path, &ca_path);
    let server_addr = server.listening_addr("ParallaX server listening").await;
    let client_peer = if udp_gate.is_some() {
        let bridge = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = bridge.local_addr().unwrap();
        fixtures.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = bridge.accept() => {
                        let (mut front, _) = accepted.unwrap();
                        connections.spawn(async move {
                            let mut back = TcpStream::connect(server_addr).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut front, &mut back).await;
                        });
                    }
                    Some(result) = connections.join_next() => result.unwrap(),
                }
            }
        });
        addr
    } else {
        server_addr
    };
    let block_udp_replies = Arc::new(AtomicBool::new(false));
    let udp_reply_bytes = Arc::new(AtomicUsize::new(0));
    let dropped_udp_replies = Arc::new(AtomicUsize::new(0));
    let blackhole = if interrupt_udp {
        fixtures.spawn(relay_udp_until_replies_blocked(
            udp_gate.unwrap(),
            server_addr,
            Arc::clone(&block_udp_replies),
            Arc::clone(&udp_reply_bytes),
            Arc::clone(&dropped_udp_replies),
        ));
        None
    } else {
        udp_gate
    };
    let make_client_config = |client_psk: &[u8], public: &[u8; 32], sni: &str, pin: &[u8]| {
        format!(
            r#"mode = "client"
[crypto]
psk = "{}"
[traffic]
max_concurrent_streams = {traffic}
[udp]
enabled = {client_udp}
probe_timeout_ms = {client_probe_ms}
[client]
listen = "127.0.0.1:0"
server_addr = "{client_peer}"
sni = "{sni}"
server_public_key = "{}"
server_identity_public_key = "{}"
"#,
            STANDARD.encode(client_psk),
            STANDARD.encode(public),
            STANDARD.encode(pin),
        )
    };
    let mut client_psk = psk;
    if matches!(case, Case::WrongPsk) {
        client_psk[0] ^= 1;
    }
    let client_public = if matches!(case, Case::WrongX25519) {
        X25519KeyPair::generate().public
    } else {
        session.public
    };
    let client_sni = if matches!(case, Case::WrongOriginName) {
        "mismatch.example"
    } else {
        SNI
    };
    let client_text = make_client_config(&client_psk, &client_public, client_sni, &pinned_identity);
    let initial_ca = if matches!(case, Case::UntrustedOrigin) {
        let (_, unrelated_ca, _) = local_pki("ParallaX E2E Unrelated Root");
        let path = dir.path().join("unrelated-ca.pem");
        write_private(&path, unrelated_ca.as_bytes());
        path
    } else {
        ca_path.clone()
    };
    write_private(&client_path, client_text.as_bytes());
    let mut client = Binary::spawn("client", &client_path, &initial_ca);
    let mut client_addr = client
        .listening_addr("ParallaX client SOCKS5 listening")
        .await;

    // Invalid SOCKS methods must be rejected locally, without opening a target.
    let mut invalid = TcpStream::connect(client_addr).await.unwrap();
    invalid.write_all(&[5, 1, 2]).await.unwrap();
    let mut rejected = [0; 2];
    timeout(STEP, invalid.read_exact(&mut rejected))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rejected, [5, 0xff]);
    drop(invalid);
    observer.assert_quiet(0).await;

    if matches!(case, Case::ProxyUnavailable) {
        // Remove only the owned proxy server. The requested target listener is
        // still accepting, so any direct-connect fallback is observable.
        drop(server);
        let mut app = connect_socks(client_addr, target_addr).await;
        let _ = app
            .write_all(b"direct fallback must never receive these bytes")
            .await;
        let mut byte = [0];
        assert!(matches!(
            timeout(STEP, app.read(&mut byte))
                .await
                .expect("unavailable proxy must fail within its connect deadline"),
            Ok(0) | Err(_)
        ));
        observer.assert_quiet(0).await;
        assert!(client.child.try_wait().unwrap().is_none());
        drop(client);
        fixtures.shutdown().await;
        return;
    }

    if matches!(case, Case::InvalidDomain) {
        let domain = format!("unresolvable-client-target-{}.invalid", target_addr.port());
        let payload =
            b"SOCKS domain crosses the authenticated carrier without mandatory client DNS";
        let mut app = timeout(
            STEP,
            connect_socks_request(client_addr, target_addr, 3, payload, Some(&domain)),
        )
        .await
        .unwrap();
        app.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        timeout(STEP, app.read_to_end(&mut echoed))
            .await
            .expect("the fixed server target must receive the unresolvable SOCKS-domain session")
            .unwrap();
        assert_eq!(echoed, payload);
        assert_eq!(target_accepts.load(Ordering::SeqCst), 1);
        drop(client);
        drop(server);
        fixtures.shutdown().await;
        return;
    }

    if matches!(case, Case::OriginSplice) {
        browser_tls_echo(server_addr, ca_der).await;
        server.wait_for("AuthFailed").await;
        observer.assert_quiet(0).await;
        assert!(!server
            .logs()
            .contains("authenticated pre-data mode started"));
    }
    if matches!(case, Case::SocksBoundaries) {
        malformed_socks(client_addr, &mut client).await;
        observer.assert_quiet(0).await;
        assert_eq!(
            server.logs().matches("accepted outer connection").count(),
            0
        );
    }

    if matches!(case, Case::StalledQuicMux) {
        roundtrip(client_addr, target_addr, 1).await;
        server
            .wait_for("ParallaX mux-over-QUIC data mode started")
            .await;
        assert!(client.logs().contains("status=Verified"));
        observer.assert_quiet(1).await;
        while observed_bytes.try_recv().is_ok() {}
        block_udp_replies.store(true, Ordering::Release);
        let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        let mut uncertain = timeout(
            STEP,
            connect_socks_inner(client_addr, target_addr, 1, &payload),
        )
        .await
        .unwrap();
        // The entire request, including bytes beyond the 4 KiB captured into
        // Open, can reach the target before any H3 response or UDP ACK returns.
        let mut received = Vec::new();
        timeout(Duration::from_secs(2), async {
            while received.len() < payload.len() {
                received.extend(observed_bytes.recv().await.unwrap());
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "target received only {} bytes before the response",
                received.len()
            )
        });
        assert_eq!(received, payload);
        // The server can consume the Open and make the target connection. Its
        // UDP ACK and H3 response cannot reach the client, so replay is unsafe.
        let mut byte = [0];
        let closed = timeout(Duration::from_secs(8), uncertain.read(&mut byte))
            .await
            .expect("an established QUIC stall must fail the Open promptly");
        assert!(matches!(closed, Ok(0) | Err(_)));
        client
            .wait_for("QUIC mux carrier stalled; using TCP for new sessions")
            .await;
        observer.assert_quiet(2).await;
        roundtrip(client_addr, target_addr, 2).await;
        server.wait_for("ParallaX mux data mode started").await;
        assert_eq!(
            client
                .logs()
                .matches("UDP fast-plane probe outcome")
                .count(),
            1,
            "the next session must skip UDP negotiation on the stalled path"
        );
        observer.assert_quiet(3).await;
        drop(client);
        drop(server);
        fixtures.shutdown().await;
        return;
    }

    if let Case::InterruptedQuicRelay { brief_outage, .. } = case {
        let mut established = connect_socks_inner(client_addr, target_addr, 1, b"").await;
        echo_on_open_stream(&mut established, b"payload already delivered through QUIC").await;
        server
            .wait_for(if mux {
                "ParallaX mux-over-QUIC data mode started"
            } else {
                "QUIC fast-plane relay continuing on the H3 request bidi"
            })
            .await;
        assert!(client.logs().contains("status=Verified"));

        // Keep the original application stream open and interrupt only the
        // UDP return path. No second Open can trigger recovery for this flow.
        if download_trigger.is_some() {
            // Let the first upload's acknowledgments drain before loss. The
            // local application sends nothing else in the download-only case.
            sleep(Duration::from_millis(150)).await;
        }
        let interrupted_at = std::time::Instant::now();
        block_udp_replies.store(true, Ordering::Release);
        if let Some(download_trigger) = &download_trigger {
            download_trigger.notify_one();
        } else {
            established
                .write_all(b"delivery uncertain after outage")
                .await
                .unwrap();
        }
        if brief_outage {
            sleep(Duration::from_secs(2)).await;
            assert_ne!(dropped_udp_replies.load(Ordering::Relaxed), 0);
            let restored_at = std::time::Instant::now();
            block_udp_replies.store(false, Ordering::Release);
            let mut received = [0; INTERRUPTED_DOWNLOAD.len()];
            timeout(
                Duration::from_secs(5),
                established.read_exact(&mut received),
            )
            .await
            .expect("restoring UDP must wake the original download")
            .unwrap();
            assert_eq!(received, INTERRUPTED_DOWNLOAD);
            println!(
                "original QUIC download resumed {} ms after UDP restoration (mux={mux})",
                restored_at.elapsed().as_millis()
            );
            echo_on_open_stream(&mut established, b"still the original flow").await;
            established.shutdown().await.unwrap();
            let mut tail = Vec::new();
            timeout(STEP, established.read_to_end(&mut tail))
                .await
                .unwrap()
                .unwrap();
            assert!(
                tail.is_empty(),
                "retransmissions must not duplicate application bytes"
            );
            observer.assert_quiet(1).await;
            assert_eq!(client.logs().matches("status=Verified").count(), 1);
            drop(client);
            drop(server);
            fixtures.shutdown().await;
            return;
        }
        let mut byte = [0];
        let closed = timeout(Duration::from_secs(8), established.read(&mut byte))
            .await
            .expect("an interrupted QUIC data relay must fail promptly");
        assert!(matches!(closed, Err(err) if err.kind() == io::ErrorKind::ConnectionReset));
        println!(
            "QUIC relay reset after {} ms (mux={mux}, download_only={})",
            interrupted_at.elapsed().as_millis(),
            download_trigger.is_some()
        );
        observer.assert_quiet(1).await;

        let mut fallback = connect_socks_inner(client_addr, target_addr, 1, b"").await;
        echo_on_open_stream(&mut fallback, b"payload delivered after TCP fallback").await;
        assert_eq!(
            client
                .logs()
                .matches("UDP fast-plane probe outcome")
                .count(),
            if download_trigger.is_some() { 2 } else { 1 },
            "only a local UDP stall proves the next session can skip the probe"
        );
        observer.assert_quiet(2).await;
        if mux && download_trigger.is_none() {
            server.wait_for("ParallaX mux data mode started").await;
            let restored_at = std::time::Instant::now();
            block_udp_replies.store(false, Ordering::Release);
            let quic_started = "ParallaX mux-over-QUIC data mode started";
            timeout(Duration::from_secs(40), async {
                while server.logs().matches(quic_started).count() < 2 {
                    assert!(server.child.try_wait().unwrap().is_none());
                    assert!(client.child.try_wait().unwrap().is_none());
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("the active client must recover QUIC: {}", client.logs()));
            println!(
                "QUIC mux recovered after {} ms while TCP remained active",
                restored_at.elapsed().as_millis()
            );
            assert_eq!(observer.snapshot().await, 2, "recovery sends no app data");
            assert_eq!(client.logs().matches("status=Verified").count(), 2);

            let before = udp_reply_bytes.load(Ordering::Relaxed);
            roundtrip(client_addr, target_addr, 3).await;
            assert!(
                udp_reply_bytes
                    .load(Ordering::Relaxed)
                    .saturating_sub(before)
                    > 128 * 1024,
                "new application bytes must traverse the recovered UDP carrier"
            );
            echo_on_open_stream(&mut fallback, b"original TCP stream remains live").await;
            observer.assert_quiet(3).await;
        }
        drop(client);
        drop(server);
        fixtures.shutdown().await;
        return;
    }

    let failed_then_recover = matches!(
        case,
        Case::WrongPsk | Case::WrongX25519 | Case::UntrustedOrigin | Case::WrongOriginName
    );
    let certificate_failure = match case {
        Case::ExpiredCertificate => Some("CertExpired"),
        Case::FutureCertificate => Some("CertNotValidYet"),
        Case::WrongCertificateEku => Some("RequiredEkuNotFound"),
        Case::ForgedCertificate => Some("InvalidSignatureForPublicKey"),
        Case::MissingIntermediate => Some("UnknownIssuer"),
        _ => None,
    };
    if matches!(case, Case::WrongIdentity | Case::DeniedTarget)
        || failed_then_recover
        || certificate_failure.is_some()
    {
        let mut app = connect_socks(client_addr, target_addr).await;
        let _ = app.write_all(b"must never reach target").await;
        let mut byte = [0];
        let closed = timeout(STEP, app.read(&mut byte))
            .await
            .expect("rejected session must fail closed");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "rejected session delivered target data"
        );
        if matches!(case, Case::WrongIdentity) {
            client.wait_for("server identity verification failed").await;
        } else if matches!(case, Case::DeniedTarget) {
            server
                .wait_for("client-selected outbound target is denied by server egress policy")
                .await;
        } else if matches!(case, Case::WrongPsk | Case::WrongX25519) {
            server.wait_for("AuthFailed").await;
            assert!(!server
                .logs()
                .contains("authenticated pre-data mode started"));
        } else {
            client.wait_for("TLS certificate verification failed").await;
            let reason = if let Some(reason) = certificate_failure {
                reason
            } else if matches!(case, Case::UntrustedOrigin) {
                "UnknownIssuer"
            } else {
                "CertNotValidForName"
            };
            client.wait_for(reason).await;
        }
        observer.assert_quiet(0).await;
        if failed_then_recover {
            drop(app);
            drop(client);
            let recovered_config = dir.path().join("recovered-client.toml");
            write_private(
                &recovered_config,
                make_client_config(&psk, &session.public, SNI, &identity.public).as_bytes(),
            );
            client = Binary::spawn("client", &recovered_config, &ca_path);
            client_addr = client
                .listening_addr("ParallaX client SOCKS5 listening")
                .await;
            roundtrip(client_addr, target_addr, 1).await;
            assert_eq!(
                target_accepts.load(Ordering::SeqCst),
                1,
                "corrected credentials must recover against the same server"
            );
        }
    } else {
        if mux {
            tokio::join!(
                roundtrip(client_addr, target_addr, 1),
                roundtrip(client_addr, target_addr, 2),
                roundtrip(client_addr, target_addr, 3),
            );
            assert_eq!(target_accepts.load(Ordering::SeqCst), 3);
        } else {
            if blackhole.is_some() {
                timeout(
                    Duration::from_secs(8),
                    roundtrip(client_addr, target_addr, 1),
                )
                .await
                .expect("TCP relay must complete before the server's 20 s QUIC deadline");
            } else {
                roundtrip(client_addr, target_addr, 1).await;
            }
            // A second independent control session reuses the same client process
            // (and, for QUIC, its single-use ticket cache and exporter binding).
            roundtrip(client_addr, target_addr, 2).await;
            assert_eq!(target_accepts.load(Ordering::SeqCst), 2);
        }
        if let Some(sink) = blackhole {
            let mut packet = [0; 2048];
            assert!(
                timeout(Duration::from_secs(1), sink.recv(&mut packet))
                    .await
                    .expect("a QUIC Initial must reach the UDP blackhole")
                    .unwrap()
                    >= 1200
            );
            let client_logs = client.logs();
            assert_eq!(
                client_logs.matches("UDP fast-plane probe outcome").count(),
                1
            );
            assert!(client_logs.contains("status=Unreachable"));
            let server_logs = server.logs();
            assert!(server_logs.contains("udp probe ack"));
            assert!(server_logs.contains("status=Unreachable"));
            assert!(!server_logs.contains("retaining QUIC fast-plane connection"));
        } else if server_udp {
            let logs = client.logs();
            let probes: Vec<_> = logs
                .lines()
                .filter(|line| line.contains("UDP fast-plane probe outcome"))
                .collect();
            assert!(!probes.is_empty(), "QUIC probe must run");
            assert!(
                probes.iter().all(|line| line.contains("Verified")),
                "every QUIC probe must verify: {probes:?}"
            );
            let marker = if mux {
                "ParallaX mux-over-QUIC data mode started"
            } else {
                "QUIC fast-plane relay continuing on the H3 request bidi"
            };
            server.wait_for(marker).await;
            if !mux {
                assert_eq!(
                    server.logs().matches(marker).count(),
                    2,
                    "both independent sessions must relay over QUIC"
                );
            }
        } else if mux {
            server.wait_for("ParallaX mux data mode started").await;
        } else if client_udp {
            client
                .wait_for("UDP fast plane declined by server; continuing on TCP")
                .await;
            assert_eq!(
                client
                    .logs()
                    .matches("UDP fast plane declined by server")
                    .count(),
                1,
                "decline must trip the shared circuit breaker"
            );
        }
        if matches!(case, Case::SocksBoundaries) {
            assert_eq!(
                server.logs().matches("accepted outer connection").count(),
                2,
                "malformed SOCKS must not launch detached handshakes"
            );
        }
    }
    assert!(
        server.child.try_wait().unwrap().is_none(),
        "server must remain available after session teardown"
    );
    assert!(
        client.child.try_wait().unwrap().is_none(),
        "client must remain available after session teardown"
    );
    drop(client);
    drop(server);
    // JoinSet aborts all fixture listeners and their owned connections on panic.
    fixtures.shutdown().await;
    if let Some(ip) = public_target {
        assert_eq!(target_accepts.load(Ordering::SeqCst), 2);
        println!("\nPUBLIC_ROUTE_VERIFIED {ip}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires loopback TCP sockets"]
async fn target_observer_rejects_a_delayed_target_dial() {
    use std::future::Future;
    use std::task::Poll;

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let (checks, requests) = mpsc::unbounded_channel();
    let observer = TargetObserver { checks };
    let accepts = Arc::new(AtomicUsize::new(0));
    let mut fixtures = JoinSet::new();
    fixtures.spawn(serve_target(
        target,
        Arc::clone(&accepts),
        requests,
        None,
        None,
        false,
    ));
    assert_eq!(observer.quiet_count(0).await, Ok(()));

    let check = observer.quiet_count(0);
    tokio::pin!(check);
    std::future::poll_fn(|cx| {
        assert!(check.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // This later FIFO barrier proves the check's initial zero-count snapshot
    // has been acknowledged before the intentionally delayed connection.
    assert_eq!(observer.snapshot().await, 0);
    sleep(Duration::from_millis(25)).await;
    let mut peer = TcpStream::connect(address).await.unwrap();
    peer.shutdown().await.unwrap();
    assert_eq!(check.await, Err(1));
    assert_eq!(observer.quiet_count(1).await, Ok(()));
    fixtures.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_tcp_socks_pq_identity_roundtrip() {
    scenario(Case::Tcp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_tcp_mux_isolates_concurrent_streams() {
    scenario(Case::TcpMux).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_quic_socks_pq_identity_roundtrip() {
    scenario(Case::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_quic_mux_isolates_concurrent_streams() {
    scenario(Case::QuicMux).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_udp_decline_falls_back_and_suppresses_repeated_probes() {
    scenario(Case::DeclineUdp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_udp_blackhole_falls_back_before_server_probe_deadline() {
    scenario(Case::BlackholeUdp).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_stalled_quic_mux_fails_the_open_and_routes_the_next_over_tcp() {
    scenario(Case::StalledQuicMux).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_interrupted_quic_mux_relay_fails_and_new_flow_uses_tcp() {
    scenario(Case::InterruptedQuicRelay {
        mux: true,
        download_only: false,
        brief_outage: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_interrupted_single_quic_relay_fails_and_new_flow_uses_tcp() {
    scenario(Case::InterruptedQuicRelay {
        mux: false,
        download_only: false,
        brief_outage: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_interrupted_download_only_quic_relays_close_via_tcp_control() {
    scenario(Case::InterruptedQuicRelay {
        mux: true,
        download_only: true,
        brief_outage: false,
    })
    .await;
    scenario(Case::InterruptedQuicRelay {
        mux: false,
        download_only: true,
        brief_outage: false,
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP/UDP sockets and shipped child binaries"]
async fn binary_brief_quic_download_outage_preserves_original_flows() {
    for mux in [true, false] {
        scenario(Case::InterruptedQuicRelay {
            mux,
            download_only: true,
            brief_outage: true,
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_wrong_identity_never_opens_a_target() {
    scenario(Case::WrongIdentity).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_client_selected_private_target_is_denied_after_authentication() {
    scenario(Case::DeniedTarget).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_wrong_psk_falls_back_without_target_and_recovers() {
    scenario(Case::WrongPsk).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_wrong_x25519_pin_falls_back_without_target_and_recovers() {
    scenario(Case::WrongX25519).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_untrusted_origin_is_rejected_and_trust_correction_recovers() {
    scenario(Case::UntrustedOrigin).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_origin_name_mismatch_is_rejected_and_sni_correction_recovers() {
    scenario(Case::WrongOriginName).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_unauthenticated_tls_splice_preserves_origin_and_recovers() {
    scenario(Case::OriginSplice).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_malformed_socks_stays_local_then_valid_requests_recover() {
    scenario(Case::SocksBoundaries).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_expired_origin_certificate_is_rejected_before_target_dial() {
    scenario(Case::ExpiredCertificate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_not_yet_valid_origin_certificate_is_rejected_before_target_dial() {
    scenario(Case::FutureCertificate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_wrong_origin_certificate_eku_is_rejected_before_target_dial() {
    scenario(Case::WrongCertificateEku).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_forged_origin_certificate_signature_is_rejected_before_target_dial() {
    scenario(Case::ForgedCertificate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_missing_origin_intermediate_is_rejected_before_target_dial() {
    scenario(Case::MissingIntermediate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_valid_intermediate_origin_chain_roundtrips() {
    scenario(Case::ValidIntermediate).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_socks_invalid_domain_is_forwarded_without_client_resolution() {
    scenario(Case::InvalidDomain).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires loopback TCP sockets and shipped child binaries"]
async fn binary_unavailable_proxy_never_connects_directly_to_target() {
    scenario(Case::ProxyUnavailable).await;
}
