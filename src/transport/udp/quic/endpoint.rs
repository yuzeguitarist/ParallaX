//! Async endpoint / connection façade over the synchronous [`Connection`] state
//! machine (RFC 9000 §5), clean-room.
//!
//! A single per-endpoint driver task owns the [`tokio::net::UdpSocket`] and every
//! live connection's [`Connection`] core behind a mutex. It pumps the cores on
//! three events — an inbound datagram, an armed loss/PTO/keep-alive timer, or a
//! handle nudging it after queuing outbound work — then flushes each touched core's
//! [`Connection::poll_transmit`] to the socket and wakes any blocked handles. The
//! client uses a zero-length source connection id, so the server routes datagrams
//! to connections by the UDP 4-tuple (peer address), matching the scope note in
//! [`super`].
//!
//! This module presents the quinn-shaped surface the carrier expects — `Endpoint`
//! (`client` / `server` / `connect` / `accept` / `local_addr` / `close`),
//! `Connection` (`open_bi` / `accept_bi` / `open_uni` / `accept_uni` /
//! `export_keying_material` / `close`), and `SendStream` / `RecvStream`
//! (`AsyncWrite` / `AsyncRead`) — so the cutover is a re-export swap.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Notify};

use super::conn::{CloseReason, Connection as Core};
use super::packet::{first_packet_space, ConnectionId, PacketSpace};
use super::splice::SpliceFlow;
use crate::tls::quic::{ClientConfig, ClientTicket, QuicTlsError, ZeroRttGuard, QUIC_VERSION_V1};
use zeroize::Zeroizing;

/// Default maximum UDP payload the local QUIC parser accepts.
const MAX_UDP_PAYLOAD: usize = crate::config::DEFAULT_MAX_UDP_PAYLOAD_BYTES as usize;

/// Receive-buffer size when Linux `UDP_GRO` is active. GRO coalesces multiple
/// consecutive same-flow datagrams into ONE `recvmsg`, so the read buffer must hold
/// the coalesced maximum (the kernel caps a GRO super-buffer at 64 KiB) — a buffer
/// sized for a single datagram would truncate the read (`MSG_TRUNC`), dropping the
/// tail datagrams and corrupting the last one. The per-datagram parse ceiling stays
/// `recv_cap()`; this only sizes the gather buffer. 64 KiB is the largest a single
/// GRO read can deliver.
#[cfg(target_os = "linux")]
const GRO_RECV_BUFFER: usize = 64 * 1024;

/// Minimum size of a datagram carrying a client's first Initial (RFC 9000 §14.1):
/// a server MUST discard smaller Initials. Used to gate server connection creation.
const MIN_INITIAL_DATAGRAM: usize = 1200;

/// Hard cap on concurrently-tracked connections. A DoS backstop: UDP source
/// addresses are spoofable and there is no Retry address validation yet, so without
/// a cap an off-path attacker spraying spoofed Initials could allocate connection
/// state without bound. Source quotas cover active plus pending connections.
const MAX_SERVER_CONNS: usize = 4096;
const MAX_SOURCE_CONNS: usize = 64;
const MAX_PENDING_CONNS: usize = 256;
const MAX_SOURCE_PENDING: usize = 8;

/// Hard cap on concurrently-spliced flows (the QUIC origin-fallback relay). A DoS
/// backstop: spoofed sources could otherwise drive unbounded upstream sockets at the
/// origin. Past the cap, new probe flows are dropped — degrading like a real origin
/// shedding under a UDP flood, never amplifying (the relay is 1:1).
const MAX_SPLICE_FLOWS: usize = 256;
const MAX_SOURCE_SPLICES: usize = 16;
const MAINTENANCE_INTERVAL: Duration = Duration::from_millis(25);

/// Idle lifetime of a spliced flow. A flow with no client→origin datagram for this
/// long is reaped (its pump task aborted), bounding state to active relays.
const SPLICE_IDLE: Duration = Duration::from_secs(30);

/// Inclusive freshness window, measured from the marker's own timestamp.
const MARKER_REPLAY_WINDOW: u64 = 3600;

/// Max Initials buffered for one pending marker decision before defaulting to a
/// splice. The Safari-27 ClientHello spans two Initials (PQ-inflated), so the
/// terminate-vs-splice fork can only decide once the full first flight is
/// reassembled; the slack absorbs reordering without letting an Initial-shaped
/// probe pin a held core indefinitely (past it, the flow is spliced to the origin).
const MAX_PENDING_INITIALS: usize = 4;

/// How long a held first flight may stay undecided before it is spliced to the
/// origin instead of held silently. A real QUIC origin ACKs an ack-eliciting
/// Initial within max_ack_delay (~25ms; see MAX_ACK_DELAY in conn.rs); holding
/// silently past that (the prior behaviour held indefinitely until unrelated traffic
/// swept it) is an active-probing distinguisher — a prober sending one incomplete
/// Initial sees a real origin answer while ParallaX stays silent. Kept comfortably
/// above a genuine Safari two-Initial burst's inter-arrival (sub-millisecond when not
/// reordered) so real clients are decided locally before it fires.
///
/// RESIDUAL (documented, NOT closed): this turns an *infinite* silence into a *fixed*
/// ~50ms one — the held core sits in `pending`, which `flush` never transmits, so its
/// Initial ACK is withheld for the window, and 50ms is above max_ack_delay, so a
/// prober crafting one decryptable, non-CH-completing v1 Initial still measures a
/// bounded ~50ms+RTT offset versus the bare origin. This is irreducible in the
/// buffer-decide design (splicing datagram-0 before the marker is visible could never
/// terminate a marked client); an accepted, bounded tradeoff like the first-sighting
/// `marker_fresh` race below. The 50ms value is a reliability choice — a smaller one
/// (toward max_ack_delay) tightens the timing match but risks force-splicing a genuine
/// client whose second Initial is merely reordered under load (such a client then
/// fails closed on the origin cert and self-heals by redialing).
const PENDING_DECIDE_DELAY: Duration = Duration::from_millis(50);

/// Maximum wait for durable disk persistence of an origin-splice auth marker
/// before failing closed to an origin splice. Bounds how long a held first
/// flight can occupy `Driver::persisting` if the disk stalls.
const MARKER_PERSIST_TIMEOUT: Duration = Duration::from_secs(2);

/// Process-wide explicit SO_SNDBUF/SO_RCVBUF for the UDP carrier socket, installed
/// once at startup (see [`configure_udp_socket_buffers`]). Either field `None` keeps
/// kernel autotuning for that direction — the safe default, byte-identical to a build
/// that never calls the configurator. Unlike TCP, a UDP socket has no advertised
/// receive window or window scale, so both directions are entirely wire-invisible;
/// the only effect is how many bytes the kernel will queue before user space reads
/// (recv) or how much it will hold while the path drains (send). A larger recv buffer
/// lets the single-threaded driver absorb inbound bursts without socket-layer drops;
/// a larger send buffer lifts the upload window on high-BDP links where autotuning
/// under-provisions it. An explicit value DISABLES autotuning for that direction and
/// is clamped by the OS maximum.
static UDP_SOCKET_BUFFER_OVERRIDE: std::sync::OnceLock<UdpSocketBuffers> =
    std::sync::OnceLock::new();

#[derive(Clone, Copy, Default)]
struct UdpSocketBuffers {
    send: Option<u32>,
    recv: Option<u32>,
}

/// Set the explicit SO_SNDBUF/SO_RCVBUF requested on the UDP carrier socket, process
/// wide. Call once at startup before any endpoint is bound. A `Some(0)` is treated as
/// `None` (keep autotuning). First call wins; later calls are ignored. With both
/// fields `None`/`0` the socket keeps kernel defaults (no behavioural change).
pub fn configure_udp_socket_buffers(send_bytes: Option<u32>, recv_bytes: Option<u32>) {
    let bufs = UdpSocketBuffers {
        send: send_bytes.filter(|&b| b > 0),
        recv: recv_bytes.filter(|&b| b > 0),
    };
    if UDP_SOCKET_BUFFER_OVERRIDE.set(bufs).is_err() {
        tracing::debug!("udp socket buffer override already set; keeping the first value");
    }
}

/// Apply the configured SO_SNDBUF/SO_RCVBUF to a freshly-bound UDP socket. Best-effort
/// with a getsockopt read-back: the kernel silently clamps to the OS max, and a clamp
/// BELOW the request means autotuning would likely have done better, so surface it
/// (the same diagnostic shape as the TCP path). A no-op when no override is set.
#[cfg(unix)]
fn set_udp_socket_buffers(socket: &UdpSocket) {
    let Some(bufs) = UDP_SOCKET_BUFFER_OVERRIDE.get() else {
        return;
    };
    let _ = apply_udp_socket_buffers(socket, *bufs);
}

/// The buffer sizes the kernel actually applied, read back after the set. `None` for a
/// direction means it was not requested, or the set / read-back failed — so a test can
/// assert the plumbing took effect rather than tautologically passing on a silent
/// failure.
#[cfg(unix)]
#[derive(Debug, Default, PartialEq, Eq)]
struct AppliedUdpBuffers {
    send: Option<usize>,
    recv: Option<usize>,
}

/// Apply explicit buffer sizes to a UDP socket (the pure core of
/// [`set_udp_socket_buffers`], without the global lookup, so it is unit-testable).
/// Returns the read-back applied sizes per direction. A no-op (all-`None`) when both
/// directions are `None`.
#[cfg(unix)]
fn apply_udp_socket_buffers(socket: &UdpSocket, bufs: UdpSocketBuffers) -> AppliedUdpBuffers {
    use socket2::SockRef;

    let mut applied = AppliedUdpBuffers::default();
    if bufs.send.is_none() && bufs.recv.is_none() {
        return applied;
    }
    let sock = SockRef::from(socket);
    if let Some(send) = bufs.send {
        match sock.set_send_buffer_size(send as usize) {
            Ok(()) => {
                if let Ok(got) = sock.send_buffer_size() {
                    applied.send = Some(got);
                    if got < send as usize {
                        tracing::warn!(
                            requested = send,
                            applied = got,
                            "kernel clamped udp SO_SNDBUF (raise net.core.wmem_max / kern.ipc.maxsockbuf)"
                        );
                    }
                }
            }
            Err(_) => tracing::trace!("udp SO_SNDBUF request failed; keeping kernel default"),
        }
    }
    if let Some(recv) = bufs.recv {
        match sock.set_recv_buffer_size(recv as usize) {
            Ok(()) => {
                if let Ok(got) = sock.recv_buffer_size() {
                    applied.recv = Some(got);
                    if got < recv as usize {
                        tracing::warn!(
                            requested = recv,
                            applied = got,
                            "kernel clamped udp SO_RCVBUF (raise net.core.rmem_max / kern.ipc.maxsockbuf)"
                        );
                    }
                }
            }
            Err(_) => tracing::trace!("udp SO_RCVBUF request failed; keeping kernel default"),
        }
    }
    applied
}

#[cfg(not(unix))]
fn set_udp_socket_buffers(_socket: &UdpSocket) {}

/// Await one readable event and read it into `buf`, returning
/// `(total_bytes, peer, segment_size)`. On Linux a `UDP_GRO`-coalesced read reports
/// a `segment_size < total`, telling the caller to re-split `buf[..total]` into the
/// original datagrams; without GRO (or off Linux) `segment_size == total`, i.e. one
/// datagram, so the caller's chunk split is a no-op and behaviour matches
/// `recv_from`.
#[cfg(target_os = "linux")]
async fn recv_datagrams(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, usize, u8)> {
    use std::os::fd::AsFd;
    loop {
        socket.readable().await?;
        match socket.try_io(tokio::io::Interest::READABLE, || {
            super::offload::recv_gro(socket.as_fd(), buf)
        }) {
            Ok(segs) => return Ok((segs.total, segs.peer, segs.segment_size, segs.ecn)),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn recv_datagrams(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, usize, u8)> {
    // No recvmsg/cmsg path off Linux: report Not-ECT (0). Egress ECT(0) still applies
    // (set via setsockopt), so this only means the server cannot read inbound CE marks
    // on non-Linux — acceptable, the deploy target is Linux.
    let (len, peer) = socket.recv_from(buf).await?;
    Ok((len, peer, len, 0))
}

/// Whether `data` is plausibly a client's first Initial: a v1 long-header Initial
/// packet in a datagram padded to the §14.1 minimum. A cheap pre-check so garbage,
/// truncated, or non-Initial datagrams from unknown peers never allocate the
/// (multi-KB) per-connection state.
fn looks_like_initial(data: &[u8]) -> bool {
    data.len() >= MIN_INITIAL_DATAGRAM
        && first_packet_space(data) == Some(PacketSpace::Initial)
        && u32::from_be_bytes([data[1], data[2], data[3], data[4]]) == QUIC_VERSION_V1
}

/// 0-RTT resumption material: the STEK that seals/opens NewSessionTickets and the
/// cross-connection single-use anti-replay guard. Pairing them in one struct makes
/// it impossible to enable 0-RTT acceptance (a STEK) without also wiring the
/// anti-replay guard (RFC 8446 §8), closing the misconfiguration where a replayed
/// ticket's early data would be accepted for the ticket lifetime.
pub struct ZeroRttKeys {
    /// STEK for issuing + accepting 0-RTT resumption tickets.
    pub stek: Zeroizing<[u8; 32]>,
    /// Cross-connection single-use 0-RTT anti-replay guard, installed on every
    /// accepted connection.
    pub guard: Arc<dyn ZeroRttGuard>,
}

/// Server identity for accepting connections. Transport parameters are NOT stored
/// here: they are encoded per-connection from the chosen source connection id (so
/// `initial_source_connection_id` matches the Initial header SCID, RFC 9000 §7.3),
/// see [`Driver::on_datagram`].
pub struct ServerConfig {
    /// DER-encoded certificate chain presented in the TLS Certificate message.
    ///
    /// Shared behind an `Arc` because a server `Core` is built for every well-formed
    /// v1 Initial — including the unauthenticated, source-spoofable ones that only
    /// ever reach the short-lived `pending` table — so cloning the chain by value
    /// copied it once per forged datagram. The chain is immutable after
    /// configuration, so sharing it is free.
    ///
    /// This trims the per-Initial allocation; it does NOT remove the pre-auth cost.
    /// `Core::new_server_with_stek` still parses the PKCS#8 signing key
    /// (`EcdsaKeyPair::from_pkcs8`) and builds the full handshake + BBR + packet-space
    /// state per datagram, which dominates. Bounding that properly needs address
    /// validation (Retry) or a per-source pending budget — deliberately not done here,
    /// since a Retry the fronted origin does not send would itself be a distinguisher.
    pub cert_chain: Arc<Vec<Vec<u8>>>,
    /// PKCS#8 ECDSA P-256 signing key for the CertificateVerify.
    pub signing_key_pkcs8: Vec<u8>,
    /// Offered ALPN protocols (the relay offers exactly `h3`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// 0-RTT resumption keys (STEK + anti-replay guard), or `None` to keep the
    /// server cold-start-only (no NewSessionTicket, no 0-RTT acceptance). Bundling
    /// the two makes "accept 0-RTT without anti-replay" unrepresentable.
    pub zero_rtt: Option<ZeroRttKeys>,
    /// Camouflage origin's UDP/443 address for the REALITY-style fallback splice.
    /// When `Some`, a datagram from an unknown peer that is NOT a well-formed v1
    /// Initial (a probe, garbage, non-v1, version-negotiation-eliciting) is relayed
    /// verbatim to the origin so the prober reaches the TRUE origin (see
    /// [`Driver::on_datagram`]). `None` keeps the current behaviour (drop), so the
    /// splice stays dormant until the server runtime supplies the resolved origin.
    pub origin_udp_addr: Option<SocketAddr>,
    /// Origin-splice auth-marker key `(psk, server static X25519 private)`. When
    /// `Some`, a well-formed v1 Initial whose ClientHello.random carries a valid,
    /// fresh, non-replayed marker is TERMINATED locally (a real ParallaX client);
    /// any other v1 Initial (no/forged/replayed marker) is spliced to the origin.
    /// `None` keeps the current behaviour (every v1 Initial terminates locally), so
    /// the marker fork stays dormant until the server runtime supplies the key.
    pub marker_key: Option<crate::crypto::quic_marker::MarkerKey>,
    /// Persistent single-use anti-replay for accepted markers (issue #74). When
    /// `Some`, a marker's first sighting is recorded in the crash-safe replay cache
    /// so a captured marker replayed after a process / carrier restart is still
    /// spliced to the origin, not re-terminated. `None` falls back to the in-memory
    /// first-sighting cache (cold-start / tests), which is lost on restart.
    pub marker_replay_guard: Option<Arc<crate::transport::udp::marker_replay::MarkerReplayGuard>>,
    /// Operator's authorized-SNI allowlist, paired with `marker_key`. A v1 Initial
    /// carrying a valid + fresh marker terminates locally only if its SNI is on this
    /// list; any other SNI is fronted to the origin, matching the TCP plane's
    /// authorized-SNI gate. Ignored when `marker_key` is `None`: with no marker key,
    /// no marker is ever recovered, so the gate never runs whatever this contains.
    pub authorized_sni: Vec<String>,
    /// Maximum UDP payload accepted by the local QUIC parser. `0` selects the
    /// built-in default ([`MAX_UDP_PAYLOAD`]). If configured, the origin splice
    /// can forward datagrams above this limit without truncating them.
    pub max_udp_payload: usize,
}

/// Failure to establish a connection.
#[derive(Debug)]
pub enum ConnectError {
    /// The TLS / transport layer rejected the handshake.
    Tls(QuicTlsError),
    /// The endpoint driver shut down before the handshake completed.
    EndpointClosed,
    /// The connection closed (peer rejection or idle timeout) before the
    /// handshake completed.
    ConnectionClosed,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Tls(e) => write!(f, "handshake failed: {e:?}"),
            ConnectError::EndpointClosed => write!(f, "endpoint closed"),
            ConnectError::ConnectionClosed => write!(f, "connection closed during handshake"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// A QUIC variable-length integer (RFC 9000 §16), the type error codes + limits
/// travel as. Mirrors `quinn::VarInt` closely enough for the carrier's call sites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarInt(u64);

impl VarInt {
    /// The largest value a QUIC varint can hold (2^62 - 1).
    pub const MAX: VarInt = VarInt((1 << 62) - 1);

    /// Construct from a `u32` (always in range).
    pub fn from_u32(v: u32) -> Self {
        VarInt(v as u64)
    }

    /// The inner value.
    pub fn into_inner(self) -> u64 {
        self.0
    }
}

impl From<u32> for VarInt {
    fn from(v: u32) -> Self {
        VarInt(v as u64)
    }
}

impl From<VarInt> for u64 {
    fn from(v: VarInt) -> u64 {
        v.0
    }
}

/// An application CONNECTION_CLOSE (RFC 9000 §19.19) the peer sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationClose {
    pub error_code: VarInt,
    pub reason: Vec<u8>,
}

/// Why a connection ended (a subset of quinn's `ConnectionError`, matching the
/// carrier's pattern matches).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// The peer sent an application CONNECTION_CLOSE.
    ApplicationClosed(ApplicationClose),
    /// The peer sent a transport CONNECTION_CLOSE.
    ConnectionClosed(VarInt),
    /// This endpoint closed the connection locally.
    LocallyClosed,
    /// The idle timeout fired.
    TimedOut,
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectionError::ApplicationClosed(c) => {
                write!(f, "application closed (code {})", c.error_code.into_inner())
            }
            ConnectionError::ConnectionClosed(code) => {
                write!(f, "connection closed (code {})", code.into_inner())
            }
            ConnectionError::LocallyClosed => write!(f, "locally closed"),
            ConnectionError::TimedOut => write!(f, "idle timed out"),
        }
    }
}

impl std::error::Error for ConnectionError {}

/// Shared per-connection state: the synchronous core behind a mutex, plus the
/// notifications the driver uses to wake blocked handles.
struct ConnShared {
    core: Mutex<Core>,
    peer: SocketAddr,
    /// The client-chosen Destination Connection ID from the first Initial: the value
    /// the client put in its first packet's DCID field (on the server side, peeked off
    /// the wire; on the client side, the CID it chose). A stable-:443 listener routes
    /// an accepted connection back to its originating session by this id (the client
    /// sets it to the session's `offer_id`), since the client's UDP 4-tuple is not
    /// predictable in advance. See [`Connection::peer_initial_dcid`].
    initial_dcid: ConnectionId,
    /// Fired whenever the connection state advances (handshake progress, new
    /// readable data, a newly-accepted stream, or teardown).
    event: Notify,
    /// A relay fault interrupts even tasks that are parked on local I/O.
    relay_failure: watch::Sender<bool>,
    /// Nudge the driver after a handle queues outbound work (a write / open / FIN).
    wake: Arc<Notify>,
    dirty: Arc<Mutex<HashSet<SocketAddr>>>,
    /// Per-stream wakers of `RecvStream::poll_read` calls blocked for data, woken
    /// selectively when that stream receives data/FIN/reset or on close.
    read_wakers: Mutex<HashMap<u64, Waker>>,
    /// Per-stream wakers of `SendStream::poll_write` calls blocked on send-buffer
    /// capacity (backpressure), woken selectively as ACK progress reclaims space.
    write_wakers: Mutex<HashMap<u64, Waker>>,
    /// Set once the connection has been pushed to the accept queue (server only).
    accept_taken: std::sync::atomic::AtomicBool,
}

impl ConnShared {
    fn is_handshaking(&self) -> bool {
        self.core.lock().unwrap().is_handshaking()
    }

    fn is_closed(&self) -> bool {
        self.core.lock().unwrap().is_closed()
    }

    /// Nudge the driver to flush this connection's outbound datagrams.
    fn nudge(&self) {
        self.dirty.lock().unwrap().insert(self.peer);
        self.wake.notify_one();
    }

    fn signal_relay_failure(&self) {
        self.relay_failure
            .send_if_modified(|failed| !std::mem::replace(failed, true));
    }

    /// Register a `poll_read` waker for stream `id`. Called while holding the
    /// core lock so the driver cannot deliver + wake between the read-check and here.
    fn register_read_waker(&self, id: u64, w: &Waker) {
        self.read_wakers.lock().unwrap().insert(id, w.clone());
    }

    /// Drop any parked `poll_read` waker for stream `id` when its handle drops.
    fn remove_read_waker(&self, id: u64) {
        if let Ok(mut wakers) = self.read_wakers.lock() {
            wakers.remove(&id);
        }
    }

    /// Register a `poll_write` waker for stream `id`. Called while holding the
    /// core lock so the driver cannot ack + wake between the capacity check and here.
    fn register_write_waker(&self, id: u64, w: &Waker) {
        self.write_wakers.lock().unwrap().insert(id, w.clone());
    }

    /// Drop any parked `poll_write` waker for stream `id` when its handle drops.
    fn remove_write_waker(&self, id: u64) {
        if let Ok(mut wakers) = self.write_wakers.lock() {
            wakers.remove(&id);
        }
    }

    /// Wake only the streams and async waiters whose state changed in `wakes`.
    fn dispatch_wakes(&self, wakes: super::conn::WakeEvents) {
        if wakes.wake_all {
            self.wake_handles();
            return;
        }
        if wakes.conn_event {
            self.event.notify_waiters();
        }
        if !wakes.read_streams.is_empty() {
            let to_wake: Vec<Waker> = {
                let mut wakers = self.read_wakers.lock().unwrap();
                wakes
                    .read_streams
                    .iter()
                    .filter_map(|id| wakers.remove(id))
                    .collect()
            };
            for w in to_wake {
                w.wake();
            }
        }
        if wakes.wake_all_writes {
            let to_wake: Vec<Waker> = self
                .write_wakers
                .lock()
                .unwrap()
                .drain()
                .map(|(_, w)| w)
                .collect();
            for w in to_wake {
                w.wake();
            }
        } else if !wakes.write_streams.is_empty() {
            let to_wake: Vec<Waker> = {
                let mut wakers = self.write_wakers.lock().unwrap();
                wakes
                    .write_streams
                    .iter()
                    .filter_map(|id| wakers.remove(id))
                    .collect()
            };
            for w in to_wake {
                w.wake();
            }
        }
    }

    /// Wake every blocked reader, writer + async waiter (used on connection close).
    fn wake_handles(&self) {
        self.event.notify_waiters();
        let read: Vec<Waker> = self
            .read_wakers
            .lock()
            .unwrap()
            .drain()
            .map(|(_, w)| w)
            .collect();
        for w in read {
            w.wake();
        }
        let write: Vec<Waker> = self
            .write_wakers
            .lock()
            .unwrap()
            .drain()
            .map(|(_, w)| w)
            .collect();
        for w in write {
            w.wake();
        }
    }
}

/// A request from [`Endpoint::connect`] for the driver to open a client connection.
struct ConnectRequest {
    addr: SocketAddr,
    server_name: String,
    config: Arc<ClientConfig>,
    /// `Some` for a 0-RTT resumption connect: the client offers this ticket and
    /// installs 0-RTT keys so early data can be sent before the handshake completes.
    ticket: Option<ClientTicket>,
    /// Current Unix time in milliseconds (for `obfuscated_ticket_age`); 0 when not
    /// resuming.
    now_ms: u64,
    /// The client-chosen Destination Connection ID for the first Initial. `None` uses
    /// a fresh random CID (the default). A stable-:443 carrier sets it to the session
    /// `offer_id` so the server can route the accepted connection back to its session.
    dcid: Option<ConnectionId>,
    reply: tokio::sync::oneshot::Sender<Result<Arc<ConnShared>, ConnectError>>,
}

/// An async QUIC endpoint: a cheap, cloneable handle onto the driver task that
/// owns the socket (like `quinn::Endpoint`).
#[derive(Clone)]
pub struct Endpoint {
    socket: Arc<UdpSocket>,
    /// Nudge the driver after a handle queues outbound work.
    wake: Arc<Notify>,
    /// Submit a client connect request to the driver.
    connect_tx: mpsc::UnboundedSender<ConnectRequest>,
    /// Ask the driver to close every connection `(error_code, reason)`.
    close_tx: mpsc::UnboundedSender<(u64, Vec<u8>)>,
    /// Receive server-accepted, fully-established connections.
    accept_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Arc<ConnShared>>>>,
    /// The client config used by [`Endpoint::connect`] (set at bind or via
    /// [`Endpoint::set_default_client_config`]).
    default_config: Arc<Mutex<Option<Arc<ClientConfig>>>>,
}

impl Endpoint {
    /// Bind a client endpoint (no server config: it never accepts).
    pub async fn client(bind: SocketAddr) -> io::Result<Endpoint> {
        Self::bind(bind, None).await
    }

    /// Bind a server endpoint that accepts connections with `config`.
    pub async fn server(bind: SocketAddr, config: Arc<ServerConfig>) -> io::Result<Endpoint> {
        Self::bind(bind, Some(config)).await
    }

    async fn bind(bind: SocketAddr, server: Option<Arc<ServerConfig>>) -> io::Result<Endpoint> {
        let socket = Arc::new(UdpSocket::bind(bind).await?);
        // Apply any process-wide explicit SO_SNDBUF/SO_RCVBUF (wire-invisible kernel
        // tuning for high-BDP links). A no-op unless an operator opted in; see
        // [`configure_udp_socket_buffers`].
        set_udp_socket_buffers(&socket);
        // Enable Linux UDP_GRO so the kernel coalesces consecutive same-flow inbound
        // datagrams into one recvmsg (the driver re-splits them). Best-effort and
        // wire-invisible: a kernel without GRO just keeps one-datagram-per-read.
        #[cfg(target_os = "linux")]
        let _ = super::offload::enable_gro(&*socket);
        // Mark egress datagrams ECT(0) (RFC 9000 §13.4): a real Safari QUIC flow does,
        // so leaving them Not-ECT is a passive distinguisher. Best-effort; only the IP
        // header's 2 ECN bits change, never the QUIC payload/sizes/counts.
        #[cfg(unix)]
        let is_ipv6 = socket.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
        #[cfg(unix)]
        let _ = super::offload::enable_ect0(&*socket, is_ipv6);
        // Receive the inbound ECN codepoint so the driver can count CE marks and echo
        // them in ACK_ECN (RFC 9000 §13.4.2). Best-effort and Linux-only (the recv
        // path reads it via recvmsg cmsg); off Linux datagrams read as Not-ECT.
        #[cfg(target_os = "linux")]
        let _ = super::offload::enable_recv_ecn(&*socket, is_ipv6);
        let wake = Arc::new(Notify::new());
        let (connect_tx, connect_rx) = mpsc::unbounded_channel();
        let (close_tx, close_rx) = mpsc::unbounded_channel();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let (marker_persists_tx, marker_persists_rx) = mpsc::unbounded_channel();
        let server_signing_key = server
            .as_ref()
            .and_then(|c| crate::tls::quic::parse_server_signing_key(&c.signing_key_pkcs8));
        let driver = Driver {
            socket: socket.clone(),
            wake: wake.clone(),
            conns: HashMap::new(),
            splices: HashMap::new(),
            marker_replay: HashMap::new(),
            pending: HashMap::new(),
            persisting: HashMap::new(),
            next_persist_id: 0,
            dirty: Arc::new(Mutex::new(HashSet::new())),
            deadlines: BTreeSet::new(),
            conn_deadlines: HashMap::new(),
            next_sweep: Instant::now() + MAINTENANCE_INTERVAL,
            source_counts: HashMap::new(),
            pending_sources: HashMap::new(),
            splice_sources: HashMap::new(),
            initial_budget: (Instant::now(), 256),
            receive_budget: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            server,
            server_signing_key,
            accept_tx,
            connect_rx,
            close_rx,
            marker_persists_tx,
            marker_persists_rx,
            #[cfg(target_os = "linux")]
            gso_scratch: Vec::new(),
        };
        tokio::spawn(driver.run());
        Ok(Endpoint {
            socket,
            wake,
            connect_tx,
            close_tx,
            accept_rx: Arc::new(tokio::sync::Mutex::new(accept_rx)),
            default_config: Arc::new(Mutex::new(None)),
        })
    }

    /// Set the client config [`Endpoint::connect`] uses (like quinn's
    /// `set_default_client_config`).
    pub fn set_default_client_config(&self, config: Arc<ClientConfig>) {
        *self.default_config.lock().unwrap() = Some(config);
    }

    /// The bound local address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Close every connection on this endpoint with an application error code +
    /// reason (RFC 9000 §10.2). Best-effort: the driver sends each CONNECTION_CLOSE.
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let _ = self
            .close_tx
            .send((error_code.into_inner(), reason.to_vec()));
        self.wake.notify_one();
    }

    /// Open a client connection to `addr`, awaiting handshake completion, using the
    /// configured default client config (see [`Endpoint::set_default_client_config`]).
    pub async fn connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connection, ConnectError> {
        self.connect_inner(addr, server_name, None, 0).await
    }

    /// Like [`Self::connect`] but offers `ticket` for a 0-RTT resumption: any data
    /// written to a stream before the handshake completes is sent under the 0-RTT
    /// keys (early data). `now_ms` is the current Unix time in milliseconds (for
    /// `obfuscated_ticket_age`). Falls back transparently to a full 1-RTT handshake
    /// if the server rejects the ticket.
    pub async fn connect_resumption(
        &self,
        addr: SocketAddr,
        server_name: &str,
        ticket: ClientTicket,
        now_ms: u64,
    ) -> Result<Connection, ConnectError> {
        self.connect_inner(addr, server_name, Some(ticket), now_ms)
            .await
    }

    /// Like [`Self::connect_resumption`] but returns as soon as the connection is
    /// constructed — BEFORE the handshake completes — so the caller can open streams
    /// and write 0-RTT early data (sent under the 0-RTT keys until the handshake
    /// installs 1-RTT keys; RFC 9001 §4.6). Await [`Connection::wait_established`]
    /// before relying on 1-RTT-only facilities (the exporter, or reads of the peer's
    /// 1-RTT response). If the server rejects the ticket, the early data is
    /// retransmitted under 1-RTT by normal loss recovery — no data is lost.
    pub async fn connect_resumption_0rtt(
        &self,
        addr: SocketAddr,
        server_name: &str,
        ticket: ClientTicket,
        now_ms: u64,
    ) -> Result<Connection, ConnectError> {
        let shared = self
            .submit_connect(addr, server_name, Some(ticket), now_ms, None)
            .await?;
        // 0-RTT keys are installed at construction (new_client_resumption), so the
        // returned handle can send early data immediately; the handshake continues
        // in the background.
        Ok(Connection { shared })
    }

    /// Like [`Self::connect_resumption_0rtt`] but the first Initial carries `dcid` as
    /// its Destination Connection ID (= the session's offer DCID), so a stable-:443
    /// carrier can route the resumed connection back to its session.
    pub async fn connect_resumption_0rtt_with_dcid(
        &self,
        addr: SocketAddr,
        server_name: &str,
        ticket: ClientTicket,
        now_ms: u64,
        dcid: ConnectionId,
    ) -> Result<Connection, ConnectError> {
        let shared = self
            .submit_connect(addr, server_name, Some(ticket), now_ms, Some(dcid))
            .await?;
        Ok(Connection { shared })
    }

    async fn connect_inner(
        &self,
        addr: SocketAddr,
        server_name: &str,
        ticket: Option<ClientTicket>,
        now_ms: u64,
    ) -> Result<Connection, ConnectError> {
        let shared = self
            .submit_connect(addr, server_name, ticket, now_ms, None)
            .await?;
        let conn = Connection { shared };
        conn.wait_established().await?;
        Ok(conn)
    }

    /// Open a client connection whose first Initial carries `dcid` as its Destination
    /// Connection ID (instead of a random CID), awaiting handshake completion. A
    /// stable-:443 carrier sets `dcid` to the session's offer DCID so the server can
    /// route the accepted connection back to its originating session.
    pub async fn connect_with_dcid(
        &self,
        addr: SocketAddr,
        server_name: &str,
        dcid: ConnectionId,
    ) -> Result<Connection, ConnectError> {
        let shared = self
            .submit_connect(addr, server_name, None, 0, Some(dcid))
            .await?;
        let conn = Connection { shared };
        conn.wait_established().await?;
        Ok(conn)
    }

    /// Submit a connect request to the driver and await the constructed connection
    /// handle (0-RTT keys, if a ticket was offered, are installed at construction).
    /// Shared by the handshake-awaiting connects and the 0-RTT early-data connect.
    async fn submit_connect(
        &self,
        addr: SocketAddr,
        server_name: &str,
        ticket: Option<ClientTicket>,
        now_ms: u64,
        dcid: Option<ConnectionId>,
    ) -> Result<Arc<ConnShared>, ConnectError> {
        let config = self
            .default_config
            .lock()
            .unwrap()
            .clone()
            .ok_or(ConnectError::EndpointClosed)?;
        let (reply, reply_rx) = tokio::sync::oneshot::channel();
        self.connect_tx
            .send(ConnectRequest {
                addr,
                server_name: server_name.to_string(),
                config,
                ticket,
                now_ms,
                dcid,
                reply,
            })
            .map_err(|_| ConnectError::EndpointClosed)?;
        // Outer `?`: the driver dropped the sender (endpoint gone). The remaining
        // Result is the driver's own client-init/TLS outcome.
        reply_rx.await.map_err(|_| ConnectError::EndpointClosed)?
    }

    /// Accept the next fully-established incoming connection (server endpoints).
    /// Returns `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<Connection> {
        let shared = {
            let mut rx = self.accept_rx.lock().await;
            rx.recv().await
        }?;
        Some(Connection { shared })
    }
}

/// A held first-flight Initial awaiting the buffer-decide-then-route marker fork
/// (see [`Driver::pending`]). The core has been fed every datagram but never
/// flushed (it is not in `conns`, so the run loop neither transmits nor times it
/// out), so on a terminate decision it is promoted intact, and on a splice decision
/// the raw `datagrams` are replayed to the origin verbatim.
struct PendingInitial {
    shared: Arc<ConnShared>,
    datagrams: Vec<Vec<u8>>,
    /// Follow-up datagrams (e.g. 0-RTT early data) received while the flight is
    /// in `Driver::persisting` waiting for durable marker commit. Never fed into
    /// `core` until `authorize_client_hello()` succeeds; discarded with `shared`
    /// if persistence fails (the raw copies live in `datagrams` for splice).
    deferred_datagrams: Vec<(Vec<u8>, super::conn::EcnCodepoint)>,
    /// Cumulative payload bytes stored in `datagrams`, bounding per-entry memory.
    datagram_bytes: usize,
    /// First-arrival time of this flight, fixed at creation. Drives the
    /// [`PENDING_DECIDE_DELAY`] decision deadline so an undecided flight is spliced
    /// to the origin rather than held silently (an active-probing tell).
    created: Instant,
}

/// The endpoint driver: owns the socket + all live connections, pumping them on
/// every IO / timer / wake event.
struct Driver {
    socket: Arc<UdpSocket>,
    wake: Arc<Notify>,
    conns: HashMap<SocketAddr, Arc<ConnShared>>,
    /// Active origin-fallback relays, keyed by client 4-tuple, with last-activity
    /// time for idle reaping. A flow here is NOT a ParallaX connection — its
    /// datagrams are forwarded verbatim to the origin (see [`Self::on_datagram`]).
    splices: HashMap<SocketAddr, (SpliceFlow, Instant)>,
    /// Initial-time auth-marker replay cache, keyed on `(nonce, timestamp)` with the
    /// marker timestamp for window eviction: a marker is TERMINATED only on its first
    /// sighting, so a captured-and-replayed marker (a later sighting) is spliced to
    /// the origin instead of re-exposing the local termination path.
    marker_replay: HashMap<([u8; 12], u64), u64>,
    /// Unknown-peer Initials held for the buffer-decide-then-route marker fork. The
    /// Safari ClientHello spans two Initials, so terminate-vs-splice can only be
    /// decided once the full first flight is reassembled. Each entry holds the
    /// fed-but-never-flushed server core and the raw datagrams verbatim, so a splice
    /// decision can replay them to the origin byte-for-byte. Only populated when
    /// `marker_key` is set (otherwise the cold-start path terminates immediately).
    pending: HashMap<SocketAddr, PendingInitial>,
    /// Marked first flights whose ClientHello passed marker verification and
    /// are waiting for durable replay-journal confirmation before calling
    /// `authorize_client_hello()` or transmitting any local server bytes.
    /// Paired with a monotonic generation ID so a stale persistence completion
    /// for an evicted flight can never authorize or splice a newer flight from
    /// the same source address.
    persisting: HashMap<SocketAddr, (u64, PendingInitial)>,
    next_persist_id: u64,
    dirty: Arc<Mutex<HashSet<SocketAddr>>>,
    deadlines: BTreeSet<(Instant, SocketAddr)>,
    conn_deadlines: HashMap<SocketAddr, Instant>,
    next_sweep: Instant,
    source_counts: HashMap<IpAddr, usize>,
    pending_sources: HashMap<IpAddr, usize>,
    splice_sources: HashMap<IpAddr, usize>,
    initial_budget: (Instant, usize),
    receive_budget: Arc<std::sync::atomic::AtomicUsize>,
    server: Option<Arc<ServerConfig>>,
    /// Pre-parsed server ECDSA P-256 signing key shared across accepted connections.
    server_signing_key: Option<Arc<aws_lc_rs::signature::EcdsaKeyPair>>,
    accept_tx: mpsc::UnboundedSender<Arc<ConnShared>>,
    connect_rx: mpsc::UnboundedReceiver<ConnectRequest>,
    close_rx: mpsc::UnboundedReceiver<(u64, Vec<u8>)>,
    marker_persists_tx: mpsc::UnboundedSender<(SocketAddr, u64, bool)>,
    marker_persists_rx: mpsc::UnboundedReceiver<(SocketAddr, u64, bool)>,
    /// Reusable GSO coalescing buffer (Linux only). The per-flush, per-run buffer that
    /// concatenates a same-size run before the `UDP_SEGMENT` send was a fresh heap
    /// allocation + copy on every bulk flush; reusing one buffer across flushes drops
    /// the allocation. Cleared (length 0, capacity retained) before each run.
    #[cfg(target_os = "linux")]
    gso_scratch: Vec<u8>,
}

impl Driver {
    /// The server may configure its local parse limit. Clients use the built-in
    /// limit because peers do not negotiate a configurable client receive cap.
    fn recv_cap(&self) -> usize {
        match self.server.as_ref().map(|c| c.max_udp_payload) {
            Some(n) if n != 0 => n,
            _ => MAX_UDP_PAYLOAD,
        }
    }

    async fn run(mut self) {
        // Linux UDP_GRO can coalesce multiple datagrams into a 64 KiB read.
        #[cfg(target_os = "linux")]
        let mut buf = vec![0u8; self.recv_cap().max(GRO_RECV_BUFFER)];
        #[cfg(not(target_os = "linux"))]
        let mut buf = {
            let max_udp_payload = crate::config::MAX_UDP_PAYLOAD_BYTES as usize;
            let forwards_to_origin = self
                .server
                .as_ref()
                .is_some_and(|c| c.origin_udp_addr.is_some());
            // A splice needs the complete datagram. Endpoints that only parse
            // locally need one extra byte to detect and reject oversize reads.
            let capacity = if forwards_to_origin {
                max_udp_payload
            } else {
                self.recv_cap().saturating_add(1).min(max_udp_payload)
            };
            vec![0u8; capacity]
        };
        loop {
            let socket = self.socket.clone();
            let wake = self.wake.clone();
            let deadline = self.next_deadline();

            tokio::select! {
                r = recv_datagrams(&socket, &mut buf) => {
                    match r {
                        Ok((total, peer, segment_size, ecn)) => {
                            // GRO only ever coalesces datagrams from a SINGLE source
                            // 4-tuple AND a single ECN codepoint (kernel invariants), so
                            // one `peer` + one `ecn` is correct for every chunk of this
                            // read. `segment_size == total` (no GRO cmsg) yields a single
                            // chunk == the old `recv_from` behaviour.
                            let seg = segment_size.max(1);
                            // Observe the GRO coalescing factor (PR #120 follow-up #1).
                            // Only the Linux path is a real recvmsg/GRO read; the
                            // non-Linux recv_from always reports segment_size == total
                            // (one chunk), so recording it would falsely inflate the
                            // GRO read count.
                            #[cfg(target_os = "linux")]
                            {
                                let chunks = total.div_ceil(seg).max(1) as u64;
                                super::offload::record_gro_read(chunks);
                            }
                            // `on_datagram_in_place` decrypts active local connections
                            // directly in `buf` without a per-datagram heap copy;
                            // unknown/pending/persisting/spliced flows fall through to
                            // `on_datagram` with `chunk` untouched for verbatim splice.
                            for chunk in buf[..total].chunks_mut(seg) {
                                self.on_datagram_in_place(chunk, peer, ecn);
                            }
                        }
                        Err(_) => continue,
                    }
                }
                req = self.connect_rx.recv() => {
                    match req {
                        Some(req) => self.on_connect(req),
                        None => return, // endpoint dropped
                    }
                }
                close = self.close_rx.recv() => {
                    if let Some((code, reason)) = close {
                        for c in self.conns.values() {
                            c.core.lock().unwrap().close(code, &reason);
                            c.nudge();
                            c.wake_handles();
                        }
                        for (peer, (_, p)) in self.persisting.drain() {
                            decrement(&mut self.pending_sources, source_key(peer));
                            decrement(&mut self.source_counts, source_key(peer));
                            p.shared.core.lock().unwrap().close(code, &reason);
                            p.shared.nudge();
                            p.shared.wake_handles();
                        }
                    }
                }
                Some((peer, persist_id, durable)) = self.marker_persists_rx.recv() => {
                    self.finish_persisting(peer, persist_id, durable, Instant::now());
                }
                _ = wake.notified() => {}
                _ = sleep_until(deadline) => self.on_timeout(),
            }

            self.flush().await;
        }
    }

    /// Connection timers are indexed when a touched core is flushed. Bounded
    /// periodic maintenance handles splice expiry and pending-flight decisions.
    fn next_deadline(&self) -> Option<Instant> {
        Some(
            self.deadlines
                .first()
                .map_or(self.next_sweep, |(d, _)| (*d).min(self.next_sweep)),
        )
    }

    fn on_timeout(&mut self) {
        let now = Instant::now();
        while let Some(&(deadline, peer)) = self.deadlines.first() {
            if deadline > now {
                break;
            }
            self.deadlines.remove(&(deadline, peer));
            self.conn_deadlines.remove(&peer);
            if let Some(c) = self.conns.get(&peer) {
                let mut core = c.core.lock().unwrap();
                let was_open = !core.is_closed();
                core.handle_timeout(now);
                if was_open && core.relay_path_stalled() {
                    c.signal_relay_failure();
                }
                let wakes = core.take_wake_events();
                drop(core);
                c.dispatch_wakes(wakes);
                self.dirty.lock().unwrap().insert(peer);
            }
        }
        if now < self.next_sweep {
            return;
        }
        self.next_sweep = now + MAINTENANCE_INTERVAL;
        // Reap origin-splice flows idle past SPLICE_IDLE (their deadline is armed in
        // next_deadline) so a peer that opens flows then goes silent cannot pin upstream
        // sockets + pump tasks to the hard cap. Wire-silent: a UDP relay just stops
        // forwarding (SpliceFlow::drop aborts the pump), no teardown packet.
        self.sweep_idle_splices(now);
        // Resolve any held first flight whose decision deadline elapsed: decide_pending
        // now falls through to a splice (the CH never completed), so an incomplete
        // Initial reaches the origin instead of being held silently. Collect first to
        // avoid borrowing `self.pending` across the `decide_pending` calls.
        let overdue: Vec<SocketAddr> = self
            .pending
            .iter()
            .filter(|(_, p)| now.duration_since(p.created) >= PENDING_DECIDE_DELAY)
            .map(|(addr, _)| *addr)
            .collect();
        for peer in overdue {
            self.decide_pending(peer, now);
        }
    }

    /// Zero-copy receive hot path for already-admitted local connections: decrypts
    /// directly inside the driver's reusable socket buffer without allocating a
    /// per-datagram `Vec`. Any other flow (unknown, spliced, pending, persisting)
    /// delegates untouched to [`Self::on_datagram`].
    fn on_datagram_in_place(&mut self, data: &mut [u8], peer: SocketAddr, ecn: u8) {
        if let Some(c) = self.conns.get(&peer) {
            if data.len() > self.recv_cap() {
                return;
            }
            let now = Instant::now();
            let ecn = super::conn::EcnCodepoint::from_bits(ecn);
            self.dirty.lock().unwrap().insert(peer);
            let mut core = c.core.lock().unwrap();
            if let Err(error) = core.handle_datagram_ecn_in_place(data, ecn, now) {
                close_datagram_error(&mut core, error);
            }
            let wakes = core.take_wake_events();
            drop(core);
            c.dispatch_wakes(wakes);
            return;
        }
        self.on_datagram(data, peer, ecn);
    }

    fn on_datagram(&mut self, data: &[u8], peer: SocketAddr, ecn: u8) {
        let now = Instant::now();
        let ecn = super::conn::EcnCodepoint::from_bits(ecn);
        // The `max_udp_payload` recv ceiling (issue #75) bounds what we PARSE, so it
        // gates only the locally-terminating paths below. It must NOT gate the
        // origin-splice relay: dropping an over-cap datagram before the splice made
        // ParallaX go silent in the [recv_cap, 64 KiB] window, while the real origin
        // it fronts would parse and answer that same datagram — an active-probe
        // distinguisher. Over-cap traffic is now relayed verbatim and the ORIGIN
        // decides, which is exactly the property the splice exists to provide.
        let oversize = data.len() > self.recv_cap();
        if let Some(c) = self.conns.get(&peer) {
            // Locally admitted connection: the cap holds before and after TLS.
            if oversize {
                return;
            }
            self.dirty.lock().unwrap().insert(peer);
            let mut core = c.core.lock().unwrap();
            if let Err(error) = core.handle_datagram_ecn(data, ecn, now) {
                // Held marker/origin-splice cores use the separate pending path.
                // Every resident connection must terminate on a fatal TLS error,
                // including a server that has not received client Finished yet.
                close_datagram_error(&mut core, error);
            }
            let wakes = core.take_wake_events();
            drop(core);
            c.dispatch_wakes(wakes);
            return;
        }
        // A new Initial can carry a genuine marker even if a spoofed datagram
        // pre-planted an origin relay for this four-tuple. Re-check it before the
        // relay route, retaining the relay until authentication succeeds.
        let retry_marker = !oversize
            && looks_like_initial(data)
            && self.server.as_ref().is_some_and(|c| c.marker_key.is_some());
        if !retry_marker
            && !self.pending.contains_key(&peer)
            && !self.persisting.contains_key(&peer)
        {
            if let Some((flow, last)) = self.splices.get_mut(&peer) {
                let _ = flow.forward(data);
                *last = now;
                return;
            }
        }
        // A datagram for an in-progress marker decision: feed it into the held core
        // and re-evaluate the terminate-vs-splice fork (the Safari ClientHello spans
        // two Initials, so the decision matures only once the whole CH is parsed).
        if self.pending.contains_key(&peer) {
            if oversize {
                let mut p = self.pending.remove(&peer).expect("pending entry");
                decrement(&mut self.pending_sources, source_key(peer));
                decrement(&mut self.source_counts, source_key(peer));
                p.datagrams.push(data.to_vec());
                if let Some(origin) = self.server.as_ref().and_then(|c| c.origin_udp_addr) {
                    self.splice_pending(peer, origin, p.datagrams, now);
                }
                return;
            }
            self.feed_pending(peer, data, ecn, now);
            return;
        }
        if self.persisting.contains_key(&peer) {
            let max_bytes = MAX_PENDING_INITIALS.saturating_mul(self.recv_cap());
            let over_budget = self.persisting.get(&peer).is_some_and(|(_, p)| {
                p.datagrams.len() >= MAX_PENDING_INITIALS
                    || p.datagram_bytes.saturating_add(data.len()) > max_bytes
            });
            if oversize || over_budget {
                let (_, mut p) = self.persisting.remove(&peer).expect("persisting entry");
                decrement(&mut self.pending_sources, source_key(peer));
                decrement(&mut self.source_counts, source_key(peer));
                p.datagrams.push(data.to_vec());
                if let Some(origin) = self.server.as_ref().and_then(|c| c.origin_udp_addr) {
                    self.splice_pending(peer, origin, p.datagrams, now);
                }
                return;
            }
            if let Some((_, p)) = self.persisting.get_mut(&peer) {
                // Queue follow-up datagrams (such as 0-RTT early data) without
                // feeding `core` before durable commit + `authorize_client_hello()`
                // installs 0-RTT keys; zero bytes leave while persisting, and a
                // persist failure splices `p.datagrams` verbatim without ever
                // touching `core`.
                let copy = data.to_vec();
                p.datagram_bytes = p.datagram_bytes.saturating_add(copy.len());
                p.datagrams.push(copy.clone());
                p.deferred_datagrams.push((copy, ecn));
            }
            return;
        }
        // A datagram from an unknown peer: open a server connection if configured.
        let Some(cfg) = self.server.clone() else {
            return;
        };
        // Not a well-formed v1 Initial from an unknown peer ⇒ not a ParallaX client
        // (a probe, garbage, non-v1, or version-negotiation-eliciting packet). The
        // QUIC analogue of the TCP REALITY fallback: relay it verbatim to the real
        // origin so an active prober reaches the TRUE origin and ParallaX emits
        // nothing of its own. Dormant (drop, the prior behaviour) until the server
        // runtime supplies `origin_udp_addr`. An over-cap datagram takes this same
        // route: we will not parse it, so the origin — not our silence — answers.
        if oversize || !looks_like_initial(data) {
            if let Some(origin) = cfg.origin_udp_addr {
                self.open_splice(peer, origin, data, now);
            }
            return;
        }
        // Reap held flights whose owner vanished mid-first-flight, before the cap
        // check and any allocation (bounds held cores to active arrivals).
        // Bound state creation (review finding #1): held + active cores never exceed
        // the hard cap. Past the cap we must NOT allocate a Box<ServerHandshake> +
        // Bbr + spaces (unauthenticated DoS). But a silent drop here is a present-tense
        // distinguisher: the TCP plane sheds an overflow to the origin fallback
        // (cap_shed_fallback_or_fin), so a QUIC plane that instead goes silent at its
        // cap diverges observably from a real origin under load. Shed this v1 Initial
        // to the origin splice too — a verbatim 1:1 relay, so the prober reaches the
        // TRUE origin (which answers like the real server it is) and the two transports
        // behave identically when saturated. The splice has its own independent
        // MAX_SPLICE_FLOWS budget, so this adds no unbounded resource surface; once
        // that budget is also exhausted the splice itself sheds, degrading exactly like
        // an origin under a UDP flood. Dormant (drop, the prior behaviour) until the
        // runtime supplies `origin_udp_addr`.
        let source = source_key(peer);
        if now.duration_since(self.initial_budget.0) >= Duration::from_secs(1) {
            self.initial_budget = (now, 256);
        }
        if self.conns.len() + self.pending.len() + self.persisting.len() >= MAX_SERVER_CONNS
            || self.source_counts.get(&source).copied().unwrap_or(0) >= MAX_SOURCE_CONNS
            || self.pending.len() + self.persisting.len() >= MAX_PENDING_CONNS
            || self.pending_sources.get(&source).copied().unwrap_or(0) >= MAX_SOURCE_PENDING
            || self.initial_budget.1 == 0
        {
            if let Some(origin) = cfg.origin_udp_addr {
                self.open_splice(peer, origin, data, now);
            }
            return;
        }
        self.initial_budget.1 -= 1;
        // Random source connection id (RFC 9000 §5.1). A monotonic counter would make
        // every connection accepted by one bind serially linkable (a present-tense
        // fingerprint a real origin never exhibits — real servers use unpredictable
        // CIDs). The header SCID and the `initial_source_connection_id` transport
        // parameter both derive from this same value, so they stay consistent
        // (RFC 9000 §7.3).
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        let mut scid = [0u8; 8];
        SystemRandom::new()
            .fill(&mut scid)
            .expect("system RNG available");
        // The client's chosen DCID, peeked off the first Initial without decryption: a
        // stable-:443 carrier routes the accepted connection back to its session by this
        // id, and it is bound into the auth-marker MAC (issue #74) so a captured marker
        // cannot be lifted onto a different DCID. Falls back to empty if the header
        // cannot be parsed; the marker fork has already validated `looks_like_initial`.
        let initial_dcid = super::packet::peek_long_cids(data)
            .map(|(dcid, _scid)| dcid)
            .unwrap_or_else(|_| ConnectionId::new(&[]));
        let core = match Core::new_server_with_stek(
            cfg.cert_chain.clone(),
            &cfg.signing_key_pkcs8,
            cfg.alpn_protocols.clone(),
            // Encode the server transport parameters with THIS connection's source
            // CID, so initial_source_connection_id matches the Initial header SCID
            // (RFC 9000 §7.3) instead of a stale config-time placeholder.
            super::transport_params::TransportParameters::server(&scid).encode_server(),
            ConnectionId::new(&scid),
            cfg.zero_rtt.as_ref().map(|z| z.stek.clone()),
        ) {
            Ok(mut core) => {
                if let Some(key) = &self.server_signing_key {
                    core.set_signing_key(key.clone());
                }
                core.set_receive_budget(self.receive_budget.clone());
                // Install the shared single-use 0-RTT anti-replay guard so a replayed
                // ticket on any connection is rejected (falls back to 1-RTT). Paired
                // with the STEK in `zero_rtt`, so enabling 0-RTT always wires the guard.
                if let Some(z) = cfg.zero_rtt.as_ref() {
                    core.set_zero_rtt_replay_guard(z.guard.clone());
                }
                // Install the auth-marker key BEFORE the ClientHello is processed: the
                // marker is verified during handle_datagram and read back below. The
                // first-Initial DCID is bound into the marker MAC (issue #74).
                if let Some((psk, static_priv)) = &cfg.marker_key {
                    core.set_marker_key(
                        psk.clone(),
                        static_priv.clone(),
                        initial_dcid.as_slice().to_vec(),
                        cfg.authorized_sni.clone(),
                    );
                }
                core
            }
            Err(_) => return,
        };
        let shared = Arc::new(ConnShared {
            core: Mutex::new(core),
            peer,
            initial_dcid,
            event: Notify::new(),
            relay_failure: watch::Sender::new(false),
            wake: self.wake.clone(),
            dirty: self.dirty.clone(),
            read_wakers: Mutex::new(HashMap::new()),
            write_wakers: Mutex::new(HashMap::new()),
            accept_taken: std::sync::atomic::AtomicBool::new(false),
        });
        let initial_result = shared
            .core
            .lock()
            .unwrap()
            .handle_datagram_ecn(data, ecn, now);
        if let Err(error) = initial_result {
            close_datagram_error(&mut shared.core.lock().unwrap(), error);
        }

        // Cold-start (no marker key): terminate locally immediately, exactly as the
        // pre-marker behaviour — no buffering, no added per-connection latency.
        if cfg.marker_key.is_none() {
            *self.source_counts.entry(source).or_default() += 1;
            self.conns.insert(peer, shared);
            self.dirty.lock().unwrap().insert(peer);
            return;
        }

        // Origin-splice marker fork — buffer-decide-then-route. The Safari-27
        // ClientHello spans TWO Initials, and the marker's ECDH needs the client's
        // X25519 share (carried in the SECOND Initial), so terminate-vs-splice cannot
        // be decided on this first datagram. Hold the fed-but-never-flushed core plus
        // the raw datagram: a held core is NOT in `conns`, so the run loop never
        // transmits or times it out — zero ParallaX bytes escape while we wait. Once
        // the full CH is reassembled, [`Self::decide_pending`] promotes a valid +
        // fresh + non-replayed marker to a local termination, and splices everything
        // else to the origin (replaying the buffered datagrams verbatim).
        self.pending.insert(
            peer,
            PendingInitial {
                shared,
                datagram_bytes: data.len(),
                datagrams: vec![data.to_vec()],
                deferred_datagrams: Vec::new(),
                created: now,
            },
        );
        *self.source_counts.entry(source).or_default() += 1;
        *self.pending_sources.entry(source).or_default() += 1;
        self.decide_pending(peer, now);
    }

    /// Feed a follow-up datagram into a peer's held first flight, then re-run the
    /// marker decision.
    fn feed_pending(
        &mut self,
        peer: SocketAddr,
        data: &[u8],
        ecn: super::conn::EcnCodepoint,
        now: Instant,
    ) {
        if let Some(p) = self.pending.get_mut(&peer) {
            let mut core = p.shared.core.lock().unwrap();
            if let Err(error) = core.handle_datagram_ecn(data, ecn, now) {
                close_datagram_error(&mut core, error);
            }
            p.datagram_bytes = p.datagram_bytes.saturating_add(data.len());
            p.datagrams.push(data.to_vec());
        }
        self.decide_pending(peer, now);
    }

    /// Resolve a held first flight once enough of it has arrived. Promote it to a
    /// local connection on a valid + fresh marker, or splice it to the origin
    /// otherwise. While the ClientHello is still incomplete AND the buffer budget
    /// remains, this is a no-op: nothing is emitted and the flight keeps buffering.
    fn decide_pending(&mut self, peer: SocketAddr, now: Instant) {
        let (processed, marker, count, held_for, failed) = match self.pending.get(&peer) {
            Some(p) => {
                let core = p.shared.core.lock().unwrap();
                (
                    core.client_hello_processed(),
                    core.marker_result(),
                    p.datagrams.len(),
                    now.duration_since(p.created),
                    core.is_closed(),
                )
            }
            None => return,
        };
        // CH not yet parsed and budget remains: keep buffering, emit nothing — but
        // only until the decision deadline. Past it, fall through to a splice so an
        // incomplete first flight reaches the origin (which ACKs like a real origin)
        // instead of being held silently, which is an active-probing distinguisher.
        // A later frame may fail after a marked CH parsed: such held cores must
        // splice without authorizing the CH or flushing their queued local close.
        if !failed && !processed && count < MAX_PENDING_INITIALS && held_for < PENDING_DECIDE_DELAY
        {
            return;
        }
        let p = self.pending.remove(&peer).expect("pending entry present");
        // Terminate ONLY on a parsed CH carrying a valid marker on its FIRST sighting;
        // a replay (same nonce/ts) returns Rejected and is spliced. `marker_fresh` runs
        // at most once per flight (only here, when the CH is decided), so a buffered
        // or replayed flight never pollutes the replay cache. When a disk-backed
        // journal is configured, `marker_fresh` returns `Pending(rx)` so local
        // handshake authorization waits for durable `fsync` confirmation first.
        let sighting = if !failed && processed {
            match marker {
                Some(m) => self.marker_fresh(m, now),
                None => crate::transport::udp::marker_replay::MarkerSighting::Rejected,
            }
        } else {
            crate::transport::udp::marker_replay::MarkerSighting::Rejected
        };
        match sighting {
            crate::transport::udp::marker_replay::MarkerSighting::Admitted => {
                decrement(&mut self.pending_sources, source_key(peer));
                self.promote_pending(peer, p);
            }
            crate::transport::udp::marker_replay::MarkerSighting::Pending(rx) => {
                // Keep `p` off `self.conns` (and keep `pending_sources` /
                // `source_counts` charged) until the journal durably commits.
                // Zero server bytes escape while persistence is in flight.
                // Tag the entry with a monotonic generation ID so an evicted
                // flight's completion can never authorize a later flight from
                // the same peer address.
                self.next_persist_id = self.next_persist_id.wrapping_add(1);
                let persist_id = self.next_persist_id;
                self.persisting.insert(peer, (persist_id, p));
                let tx = self.marker_persists_tx.clone();
                tokio::spawn(async move {
                    let durable = matches!(
                        tokio::time::timeout(MARKER_PERSIST_TIMEOUT, rx).await,
                        Ok(Ok(true))
                    );
                    let _ = tx.send((peer, persist_id, durable));
                });
            }
            crate::transport::udp::marker_replay::MarkerSighting::Rejected => {
                decrement(&mut self.pending_sources, source_key(peer));
                self.splice_rejected_pending(peer, p, now);
            }
        }
    }

    fn finish_persisting(
        &mut self,
        peer: SocketAddr,
        persist_id: u64,
        durable: bool,
        now: Instant,
    ) {
        if self
            .persisting
            .get(&peer)
            .is_none_or(|(id, _)| *id != persist_id)
        {
            return;
        }
        let Some((_, p)) = self.persisting.remove(&peer) else {
            return;
        };
        decrement(&mut self.pending_sources, source_key(peer));
        let failed = p.shared.core.lock().unwrap().is_closed();
        if durable && !failed {
            self.promote_pending(peer, p);
        } else {
            self.splice_rejected_pending(peer, p, now);
        }
    }

    fn promote_pending(&mut self, peer: SocketAddr, p: PendingInitial) {
        // Promote intact: the buffered server flight flushes on the run loop's
        // next `flush()`, right after this decision completes.
        let now = Instant::now();
        {
            let mut core = p.shared.core.lock().unwrap();
            let result = core.authorize_client_hello();
            if result.is_err() {
                core.close_transport(0x100 + 80, 0x06, b"handshake failed");
            } else {
                // Replay any follow-up datagrams (such as 0-RTT early data) that
                // arrived while durable marker persistence was in flight, now that
                // `authorize_client_hello()` has installed the 0-RTT keys.
                for (mut dg, ecn) in p.deferred_datagrams {
                    if let Err(error) = core.handle_datagram_ecn_in_place(&mut dg, ecn, now) {
                        close_datagram_error(&mut core, error);
                        break;
                    }
                }
            }
        }
        self.remove_splice(peer);
        self.conns.insert(peer, p.shared);
        self.dirty.lock().unwrap().insert(peer);
    }

    fn splice_rejected_pending(&mut self, peer: SocketAddr, p: PendingInitial, now: Instant) {
        decrement(&mut self.source_counts, source_key(peer));
        // Splice: drop the held core (no ParallaX bytes ever left it) and replay the
        // buffered datagrams to the origin verbatim, so the prober reaches the TRUE
        // origin. Dormant unless the runtime supplied `origin_udp_addr`.
        drop(p.shared);
        if let Some(origin) = self.server.as_ref().and_then(|c| c.origin_udp_addr) {
            self.splice_pending(peer, origin, p.datagrams, now);
        }
    }

    /// Open an origin-fallback relay for `peer` and replay the buffered first-flight
    /// datagrams to `origin` verbatim, in arrival order.
    fn splice_pending(
        &mut self,
        peer: SocketAddr,
        origin: SocketAddr,
        datagrams: Vec<Vec<u8>>,
        now: Instant,
    ) {
        let mut it = datagrams.into_iter();
        let Some(first) = it.next() else {
            return;
        };
        if let Some((flow, last)) = self.splices.get_mut(&peer) {
            let _ = flow.forward(&first);
            *last = now;
        } else {
            self.open_splice(peer, origin, &first, now);
        }
        if let Some((flow, last)) = self.splices.get_mut(&peer) {
            for d in it {
                let _ = flow.forward(&d);
            }
            *last = now;
        }
    }

    /// Record an auth marker's `(nonce, timestamp)` and report whether this is its
    /// FIRST sighting (so the connection terminates locally). A repeat — a captured
    /// marker replayed within its window — returns `false`, so that flow is spliced
    /// to the origin instead of re-exposing the local termination path. (The first
    /// sighting could itself be an attacker who raced the genuine client; that
    /// residual is bounded by the short freshness window and is the documented QUIC
    /// limit — the authenticated path cannot reach full TCP-REALITY parity.)
    ///
    /// When the server config supplies a persistent [`MarkerReplayGuard`] (issue #74)
    /// the first-sighting record lives in the crash-safe replay cache, so a marker
    /// captured before a process / carrier restart is still spliced after it. Without
    /// one (cold-start / tests) it falls back to the in-memory cache, which is lost on
    /// restart.
    fn marker_fresh(
        &mut self,
        m: crate::crypto::quic_marker::Marker,
        _now: Instant,
    ) -> crate::transport::udp::marker_replay::MarkerSighting {
        use crate::transport::udp::marker_replay::MarkerSighting;
        if let Some(guard) = self
            .server
            .as_ref()
            .and_then(|c| c.marker_replay_guard.clone())
        {
            // Persistent path: the cache keys on `(nonce, timestamp)` via SHA-256 and
            // retains by the marker's own timestamp, so the in-memory map is unused.
            // A clock-read failure FAILS CLOSED (splice, not terminate): feeding a 0
            // "now" would let `prune_expired` later evict a recorded entry once the
            // clock recovers, reopening a replay window. A genuine client merely
            // fails to terminate this once and self-heals by redialing.
            let Ok(now_unix) = crate::crypto::replay::current_unix_timestamp() else {
                return MarkerSighting::Rejected;
            };
            return guard.begin_first_sighting(&m, now_unix);
        }
        let Ok(now_unix) = crate::crypto::replay::current_unix_timestamp() else {
            return MarkerSighting::Rejected;
        };
        if self.remember_marker(m, now_unix) {
            MarkerSighting::Admitted
        } else {
            MarkerSighting::Rejected
        }
    }

    fn remember_marker(&mut self, m: crate::crypto::quic_marker::Marker, now_unix: u64) -> bool {
        self.marker_replay
            .retain(|_, timestamp| now_unix <= timestamp.saturating_add(MARKER_REPLAY_WINDOW));
        use std::collections::hash_map::Entry;
        match self.marker_replay.entry((m.nonce, m.timestamp)) {
            Entry::Occupied(_) => false,
            Entry::Vacant(v) => {
                v.insert(m.timestamp);
                true
            }
        }
    }

    /// Open a verbatim origin-fallback relay for `peer` toward `origin`, forwarding
    /// `first` now. Idle relays are reaped first (bounding state to active flows),
    /// and the global splice budget is enforced — past it, the datagram is dropped,
    /// degrading like a real origin shedding under a UDP flood (the relay is 1:1, so
    /// there is no amplification, only state to bound).
    fn open_splice(&mut self, peer: SocketAddr, origin: SocketAddr, first: &[u8], now: Instant) {
        if let Some((flow, last)) = self.splices.get_mut(&peer) {
            let _ = flow.forward(first);
            *last = now;
            return;
        }
        let source = source_key(peer);
        if self.splices.len() >= MAX_SPLICE_FLOWS
            || self.splice_sources.get(&source).copied().unwrap_or(0) >= MAX_SOURCE_SPLICES
        {
            tracing::debug!(%peer, "UDP origin splice admission budget exhausted");
            return;
        }
        if let Ok(flow) = SpliceFlow::open(self.socket.clone(), peer, origin, first) {
            self.splices.insert(peer, (flow, now));
            *self.splice_sources.entry(source).or_default() += 1;
        }
    }

    /// Drop relays with no client→origin datagram for [`SPLICE_IDLE`]. Removing the
    /// entry drops its [`SpliceFlow`], which aborts the origin→client pump task.
    fn sweep_idle_splices(&mut self, now: Instant) {
        let expired: Vec<_> = self
            .splices
            .iter()
            .filter(|(_, (_, last))| now.duration_since(*last) >= SPLICE_IDLE)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in expired {
            self.remove_splice(peer);
        }
    }

    fn remove_splice(&mut self, peer: SocketAddr) {
        if self.splices.remove(&peer).is_some() {
            decrement(&mut self.splice_sources, source_key(peer));
        }
    }

    fn on_connect(&mut self, req: ConnectRequest) {
        let dcid = req.dcid.unwrap_or_else(random_cid);
        let core_result = match &req.ticket {
            Some(ticket) => Core::new_client_resumption(
                req.config,
                &req.server_name,
                dcid,
                ConnectionId::new(&[]),
                ticket,
                req.now_ms,
            ),
            None => Core::new_client(req.config, &req.server_name, dcid, ConnectionId::new(&[])),
        };
        let mut core = match core_result {
            Ok(core) => core,
            Err(err) => {
                // Surface the real TLS/init failure to connect() instead of
                // letting the dropped sender masquerade as EndpointClosed.
                let _ = req.reply.send(Err(ConnectError::Tls(err)));
                return;
            }
        };
        core.set_receive_budget(self.receive_budget.clone());
        let shared = Arc::new(ConnShared {
            core: Mutex::new(core),
            peer: req.addr,
            initial_dcid: dcid,
            event: Notify::new(),
            relay_failure: watch::Sender::new(false),
            wake: self.wake.clone(),
            dirty: self.dirty.clone(),
            read_wakers: Mutex::new(HashMap::new()),
            write_wakers: Mutex::new(HashMap::new()),
            accept_taken: std::sync::atomic::AtomicBool::new(false),
        });
        self.conns.insert(req.addr, shared.clone());
        self.dirty.lock().unwrap().insert(req.addr);
        let _ = req.reply.send(Ok(shared));
    }

    /// Drain every connection's outbound datagrams and wake blocked handles.
    async fn flush(&mut self) {
        let now = Instant::now();
        let mut out: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
        let dirty = std::mem::take(&mut *self.dirty.lock().unwrap());
        for peer in dirty {
            let Some(c) = self.conns.get(&peer).cloned() else {
                continue;
            };
            let wakes = {
                let mut core = c.core.lock().unwrap();
                while let Some(dg) = core.poll_transmit(now) {
                    out.push((dg, c.peer));
                }
                if let Some(old) = self.conn_deadlines.remove(&peer) {
                    self.deadlines.remove(&(old, peer));
                }
                if let Some(deadline) = core.next_timeout() {
                    self.conn_deadlines.insert(peer, deadline);
                    self.deadlines.insert((deadline, peer));
                }
                if self.server.is_some()
                    && !core.is_handshaking()
                    && !c
                        .accept_taken
                        .swap(true, std::sync::atomic::Ordering::AcqRel)
                {
                    let _ = self.accept_tx.send(c.clone());
                }
                if core.is_drained() {
                    self.conns.remove(&peer);
                    decrement(&mut self.source_counts, source_key(peer));
                    if let Some(old) = self.conn_deadlines.remove(&peer) {
                        self.deadlines.remove(&(old, peer));
                    }
                }
                core.take_wake_events()
            };
            c.dispatch_wakes(wakes);
        }
        self.send_batch(out).await;
    }

    /// Write a flush batch to the socket. On Linux, maximal runs of consecutive
    /// same-peer, same-size datagrams go out in one `UDP_SEGMENT` (GSO) `sendmsg`;
    /// singletons and any GSO failure fall back to per-datagram `send_to`. The bytes,
    /// sizes, and count on the wire are identical either way — GSO only collapses the
    /// syscalls. Off Linux this is exactly the old per-datagram loop.
    async fn send_batch(&mut self, out: Vec<(Vec<u8>, SocketAddr)>) {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsFd;
            // Clone the socket Arc up front so the per-run loop borrows it without
            // holding `&self`, leaving `self.gso_scratch` freely mutable below.
            let socket = self.socket.clone();
            for run in super::offload::gso_runs(&out) {
                let slice = &out[run.range.clone()];
                if slice.len() == 1 {
                    let _ = socket.send_to(&slice[0].0, run.peer).await;
                    continue;
                }
                // Coalesce the run into the reusable scratch buffer (cleared, capacity
                // retained across flushes) and hand it to the kernel to slice.
                let segments = &mut self.gso_scratch;
                segments.clear();
                for (dg, _) in slice {
                    segments.extend_from_slice(dg);
                }
                // UDP_SEGMENT sendmsg is all-or-nothing (the kernel accepts the whole
                // GSO super-buffer or returns an error — it never partial-accepts the
                // way a stream socket would), but treat a short byte count as failure
                // too so any future/edge kernel behaviour falls back rather than
                // silently dropping the unsent tail. WouldBlock (socket not writable
                // yet) also falls through to the awaiting fallback.
                let gso = matches!(
                    socket.try_io(tokio::io::Interest::WRITABLE, || {
                        super::offload::send_gso(
                            socket.as_fd(),
                            segments,
                            run.segment_size,
                            run.peer,
                        )
                    }),
                    Ok(sent) if sent == segments.len()
                );
                if gso {
                    super::offload::record_gso_call(slice.len() as u64);
                } else {
                    // Kernel without GSO / oversized / transient error / not writable:
                    // batch the run with one sendmmsg syscall instead of one send_to
                    // per datagram, then await-resend whatever prefix the kernel did
                    // not accept (short count / EAGAIN) so no bytes are dropped. The
                    // wire output (independent datagrams) is identical either way.
                    super::offload::record_gso_fallback();
                    // `unwrap_or_default()` == 0 on a not-writable / hard error before
                    // message 0: nothing batched, so the whole run is resent below.
                    let sent = socket
                        .try_io(tokio::io::Interest::WRITABLE, || {
                            super::offload::send_mmsg(socket.as_fd(), slice)
                        })
                        .unwrap_or_default();
                    for (dg, _) in &slice[sent..] {
                        let _ = socket.send_to(dg, run.peer).await;
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            for (dg, peer) in out {
                let _ = self.socket.send_to(&dg, peer).await;
            }
        }
    }
}

fn close_datagram_error(core: &mut Core, error: QuicTlsError) {
    let (code, frame_type) = match &error {
        QuicTlsError::Transport {
            error_code,
            frame_type,
            ..
        } => (*error_code, *frame_type),
        QuicTlsError::Alert { description, .. } => (0x100 + u64::from(*description), 0x06),
        _ => (0x0a, 0), // PROTOCOL_VIOLATION.
    };
    tracing::debug!(code, frame_type, %error, "closing QUIC connection after packet processing error");
    core.close_transport(code, frame_type, error.to_string().as_bytes());
}

fn source_key(peer: SocketAddr) -> IpAddr {
    match peer.ip() {
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() => IpAddr::V4(ip.to_ipv4_mapped().unwrap()),
        IpAddr::V6(ip) => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(ip) & (u128::MAX << 64))),
        ip => ip,
    }
}

fn decrement(counts: &mut HashMap<IpAddr, usize>, key: IpAddr) {
    if let Some(count) = counts.get_mut(&key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&key);
        }
    }
}

/// Await an optional deadline; never resolves when there is no timer armed.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d.into()).await,
        None => std::future::pending::<()>().await,
    }
}

/// A random 8-byte connection id for a client's first Initial.
fn random_cid() -> ConnectionId {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("system RNG available");
    ConnectionId::new(&bytes)
}

/// An established connection handle. A cheap `Arc` wrapper: cloning yields another
/// handle to the SAME connection (close is explicit via [`Connection::close`], not
/// on drop), so the mux-over-QUIC path can share one connection across many
/// concurrent substream tasks that each `open_bi`.
#[derive(Clone)]
pub struct Connection {
    shared: Arc<ConnShared>,
}

impl Connection {
    /// The peer's UDP socket address (its source 4-tuple endpoint). Used by the
    /// server to filter an accepted connection against the authenticated peer's IP.
    pub fn remote_address(&self) -> SocketAddr {
        self.shared.peer
    }

    /// The client-chosen Destination Connection ID from the first Initial. On a
    /// server endpoint this is the value the client put on the wire; a stable-:443
    /// carrier routes an accepted connection back to its originating session by this
    /// id (the client sets it to the session's offer DCID via
    /// [`Endpoint::connect_with_dcid`]).
    pub fn peer_initial_dcid(&self) -> &[u8] {
        self.shared.initial_dcid.as_slice()
    }

    /// Take a resumption ticket received on this connection (client only; the server
    /// returns `None`). `now_ms` stamps the ticket-age epoch. Call after the relay
    /// completes to cache a ticket for a future 0-RTT reconnect.
    pub fn take_session_ticket(&self, now_ms: u64) -> Option<ClientTicket> {
        self.shared.core.lock().unwrap().take_session_ticket(now_ms)
    }

    /// Whether the server accepted the resumed ticket's early data.
    #[cfg(test)]
    pub(crate) fn accepted_early_data(&self) -> bool {
        self.shared.core.lock().unwrap().accepted_early_data()
    }

    /// Await handshake completion (or a connection close). A 0-RTT connect
    /// ([`Endpoint::connect_resumption_0rtt`]) returns before the handshake so the
    /// caller can send early data; it then awaits this before relying on 1-RTT-only
    /// facilities (the RFC 5705 exporter, or reads of the peer's 1-RTT response).
    pub async fn wait_established(&self) -> Result<(), ConnectError> {
        loop {
            // Arm the waiter BEFORE checking the handshake state. tokio's `notified()`
            // does NOT register the waiter until first poll / `enable()`, and the
            // driver wakes via `notify_waiters()`, which wakes only already-registered
            // waiters and stores NO permit for a future one. Merely creating the future
            // before the check (the old code) does not register it, so a driver that
            // flips `is_handshaking → false` and calls `notify_waiters()` between our
            // check and our `.await` would have its wake-up lost — leaving `connect()`
            // parked on an already-fired notification until some unrelated later wake.
            // `pin! + enable()` registers the waiter up front, exactly as `await_accept`
            // does, so a wake racing the state check still wakes us.
            let notified = self.shared.event.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.shared.is_closed() {
                return Err(ConnectError::ConnectionClosed);
            }
            if !self.shared.is_handshaking() {
                return Ok(());
            }
            notified.await;
        }
    }

    /// RFC 5705 exporter (backs the auth token).
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), QuicTlsError> {
        self.shared
            .core
            .lock()
            .unwrap()
            .export_keying_material(out, label, context)
    }

    /// The peer's transport-parameters blob.
    pub fn peer_transport_parameters(&self) -> Option<Vec<u8>> {
        self.shared
            .core
            .lock()
            .unwrap()
            .peer_transport_parameters()
            .map(|tp| tp.to_vec())
    }

    /// Close the connection with an application error code + reason (RFC 9000 §10.2).
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let wakes = {
            let mut core = self.shared.core.lock().unwrap();
            core.close(error_code.into_inner(), reason);
            core.take_wake_events()
        };
        self.shared.dispatch_wakes(wakes);
        self.shared.nudge();
    }

    /// Await connection close (peer close, local close, or idle timeout).
    /// Event-driven via `event.notified()` + `enable()` (zero polling latency).
    pub async fn closed(&self) {
        loop {
            let notified = self.shared.event.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.shared.is_closed() {
                return;
            }
            notified.await;
        }
    }

    /// Why the connection ended, if it has (peer close, local close, or idle).
    pub fn close_reason(&self) -> Option<ConnectionError> {
        let core = self.shared.core.lock().unwrap();
        core.close_reason().map(|r| match r {
            CloseReason::PeerApp(code, reason) => {
                ConnectionError::ApplicationClosed(ApplicationClose {
                    error_code: VarInt(*code),
                    reason: reason.clone(),
                })
            }
            CloseReason::PeerTransport(code, _, _) => {
                ConnectionError::ConnectionClosed(VarInt(*code))
            }
            CloseReason::LocalApp(_, _) | CloseReason::LocalTransport(_, _, _) => {
                ConnectionError::LocallyClosed
            }
            CloseReason::IdleTimeout => ConnectionError::TimedOut,
        })
    }

    /// Whether the connection has closed.
    pub fn is_closed(&self) -> bool {
        self.shared.core.lock().unwrap().is_closed()
    }

    /// Abruptly reset a stream's send half by id (RFC 9000 §19.4), without needing
    /// the owning [`SendStream`] handle. The mux-over-QUIC substream relay uses this
    /// to RESET_STREAM on an error/idle teardown after the send half was moved into
    /// the relay writer, so the peer sees a prompt reset rather than waiting on the
    /// connection idle-timeout. A no-op if the stream is already closed/finished.
    pub fn reset_stream(&self, id: u64, error_code: VarInt) {
        let wakes = {
            let mut core = self.shared.core.lock().unwrap();
            core.reset_stream(id, error_code.into_inner());
            core.take_wake_events()
        };
        self.shared.dispatch_wakes(wakes);
        self.shared.nudge();
    }

    /// End both halves of a relay bidi, including a request canceled before
    /// its first bytes went out. The peer can then replenish its stream credit.
    pub(crate) fn abort_stream(&self, id: u64, error_code: VarInt) {
        let wakes = {
            let mut core = self.shared.core.lock().unwrap();
            core.abort_stream(id, error_code.into_inner());
            core.take_wake_events()
        };
        self.shared.dispatch_wakes(wakes);
        self.shared.nudge();
    }

    /// Open an outgoing bidirectional stream and immediately cancel it in both
    /// directions with `error_code` (STOP_SENDING + RESET_STREAM, no data), as
    /// Safari does with an HTTP/3 request stream it never uses.
    pub fn open_cancelled_bi(&self, error_code: VarInt) {
        {
            let mut core = self.shared.core.lock().unwrap();
            let id = core.open_bi();
            core.cancel_stream(id, error_code.into_inner());
        }
        self.shared.nudge();
    }

    /// Schedule business bidis fairly after the authenticated H3 probe stream.
    pub(crate) fn enable_mux_stream_fairness(&self, probe_stream_id: u64) {
        self.shared
            .core
            .lock()
            .unwrap()
            .enable_mux_stream_fairness(probe_stream_id);
    }

    /// Allow bounded window growth on long-RTT bidis of an authenticated relay.
    pub(crate) fn enable_large_stream_windows(&self, first_bidi_id: u64) {
        self.shared
            .core
            .lock()
            .unwrap()
            .enable_large_stream_windows(first_bidi_id);
    }

    /// Opt in after authentication for outgoing work on relay bidis.
    pub(crate) fn watch_relay_path(&self, first_bidi_id: u64) {
        self.shared
            .core
            .lock()
            .unwrap()
            .watch_relay_path(first_bidi_id);
    }

    /// Claim the carrier's stall verdict once so sibling relays report it once.
    pub(crate) fn take_relay_path_stall(&self) -> bool {
        self.shared.core.lock().unwrap().take_relay_path_stall()
    }

    /// Wake all business relays if the carrier's parked TCP control leg fails.
    pub(crate) fn close_for_relay_control_failure(&self) {
        let (closed, wakes) = {
            let mut core = self.shared.core.lock().unwrap();
            let closed = core.close_for_relay_control_failure(Instant::now());
            // The peer's QUIC close can precede TCP EOF while a relay is on local I/O.
            self.shared.signal_relay_failure();
            (closed, core.take_wake_events())
        };
        self.shared.dispatch_wakes(wakes);
        if closed {
            self.shared.nudge();
        }
    }

    /// Retire the carrier after a network change and wake its business relays.
    pub(crate) fn retire_relay(&self) {
        let wakes = {
            let mut core = self.shared.core.lock().unwrap();
            core.close(0, b"client-retire");
            self.shared.signal_relay_failure();
            core.take_wake_events()
        };
        self.shared.dispatch_wakes(wakes);
        self.shared.nudge();
    }

    /// Persistent result for relays whose I/O returns before the notification.
    pub(crate) fn relay_failed(&self) -> bool {
        *self.shared.relay_failure.borrow()
    }

    /// Resolves on a relay failure, including when it predates this waiter.
    pub(crate) async fn wait_relay_failure(&self) {
        let mut failure = self.shared.relay_failure.subscribe();
        let _ = failure.wait_for(|failed| *failed).await;
    }

    /// Open an outgoing bidirectional stream (RFC 9000 §2.1).
    pub fn open_bi(&self) -> (SendStream, RecvStream) {
        let id = self.shared.core.lock().unwrap().open_bi();
        self.shared.nudge();
        (
            SendStream::new(self.shared.clone(), id),
            RecvStream::new(self.shared.clone(), id),
        )
    }

    /// Open an outgoing unidirectional stream (HTTP/3 control / QPACK).
    pub fn open_uni(&self) -> SendStream {
        let id = self.shared.core.lock().unwrap().open_uni();
        self.shared.nudge();
        SendStream::new(self.shared.clone(), id)
    }

    /// Accept the next peer-initiated bidirectional stream with readable data or
    /// a terminal receive result. Empty cancelled streams are skipped.
    pub async fn accept_bi(&self) -> Option<(SendStream, RecvStream)> {
        let id = self.await_accept(false).await?;
        Some((
            SendStream::new(self.shared.clone(), id),
            RecvStream::new(self.shared.clone(), id),
        ))
    }

    /// Accept the next peer-initiated unidirectional stream.
    pub async fn accept_uni(&self) -> Option<RecvStream> {
        let id = self.await_accept(true).await?;
        Some(RecvStream::new(self.shared.clone(), id))
    }

    /// Await the next peer-initiated stream id of the given directionality.
    async fn await_accept(&self, uni: bool) -> Option<u64> {
        loop {
            let notified = self.shared.event.notified();
            tokio::pin!(notified);
            // Arm the waiter BEFORE checking so a stream that races the check still
            // wakes us (RFC-agnostic tokio Notify lost-wakeup avoidance).
            notified.as_mut().enable();
            {
                let mut core = self.shared.core.lock().unwrap();
                let (id, discarded) = if uni {
                    (core.accept_uni(), false)
                } else {
                    core.accept_bi_with_progress()
                };
                if discarded {
                    self.shared.nudge();
                }
                if let Some(id) = id {
                    return Some(id);
                }
                // A closed connection yields no further streams (Option contract).
                if core.is_closed() {
                    return None;
                }
            }
            notified.await;
        }
    }
}

/// The send half of a QUIC stream — an [`AsyncWrite`] into the connection's stream
/// buffer (the driver packetizes it under flow + congestion control).
pub struct SendStream {
    shared: Arc<ConnShared>,
    id: u64,
}

impl SendStream {
    fn new(shared: Arc<ConnShared>, id: u64) -> Self {
        Self { shared, id }
    }

    /// The stream id (RFC 9000 §2.1).
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Mark the stream finished: a FIN follows the buffered bytes (RFC 9000 §3.3).
    pub fn finish(&mut self) {
        let wakes = {
            let mut core = self.shared.core.lock().unwrap();
            core.finish_stream(self.id);
            core.take_wake_events()
        };
        self.shared.dispatch_wakes(wakes);
        self.shared.nudge();
    }

    /// Abruptly reset the send half with `error_code` (RFC 9000 §19.4).
    pub fn reset(&mut self, error_code: VarInt) {
        let wakes = {
            let mut core = self.shared.core.lock().unwrap();
            core.reset_stream(self.id, error_code.into_inner());
            core.take_wake_events()
        };
        self.shared.dispatch_wakes(wakes);
        self.shared.nudge();
    }
}

impl Drop for SendStream {
    fn drop(&mut self) {
        self.shared.remove_write_waker(self.id);
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut core = self.shared.core.lock().unwrap();
        if core.is_closed() {
            // Writing to a torn-down connection can never reach the peer; fail so the
            // relay's write side terminates instead of buffering into a dead conn.
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        if core.stream_send_finished(self.id) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream finished",
            )));
        }
        // Backpressure (memory-DoS guard, finding #28): the core caps each stream's
        // buffered send backlog; without a cap an app writing faster than the peer
        // acks would grow the buffer without bound. Accept at most the remaining
        // capacity (a short write is a correct `AsyncWrite` outcome); at zero, park
        // until the driver's ACK processing reclaims buffer space and wakes us.
        // Register the waker while holding the core lock so the driver cannot ack +
        // wake between the capacity check and registration (lost-wakeup avoidance).
        let capacity = core.stream_send_capacity(self.id);
        if capacity == 0 && !data.is_empty() {
            self.shared.register_write_waker(self.id, cx.waker());
            return Poll::Pending;
        }
        let n = data.len().min(capacity);
        core.send_stream(self.id, &data[..n]);
        drop(core);
        self.shared.nudge();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Bytes are buffered in the core and sent by the driver; nothing to force.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let wakes = {
            let mut core = self.shared.core.lock().unwrap();
            core.finish_stream(self.id);
            core.take_wake_events()
        };
        self.shared.dispatch_wakes(wakes);
        self.shared.nudge();
        Poll::Ready(Ok(()))
    }
}

/// The receive half of a QUIC stream — an [`AsyncRead`] over the in-order bytes the
/// driver reassembles. A clean FIN reads as EOF (`Ok(0)`); a peer RESET_STREAM is a
/// truncation surfaced as [`io::ErrorKind::ConnectionReset`] (the leg.rs contract).
pub struct RecvStream {
    shared: Arc<ConnShared>,
    id: u64,
    /// Leftover bytes from a read that did not fit the caller's buffer.
    pending: Vec<u8>,
    pos: usize,
    /// Preserve the receive result after the core releases terminal stream state.
    reset: Option<u64>,
}

impl RecvStream {
    fn new(shared: Arc<ConnShared>, id: u64) -> Self {
        Self {
            shared,
            id,
            pending: Vec::new(),
            pos: 0,
            reset: None,
        }
    }

    /// The stream id (RFC 9000 §2.1).
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for RecvStream {
    /// Releasing the handle means nothing will ever read this stream again, so hand
    /// its outstanding connection-level flow-control credit back.
    ///
    /// Dropping an unread receive half is a normal outcome, not an error path: the
    /// server's mux rejects a bidi that exceeds the per-connection substream cap by
    /// resetting the send half and dropping the recv half unread, and nothing sends
    /// STOP_SENDING, so the peer may already have filled the whole stream window.
    /// Left uncredited those bytes stay charged to the connection window forever and
    /// a handful of rejected substreams wedge the session shut.
    fn drop(&mut self) {
        self.shared.remove_read_waker(self.id);
        // A poisoned lock means some other task panicked mid-update; skip rather
        // than panic again while unwinding.
        let Ok(mut core) = self.shared.core.lock() else {
            return;
        };
        core.discard_stream_recv(self.id);
        let wakes = core.take_wake_events();
        let should_nudge = core.flow_update_pending();
        drop(core);
        self.shared.dispatch_wakes(wakes);
        // Wake the driver only when discarding actually armed a flow/stream credit
        // grant (a blocked sender transmits nothing, so nothing else would).
        if should_nudge {
            self.shared.nudge();
        }
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        // Serve any leftover from a prior oversized read first.
        if me.pos < me.pending.len() {
            let n = (me.pending.len() - me.pos).min(buf.remaining());
            buf.put_slice(&me.pending[me.pos..me.pos + n]);
            me.pos += n;
            if me.pos == me.pending.len() {
                me.pos = 0;
                if me.pending.capacity() > 64 * 1024 {
                    me.pending = Vec::new();
                } else {
                    me.pending.clear();
                }
            }
            return Poll::Ready(Ok(()));
        }
        // Pull fresh in-order bytes from the core. Register the waker while holding
        // the core lock so the driver cannot deliver + wake between check and
        // registration (lost-wakeup avoidance).
        let mut core = me.shared.core.lock().unwrap();
        let data = core.read_stream(me.id);
        if !data.is_empty() {
            // Consuming bytes grows the receive windows, so `read_stream` may have
            // re-armed a MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS grant or retired
            // the stream (freeing send-buffer / wide-slot capacity for sibling
            // writers). Dispatch any wake events and nudge the driver ONLY when a
            // flow-control grant is actually pending.
            let wakes = core.take_wake_events();
            let should_nudge = core.flow_update_pending();
            drop(core);
            me.shared.dispatch_wakes(wakes);
            if should_nudge {
                me.shared.nudge();
            }
            if data.len() <= buf.remaining() {
                buf.put_slice(&data);
            } else {
                let n = buf.remaining();
                buf.put_slice(&data[..n]);
                me.pending = data;
                me.pos = n;
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(code) = me.reset.or_else(|| core.stream_reset(me.id)) {
            me.reset = Some(code);
            core.discard_stream_recv(me.id);
            let wakes = core.take_wake_events();
            let should_nudge = core.flow_update_pending();
            drop(core);
            me.shared.dispatch_wakes(wakes);
            if should_nudge {
                me.shared.nudge();
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                format!("stream reset by peer (code {code})"),
            )));
        }
        if core.stream_recv_finished(me.id) {
            let wakes = core.take_wake_events();
            let should_nudge = core.flow_update_pending();
            drop(core);
            me.shared.dispatch_wakes(wakes);
            if should_nudge {
                me.shared.nudge();
            }
            return Poll::Ready(Ok(())); // clean FIN → EOF (buf left unfilled)
        }
        if core.is_closed() {
            // The connection was torn down (peer CONNECTION_CLOSE / idle / local)
            // before this stream finished: surface a reset so a blocked reader (the
            // relay) terminates instead of hanging for bytes that will never arrive.
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "connection closed before stream completed",
            )));
        }
        me.shared.register_read_waker(me.id, cx.waker());
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::quic::AcceptAnyServerCert;

    fn client_config() -> Arc<ClientConfig> {
        Arc::new(ClientConfig::new(
            Arc::new(AcceptAnyServerCert),
            vec![b"h3".to_vec()],
        ))
    }

    async fn test_driver(server: Option<Arc<ServerConfig>>) -> Driver {
        let (_, connect_rx) = mpsc::unbounded_channel();
        let (_, close_rx) = mpsc::unbounded_channel();
        let (accept_tx, _) = mpsc::unbounded_channel();
        let (marker_persists_tx, marker_persists_rx) = mpsc::unbounded_channel();
        let server_signing_key = server
            .as_ref()
            .and_then(|c| crate::tls::quic::parse_server_signing_key(&c.signing_key_pkcs8));
        Driver {
            socket: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            wake: Arc::new(Notify::new()),
            conns: HashMap::new(),
            splices: HashMap::new(),
            marker_replay: HashMap::new(),
            pending: HashMap::new(),
            persisting: HashMap::new(),
            next_persist_id: 0,
            server,
            server_signing_key,
            dirty: Arc::new(Mutex::new(HashSet::new())),
            deadlines: BTreeSet::new(),
            conn_deadlines: HashMap::new(),
            next_sweep: Instant::now() + MAINTENANCE_INTERVAL,
            source_counts: HashMap::new(),
            pending_sources: HashMap::new(),
            splice_sources: HashMap::new(),
            initial_budget: (Instant::now(), 256),
            receive_budget: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            accept_tx,
            connect_rx,
            close_rx,
            marker_persists_tx,
            marker_persists_rx,
            #[cfg(target_os = "linux")]
            gso_scratch: Vec::new(),
        }
    }

    #[tokio::test]
    async fn memory_marker_retention_includes_future_skew_and_window_tail() {
        let mut driver = test_driver(None).await;
        let marker = crate::crypto::quic_marker::Marker {
            nonce: [9; 12],
            timestamp: 1005,
        };
        assert!(driver.remember_marker(marker, 1000));
        assert!(!driver.remember_marker(marker, 4600));
        assert!(!driver.remember_marker(marker, 4605));
        let other = crate::crypto::quic_marker::Marker {
            nonce: [8; 12],
            timestamp: 4606,
        };
        assert!(driver.remember_marker(other, 4606));
        assert!(!driver
            .marker_replay
            .contains_key(&(marker.nonce, marker.timestamp)));
    }

    #[tokio::test]
    async fn pending_oversized_datagram_replays_the_complete_held_flight() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let kp = crate::crypto::session::X25519KeyPair::generate();
        let mut driver = test_driver(Some(server_config_marker(
            origin.local_addr().unwrap(),
            Zeroizing::new(vec![3; 32]),
            kp.private,
        )))
        .await;
        let mut client = Core::new_client(
            client_config(),
            "example.com",
            random_cid(),
            ConnectionId::new(&[]),
        )
        .unwrap();
        let first = client.poll_transmit(Instant::now()).unwrap();
        let peer = "127.0.0.1:23451".parse().unwrap();
        driver.on_datagram(&first, peer, 0);
        assert!(driver.pending.contains_key(&peer));
        let oversized = vec![0xab; driver.recv_cap() + 1];
        driver.on_datagram(&oversized, peer, 0);
        assert!(!driver.pending.contains_key(&peer));
        let mut bytes = vec![0; 65507];
        for expected in [&first, &oversized] {
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(1), origin.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&bytes[..len], expected);
        }
    }

    #[tokio::test]
    async fn splice_and_pending_admission_is_bounded_per_source() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let kp = crate::crypto::session::X25519KeyPair::generate();
        let mut driver = test_driver(Some(server_config_marker(
            origin.local_addr().unwrap(),
            Zeroizing::new(vec![3; 32]),
            kp.private,
        )))
        .await;
        for port in 10000..10000 + MAX_SOURCE_SPLICES as u16 + 1 {
            driver.on_datagram(
                b"opaque origin traffic",
                SocketAddr::from(([127, 0, 0, 1], port)),
                0,
            );
        }
        assert_eq!(driver.splices.len(), MAX_SOURCE_SPLICES);
        let mut client = Core::new_client(
            client_config(),
            "example.com",
            random_cid(),
            ConnectionId::new(&[]),
        )
        .unwrap();
        let initial = client.poll_transmit(Instant::now()).unwrap();
        for port in 20000..20000 + MAX_SOURCE_PENDING as u16 + 1 {
            driver.on_datagram(&initial, SocketAddr::from(([127, 0, 0, 1], port)), 0);
        }
        assert_eq!(driver.pending.len(), MAX_SOURCE_PENDING);
        assert_eq!(
            driver.source_counts[&"127.0.0.1".parse::<IpAddr>().unwrap()],
            MAX_SOURCE_PENDING
        );
        assert_eq!(
            source_key("[2001:db8::1]:443".parse().unwrap()),
            source_key("[2001:db8::2]:443".parse().unwrap())
        );
        assert_eq!(
            source_key("[::ffff:127.0.0.1]:443".parse().unwrap()),
            source_key("127.0.0.1:443".parse().unwrap())
        );
        assert_ne!(
            source_key("[::ffff:127.0.0.1]:443".parse().unwrap()),
            source_key("[::ffff:127.0.0.2]:443".parse().unwrap())
        );
        driver
            .source_counts
            .insert("127.0.0.1".parse().unwrap(), MAX_SOURCE_CONNS);
        driver.pending_sources.clear();
        let capped: SocketAddr = "127.0.0.1:30000".parse().unwrap();
        driver.on_datagram(&initial, capped, 0);
        assert!(
            !driver.pending.contains_key(&capped),
            "authenticated-source quota also gates new Initials"
        );
        let unrelated: SocketAddr = "127.0.0.2:30000".parse().unwrap();
        driver.on_datagram(&initial, unrelated, 0);
        assert!(driver.pending.contains_key(&unrelated));
    }

    #[tokio::test]
    async fn capped_initial_reuses_existing_splice_without_quota_or_origin_tuple_churn() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let kp = crate::crypto::session::X25519KeyPair::generate();
        let mut driver = test_driver(Some(server_config_marker(
            origin.local_addr().unwrap(),
            Zeroizing::new(vec![3; 32]),
            kp.private,
        )))
        .await;
        let peer: SocketAddr = "127.0.0.1:23456".parse().unwrap();
        driver.on_datagram(b"first datagram", peer, 0);
        let mut buffer = vec![0; 2048];
        let (_, origin_tuple) = origin.recv_from(&mut buffer).await.unwrap();
        driver
            .source_counts
            .insert(source_key(peer), MAX_SOURCE_CONNS);
        let mut client = Core::new_client(
            client_config(),
            "example.com",
            random_cid(),
            ConnectionId::new(&[]),
        )
        .unwrap();
        let initial = client.poll_transmit(Instant::now()).unwrap();
        for _ in 0..4 {
            driver.on_datagram(&initial, peer, 0);
            let (len, from) =
                tokio::time::timeout(Duration::from_secs(1), origin.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(from, origin_tuple);
            assert_eq!(&buffer[..len], initial);
        }
        assert_eq!(driver.splices.len(), 1);
        assert_eq!(driver.splice_sources[&source_key(peer)], 1);
        driver.sweep_idle_splices(Instant::now() + SPLICE_IDLE);
        assert!(driver.splices.is_empty());
        assert!(driver.splice_sources.is_empty());
    }

    #[tokio::test]
    async fn valid_marker_overrides_a_preplanted_splice() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let kp = crate::crypto::session::X25519KeyPair::generate();
        let psk = Zeroizing::new(vec![3; 32]);
        let mut driver = test_driver(Some(server_config_marker(
            origin.local_addr().unwrap(),
            psk.clone(),
            kp.private,
        )))
        .await;
        let peer = "127.0.0.1:23453".parse().unwrap();
        driver.on_datagram(b"preplanted opaque datagram", peer, 0);
        assert!(driver.splices.contains_key(&peer));
        let config = Arc::new(
            ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                crate::tls::quic::QuicMarkerConfig {
                    psk,
                    server_static_public: kp.public,
                },
            ),
        );
        let mut client =
            Core::new_client(config, "example.com", random_cid(), ConnectionId::new(&[])).unwrap();
        while let Some(initial) = client.poll_transmit(Instant::now()) {
            driver.on_datagram(&initial, peer, 0);
        }
        assert!(driver.conns.contains_key(&peer));
        assert!(!driver.splices.contains_key(&peer));
        assert!(!driver.pending.contains_key(&peer));
    }

    #[tokio::test]
    async fn discarding_cancelled_accept_nudges_max_streams_without_unrelated_traffic() {
        use std::future::Future;
        let (_server, _client, client, server) = established_pair().await;
        let before = client.shared.core.lock().unwrap().test_peer_bidi_limit();
        client.open_cancelled_bi(VarInt::from_u32(7));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if server
                    .shared
                    .core
                    .lock()
                    .unwrap()
                    .test_cancelled_stream_waits_for_accept(0)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let accept = server.accept_bi();
        tokio::pin!(accept);
        std::future::poll_fn(|cx| {
            assert!(accept.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(server
            .shared
            .dirty
            .lock()
            .unwrap()
            .contains(&server.remote_address()));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if client.shared.core.lock().unwrap().test_peer_bidi_limit() > before {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("retiring the cancelled stream must emit MAX_STREAMS promptly");
    }

    #[tokio::test]
    async fn packet_flush_only_touches_dirty_connections_and_rearms_their_timers() {
        let mut driver = test_driver(None).await;
        let mut shared = Vec::new();
        for port in [23454, 23455] {
            let (reply, received) = tokio::sync::oneshot::channel();
            driver.on_connect(ConnectRequest {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                config: client_config(),
                server_name: "example.com".into(),
                ticket: None,
                now_ms: 0,
                dcid: None,
                reply,
            });
            shared.push(received.await.unwrap().unwrap());
        }
        driver.flush().await;
        assert_eq!(driver.conn_deadlines.len(), 2);
        {
            let mut untouched = shared[1].core.lock().unwrap();
            // A packet and its timer lookup must not lock this unrelated core.
            driver.on_datagram(b"garbage", shared[0].peer, 0);
            assert!(driver.next_deadline().is_some());
            untouched.close(7, b"queued without a driver nudge");
        }
        driver.flush().await;
        assert!(
            shared[1]
                .core
                .lock()
                .unwrap()
                .poll_transmit(Instant::now())
                .is_some(),
            "dirty-only flushing leaves unrelated queued work untouched"
        );
        assert!(driver.dirty.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn authenticated_packets_from_a_different_tuple_cannot_take_over_connection() {
        use super::super::frame::Frame;
        use super::super::transport_params::TransportParameters;

        // One dual-stack receiving socket makes both an IP change (::1 versus
        // IPv4-mapped loopback) and a port-only change real kernel UDP inputs.
        // A host without IPv6 changes the IPv4 loopback address instead.
        let ipv6 = std::net::UdpSocket::bind("[::1]:0").is_ok();
        let (domain, listen, loopback, other_ip) = if ipv6 {
            (socket2::Domain::IPV6, "[::]:0", "[::1]:0", "127.0.0.1:0")
        } else {
            (
                socket2::Domain::IPV4,
                "0.0.0.0:0",
                "127.0.0.1:0",
                "127.0.0.2:0",
            )
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
                .unwrap();
        if ipv6 {
            socket.set_only_v6(false).unwrap();
        }
        socket.set_nonblocking(true).unwrap();
        socket
            .bind(&listen.parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let mut driver = test_driver(None).await;
        driver.socket = Arc::new(UdpSocket::from_std(socket.into()).unwrap());
        let port = driver.socket.local_addr().unwrap().port();
        let destination_v4 = SocketAddr::from(([127, 0, 0, 1], port));
        let destination_v6 = if ipv6 {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port))
        } else {
            destination_v4
        };
        let original = UdpSocket::bind(loopback).await.unwrap();
        let changed_port = UdpSocket::bind(loopback).await.unwrap();
        let changed_ip = UdpSocket::bind(other_ip).await.unwrap();
        let peer = original.local_addr().unwrap();
        let (reply, receive) = tokio::sync::oneshot::channel();
        driver.on_connect(ConnectRequest {
            addr: peer,
            server_name: "example.com".to_owned(),
            config: client_config(),
            ticket: None,
            now_ms: 0,
            dcid: None,
            reply,
        });
        let client = receive.await.unwrap().unwrap();
        let config = server_config();
        let scid = ConnectionId::new(&[0xbb; 4]);
        let mut server = Core::new_server(
            config.cert_chain.clone(),
            &config.signing_key_pkcs8,
            config.alpn_protocols.clone(),
            TransportParameters::server(scid.as_slice()).encode_server(),
            scid,
        )
        .unwrap();
        let now = Instant::now();
        for _ in 0..32 {
            let mut moved = false;
            while let Some(datagram) = client.core.lock().unwrap().poll_transmit(now) {
                server.handle_datagram(&datagram, now).unwrap();
                moved = true;
            }
            while let Some(datagram) = server.poll_transmit(now) {
                driver.on_datagram(&datagram, peer, 0);
                moved = true;
            }
            if !moved {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        driver.dirty.lock().unwrap().clear();
        let stream = server.open_uni();
        let payload = b"a correctly authenticated packet stays bound to its tuple";
        let packet = server.test_data_packet(&[Frame::Stream {
            id: stream,
            offset: 0,
            fin: true,
            data: payload,
        }]);
        let mut received = [0; MAX_UDP_PAYLOAD];
        for (sender, destination) in [
            (&changed_port, destination_v6),
            (&changed_ip, destination_v4),
            (&original, destination_v6),
        ] {
            sender.send_to(&packet, destination).await.unwrap();
            let (len, source) = tokio::time::timeout(
                Duration::from_secs(2),
                driver.socket.recv_from(&mut received),
            )
            .await
            .expect("loopback datagram reaches the endpoint socket")
            .unwrap();
            assert_eq!(&received[..len], packet);
            driver.on_datagram(&received[..len], source, 0);
            assert_eq!(driver.conns.len(), 1);
            assert!(driver.pending.is_empty() && driver.splices.is_empty());
            let mut core = client.core.lock().unwrap();
            if source != peer {
                assert!(core.accept_uni().is_none());
                assert!(core.read_stream(stream).is_empty());
                assert!(!driver.dirty.lock().unwrap().contains(&peer));
            } else {
                assert_eq!(core.accept_uni(), Some(stream));
                assert_eq!(core.read_stream(stream), payload);
                assert!(driver.dirty.lock().unwrap().contains(&peer));
            }
            assert!(!core.is_closed());
        }
        // The final delivery reuses the exact ciphertext/PN sent by both wrong
        // tuples, proving neither attempted migration consumed its receive state.
        assert_eq!(client.peer, peer);
    }

    /// Build a test `ServerConfig` with a fresh ECDSA key and the standard test
    /// cert/ALPN, varying only the two fields the individual builders care about.
    /// The authorized-SNI allowlist is `["example.com"]` — the SNI every marker test
    /// client connects with — so a valid marker on that SNI terminates locally.
    fn base_server_config(
        origin_udp_addr: Option<SocketAddr>,
        marker_key: Option<crate::crypto::quic_marker::MarkerKey>,
    ) -> Arc<ServerConfig> {
        base_server_config_sni(origin_udp_addr, marker_key, vec!["example.com".to_owned()])
    }

    /// Like [`base_server_config`] but with an explicit authorized-SNI allowlist, so a
    /// test can exercise the marker SNI gate (a marked client whose SNI is not on the
    /// list must be fronted to the origin, not terminated).
    fn base_server_config_sni(
        origin_udp_addr: Option<SocketAddr>,
        marker_key: Option<crate::crypto::quic_marker::MarkerKey>,
        authorized_sni: Vec<String>,
    ) -> Arc<ServerConfig> {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        let key =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap()
                .as_ref()
                .to_vec();
        Arc::new(ServerConfig {
            cert_chain: Arc::new(vec![vec![0x30, 0x03, 0x02, 0x01, 0x00]]),
            signing_key_pkcs8: key,
            alpn_protocols: vec![b"h3".to_vec()],
            zero_rtt: None,
            origin_udp_addr,
            marker_key,
            marker_replay_guard: None,
            authorized_sni,
            max_udp_payload: 0,
        })
    }

    fn server_config() -> Arc<ServerConfig> {
        base_server_config(None, None)
    }

    fn server_config_splicing(origin: SocketAddr) -> Arc<ServerConfig> {
        base_server_config(Some(origin), None)
    }

    /// A datagram from an unknown peer that is NOT a well-formed v1 Initial (a probe
    /// or garbage) is spliced verbatim to the configured origin, and the origin's
    /// reply is relayed back to the client — the QUIC analogue of the TCP REALITY
    /// origin fallback. (With no origin configured the same datagram is dropped, the
    /// cold-start default exercised by every other test here.)
    #[tokio::test]
    async fn unknown_non_initial_datagram_splices_to_origin() {
        // Mock origin: echo one datagram back with a suffix (proves both directions).
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            let (n, from) = origin.recv_from(&mut b).await.unwrap();
            let mut reply = b[..n].to_vec();
            reply.extend_from_slice(b"-origin");
            origin.send_to(&reply, from).await.unwrap();
        });

        let server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            server_config_splicing(origin_addr),
        )
        .await
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        // A raw client sends a non-Initial datagram (25 bytes: fails looks_like_initial,
        // which requires a >=1200B v1 Initial). The driver must splice it to the origin.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"not-a-quic-initial-packet", server_addr)
            .await
            .unwrap();

        // The origin's echo returns to the client FROM the server's listen address.
        let mut rb = vec![0u8; 2048];
        let (rn, from) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut rb))
            .await
            .expect("origin reply relayed back in time")
            .unwrap();
        assert_eq!(
            from, server_addr,
            "reply comes from the QUIC listener address"
        );
        assert_eq!(
            &rb[..rn],
            b"not-a-quic-initial-packet-origin",
            "datagram spliced verbatim to the origin and the reply relayed back"
        );
    }

    /// The parser limit does not truncate datagrams being forwarded to the origin.
    #[tokio::test]
    async fn origin_relay_preserves_datagrams_above_parse_limit() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (otx, mut orx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut b = vec![0u8; 65536];
            loop {
                let (n, _) = origin.recv_from(&mut b).await.unwrap();
                if otx.send(b[..n].to_vec()).is_err() {
                    return;
                }
            }
        });

        let server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            server_config_splicing(origin_addr),
        )
        .await
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = vec![0x5a; 3000];
        client.send_to(&payload, server_addr).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("an over-cap datagram must reach the origin, not be dropped")
            .unwrap();
        assert_eq!(received, payload);

        // A within-cap datagram from the same peer keeps flowing on the now-open
        // splice, proving the over-cap path did not wedge or bypass the flow.
        client.send_to(b"small-probe", server_addr).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("the follow-up datagram reaches the origin")
            .unwrap();
        assert_eq!(received, b"small-probe");
    }

    /// The `oversize` disjunct must be load-bearing, not shadowed by
    /// `!looks_like_initial`.
    ///
    /// The sibling test above sends a short-header payload, for which
    /// `looks_like_initial` is already false — so it would splice even without the
    /// over-cap term. This one sends an over-cap datagram that IS a well-formed v1
    /// Initial, so `looks_like_initial` is TRUE and `oversize` is the only reason it
    /// takes the splice instead of being parsed into a held `Core`. It also pins the
    /// resource property: an over-cap Initial must never allocate connection state.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn oversized_valid_initial_splices_without_allocating_a_core() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (otx, mut orx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut b = vec![0u8; 65536];
            loop {
                let (n, _) = origin.recv_from(&mut b).await.unwrap();
                if otx.send(n).is_err() {
                    return;
                }
            }
        });

        let server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            server_config_splicing(origin_addr),
        )
        .await
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        // A well-formed v1 long-header Initial (0xc0, version 1) padded to 3000
        // bytes: passes `looks_like_initial`, exceeds the 2048-byte recv cap.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut initial = vec![0xc0u8, 0x00, 0x00, 0x00, 0x01];
        initial.resize(3000, 0);
        client.send_to(&initial, server_addr).await.unwrap();

        let n = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("an over-cap v1 Initial must reach the origin")
            .unwrap();
        assert_eq!(n, 3000, "relayed verbatim rather than parsed locally");

        // The splice now owns this 4-tuple, so an ordinary follow-up is forwarded
        // verbatim too — had the Initial been parsed into `pending` instead, this
        // datagram would have been fed to that held core rather than the origin.
        client.send_to(b"after-initial", server_addr).await.unwrap();
        let n2 = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("the follow-up reaches the origin over the same splice")
            .unwrap();
        assert_eq!(n2, b"after-initial".len());
    }

    #[test]
    fn looks_like_initial_gates_connection_creation() {
        // Garbage / truncated / non-Initial datagrams from unknown peers must not
        // create connection state (review finding #1).
        assert!(!looks_like_initial(&[]), "empty");
        assert!(
            !looks_like_initial(&[0xff; MIN_INITIAL_DATAGRAM]),
            "a Retry-type long header is not an Initial"
        );
        assert!(
            !looks_like_initial(&[0xc0, 0, 0, 0, 1]),
            "below the 1200-byte minimum"
        );
        // A long-header Initial whose version is not v1 (here QUIC v2) is rejected.
        let mut v2 = vec![0xc0u8, 0x6b, 0x33, 0x43, 0xcf];
        v2.resize(MIN_INITIAL_DATAGRAM, 0);
        assert!(!looks_like_initial(&v2), "non-v1 version rejected");
        // A well-formed v1 long-header Initial, padded to the minimum, is accepted.
        let mut good = vec![0xc0u8, 0x00, 0x00, 0x00, 0x01];
        good.resize(MIN_INITIAL_DATAGRAM, 0);
        assert!(
            looks_like_initial(&good),
            "a well-formed v1 Initial is accepted"
        );
    }

    #[tokio::test]
    async fn async_client_and_server_handshake_over_udp_loopback() {
        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());

        let accept = tokio::spawn(async move { server.accept().await });
        let conn = client
            .connect(server_addr, "example.com")
            .await
            .expect("client handshake completes over real UDP");
        let server_conn = accept
            .await
            .unwrap()
            .expect("server accepts the connection");

        // The RFC 5705 exporter agrees on both ends — the handshake really ran.
        let mut ce = [0u8; 32];
        let mut se = [0u8; 32];
        conn.export_keying_material(&mut ce, b"parallax tudp", b"binding")
            .unwrap();
        server_conn
            .export_keying_material(&mut se, b"parallax tudp", b"binding")
            .unwrap();
        assert_eq!(ce, se, "exporter material matches across the UDP loopback");
        assert_ne!(ce, [0u8; 32]);
        assert!(
            conn.peer_transport_parameters().is_some(),
            "client learned the server's transport parameters"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_returns_promptly_without_follow_up_traffic() {
        // PAR-25 regression: wait_established must register its waiter (pin! + enable())
        // BEFORE re-checking is_handshaking, or a driver flipping handshake→done +
        // notify_waiters() between the check and the .await loses the wake-up, parking
        // connect() until some unrelated later wake. The failure is "no immediate
        // follow-up datagram after the handshake" — so we drive ONLY the handshake and
        // assert connect() resolves within a tight bound (it would otherwise hang for
        // seconds-to-minutes until the keep-alive/idle timer). Multi-thread runtime so
        // the driver and connect() race on separate threads, as in production.
        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());

        let accept = tokio::spawn(async move { server.accept().await });
        let connected = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.connect(server_addr, "example.com"),
        )
        .await;
        let conn = connected
            .expect("connect() must resolve promptly after the handshake, not park on a lost wake")
            .expect("client handshake completes");
        let _server_conn = accept.await.unwrap().expect("server accepts");

        let mut ce = [0u8; 32];
        conn.export_keying_material(&mut ce, b"parallax tudp", b"binding")
            .unwrap();
        assert_ne!(ce, [0u8; 32], "the handshake really completed");
    }

    #[tokio::test]
    async fn connect_with_dcid_is_visible_to_the_server_for_session_routing() {
        // A stable-:443 carrier routes an accepted connection back to its session by
        // the client-chosen DCID (= the session offer_id). Prove the server observes
        // the exact DCID the client connected with.
        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());

        let offer_id: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ];
        let accept = tokio::spawn(async move { server.accept().await });
        let conn = client
            .connect_with_dcid(server_addr, "example.com", ConnectionId::new(&offer_id))
            .await
            .expect("client handshake completes with an explicit DCID");
        let server_conn = accept
            .await
            .unwrap()
            .expect("server accepts the connection");

        assert_eq!(
            server_conn.peer_initial_dcid(),
            &offer_id,
            "server sees the client-chosen DCID verbatim (session-routing key)"
        );
        // The handshake still completes normally with a non-random DCID.
        let mut ce = [0u8; 32];
        conn.export_keying_material(&mut ce, b"parallax tudp", b"binding")
            .unwrap();
        assert_ne!(ce, [0u8; 32]);
    }

    #[tokio::test]
    async fn async_bidi_stream_round_trips_with_fin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());

        let srv = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut req = Vec::new();
            recv.read_to_end(&mut req).await.unwrap();
            // Echo the request back with a suffix, then FIN.
            send.write_all(&req).await.unwrap();
            send.write_all(b"-pong").await.unwrap();
            send.finish();
            // Keep the endpoint alive until the client has read the response.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });

        let conn = client.connect(server_addr, "example.com").await.unwrap();
        let (mut send, mut recv) = conn.open_bi();
        send.write_all(b"ping").await.unwrap();
        send.finish();
        let mut resp = Vec::new();
        recv.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"ping-pong", "bidi stream echoes with FIN → EOF");
        assert_eq!(
            send.write_all(b"late write").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe,
            "a surviving handle cannot recreate a finished stream"
        );
        conn.close(0u32.into(), b"finished");
        assert!(
            tokio::time::timeout(Duration::from_millis(20), conn.wait_relay_failure())
                .await
                .is_err(),
            "normal QUIC FIN and close must not signal a relay failure"
        );
        assert!(!conn.relay_failed());
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn relay_control_failure_notifies_all_waiters_without_a_udp_stall() {
        use std::future::Future;

        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());
        let (conn, accepted) =
            tokio::join!(client.connect(server_addr, "example.com"), server.accept());
        let conn = conn.unwrap();
        let _server_conn = accepted.unwrap();

        let first = conn.wait_relay_failure();
        let second = conn.wait_relay_failure();
        tokio::pin!(first, second);
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            assert!(second.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        conn.close_for_relay_control_failure();
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(first, second, conn.wait_relay_failure());
        })
        .await
        .expect("existing and late waiters must all see the relay failure");
        assert!(conn.is_closed());
        assert!(conn.relay_failed());
        assert!(!conn.take_relay_path_stall());
        assert!(conn
            .shared
            .core
            .lock()
            .unwrap()
            .poll_transmit(Instant::now())
            .is_none());
    }

    #[tokio::test]
    async fn relay_control_failure_notifies_after_peer_quic_close() {
        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());
        let (conn, accepted) =
            tokio::join!(client.connect(server_addr, "example.com"), server.accept());
        let conn = conn.unwrap();
        accepted.unwrap().close(0u32.into(), b"finished");
        tokio::time::timeout(
            Duration::from_secs(1),
            crate::transport::udp::endpoint::conn_closed(&conn),
        )
        .await
        .expect("peer QUIC close must arrive before the test reports TCP EOF");
        assert!(!conn.relay_failed());

        conn.close_for_relay_control_failure();
        assert!(conn.relay_failed());
        assert!(!conn.take_relay_path_stall());
        assert!(matches!(
            conn.close_reason(),
            Some(ConnectionError::ApplicationClosed(close)) if close.reason == b"finished"
        ));
    }

    #[tokio::test]
    async fn async_uni_stream_delivers_to_accept_uni() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());

        let srv = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            let mut got = Vec::new();
            recv.read_to_end(&mut got).await.unwrap();
            got
        });

        let conn = client.connect(server_addr, "example.com").await.unwrap();
        let mut ctrl = conn.open_uni();
        ctrl.write_all(b"H3-SETTINGS").await.unwrap();
        ctrl.finish();
        let got = srv.await.unwrap();
        assert_eq!(got, b"H3-SETTINGS", "uni stream delivered to accept_uni");
    }

    #[tokio::test]
    async fn send_backpressure_short_writes_at_the_cap_and_still_delivers() {
        // Finding #28: poll_write must not buffer without bound. A write larger than
        // the per-stream send cap is accepted only up to the cap (a short write);
        // the rest lands as ACKs reclaim buffer space, and every byte still arrives
        // in order.
        use super::super::conn::STREAM_SEND_BUFFER;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());

        let srv = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let mut recv = conn.accept_uni().await.unwrap();
            let mut got = Vec::new();
            recv.read_to_end(&mut got).await.unwrap();
            got
        });

        let conn = client.connect(server_addr, "example.com").await.unwrap();
        let mut send = conn.open_uni();

        // 1.5x the cap in one write: only the cap's worth may be accepted up front.
        let payload: Vec<u8> = (0..(STREAM_SEND_BUFFER + STREAM_SEND_BUFFER / 2) as u32)
            .map(|i| (i % 251) as u8)
            .collect();
        let n = send.write(&payload).await.unwrap();
        assert_eq!(
            n, STREAM_SEND_BUFFER,
            "a fresh stream accepts exactly the send-buffer cap, not the whole write"
        );
        // The remainder needs ACK progress to reclaim buffer space (poll_write parks
        // on zero capacity until the driver wakes it).
        tokio::time::timeout(Duration::from_secs(30), send.write_all(&payload[n..]))
            .await
            .expect("backpressured write completes once acks reclaim the buffer")
            .unwrap();
        send.finish();

        let got = tokio::time::timeout(Duration::from_secs(30), srv)
            .await
            .expect("server reads the whole stream in time")
            .unwrap();
        assert_eq!(got, payload, "all bytes delivered in order past the cap");
    }

    #[tokio::test]
    async fn application_close_reason_reaches_the_peer() {
        let loop_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());

        let srv = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            // Wait until the client's CONNECTION_CLOSE arrives.
            for _ in 0..50 {
                if let Some(reason) = conn.close_reason() {
                    return Some(reason);
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            None
        });

        let conn = client.connect(server_addr, "example.com").await.unwrap();
        conn.close(VarInt::from_u32(7), b"bye");

        let reason = srv.await.unwrap();
        assert_eq!(
            reason,
            Some(ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: VarInt::from_u32(7),
                reason: b"bye".to_vec(),
            })),
            "the server observes the client's application close code + reason"
        );
    }

    async fn established_pair() -> (Endpoint, Endpoint, Connection, Connection) {
        let loop_addr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(loop_addr, server_config()).await.unwrap();
        let client = Endpoint::client(loop_addr).await.unwrap();
        client.set_default_client_config(client_config());
        let client_conn = tokio::time::timeout(
            Duration::from_secs(5),
            client.connect(server.local_addr().unwrap(), "example.com"),
        )
        .await
        .expect("local handshake completes")
        .unwrap();
        let server_conn = server.accept().await.unwrap();
        (client, server, client_conn, server_conn)
    }

    async fn peer_transport_close(conn: &Connection) -> (u64, u64) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let reason = conn.shared.core.lock().unwrap().close_reason().cloned();
                if let Some(reason) = reason {
                    return match reason {
                        CloseReason::PeerTransport(code, frame_type, _) => (code, frame_type),
                        other => panic!("expected a peer transport close, got {other:?}"),
                    };
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("authenticated error must reach the peer over UDP")
    }

    async fn assert_server_tls_failure_is_reaped(
        driver: &mut Driver,
        peer_socket: &UdpSocket,
        client: &mut Core,
    ) {
        let peer = peer_socket.local_addr().unwrap();
        let server = driver.conns[&peer].clone();
        assert!(matches!(
            server.core.lock().unwrap().close_reason(),
            Some(CloseReason::LocalTransport(0x132, 0x06, _))
        ));
        driver.flush().await;
        let mut datagram = [0; MAX_UDP_PAYLOAD];
        tokio::time::timeout(Duration::from_secs(2), async {
            while client.close_reason().is_none() {
                let (size, _) = peer_socket.recv_from(&mut datagram).await.unwrap();
                client
                    .handle_datagram(&datagram[..size], Instant::now())
                    .unwrap();
            }
        })
        .await
        .expect("server TLS decode_error reaches the peer over UDP");
        assert!(matches!(
            client.close_reason(),
            Some(CloseReason::PeerTransport(0x132, 0x06, _))
        ));
        let deadline = server.core.lock().unwrap().next_timeout().unwrap();
        server.core.lock().unwrap().handle_timeout(deadline);
        driver.dirty.lock().unwrap().insert(peer);
        driver.flush().await;
        assert!(!driver.conns.contains_key(&peer));
        assert!(driver.source_counts.is_empty());
        assert!(!driver.conn_deadlines.contains_key(&peer));
    }

    #[tokio::test]
    async fn admitted_server_tls_error_closes_before_later_crypto() {
        for marked in [false, true] {
            let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = peer_socket.local_addr().unwrap();
            let kp = crate::crypto::session::X25519KeyPair::generate();
            let psk = Zeroizing::new(vec![3; 32]);
            let server_config = if marked {
                base_server_config(None, Some((psk.clone(), Zeroizing::new(kp.private))))
            } else {
                server_config()
            };
            let config = if marked {
                Arc::new(
                    ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()])
                        .with_marker(crate::tls::quic::QuicMarkerConfig {
                            psk,
                            server_static_public: kp.public,
                        }),
                )
            } else {
                client_config()
            };
            let mut driver = test_driver(Some(server_config)).await;
            let mut client =
                Core::new_client(config, "example.com", random_cid(), ConnectionId::new(&[]))
                    .unwrap();
            let now = Instant::now();
            while let Some(initial) = client.poll_transmit(now) {
                driver.on_datagram(&initial, peer, 0);
            }
            assert!(driver.pending.is_empty() && driver.conns.contains_key(&peer));
            let server = driver.conns[&peer].clone();
            while let Some(datagram) = server.core.lock().unwrap().poll_transmit(now) {
                client.handle_datagram(&datagram, now).unwrap();
            }
            assert!(!client.is_handshaking());
            assert!(server.is_handshaking() && !server.is_closed());
            let finished = client.test_handshake_crypto().to_vec();
            assert_eq!(finished[0], 20);
            let oversized_header = [20, 1, 0, 1]; // 65,537 exceeds the server limit.
            let mut corrupt = client.test_handshake_packet(0, &oversized_header);
            *corrupt.last_mut().unwrap() ^= 1;
            driver.on_datagram(&corrupt, peer, 0);
            assert!(
                !server.is_closed(),
                "unauthenticatable packets remain drops"
            );
            let invalid = client.test_handshake_packet(0, &oversized_header);
            driver.on_datagram(&invalid, peer, 0);
            assert!(
                server.is_closed(),
                "a resident server TLS error is terminal"
            );
            let valid = client.test_handshake_packet(4, &finished);
            driver.on_datagram(&valid, peer, 0);
            for index in 0..16 {
                let tail = client
                    .test_handshake_packet(4 + finished.len() as u64 + index * 1024, &[0; 1024]);
                driver.on_datagram(&tail, peer, 0);
            }
            assert!(server.is_handshaking(), "later CRYPTO cannot complete TLS");
            assert_server_tls_failure_is_reaped(&mut driver, &peer_socket, &mut client).await;
        }
    }

    #[tokio::test]
    async fn cold_start_first_initial_tls_error_closes_immediately() {
        use super::super::conn::seal_packet;
        use super::super::frame::Frame;
        use super::super::packet::{Header, LongType};
        use crate::tls::quic::{initial_keys, Side};

        let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = peer_socket.local_addr().unwrap();
        let dcid = random_cid();
        let keys = initial_keys(dcid.as_slice(), Side::Client);
        let mut client =
            Core::new_client(client_config(), "example.com", dcid, ConnectionId::new(&[])).unwrap();
        let mut driver = test_driver(Some(server_config())).await;
        for packet_number in 0..8 {
            let datagram = seal_packet(
                &keys.local,
                Header::Long {
                    ty: LongType::Initial,
                    version: QUIC_VERSION_V1,
                    dcid,
                    scid: ConnectionId::new(&[]),
                    token: Vec::new(),
                    length: 0,
                    packet_number,
                    pn_len: 1,
                },
                &[
                    Frame::Crypto {
                        offset: packet_number * 4,
                        data: &[1, 1, 0, 1],
                    },
                    Frame::Padding(MIN_INITIAL_DATAGRAM),
                ],
            );
            driver.on_datagram(&datagram, peer, 0);
            assert!(
                driver.conns[&peer].is_closed(),
                "the first cold-start TLS error must close without another packet"
            );
        }
        assert_server_tls_failure_is_reaped(&mut driver, &peer_socket, &mut client).await;
    }

    async fn assert_marked_transport_error_is_spliced(split: bool) {
        use super::super::conn::seal_packet;
        use super::super::frame::{Ack, Frame};
        use super::super::packet::{Header, LongType};
        use super::super::transport_params::TransportParameters;
        use crate::tls::quic::{initial_keys, ClientHandshake, Side};

        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = peer_socket.local_addr().unwrap();
        let kp = crate::crypto::session::X25519KeyPair::generate();
        let psk = Zeroizing::new(vec![3; 32]);
        let mut driver = test_driver(Some(server_config_marker(
            origin.local_addr().unwrap(),
            psk.clone(),
            kp.private,
        )))
        .await;
        let config = Arc::new(
            ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                crate::tls::quic::QuicMarkerConfig {
                    psk,
                    server_static_public: kp.public,
                },
            ),
        );
        let dcid = random_cid();
        let keys = initial_keys(dcid.as_slice(), Side::Client);
        let mut tls = ClientHandshake::new(
            config,
            QUIC_VERSION_V1,
            "example.com",
            TransportParameters::safari_client(&[]).encode_safari_client(),
            dcid.as_slice(),
        )
        .unwrap();
        let mut hello = Vec::new();
        assert!(tls.write_handshake(&mut hello).is_none());
        assert_eq!(hello[0], 1);
        let packet = |number, offset, chunk: &[u8], invalid_ack| {
            let mut frames = vec![Frame::Crypto {
                offset,
                data: chunk,
            }];
            if invalid_ack {
                // This held core has never transmitted packet zero. The ACK is
                // syntactically valid but fails after processing the marked CH.
                frames.push(Frame::Ack(Ack {
                    largest: 0,
                    delay: 0,
                    ranges: vec![(0, 0)],
                    ecn: None,
                }));
            }
            frames.push(Frame::Padding(
                MIN_INITIAL_DATAGRAM.saturating_sub(chunk.len()).max(3),
            ));
            let datagram = seal_packet(
                &keys.local,
                Header::Long {
                    ty: LongType::Initial,
                    version: QUIC_VERSION_V1,
                    dcid,
                    scid: ConnectionId::new(&[]),
                    token: Vec::new(),
                    length: 0,
                    packet_number: number,
                    pn_len: 1,
                },
                &frames,
            );
            assert!(looks_like_initial(&datagram) && datagram.len() <= driver.recv_cap());
            datagram
        };
        let cut = if split { hello.len() / 2 } else { 0 };
        let mut originals = Vec::new();
        if split {
            originals.push(packet(0, 0, &hello[..cut], false));
        }
        originals.push(packet(u64::from(split), cut as u64, &hello[cut..], true));
        let recovery = packet(2, 0, &hello, false);
        for (index, datagram) in originals.iter().enumerate() {
            driver.on_datagram(datagram, peer, 0);
            if split && index == 0 {
                assert!(driver.pending.contains_key(&peer) && driver.conns.is_empty());
            }
        }
        assert!(
            driver.conns.is_empty(),
            "a transport failure cannot authorize a marked CH"
        );
        assert!(driver.pending.is_empty());
        assert!(
            driver.marker_replay.is_empty(),
            "rejection cannot consume the marker"
        );
        assert!(driver.source_counts.is_empty() && driver.pending_sources.is_empty());
        let mut bytes = [0; MAX_UDP_PAYLOAD];
        for original in originals {
            let (size, _) =
                tokio::time::timeout(Duration::from_secs(1), origin.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&bytes[..size], original);
        }
        driver.flush().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(30), peer_socket.recv_from(&mut bytes))
                .await
                .is_err(),
            "a held failure must never emit a local close or flight"
        );
        driver.on_datagram(&recovery, peer, 0);
        assert!(driver.conns.contains_key(&peer));
        assert!(driver.pending.is_empty() && driver.splices.is_empty());
        assert_eq!(
            driver.marker_replay.len(),
            1,
            "the same unconsumed marker remains usable"
        );
    }

    #[tokio::test]
    async fn first_marked_client_hello_transport_error_splices_without_authorization() {
        assert_marked_transport_error_is_spliced(false).await;
    }

    #[tokio::test]
    async fn pending_marked_client_hello_transport_error_splices_without_authorization() {
        assert_marked_transport_error_is_spliced(true).await;
    }

    #[tokio::test]
    async fn malformed_server_certificate_closes_before_a_later_valid_flight() {
        use super::super::transport_params::TransportParameters;

        for malformed in [false, true] {
            let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = peer_socket.local_addr().unwrap();
            let mut driver = test_driver(None).await;
            let (reply, receive) = tokio::sync::oneshot::channel();
            driver.on_connect(ConnectRequest {
                addr: peer,
                server_name: "example.com".to_owned(),
                config: client_config(),
                ticket: None,
                now_ms: 0,
                dcid: None,
                reply,
            });
            let client = receive.await.unwrap().unwrap();
            let config = server_config();
            let scid = ConnectionId::new(&[0xaa, 0xbb, 0xcc, 1]);
            let mut server = Core::new_server(
                config.cert_chain.clone(),
                &config.signing_key_pkcs8,
                config.alpn_protocols.clone(),
                TransportParameters::server(scid.as_slice()).encode_server(),
                scid,
            )
            .unwrap();
            let now = Instant::now();
            while let Some(datagram) = client.core.lock().unwrap().poll_transmit(now) {
                server.handle_datagram(&datagram, now).unwrap();
            }
            let flight = server.test_handshake_crypto().to_vec();
            assert_eq!(flight[0], 8, "EncryptedExtensions starts the flight");
            let ee_len = 4
                + ((usize::from(flight[1]) << 16)
                    | (usize::from(flight[2]) << 8)
                    | usize::from(flight[3]));
            assert_eq!(flight[ee_len], 11, "Certificate follows extensions");
            // Deliver only ServerHello from the normal server output. The saved
            // Handshake flight is sent below as separately sealed CRYPTO packets.
            loop {
                let datagram = server.poll_transmit(now).expect("server Initial flight");
                if first_packet_space(&datagram) == Some(PacketSpace::Handshake) {
                    break;
                }
                let initial_len = super::super::packet::long_packet_len(&datagram).unwrap();
                driver.on_datagram(&datagram[..initial_len], peer, 0);
                if initial_len < datagram.len() {
                    break;
                }
            }
            assert!(client.is_handshaking());
            // A packet that fails authentication must remain a harmless drop.
            let mut corrupt = server.test_handshake_packet(0, &flight[..ee_len]);
            *corrupt.last_mut().unwrap() ^= 1;
            driver.on_datagram(&corrupt, peer, 0);
            assert!(!client.is_closed());
            let extensions = server.test_handshake_packet(0, &flight[..ee_len]);
            driver.on_datagram(&extensions, peer, 0);
            assert!(client.is_handshaking() && !client.is_closed());
            let mut offset = ee_len as u64;
            if malformed {
                // A server Certificate must have an empty request context.
                let invalid_certificate = [11, 0, 0, 5, 1, 0x7f, 0, 0, 0];
                let invalid = server.test_handshake_packet(offset, &invalid_certificate);
                driver.on_datagram(&invalid, peer, 0);
                assert!(matches!(
                    client.core.lock().unwrap().close_reason(),
                    Some(CloseReason::LocalTransport(0x132, 0x06, _))
                ));
                offset += invalid_certificate.len() as u64;
            }
            let remaining = server.test_handshake_packet(offset, &flight[ee_len..]);
            driver.on_datagram(&remaining, peer, 0);
            let handle = Connection {
                shared: client.clone(),
            };
            let established =
                tokio::time::timeout(Duration::from_secs(2), handle.wait_established())
                    .await
                    .expect("the application handshake waiter must resolve");
            if !malformed {
                assert!(!client.is_handshaking() && !client.is_closed());
                assert!(established.is_ok());
                continue;
            }
            assert!(matches!(established, Err(ConnectError::ConnectionClosed)));
            assert!(
                client.is_handshaking(),
                "the later flight cannot complete TLS"
            );
            assert!(matches!(
                client.core.lock().unwrap().close_reason(),
                Some(CloseReason::LocalTransport(0x132, 0x06, _))
            ));
            driver.flush().await;
            let mut datagram = [0; MAX_UDP_PAYLOAD];
            let received = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let (size, _) = peer_socket.recv_from(&mut datagram).await.unwrap();
                    server
                        .handle_datagram(&datagram[..size], Instant::now())
                        .unwrap();
                    if let Some(reason) = server.close_reason() {
                        break reason.clone();
                    }
                }
            })
            .await
            .expect("fatal TLS decode_error reaches the peer over UDP");
            assert!(matches!(
                received,
                CloseReason::PeerTransport(0x132, 0x06, _)
            ));
        }
    }

    #[tokio::test]
    async fn handshake_completion_and_invalid_data_in_one_datagram_sends_transport_close() {
        use super::super::frame::{Dir, Frame};
        use super::super::transport_params::TransportParameters;

        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = peer_socket.local_addr().unwrap();
        let (_, connect_rx) = mpsc::unbounded_channel();
        let (_, close_rx) = mpsc::unbounded_channel();
        let (accept_tx, _) = mpsc::unbounded_channel();
        let (marker_persists_tx, marker_persists_rx) = mpsc::unbounded_channel();
        // Drive the endpoint directly so the final Handshake packet and the
        // authenticated invalid 1-RTT packet arrive in exactly one datagram.
        let mut driver = Driver {
            socket,
            wake: Arc::new(Notify::new()),
            conns: HashMap::new(),
            splices: HashMap::new(),
            marker_replay: HashMap::new(),
            pending: HashMap::new(),
            persisting: HashMap::new(),
            next_persist_id: 0,
            server: None,
            server_signing_key: None,
            dirty: Arc::new(Mutex::new(HashSet::new())),
            deadlines: BTreeSet::new(),
            conn_deadlines: HashMap::new(),
            next_sweep: Instant::now() + MAINTENANCE_INTERVAL,
            source_counts: HashMap::new(),
            pending_sources: HashMap::new(),
            splice_sources: HashMap::new(),
            initial_budget: (Instant::now(), 256),
            receive_budget: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            accept_tx,
            connect_rx,
            close_rx,
            marker_persists_tx,
            marker_persists_rx,
            #[cfg(target_os = "linux")]
            gso_scratch: Vec::new(),
        };
        let (reply, receive) = tokio::sync::oneshot::channel();
        driver.on_connect(ConnectRequest {
            addr: peer,
            server_name: "example.com".to_owned(),
            config: client_config(),
            ticket: None,
            now_ms: 0,
            dcid: None,
            reply,
        });
        let client = receive.await.unwrap().unwrap();
        let config = server_config();
        let scid = ConnectionId::new(&[0xab, 0xcd, 0xef, 1]);
        let mut server = Core::new_server(
            config.cert_chain.clone(),
            &config.signing_key_pkcs8,
            config.alpn_protocols.clone(),
            TransportParameters::server(scid.as_slice()).encode_server(),
            scid,
        )
        .unwrap();
        let now = Instant::now();
        while let Some(datagram) = client.core.lock().unwrap().poll_transmit(now) {
            server.handle_datagram(&datagram, now).unwrap();
        }
        let mut coalesced = loop {
            let datagram = server.poll_transmit(now).expect("server handshake flight");
            if first_packet_space(&datagram) == Some(PacketSpace::Handshake) {
                break datagram;
            }
            if let Some(initial_len) = super::super::packet::long_packet_len(&datagram) {
                if first_packet_space(&datagram[initial_len..]) == Some(PacketSpace::Handshake) {
                    driver.on_datagram(&datagram[..initial_len], peer, 0);
                    break datagram[initial_len..].to_vec();
                }
            }
            driver.on_datagram(&datagram, peer, 0);
        };
        assert!(client.is_handshaking());
        coalesced.extend_from_slice(&server.test_data_packet(&[Frame::MaxStreams {
            dir: Dir::Bidi,
            max: (1 << 60) + 1,
        }]));
        assert!(coalesced.len() <= MAX_UDP_PAYLOAD);
        driver.on_datagram(&coalesced, peer, 0);
        assert!(!client.is_handshaking(), "the first packet completes TLS");
        assert!(matches!(
            client.core.lock().unwrap().close_reason(),
            Some(CloseReason::LocalTransport(0x07, 0x12, _))
        ));
        driver.flush().await;
        let mut datagram = [0; MAX_UDP_PAYLOAD];
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let (size, _) = peer_socket.recv_from(&mut datagram).await.unwrap();
                server
                    .handle_datagram(&datagram[..size], Instant::now())
                    .unwrap();
                if let Some(reason) = server.close_reason() {
                    break reason.clone();
                }
            }
        })
        .await
        .expect("the coalesced error reaches the peer over UDP");
        assert!(matches!(
            received,
            CloseReason::PeerTransport(0x07, 0x12, _)
        ));
    }

    #[tokio::test]
    async fn established_invalid_max_streams_sends_transport_close() {
        use super::super::frame::{Dir, Frame};

        for (dir, frame_type) in [(Dir::Bidi, 0x12), (Dir::Uni, 0x13)] {
            let (client, server, client_conn, server_conn) = established_pair().await;
            let datagram =
                client_conn
                    .shared
                    .core
                    .lock()
                    .unwrap()
                    .test_data_packet(&[Frame::MaxStreams {
                        dir,
                        max: (1 << 60) + 1,
                    }]);
            client
                .socket
                .send_to(&datagram, server.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(peer_transport_close(&client_conn).await, (0x07, frame_type));
            assert!(server_conn.is_closed());
        }
    }

    #[tokio::test]
    async fn established_invalid_ticket_early_data_sends_transport_close() {
        use super::super::frame::Frame;
        use crate::tls::quic::{encode_new_session_ticket, NewSessionTicket};

        for max_early_data in [0, 1, u32::MAX - 1] {
            let (client, server, client_conn, server_conn) = established_pair().await;
            let ticket = encode_new_session_ticket(&NewSessionTicket {
                lifetime_secs: 60,
                age_add: 1,
                nonce: vec![1],
                ticket: vec![2],
                max_early_data: Some(max_early_data),
            })
            .unwrap();
            let datagram =
                server_conn
                    .shared
                    .core
                    .lock()
                    .unwrap()
                    .test_data_packet(&[Frame::Crypto {
                        offset: 0,
                        data: &ticket,
                    }]);
            server
                .socket
                .send_to(&datagram, client.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(peer_transport_close(&server_conn).await, (0x0a, 0x06));
            assert!(client_conn.is_closed());
        }
    }

    #[tokio::test]
    async fn established_tls_alert_sends_crypto_transport_close() {
        use super::super::frame::Frame;

        let (client, server, client_conn, server_conn) = established_pair().await;
        // An unknown post-handshake TLS message produces unexpected_message (10).
        let datagram = server_conn
            .shared
            .core
            .lock()
            .unwrap()
            .test_data_packet(&[Frame::Crypto {
                offset: 0,
                data: &[0xff, 0, 0, 0],
            }]);
        server
            .socket
            .send_to(&datagram, client.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(peer_transport_close(&server_conn).await, (0x10a, 0x06));
        assert!(client_conn.is_closed());
    }

    #[tokio::test]
    async fn established_send_only_stream_error_preserves_wire_frame_type() {
        use super::super::frame::Frame;

        for (offset, fin, frame_type) in [
            (0, false, 0x0a),
            (0, true, 0x0b),
            (1, false, 0x0e),
            (1, true, 0x0f),
        ] {
            let (client, server, client_conn, server_conn) = established_pair().await;
            let send_only = client_conn.open_uni();
            let datagram = server_conn.shared.core.lock().unwrap().test_data_packet(&[
                Frame::Ping,
                Frame::Stream {
                    id: send_only.id(),
                    offset,
                    fin,
                    data: b"invalid receive direction",
                },
            ]);
            server
                .socket
                .send_to(&datagram, client.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(peer_transport_close(&server_conn).await, (0x05, frame_type));
            assert!(client_conn.is_closed());
        }
    }

    async fn assert_invalid_stop_sending_close(id: u64) {
        use super::super::frame::Frame;

        let (client, server, client_conn, server_conn) = established_pair().await;
        let datagram = server_conn
            .shared
            .core
            .lock()
            .unwrap()
            .test_data_packet(&[Frame::StopSending { id, error_code: 7 }]);
        server
            .socket
            .send_to(&datagram, client.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(peer_transport_close(&server_conn).await, (0x05, 0x05));
        assert!(client_conn.is_closed());
    }

    #[tokio::test]
    async fn established_stop_sending_receive_only_stream_sends_stream_state_close() {
        // A server-initiated uni is receive-only at the client.
        assert_invalid_stop_sending_close(3).await;
    }

    #[tokio::test]
    async fn established_stop_sending_unopened_local_stream_sends_stream_state_close() {
        // Neither the client's first bidi nor its first uni has been opened.
        for id in [0, 2] {
            assert_invalid_stop_sending_close(id).await;
        }
    }

    async fn assert_server_transport_error(
        frames: &[super::super::frame::Frame<'_>],
        expected: (u64, u64),
    ) {
        let (client, server, client_conn, server_conn) = established_pair().await;
        let datagram = server_conn
            .shared
            .core
            .lock()
            .unwrap()
            .test_data_packet(frames);
        server
            .socket
            .send_to(&datagram, client.local_addr().unwrap())
            .await
            .unwrap();
        assert_eq!(peer_transport_close(&server_conn).await, expected);
        assert!(client_conn.is_closed());
    }

    #[tokio::test]
    async fn endpoint_flow_control_errors_preserve_transport_code_over_udp() {
        use super::super::frame::Frame;
        use super::super::transport_params::TransportParameters;

        let limit = TransportParameters::safari_client(&[]).initial_max_stream_data_uni;
        for (frame, frame_type) in [
            (
                Frame::Stream {
                    id: 3,
                    offset: limit,
                    fin: false,
                    data: b"x",
                },
                0x0e,
            ),
            (
                Frame::ResetStream {
                    id: 3,
                    error_code: 7,
                    final_size: limit + 1,
                },
                0x04,
            ),
        ] {
            assert_server_transport_error(&[frame], (0x03, frame_type)).await;
        }
    }

    #[tokio::test]
    async fn endpoint_stream_limit_errors_preserve_transport_code_over_udp() {
        use super::super::frame::Frame;

        // This peer-initiated bidi is beyond initial and later stream grants.
        let id = (1 << 62) - 3;
        for (frame, frame_type) in [
            (
                Frame::Stream {
                    id,
                    offset: 0,
                    fin: false,
                    data: b"",
                },
                0x0a,
            ),
            (
                Frame::ResetStream {
                    id,
                    error_code: 7,
                    final_size: 0,
                },
                0x04,
            ),
            (Frame::StopSending { id, error_code: 7 }, 0x05),
        ] {
            assert_server_transport_error(&[frame], (0x04, frame_type)).await;
        }
    }

    #[tokio::test]
    async fn endpoint_crypto_buffer_error_preserves_transport_code_over_udp() {
        use super::super::frame::Frame;

        assert_server_transport_error(
            &[Frame::Crypto {
                offset: 64 * 1024 + 1,
                data: b"x",
            }],
            (0x0d, 0x06),
        )
        .await;
    }

    #[tokio::test]
    async fn endpoint_connection_flow_control_errors_preserve_transport_code_over_udp() {
        use super::super::frame::Frame;
        use super::super::transport_params::TransportParameters;

        let params = TransportParameters::safari_client(&[]);
        for reset in [false, true] {
            let (client, server, client_conn, server_conn) = established_pair().await;
            let (local_bidi, _recv) = client_conn.open_bi();
            // Charge the full connection window through legal per-stream offsets;
            // empty fragments avoid allocating buffers for the skipped bytes.
            let mut frames: Vec<_> = (0..params.initial_max_streams_uni)
                .map(|ordinal| Frame::Stream {
                    id: ordinal * 4 + 3,
                    offset: params.initial_max_stream_data_uni,
                    fin: false,
                    data: b"",
                })
                .collect();
            assert_eq!(
                params.initial_max_streams_uni * params.initial_max_stream_data_uni,
                params.initial_max_data,
            );
            frames.push(if reset {
                Frame::ResetStream {
                    id: local_bidi.id(),
                    error_code: 7,
                    final_size: 1,
                }
            } else {
                Frame::Stream {
                    id: local_bidi.id(),
                    offset: 0,
                    fin: false,
                    data: b"x",
                }
            });
            let datagram = server_conn
                .shared
                .core
                .lock()
                .unwrap()
                .test_data_packet(&frames);
            server
                .socket
                .send_to(&datagram, client.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(
                peer_transport_close(&server_conn).await,
                (0x03, if reset { 0x04 } else { 0x0a })
            );
        }
    }

    #[tokio::test]
    async fn endpoint_stream_state_and_final_size_errors_preserve_transport_code_over_udp() {
        use super::super::frame::Frame;

        for (frame, frame_type) in [
            (
                Frame::Stream {
                    id: 0,
                    offset: 0,
                    fin: false,
                    data: b"x",
                },
                0x0a,
            ),
            (
                Frame::ResetStream {
                    id: 0,
                    error_code: 7,
                    final_size: 0,
                },
                0x04,
            ),
        ] {
            assert_server_transport_error(&[frame], (0x05, frame_type)).await;
        }
        for (frame, frame_type) in [
            (
                Frame::Stream {
                    id: 3,
                    offset: 1,
                    fin: false,
                    data: b"x",
                },
                0x0e,
            ),
            (
                Frame::ResetStream {
                    id: 3,
                    error_code: 7,
                    final_size: 0,
                },
                0x04,
            ),
        ] {
            assert_server_transport_error(
                &[
                    Frame::Stream {
                        id: 3,
                        offset: 0,
                        fin: true,
                        data: b"x",
                    },
                    frame,
                ],
                (0x06, frame_type),
            )
            .await;
        }
    }

    #[tokio::test]
    async fn endpoint_frame_encoding_error_preserves_transport_code_over_udp() {
        use super::super::frame::Frame;

        assert_server_transport_error(
            &[
                Frame::Ping,
                Frame::NewConnectionId {
                    seq: 0,
                    retire_prior_to: 0,
                    cid: &[],
                    reset_token: &[0; 16],
                },
            ],
            (0x07, 0x18),
        )
        .await;
    }

    fn server_config_marker(
        origin: SocketAddr,
        psk: zeroize::Zeroizing<Vec<u8>>,
        static_priv: [u8; 32],
    ) -> Arc<ServerConfig> {
        base_server_config(
            Some(origin),
            Some((psk, zeroize::Zeroizing::new(static_priv))),
        )
    }

    /// Like [`server_config_marker`] but with an explicit authorized-SNI allowlist, so
    /// the DN-1 marker SNI gate can be exercised.
    fn server_config_marker_sni(
        origin: SocketAddr,
        psk: zeroize::Zeroizing<Vec<u8>>,
        static_priv: [u8; 32],
        authorized_sni: Vec<String>,
    ) -> Arc<ServerConfig> {
        base_server_config_sni(
            Some(origin),
            Some((psk, zeroize::Zeroizing::new(static_priv))),
            authorized_sni,
        )
    }

    /// The marker fork: a client whose ClientHello.random carries a valid auth marker
    /// is TERMINATED locally (the handshake completes), while an unmarked client's
    /// Initial is spliced verbatim to the origin (which receives the >=1200B Initial).
    ///
    /// Buffer-decide-then-route marker fork, end to end: a MARKED client (whose
    /// PQ-inflated ClientHello spans two Initials) is held until the full first flight
    /// is reassembled, then terminated locally (handshake completes); an UNMARKED
    /// client's first flight is spliced to the origin verbatim. Exercises the
    /// multi-datagram path that the single-datagram fork used to mis-splice.
    #[tokio::test]
    async fn marked_client_terminates_while_unmarked_initial_splices() {
        use crate::crypto::session::X25519KeyPair;
        use crate::tls::quic::QuicMarkerConfig;
        use crate::transport::udp::endpoint::bind_client_endpoint_accept_any;

        let server_kp = X25519KeyPair::generate();
        let psk = zeroize::Zeroizing::new(b"parallax-quic-marker-fork-e2e-ps".to_vec());

        // Mock origin: report the size of any datagram it receives (the spliced Initial).
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (otx, mut orx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            while let Ok((n, _)) = origin.recv_from(&mut b).await {
                if otx.send(n).is_err() {
                    break;
                }
            }
        });

        let server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            server_config_marker(origin_addr, psk.clone(), server_kp.private),
        )
        .await
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        // 1. A MARKED client terminates locally (the handshake completes).
        let marked = Endpoint::client("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        marked.set_default_client_config(Arc::new(
            ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                QuicMarkerConfig {
                    psk: psk.clone(),
                    server_static_public: server_kp.public,
                },
            ),
        ));
        let acceptor = {
            let server = server.clone();
            tokio::spawn(async move { server.accept().await })
        };
        let conn = tokio::time::timeout(
            Duration::from_secs(5),
            marked.connect(server_addr, "example.com"),
        )
        .await
        .expect("marked client handshake must not hang (marker accepted -> terminate)")
        .expect("marked client must terminate locally (handshake completes)");
        let _server_conn = acceptor
            .await
            .unwrap()
            .expect("server accepts the marked client");
        drop(conn);

        // 2. An UNMARKED client's Initial is spliced to the origin (which receives a
        // full >=1200B v1 Initial). Its connect never completes (the echo origin is
        // not a QUIC server), so it is timeout-bounded.
        let unmarked = bind_client_endpoint_accept_any("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let _ = tokio::time::timeout(
            Duration::from_millis(300),
            unmarked.connect(server_addr, "example.com"),
        )
        .await;
        let got = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("origin receives the spliced Initial in time")
            .expect("origin channel open");
        assert!(
            got >= MIN_INITIAL_DATAGRAM,
            "origin received a full v1 Initial ({got} bytes): the unmarked client was spliced"
        );
    }

    /// DN-1: a client carrying a VALID marker but an UNAUTHORIZED SNI is fronted to the
    /// origin, NOT terminated locally — parity with the TCP plane's authorized-SNI gate.
    /// The marker MAC commits to the SNI, so the client cannot lie about it; the server
    /// authorizes only `allowed.example` while the client connects with `example.com`,
    /// so the otherwise-valid marker is dropped and the flight splices to the origin
    /// (which receives the full >=1200B Initial). Sibling to
    /// `marked_client_terminates_while_unmarked_initial_splices`, which authorizes the
    /// client's SNI and so terminates it.
    #[tokio::test]
    async fn marked_client_with_unauthorized_sni_is_spliced() {
        use crate::crypto::session::X25519KeyPair;
        use crate::tls::quic::QuicMarkerConfig;
        use crate::transport::udp::endpoint::bind_client_endpoint_accept_any;

        let server_kp = X25519KeyPair::generate();
        let psk = zeroize::Zeroizing::new(b"parallax-quic-unauth-sni-fork-psk".to_vec());

        // Mock origin: report the size of any datagram it receives (the spliced flight).
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (otx, mut orx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            while let Ok((n, _)) = origin.recv_from(&mut b).await {
                if otx.send(n).is_err() {
                    break;
                }
            }
        });

        // The server authorizes ONLY `allowed.example`; the marked client below connects
        // with `example.com`, so its valid marker must not rescue it from the splice.
        let server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            server_config_marker_sni(
                origin_addr,
                psk.clone(),
                server_kp.private,
                vec!["allowed.example".to_owned()],
            ),
        )
        .await
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        let marked = bind_client_endpoint_accept_any("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        marked.set_default_client_config(Arc::new(
            ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                QuicMarkerConfig {
                    psk,
                    server_static_public: server_kp.public,
                },
            ),
        ));
        // The connect never completes (the flight is spliced to the echo origin, not a
        // real QUIC server), so bound it.
        let _ = tokio::time::timeout(
            Duration::from_millis(300),
            marked.connect(server_addr, "example.com"),
        )
        .await;

        let got = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("origin receives the spliced Initial (unauthorized SNI, not terminated)")
            .expect("origin channel open");
        assert!(
            got >= MIN_INITIAL_DATAGRAM,
            "origin received a full v1 Initial ({got} bytes): the unauthorized-SNI marked client was spliced"
        );
    }

    /// A LONE, incomplete first flight — a single well-formed v1 Initial whose
    /// ClientHello never completes, so the marker can never be verified — must NOT be
    /// held silently forever. The decision deadline ([`PENDING_DECIDE_DELAY`]) splices
    /// it to the origin, so a single-Initial active prober sees the real origin answer
    /// instead of the silence that would distinguish ParallaX from a bare origin.
    /// Pre-fix the held core armed no timer, so this datagram never reached the origin.
    #[tokio::test]
    async fn lone_incomplete_initial_is_spliced_after_the_decision_deadline() {
        use crate::crypto::session::X25519KeyPair;

        let server_kp = X25519KeyPair::generate();
        let psk = zeroize::Zeroizing::new(b"parallax-quic-lone-initial-splic".to_vec());

        // Mock origin: report the size of any datagram it receives (the spliced Initial).
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (otx, mut orx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            while let Ok((n, _)) = origin.recv_from(&mut b).await {
                if otx.send(n).is_err() {
                    break;
                }
            }
        });

        let server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            server_config_marker(origin_addr, psk, server_kp.private),
        )
        .await
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        // One well-formed v1 long-header Initial padded to the §14.1 minimum: it passes
        // looks_like_initial (so it is held for the marker decision) but its CRYPTO never
        // assembles a ClientHello, so the flight stays undecided — the path that
        // previously hung silently forever.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut initial = vec![0xc0u8, 0x00, 0x00, 0x00, 0x01];
        initial.resize(MIN_INITIAL_DATAGRAM, 0);
        client.send_to(&initial, server_addr).await.unwrap();

        // The decision deadline must splice it to the origin (which receives the full
        // >=1200B Initial), bounded well under the generous timeout.
        let got = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("origin receives the timed-out lone Initial (spliced, not held silently)")
            .expect("origin channel open");
        assert!(
            got >= MIN_INITIAL_DATAGRAM,
            "origin received the full v1 Initial ({got} bytes): the lone undecided flight was spliced"
        );
    }

    /// A genuine MARKED client whose SECOND Initial arrives after the decision deadline
    /// is still spliced, NOT rescued into local termination: the deadline force-splices
    /// the held first flight even though the marker would have validated had the full
    /// ClientHello arrived in time. Pins the accepted fail-safe tradeoff (such a client
    /// fails closed on the origin cert and self-heals by redialing — availability, not a
    /// security regression). Sibling to `marked_client_terminates_while_unmarked_initial_splices`,
    /// which sends both Initials back-to-back (decided locally before the deadline).
    #[tokio::test]
    async fn marked_client_with_late_second_initial_is_spliced() {
        use crate::crypto::session::X25519KeyPair;
        use crate::tls::quic::QuicMarkerConfig;

        let server_kp = X25519KeyPair::generate();
        let psk = zeroize::Zeroizing::new(b"parallax-quic-late-2nd-initial-p".to_vec());

        // Mock origin: report the size of each datagram it receives (the spliced flight).
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let (otx, mut orx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            while let Ok((n, _)) = origin.recv_from(&mut b).await {
                if otx.send(n).is_err() {
                    break;
                }
            }
        });

        let server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            server_config_marker(origin_addr, psk.clone(), server_kp.private),
        )
        .await
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        // A delay relay between client and server: forwards every client->server datagram,
        // but holds the SECOND (the rest of the PQ ClientHello) well past
        // PENDING_DECIDE_DELAY, so the server's decision deadline fires on the first
        // Initial alone — before the marker (which needs the key_share in the 2nd) can be
        // verified. One upstream socket, so the server sees a single peer/flow.
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay.local_addr().unwrap();
        tokio::spawn(async move {
            let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            upstream.connect(server_addr).await.unwrap();
            let mut count = 0u32;
            let mut cbuf = vec![0u8; 2048];
            loop {
                let Ok((n, _from)) = relay.recv_from(&mut cbuf).await else {
                    return;
                };
                count += 1;
                let data = cbuf[..n].to_vec();
                let up = upstream.clone();
                if count == 2 {
                    tokio::spawn(async move {
                        tokio::time::sleep(PENDING_DECIDE_DELAY * 3).await;
                        let _ = up.send(&data).await;
                    });
                } else {
                    let _ = up.send(&data).await;
                }
            }
        });

        let marked = Endpoint::client("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        marked.set_default_client_config(Arc::new(
            ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                QuicMarkerConfig {
                    psk,
                    server_static_public: server_kp.public,
                },
            ),
        ));
        // The connect never completes (the flight is spliced to the echo origin, not a
        // real QUIC server), so bound it.
        let _ = tokio::time::timeout(
            Duration::from_millis(300),
            marked.connect(relay_addr, "example.com"),
        )
        .await;

        // The held first Initial is spliced to the origin at the deadline (a full
        // >=1200B Initial); the late second Initial — arriving after the splice — is
        // forwarded verbatim too. So the origin sees the marked client's whole flight: a
        // valid marker did not rescue a flight that missed the deadline.
        let first = tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("origin receives the deadline-spliced first Initial")
            .expect("origin channel open");
        assert!(
            first >= MIN_INITIAL_DATAGRAM,
            "origin received the full first v1 Initial ({first} bytes): spliced at the deadline"
        );
        tokio::time::timeout(Duration::from_secs(5), orx.recv())
            .await
            .expect("the late second Initial is also forwarded to the origin (not rescued)")
            .expect("origin channel open");
    }

    /// `Some(0)` is normalized to `None` (keep autotuning); a positive value is kept.
    #[test]
    fn configure_normalizes_zero_to_autotuning() {
        let bufs = UdpSocketBuffers {
            send: Some(0u32).filter(|&b| b > 0),
            recv: Some(1_048_576u32).filter(|&b| b > 0),
        };
        assert!(bufs.send.is_none(), "0 means keep autotuning");
        assert_eq!(bufs.recv, Some(1_048_576), "positive value is kept");
    }

    /// With no buffers requested, applying is a pure no-op (the default, zero-regression
    /// path): it reports nothing applied and leaves the socket's kernel-chosen sizes.
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_none_leaves_socket_untouched() {
        use socket2::SockRef;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let before = SockRef::from(&socket).recv_buffer_size().unwrap();
        let applied = apply_udp_socket_buffers(&socket, UdpSocketBuffers::default());
        assert_eq!(
            applied,
            AppliedUdpBuffers::default(),
            "no-op reports nothing"
        );
        let after = SockRef::from(&socket).recv_buffer_size().unwrap();
        assert_eq!(before, after, "no override must not touch the socket");
    }

    /// Applying an explicit recv buffer is accepted by the kernel and visible on the
    /// returned read-back (the socket2 plumbing works on this platform). The kernel may
    /// clamp to net.core.rmem_max / kern.ipc.maxsockbuf, so assert the set both reported
    /// a value AND that value actually grew above the autotuned baseline — a silently
    /// ignored or failed setsockopt would leave `applied.recv == None`, failing here.
    #[cfg(unix)]
    #[tokio::test]
    async fn apply_explicit_recv_buffer_takes_effect() {
        use socket2::SockRef;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let baseline = SockRef::from(&socket).recv_buffer_size().unwrap();
        let applied = apply_udp_socket_buffers(
            &socket,
            UdpSocketBuffers {
                send: None,
                recv: Some(4_000_000),
            },
        );
        // The meaningful plumbing assertion: the set + read-back both returned Ok, so
        // `applied.recv` is Some (a silently-ignored or failed setsockopt would leave it
        // None and fail here). The value must be at least the baseline — the kernel may
        // clamp to net.core.rmem_max / kern.ipc.maxsockbuf, so it can equal but never
        // shrink below where autotuning started.
        let got = applied
            .recv
            .expect("the recv setsockopt + read-back must succeed");
        assert!(
            got >= baseline,
            "explicit recv buffer ({got}) must be >= baseline ({baseline})"
        );
        assert!(applied.send.is_none(), "send was not requested");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn marker_handshake_waits_for_durable_replay_commit_and_splices_on_persist_failure() {
        // Regression test for F-025: a server with a persistent MarkerReplayGuard
        // must NOT authorize local ClientHello processing or emit any server
        // flight before the marker replay entry is durably committed on disk,
        // and must splice to the origin if persistence fails.
        use crate::crypto::replay::ReplayCache;
        use crate::crypto::session::X25519KeyPair;
        use crate::tls::quic::QuicMarkerConfig;
        use crate::transport::udp::marker_replay::MarkerReplayGuard;

        let dir = tempfile::tempdir().unwrap();
        let cache_key = b"endpoint-f025-marker-replay-key!";

        // Part 1: Pause persistence and prove ZERO local server bytes are emitted
        // until the journal write actually commits; once resumed, handshake completes
        // and the marker is already durable on disk.
        {
            let server_kp = X25519KeyPair::generate();
            let psk = zeroize::Zeroizing::new(b"parallax-f025-durable-commit-psk".to_vec());
            let path = dir.path().join("f025-paused.cache");
            let mut cache =
                ReplayCache::load_or_create_authenticated_with_window(&path, 64, cache_key, 3600)
                    .unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            cache.set_pause_persist_once(entered_tx, resume_rx);
            let guard = Arc::new(MarkerReplayGuard::new(cache));

            let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin.local_addr().unwrap();

            let mut cfg = Arc::try_unwrap(server_config_marker(
                origin_addr,
                psk.clone(),
                server_kp.private,
            ))
            .ok()
            .expect("unique test config");
            cfg.marker_replay_guard = Some(guard);
            let server = Endpoint::server("127.0.0.1:0".parse().unwrap(), Arc::new(cfg))
                .await
                .unwrap();
            let server_addr = server.local_addr().unwrap();

            let client = Endpoint::client("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            client.set_default_client_config(Arc::new(
                ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                    QuicMarkerConfig {
                        psk,
                        server_static_public: server_kp.public,
                    },
                ),
            ));

            let mut connect = Box::pin(client.connect(server_addr, "example.com"));
            let mut accept = Box::pin(server.accept());

            // Drive client connect until server enters persist_pending().
            let enter = tokio::task::spawn_blocking(move || {
                entered_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("server must enter marker replay persistence")
            });
            tokio::select! {
                _ = &mut connect => panic!("handshake must not complete while persistence is paused"),
                _ = &mut accept => panic!("server must not accept while persistence is paused"),
                res = enter => res.unwrap(),
            }

            // While paused, wait briefly and assert neither accept nor origin splice fired.
            let mut origin_buf = [0u8; 2048];
            tokio::select! {
                _ = &mut connect => panic!("client must not complete handshake before durable commit"),
                _ = &mut accept => panic!("server must not accept before durable commit"),
                _ = origin.recv_from(&mut origin_buf) => panic!("must not splice while waiting on commit"),
                _ = tokio::time::sleep(Duration::from_millis(80)) => {}
            }

            // Release the paused fsync: now the handshake authorizes and completes!
            let _ = resume_tx.send(());
            let (c_res, s_res) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(connect, accept)
            })
            .await
            .expect("handshake completes promptly after durable commit");
            c_res.expect("client connect succeeds");
            s_res.expect("server accept succeeds");

            // Confirm the journal on disk ALREADY contains the committed entry.
            let lines = std::fs::read_to_string(&path)
                .map(|raw| raw.lines().count())
                .unwrap_or(0);
            assert!(
                lines >= 2,
                "journal must contain the durable marker entry once handshake completes"
            );
        }

        // Part 1b: Using a raw client UDP socket + Core::new_client, prove the
        // server emits ZERO wire bytes (no ServerHello / Initial ACK) while
        // marker replay persistence is paused, and emits its handshake flight
        // only after durable commit completes.
        {
            let server_kp = X25519KeyPair::generate();
            let psk = zeroize::Zeroizing::new(b"parallax-f025-zero-wire-paused-p".to_vec());
            let path = dir.path().join("f025-zero-wire.cache");
            let mut cache =
                ReplayCache::load_or_create_authenticated_with_window(&path, 64, cache_key, 3600)
                    .unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            cache.set_pause_persist_once(entered_tx, resume_rx);
            let guard = Arc::new(MarkerReplayGuard::new(cache));

            let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin.local_addr().unwrap();
            let mut cfg = Arc::try_unwrap(server_config_marker(
                origin_addr,
                psk.clone(),
                server_kp.private,
            ))
            .ok()
            .expect("unique test config");
            cfg.marker_replay_guard = Some(guard);
            let server = Endpoint::server("127.0.0.1:0".parse().unwrap(), Arc::new(cfg))
                .await
                .unwrap();
            let server_addr = server.local_addr().unwrap();

            let raw_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client_cfg = Arc::new(
                ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                    QuicMarkerConfig {
                        psk,
                        server_static_public: server_kp.public,
                    },
                ),
            );
            let mut core = Core::new_client(
                client_cfg,
                "example.com",
                random_cid(),
                ConnectionId::new(&[]),
            )
            .unwrap();
            let now = Instant::now();
            while let Some(datagram) = core.poll_transmit(now) {
                raw_client.send_to(&datagram, server_addr).await.unwrap();
            }

            tokio::task::spawn_blocking(move || {
                entered_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("server must enter marker replay persistence")
            })
            .await
            .unwrap();

            let mut wire_buf = [0u8; 2048];
            let mut origin_buf = [0u8; 2048];
            tokio::select! {
                res = raw_client.recv_from(&mut wire_buf) => {
                    panic!("server must emit zero handshake bytes before durable commit, got {res:?}");
                }
                res = origin.recv_from(&mut origin_buf) => {
                    panic!("server must not splice while waiting on durable commit, got {res:?}");
                }
                _ = tokio::time::sleep(Duration::from_millis(80)) => {}
            }

            let _ = resume_tx.send(());
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(5), raw_client.recv_from(&mut wire_buf))
                    .await
                    .expect("server must emit local handshake flight after durable commit")
                    .unwrap();
            assert_eq!(from, server_addr);
            assert!(
                n > 0,
                "server emitted local handshake response after commit"
            );
        }

        // Part 2: Inject a persist failure and prove the server NEVER authorizes
        // locally and instead splices the Initial flight verbatim to the origin.
        {
            let server_kp = X25519KeyPair::generate();
            let psk = zeroize::Zeroizing::new(b"parallax-f025-failed-persist-psk".to_vec());
            let path = dir.path().join("f025-failed.cache");
            let mut cache =
                ReplayCache::load_or_create_authenticated_with_window(&path, 64, cache_key, 3600)
                    .unwrap();
            cache.fail_next_persists_for_test(1);
            let guard = Arc::new(MarkerReplayGuard::new(cache));

            let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin.local_addr().unwrap();
            let (otx, mut orx) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                let mut b = vec![0u8; 2048];
                while let Ok((n, _)) = origin.recv_from(&mut b).await {
                    if otx.send(n).is_err() {
                        break;
                    }
                }
            });

            let mut cfg = Arc::try_unwrap(server_config_marker(
                origin_addr,
                psk.clone(),
                server_kp.private,
            ))
            .ok()
            .expect("unique test config");
            cfg.marker_replay_guard = Some(guard);
            let server = Endpoint::server("127.0.0.1:0".parse().unwrap(), Arc::new(cfg))
                .await
                .unwrap();
            let server_addr = server.local_addr().unwrap();

            let client = Endpoint::client("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            client.set_default_client_config(Arc::new(
                ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                    QuicMarkerConfig {
                        psk,
                        server_static_public: server_kp.public,
                    },
                ),
            ));

            let failed_start = Instant::now();
            let connect_res = tokio::time::timeout(
                Duration::from_millis(250),
                client.connect(server_addr, "example.com"),
            )
            .await;
            assert!(
                connect_res.is_err(),
                "handshake must not succeed locally when marker replay persistence fails"
            );
            let spliced = tokio::time::timeout(Duration::from_millis(750), orx.recv())
                .await
                .expect("failed persist must splice promptly (well before MARKER_PERSIST_TIMEOUT)")
                .expect("origin channel open");
            assert!(
                failed_start.elapsed() < Duration::from_secs(2),
                "splice must be driven by persist failure, not MARKER_PERSIST_TIMEOUT (took {:?})",
                failed_start.elapsed()
            );
            assert!(
                spliced >= MIN_INITIAL_DATAGRAM,
                "origin received full spliced Initial ({spliced} bytes)"
            );
        }
    }

    #[tokio::test]
    async fn stale_persist_completion_cannot_promote_replacement_flight_for_same_peer() {
        // Regression test for F-025 generation-token guard: if persisting Flight #1
        // from `peer` is evicted (e.g. by an oversize datagram) and Flight #2 from
        // the same `peer` enters `persisting`, a stale `(peer, id1, true)` from
        // Flight #1 MUST be ignored and MUST NOT promote Flight #2 before Flight #2's
        // own persistence commits.
        use crate::crypto::session::X25519KeyPair;
        use crate::transport::udp::quic::transport_params::TransportParameters;

        let server_kp = X25519KeyPair::generate();
        let psk = zeroize::Zeroizing::new(b"parallax-f025-aba-generation-psk".to_vec());
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let cfg = server_config_marker(origin_addr, psk, server_kp.private);
        let mut driver = test_driver(Some(cfg)).await;

        let peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let make_pending = |dcid_byte: u8| {
            let core = Core::new_server(
                driver.server.as_ref().unwrap().cert_chain.clone(),
                &driver.server.as_ref().unwrap().signing_key_pkcs8,
                vec![b"h3".to_vec()],
                TransportParameters::server(&[dcid_byte; 8]).encode_server(),
                ConnectionId::new(&[dcid_byte; 8]),
            )
            .unwrap();
            let shared = Arc::new(ConnShared {
                core: Mutex::new(core),
                peer,
                initial_dcid: ConnectionId::new(&[dcid_byte; 8]),
                event: Notify::new(),
                relay_failure: watch::Sender::new(false),
                wake: driver.wake.clone(),
                dirty: driver.dirty.clone(),
                read_wakers: Mutex::new(HashMap::new()),
                write_wakers: Mutex::new(HashMap::new()),
                accept_taken: std::sync::atomic::AtomicBool::new(false),
            });
            PendingInitial {
                shared,
                datagram_bytes: MIN_INITIAL_DATAGRAM,
                datagrams: vec![vec![0xc0; MIN_INITIAL_DATAGRAM]],
                deferred_datagrams: Vec::new(),
                created: Instant::now(),
            }
        };

        let pending1 = make_pending(1);
        let pending2 = make_pending(2);

        // Insert Flight #1 (gen 1), evict it via oversize datagram, insert Flight #2 (gen 2).
        let src = source_key(peer);
        driver.persisting.insert(peer, (1, pending1));
        *driver.source_counts.entry(src).or_default() += 1;
        *driver.pending_sources.entry(src).or_default() += 1;

        let oversize = vec![0xff; driver.recv_cap() + 1];
        driver.on_datagram(&oversize, peer, 0);
        assert!(
            !driver.persisting.contains_key(&peer),
            "oversize datagram must evict Flight #1 from persisting"
        );

        driver.persisting.insert(peer, (2, pending2));
        *driver.source_counts.entry(src).or_default() += 1;
        *driver.pending_sources.entry(src).or_default() += 1;

        // Stale completion for generation 1 MUST be ignored (neither promote nor splice gen 2).
        driver.finish_persisting(peer, 1, true, Instant::now());
        assert!(
            driver.persisting.get(&peer).is_some_and(|(id, _)| *id == 2),
            "stale gen-1 completion must leave gen-2 persisting untouched"
        );
        assert!(
            !driver.conns.contains_key(&peer),
            "gen-2 flight must not be promoted by gen-1 persistence completion"
        );

        // Stale failure for generation 1 MUST also be ignored.
        driver.finish_persisting(peer, 1, false, Instant::now());
        assert!(
            driver.persisting.get(&peer).is_some_and(|(id, _)| *id == 2),
            "stale gen-1 failure must not splice gen-2"
        );
    }

    #[tokio::test]
    async fn persisting_0rtt_queues_early_data_until_commit_and_splices_without_mutating_on_fail() {
        use crate::crypto::replay::ReplayCache;
        use crate::crypto::session::X25519KeyPair;
        use crate::tls::quic::QuicMarkerConfig;
        use crate::transport::udp::marker_replay::MarkerReplayGuard;
        use crate::transport::udp::zero_rtt::test_replay_guard;
        use zeroize::Zeroizing;

        let dir = tempfile::tempdir().unwrap();
        let cache_key = b"endpoint-0rtt-marker-replay-key!";
        let stek = Zeroizing::new([0x77u8; 32]);
        let server_kp = X25519KeyPair::generate();
        let psk = Zeroizing::new(b"parallax-0rtt-persisting-test-pk".to_vec());
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();

        // Step 1: Cold-start handshake to obtain a valid 0-RTT resumption ticket.
        let ticket = {
            let mut cfg = Arc::try_unwrap(server_config_marker(
                origin_addr,
                psk.clone(),
                server_kp.private,
            ))
            .ok()
            .expect("unique config");
            cfg.zero_rtt = Some(ZeroRttKeys {
                stek: stek.clone(),
                guard: test_replay_guard(),
            });
            let server = Endpoint::server("127.0.0.1:0".parse().unwrap(), Arc::new(cfg))
                .await
                .unwrap();
            let server_addr = server.local_addr().unwrap();
            let client_cfg = Arc::new(
                ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                    QuicMarkerConfig {
                        psk: psk.clone(),
                        server_static_public: server_kp.public,
                    },
                ),
            );
            let client = Endpoint::client("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            client.set_default_client_config(client_cfg);
            let (c_res, s_res) =
                tokio::join!(client.connect(server_addr, "example.com"), server.accept());
            let c_conn = c_res.expect("cold handshake client");
            let _s_conn = s_res.expect("cold handshake server");
            let mut got = None;
            for _ in 0..50 {
                if let Some(t) = c_conn.take_session_ticket(1_000_000) {
                    got = Some(t);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            got.expect("cold handshake must issue a 0-RTT resumption ticket")
        };

        // Step 2: Persist succeeds — 0-RTT early data arriving while marker
        // persistence is paused must emit ZERO wire bytes before commit and be
        // delivered immediately once persistence commits (no PTO retransmit!).
        {
            let path = dir.path().join("0rtt-persist-ok.cache");
            let mut cache =
                ReplayCache::load_or_create_authenticated_with_window(&path, 64, cache_key, 3600)
                    .unwrap();
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            cache.set_pause_persist_once(entered_tx, resume_rx);

            let mut cfg = Arc::try_unwrap(server_config_marker(
                origin_addr,
                psk.clone(),
                server_kp.private,
            ))
            .ok()
            .expect("unique config");
            cfg.marker_replay_guard = Some(Arc::new(MarkerReplayGuard::new(cache)));
            cfg.zero_rtt = Some(ZeroRttKeys {
                stek: stek.clone(),
                guard: test_replay_guard(),
            });
            let server = Endpoint::server("127.0.0.1:0".parse().unwrap(), Arc::new(cfg))
                .await
                .unwrap();
            let server_addr = server.local_addr().unwrap();

            let raw_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client_cfg = Arc::new(
                ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                    QuicMarkerConfig {
                        psk: psk.clone(),
                        server_static_public: server_kp.public,
                    },
                ),
            );
            let mut core = Core::new_client_resumption(
                client_cfg,
                "example.com",
                random_cid(),
                ConnectionId::new(&[]),
                &ticket,
                1_001_000,
            )
            .unwrap();
            let stream_id = core.open_bi();
            core.send_stream(stream_id, b"hello-0rtt-during-persist");
            core.finish_stream(stream_id);

            let now = Instant::now();
            let mut initial_and_0rtt = Vec::new();
            while let Some(dg) = core.poll_transmit(now) {
                initial_and_0rtt.push(dg);
            }
            assert!(
                initial_and_0rtt.len() >= 2,
                "resumption flight must include Initial and 0-RTT datagrams"
            );
            // Send Initials first so the server enters `persisting`.
            let split = initial_and_0rtt.len() - 1;
            for dg in &initial_and_0rtt[..split] {
                raw_client.send_to(dg, server_addr).await.unwrap();
            }
            tokio::task::spawn_blocking(move || {
                entered_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("server must enter marker persistence")
            })
            .await
            .unwrap();

            // Now send the 0-RTT early-data datagram WHILE persistence is paused!
            raw_client
                .send_to(&initial_and_0rtt[split], server_addr)
                .await
                .unwrap();

            // Assert ZERO server bytes leave while paused.
            let mut wire_buf = [0u8; 2048];
            let mut origin_buf = [0u8; 2048];
            tokio::select! {
                res = raw_client.recv_from(&mut wire_buf) => {
                    panic!("server must emit zero bytes while persisting, got {res:?}");
                }
                res = origin.recv_from(&mut origin_buf) => {
                    panic!("server must not splice while persisting, got {res:?}");
                }
                _ = tokio::time::sleep(Duration::from_millis(60)) => {}
            }

            // Release persistence and drive the handshake on raw_client WITHOUT
            // retransmitting the 0-RTT datagram — server MUST deliver the early
            // data purely from its deferred queue!
            let _ = resume_tx.send(());
            let drive_client = async {
                let mut buf = vec![0u8; 4096];
                while core.is_handshaking() {
                    let (n, _) = tokio::time::timeout(
                        Duration::from_secs(3),
                        raw_client.recv_from(&mut buf),
                    )
                    .await
                    .expect("server flight after commit")
                    .unwrap();
                    let t = Instant::now();
                    core.handle_datagram(&buf[..n], t).unwrap();
                    while let Some(out) = core.poll_transmit(t) {
                        raw_client.send_to(&out, server_addr).await.unwrap();
                    }
                }
            };
            let accept_and_read = async {
                let s_conn = tokio::time::timeout(Duration::from_secs(3), server.accept())
                    .await
                    .expect("server accept")
                    .expect("accepted connection");
                let (_, mut recv) =
                    tokio::time::timeout(Duration::from_secs(3), s_conn.accept_bi())
                        .await
                        .expect("0-RTT stream accepted")
                        .expect("open stream");
                let mut data = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut recv, &mut data)
                    .await
                    .unwrap();
                data
            };
            let ((), received) = tokio::join!(drive_client, accept_and_read);
            assert_eq!(
                received, b"hello-0rtt-during-persist",
                "deferred 0-RTT datagram must be replayed on commit without waiting for PTO"
            );
        }

        // Step 3: Persist fails — queued 0-RTT datagram must NOT be replayed into
        // `core`, ZERO bytes go to client, and the Initial flight splices to origin.
        {
            let path = dir.path().join("0rtt-persist-fail.cache");
            let mut cache =
                ReplayCache::load_or_create_authenticated_with_window(&path, 64, cache_key, 3600)
                    .unwrap();
            cache.fail_next_persists_for_test(1);

            let mut cfg = Arc::try_unwrap(server_config_marker(
                origin_addr,
                psk.clone(),
                server_kp.private,
            ))
            .ok()
            .expect("unique config");
            cfg.marker_replay_guard = Some(Arc::new(MarkerReplayGuard::new(cache)));
            cfg.zero_rtt = Some(ZeroRttKeys {
                stek,
                guard: test_replay_guard(),
            });
            let server = Endpoint::server("127.0.0.1:0".parse().unwrap(), Arc::new(cfg))
                .await
                .unwrap();
            let server_addr = server.local_addr().unwrap();

            let raw_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let client_cfg = Arc::new(
                ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                    QuicMarkerConfig {
                        psk,
                        server_static_public: server_kp.public,
                    },
                ),
            );
            let mut core = Core::new_client_resumption(
                client_cfg,
                "example.com",
                random_cid(),
                ConnectionId::new(&[]),
                &ticket,
                1_002_000,
            )
            .unwrap();
            let stream_id = core.open_bi();
            core.send_stream(stream_id, b"must-not-deliver-on-persist-fail");
            core.finish_stream(stream_id);
            let now = Instant::now();
            while let Some(dg) = core.poll_transmit(now) {
                raw_client.send_to(&dg, server_addr).await.unwrap();
            }

            let mut origin_buf = [0u8; 2048];
            let (n, _) =
                tokio::time::timeout(Duration::from_secs(2), origin.recv_from(&mut origin_buf))
                    .await
                    .expect("failed persist must splice Initial flight to origin")
                    .unwrap();
            assert!(n >= MIN_INITIAL_DATAGRAM);

            let mut wire_buf = [0u8; 2048];
            tokio::select! {
                res = raw_client.recv_from(&mut wire_buf) => {
                    panic!("failed persist must not emit local server response, got {res:?}");
                }
                _ = server.accept() => {
                    panic!("failed persist must never accept a local connection");
                }
                _ = tokio::time::sleep(Duration::from_millis(80)) => {}
            }
        }
    }

    #[tokio::test]
    async fn connection_closed_wakes_immediately_without_polling_delay() {
        use crate::transport::udp::test_support::loopback_pair;

        let (_se, _ce, client, server) = loopback_pair().await;
        let waiter = tokio::spawn(async move {
            let start = Instant::now();
            server.closed().await;
            start.elapsed()
        });
        tokio::time::sleep(Duration::from_millis(5)).await;
        client.close(VarInt::from_u32(0), b"bye");
        let elapsed = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("closed() waiter must resolve")
            .unwrap();
        assert!(
            elapsed < Duration::from_millis(40),
            "event-driven closed() must resolve promptly without 50ms polling (took {elapsed:?})"
        );
    }

    #[tokio::test]
    async fn send_stream_drop_cleans_write_waker_and_recv_drop_dispatches_wake_all_writes() {
        use crate::transport::udp::test_support::loopback_pair;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Wake, Waker};
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct FlagWaker(AtomicBool);
        impl Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let (_se, _ce, client, _server) = loopback_pair().await;
        // Part 1: Dropping a parked SendStream removes its entry from write_wakers.
        let (mut send, _recv) = client.open_bi();
        let send_id = send.id();
        // Saturate this stream's send buffer so poll_write registers a write waker.
        let big = vec![0x42u8; 4 * 1024 * 1024];
        let wflag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let waker = Waker::from(wflag.clone());
        let mut cx = Context::from_waker(&waker);
        let mut parked = false;
        for _ in 0..64 {
            match Pin::new(&mut send).poll_write(&mut cx, &big) {
                Poll::Ready(Ok(_)) => continue,
                Poll::Pending => {
                    parked = true;
                    break;
                }
                Poll::Ready(Err(e)) => panic!("unexpected write error: {e}"),
            }
        }
        assert!(parked, "stream write must park once send buffer fills");
        assert!(
            client
                .shared
                .write_wakers
                .lock()
                .unwrap()
                .contains_key(&send_id),
            "parked SendStream must have registered a write waker"
        );
        drop(send);
        assert!(
            !client
                .shared
                .write_wakers
                .lock()
                .unwrap()
                .contains_key(&send_id),
            "dropping SendStream must remove its write_wakers entry (no leak)"
        );

        // Part 2: Dropping a RecvStream dispatches any WakeEvents produced by
        // `discard_stream_recv` (e.g. `wake_all_writes` when retiring frees capacity).
        let sibling_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let sibling_waker = Waker::from(sibling_flag.clone());
        client.shared.register_write_waker(999, &sibling_waker);
        let (_s2, recv2) = client.open_bi();
        client
            .shared
            .core
            .lock()
            .unwrap()
            .test_arm_wake_all_writes();
        drop(recv2);
        assert!(
            sibling_flag.0.load(Ordering::SeqCst),
            "RecvStream::drop must drain and dispatch pending WakeEvents to parked sibling writers"
        );

        // Part 3: RecvStream::poll_read (data / EOF path) also dispatches pending
        // WakeEvents to parked sibling writers.
        let (mut srv_send, mut cli_recv) = {
            let (mut s3, _r3) = _server.open_bi();
            tokio::io::AsyncWriteExt::write_all(&mut s3, b"x")
                .await
                .unwrap();
            s3.finish();
            let (_c3, r3) = client.accept_bi().await.unwrap();
            (s3, r3)
        };
        let _ = &mut srv_send;
        // Wait briefly for the byte to arrive at client core.
        tokio::time::sleep(Duration::from_millis(20)).await;
        let sibling_flag2 = Arc::new(FlagWaker(AtomicBool::new(false)));
        let sibling_waker2 = Waker::from(sibling_flag2.clone());
        client.shared.register_write_waker(1000, &sibling_waker2);
        client
            .shared
            .core
            .lock()
            .unwrap()
            .test_arm_wake_all_writes();
        let mut rbuf_backing = [0u8; 8];
        let mut rbuf = ReadBuf::new(&mut rbuf_backing);
        let dummy_waker = Waker::from(Arc::new(FlagWaker(AtomicBool::new(false))));
        let mut rcx = Context::from_waker(&dummy_waker);
        assert!(matches!(
            Pin::new(&mut cli_recv).poll_read(&mut rcx, &mut rbuf),
            Poll::Ready(Ok(()))
        ));
        assert!(
            sibling_flag2.0.load(Ordering::SeqCst),
            "RecvStream::poll_read must drain and dispatch pending WakeEvents to parked sibling writers"
        );
    }

    /// End-to-end async QUIC loopback benchmark covering single-stream bulk
    /// throughput, 16-stream concurrent mux throughput, and cold handshake
    /// latency. Run in release mode with `--ignored --nocapture --test-threads=1`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "async QUIC loopback benchmark; run manually in release mode"]
    async fn async_loopback_throughput_and_mux_benchmark() {
        use crate::transport::udp::test_support::loopback_pair;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const BULK_BYTES: usize = if cfg!(debug_assertions) {
            256 * 1024
        } else {
            4 * 1024 * 1024
        };
        const MUX_STREAMS: usize = 16;
        const MUX_BYTES_PER_STREAM: usize = if cfg!(debug_assertions) {
            16 * 1024
        } else {
            256 * 1024
        };
        const SAMPLES: usize = 5;

        // 1. Cold handshake latency (5 samples, 1 warmup, distinct client port per
        //    handshake so each connection starts cold rather than colliding with the
        //    prior 4-tuple's RFC 9000 §10.2 3*PTO drain window).
        let mut hs_ms = Vec::with_capacity(SAMPLES);
        let server = Endpoint::server("127.0.0.1:0".parse().unwrap(), server_config())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let cfg = client_config();
        for sample in 0..=SAMPLES {
            let client = Endpoint::client("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            client.set_default_client_config(cfg.clone());
            let t0 = Instant::now();
            let (c, s) = tokio::join!(client.connect(addr, "example.com"), server.accept());
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1e3;
            let c = c.unwrap();
            let s = s.unwrap();
            c.close(VarInt::from_u32(0), b"");
            s.closed().await;
            if sample != 0 {
                hs_ms.push(elapsed_ms);
            }
        }
        hs_ms.sort_by(f64::total_cmp);
        eprintln!(
            "async QUIC cold handshake: samples_ms={hs_ms:?}, median={:.3} ms",
            hs_ms[SAMPLES / 2]
        );

        // 2. Single-stream bulk throughput.
        let mut bulk_mib_s = Vec::with_capacity(SAMPLES);
        let payload = vec![0x5au8; BULK_BYTES];
        for sample in 0..=SAMPLES {
            let (_se, _ce, c, s) = loopback_pair().await;
            let t0 = Instant::now();
            let writer = async {
                let (mut send, _recv) = c.open_bi();
                send.write_all(&payload).await.unwrap();
                send.finish();
            };
            let reader = async {
                let (_send, mut recv) = s.accept_bi().await.unwrap();
                let mut total = 0usize;
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let n = recv.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                assert_eq!(total, BULK_BYTES);
            };
            tokio::join!(writer, reader);
            let mib_s = (BULK_BYTES as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();
            if sample != 0 {
                bulk_mib_s.push(mib_s);
            }
        }
        bulk_mib_s.sort_by(f64::total_cmp);
        eprintln!(
            "async QUIC 1-stream bulk ({} KiB): samples_mib_s={bulk_mib_s:?}, median={:.1} MiB/s",
            BULK_BYTES / 1024,
            bulk_mib_s[SAMPLES / 2]
        );

        // 3. 16-stream concurrent mux throughput (exercises per-stream wakers + O(1) scheduling).
        let mut mux_mib_s = Vec::with_capacity(SAMPLES);
        let chunk = Arc::new(vec![0xa5u8; MUX_BYTES_PER_STREAM]);
        let total_mux_bytes = MUX_STREAMS * MUX_BYTES_PER_STREAM;
        for sample in 0..=SAMPLES {
            let (_se, _ce, c, s) = loopback_pair().await;
            let t0 = Instant::now();
            let mut writers = Vec::with_capacity(MUX_STREAMS);
            for _ in 0..MUX_STREAMS {
                let c = c.clone();
                let chunk = chunk.clone();
                writers.push(tokio::spawn(async move {
                    let (mut send, _recv) = c.open_bi();
                    send.write_all(&chunk).await.unwrap();
                    send.finish();
                }));
            }
            let accept_task = tokio::spawn(async move {
                let mut readers = Vec::with_capacity(MUX_STREAMS);
                for _ in 0..MUX_STREAMS {
                    let (_send, mut recv) = s.accept_bi().await.unwrap();
                    readers.push(tokio::spawn(async move {
                        let mut total = 0usize;
                        let mut buf = vec![0u8; 32 * 1024];
                        loop {
                            let n = recv.read(&mut buf).await.unwrap();
                            if n == 0 {
                                break;
                            }
                            total += n;
                        }
                        assert_eq!(total, MUX_BYTES_PER_STREAM);
                    }));
                }
                for r in readers {
                    r.await.unwrap();
                }
            });
            for w in writers {
                w.await.unwrap();
            }
            accept_task.await.unwrap();
            let mib_s = (total_mux_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();
            if sample != 0 {
                mux_mib_s.push(mib_s);
            }
        }
        mux_mib_s.sort_by(f64::total_cmp);
        eprintln!(
            "async QUIC 16-stream mux ({} KiB total): samples_mib_s={mux_mib_s:?}, median={:.1} MiB/s",
            total_mux_bytes / 1024,
            mux_mib_s[SAMPLES / 2]
        );
    }
}
