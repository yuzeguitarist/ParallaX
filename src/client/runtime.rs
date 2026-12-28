use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use zeroize::Zeroizing;

use rand::{
    rngs::{OsRng, StdRng},
    Rng, SeedableRng,
};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    sync::{mpsc, oneshot, watch, Mutex, Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError},
    time::{sleep, sleep_until, timeout, timeout_at, Instant},
};

use crate::protocol::command::MUX_CARRIER_SUSPECT_AFTER;
use crate::{
    client::initial_payload,
    client::local::{DirectWriter, LocalReader, LocalWriter},
    client::socks::{self, SocksError},
    config::{
        decode_base64_bytes, decode_key32, ClientConfig, Config, ConfigError, Mode, TrafficConfig,
        UdpConfig,
    },
    crypto::{auth::AuthError, frodo, identity, parallel, pq, session::SessionKeys},
    handshake::client::{self, ClientDataSession, ClientHandshakeError, PendingPqRekey},
    protocol::command::{
        ConnectRequest, ConnectRequestError, FramedReassembler, MuxFrame, MuxFrameError,
        MuxFrameKind, MuxFrameRef, MuxPayloadPool, ServerIdentityChunk, ServerIdentityProof,
        ServerKeyExchange, UdpAssociateRequest, UdpAssociateStatus,
    },
    protocol::data::{
        max_plaintext_len, relay_read_buffer_len, DataRecordCodec, DataRecordError, SealedRecord,
        QUIC_RELAY_DONE_MARKER, RELAY_IDLE_CLOSE_CODE,
    },
    tls::{
        record::{log_record_read, TlsRecordError, TlsRecordReader},
        safari27::{Safari27TlsCamouflage, Safari27TlsError, ServerCertVerifier},
    },
    traffic::{BulkFeedbackCadence, CoverTrafficProfile},
    transport::{
        leg::{
            write_batch_with_read_ahead, H3DataFrameLegReader, H3DataFrameLegWriter, LegReader,
            LegWriter, PartialRecordWatch, SessionLegReader, TcpLegReader, TcpLegWriter,
            TrackedLegReader,
        },
        tcp::{
            connect_tuned_tcp_any, is_fd_exhaustion_error, is_transient_accept_error,
            needs_nat64_synthesis, relay_connection_limit, resolve_tcp_host, tune_tcp_stream,
        },
    },
};

const MAX_SERVER_IDENTITY_PAYLOAD: usize = 16 * 1024;
/// How many BYTES of undecryptable (camouflage) records the client skips before
/// the server's ParallaX key-exchange record. Bound to the shared
/// [`crate::handshake::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES`] so it always
/// covers the server's byte-oriented pre-PQ fallback forward cap — in the same
/// unit. A smaller budget (this was 16 records vs the server's 64, then 64
/// RECORDS vs the server's ~1 MiB BYTE cap, which real origins fill with many
/// sub-16KiB records) caused intermittent ~33-75% handshake failures on high-RTT
/// links where the camouflage origin's response body leaks into this skip window.
const MAX_RESIDUAL_CAMOUFLAGE_BYTES_BEFORE_KEY_EXCHANGE: usize =
    crate::handshake::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES;
/// Hard deadline for the whole post-connect authenticated establishment
/// (camouflage TLS handshake + PQ rekey + identity verify). Sized to cover the
/// full multi-phase client establishment (it is deliberately longer than the
/// server's single-phase HANDSHAKE_TIMEOUT), so a stalling/impersonating upstream
/// cannot pin an establishing task (and its permit/fds) indefinitely.
const CLIENT_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(15);
/// Idle backstop FLOOR for an established client relay/mux session: if neither
/// direction moves real bytes for this long (plus jitter), tear the session down
/// so a silent (e.g. MITM-held) upstream cannot pin a global connection slot and
/// both fds. Use [`client_relay_idle_timeout`] (floor + jitter) at close-timing
/// sites, never the bare floor — see below.
const CLIENT_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// Upward jitter over the idle floor. The client, like the server's fallback
/// idle band, must not originate its idle close at a fixed round ~600.000s: that
/// deterministic instant is a synthetic signature no real browser keep-alive
/// produces, observable by a single long-lived silent probe. Drawing the actual
/// timeout uniformly in `[600s, 660s]` per session (real thread RNG, independent
/// across sessions) removes that fixed-close tell. Mirrors the server's
/// `FALLBACK_IDLE_TIMEOUT_JITTER`.
const CLIENT_RELAY_IDLE_JITTER: Duration = Duration::from_secs(60);

/// Per-session idle backstop drawn uniformly in `[floor, floor + jitter]`, so the
/// client-originated idle close carries no fixed-timing tell.
fn client_relay_idle_timeout() -> Duration {
    use rand::Rng;
    let jitter_ms = rand::thread_rng().gen_range(0..=CLIENT_RELAY_IDLE_JITTER.as_millis() as u64);
    CLIENT_RELAY_IDLE_TIMEOUT + Duration::from_millis(jitter_ms)
}
/// Bound on the local SOCKS5 negotiation. A loopback client that opens the
/// socket then stalls (or trickles bytes one at a time) would otherwise park the
/// connection task forever, holding a connection slot. Upstream establishment
/// starts only after successful validation. An independent flat 10s bound on the loopback
/// SOCKS side (not the GFW-facing server first-record wait, which is jittered).
const SOCKS_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
const MUX_FRAME_CHANNEL_PER_STREAM: usize = 8;
/// Depth of a single stream's download channel: how many decrypted download
/// frames the reader may queue ahead of a stream's own download task before it
/// must wait for that task to drain to the local socket. Bounds per-stream
/// memory while giving the download task enough slack to keep the reader moving
/// on to OTHER streams' frames instead of stalling on one slow local app. A
/// stream whose local app stops reading fills only its own 32-deep channel; the
/// reader keeps servicing every other stream.
const CLIENT_MUX_STREAM_CHANNEL: usize = 32;
/// Grace window applied when a stream's download channel is full. A full channel
/// alone does NOT mean the local app is stalled: a live app that merely drains
/// slower than a bulk burst (the reader can dispatch a whole ~1 MiB open-batch of
/// DATA frames — far more than the channel depth — before the download task next
/// runs) transiently fills it too. So on a full channel the reader waits UP TO
/// this long for a slot to free instead of resetting immediately: if the download
/// task drains within the window the app was merely slow (deliver, no reset); if
/// the window elapses with no drain the stream is genuinely stalled and is reset.
/// The bound guarantees one stalled app can never wedge the shared reader for
/// longer than this, while a live download draining at the link rate is never
/// falsely reset. Sits far above the sub-second a live consumer needs to free one
/// slot even under load, and well below the horizon at which a stalled peer would
/// noticeably starve the other streams sharing the carrier.
const CLIENT_MUX_STALL_RESET_GRACE: Duration = Duration::from_secs(2);
const MUX_FRAME_BATCH_LIMIT: usize = 64;
/// Cap on the ciphertext bytes batched per mux read before opening, bounding
/// scratch memory while leaving enough records for the crypto pool to fan out.
const MUX_OPEN_BATCH_BYTES: usize = 1024 * 1024;
/// How often the mux warm-keeper re-checks the shared tunnel's health.
const MUX_WARM_KEEPER_INTERVAL: Duration = Duration::from_secs(5);
/// The warm-keeper proactively rebuilds a DEAD shared mux tunnel only if a real
/// local connection was served within this window. So an actively-used client
/// always finds a warm tunnel (resilient to a mid-session RST/blackhole), while a
/// genuinely idle client lets the tunnel idle out and does NOT re-handshake on a
/// 24/7 timer — matching a browser that reconnects on use and idles otherwise
/// (keeping the warm pool from becoming an always-on behavioral tell).
const MUX_WARM_KEEPER_ACTIVE_WINDOW: Duration = Duration::from_secs(90);
/// After this many consecutive FAILED proactive rebuilds the keeper goes dormant
/// until fresh local activity, so a persistently blocked/blackholed server is not
/// hammered on a fixed cadence — a clock-locked retry burst to a dead endpoint is
/// itself a behavioral tell / active-probe confirmation. Real browsers back off a
/// dead origin; so does this.
const MUX_WARM_KEEPER_MAX_REBUILD_FAILURES: u32 = 4;
/// Cap on the exponential backoff between failed proactive rebuild attempts.
const MUX_WARM_KEEPER_MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Number of fully-idle mux sessions the pool keeps warm for reuse. Sessions
/// beyond this that have every substream slot free are dropped (closing their
/// carrier) so a post-burst client does not hoard idle TLS/QUIC sessions.
const MUX_POOL_MAX_IDLE_SESSIONS: usize = 2;
/// How many new mux sessions the pool may establish CONCURRENTLY when it has to
/// grow. A browser opens dozens of connections at once; with a small
/// `max_concurrent_streams` the pool needs `ceil(connections / streams)` sessions
/// to serve them, and building those strictly one-at-a-time serializes that many
/// full handshakes (seconds of added latency over a real RTT — the "new tabs are
/// dead slow / never load" symptom). Building several in parallel keeps growth
/// fast; the cap bounds the momentary handshake burst (and thus server load and
/// over-building) while waiters coalesce onto slots freed by sessions that land.
/// Kept modest (8) because each build is a full camouflage-TLS + ML-KEM/ML-DSA
/// handshake and servers are often single-core; 8 captures nearly all the
/// latency win of a larger fan-out at roughly half the peak handshake load.
const MUX_MAX_CONCURRENT_SESSION_BUILDS: usize = 8;
/// How many failed session builds `acquire` sits through before giving up and
/// failing the local connection: its OWN, or successive waves of the pool's while it
/// waits (see [`MuxPoolState::failed_waves_since`]), so that connections waiting
/// together also fail together. A single establishment can fail
/// transiently on a hostile link (packet loss/reorder during the handshake, or a
/// handshake timing out while many builds contend for a slow/lossy uplink) — the
/// exact conditions ParallaX targets. Retrying a couple of times turns such a
/// blip into a slightly slower connection instead of a hard reset, while the cap
/// still fails fast against a genuinely down/blocked server.
const MUX_ACQUIRE_MAX_BUILD_ATTEMPTS: u32 = 3;
/// Dead-carrier watchdog for a TCP mux session (see [`MuxCarrierWatchdog`]). An
/// Open, including one with no initial app bytes, draws a bounded receipt unless
/// Data/Fin/Reset has already answered it. If NOTHING returns
/// from the carrier for `SUSPECT` the session gets no new substreams; after `DEAD` its
/// substreams are reset (apps retry on a fresh session) and the carrier is
/// dropped. Nothing is sent to detect this: no ping, no keepalive.
const MUX_CARRIER_DEAD_AFTER: Duration = Duration::from_secs(25);
/// A client->server mux write that waited at least this long for socket space
/// and then completed proves the server is ACKing, so an upload that keeps the
/// server silent (an HTTP/1.1 POST) is not mistaken for a dead carrier.
const MUX_WRITE_WAIT_PROVES_LIVENESS: Duration = Duration::from_millis(20);
/// How soon the watchdog looks again at a dead verdict it held back because a
/// client->server write was still draining (see [`MuxCarrierHealth`]).
const MUX_CARRIER_DEFERRED_RECHECK: Duration = Duration::from_secs(1);
/// How long slow local applications must have held up a session's reader before new
/// substreams go to another session (see [`MuxCarrierHealth::app_wait`]): on this one
/// they would wait behind those bytes and move at that pace. An application that keeps
/// up with its link does not get near it.
const MUX_APP_HOLD_AFTER: Duration = Duration::from_millis(250);
/// Cap on that hold, and so on how long the session is passed over once it ends. Also
/// how long an acquisition waits for a better session before it settles for this one.
const MUX_APP_HOLD_MAX: Duration = Duration::from_secs(3);
/// Backstop on one batched client->server mux write (at most
/// `MUX_FRAME_BATCH_LIMIT` frames, ~1 MiB, so >=17 KiB/s never trips it): a write
/// that cannot drain for this long means the carrier is dead, and the session is
/// torn down instead of pinning every substream queued behind it.
const CLIENT_MUX_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Payload budget of one client->server mux write batch while the uplink is the
/// bottleneck (mirroring `SERVER_MUX_FAIR_BATCH_BYTES`). Keeps newly active
/// substreams waiting behind at most one small batch on a slow uplink while
/// preserving full 64-frame parallel-seal batches on fast links.
const CLIENT_MUX_FAIR_BATCH_BYTES: usize = 64 * 1024;
/// A client->server mux socket write waiting at least this long means the uplink
/// is the bottleneck; the writer caps batches to [`CLIENT_MUX_FAIR_BATCH_BYTES`]
/// for [`CLIENT_MUX_LINK_BOUND_HOLD`].
const CLIENT_MUX_LINK_BOUND_WAIT: Duration = Duration::from_millis(10);
const CLIENT_MUX_LINK_BOUND_HOLD: Duration = Duration::from_secs(1);
/// Minimum per-association outbound datagram queue depth (`PX1A`) so
/// `MemoryProfile::Constrained` on a single-threaded runtime can burst a handful
/// of datagrams before yielding without spurious drops.
const CLIENT_MUX_UDP_MIN_UPLOAD_CHANNEL: usize = 8;

/// Buffer and batching bounds of the client data path.
///
/// [`ClientRelayLimits::STANDARD`] is the CLI's tuning, value for value the
/// constants above. [`ClientRelayLimits::CONSTRAINED`] bounds per-stream and
/// per-session memory for hosts with a hard memory ceiling (an iOS packet tunnel
/// extension) and keeps all AEAD work on the calling task. Both profiles use the
/// same record codec and framing. The standard profile also allows larger bulk
/// QUIC windows on high-RTT paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClientRelayLimits {
    /// Target size of one local read; never below one record's plaintext.
    pub(crate) read_buffer_target: usize,
    /// Size of one local read on a TCP mux stream whose tail hold joins reads into
    /// full frames ([`CLIENT_TCP_MUX_TAIL_HOLD`]), so a short read still fills a
    /// frame. `None` reads `read_buffer_target`.
    pub(crate) held_read_buffer: Option<usize>,
    /// Depth of one stream's download channel, in frames.
    pub(crate) stream_channel: usize,
    /// Depth of one byte stream's own upload channel, in frames.
    pub(crate) frame_channel_per_stream: usize,
    /// Frames the mux writer drains behind the first one into a single batch.
    pub(crate) frame_batch_limit: usize,
    /// Ciphertext bytes a reader gathers into one open batch.
    pub(crate) open_batch_bytes: usize,
    /// Full records a TCP session's receive window holds, for a profile that
    /// opens records where they were received. `None` copies records out of the
    /// buffered reader, which is what the crypto pool needs.
    pub(crate) window_records: Option<usize>,
    /// Recycled payload buffers a session keeps.
    pub(crate) payload_pool_buffers: usize,
    /// Whether a payload buffer is allocated full-sized before its first byte.
    /// Off, a stream with nothing to send holds no payload buffer of its own.
    pub(crate) eager_payloads: bool,
    /// Fully idle sessions the pool keeps for reuse.
    pub(crate) max_idle_sessions: usize,
    /// Whether bulk AEAD work may fan out to the process-wide crypto pool.
    pub(crate) parallel_aead: bool,
}

impl ClientRelayLimits {
    pub(crate) const STANDARD: Self = Self {
        read_buffer_target: crate::protocol::data::RELAY_READ_BUFFER_TARGET,
        held_read_buffer: None,
        stream_channel: CLIENT_MUX_STREAM_CHANNEL,
        frame_channel_per_stream: MUX_FRAME_CHANNEL_PER_STREAM,
        frame_batch_limit: MUX_FRAME_BATCH_LIMIT,
        open_batch_bytes: MUX_OPEN_BATCH_BYTES,
        window_records: None,
        payload_pool_buffers: crate::protocol::command::MUX_PAYLOAD_POOL_DEFAULT_MAX,
        eager_payloads: true,
        max_idle_sessions: MUX_POOL_MAX_IDLE_SESSIONS,
        parallel_aead: true,
    };

    pub(crate) const CONSTRAINED: Self = Self {
        read_buffer_target: 16 * 1024,
        held_read_buffer: Some(4 * 1024),
        stream_channel: 4,
        frame_channel_per_stream: 2,
        frame_batch_limit: 3,
        open_batch_bytes: 64 * 1024,
        window_records: Some(4),
        payload_pool_buffers: 8,
        eager_payloads: false,
        max_idle_sessions: 1,
        parallel_aead: false,
    };

    /// One local read buffer of a TCP mux stream whose frames carry at most
    /// `max_payload_chunk_len` bytes.
    pub(crate) fn read_buffer_len(&self, max_payload_chunk_len: usize) -> usize {
        match self.held_read_buffer {
            Some(held) => held.min(max_payload_chunk_len),
            None => self.unheld_read_buffer_len(max_payload_chunk_len),
        }
    }

    /// One local read buffer where every read is sealed as it comes, for records
    /// of at most `max_payload_chunk_len` plaintext bytes (aligned to an exact
    /// multiple of `max_payload_chunk_len` so full-buffer bulk reads never emit
    /// periodic runt remainder records).
    fn unheld_read_buffer_len(&self, max_payload_chunk_len: usize) -> usize {
        self.read_buffer_target
            .checked_div(max_payload_chunk_len)
            .map_or(0, |records| records.max(1) * max_payload_chunk_len)
    }

    /// Cipher-aware parallel seal predicate gated on this profile allowing fan-out.
    fn parallel_seal(
        &self,
        codec: &DataRecordCodec,
        record_count: usize,
        total_bytes: usize,
    ) -> bool {
        self.parallel_aead && codec.should_parallelize_seal(record_count, total_bytes)
    }

    /// Cipher-aware parallel open predicate gated on this profile allowing fan-out.
    fn parallel_open(
        &self,
        codec: &DataRecordCodec,
        record_count: usize,
        total_bytes: usize,
    ) -> bool {
        self.parallel_aead && codec.should_parallelize_open(record_count, total_bytes)
    }
}

static NEXT_CLIENT_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum ClientRuntimeError {
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error("client mode requires [client] config")]
    MissingClient,
    #[error("parallax client requires mode = \"client\"")]
    WrongMode,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("SOCKS error: {0}")]
    Socks(#[from] SocksError),
    #[error("connect request error: {0}")]
    ConnectRequest(#[from] ConnectRequestError),
    #[error("Safari 27 TLS camouflage error: {0}")]
    Safari27Tls(#[from] Safari27TlsError),
    #[error("ClientHello auth error: {0}")]
    Auth(#[from] AuthError),
    #[error("client handshake error: {0}")]
    Handshake(#[from] ClientHandshakeError),
    #[error("server identity chunk sequence is invalid")]
    InvalidServerIdentityChunks,
    #[error("server identity proof is too large")]
    ServerIdentityTooLarge,
    #[error("TLS record error: {0}")]
    TlsRecord(#[from] TlsRecordError),
    #[error("mux frame error: {0}")]
    MuxFrame(#[from] MuxFrameError),
    #[error("blocking crypto task failed: {0}")]
    BlockingTask(#[from] tokio::task::JoinError),
}

/// Install the CLI client's process-wide buffer settings before dialing.
pub(crate) fn configure_cli_socket_buffers(config: &Config) {
    crate::transport::tcp::configure_socket_buffers(
        config.transport.tcp_send_buffer_bytes,
        config.transport.tcp_recv_buffer_bytes,
    );
    if config.udp.enabled {
        crate::transport::udp::quic::endpoint::configure_udp_socket_buffers(
            config.udp.send_buffer_bytes,
            config.udp.recv_buffer_bytes,
        );
    }
}

pub async fn run(config: Config) -> Result<(), ClientRuntimeError> {
    if config.mode != Mode::Client {
        return Err(ClientRuntimeError::WrongMode);
    }
    let client = config
        .client
        .clone()
        .ok_or(ClientRuntimeError::MissingClient)?;
    config.validate()?;
    client.data_aead.validate_transport(config.udp.enabled)?;
    let psk = config.effective_psk()?;
    // Client UDP-negotiation parameters, read at the data-session seam to decide
    // whether to open a PX1G UdpRequest and how long to probe. Threaded as a
    // cheap-to-clone Arc, mirroring how `traffic` flows into the pools.
    let udp = Arc::new(config.udp.clone());
    if udp.enabled {
        tracing::info!(
            probe_timeout_ms = udp.probe_timeout_ms,
            "UDP fast plane ENABLED (experimental): QUIC reliable-stream carrier for \
             the single-Connect relay; requires matched binaries on both ends"
        );
        let reserved = udp.reserved_knobs_in_use();
        if !reserved.is_empty() {
            tracing::warn!(
                reserved = ?reserved,
                "udp config sets RESERVED knobs that this version does not yet honor (no-op)"
            );
        }
    }

    configure_cli_socket_buffers(&config);

    let traffic = config.traffic;
    drop(config);
    crate::process_hardening::protect_secret_bytes("runtime.crypto.psk", psk.as_slice());
    let psk = Arc::new(psk);
    let server_public = decode_key32("client.server_public_key", &client.server_public_key)?;
    let server_identity_public = Arc::<[u8]>::from(
        decode_base64_bytes(
            "client.server_identity_public_key",
            &client.server_identity_public_key,
        )?
        .into_boxed_slice(),
    );
    let listener = TcpListener::bind(client.listen).await?;
    let server_addr = ServerAddrResolver::new(&client.server_addr).await?;
    let client = Arc::new(client);
    // Runtime-shared UDP fast-plane state. Created once and threaded
    // alongside `udp` so a black-holed UDP path is probed at most once per
    // `UDP_BLACKHOLE_TTL` instead of on every connection.
    let udp_reachability = Arc::new(UdpReachability::new(UDP_BLACKHOLE_TTL));
    let mux_sessions = if traffic.max_concurrent_streams > 1 {
        let mux_sessions = ClientMuxPool::new(
            Arc::clone(&client),
            server_addr.clone(),
            traffic,
            Arc::clone(&udp),
            Arc::clone(&udp_reachability),
            Arc::clone(&psk),
            server_public,
            Arc::clone(&server_identity_public),
        );
        mux_sessions.start_keeper();
        Some(mux_sessions)
    } else {
        None
    };
    let connection_limit = relay_connection_limit(udp.enabled)?;
    let connection_slots = Arc::new(Semaphore::new(connection_limit));
    tracing::info!(
        connection_limit,
        "ParallaX client SOCKS5 listening on {}",
        listener.local_addr()?
    );

    loop {
        let (local, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) if is_fd_exhaustion_error(&err) => {
                tracing::error!(
                    error = %err,
                    "accept() ran out of file descriptors; backing off 100ms"
                );
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(err) if is_transient_accept_error(&err) => {
                tracing::debug!(
                    error = %err,
                    "transient accept() error; dropping connection and continuing"
                );
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        let connection_permit = match Arc::clone(&connection_slots).try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => {
                tracing::warn!(
                    %peer,
                    connection_limit,
                    "client connection limit reached; closing accepted socket"
                );
                drop(local);
                continue;
            }
            Err(TryAcquireError::Closed) => {
                return Err(io::Error::other("client connection limiter was closed").into());
            }
        };
        let cid = NEXT_CLIENT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        let client = Arc::clone(&client);
        let psk = Arc::clone(&psk);
        let server_identity_public = Arc::clone(&server_identity_public);
        let udp = Arc::clone(&udp);
        let reachability = Arc::clone(&udp_reachability);
        let server_addr = server_addr.clone();
        let mux_sessions = mux_sessions.clone();
        tokio::spawn(async move {
            let _connection_permit = connection_permit;
            if let Some(mux_sessions) = mux_sessions {
                if let Err(err) =
                    handle_local_mux_connection_with_cid(local, mux_sessions, cid).await
                {
                    tracing::debug!(cid, %peer, error = %err, "client mux connection closed");
                }
                return;
            }
            let context = ClientConnectionContext {
                config: client.as_ref(),
                server_addr,
                traffic,
                udp: udp.as_ref(),
                reachability,
                psk: psk.as_ref().as_slice(),
                server_public: &server_public,
                server_identity_public,
            };
            if let Err(err) = handle_local_connection_with_cid(local, context, cid).await {
                tracing::debug!(cid, %peer, error = %err, "client connection closed");
            }
        });
    }
}

/// Relays a local connection with the key returned by [`Config::effective_psk`].
pub async fn handle_local_connection(
    local: TcpStream,
    config: &ClientConfig,
    traffic: TrafficConfig,
    udp: &UdpConfig,
    psk: &[u8],
    server_public: &[u8; 32],
    server_identity_public: &[u8],
) -> Result<(), ClientRuntimeError> {
    let cid = NEXT_CLIENT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
    let server_addr = ServerAddrResolver::new(&config.server_addr).await?;
    let server_identity_public =
        Arc::<[u8]>::from(server_identity_public.to_vec().into_boxed_slice());
    let context = ClientConnectionContext {
        config,
        server_addr,
        traffic,
        udp,
        reachability: Arc::new(UdpReachability::new(UDP_BLACKHOLE_TTL)),
        psk,
        server_public,
        server_identity_public,
    };
    handle_local_connection_with_cid(local, context, cid).await
}

/// Time the UDP fast-plane circuit breaker suppresses negotiation after a probe
/// reports the path unusable. On a network that black-holes UDP (the common
/// censored case the fast plane targets), re-probing every connection would add
/// `probe_timeout_ms` of dead latency to each one — a regression below the
/// TCP-only floor on exactly the networks this feature exists for. After a
/// blocked probe the breaker skips negotiation for this window, then allows one
/// half-open retry.
const UDP_BLACKHOLE_TTL: Duration = Duration::from_secs(30);

/// UDP fast-plane state shared by connections in a single client runtime.
/// The circuit breaker removes the probe from the critical path once UDP is
/// known-unusable: while tripped, the client skips PX1G negotiation entirely, so
/// the session is byte-identical to a TCP-only one (the server only ever reacts
/// to PX1G being present, so suppressing it cannot desync). After
/// [`UDP_BLACKHOLE_TTL`] it permits one recovery attempt.
pub(crate) struct UdpReachability {
    ttl: Duration,
    state: std::sync::Mutex<UdpPathState>,
    quic_ticket: std::sync::Mutex<Option<crate::tls::quic::ClientTicket>>,
}

#[derive(Clone, Copy)]
enum UdpPathState {
    Reachable,
    Blocked(std::time::Instant),
    Probing(std::time::Instant),
}

impl UdpPathState {
    fn recovery_due(self, now: std::time::Instant, ttl: Duration) -> bool {
        match self {
            Self::Reachable => false,
            Self::Blocked(since) | Self::Probing(since) => {
                now.saturating_duration_since(since) >= ttl
            }
        }
    }

    fn matches_attempt(self, attempt: UdpProbeAttempt) -> bool {
        match (self, attempt) {
            (Self::Reachable, UdpProbeAttempt::Ordinary) => true,
            (Self::Probing(since), UdpProbeAttempt::HalfOpen(claim)) => since == claim,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpProbeAttempt {
    Ordinary,
    HalfOpen(std::time::Instant),
}

impl UdpReachability {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: std::sync::Mutex::new(UdpPathState::Reachable),
            quic_ticket: std::sync::Mutex::new(None),
        }
    }

    fn take_quic_ticket(&self, now_ms: u64) -> Option<crate::tls::quic::ClientTicket> {
        self.quic_ticket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .filter(|ticket| now_ms >= ticket.received_at_ms && !ticket.is_expired(now_ms))
    }

    fn store_quic_ticket(&self, ticket: crate::tls::quic::ClientTicket) {
        *self
            .quic_ticket
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ticket);
    }

    /// Allow unrestricted probes on a healthy path and one recovery probe per
    /// cooldown during an outage. An abandoned trial expires after the same TTL.
    fn claim_attempt_at(
        &self,
        now: std::time::Instant,
        recovery_only: bool,
    ) -> Option<UdpProbeAttempt> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match *guard {
            UdpPathState::Reachable => (!recovery_only).then_some(UdpProbeAttempt::Ordinary),
            state if state.recovery_due(now, self.ttl) => {
                *guard = UdpPathState::Probing(now);
                Some(UdpProbeAttempt::HalfOpen(now))
            }
            _ => None,
        }
    }

    fn is_current_attempt(&self, attempt: UdpProbeAttempt) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .matches_attempt(attempt)
    }

    fn recovery_due(&self) -> bool {
        self.recovery_due_at(std::time::Instant::now())
    }

    fn recovery_due_at(&self, now: std::time::Instant) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recovery_due(now, self.ttl)
    }

    fn finish_probe(&self, attempt: UdpProbeAttempt, usable: bool) -> bool {
        self.finish_probe_at(attempt, usable, std::time::Instant::now())
    }

    fn finish_probe_at(
        &self,
        attempt: UdpProbeAttempt,
        usable: bool,
        now: std::time::Instant,
    ) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !guard.matches_attempt(attempt) {
            return false;
        }
        *guard = if usable {
            UdpPathState::Reachable
        } else {
            UdpPathState::Blocked(now)
        };
        true
    }

    fn record_established_stall(&self) {
        self.record_established_stall_at(std::time::Instant::now());
    }

    fn record_established_stall_at(&self, now: std::time::Instant) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !matches!(*guard, UdpPathState::Blocked(_)) {
            *guard = UdpPathState::Blocked(now);
        }
    }

    fn allows_quic_reuse(&self) -> bool {
        self.is_current_attempt(UdpProbeAttempt::Ordinary)
    }

    fn on_current_path<T>(
        &self,
        path: Option<(&MuxPoolSignals, u64)>,
        update: impl FnOnce(&Self) -> T,
    ) -> Option<T> {
        if let Some((signals, birth)) = path {
            let epoch = signals.epoch.borrow();
            return (*epoch == birth).then(|| update(self));
        }
        Some(update(self))
    }

    fn reset(&self) {
        *self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = UdpPathState::Reachable;
    }
}

struct ClientConnectionContext<'a> {
    config: &'a ClientConfig,
    server_addr: ServerAddrResolver,
    traffic: TrafficConfig,
    udp: &'a UdpConfig,
    reachability: Arc<UdpReachability>,
    psk: &'a [u8],
    server_public: &'a [u8; 32],
    server_identity_public: Arc<[u8]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MuxBuildMode {
    Auto,
    TcpOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MuxWarmAction {
    Ready,
    Refill,
    RecoverQuic,
    PromoteQuic,
}

/// Live sessions in the mux pool plus the single-flight build coordinator.
///
/// Historically this was a single shared session, which turned
/// `max_concurrent_streams` (a PER-SESSION substream cap) into a GLOBAL cap on
/// simultaneous proxied connections: once that many keep-alive connections held
/// every slot, each new local connection blocked forever on the slot semaphore
/// (the "new tab never loads with max_concurrent_streams > 1" bug). The pool now
/// keeps as many sessions as demand needs — a new one is opened when every
/// existing session's substream slots are taken — so concurrency is bounded only
/// by the fd-based connection limit, exactly like the `max_concurrent_streams=1`
/// per-connection path.
///
/// Session establishment runs OFF-LOCK (never holding the pool mutex across the
/// up-to-15s handshake). Up to [`MUX_MAX_CONCURRENT_SESSION_BUILDS`] builds may be
/// in flight at once so the pool grows in PARALLEL under a burst instead of
/// serializing one handshake after another (the multi-second "new tab never
/// loads" latency). When existing sessions are full, a request starts another
/// build only if the expected slots from those builds cannot cover all waiters.
#[derive(Default)]
struct MuxPoolState {
    /// Established sessions. Dead sessions are pruned on access; fully-idle
    /// sessions beyond [`MUX_POOL_MAX_IDLE_SESSIONS`] are dropped to bound the
    /// idle footprint.
    sessions: Vec<ClientMuxHandle>,
    /// Number of session builds currently in flight (bounded by
    /// [`MUX_MAX_CONCURRENT_SESSION_BUILDS`]).
    builds_in_flight: usize,
    /// Slots in builds in flight that are not reserved for a build's caller.
    unreserved_build_slots: usize,
    /// The subset of projected slots guaranteed usable by PX1A datagrams.
    unreserved_tcp_build_slots: usize,
    /// Failed waves of builds since the last success. Builds under way together
    /// fail as one wave: one incident lengthens the cooldown once, however many
    /// builds it takes down.
    consecutive_failures: u32,
    /// All failed waves so far. A build notes the count it started at, so a failure
    /// that comes in late is known to belong to a wave already counted.
    failed_waves: u64,
    retry_at: Option<Instant>,
    /// Network epoch whose build failures set `retry_at`; a cooldown earned on
    /// a network the host has since left does not delay the first build on the
    /// new one.
    retry_epoch: u64,
}

impl MuxPoolState {
    fn insert_session(&mut self, handle: ClientMuxHandle) {
        // Put verified QUIC ahead of TCP both for byte-stream selection and
        // for retaining the preferred carrier within the idle budget.
        if matches!(handle.carrier, MuxCarrier::Quic { .. }) {
            let first_tcp = self
                .sessions
                .partition_point(|existing| matches!(existing.carrier, MuxCarrier::Quic { .. }));
            self.sessions.insert(first_tcp, handle);
        } else {
            self.sessions.push(handle);
        }
    }

    fn record_build_result(&mut self, succeeded: bool) {
        if succeeded {
            self.consecutive_failures = 0;
            self.retry_at = None;
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            self.failed_waves += 1;
            let base_ms = 250u64 << self.consecutive_failures.saturating_sub(1).min(5);
            let wait_ms = rand::thread_rng().gen_range(base_ms * 3 / 4..=base_ms * 5 / 4);
            self.retry_at = Some(Instant::now() + Duration::from_millis(wait_ms));
        }
    }

    /// Failed waves since `start` (the count when an acquisition began to wait), or
    /// since the last success or change of network if that came later.
    fn failed_waves_since(&self, start: u64, epoch: u64) -> u32 {
        if self.retry_epoch != epoch {
            return 0;
        }
        (self.failed_waves - start).min(u64::from(self.consecutive_failures)) as u32
    }

    /// Counts a build in and returns the wave it belongs to, for `finish_build`.
    fn start_build(&mut self, mode: MuxBuildMode, unreserved_slots: usize) -> u64 {
        self.builds_in_flight += 1;
        self.unreserved_build_slots += unreserved_slots;
        if mode == MuxBuildMode::TcpOnly {
            self.unreserved_tcp_build_slots += unreserved_slots;
        }
        self.failed_waves
    }

    fn finish_build(
        &mut self,
        mode: MuxBuildMode,
        unreserved_slots: usize,
        wave: u64,
        birth: u64,
        epoch: u64,
        succeeded: bool,
    ) {
        self.builds_in_flight -= 1;
        self.unreserved_build_slots -= unreserved_slots;
        if mode == MuxBuildMode::TcpOnly {
            self.unreserved_tcp_build_slots -= unreserved_slots;
        }
        // A build canceled by a path change still returns its capacity, but
        // only results from this network can set its retry cooldown.
        if birth == epoch {
            if self.retry_epoch != birth {
                self.consecutive_failures = 0;
            }
            self.retry_epoch = birth;
            if succeeded || wave == self.failed_waves {
                self.record_build_result(succeeded);
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct ClientMuxPool {
    inner: Arc<Mutex<MuxPoolState>>,
    /// Monotonic ms + 1 of the last request eligible to warm a carrier, or zero
    /// before the first. With QUIC enabled, only byte-stream requests activate
    /// warming. The keeper refills only within the recent activity window.
    last_activity: Arc<AtomicU64>,
    config: Arc<ClientConfig>,
    server_addr: ServerAddrResolver,
    traffic: TrafficConfig,
    udp: Arc<UdpConfig>,
    reachability: Arc<UdpReachability>,
    psk: Arc<Zeroizing<Vec<u8>>>,
    server_public: [u8; 32],
    server_identity_public: Arc<[u8]>,
    limits: ClientRelayLimits,
    cert_verifier: Option<Arc<dyn ServerCertVerifier>>,
    signals: Arc<MuxPoolSignals>,
}

/// Network epoch value that marks a pool as shut down for good.
const MUX_POOL_SHUT_DOWN: u64 = u64::MAX;

/// Lifecycle signals shared by a pool, its sessions, its builds and its keeper.
struct MuxPoolSignals {
    /// The host's network epoch. A session belongs to the epoch it was built in;
    /// bumping the epoch (a network path change) retires every older session, and
    /// [`MUX_POOL_SHUT_DOWN`] retires everything and stops the pool.
    epoch: watch::Sender<u64>,
    /// Acquisitions that still need a session slot, excluding build owners.
    waiting_for_slot: AtomicUsize,
    /// Acquisitions that need a TCP slot in a pool configured for QUIC.
    waiting_for_tcp_slot: AtomicUsize,
    /// Wakes acquisitions after a build, slot release, or network change.
    pool_changed: Notify,
    /// Wakes a parked keeper after byte activity or a slot release.
    keeper_wake: Notify,
}

struct MuxBuildPath<'a> {
    signals: &'a MuxPoolSignals,
    birth: u64,
    recovery_claim: Option<UdpProbeAttempt>,
    verified_probe: Option<UdpProbeAttempt>,
}

impl MuxPoolSignals {
    fn new() -> Self {
        Self {
            epoch: watch::channel(0).0,
            waiting_for_slot: AtomicUsize::new(0),
            waiting_for_tcp_slot: AtomicUsize::new(0),
            pool_changed: Notify::new(),
            keeper_wake: Notify::new(),
        }
    }

    fn current_epoch(&self) -> u64 {
        *self.epoch.borrow()
    }

    fn is_shut_down(&self) -> bool {
        self.current_epoch() == MUX_POOL_SHUT_DOWN
    }
}

struct WaitingMuxAcquire<'a>(&'a AtomicUsize);

impl<'a> WaitingMuxAcquire<'a> {
    fn new(waiters: &'a AtomicUsize) -> Self {
        waiters.fetch_add(1, Ordering::Relaxed);
        Self(waiters)
    }
}

impl Drop for WaitingMuxAcquire<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One stream's slot on its session. It is free once the stream's last frame is sure to
/// leave ahead of any later Open: when the upload queue has handed that frame out (see
/// [`ClientMuxStreamRx`]), or when a Reset that overtakes the queue is ordered.
struct MuxStreamPermit {
    slot: std::sync::Mutex<Option<OwnedSemaphorePermit>>,
    signals: Arc<MuxPoolSignals>,
}

impl MuxStreamPermit {
    fn new(slot: OwnedSemaphorePermit, signals: &Arc<MuxPoolSignals>) -> Self {
        Self {
            slot: std::sync::Mutex::new(Some(slot)),
            signals: Arc::clone(signals),
        }
    }

    /// Frees the slot now, whoever else still shares it.
    fn release(&self) {
        let slot = self.slot.lock().expect("slot lock").take();
        if slot.is_some() {
            drop(slot);
            self.signals.pool_changed.notify_waiters();
            self.signals.keeper_wake.notify_one();
        }
    }
}

impl Drop for MuxStreamPermit {
    fn drop(&mut self) {
        self.release();
    }
}

/// Resolves once `epoch` no longer holds `birth`: the owner's network epoch
/// ended (path change) or the pool shut down.
async fn epoch_left(epoch: &mut watch::Receiver<u64>, birth: u64) {
    loop {
        if *epoch.borrow_and_update() != birth {
            return;
        }
        if epoch.changed().await.is_err() {
            // The pool is gone; its owner ends through its channels instead.
            std::future::pending::<()>().await;
        }
    }
}

/// Resolves once the pool behind `epoch` is shut down (or gone).
async fn epoch_reaches_shut_down(epoch: &mut watch::Receiver<u64>) {
    loop {
        if *epoch.borrow_and_update() == MUX_POOL_SHUT_DOWN {
            return;
        }
        if epoch.changed().await.is_err() {
            return;
        }
    }
}

fn shut_down_error() -> ClientRuntimeError {
    ClientRuntimeError::Io(io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "ParallaX client is shut down",
    ))
}

fn mux_activity_is_recent(last_activity: u64, now: u64) -> bool {
    last_activity != 0
        && now.saturating_sub(last_activity - 1) <= MUX_WARM_KEEPER_ACTIVE_WINDOW.as_millis() as u64
}

#[cfg(kani)]
mod activation_proofs {
    use super::*;

    #[kani::proof]
    fn never_used_mux_cannot_warm() {
        let now: u64 = kani::any();
        assert!(!mux_activity_is_recent(0, now));
    }

    #[kani::proof]
    fn encoded_activity_matches_elapsed_window() {
        let activated_at: u64 = kani::any();
        let now: u64 = kani::any();
        kani::assume(activated_at < u64::MAX);
        kani::assume(now >= activated_at);
        assert_eq!(
            mux_activity_is_recent(activated_at + 1, now),
            now - activated_at <= MUX_WARM_KEEPER_ACTIVE_WINDOW.as_millis() as u64
        );
    }
}

#[derive(Clone)]
struct ClientMuxHandle {
    next_stream_id: Arc<AtomicU32>,
    stream_slots: Arc<Semaphore>,
    chunk_size: usize,
    carrier: MuxCarrier,
    health: Arc<MuxCarrierHealth>,
    /// Network epoch this session was built in (see [`MuxPoolSignals`]).
    epoch: u64,
    /// A datagram build skipped QUIC on purpose. The first byte demand can
    /// warm QUIC alongside it even without an outage in the circuit breaker.
    quic_deferred: bool,
}

/// Liveness of a TCP mux session's carrier, shared by its reader, writer, and
/// pool handle. `is_reusable` only proves the session's TASKS are alive; a
/// carrier blackholed by the path (GFW, NAT loss, sleep/roam) leaves both tasks
/// parked forever, and the pool used to keep handing such a session new
/// substreams that silently never answered.
struct MuxCarrierHealth {
    /// Business traffic in either direction keeps the session's idle backstop
    /// alive, independently of the carrier watchdog's proof-of-life clock.
    relay_activity: ClientRelayActivity,
    /// `relay_now_millis()` of the last proof the carrier still moves bytes: a
    /// record from the server, or a write that waited for socket space and then
    /// drained (the server is ACKing).
    last_alive_ms: AtomicU64,
    /// Set by the watchdog while an Open has gone unanswered with no proof of
    /// life; the pool places no new substreams here until it clears.
    suspect: AtomicBool,
    /// Set while the writer is inside a client->server write. An Open queued
    /// behind that write (a slow uplink draining earlier upload frames) has not
    /// reached the server yet, so its silence is no evidence the carrier died:
    /// the watchdog holds a dead verdict until the write finishes — whose own
    /// wait then proves life — and a write that never drains is the writer's
    /// stall bound to catch.
    write_in_flight: AtomicBool,
    /// A `relay_now_millis()` that runs ahead of the clock while the reader waits for
    /// slow local applications (see [`Self::app_wait`]). Apart from `suspect`, which
    /// every record clears: this carrier is alive.
    app_hold_ms: AtomicU64,
    /// Since when such a wait is under way; `u64::MAX` without one.
    app_wait_since_ms: AtomicU64,
    /// Whether byte-triggered reverse empty-plaintext H2-like bulk feedback is
    /// active on this TCP mux carrier.
    bulk_feedback_enabled: bool,
    /// Lock-free pending flag set by `client_mux_reader_loop` when received
    /// authenticated `Data` payload bytes cross a jittered threshold; cleared
    /// by `client_mux_writer_loop` on any real write or after emitting one
    /// empty-plaintext reverse record (zero queue pressure, zero deadlock).
    bulk_feedback_pending: AtomicBool,
    bulk_feedback_wake: Notify,
}

impl MuxCarrierHealth {
    fn new() -> Self {
        Self::with_bulk_feedback(false)
    }

    fn with_bulk_feedback(bulk_feedback_enabled: bool) -> Self {
        Self {
            relay_activity: Arc::new(AtomicU64::new(relay_now_millis())),
            last_alive_ms: AtomicU64::new(relay_now_millis()),
            suspect: AtomicBool::new(false),
            write_in_flight: AtomicBool::new(false),
            app_hold_ms: AtomicU64::new(0),
            app_wait_since_ms: AtomicU64::new(u64::MAX),
            bulk_feedback_enabled,
            bulk_feedback_pending: AtomicBool::new(false),
            bulk_feedback_wake: Notify::new(),
        }
    }

    fn request_bulk_feedback(&self) {
        if self.bulk_feedback_enabled && !self.bulk_feedback_pending.swap(true, Ordering::AcqRel) {
            self.bulk_feedback_wake.notify_one();
        }
    }

    fn take_bulk_feedback(&self) -> bool {
        self.bulk_feedback_enabled && self.bulk_feedback_pending.swap(false, Ordering::AcqRel)
    }

    fn clear_bulk_feedback(&self) {
        if self.bulk_feedback_enabled {
            self.bulk_feedback_pending.store(false, Ordering::Release);
        }
    }

    fn mark_alive(&self) {
        self.last_alive_ms
            .store(relay_now_millis(), Ordering::Relaxed);
        self.suspect.store(false, Ordering::Relaxed);
    }

    fn mark_suspect(&self) {
        self.suspect.store(true, Ordering::Relaxed);
    }

    fn is_suspect(&self) -> bool {
        self.suspect.load(Ordering::Relaxed)
    }

    /// Runs `wait`, in which the reader waits for a local application to take its
    /// bytes, and with it every other substream on this carrier.
    ///
    /// The hold grows by the time spent waiting and shrinks by the time spent
    /// otherwise. An application slower than its link keeps the reader waiting nearly
    /// all the time; one that takes a moment to drain a burst does not.
    async fn app_wait<T>(&self, wait: impl std::future::Future<Output = T>) -> T {
        self.app_wait_since_ms
            .store(relay_now_millis(), Ordering::Relaxed);
        let result = wait.await;
        let now = relay_now_millis();
        let hold = self.app_hold(now).min(MUX_APP_HOLD_MAX.as_millis() as u64);
        self.app_wait_since_ms.store(u64::MAX, Ordering::Relaxed);
        self.app_hold_ms.store(now + hold, Ordering::Relaxed);
        result
    }

    /// How far the hold is ahead of `now`, with the wait under way counted in.
    fn app_hold(&self, now: u64) -> u64 {
        let since = self.app_wait_since_ms.load(Ordering::Relaxed).min(now);
        let hold = self.app_hold_ms.load(Ordering::Relaxed);
        hold.saturating_sub(since) + (now - since)
    }

    fn is_held_up(&self) -> bool {
        self.app_hold(relay_now_millis()) >= MUX_APP_HOLD_AFTER.as_millis() as u64
    }
}

/// The dead-carrier watchdog's thresholds (production:
/// [`MUX_CARRIER_SUSPECT_AFTER`] / [`MUX_CARRIER_DEAD_AFTER`]; injected by tests).
/// The silence clock runs from the later of the oldest unanswered Open and the
/// last proof of life, so a busy carrier (records still flowing for other
/// substreams) is never suspected, however slow one target is.
#[derive(Clone, Copy)]
struct MuxCarrierWatchdog {
    suspect_after: Duration,
    dead_after: Duration,
}

const MUX_CARRIER_WATCHDOG: MuxCarrierWatchdog = MuxCarrierWatchdog {
    suspect_after: MUX_CARRIER_SUSPECT_AFTER,
    dead_after: MUX_CARRIER_DEAD_AFTER,
};

enum CarrierVerdict {
    Alive,
    Suspect,
    Dead,
}

impl MuxCarrierWatchdog {
    /// How long the carrier has been silent while an Open waits for an answer,
    /// or `None` when no Open is waiting.
    fn silence(&self, unanswered: &HashMap<u32, u64>, health: &MuxCarrierHealth) -> Option<u64> {
        let oldest = *unanswered.values().min()?;
        let since = oldest.max(health.last_alive_ms.load(Ordering::Relaxed));
        Some(relay_now_millis().saturating_sub(since))
    }

    fn verdict(
        &self,
        unanswered: &HashMap<u32, u64>,
        partial_since: Option<u64>,
        health: &MuxCarrierHealth,
    ) -> CarrierVerdict {
        // The write flag first (Acquire): a write that just finished recorded its
        // proof of life before clearing the flag, so the silence read next is
        // current whenever the flag reads clear.
        let writing = health.write_in_flight.load(Ordering::Acquire);
        // An unfinished incoming record has its own silence clock independent of
        // C2S `last_alive_ms` and `write_in_flight`, so concurrent uploads cannot
        // mask a half-delivered record stalled on a silently dead carrier.
        let partial_silent = partial_since.map(|since| relay_now_millis().saturating_sub(since));
        let open_silent = self.silence(unanswered, health);
        let dead_ms = self.dead_after.as_millis() as u64;
        let suspect_ms = self.suspect_after.as_millis() as u64;
        if partial_silent.is_some_and(|silent| silent >= dead_ms)
            || open_silent.is_some_and(|silent| silent >= dead_ms && !writing)
        {
            CarrierVerdict::Dead
        } else if partial_silent.is_some_and(|silent| silent >= suspect_ms)
            || open_silent.is_some_and(|silent| silent >= suspect_ms)
        {
            CarrierVerdict::Suspect
        } else {
            CarrierVerdict::Alive
        }
    }

    /// Delay until the next verdict is due, or `None` when neither an Open nor
    /// an unfinished incoming record is waiting.
    fn next_check(
        &self,
        unanswered: &HashMap<u32, u64>,
        partial_since: Option<u64>,
        health: &MuxCarrierHealth,
    ) -> Option<Duration> {
        let threshold = if health.is_suspect() {
            self.dead_after
        } else {
            self.suspect_after
        };
        let threshold_ms = threshold.as_millis() as u64;
        let open_due = self.silence(unanswered, health).map(|silent| {
            let due = threshold_ms.saturating_sub(silent);
            if due == 0 && health.is_suspect() {
                // Past the dead threshold yet still alive here: the verdict was held
                // back by a draining write, so look again shortly instead of spinning.
                MUX_CARRIER_DEFERRED_RECHECK
            } else {
                Duration::from_millis(due)
            }
        });
        let partial_due = partial_since.map(|since| {
            let silent = relay_now_millis().saturating_sub(since);
            Duration::from_millis(threshold_ms.saturating_sub(silent))
        });
        match (open_due, partial_due) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(d), None) | (None, Some(d)) => Some(d),
            (None, None) => None,
        }
    }
}

/// The transport a mux session multiplexes substreams over. `Tcp` is the existing
/// path: every substream's [`MuxFrame`]s are serialized onto one TLS-record stream
/// and dispatched by `stream_id` via the reader/writer loops. `Quic` is the
/// mux-over-QUIC fast plane: each substream gets its OWN QUIC bidi (native
/// multiplexing, no head-of-line blocking), so there are no per-session frame
/// channels — each local connection opens a bidi on the shared `Connection` and
/// derives its own per-substream codec from `session_keys` (see
/// [`crate::transport::udp::quic::mux`]).
/// Ordered per-session upload control messages sent to [`ClientMuxScheduler`].
enum ClientUplinkControl {
    /// Announces a newly opened substream together with its dedicated bounded
    /// upload queue. The scheduler keeps `data_rx` paired with `frame` until
    /// `Open` is popped into a batch, so `Data`/`Fin` can never overtake `Open`.
    Open {
        frame: MuxFrame,
        data_rx: ClientMuxStreamRx,
    },
    /// Discards any queued upload frames for `stream_id` (returning buffers to
    /// `payload_pool`) and queues a `Reset` — or elides `Reset` completely when
    /// the stream's `Open` was never emitted on the wire.
    PurgeAndReset(u32),
}

enum PendingUplinkControl {
    Open {
        frame: MuxFrame,
        data_rx: ClientMuxStreamRx,
    },
    Reset(u32),
}

/// Session-wide handle to a TCP mux carrier's fair upload scheduler.
///
/// Mirrors the server's `ServerMuxDownlink`: each substream writes into its OWN
/// bounded channel (`limits.frame_channel_per_stream`: 8 Standard / 2
/// Constrained; UDP associations get at least 8), strictly honoring
/// `MemoryProfile::budget().stream_peak_bytes` regardless of
/// `max_concurrent_streams`, while `ClientMuxScheduler` interleaves `Open`/
/// `Reset` controls with round-robin per-stream data frames and purges cancelled
/// upload queues.
#[derive(Clone)]
struct ClientMuxUplink {
    control: mpsc::Sender<ClientUplinkControl>,
    wake: Arc<Notify>,
    stream_queue_depth: usize,
    udp_queue_depth: usize,
}

impl ClientMuxUplink {
    fn is_closed(&self) -> bool {
        self.control.is_closed()
    }

    async fn closed(&self) {
        self.control.closed().await;
    }

    fn new_byte_stream_channel(
        &self,
        slot: Option<Arc<MuxStreamPermit>>,
    ) -> (ClientMuxStreamTx, ClientMuxStreamRx) {
        self.new_stream_channel(self.stream_queue_depth, slot)
    }

    fn new_udp_stream_channel(
        &self,
        slot: Option<Arc<MuxStreamPermit>>,
    ) -> (ClientMuxStreamTx, ClientMuxStreamRx) {
        self.new_stream_channel(self.udp_queue_depth, slot)
    }

    fn new_stream_channel(
        &self,
        depth: usize,
        slot: Option<Arc<MuxStreamPermit>>,
    ) -> (ClientMuxStreamTx, ClientMuxStreamRx) {
        let (frames, rx) = mpsc::channel(depth);
        (
            ClientMuxStreamTx {
                frames,
                wake: WakeOnDrop(Arc::clone(&self.wake)),
            },
            ClientMuxStreamRx {
                frames: rx,
                _slot: slot,
            },
        )
    }
}

/// The scheduler's end of one substream's upload queue. It shares the stream's slot
/// until it hands out the stream's terminal frame: the server frees its slot only on
/// that frame, so the Open of the stream that comes next must not leave before it.
struct ClientMuxStreamRx {
    frames: mpsc::Receiver<MuxFrame>,
    _slot: Option<Arc<MuxStreamPermit>>,
}

impl ClientMuxStreamRx {
    /// Whether no frame is left and none can follow.
    fn is_drained(&self) -> bool {
        self.frames.is_closed() && self.frames.is_empty()
    }
}

/// Wakes the uplink scheduler after `ClientMuxStreamTx.frames` has already been
/// dropped (Rust drops struct fields in declaration order), so the writer
/// always observes `queue.is_closed()` upon waking and clean shutdown never stalls.
#[derive(Clone)]
struct WakeOnDrop(Arc<Notify>);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

/// One substream's bounded upload producer handle.
#[derive(Clone)]
struct ClientMuxStreamTx {
    frames: mpsc::Sender<MuxFrame>,
    // Declared after `frames` so `frames` drops before `WakeOnDrop::drop`.
    wake: WakeOnDrop,
}

struct ClientMuxFramePermit<'a> {
    permit: mpsc::Permit<'a, MuxFrame>,
    wake: &'a Notify,
}

impl ClientMuxFramePermit<'_> {
    fn send(self, frame: MuxFrame) {
        self.permit.send(frame);
        self.wake.notify_one();
    }
}

impl ClientMuxStreamTx {
    fn max_capacity(&self) -> usize {
        self.frames.max_capacity()
    }

    async fn reserve(&self) -> Result<ClientMuxFramePermit<'_>, mpsc::error::SendError<()>> {
        let permit = self.frames.reserve().await?;
        Ok(ClientMuxFramePermit {
            permit,
            wake: &self.wake.0,
        })
    }

    async fn reserve_many(
        &self,
        n: usize,
    ) -> Result<impl Iterator<Item = ClientMuxFramePermit<'_>>, mpsc::error::SendError<()>> {
        let permits = self.frames.reserve_many(n).await?;
        Ok(permits.map(|permit| ClientMuxFramePermit {
            permit,
            wake: &self.wake.0,
        }))
    }

    fn try_reserve(&self) -> Result<ClientMuxFramePermit<'_>, mpsc::error::TrySendError<()>> {
        let permit = self.frames.try_reserve()?;
        Ok(ClientMuxFramePermit {
            permit,
            wake: &self.wake.0,
        })
    }

    async fn send(&self, frame: MuxFrame) -> Result<(), ClientRuntimeError> {
        let permit = self
            .reserve()
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        permit.send(frame);
        Ok(())
    }
}

fn drain_and_recycle_uplink_rx(data_rx: &mut ClientMuxStreamRx, payload_pool: &MuxPayloadPool) {
    data_rx.frames.close();
    while let Ok(frame) = data_rx.frames.try_recv() {
        payload_pool.put(frame.payload);
    }
}

/// Writer-side half of a TCP mux carrier's fair upload path: interleaves
/// `Open`/`Reset` control frames with round-robin per-stream upload queues.
struct ClientMuxScheduler {
    control: mpsc::Receiver<ClientUplinkControl>,
    control_open: bool,
    control_drain_cap: usize,
    wake: Arc<Notify>,
    pending_controls: VecDeque<PendingUplinkControl>,
    queues: VecDeque<(u32, ClientMuxStreamRx)>,
    prefer_control: bool,
}

impl ClientMuxScheduler {
    fn apply_control(&mut self, control: ClientUplinkControl, payload_pool: &MuxPayloadPool) {
        match control {
            ClientUplinkControl::Open { frame, data_rx } => {
                // Keep `data_rx` coupled to `Open` until `Open` is emitted so
                // `Data`/`Fin` can never overtake `Open` on the wire.
                self.pending_controls
                    .push_back(PendingUplinkControl::Open { frame, data_rx });
            }
            ClientUplinkControl::PurgeAndReset(stream_id) => {
                // If `Open` has not yet been emitted on the wire, drop it,
                // recycle queued buffers, and elide `Reset` completely.
                if let Some(pos) = self.pending_controls.iter().position(|ctrl| {
                    matches!(
                        ctrl,
                        PendingUplinkControl::Open { frame, .. } if frame.stream_id == stream_id
                    )
                }) {
                    if let Some(PendingUplinkControl::Open { frame, mut data_rx }) =
                        self.pending_controls.remove(pos)
                    {
                        payload_pool.put(frame.payload);
                        drain_and_recycle_uplink_rx(&mut data_rx, payload_pool);
                    }
                    return;
                }
                // Otherwise `Open` already hit the wire: purge queued frames for
                // this stream and enqueue a `Reset` (even if `data_rx` already
                // closed and was reaped after `Fin`).
                if let Some(pos) = self.queues.iter().position(|(id, _)| *id == stream_id) {
                    if let Some((_, mut data_rx)) = self.queues.remove(pos) {
                        drain_and_recycle_uplink_rx(&mut data_rx, payload_pool);
                    }
                }
                if !self
                    .pending_controls
                    .iter()
                    .any(|ctrl| matches!(ctrl, PendingUplinkControl::Reset(id) if *id == stream_id))
                {
                    self.pending_controls
                        .push_back(PendingUplinkControl::Reset(stream_id));
                }
            }
        }
    }

    fn drain_control(&mut self, payload_pool: &MuxPayloadPool) {
        let mut remaining = self.control_drain_cap;
        while self.control_open
            && remaining > 0
            && self.pending_controls.len() < self.control_drain_cap
        {
            remaining -= 1;
            match self.control.try_recv() {
                Ok(control) => self.apply_control(control, payload_pool),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => self.control_open = false,
            }
        }
    }

    fn next_frame(&mut self) -> Option<MuxFrame> {
        self.queues.retain(|(_, queue)| !queue.is_drained());
        let frame = if self.prefer_control {
            self.next_control().or_else(|| self.next_queued())
        } else {
            self.next_queued().or_else(|| self.next_control())
        };
        if frame.is_some() {
            self.prefer_control = !self.prefer_control;
        }
        frame
    }

    fn next_control(&mut self) -> Option<MuxFrame> {
        match self.pending_controls.pop_front()? {
            PendingUplinkControl::Open { frame, data_rx } => {
                // Register `data_rx` into `queues` strictly as `Open` is popped
                // into the outgoing batch so `Data`/`Fin` always follow `Open`.
                self.queues.retain(|(id, _)| *id != frame.stream_id);
                self.queues.push_back((frame.stream_id, data_rx));
                Some(frame)
            }
            PendingUplinkControl::Reset(stream_id) => Some(MuxFrame {
                stream_id,
                kind: MuxFrameKind::Reset,
                payload: Vec::new(),
            }),
        }
    }

    fn next_queued(&mut self) -> Option<MuxFrame> {
        for _ in 0..self.queues.len() {
            let (stream_id, mut queue) = self.queues.pop_front()?;
            match queue.frames.try_recv() {
                Ok(frame) => {
                    let terminal = matches!(frame.kind, MuxFrameKind::Fin | MuxFrameKind::Reset);
                    if !terminal && !queue.is_drained() {
                        self.queues.push_back((stream_id, queue));
                    }
                    return Some(frame);
                }
                Err(mpsc::error::TryRecvError::Empty) => {
                    self.queues.push_back((stream_id, queue));
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {}
            }
        }
        None
    }

    fn is_finished(&self) -> bool {
        !self.control_open && self.pending_controls.is_empty() && self.queues.is_empty()
    }

    #[cfg(test)]
    async fn recv_next(&mut self) -> Option<MuxFrame> {
        let pool = MuxPayloadPool::with_capacity(1024);
        loop {
            self.drain_control(&pool);
            if let Some(frame) = self.next_frame() {
                return Some(frame);
            }
            if self.is_finished() {
                return None;
            }
            tokio::select! {
                biased;
                control = self.control.recv(), if self.control_open => match control {
                    Some(control) => self.apply_control(control, &pool),
                    None => self.control_open = false,
                },
                _ = self.wake.notified() => {}
            }
        }
    }

    #[cfg(test)]
    fn try_recv_next(&mut self) -> Option<MuxFrame> {
        let pool = MuxPayloadPool::with_capacity(1024);
        self.drain_control(&pool);
        self.next_frame()
    }
}

fn client_mux_uplink(
    control_capacity: usize,
    stream_queue_depth: usize,
) -> (ClientMuxUplink, ClientMuxScheduler) {
    let control_cap = control_capacity.max(2);
    let (control_tx, control_rx) = mpsc::channel(control_cap);
    let wake = Arc::new(Notify::new());
    let stream_depth = stream_queue_depth.max(1);
    let udp_depth = stream_depth.max(CLIENT_MUX_UDP_MIN_UPLOAD_CHANNEL);
    (
        ClientMuxUplink {
            control: control_tx,
            wake: Arc::clone(&wake),
            stream_queue_depth: stream_depth,
            udp_queue_depth: udp_depth,
        },
        ClientMuxScheduler {
            control: control_rx,
            control_open: true,
            control_drain_cap: control_cap,
            wake,
            pending_controls: VecDeque::new(),
            queues: VecDeque::new(),
            prefer_control: true,
        },
    )
}

#[derive(Clone)]
enum MuxCarrier {
    Tcp {
        uplink: ClientMuxUplink,
        register_tx: mpsc::Sender<ClientStreamControl>,
        payload_pool: MuxPayloadPool,
    },
    Quic {
        conn: crate::transport::udp::quic::endpoint::Connection,
        /// Per-substream key-derivation root (shared, read-only).
        session_keys: Arc<SessionKeys>,
        traffic: TrafficConfig,
        /// The camouflage front domain (REALITY SNI), used as the `:authority` of
        /// each business bidi's request HEADERS frame so every substream opens with
        /// a browser-plausible H3 request lifecycle. Shared, read-only.
        authority: Arc<str>,
        /// Operator-configured `accept-language` for each business bidi's request
        /// HEADERS (default en-US when `None`), kept in lockstep with the H2 plane.
        accept_language: Option<Arc<str>>,
        /// Held alive for the session's duration: the QUIC endpoint + H3 control
        /// streams must outlive every substream (RFC 9114 §6.2.1).
        _endpoint: Arc<crate::transport::udp::quic::endpoint::Endpoint>,
        _h3_control: Arc<crate::transport::udp::h3::H3ControlStreams>,
        /// The watchdog owns both parked TCP halves. Dropping the last carrier
        /// clone cancels the watchdog and closes the TCP connection.
        _control_lifetime: Arc<oneshot::Sender<()>>,
    },
}

impl ClientMuxHandle {
    /// A cached mux session may be reused only if its carrier is still live.
    ///
    /// TCP: both background tasks must be alive. `uplink`'s scheduler is owned by
    /// the WRITER task; `register_tx`'s receiver by the READER task. Either can
    /// exit independently (most importantly, the reader returns `Ok` on a clean
    /// server->client half-close FIN while a cover-disabled writer stays parked),
    /// so both channels are checked — otherwise a half-dead session is handed out
    /// and every new local connection fails at `register_tx.send`.
    ///
    /// QUIC: the shared connection must not be closed (a closed connection yields
    /// no further `open_bi`, so the session must be rebuilt).
    fn is_reusable(&self) -> bool {
        match &self.carrier {
            MuxCarrier::Tcp {
                uplink,
                register_tx,
                ..
            } => !uplink.is_closed() && !register_tx.is_closed(),
            MuxCarrier::Quic { conn, .. } => !conn.is_closed() && !conn.relay_failed(),
        }
    }

    /// Ends a session whose network epoch is over. A TCP session's supervisor
    /// already watches the epoch and aborts its tasks; a QUIC session has no
    /// supervisor, so close its connection here (ending every substream on it).
    fn retire(&self) {
        if let MuxCarrier::Quic { conn, .. } = &self.carrier {
            conn.retire_relay();
        }
    }
}

/// Keep the writer guarded from registration through graceful shutdown. The
/// reader can exit with registrations still queued, or the task can be cancelled.
struct MuxDownloadWriter(Option<Box<dyn LocalWriter>>);

impl MuxDownloadWriter {
    fn new(writer: impl LocalWriter) -> Self {
        Self(Some(Box::new(writer)))
    }

    fn writer(&mut self) -> &mut dyn LocalWriter {
        self.0.as_deref_mut().expect("download writer is present")
    }
}

impl Drop for MuxDownloadWriter {
    fn drop(&mut self) {
        if let Some(writer) = self.0.take() {
            writer.abort();
        }
    }
}

/// Hands a freshly opened stream's local write half + completion one-shot to the
/// single mux reader loop, which spawns the stream's own download task (owning the
/// write half) and keeps only a bounded event channel to it. `outcome_tx` lets
/// that download task report stream completion (Fin/Reset) back to the
/// per-connection task that holds the slot permit.
struct ClientStreamRegistration {
    stream_id: u32,
    local_write: MuxDownloadWriter,
    outcome_tx: oneshot::Sender<DownloadOutcome>,
    epoch: Option<(watch::Receiver<u64>, u64)>,
    cancel_rx: Option<oneshot::Receiver<()>>,
    /// Wakes a still-active upload half if the server sends `Reset` (or the
    /// carrier ends) after the download half has already completed with `Fin`.
    upload_abort_tx: Option<oneshot::Sender<()>>,
}

/// A datagram stream's receive side, handed to the reader. Unlike a byte
/// stream there is no download task: the association owns the receiving end of
/// `events` itself, and each Data frame is one datagram.
struct ClientDatagramRegistration {
    stream_id: u32,
    events: mpsc::Sender<DownloadEvent>,
    terminal: StreamTerminal,
    dropped: Arc<AtomicU64>,
}

/// Control messages a per-connection task sends to the single mux reader loop.
enum ClientStreamControl {
    /// Hand a newly opened stream's download half to the reader.
    Register(ClientStreamRegistration),
    /// Route a newly opened datagram stream's Data frames to its association.
    RegisterDatagrams(ClientDatagramRegistration),
    /// Drop a stream's download half because its per-connection task has exited.
    /// Sent after the per-connection `try_join!` returns so the reader-owned
    /// `OwnedWriteHalf` cannot leak when the stream ends without a server
    /// `Fin`/`Reset` (e.g. the local upload half errored). Idempotent: a no-op if
    /// the reader already removed the stream on a server `Fin`/`Reset`.
    Deregister(u32),
}

#[derive(Clone, Copy)]
enum DownloadOutcome {
    Fin,
    Reset,
}

/// A decrypted download DATA frame handed from the single mux reader loop to a
/// stream's own download task over a BOUNDED per-stream channel. The reader
/// `try_send`s here on the common path (never touching the local app socket), so
/// a slow or stalled local app back-pressures ONLY its own channel — never the
/// shared reader loop. On a full channel the reader falls back to a BOUNDED
/// blocking send (see [`dispatch_client_mux_frame`]), so a live-but-slow app is
/// not falsely reset, yet a genuine stall can hold the reader only briefly before
/// its stream is reset. A per-stream download task owns the socket write half and
/// drains this channel to it. This is what keeps one slow download from head-of-
/// line-blocking every other stream on the carrier (the failure mode a
/// reader-inline `write_all` reintroduced).
///
/// The stream's TERMINAL state (a server Fin/Reset, a full-channel stall reset,
/// or a session teardown) is carried out-of-band on [`StreamTerminal`], not as a
/// channel message: a terminal signal must never be lost when the data channel
/// is full, and the reader must never block to deliver it. The download task
/// reads the terminal flag once the channel closes (all queued data drained).
struct DownloadEvent(Vec<u8>);

/// Per-stream terminal-state flag shared between the reader loop and the stream's
/// download task. The reader stamps the outcome (then drops its channel sender);
/// the download task reads it after the data channel closes, so queued data is
/// always fully flushed before the terminal outcome is applied. Delivering the
/// terminal state this way (not as a channel message) means it is never lost to a
/// full data channel and never forces the reader to block.
///
/// Encoding: 0 = not yet terminal (session died without a clean signal → the task
/// defaults to Reset so a truncated download surfaces as an error, never a
/// clean-looking EOF), 1 = Fin, 2 = Reset.
///
/// The same state counts the payloads between the two: queued by the reader and
/// not yet written by the task. A payload whose write failed is never counted as
/// written, so the reader cannot write past the hole it left (see
/// [`ClientDownloadStream::direct`]).
#[derive(Clone)]
struct StreamTerminal(Arc<StreamProgress>);

struct StreamProgress {
    outcome: AtomicU8,
    unwritten: AtomicUsize,
    /// Wakes a download task parked on an application that stopped reading, once
    /// the stream is reset: the stamp alone would never reach the server, which
    /// would keep sending bytes nobody takes.
    reset_notify: Notify,
}

impl StreamTerminal {
    const NONE: u8 = 0;
    const FIN: u8 = 1;
    const RESET: u8 = 2;

    fn new() -> Self {
        Self(Arc::new(StreamProgress {
            outcome: AtomicU8::new(Self::NONE),
            unwritten: AtomicUsize::new(0),
            reset_notify: Notify::new(),
        }))
    }

    /// The reader is about to queue one payload.
    fn note_queued(&self) {
        self.0.unwritten.fetch_add(1, Ordering::Relaxed);
    }

    /// The download task has written one payload to the local application.
    fn note_written(&self) {
        // Pairs with `all_written`: a reader that sees zero also sees every queued
        // write finished.
        self.0.unwritten.fetch_sub(1, Ordering::Release);
    }

    /// Whether every queued payload has been written. Only the reader queues, so a
    /// `true` it reads stays true until it queues again.
    fn all_written(&self) -> bool {
        self.0.unwritten.load(Ordering::Acquire) == 0
    }

    /// Stamp the terminal outcome. First writer wins: a later signal never
    /// downgrades a Fin to Reset or vice versa.
    fn set(&self, outcome: DownloadOutcome) {
        let value = match outcome {
            DownloadOutcome::Fin => Self::FIN,
            DownloadOutcome::Reset => Self::RESET,
        };
        if self
            .0
            .outcome
            .compare_exchange(Self::NONE, value, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            && matches!(outcome, DownloadOutcome::Reset)
        {
            self.0.reset_notify.notify_waiters();
        }
    }

    /// Whether a terminal outcome has been stamped.
    fn is_set(&self) -> bool {
        self.0.outcome.load(Ordering::Acquire) != Self::NONE
    }

    /// Whether `Reset` has been stamped.
    fn is_reset(&self) -> bool {
        self.0.outcome.load(Ordering::Acquire) == Self::RESET
    }

    /// Waits until `Reset` is stamped, using check-after-register so a reset
    /// stamped concurrently or prior to awaiting cannot be missed.
    async fn wait_reset(&self) {
        loop {
            let notified = self.0.reset_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_reset() {
                return;
            }
            notified.await;
        }
    }

    /// Read the outcome after the data channel has closed. An unset flag means the
    /// session ended without a clean signal → Reset (never silently clean).
    fn outcome(&self) -> DownloadOutcome {
        match self.0.outcome.load(Ordering::Acquire) {
            Self::FIN => DownloadOutcome::Fin,
            _ => DownloadOutcome::Reset,
        }
    }
}

/// Reserves one substream slot on the first pooled session that still has a free
/// slot, returning that session's handle plus the owning permit. `None` when every
/// session is saturated or suspect (the caller then opens a new session).
///
/// Sessions held up by a slow local application come last, and up to `pass_over`
/// of them with a free slot count as saturated. More than that and one of them is
/// used, so slow applications cannot give every new substream its own session.
fn reserve_slot(
    sessions: &[ClientMuxHandle],
    reuse_quic: bool,
    pass_over: usize,
) -> Option<(ClientMuxHandle, OwnedSemaphorePermit)> {
    let mut held_up = None;
    let mut passed = 0;
    for handle in sessions {
        // A carrier gone silent on an unanswered Open gets no new substreams until
        // it proves alive again: they would most likely never be answered either.
        if handle.health.is_suspect()
            || (!reuse_quic && matches!(handle.carrier, MuxCarrier::Quic { .. }))
        {
            continue;
        }
        if let Ok(permit) = Arc::clone(&handle.stream_slots).try_acquire_owned() {
            if !handle.health.is_held_up() {
                return Some((handle.clone(), permit));
            }
            passed += 1;
            held_up.get_or_insert((handle, permit));
        }
    }
    let (handle, permit) = held_up.filter(|_| passed > pass_over)?;
    Some((handle.clone(), permit))
}

fn retryable_mux_build_error(err: &ClientRuntimeError) -> bool {
    let io = match err {
        ClientRuntimeError::Io(io) | ClientRuntimeError::Safari27Tls(Safari27TlsError::Io(io)) => {
            io
        }
        _ => return false,
    };
    matches!(
        io.kind(),
        io::ErrorKind::TimedOut
            | io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::WouldBlock
    )
}

impl ClientMuxPool {
    #[allow(clippy::too_many_arguments)]
    fn new(
        config: Arc<ClientConfig>,
        server_addr: ServerAddrResolver,
        traffic: TrafficConfig,
        udp: Arc<UdpConfig>,
        reachability: Arc<UdpReachability>,
        psk: Arc<Zeroizing<Vec<u8>>>,
        server_public: [u8; 32],
        server_identity_public: Arc<[u8]>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MuxPoolState::default())),
            last_activity: Arc::new(AtomicU64::new(0)),
            config,
            server_addr,
            traffic,
            udp,
            reachability,
            psk,
            server_public,
            server_identity_public,
            limits: ClientRelayLimits::STANDARD,
            cert_verifier: None,
            signals: Arc::new(MuxPoolSignals::new()),
        }
    }

    /// Embedding configuration: buffer limits and an optional origin-chain
    /// verifier (see [`ServerCertVerifier`]). The CLI keeps the defaults.
    pub(crate) fn with_embedding(
        mut self,
        limits: ClientRelayLimits,
        cert_verifier: Option<Arc<dyn ServerCertVerifier>>,
    ) -> Self {
        self.limits = limits;
        if self.traffic.max_delay_ms != 0 {
            // Configured jitter turns the tail hold off (see `relay_mux_stream`).
            self.limits.held_read_buffer = None;
        }
        self.cert_verifier = cert_verifier;
        self
    }

    /// Retires every session built on the previous network and makes the next
    /// build re-resolve the server and re-probe UDP. Synchronous so a host can
    /// call it from its path-monitor thread; the retired TCP sessions' supervisors
    /// observe the epoch and stop their tasks, and the next `acquire` (or the
    /// returned reap future) drops their handles and closes QUIC carriers.
    pub(crate) fn network_changed(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        self.signals.epoch.send_modify(|epoch| {
            if *epoch != MUX_POOL_SHUT_DOWN {
                *epoch += 1;
                self.server_addr.mark_stale();
                self.reachability.reset();
            }
        });
        self.signals.pool_changed.notify_waiters();
        let pool = self.clone();
        async move {
            let mut state = pool.inner.lock().await;
            pool.reap_sessions(&mut state);
        }
    }

    /// Stops the pool for good: retires every session, cancels in-flight builds
    /// and the warm-keeper, and fails every later `acquire`. The returned future
    /// closes the remaining carriers; the tasks the epoch already ended need no
    /// further help.
    pub(crate) fn shutdown(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        self.signals.epoch.send_replace(MUX_POOL_SHUT_DOWN);
        self.signals.keeper_wake.notify_one();
        self.signals.pool_changed.notify_waiters();
        let pool = self.clone();
        async move {
            let mut state = pool.inner.lock().await;
            pool.reap_sessions(&mut state);
        }
    }

    pub(crate) fn is_shut_down(&self) -> bool {
        self.signals.is_shut_down()
    }

    fn record_stalled_quic(&self, birth: u64) {
        // Serialize the decision with a host path change. A late observation
        // from an old carrier cannot suppress UDP on the replacement path.
        let _ = self
            .reachability
            .on_current_path(Some((&self.signals, birth)), |path| {
                path.record_established_stall();
                tracing::warn!("QUIC mux carrier stalled; using TCP for new sessions");
            });
        self.signals.pool_changed.notify_waiters();
    }

    fn observe_relay_path_stall(
        &self,
        conn: &crate::transport::udp::quic::endpoint::Connection,
        birth: u64,
    ) {
        if conn.take_relay_path_stall() {
            self.record_stalled_quic(birth);
        }
    }

    /// Records activity (so the warm-keeper keeps a tunnel ready during active
    /// use), then reserves a substream slot on a reusable session — reusing a
    /// session that still has a free slot, or opening a new one when every
    /// existing session is saturated or held up by a slow local application (see
    /// [`reserve_slot`]). The returned permit MUST be held for the
    /// whole local connection: it is what bounds a session to
    /// `max_concurrent_streams` substreams. Because the pool grows on demand, the
    /// number of concurrent connections is NOT capped at `max_concurrent_streams`
    /// (the single-session starvation bug); it is bounded only by the fd-based
    /// connection limit, like the `max_concurrent_streams=1` path.
    ///
    /// Cancellation: safe to drop at any await. Every `builds_in_flight` increment
    /// below happens in the same poll that spawns the detached task owning the
    /// matching decrement (see [`Self::build_and_reserve`]), so a dropped caller
    /// (an embedder cancelling a flow) can never strand the count and wedge the
    /// empty-pool single-flight case; the session it was building still joins the
    /// pool for the next caller.
    async fn acquire(&self) -> Result<(ClientMuxHandle, MuxStreamPermit), ClientRuntimeError> {
        self.acquire_slot(false).await
    }

    async fn acquire_slot(
        &self,
        require_tcp: bool,
    ) -> Result<(ClientMuxHandle, MuxStreamPermit), ClientRuntimeError> {
        let datagram_only = require_tcp && self.udp.enabled;
        if !datagram_only {
            self.last_activity
                .store(relay_now_millis().saturating_add(1), Ordering::Relaxed);
            // A keeper parked through an idle stretch resumes its watch now.
            self.signals.keeper_wake.notify_one();
        }
        let mode = if require_tcp || !self.udp.enabled {
            MuxBuildMode::TcpOnly
        } else {
            MuxBuildMode::Auto
        };
        let waiters = if datagram_only {
            &self.signals.waiting_for_tcp_slot
        } else {
            &self.signals.waiting_for_slot
        };
        let mut build_attempts = 0u32;
        let mut build_error = None;
        let mut first_wave = None;
        let mut waiting = None;
        let settle_at = Instant::now() + MUX_APP_HOLD_MAX;
        loop {
            // `notify_waiters` also wakes futures created but not yet polled.
            // Create this before checking for room because permits may release
            // outside the pool lock.
            let changed = self.signals.pool_changed.notified();
            if self.is_shut_down() {
                return Err(shut_down_error());
            }
            let mut state = self.inner.lock().await;
            let epoch = self.signals.current_epoch();
            if epoch == MUX_POOL_SHUT_DOWN {
                return Err(shut_down_error());
            }
            let cooldown = state
                .retry_at
                .filter(|until| *until > Instant::now() && state.retry_epoch == epoch);
            // Pass over sessions that a slow application holds up while another one
            // can be had: a build may start, and none has failed this acquisition or
            // kept it waiting for long.
            let waited_enough = Instant::now() >= settle_at;
            let pass_over = if cooldown.is_none() && build_attempts == 0 && !waited_enough {
                self.limits.max_idle_sessions
            } else {
                0
            };
            // Reserve compatible work before trimming the idle budget. An idle
            // TCP carrier can be reused by a datagram even when QUIC sorts first.
            self.reap_retired_sessions(&mut state);
            let reuse_quic = self.reachability.allows_quic_reuse() && !require_tcp;
            let reserved = reserve_slot(&state.sessions, reuse_quic, pass_over);
            // Whether there is one to settle for if no better session turns up.
            let can_settle = reserved.is_none()
                && pass_over > 0
                && reserve_slot(&state.sessions, reuse_quic, 0).is_some();
            self.prune_idle_sessions(&mut state);
            if let Some((handle, permit)) = reserved {
                drop(waiting.take());
                let slot = MuxStreamPermit::new(permit, &self.signals);
                return Ok((handle, slot));
            }
            if let Some(err) = build_error {
                return Err(err);
            }
            let first_wave = *first_wave.get_or_insert(state.failed_waves);
            if state.failed_waves_since(first_wave, epoch) >= MUX_ACQUIRE_MAX_BUILD_ATTEMPTS {
                return Err(ClientRuntimeError::Io(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "client mux sessions repeatedly failed to establish",
                )));
            }
            waiting.get_or_insert_with(|| WaitingMuxAcquire::new(waiters));
            if let Some(retry_at) = cooldown {
                drop(state);
                tokio::select! {
                    _ = sleep_until(retry_at) => {}
                    _ = changed => {}
                }
                continue;
            }
            // No free slot. While the pool is EMPTY, single-flight the first
            // session so a cold-start burst COALESCES onto it (mux's whole point:
            // many substreams share one session) instead of every connection
            // opening its own. Once at least one session exists, growth may run
            // several builds CONCURRENTLY so a burst that needs many sessions does
            // not serialize their handshakes (the latency bug).
            let max_builds = if state.sessions.is_empty() {
                1
            } else {
                MUX_MAX_CONCURRENT_SESSION_BUILDS
            };
            let projected_slots = if datagram_only {
                state.unreserved_tcp_build_slots
            } else {
                // Account for TCP-only waiters before counting shared capacity.
                let reserved_for_tcp = self
                    .signals
                    .waiting_for_tcp_slot
                    .load(Ordering::Relaxed)
                    .min(state.unreserved_tcp_build_slots);
                state.unreserved_build_slots - reserved_for_tcp
            };
            if state.builds_in_flight < max_builds
                && waiters.load(Ordering::Relaxed) > projected_slots
            {
                // This acquisition owns the first slot of its new session.
                let unreserved_slots = self.stream_limit() - 1;
                let wave = state.start_build(mode, unreserved_slots);
                drop(waiting.take());
                drop(state);
                // Establish OFF-LOCK, add the new session, take its first substream
                // slot, and wake parked waiters (which re-check and grab the new
                // session's remaining slots).
                let built = tokio::select! {
                    // First, so that the build starts in any case. It also goes on
                    // for others if this acquisition settles for less.
                    biased;
                    built = self.build_and_reserve(epoch, mode, unreserved_slots, wave) => built,
                    _ = sleep_until(settle_at), if can_settle => continue,
                };
                match built {
                    Ok(reserved) => return Ok(reserved),
                    Err(err) => {
                        // A transient establishment failure (handshake loss/reorder
                        // on a hostile link, or a build timing out under contention)
                        // should not hard-reset the local connection when a retry
                        // is likely to succeed. Retry a bounded number of times,
                        // then surface the error. `build_and_reserve` already
                        // dropped the build slot and woke waiters, and the loop
                        // re-checks existing sessions first, so a slot another build
                        // just freed is still preferred over another handshake.
                        build_attempts += 1;
                        if build_attempts >= MUX_ACQUIRE_MAX_BUILD_ATTEMPTS
                            || !retryable_mux_build_error(&err)
                        {
                            // Surfaces unless some session has a free slot by now.
                            build_error = Some(err);
                            continue;
                        }
                        tracing::debug!(
                            attempt = build_attempts,
                            error = %err,
                            "client mux session establishment failed; retrying"
                        );
                        continue;
                    }
                }
            }
            drop(state);
            tokio::select! {
                _ = changed => {}
                _ = sleep_until(settle_at), if can_settle => {}
            }
        }
    }

    /// Builds a new session off-lock (the caller has already incremented
    /// `builds_in_flight`), records it, reserves its first substream slot, and
    /// wakes parked waiters so they can grab the session's remaining slots. Always
    /// runs to completion in production (see the cancellation note on `acquire`),
    /// so the `builds_in_flight` decrement always pairs with that increment.
    async fn build_and_reserve(
        &self,
        birth: u64,
        mode: MuxBuildMode,
        unreserved_slots: usize,
        wave: u64,
    ) -> Result<(ClientMuxHandle, MuxStreamPermit), ClientRuntimeError> {
        // The build, its accounting, and the first-slot reservation run in ONE
        // detached task, spawned in the same poll as the caller's increment. A
        // caller dropped mid-build therefore never strands `builds_in_flight`;
        // its session still joins the pool, and the reserved slot is released
        // with the task's unclaimed output.
        let pool = self.clone();
        let accounted = tokio::spawn(async move {
            let result = pool.spawn_build(birth, mode, None).await;
            let mut state = pool.inner.lock().await;
            let epoch = pool.signals.current_epoch();
            state.finish_build(mode, unreserved_slots, wave, birth, epoch, result.is_ok());
            let outcome = match result {
                Ok(handle) if handle.epoch != epoch => {
                    // Built on a network the host has since left (or after
                    // shutdown): never hand it out.
                    handle.retire();
                    Err(if pool.is_shut_down() {
                        shut_down_error()
                    } else {
                        ClientRuntimeError::Io(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "client mux session outlived its network",
                        ))
                    })
                }
                Ok(handle)
                    if matches!(handle.carrier, MuxCarrier::Quic { .. })
                        && !pool.reachability.allows_quic_reuse() =>
                {
                    // This build finished just as a sibling confirmed the stall.
                    // The acquisition has not read its application's bytes yet.
                    handle.retire();
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "QUIC mux build completed on a stalled path",
                    )
                    .into())
                }
                Ok(handle) => {
                    // A fresh session always has free slots, so this cannot fail.
                    let permit = Arc::clone(&handle.stream_slots)
                        .try_acquire_owned()
                        .expect("a freshly built mux session has free substream slots");
                    let slot = MuxStreamPermit::new(permit, &pool.signals);
                    state.insert_session(handle.clone());
                    Ok((handle, slot))
                }
                // Leave the pool without this session so a waiter re-loops and one
                // becomes the next builder (preserves retry-on-failure).
                Err(err) => Err(err),
            };
            drop(state);
            pool.signals.pool_changed.notify_waiters();
            outcome
        });
        match accounted.await {
            Ok(outcome) => outcome,
            Err(join_err) => Err(ClientRuntimeError::Io(io::Error::other(format!(
                "client mux build accounting task failed: {join_err}"
            )))),
        }
    }

    fn warm_action(&self, state: &MuxPoolState) -> MuxWarmAction {
        let reuse_quic = self.reachability.allows_quic_reuse();
        let has_reusable = state
            .sessions
            .iter()
            .any(|handle| reuse_quic || matches!(handle.carrier, MuxCarrier::Tcp { .. }));
        if !has_reusable {
            return MuxWarmAction::Refill;
        }
        if self.udp.enabled && self.reachability.recovery_due() {
            return MuxWarmAction::RecoverQuic;
        }
        if self.udp.enabled && reuse_quic {
            let mut healthy = state
                .sessions
                .iter()
                .filter(|handle| !handle.health.is_suspect());
            if healthy.next().is_some_and(|handle| handle.quic_deferred)
                && healthy.all(|handle| handle.quic_deferred)
            {
                return MuxWarmAction::PromoteQuic;
            }
        }
        MuxWarmAction::Ready
    }

    /// Warms a reusable session, or probes QUIC alongside a working TCP session.
    /// There is only one proactive build in flight.
    /// Cancel-safe like `acquire`: the build and its `builds_in_flight` decrement
    /// run in one detached task spawned in the same poll as the increment.
    async fn ensure_warm(&self) -> Result<(), ClientRuntimeError> {
        loop {
            let changed = self.signals.pool_changed.notified();
            if self.is_shut_down() {
                return Err(shut_down_error());
            }
            if !mux_activity_is_recent(
                self.last_activity.load(Ordering::Relaxed),
                relay_now_millis(),
            ) {
                return Ok(());
            }
            let mut state = self.inner.lock().await;
            let epoch = self.signals.current_epoch();
            if epoch == MUX_POOL_SHUT_DOWN {
                return Ok(());
            }
            self.reap_sessions(&mut state);
            let action = self.warm_action(&state);
            if action == MuxWarmAction::Ready
                || (action != MuxWarmAction::Refill && state.builds_in_flight != 0)
            {
                return Ok(());
            }
            if let Some(retry_at) = state
                .retry_at
                .filter(|until| *until > Instant::now() && state.retry_epoch == epoch)
            {
                drop(state);
                tokio::select! {
                    _ = sleep_until(retry_at) => {}
                    _ = changed => {}
                }
                continue;
            }
            if state.builds_in_flight == 0 {
                let recovery_claim = if action == MuxWarmAction::RecoverQuic {
                    let Some(attempt) = self
                        .reachability
                        .on_current_path(Some((&self.signals, epoch)), |path| {
                            path.claim_attempt_at(std::time::Instant::now(), true)
                        })
                        .flatten()
                    else {
                        return Ok(());
                    };
                    Some(attempt)
                } else {
                    None
                };
                // A warm build makes all of its slots available to acquisitions.
                let unreserved_slots = self.stream_limit();
                let mode = if self.udp.enabled {
                    MuxBuildMode::Auto
                } else {
                    MuxBuildMode::TcpOnly
                };
                let wave = state.start_build(mode, unreserved_slots);
                drop(state);
                let pool = self.clone();
                let probing_quic = matches!(
                    action,
                    MuxWarmAction::RecoverQuic | MuxWarmAction::PromoteQuic
                );
                let accounted = tokio::spawn(async move {
                    let result = pool.spawn_build(epoch, mode, recovery_claim).await;
                    let mut state = pool.inner.lock().await;
                    let current_epoch = pool.signals.current_epoch();
                    state.finish_build(
                        mode,
                        unreserved_slots,
                        wave,
                        epoch,
                        current_epoch,
                        result.is_ok(),
                    );
                    let has_waiters = pool.signals.waiting_for_slot.load(Ordering::Relaxed) > 0
                        || pool.signals.waiting_for_tcp_slot.load(Ordering::Relaxed) > 0;
                    let outcome = match result {
                        Ok(handle) if handle.epoch != current_epoch => {
                            handle.retire();
                            Ok(())
                        }
                        Ok(handle)
                            if probing_quic
                                && matches!(handle.carrier, MuxCarrier::Tcp { .. })
                                && !has_waiters
                                && state.sessions.iter().any(|existing| {
                                    existing.epoch == current_epoch
                                        && existing.is_reusable()
                                        && !existing.health.is_suspect()
                                        && matches!(existing.carrier, MuxCarrier::Tcp { .. })
                                }) =>
                        {
                            // The probe could not add QUIC, and the original TCP
                            // carrier still works. Drop only the unused trial.
                            Ok(())
                        }
                        Ok(handle)
                            if matches!(handle.carrier, MuxCarrier::Quic { .. })
                                && !pool.reachability.allows_quic_reuse() =>
                        {
                            handle.retire();
                            Ok(())
                        }
                        Ok(handle) => {
                            state.insert_session(handle);
                            Ok(())
                        }
                        Err(_) if epoch != current_epoch => Ok(()),
                        Err(err) => Err(err),
                    };
                    drop(state);
                    pool.signals.pool_changed.notify_waiters();
                    outcome
                });
                return match accounted.await {
                    Ok(outcome) => outcome,
                    Err(join_err) => Err(ClientRuntimeError::Io(io::Error::other(format!(
                        "client mux warm build accounting task failed: {join_err}"
                    )))),
                };
            }
            drop(state);
            changed.await;
        }
    }

    /// Runs `start_session` in a detached task and awaits it, so a PANIC inside
    /// establishment surfaces as `Err` (self-heal): the caller still decrements
    /// `builds_in_flight` and wakes waiters instead of unwinding past that
    /// accounting and stranding every waiter on a Notify that never fires. The
    /// (up to CLIENT_ESTABLISH_TIMEOUT) handshake runs OFF-LOCK so a slow or
    /// stalling server never blocks other local connections behind the pool mutex.
    async fn spawn_build(
        &self,
        birth: u64,
        mode: MuxBuildMode,
        recovery_claim: Option<UdpProbeAttempt>,
    ) -> Result<ClientMuxHandle, ClientRuntimeError> {
        let pool = self.clone();
        let mut epoch = self.signals.epoch.subscribe();
        let build = async move {
            // A network change or shutdown abandons the handshake at once instead
            // of finishing a session that would be retired on arrival.
            tokio::select! {
                biased;
                _ = epoch_left(&mut epoch, birth) => Err(ClientRuntimeError::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "client mux build abandoned: network changed or client shut down",
                ))),
                result = pool.start_session(birth, mode, recovery_claim) => result,
            }
        };
        match tokio::spawn(build).await {
            Ok(result) => result,
            Err(join_err) => {
                tracing::warn!(
                    error = %join_err,
                    "client mux establishment task failed (panic); resetting"
                );
                Err(ClientRuntimeError::Io(io::Error::other(
                    "client mux establishment task panicked",
                )))
            }
        }
    }

    /// Drops sessions that are no longer reusable (both carrier tasks/conn must be
    /// live — see [`ClientMuxHandle::is_reusable`]), sessions from an earlier
    /// network epoch (retired, see [`ClientMuxHandle::retire`]), and fully-idle
    /// sessions beyond the profile's idle cap ([`MUX_POOL_MAX_IDLE_SESSIONS`] by
    /// default), so the pool does not hoard idle carriers after a burst. A current
    /// session with any substream slot in use is always kept.
    fn reap_sessions(&self, state: &mut MuxPoolState) {
        self.reap_retired_sessions(state);
        self.prune_idle_sessions(state);
    }

    fn reap_retired_sessions(&self, state: &mut MuxPoolState) {
        let full_slots = self.stream_limit();
        let epoch = self.signals.current_epoch();
        let reuse_quic = self.reachability.allows_quic_reuse();
        state.sessions.retain(|handle| {
            if handle.epoch != epoch {
                handle.retire();
                return false;
            }
            if !handle.is_reusable() {
                if let MuxCarrier::Quic { conn, .. } = &handle.carrier {
                    self.observe_relay_path_stall(conn, handle.epoch);
                }
                return false;
            }
            if !reuse_quic
                && matches!(handle.carrier, MuxCarrier::Quic { .. })
                && handle.stream_slots.available_permits() >= full_slots
            {
                handle.retire();
                return false;
            }
            true
        });
    }

    fn prune_idle_sessions(&self, state: &mut MuxPoolState) {
        let full_slots = self.stream_limit();
        let mut idle_kept = 0;
        state.sessions.retain(|handle| {
            if handle.stream_slots.available_permits() < full_slots {
                return true;
            }
            idle_kept += 1;
            idle_kept <= self.limits.max_idle_sessions
        });
    }

    pub(crate) fn start_keeper(&self) {
        let pool = self.clone();
        let mut epoch = self.signals.epoch.subscribe();
        tokio::spawn(async move {
            // Warm-keeper: during active-use windows, proactively rebuild a dead
            // shared tunnel so the next local connection finds it warm (resilience
            // to a mid-session RST/blackhole). Outside the active window, let it
            // idle out — no 24/7 re-handshake churn. Uses ensure_warm (not acquire)
            // so the keeper never bumps last_activity and thus never perpetuates
            // itself past genuine idle.
            //
            // The 5s poll emits NO packets (a local lock check); only a rebuild
            // ATTEMPT touches the network. So FAILED rebuilds (server blocked /
            // blackholed) use exponential backoff + jitter and a hard attempt cap,
            // after which the keeper goes dormant until fresh local activity — a
            // clock-locked retry burst to a dead endpoint is itself a covert tell.
            //
            // The poll runs only inside an active-use window. Outside it there is
            // nothing to keep warm, so the keeper parks on `keeper_wake` (fired by
            // byte acquisition or slot release) with no timer armed. A slot
            // release can prune idle sessions without driving negotiation.
            let mut observed_epoch = *epoch.borrow();
            let mut failures: u32 = 0;
            let mut next_rebuild_at: u64 = 0;
            // last_activity value at which we gave up; stay dormant until it advances.
            let mut dormant_after: Option<u64> = None;
            loop {
                let active = mux_activity_is_recent(
                    pool.last_activity.load(Ordering::Relaxed),
                    relay_now_millis(),
                );
                tokio::select! {
                    _ = sleep(MUX_WARM_KEEPER_INTERVAL), if active => {}
                    _ = pool.signals.keeper_wake.notified(), if !active => {}
                    _ = epoch_reaches_shut_down(&mut epoch) => return,
                }
                if pool.is_shut_down() {
                    return;
                }
                let current_epoch = *epoch.borrow();
                if current_epoch != observed_epoch {
                    observed_epoch = current_epoch;
                    failures = 0;
                    next_rebuild_at = 0;
                    dormant_after = None;
                }
                let action = {
                    let mut state = pool.inner.lock().await;
                    pool.reap_sessions(&mut state);
                    pool.warm_action(&state)
                };
                if action == MuxWarmAction::Ready {
                    failures = 0;
                    next_rebuild_at = 0;
                    dormant_after = None;
                    continue;
                }
                let act = pool.last_activity.load(Ordering::Relaxed);
                let now = relay_now_millis();
                if !mux_activity_is_recent(act, now) {
                    // Idled out cleanly (not an establishment failure): don't rebuild.
                    failures = 0;
                    next_rebuild_at = 0;
                    dormant_after = None;
                    continue;
                }
                // Dead or ready to recheck UDP, and recently active. After repeated
                // failures, stay dormant until a NEW local connection arrives
                // (last_activity advances past the point we gave up).
                if let Some(gave_up_at) = dormant_after {
                    if act <= gave_up_at {
                        continue;
                    }
                    dormant_after = None;
                    failures = 0;
                    next_rebuild_at = 0;
                }
                // Respect the exponential backoff between failed attempts.
                if now < next_rebuild_at {
                    continue;
                }
                // `ensure_warm` is cancel-safe, so shutdown may cut it short.
                let warmed = tokio::select! {
                    warmed = pool.ensure_warm() => warmed,
                    _ = epoch_reaches_shut_down(&mut epoch) => return,
                };
                match warmed {
                    Ok(_) => {
                        failures = 0;
                        next_rebuild_at = 0;
                    }
                    Err(err) => {
                        failures += 1;
                        let base_ms = MUX_WARM_KEEPER_INTERVAL.as_millis() as u64;
                        let backoff_ms = base_ms
                            .saturating_mul(1u64 << failures.min(4))
                            .min(MUX_WARM_KEEPER_MAX_BACKOFF.as_millis() as u64);
                        // +/-25% jitter (low bits of the ms clock; jitter only needs
                        // to decorrelate retry timing, not be cryptographic) so the
                        // attempts are not a fixed metronome.
                        let spread = (backoff_ms / 2).max(1);
                        let wait =
                            backoff_ms.saturating_sub(spread / 2) + relay_now_millis() % spread;
                        next_rebuild_at = relay_now_millis().saturating_add(wait);
                        if failures >= MUX_WARM_KEEPER_MAX_REBUILD_FAILURES {
                            dormant_after = Some(act);
                        }
                        tracing::debug!(
                            error = %err,
                            failures,
                            "client mux warm refill failed; backing off"
                        );
                    }
                }
            }
        });
    }

    fn stream_limit(&self) -> usize {
        // A programmatically built profile may bypass TrafficConfig::validate.
        // Admission must offer the same number of slots a session will have.
        usize::from(self.traffic.max_concurrent_streams).max(1)
    }

    async fn start_session(
        &self,
        birth: u64,
        mode: MuxBuildMode,
        recovery_claim: Option<UdpProbeAttempt>,
    ) -> Result<ClientMuxHandle, ClientRuntimeError> {
        let mut build_path = MuxBuildPath {
            signals: &self.signals,
            birth,
            recovery_claim,
            verified_probe: None,
        };
        let tcp_udp = (mode == MuxBuildMode::TcpOnly && self.udp.enabled).then(UdpConfig::default);
        let udp = tcp_udp.as_ref().unwrap_or(self.udp.as_ref());
        let (server, data_session, retained_quic) =
            establish_authenticated_data_session_with_resolver(
                &self.server_addr,
                self.config.as_ref(),
                self.traffic,
                udp,
                &self.reachability,
                self.psk.as_ref().as_slice(),
                &self.server_public,
                Arc::clone(&self.server_identity_public),
                self.cert_verifier.as_ref(),
                Some(&mut build_path),
            )
            .await?;
        let stream_limit = self.stream_limit();
        let chunk_size = max_plaintext_len(self.traffic.max_padding);

        // Mux-over-QUIC fast plane: the UDP probe Verified, so multiplex each
        // substream over its OWN QUIC bidi instead of serializing MuxFrames onto the
        // TCP record stream. The probe bidi carried raw H3 probe DATA (no record
        // codec), so it is NOT reused as a substream — every business substream opens
        // a fresh bidi with its own per-substream codec. Finish the probe bidi (it is
        // idle now) and hold the connection + endpoint + H3 control set alive for the
        // session via the carrier.
        if let Some(retained) = retained_quic {
            let RetainedClientQuic {
                endpoint,
                conn,
                h3_control,
                mut relay_send,
                relay_recv,
            } = retained;
            // The probe round-trip is complete; finish our send half and drop the
            // recv half so the probe bidi quiesces. Each business substream opens a
            // fresh bidi below.
            relay_send.finish();
            drop(relay_recv);

            // Capture the per-substream derivation root before consuming the session
            // into its codecs below. This long-lived clone holds the `chain_secret`
            // for every substream's key derivation, so pin its secret pages (the
            // derived per-substream codecs are protected in `mux.rs`).
            let session_keys = data_session.session_keys().clone();
            session_keys.protect_secret_memory();
            let session_keys = Arc::new(session_keys);

            // Signal mux mode to the server over TCP, exactly as the TCP-mux path
            // does (the server selects its data mode off the first TCP record's
            // magic). A zero-stream `Cover` frame is the canonical mux no-op: it
            // carries no substream, so it is a pure "enter mux mode" marker. The
            // server, seeing mux magic AND holding its own retained QUIC, runs the
            // QUIC accept loop; the substreams themselves then flow over QUIC bidis.
            let (mut server_read_half, mut server_write_half) = server.into_split();
            let (mut seal_to_server, _open_from_server) = data_session.into_data_codecs();
            seal_to_server.set_tls_in_tls_shaping(self.traffic.tls_in_tls_shaping);
            let signal = MuxFrame::encode_borrowed(0, MuxFrameKind::Cover, &[])?;
            let signal_record = seal_to_server
                .seal(&signal, &mut OsRng)
                .map_err(|err| io::Error::other(err.to_string()))?;
            server_write_half.write_all(&signal_record).await?;
            // A Verified probe may clear only its own claim, after mux setup.
            let attempt = build_path
                .verified_probe
                .expect("retained QUIC has a Verified probe");
            if self
                .reachability
                .on_current_path(Some((&self.signals, birth)), |path| {
                    path.finish_probe(attempt, true)
                })
                != Some(true)
            {
                return Err(ClientRuntimeError::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "client QUIC mux verification superseded by a path change",
                )));
            }
            conn.enable_mux_stream_fairness(relay_send.id());
            conn.watch_relay_path(relay_send.id() + 4);
            if self.limits == ClientRelayLimits::STANDARD {
                conn.enable_large_stream_windows(relay_send.id() + 4);
            }
            let (control_lifetime, control_dropped) = oneshot::channel();
            let control_conn = conn.clone();
            let signals = Arc::clone(&self.signals);
            tokio::spawn(async move {
                let _server_write_half = server_write_half;
                let mut byte = [0];
                tokio::select! {
                    biased;
                    _ = control_dropped => {}
                    _ = server_read_half.read(&mut byte) => {
                        // Mux sends no further TCP bytes. The peer can close
                        // TCP even when its QUIC close cannot reach us.
                        control_conn.close_for_relay_control_failure();
                        signals.pool_changed.notify_waiters();
                    }
                }
            });

            return Ok(ClientMuxHandle {
                next_stream_id: Arc::new(AtomicU32::new(1)),
                stream_slots: Arc::new(Semaphore::new(stream_limit)),
                chunk_size,
                carrier: MuxCarrier::Quic {
                    conn,
                    session_keys,
                    traffic: self.traffic,
                    authority: Arc::from(self.config.sni.as_str()),
                    accept_language: self.config.accept_language.as_deref().map(Arc::from),
                    _endpoint: Arc::new(endpoint),
                    _h3_control: Arc::new(h3_control),
                    _control_lifetime: Arc::new(control_lifetime),
                },
                // QUIC carries its own liveness (idle timeout); never marked.
                health: Arc::new(MuxCarrierHealth::new()),
                epoch: birth,
                quic_deferred: false,
            });
        }

        // No Verified UDP path: the mux stays on TCP, byte-identical to before.
        let limits = self.limits;
        let (server_read, server_write) = server.into_split();
        let (mut seal_to_server, open_from_server) = data_session.into_data_codecs();
        seal_to_server.set_tls_in_tls_shaping(self.traffic.tls_in_tls_shaping);
        let control_capacity = stream_limit.saturating_mul(2).max(2);
        let (uplink, uplink_scheduler) =
            client_mux_uplink(control_capacity, limits.frame_channel_per_stream);
        let (register_tx, register_rx) = mpsc::channel(control_capacity);
        let session_cid = NEXT_CLIENT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        let payload_pool = MuxPayloadPool::new(
            MuxFrame::max_payload_len(chunk_size),
            limits.payload_pool_buffers,
        )
        .allocating_eagerly(limits.eager_payloads);
        let health = Arc::new(MuxCarrierHealth::with_bulk_feedback(
            self.traffic.tls_in_tls_shaping,
        ));
        let cover = CoverTrafficProfile::from_config(self.traffic);
        let reader = client_mux_reader_loop(
            SessionLegReader::new(server_read, limits.window_records),
            open_from_server,
            register_rx,
            session_cid,
            client_relay_idle_timeout(),
            Arc::clone(&health),
            MUX_CARRIER_WATCHDOG,
            limits,
        );
        let writer = client_mux_writer_loop(
            TcpLegWriter(server_write),
            seal_to_server,
            uplink_scheduler,
            cover,
            session_cid,
            payload_pool.clone(),
            Arc::clone(&health),
            CLIENT_MUX_WRITE_STALL_TIMEOUT,
            limits,
        );
        // Separate tasks so the two directions run in parallel, supervised so
        // that either one ending ends the session — or the session's network
        // epoch ending (path change, shutdown), which aborts both.
        let reader = tokio::spawn(reader);
        let writer = tokio::spawn(writer);
        let (reader_abort, writer_abort) = (reader.abort_handle(), writer.abort_handle());
        let mut epoch = self.signals.epoch.subscribe();
        let signals = Arc::clone(&self.signals);
        tokio::spawn(async move {
            tokio::select! {
                () = supervise_client_mux_session(reader, writer, session_cid) => {
                    // Wake parked acquisitions and the keeper immediately so
                    // dead handles (and their recycled payload pools) are reaped
                    // without waiting for the next demand or 5s poll.
                    signals.pool_changed.notify_waiters();
                    signals.keeper_wake.notify_one();
                }
                () = epoch_left(&mut epoch, birth) => {
                    tracing::debug!(cid = session_cid, "client mux session retired by its network epoch");
                    reader_abort.abort();
                    writer_abort.abort();
                }
            }
        });

        Ok(ClientMuxHandle {
            next_stream_id: Arc::new(AtomicU32::new(1)),
            stream_slots: Arc::new(Semaphore::new(stream_limit)),
            chunk_size,
            carrier: MuxCarrier::Tcp {
                uplink,
                register_tx,
                payload_pool,
            },
            health,
            epoch: birth,
            quic_deferred: tcp_udp.is_some(),
        })
    }
}

/// Ends a TCP mux session as soon as either direction ends, cleanly or not, by
/// aborting the other. A reader that hit the dead-carrier watchdog, the idle
/// backstop, or the server's FIN has already stamped every substream's outcome,
/// so the writer has nothing left worth sending (and may be parked on a dead
/// socket); a writer that ended either stalled (its substreams must see Reset,
/// which dropping the reader's stream map delivers) or ran out of frame senders,
/// which means no substream is left for the reader to serve.
async fn supervise_client_mux_session(
    mut reader: tokio::task::JoinHandle<Result<(), ClientRuntimeError>>,
    mut writer: tokio::task::JoinHandle<Result<(), ClientRuntimeError>>,
    cid: u64,
) {
    let (side, outcome) = tokio::select! {
        outcome = &mut reader => {
            writer.abort();
            ("reader", outcome)
        }
        outcome = &mut writer => {
            reader.abort();
            ("writer", outcome)
        }
    };
    match outcome {
        Ok(Ok(())) => tracing::debug!(cid, side, "client mux session ended"),
        Ok(Err(err)) => tracing::debug!(cid, side, error = %err, "client mux session stopped"),
        Err(err) => tracing::debug!(cid, side, error = %err, "client mux session task failed"),
    }
}

async fn accept_local_socks_connect(
    local: &mut TcpStream,
) -> Result<socks::SocksRequest, ClientRuntimeError> {
    match timeout(SOCKS_ACCEPT_TIMEOUT, socks::accept_connect(local)).await {
        Ok(result) => result.map_err(Into::into),
        Err(_elapsed) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "SOCKS handshake timed out").into())
        }
    }
}

async fn handle_local_mux_connection_with_cid(
    mut local: TcpStream,
    mux_pool: ClientMuxPool,
    cid: u64,
) -> Result<(), ClientRuntimeError> {
    tune_tcp_stream(&local)?;
    let request = accept_local_socks_connect(&mut local).await?;
    tracing::debug!(
        cid,
        task_name = "client-mux-connection",
        "accepted SOCKS connection for mux session"
    );
    let (local_read, local_write) = local.into_split();
    relay_mux_stream(
        request.host,
        request.port,
        local_read,
        local_write,
        &mux_pool,
        cid,
    )
    .await
}

/// Relays one already-accepted local stream to `host:port` over a pooled mux
/// session. The SOCKS5 adapter above and the embedding API share this code, so
/// both produce the same frames and records for the same application bytes.
pub(crate) async fn relay_mux_stream<L, W>(
    host: String,
    port: u16,
    mut local_read: L,
    local_write: W,
    mux_pool: &ClientMuxPool,
    cid: u64,
) -> Result<(), ClientRuntimeError>
where
    L: LocalReader,
    W: LocalWriter,
{
    let mut local_write = Some(local_write);
    let mut connect_request: Option<ConnectRequest> = None;
    let mut retried = false;

    let (mux, stream_permit, stream_id, frame_tx, outcome_rx, cancel_tx, upload_abort_rx) = loop {
        // Reserve a substream slot on a session that has one free, opening a new
        // session if every existing session is saturated. The permit is held for the
        // whole connection: it bounds each session to `max_concurrent_streams`
        // substreams WITHOUT capping the client's total concurrent connections.
        let (mux, stream_permit) = mux_pool.acquire().await?;
        let req = match connect_request.take() {
            Some(existing) => existing,
            None => {
                let initial_payload_cap =
                    MuxFrame::max_open_initial_payload_len(&host, mux.chunk_size);
                let initial_payload =
                    initial_payload::read_initial_payload(&mut local_read, initial_payload_cap)
                        .await
                        .map_err(ClientRuntimeError::Io)?;
                ConnectRequest {
                    host: host.clone(),
                    port,
                    initial_payload,
                }
            }
        };

        // QUIC fast plane: open a dedicated bidi for this substream and relay it
        // natively (its own per-substream codec), independent of every other substream.
        if let MuxCarrier::Quic {
            conn,
            session_keys,
            traffic,
            authority,
            accept_language,
            ..
        } = &mux.carrier
        {
            if conn.is_closed()
                || conn.relay_failed()
                || mux_pool.signals.current_epoch() != mux.epoch
            {
                mux_pool.observe_relay_path_stall(conn, mux.epoch);
                drop(stream_permit);
                drop(mux);
                if !retried && !mux_pool.is_shut_down() {
                    tracing::debug!(
                        cid,
                        "pooled QUIC mux carrier died before Open; retrying on a fresh session"
                    );
                    connect_request = Some(req);
                    retried = true;
                    continue;
                }
                abort_local_writer(&mut local_write);
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "QUIC mux carrier closed before Open",
                )
                .into());
            }
            let _stream_permit = stream_permit;
            return client_mux_quic_substream(
                local_read,
                local_write.take().expect("local_write present"),
                conn.clone(),
                session_keys,
                *traffic,
                req,
                authority,
                accept_language.as_deref(),
                cid,
                mux_pool,
                mux.epoch,
            )
            .await;
        }

        // TCP path: serialize this substream's frames onto the shared record stream.
        let MuxCarrier::Tcp {
            uplink,
            register_tx,
            ..
        } = &mux.carrier
        else {
            unreachable!("QUIC carrier handled above");
        };
        let connect_payload = req.encode()?;

        // Wait for BOTH writer and reader queue capacity before consuming
        // `local_write` or queuing `Open`: if a pooled session died before
        // `Open` is committed, retry ONCE on a fresh session with the exact
        // same `ConnectRequest` (`initial_payload`) and untouched `local_write`.
        let open_slot = match uplink.control.reserve().await {
            Ok(slot) => slot,
            Err(err) => {
                if !retried && !mux_pool.is_shut_down() {
                    tracing::debug!(
                        cid,
                        "pooled TCP mux writer died before Open; retrying on a fresh session"
                    );
                    connect_request = Some(req);
                    retried = true;
                    continue;
                }
                abort_local_writer(&mut local_write);
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()).into());
            }
        };
        let register_slot = match register_tx.reserve().await {
            Ok(slot) => slot,
            Err(_) => {
                drop(open_slot);
                if !retried && !mux_pool.is_shut_down() {
                    tracing::debug!(
                        cid,
                        "pooled TCP mux reader died before Open; retrying on a fresh session"
                    );
                    connect_request = Some(req);
                    retried = true;
                    continue;
                }
                abort_local_writer(&mut local_write);
                return Err(
                    io::Error::new(io::ErrorKind::BrokenPipe, "client mux reader is gone").into(),
                );
            }
        };
        if uplink.is_closed()
            || register_tx.is_closed()
            || mux_pool.signals.current_epoch() != mux.epoch
        {
            drop(register_slot);
            drop(open_slot);
            if !retried && !mux_pool.is_shut_down() {
                tracing::debug!(
                    cid,
                    "pooled TCP mux carrier closed before Open; retrying on a fresh session"
                );
                connect_request = Some(req);
                retried = true;
                continue;
            }
            abort_local_writer(&mut local_write);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client mux carrier closed before Open",
            )
            .into());
        }

        // The application's first bytes are in `connect_payload` now; do not
        // hold a second copy for as long as the stream lives.
        drop(req);
        let stream_id = next_mux_stream_id(&mux.next_stream_id);
        let open_frame = MuxFrame {
            stream_id,
            kind: MuxFrameKind::Open,
            payload: connect_payload,
        };
        let stream_permit = Arc::new(stream_permit);
        let (frame_tx, data_rx) = uplink.new_byte_stream_channel(Some(Arc::clone(&stream_permit)));
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (upload_abort_tx, upload_abort_rx) = oneshot::channel();
        // Synchronous, non-yielding commit: register the download half with the
        // reader BEFORE announcing the stream, so an immediate server response
        // can never race ahead of the write half.
        register_slot.send(ClientStreamControl::Register(ClientStreamRegistration {
            stream_id,
            local_write: MuxDownloadWriter::new(local_write.take().expect("local_write present")),
            outcome_tx,
            epoch: Some((mux_pool.signals.epoch.subscribe(), mux.epoch)),
            cancel_rx: Some(cancel_rx),
            upload_abort_tx: Some(upload_abort_tx),
        }));
        open_slot.send(ClientUplinkControl::Open {
            frame: open_frame,
            data_rx,
        });
        break (
            mux,
            stream_permit,
            stream_id,
            frame_tx,
            outcome_rx,
            cancel_tx,
            upload_abort_rx,
        );
    };

    let MuxCarrier::Tcp {
        uplink,
        register_tx,
        payload_pool,
    } = &mux.carrier
    else {
        unreachable!("QUIC carrier returned above");
    };
    // From here the stream exists on both ends. If the caller drops this future
    // (an embedder cancelling a flow), the guard still resets the server side,
    // cancels any detached local writer shutdown, releases the reader's
    // download half, and holds `stream_permit` until PurgeAndReset/Deregister
    // are enqueued so a waiting Open cannot jump ahead of Reset on the wire.
    let mut teardown = MuxStreamTeardown::armed(
        uplink.clone(),
        register_tx.clone(),
        stream_id,
        Some(cancel_tx),
        Some(stream_permit),
    );

    let upload_reset_queued = AtomicBool::new(false);
    let upload = client_mux_upload_loop(
        local_read,
        frame_tx,
        stream_id,
        mux.chunk_size,
        cid,
        payload_pool.clone(),
        if mux_pool.traffic.max_delay_ms == 0 {
            CLIENT_TCP_MUX_TAIL_HOLD
        } else {
            Duration::ZERO
        },
        mux_pool
            .limits
            .read_buffer_len(MuxFrame::max_payload_len(mux.chunk_size)),
        &upload_reset_queued,
    );
    let download = client_mux_await_download(outcome_rx, cid);
    // Wait for BOTH halves. A clean server Fin (DownloadOutcome::Fin -> Ok)
    // resolves the download future but must NOT cancel the upload: the local app
    // may still be sending (TCP half-close), and the server deliberately keeps
    // its client->target write half open on Fin. Once download finishes cleanly,
    // keep draining the upload until local EOF while also waking promptly if the
    // server later sends Reset for this stream or the carrier closes.
    let relay = async {
        let mut upload = std::pin::pin!(upload);
        let mut download = std::pin::pin!(download);
        enum FirstDone {
            Upload(Result<(), ClientRuntimeError>),
            Download(Result<(), ClientRuntimeError>),
        }
        let first = tokio::select! {
            res = &mut upload => FirstDone::Upload(res),
            res = &mut download => FirstDone::Download(res),
        };
        match first {
            FirstDone::Upload(Err(err)) | FirstDone::Download(Err(err)) => Err(err),
            FirstDone::Upload(Ok(())) => download.await,
            FirstDone::Download(Ok(())) => {
                let upload_aborted = async {
                    if upload_abort_rx.await.is_ok() {
                        return;
                    }
                    std::future::pending::<()>().await;
                };
                tokio::select! {
                    // Check a finished upload ahead of trailing carrier closure
                    // so simultaneous Fin/close does not clobber a completed stream.
                    biased;
                    res = &mut upload => res,
                    () = upload_aborted => Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "mux stream reset or carrier ended during half-closed upload",
                    )
                    .into()),
                    () = uplink.closed() => Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "TCP mux carrier closed during half-closed upload",
                    )
                    .into()),
                }
            }
        }
    };
    let mut epoch = mux_pool.signals.epoch.subscribe();
    let result = tokio::select! {
        biased;
        // After a clean download FIN there is no writer task left to report
        // retirement. The remaining upload can be parked on the local reader.
        () = epoch_left(&mut epoch, mux.epoch) => {
            teardown.cancel_download();
            teardown.disarm();
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TCP mux carrier retired").into());
        }
        res = relay => res,
    };

    // Tear the stream down on both ends so it cannot leak when it ended without a
    // server Fin/Reset (e.g. the local upload half errored before a clean Fin).
    // On error, delegate PurgeAndReset/Deregister to `MuxStreamTeardown::drop`
    // (which uses non-blocking `try_send` and spawns a bounded detached task
    // holding `stream_permit` only when a channel is full) so callers never
    // block up to `CLIENT_MUX_WRITE_STALL_TIMEOUT` behind a stalling carrier.
    if result.is_err() {
        teardown.cancel_download();
        if upload_reset_queued.load(Ordering::Acquire) {
            teardown.clear_reset();
        }
        if mux_pool.signals.current_epoch() != mux.epoch {
            teardown.disarm();
        }
        return result;
    }
    teardown.clear_reset();
    let _ = register_tx
        .send(ClientStreamControl::Deregister(stream_id))
        .await;
    teardown.disarm();
    result
}

fn next_mux_stream_id(next: &AtomicU32) -> u32 {
    // The counter starts odd and advances by 2, so values are already odd; the
    // `| 1` is a belt-and-suspenders guard that pins the client-odd id parity
    // even if the seed is ever changed to an even value.
    next.fetch_add(2, Ordering::Relaxed) | 1
}

struct MuxStreamTeardownChannels {
    uplink: ClientMuxUplink,
    register_tx: mpsc::Sender<ClientStreamControl>,
    stream_id: u32,
    cancel_tx: Option<oneshot::Sender<()>>,
    send_reset: bool,
    stream_permit: Option<Arc<MuxStreamPermit>>,
}

/// Resets and deregisters an announced TCP-mux stream whose owning future was
/// dropped before its own teardown ran. Disarmed on every path that tears the
/// stream down itself, so the CLI (which never cancels a stream) is unaffected.
struct MuxStreamTeardown {
    channels: Option<MuxStreamTeardownChannels>,
}

impl MuxStreamTeardown {
    fn armed(
        uplink: ClientMuxUplink,
        register_tx: mpsc::Sender<ClientStreamControl>,
        stream_id: u32,
        cancel_tx: Option<oneshot::Sender<()>>,
        stream_permit: Option<Arc<MuxStreamPermit>>,
    ) -> Self {
        Self {
            channels: Some(MuxStreamTeardownChannels {
                uplink,
                register_tx,
                stream_id,
                cancel_tx,
                send_reset: true,
                stream_permit,
            }),
        }
    }

    fn cancel_download(&mut self) {
        if let Some(channels) = &mut self.channels {
            drop(channels.cancel_tx.take());
        }
    }

    fn clear_reset(&mut self) {
        if let Some(channels) = &mut self.channels {
            channels.send_reset = false;
        }
    }

    fn disarm(&mut self) {
        self.channels = None;
    }
}

impl Drop for MuxStreamTeardown {
    fn drop(&mut self) {
        let Some(MuxStreamTeardownChannels {
            uplink,
            register_tx,
            stream_id,
            cancel_tx,
            send_reset,
            stream_permit,
        }) = self.channels.take()
        else {
            return;
        };
        drop(cancel_tx);
        // Once PurgeAndReset is queued, no later Open can overtake it, so the slot is
        // free although the scheduler still holds the stream's queue. Without it, the
        // stream's last frame is in that queue, which then frees the slot.
        let release = move || {
            if let Some(permit) = stream_permit {
                permit.release();
            }
        };
        let mut pending_reset = None;
        if send_reset {
            match uplink
                .control
                .try_send(ClientUplinkControl::PurgeAndReset(stream_id))
            {
                Err(mpsc::error::TrySendError::Full(reset)) => {
                    pending_reset = Some((reset, release));
                }
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => release(),
            }
        }
        let pending_deregister =
            match register_tx.try_send(ClientStreamControl::Deregister(stream_id)) {
                Err(mpsc::error::TrySendError::Full(_)) => true,
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => false,
            };
        if pending_reset.is_none() && !pending_deregister {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            // Bounded: both sends end when the session's channels close.
            runtime.spawn(async move {
                if let Some((reset, release)) = pending_reset {
                    let _ = uplink.control.send(reset).await;
                    release();
                }
                if pending_deregister {
                    let _ = register_tx
                        .send(ClientStreamControl::Deregister(stream_id))
                        .await;
                }
            });
        }
    }
}

/// Builds the mux pool behind [`crate::embed::Client`]: no listener and no I/O
/// until the first stream (the server address resolves on first use).
#[allow(clippy::too_many_arguments)]
pub(crate) fn embedded_mux_pool(
    config: ClientConfig,
    traffic: TrafficConfig,
    udp: UdpConfig,
    psk: Zeroizing<Vec<u8>>,
    server_public: [u8; 32],
    server_identity_public: Arc<[u8]>,
    limits: ClientRelayLimits,
    cert_verifier: Option<Arc<dyn ServerCertVerifier>>,
) -> ClientMuxPool {
    let server_addr = ServerAddrResolver::deferred(&config.server_addr);
    ClientMuxPool::new(
        Arc::new(config),
        server_addr,
        traffic,
        Arc::new(udp),
        Arc::new(UdpReachability::new(UDP_BLACKHOLE_TTL)),
        Arc::new(psk),
        server_public,
        server_identity_public,
    )
    .with_embedding(limits, cert_verifier)
}

/// Next connection id for log correlation, shared with the SOCKS listener.
pub(crate) fn next_client_connection_id() -> u64 {
    NEXT_CLIENT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed)
}

/// Why a UDP association could not be opened.
#[derive(Debug)]
pub(crate) enum UdpOpenError {
    /// The peer gave no usable PX1A status for this attempt.
    Unsupported,
    /// The server refused this association (capacity, resolution, policy, socket).
    Refused,
    Runtime(ClientRuntimeError),
}

impl From<ClientRuntimeError> for UdpOpenError {
    fn from(err: ClientRuntimeError) -> Self {
        Self::Runtime(err)
    }
}

/// Why a datagram was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpSendError {
    /// Larger than one DATA frame can carry on this session.
    TooLarge(usize),
    /// The association or its session has ended.
    Closed,
}

/// Client side of one `PX1A` datagram stream (SPEC §6.7) on a TCP-mux session.
pub(crate) struct ClientUdpAssociation {
    stream_id: u32,
    uplink: ClientMuxUplink,
    data_tx: ClientMuxStreamTx,
    register_tx: mpsc::Sender<ClientStreamControl>,
    events: mpsc::Receiver<DownloadEvent>,
    terminal: StreamTerminal,
    payload_pool: MuxPayloadPool,
    max_datagram: usize,
    dropped_inbound: Arc<AtomicU64>,
    dropped_outbound: AtomicU64,
    /// Bounds the session's streams like any CONNECT stream.
    slot: Option<Arc<MuxStreamPermit>>,
    finished: bool,
}

impl ClientMuxPool {
    /// Opens a UDP association toward `host:port` (SPEC §6.7) on a pooled
    /// session. `queue` bounds the datagrams buffered toward the caller; beyond
    /// it the shared reader drops instead of waiting.
    pub(crate) async fn open_udp(
        &self,
        host: String,
        port: u16,
        queue: usize,
    ) -> Result<ClientUdpAssociation, UdpOpenError> {
        let request = UdpAssociateRequest { host, port }
            .encode()
            .map_err(|err| ClientRuntimeError::Io(io::Error::other(err.to_string())))?;
        // PX1A needs an authenticated TCP mux, even while QUIC handles bytes.
        // Reserve both writer and reader slots before sending `OPEN`: if a
        // pooled session died beforehand, retry once on a fresh session while
        // still sending the association's `OPEN` request strictly once.
        let mut retried = false;
        let (mux, slot, stream_id, data_tx, events, terminal, dropped_inbound) = loop {
            let (mux, slot) = self.acquire_slot(true).await?;
            let MuxCarrier::Tcp {
                uplink,
                register_tx,
                ..
            } = &mux.carrier
            else {
                return Err(UdpOpenError::Unsupported);
            };
            let open_slot = match uplink.control.reserve().await {
                Ok(permit) => permit,
                Err(err) => {
                    if !retried && !self.is_shut_down() {
                        retried = true;
                        continue;
                    }
                    return Err(ClientRuntimeError::Io(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        err.to_string(),
                    ))
                    .into());
                }
            };
            let register_slot = match register_tx.reserve().await {
                Ok(permit) => permit,
                Err(_) => {
                    drop(open_slot);
                    if !retried && !self.is_shut_down() {
                        retried = true;
                        continue;
                    }
                    return Err(ClientRuntimeError::Io(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "client mux reader is gone",
                    ))
                    .into());
                }
            };
            if uplink.is_closed()
                || register_tx.is_closed()
                || self.signals.current_epoch() != mux.epoch
            {
                drop(register_slot);
                drop(open_slot);
                if !retried && !self.is_shut_down() {
                    retried = true;
                    continue;
                }
                return Err(ClientRuntimeError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "client mux carrier closed before UDP Open",
                ))
                .into());
            }
            let stream_id = next_mux_stream_id(&mux.next_stream_id);
            let slot = Arc::new(slot);
            let (data_tx, data_rx) = uplink.new_udp_stream_channel(Some(Arc::clone(&slot)));
            let (events_tx, events) = mpsc::channel(queue.max(1));
            let terminal = StreamTerminal::new();
            let dropped_inbound = Arc::new(AtomicU64::new(0));
            register_slot.send(ClientStreamControl::RegisterDatagrams(
                ClientDatagramRegistration {
                    stream_id,
                    events: events_tx,
                    terminal: terminal.clone(),
                    dropped: Arc::clone(&dropped_inbound),
                },
            ));
            open_slot.send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id,
                    kind: MuxFrameKind::Open,
                    payload: request,
                },
                data_rx,
            });
            break (
                mux,
                slot,
                stream_id,
                data_tx,
                events,
                terminal,
                dropped_inbound,
            );
        };
        let MuxCarrier::Tcp {
            uplink,
            register_tx,
            payload_pool,
        } = &mux.carrier
        else {
            unreachable!("TCP carrier verified above");
        };
        let mut association = ClientUdpAssociation {
            stream_id,
            uplink: uplink.clone(),
            data_tx,
            register_tx: register_tx.clone(),
            events,
            terminal,
            payload_pool: payload_pool.clone(),
            max_datagram: MuxFrame::max_payload_len(mux.chunk_size),
            dropped_inbound,
            dropped_outbound: AtomicU64::new(0),
            slot: Some(slot),
            finished: false,
        };
        match timeout(CLIENT_ESTABLISH_TIMEOUT, association.events.recv()).await {
            Ok(Some(DownloadEvent(status))) => match UdpAssociateStatus::decode(&status) {
                Ok(UdpAssociateStatus::Accepted) => Ok(association),
                Ok(UdpAssociateStatus::Refused) => Err(UdpOpenError::Refused),
                Err(_) => Err(UdpOpenError::Unsupported),
            },
            // The stream ended before any status.
            Ok(None) if !mux.is_reusable() => Err(ClientRuntimeError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "client mux session ended",
            ))
            .into()),
            Ok(None) => {
                // Legacy peers can also close the stream without a status when
                // temporarily full. Classify just this attempt.
                association.finished = true;
                Err(UdpOpenError::Unsupported)
            }
            Err(_) => Err(ClientRuntimeError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "server did not answer the UDP association in time",
            ))
            .into()),
        }
    }
}

impl ClientUdpAssociation {
    /// Largest datagram this association can carry (one DATA frame payload).
    pub(crate) fn max_datagram_len(&self) -> usize {
        self.max_datagram
    }

    /// Queues one datagram without waiting. `Ok(false)` when it was dropped
    /// because the association's send queue is full (UDP semantics) or it is
    /// empty (a zero-length datagram cannot be framed).
    pub(crate) fn send(&self, datagram: &[u8]) -> Result<bool, UdpSendError> {
        if datagram.len() > self.max_datagram {
            self.dropped_outbound.fetch_add(1, Ordering::Relaxed);
            return Err(UdpSendError::TooLarge(self.max_datagram));
        }
        if self.finished || self.terminal.is_set() || self.uplink.is_closed() {
            return Err(UdpSendError::Closed);
        }
        if datagram.is_empty() {
            self.dropped_outbound.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        match self.data_tx.try_reserve() {
            Ok(permit) => {
                permit.send(MuxFrame {
                    stream_id: self.stream_id,
                    kind: MuxFrameKind::Data,
                    payload: self.payload_pool.take_filled(datagram),
                });
                Ok(true)
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                self.dropped_outbound.fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
            Err(mpsc::error::TrySendError::Closed(())) => Err(UdpSendError::Closed),
        }
    }

    /// Waits for the next datagram and copies it into `buf`, returning its full
    /// length; a longer datagram is truncated to `buf` (as `recv(2)` does).
    /// `Ok(None)` once the association has ended.
    pub(crate) async fn recv(&mut self, buf: &mut [u8]) -> Option<usize> {
        let DownloadEvent(datagram) = self.events.recv().await?;
        let copied = datagram.len().min(buf.len());
        buf[..copied].copy_from_slice(&datagram[..copied]);
        Some(datagram.len())
    }

    /// Datagrams dropped toward the caller (queue full) and toward the server
    /// (send queue full, oversize, or empty).
    pub(crate) fn dropped(&self) -> (u64, u64) {
        (
            self.dropped_inbound.load(Ordering::Relaxed),
            self.dropped_outbound.load(Ordering::Relaxed),
        )
    }

    /// Ends the association cleanly: `FIN` to the server, which answers `FIN`.
    pub(crate) async fn close(mut self) {
        // Keep Drop armed in case cancellation interrupts either send.
        let _ = self
            .data_tx
            .send(MuxFrame {
                stream_id: self.stream_id,
                kind: MuxFrameKind::Fin,
                payload: Vec::new(),
            })
            .await;
        let _ = self
            .register_tx
            .send(ClientStreamControl::Deregister(self.stream_id))
            .await;
        self.finished = true;
        drop(self.slot.take());
    }
}

impl Drop for ClientUdpAssociation {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // Dropped without `close`: reset the server side and release the reader's
        // route, holding the stream slot until PurgeAndReset/Deregister are queued.
        drop(MuxStreamTeardown::armed(
            self.uplink.clone(),
            self.register_tx.clone(),
            self.stream_id,
            None,
            self.slot.take(),
        ));
    }
}

struct QuicMuxStreamTeardown<'a> {
    conn: &'a crate::transport::udp::quic::endpoint::Connection,
    stream_id: u64,
    armed: bool,
}

impl Drop for QuicMuxStreamTeardown<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.conn.abort_stream(self.stream_id, 0u32.into());
        }
    }
}

/// [`relay_quic_substream`] on the heap. Its state is several times that of the TCP
/// path, and [`relay_mux_stream`] would otherwise reserve it in every stream.
#[allow(clippy::too_many_arguments)]
async fn client_mux_quic_substream<L, W>(
    local_read: L,
    local_write: W,
    conn: crate::transport::udp::quic::endpoint::Connection,
    session_keys: &SessionKeys,
    traffic: TrafficConfig,
    connect_request: ConnectRequest,
    authority: &str,
    accept_language: Option<&str>,
    cid: u64,
    mux_pool: &ClientMuxPool,
    birth: u64,
) -> Result<(), ClientRuntimeError>
where
    L: LocalReader,
    W: LocalWriter,
{
    Box::pin(relay_quic_substream(
        local_read,
        local_write,
        conn,
        session_keys,
        traffic,
        connect_request,
        authority,
        accept_language,
        cid,
        mux_pool,
        birth,
    ))
    .await
}

/// Relays one mux substream over its OWN QUIC bidi (native multiplexing). Opens a
/// fresh bidi on the shared connection, derives a per-substream record codec keyed
/// by the bidi's wire stream id (so the server derives the matching codec from the
/// id it sees on `accept_bi`), seals the `ConnectRequest` as the first record, then
/// runs the upload/download loops over the H3 DATA-frame legs — identical record
/// carrier to the single-Connect QUIC relay, just one per substream. Teardown is
/// per-stream: a clean finish on the send half, a `RESET_STREAM` on error.
#[allow(clippy::too_many_arguments)]
async fn relay_quic_substream<L, W>(
    local_read: L,
    local_write: W,
    conn: crate::transport::udp::quic::endpoint::Connection,
    session_keys: &SessionKeys,
    traffic: TrafficConfig,
    connect_request: ConnectRequest,
    authority: &str,
    accept_language: Option<&str>,
    cid: u64,
    mux_pool: &ClientMuxPool,
    birth: u64,
) -> Result<(), ClientRuntimeError>
where
    L: LocalReader,
    W: LocalWriter,
{
    use crate::transport::udp::h3::{
        read_business_response_headers, write_business_request_headers,
    };
    use crate::transport::udp::quic::mux::client_substream_codecs;

    // Open the dedicated bidi and derive its per-substream codecs from the wire
    // stream id (both ends observe the same id for this bidi).
    let (send, mut recv) = conn.open_bi();
    let stream_id = send.id();
    let mut teardown = QuicMuxStreamTeardown {
        conn: &conn,
        stream_id,
        armed: true,
    };
    let (mut seal_to_server, open_from_server) =
        client_substream_codecs(session_keys, traffic, stream_id)
            .map_err(|err| io::Error::other(err.to_string()))?;
    let chunk_size = max_plaintext_len(traffic.max_padding);

    let mut server_write = H3DataFrameLegWriter(send);
    let connect_payload = connect_request.encode()?;
    let connect_record = seal_to_server
        .seal(&connect_payload, &mut OsRng)
        .map_err(|err| io::Error::other(err.to_string()))?;
    seal_to_server.set_tls_in_tls_shaping(traffic.tls_in_tls_shaping);
    if crate::traffic::TlsInTlsShaper::looks_like_tls_client_hello(&connect_request.initial_payload)
    {
        seal_to_server.note_initial_inner_tls_client_hello();
    }
    // Both request writes and the response read share one deadline, including
    // time spent waiting for stream credit and for the target to connect.
    let open_deadline = tokio::time::Instant::now() + CLIENT_ESTABLISH_TIMEOUT;
    let check_open = |outcome: Result<io::Result<()>, tokio::time::error::Elapsed>| {
        outcome.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "mux-over-QUIC substream Open timed out",
            )
        })?
    };

    let limits = mux_pool.limits;
    let activity: ClientRelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
    // Cover profile from config, exactly like the single-Connect QUIC path: when
    // cover is disabled (the default) the upload loop is a plain copy; when enabled
    // each substream shapes its own upload, consistent with per-bidi independence.
    let cover = CoverTrafficProfile::from_config(traffic);
    let mut local_write = Some(local_write);
    let relay = async {
        check_open(
            tokio::time::timeout_at(open_deadline, async {
                write_business_request_headers(&mut server_write.0, authority, accept_language)
                    .await?;
                server_write.write_records(&connect_record).await
            })
            .await,
        )?;

        let (response_ready, mut wait_response) = oneshot::channel();
        let upload_activity = activity.clone();
        let upload = async move {
            let mut local_read = local_read;
            let mut local_buf = vec![0_u8; limits.unheld_read_buffer_len(chunk_size)];
            if cover.is_enabled() {
                wait_response.await.map_err(io::Error::other)?;
            } else {
                // Open is already on this authenticated bidi. Let one request
                // batch follow it while the response travels independently.
                // Cap bytes taken from the app before response validation.
                const MAX_UPLOAD_BEFORE_RESPONSE: usize = 32 * 1024;
                let cap = local_buf.len().min(MAX_UPLOAD_BEFORE_RESPONSE);
                let early_read = tokio::select! {
                    biased;
                    ready = &mut wait_response => {
                        ready.map_err(io::Error::other)?;
                        None
                    }
                    read = local_read.read(&mut local_buf[..cap]) => Some(read?),
                };
                if let Some(n) = early_read {
                    if n > 0 {
                        bump_client_relay_activity(&upload_activity);
                        let n = local_read.drain_ready(&mut local_buf[..cap], n)?;
                        for chunk in local_buf[..n].chunks(chunk_size) {
                            let record = seal_to_server
                                .seal(chunk, &mut OsRng)
                                .map_err(|err| io::Error::other(err.to_string()))?;
                            server_write.write_records(&record).await?;
                        }
                    }
                    wait_response.await.map_err(io::Error::other)?;
                    if n == 0 {
                        // The early read already observed EOF. Finish this half
                        // without polling the local reader again.
                        let _ = server_write.shutdown().await;
                        return Ok(seal_to_server);
                    }
                }
            }
            client_upload_loop(
                local_read,
                server_write,
                seal_to_server,
                local_buf,
                cover,
                upload_activity,
                cid,
                limits,
            )
            .await
        };
        let download = async {
            check_open(
                tokio::time::timeout_at(open_deadline, read_business_response_headers(&mut recv))
                    .await,
            )?;
            let _ = response_ready.send(());
            client_download_loop(
                H3DataFrameLegReader::buffered(recv),
                &mut local_write,
                open_from_server,
                activity.clone(),
                cid,
                limits,
            )
            .await
        };
        tokio::try_join!(upload, download)
    };
    let outcome = tokio::select! {
        () = conn.wait_relay_failure() => None,
        joined = relay => Some(joined),
        _ = client_relay_idle_watchdog(activity.clone(), client_relay_idle_timeout()) => {
            tracing::debug!(cid, stream_id, "client mux-over-QUIC substream idle backstop reached");
            None
        }
    };
    if conn.relay_failed() {
        mux_pool.observe_relay_path_stall(&conn, birth);
        abort_local_writer(&mut local_write);
        return Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "QUIC mux carrier failed during relay",
        )
        .into());
    }
    match outcome {
        Some(Ok(_)) => {
            // Both relay halves exchanged clean FINs. Every other exit, including
            // cancellation, drops the guard and aborts both halves of the bidi.
            teardown.armed = false;
            Ok(())
        }
        Some(Err(err)) => {
            // Open or application bytes may already have reached the target.
            abort_local_writer(&mut local_write);
            Err(err)
        }
        None => {
            abort_local_writer(&mut local_write);
            Ok(())
        }
    }
}

async fn handle_local_connection_with_cid(
    mut local: TcpStream,
    context: ClientConnectionContext<'_>,
    cid: u64,
) -> Result<(), ClientRuntimeError> {
    tune_tcp_stream(&local)?;
    // Cold first use pays establishment latency. A malformed or stalled local
    // SOCKS client must not cause authenticated TCP/QUIC carrier traffic.
    let request = accept_local_socks_connect(&mut local).await?;
    let ClientConnectionContext {
        config,
        server_addr,
        traffic,
        udp,
        reachability,
        psk,
        server_public,
        server_identity_public,
    } = context;
    tracing::debug!(
        cid,
        task_name = "client-connection",
        "accepted SOCKS connection"
    );
    // Establish exactly the carrier needed by this validated request. Idle
    // authenticated spares expose additional flows without carrying user data.
    let server_session_task = {
        let speculative_config = config.clone();
        let speculative_server_addr = server_addr.clone();
        let speculative_udp = udp.clone();
        let speculative_reachability = Arc::clone(&reachability);
        // Wrap the speculative-path PSK copy in Zeroizing so it is wiped when the
        // spawned task drops, matching the canonical PSK and the mux pool
        // (which keeps Arc<Zeroizing<Vec<u8>>>); a bare Arc<[u8]> would leave
        // a plaintext PSK copy un-wiped on this single-connect path.
        let speculative_psk = Arc::new(Zeroizing::new(psk.to_vec()));
        let speculative_server_public = *server_public;
        let speculative_server_identity_public = server_identity_public.clone();
        tokio::spawn(async move {
            establish_authenticated_data_session_with_resolver(
                &speculative_server_addr,
                &speculative_config,
                traffic,
                &speculative_udp,
                &speculative_reachability,
                speculative_psk.as_slice(),
                &speculative_server_public,
                speculative_server_identity_public,
                None,
                None,
            )
            .await
        })
    };
    // A failed initial-payload read OR cancellation of this future must abort
    // this establishment task: dropping its JoinHandle alone would detach a
    // live TCP/QUIC handshake.
    struct AbortOnDrop(Option<tokio::task::AbortHandle>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                handle.abort();
            }
        }
    }
    let mut session_abort = AbortOnDrop(Some(server_session_task.abort_handle()));
    let chunk_size = max_plaintext_len(traffic.max_padding);
    // Reserve 1 byte for the single-stream TCP authenticated-EOF capability trailer.
    let initial_payload_cap =
        ConnectRequest::max_initial_payload_len(&request.host, chunk_size.saturating_sub(1));
    // Keep the zero-RTT-style initial payload capture, but hide its small wait
    // behind the remote TCP/TLS setup instead of putting it on the critical path.
    let initial_payload_fut = async {
        initial_payload::read_initial_payload(&mut local, initial_payload_cap)
            .await
            .map_err(ClientRuntimeError::Io)
    };
    let server_session_fut = async {
        server_session_task
            .await
            .map_err(ClientRuntimeError::BlockingTask)?
    };
    let (initial_payload, (mut server, mut data_session, retained_quic)) =
        tokio::try_join!(initial_payload_fut, server_session_fut)?;
    session_abort.0 = None;
    let initial_inner_tls_ch =
        crate::traffic::TlsInTlsShaper::looks_like_tls_client_hello(&initial_payload);
    let connect_request = ConnectRequest {
        host: request.host,
        port: request.port,
        initial_payload,
    };
    let connect_plaintext_len =
        connect_request.encoded_len() + usize::from(retained_quic.is_none());
    let connect_record = if retained_quic.is_some() {
        data_session.build_connect_record(connect_request, &mut OsRng)?
    } else {
        data_session.build_connect_record_with_auth_eof(connect_request, &mut OsRng)?
    };
    log_outer_write(
        cid,
        "client->server",
        "client-handshake",
        connect_plaintext_len,
        &connect_record,
    );
    server.write_all(&connect_record).await?;

    let (local_read, local_write) = local.into_split();
    let (server_read, server_write) = server.into_split();
    ClientRelay {
        local_read,
        local_write,
        server_read,
        server_write,
        data_session,
        chunk_size,
        cover: CoverTrafficProfile::from_config(traffic),
        tls_in_tls_shaping: traffic.tls_in_tls_shaping,
        initial_inner_tls_ch,
        retained_quic,
        reachability,
        cid,
    }
    .run()
    .await
}

pub(crate) async fn establish_authenticated_data_session(
    config: &ClientConfig,
    traffic: TrafficConfig,
    udp: &UdpConfig,
    psk: &[u8],
    server_public: &[u8; 32],
    server_identity_public: &[u8],
) -> Result<(TcpStream, ClientDataSession, Option<SpeedQuicCarrier>), ClientRuntimeError> {
    let server_addr = ServerAddrResolver::new(&config.server_addr).await?;
    let server_identity_public =
        Arc::<[u8]>::from(server_identity_public.to_vec().into_boxed_slice());
    // One-shot seam (speed test): a fresh breaker just means this single
    // establishment probes normally, exactly as before this slice.
    let reachability = UdpReachability::new(UDP_BLACKHOLE_TTL);
    let (server, data_session, retained_quic) = establish_authenticated_data_session_with_resolver(
        &server_addr,
        config,
        traffic,
        udp,
        &reachability,
        psk,
        server_public,
        server_identity_public,
        None,
        None,
    )
    .await?;
    // The speed test measures TCP always (over `server`), and QUIC additionally
    // when the probe Verified: hand the retained QUIC bidi to the caller as a
    // `SpeedQuicCarrier` so it can run a second measurement on the SAME bidi the
    // relay would use, then close it. With udp off / probe not Verified this is
    // `None` and the speed test runs TCP-only, byte-identical to before.
    let speed_quic = retained_quic.map(|retained| {
        let RetainedClientQuic {
            endpoint,
            conn,
            h3_control,
            relay_send,
            relay_recv,
        } = retained;
        conn.enable_large_stream_windows(relay_send.id());
        SpeedQuicCarrier {
            endpoint,
            conn,
            h3_control,
            relay_send,
            relay_recv,
        }
    });
    Ok((server, data_session, speed_quic))
}

/// A QUIC fast-plane connection the client has retained for the data relay after
/// a Verified probe, together with the client `Endpoint` that owns it and the
/// HTTP/3 stream set established during the probe. ALL of these must stay alive
/// for the relay's whole duration: dropping the last `Connection` handle
/// application-closes the connection, dropping the `Endpoint` stops driving its
/// I/O, and the control/encoder streams must stay open per RFC 9114 §6.2.1. The
/// request bidi (`relay_send`/`relay_recv`) carried the probe round-trip and now
/// continues to carry the relay (DATA-framed). Carried through the session seam to
/// `ClientRelay`.
struct RetainedClientQuic {
    endpoint: crate::transport::udp::quic::endpoint::Endpoint,
    conn: crate::transport::udp::quic::endpoint::Connection,
    /// HTTP/3 control + encoder uni streams, held open for the connection's life.
    h3_control: crate::transport::udp::h3::H3ControlStreams,
    /// The request bidi's send/recv halves. The probe round-trip already ran on
    /// this stream (HEADERS + DATA); the relay continues on the SAME stream.
    relay_send: crate::transport::udp::quic::endpoint::SendStream,
    relay_recv: crate::transport::udp::quic::endpoint::RecvStream,
}

/// A retained QUIC fast-plane connection handed to the speed test so it can
/// measure the SAME single-Connect QUIC bidi the relay would use. The probe ran
/// over this bidi (`relay_send`/`relay_recv`); the speed transfer continues on it,
/// DATA-framed (identical carrier to [`ClientRelay`]'s QUIC path). [`Self::into_legs`]
/// splits it into the relay legs plus a [`SpeedQuicKeepAlive`] guard that holds the
/// endpoint, connection, and H3 control streams alive for the measurement and
/// application-closes them via [`SpeedQuicKeepAlive::close`] when done.
pub(crate) struct SpeedQuicCarrier {
    endpoint: crate::transport::udp::quic::endpoint::Endpoint,
    conn: crate::transport::udp::quic::endpoint::Connection,
    h3_control: crate::transport::udp::h3::H3ControlStreams,
    relay_send: crate::transport::udp::quic::endpoint::SendStream,
    relay_recv: crate::transport::udp::quic::endpoint::RecvStream,
}

impl SpeedQuicCarrier {
    /// The QUIC bidi's wire stream id — the derivation input for the QUIC-run's
    /// independent codec (both ends observe the same id, mirroring mux-over-QUIC).
    pub(crate) fn stream_id(&self) -> u64 {
        self.relay_send.id()
    }

    /// Split into the H3 relay legs plus a keep-alive guard that owns the endpoint,
    /// connection, and H3 control streams for the measurement's duration.
    pub(crate) fn into_legs(
        self,
    ) -> (
        crate::transport::leg::H3DataFrameLegWriter,
        crate::transport::leg::H3DataFrameLegReader,
        SpeedQuicKeepAlive,
    ) {
        let SpeedQuicCarrier {
            endpoint,
            conn,
            h3_control,
            relay_send,
            relay_recv,
        } = self;
        let writer = crate::transport::leg::H3DataFrameLegWriter(relay_send);
        let reader = crate::transport::leg::H3DataFrameLegReader::buffered(relay_recv);
        (
            writer,
            reader,
            SpeedQuicKeepAlive {
                endpoint,
                conn,
                _h3_control: h3_control,
            },
        )
    }
}

/// Holds the QUIC endpoint + connection + H3 control streams alive while the speed
/// test measures over the bidi legs. Closing it application-closes the connection.
pub(crate) struct SpeedQuicKeepAlive {
    endpoint: crate::transport::udp::quic::endpoint::Endpoint,
    conn: crate::transport::udp::quic::endpoint::Connection,
    _h3_control: crate::transport::udp::h3::H3ControlStreams,
}

impl SpeedQuicKeepAlive {
    /// Promptly application-closes the connection and endpoint after the QUIC speed
    /// measurement completes.
    pub(crate) fn close(self) {
        self.conn.close(0u32.into(), b"speed-done");
        self.endpoint.close(0u32.into(), b"speed-done");
    }
}

/// Outcome of the client UDP probe: the classification plus, on `Verified`, the
/// retained connection + endpoint + H3 streams to carry the relay.
struct ClientProbeResult {
    outcome: crate::transport::udp::probe::ProbeOutcome,
    /// `Some` only when `outcome` is `Verified`: the live QUIC connection + H3
    /// stream set kept alive for the data relay. `None` otherwise (everything is
    /// dropped, staying on TCP).
    retained: Option<RetainedClientQuic>,
}

/// Current Unix time in milliseconds, for `obfuscated_ticket_age` and the ticket
/// age epoch. A pre-1970 clock (impossible in practice) clamps to 0.
fn current_unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// How many path round-trips the UDP probe needs end to end: a QUIC handshake plus
/// the H3 control/request/encoder stream setup and the bidi probe round-trip add up
/// to several RTTs, so the budget must be a healthy multiple of one path RTT — a
/// fixed 300ms that equals a single transcontinental RTT is exactly the flaky-probe
/// footgun PAR-11 describes.
const UDP_PROBE_RTT_MULTIPLE: u32 = 6;

/// Derive the UDP-probe timeout from the configured floor and the observed
/// control-plane RTT (PAR-11). The result is `clamp(MULTIPLE × rtt, floor, ceiling)`,
/// so the probe scales with the path — staying at the (small) floor on a fast link
/// and growing to cover the multi-RTT probe on a high-RTT link — but NEVER exceeds the
/// server's offer-hold contract.
///
/// The server budgets `2 × probe_timeout_ms` for the carrier handoff and H3
/// exchange, starting when it sends the offer. Capping the client at
/// `1.75 × floor` leaves slack for offer propagation with paired configs.
///
/// NOTE: both budgets derive from each side's OWN `probe_timeout_ms`. The
/// server-outlasts-client property therefore holds whenever the two ends use the same
/// (or the server a larger) UDP timeout — the default and the recommended config (the
/// paired configs `plx init` writes share it). It is NOT a wire-negotiated invariant:
/// an operator who sets a SMALLER server timeout than the client could still make the
/// server time out first. The offer carries no timeout field, so the client cannot
/// know the server's value to clamp against it without a protocol change; this cap is
/// the strongest bound available client-side and strictly improves on the prior
/// uncapped `max(floor, 6×rtt)`. `config_ms` remains a hard minimum.
fn udp_probe_budget(config_ms: u16, control_rtt: std::time::Duration) -> std::time::Duration {
    let floor = std::time::Duration::from_millis(u64::from(config_ms.max(1)));
    // Ceiling = 1.75 × floor (see the matched-config note above). Adaptivity lives in
    // [floor, 1.75×floor]; an operator on a very high-RTT path raises probe_timeout_ms
    // on BOTH ends, which lifts this ceiling and the server's wait together.
    let ceiling = floor.saturating_mul(7) / 4;
    let rtt_based = control_rtt.saturating_mul(UDP_PROBE_RTT_MULTIPLE);
    rtt_based.clamp(floor, ceiling)
}

/// Probe the offered UDP fast plane within one budget covering the QUIC handshake
/// and all HTTP/3 setup. On timeout, dropping the probe future drops its endpoint
/// and stops its driver. Every failure returns a status for the PX1P response so
/// the control stream stays aligned and the relay can continue on TCP.
///
/// On verification, retain the endpoint and H3 streams so the relay continues on
/// the request bidi that carried the authenticated probe.
///
/// `sni` is the camouflage front domain (the client's REALITY SNI), used as both
/// the QUIC ClientHello server name AND the request's `:authority`; it is never
/// the literal "localhost", which would be a zero-false-positive censorship
/// signature on the wire.
async fn run_client_udp_probe(
    server: &TcpStream,
    offer: &crate::protocol::command::UdpOffer,
    reachability: &UdpReachability,
    psk: &[u8],
    server_public: &[u8; 32],
    sni: &str,
    probe_timeout: std::time::Duration,
) -> ClientProbeResult {
    timeout(
        probe_timeout,
        run_client_udp_probe_inner(
            server,
            offer,
            reachability,
            psk,
            server_public,
            sni,
            probe_timeout,
        ),
    )
    .await
    .unwrap_or(ClientProbeResult {
        outcome: crate::transport::udp::probe::ProbeOutcome::Unreachable,
        retained: None,
    })
}

async fn run_client_udp_probe_inner(
    server: &TcpStream,
    offer: &crate::protocol::command::UdpOffer,
    reachability: &UdpReachability,
    psk: &[u8],
    server_public: &[u8; 32],
    sni: &str,
    probe_timeout: std::time::Duration,
) -> ClientProbeResult {
    use crate::transport::udp::probe::ProbeOutcome;
    let failed = || ClientProbeResult {
        outcome: ProbeOutcome::Failed,
        retained: None,
    };
    let unreachable = || ClientProbeResult {
        outcome: ProbeOutcome::Unreachable,
        retained: None,
    };
    let Ok(peer) = server.peer_addr() else {
        return failed();
    };
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(endpoint) = crate::transport::udp::endpoint::bind_client_endpoint_accept_any(
        bind.parse().expect("valid wildcard bind address"),
    )
    .await
    else {
        return failed();
    };
    // Emit the covert auth marker in ClientHello.random so the server's stable-:443
    // carrier marker-terminates us (every unmarked Initial it splices to the real
    // origin). The marker binds the shared PSK to an ECDH with the server's static
    // X25519 key; an unauthenticated prober cannot forge it. Overrides the
    // accept-any default config installed by the bind helper.
    endpoint.set_default_client_config(std::sync::Arc::new(
        crate::tls::quic::ClientConfig::new(
            std::sync::Arc::new(crate::tls::quic::AcceptAnyServerCert),
            vec![crate::transport::udp::UDP_ALPN.to_vec()],
        )
        .with_marker(crate::tls::quic::QuicMarkerConfig {
            psk: zeroize::Zeroizing::new(psk.to_vec()),
            server_static_public: *server_public,
        }),
    ));
    let udp_addr = std::net::SocketAddr::new(peer.ip(), offer.udp_port);
    // 0-RTT resumption when a ticket from a prior session is cached: the connect
    // returns BEFORE the handshake completes, so the H3 control SETTINGS and the
    // probe request are sent as 0-RTT early data; we then await the handshake and
    // verify the response under the 1-RTT exporter token. Only the non-sensitive
    // probe request (a random challenge) rides 0-RTT — the relay payload waits for
    // the verified (commit-late) 1-RTT path. The cached ticket is CONSUMED on use
    // (single-use). With no ticket, a normal cold 1-RTT handshake + probe runs,
    // byte-identical to before.
    let now_ms = current_unix_millis();
    let stored_ticket = reachability.take_quic_ticket(now_ms);
    let (conn, control_send, relay_send, relay_recv, outcome) = if let Some(ticket) = stored_ticket
    {
        let Ok(conn) = endpoint
            .connect_resumption_0rtt_with_dcid(
                udp_addr,
                sni,
                ticket,
                now_ms,
                crate::transport::udp::quic::packet::ConnectionId::new(
                    &crate::transport::udp::stable::offer_dcid(&offer.offer_id),
                ),
            )
            .await
        else {
            return unreachable();
        };
        // Control SETTINGS as 0-RTT early data (same stream order as cold start).
        let Ok(control_send) = crate::transport::udp::h3::open_h3_control_stream(&conn).await
        else {
            return unreachable();
        };
        crate::transport::udp::h3::cancel_empty_request_stream(&conn);
        let (mut relay_send, mut relay_recv) = conn.open_bi();
        // Probe request (HEADERS + DATA) as 0-RTT early data — no exporter token is
        // needed to SEND it (the token only gates response verification).
        let nonce = match crate::transport::udp::probe::probe_client_send_request_early(
            &mut relay_send,
            sni,
            psk,
            &offer.offer_id,
        )
        .await
        {
            Ok(nonce) => nonce,
            Err(_) => return unreachable(),
        };
        // Await the 1-RTT handshake, then verify under the exporter token. If the
        // server rejected 0-RTT, the early data was retransmitted under 1-RTT by loss
        // recovery, so the server still has the request.
        if conn.wait_established().await.is_err() {
            return unreachable();
        }
        let outcome = crate::transport::udp::probe::probe_client_read_and_verify(
            &conn,
            &mut relay_recv,
            &nonce,
            psk,
            &offer.offer_id,
            probe_timeout,
        )
        .await
        .unwrap_or(ProbeOutcome::Failed);
        (conn, control_send, relay_send, relay_recv, outcome)
    } else {
        let Ok(conn) = endpoint
            .connect_with_dcid(
                udp_addr,
                sni,
                crate::transport::udp::quic::packet::ConnectionId::new(
                    &crate::transport::udp::stable::offer_dcid(&offer.offer_id),
                ),
            )
            .await
        else {
            return unreachable();
        };

        // H3 stream order: control (SETTINGS) -> request bidi (probe) -> encoder.
        let Ok(control_send) = crate::transport::udp::h3::open_h3_control_stream(&conn).await
        else {
            return unreachable();
        };
        // The hand-rolled `open_bi` is synchronous and infallible (it allocates the
        // stream id locally; flow-control is enforced when bytes are transmitted), so
        // it neither awaits nor returns a Result.
        crate::transport::udp::h3::cancel_empty_request_stream(&conn);
        let (mut relay_send, mut relay_recv) = conn.open_bi();
        let outcome = crate::transport::udp::probe::probe_client_over_bidi(
            &conn,
            &mut relay_send,
            &mut relay_recv,
            sni,
            psk,
            &offer.offer_id,
            probe_timeout,
        )
        .await
        .unwrap_or(ProbeOutcome::Failed);
        (conn, control_send, relay_send, relay_recv, outcome)
    };

    match outcome {
        ProbeOutcome::Verified { .. } => {
            // Probe Verified: open the QPACK encoder stream (last in Safari's
            // stream order), then retain everything for the relay on the SAME bidi.
            let Ok(encoder_send) = crate::transport::udp::h3::open_h3_encoder_stream(&conn).await
            else {
                return unreachable();
            };
            // Read + verify the server's H3 SETTINGS off its control stream (the
            // server opened its control stream before serving the bidi probe, so it
            // is already in flight; no deadlock). A peer that does not advertise
            // Safari-27's SETTINGS is a protocol divergence -> stay on TCP.
            //
            // LOCKSTEP: this requires the server's SETTINGS to be Safari-27-SHAPED
            // — the two QPACK params exact, the GREASE setting per-connection random
            // so only its reserved form is checked (see `is_safari27_settings`). The
            // server sends those same Safari-27 SETTINGS, and keeps that shape: the
            // server's stable carrier already splices every unauthenticated Initial to
            // the real origin, so this SETTINGS exchange happens only between our own
            // client and server (a prober sees the TRUE origin's SETTINGS via the
            // splice). Both sides just have to agree on the Safari-27 shape — they do.
            match crate::transport::udp::h3::read_peer_h3_settings(&conn).await {
                Ok(settings) if crate::fingerprint::http3::is_safari27_settings(&settings) => {}
                _ => return unreachable(),
            }
            // Deposit a fresh single-use resumption ticket for the next session's
            // 0-RTT (the prior ticket, if any, was consumed at connect). The server
            // issues its NewSessionTicket post-handshake; if it has not arrived yet
            // this is `None` and the next session simply starts cold.
            if let Some(fresh) = conn.take_session_ticket(current_unix_millis()) {
                reachability.store_quic_ticket(fresh);
            }
            ClientProbeResult {
                outcome,
                retained: Some(RetainedClientQuic {
                    endpoint,
                    conn,
                    h3_control: crate::transport::udp::h3::H3ControlStreams::new(
                        control_send,
                        encoder_send,
                    ),
                    relay_send,
                    relay_recv,
                }),
            }
        }
        // Drop conn + endpoint + streams (function-local) -> connection closes,
        // stay on TCP.
        _ => ClientProbeResult {
            outcome,
            retained: None,
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn establish_authenticated_data_session_with_resolver(
    server_addr: &ServerAddrResolver,
    config: &ClientConfig,
    traffic: TrafficConfig,
    udp: &UdpConfig,
    reachability: &UdpReachability,
    psk: &[u8],
    server_public: &[u8; 32],
    server_identity_public: Arc<[u8]>,
    cert_verifier: Option<&Arc<dyn ServerCertVerifier>>,
    build_path: Option<&mut MuxBuildPath<'_>>,
) -> Result<(TcpStream, ClientDataSession, Option<RetainedClientQuic>), ClientRuntimeError> {
    config.data_aead.validate_transport(udp.enabled)?;
    // Bound the entire post-connect establishment (camouflage TLS .complete(),
    // PQ-rekey read, server-identity read/verify, AND the fail-soft UDP
    // negotiation). Without a deadline an unresponsive or impersonating upstream —
    // which any on-path adversary in front of the single configured server can be —
    // that completes the cheap TCP+camouflage handshake then stalls would hang this
    // task forever while it holds a global connection permit (relay path) or leaks
    // an eagerly pre-established warm/mux session, letting the adversary exhaust
    // client resources without authenticating. The server already bounds its
    // symmetric handshake reads with HANDSHAKE_TIMEOUT; this is the client mirror.
    // The UDP negotiation lives inside the inner fn so its record exchange + probe
    // are covered by the same deadline.
    match timeout(
        CLIENT_ESTABLISH_TIMEOUT,
        establish_authenticated_data_session_inner(
            server_addr,
            config,
            traffic,
            udp,
            reachability,
            psk,
            server_public,
            server_identity_public,
            cert_verifier,
            build_path,
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(ClientRuntimeError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "ParallaX server did not complete the authenticated establishment in time",
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn establish_authenticated_data_session_inner(
    server_addr: &ServerAddrResolver,
    config: &ClientConfig,
    traffic: TrafficConfig,
    udp: &UdpConfig,
    reachability: &UdpReachability,
    psk: &[u8],
    server_public: &[u8; 32],
    server_identity_public: Arc<[u8]>,
    cert_verifier: Option<&Arc<dyn ServerCertVerifier>>,
    build_path: Option<&mut MuxBuildPath<'_>>,
) -> Result<(TcpStream, ClientDataSession, Option<RetainedClientQuic>), ClientRuntimeError> {
    let connect = connect_and_establish_data_session(
        server_addr,
        config,
        traffic,
        psk,
        server_public,
        cert_verifier,
    );
    let (frodo_keypair, (mut server, mut data_session)) = if config.pq_mode.frodo_tag().is_some() {
        let generate_keypair = async {
            let keypair = tokio::task::spawn_blocking(frodo::keypair)
                .await?
                .map_err(|err| ClientHandshakeError::from(pq::PqError::from(err)))?;
            Ok::<_, ClientRuntimeError>(Some(keypair))
        };
        // Generate a fresh Frodo key while the TCP carrier and camouflage TLS
        // handshake are in flight. Standard connections start no extra job.
        tokio::try_join!(generate_keypair, connect)?
    } else {
        (None, connect.await?)
    };
    let (pq_record, pending_rekey) =
        data_session.build_pq_rekey_record_for(config.pq_mode, frodo_keypair, &mut OsRng)?;
    server.write_all(&pq_record).await?;
    apply_server_key_exchange_after_residuals(&mut server, &mut data_session, &pending_rekey, psk)
        .await?;
    drop(pending_rekey);
    let identity_payload = read_server_identity_payload(&mut server, &mut data_session).await?;
    verify_server_identity_payload_blocking(
        &data_session,
        identity_payload,
        server_identity_public,
        server_public,
    )
    .await?;

    // The QUIC connection retained for the data relay, set only when the probe is
    // Verified. `None` keeps the relay on TCP, byte-identical to before this slice.
    let mut retained_quic: Option<RetainedClientQuic> = None;

    // Client-initiated, fail-soft UDP negotiation. Gated on the threaded
    // udp.enabled flag AND the reachability circuit breaker: once a probe has
    // found UDP unusable (black-holed, declined, or malformed), the breaker
    // suppresses this whole block for UDP_BLACKHOLE_TTL so we neither pay the
    // probe_timeout stall on every connection nor emit the PX1G/PX1N pair that
    // would otherwise tell on a UDP-blocked or UDP-declining path. Suppressed, the
    // session is byte-identical to a TCP-only one (the server only ever reacts to
    // PX1G being present), so this cannot desync. When the breaker DOES allow a
    // run, it occupies record #1 in each AEAD direction before the first
    // Connect/Mux command, with no reordering risk; an error here fails the
    // connection (the record stream would be desynced), which is correct.
    let recovery_claim = build_path.as_ref().and_then(|path| path.recovery_claim);
    let pool_path = build_path.as_ref().map(|path| (path.signals, path.birth));
    let attempt = if udp.enabled {
        reachability
            .on_current_path(pool_path, |path| match recovery_claim {
                Some(attempt) => path.is_current_attempt(attempt).then_some(attempt),
                None => path.claim_attempt_at(std::time::Instant::now(), false),
            })
            .flatten()
    } else {
        None
    };
    if let Some(attempt) = attempt {
        use crate::protocol::command::{
            UdpDecline, UdpOffer, UdpProbeAck, UdpProbeStatus, UdpRequest, UDP_NEGOTIATION_VERSION,
        };
        use crate::transport::udp::probe::ProbeOutcome;

        let record_unusable = || {
            let _ =
                reachability.on_current_path(pool_path, |path| path.finish_probe(attempt, false));
        };
        let request = UdpRequest {
            version: UDP_NEGOTIATION_VERSION,
        }
        .encode();
        // C4: snap this PX1G onto a browser-magnitude CONNECT size band (reusing
        // C3's shaping) so it is not a tiny fixed-size control record on the wire.
        let request_record = data_session.seal_payload_band_shaped(&request, &mut OsRng)?;
        // The UdpRequest->UdpOffer exchange is one control-plane TCP round-trip on the
        // exact path the UDP probe will use, so it doubles as a live RTT sample: time
        // it and size the probe budget off it (PAR-11), instead of a fixed 300ms that
        // a single transcontinental RTT already exhausts.
        let control_rtt_start = std::time::Instant::now();
        server.write_all(&request_record).await?;

        let mut response = Vec::new();
        {
            let mut reader = crate::tls::record::TlsRecordReader::new(&mut server);
            reader.read_record_into(&mut response).await?;
        }
        let control_rtt = control_rtt_start.elapsed();
        data_session.open_server_record_in_place(&mut response)?;

        if UdpOffer::has_magic(&response) {
            // The server offered the UDP fast plane: probe it, then ALWAYS report
            // the outcome with PX1P (the server always reads it) so the control
            // stream stays aligned regardless of the probe result.
            let (offer_id, probe) = match UdpOffer::decode(&response) {
                Ok(offer) => {
                    let probe_timeout = udp_probe_budget(udp.probe_timeout_ms, control_rtt);
                    tracing::debug!(
                        control_rtt_ms = control_rtt.as_millis() as u64,
                        probe_budget_ms = probe_timeout.as_millis() as u64,
                        "UDP probe budget derived from the observed control-plane RTT"
                    );
                    let probe = run_client_udp_probe(
                        &server,
                        &offer,
                        reachability,
                        psk,
                        server_public,
                        &config.sni,
                        probe_timeout,
                    )
                    .await;
                    (offer.offer_id, probe)
                }
                Err(err) => {
                    tracing::debug!(error = %err, "udp offer decode failed");
                    (
                        [0_u8; 16],
                        ClientProbeResult {
                            outcome: ProbeOutcome::Failed,
                            retained: None,
                        },
                    )
                }
            };
            let ClientProbeResult { outcome, retained } = probe;
            let status = match outcome {
                ProbeOutcome::Verified { .. } => UdpProbeStatus::Verified,
                ProbeOutcome::Unreachable => UdpProbeStatus::Unreachable,
                ProbeOutcome::Failed => UdpProbeStatus::Failed,
            };
            let rtt_micros = match outcome {
                ProbeOutcome::Verified { rtt } => rtt.as_micros().min(u128::from(u32::MAX)) as u32,
                _ => 0,
            };
            tracing::info!(?status, "UDP fast-plane probe outcome");
            if retained.is_none() {
                record_unusable();
            }
            let ack = UdpProbeAck {
                offer_id,
                status,
                rtt_micros,
            }
            .encode();
            // C4: snap this PX1P onto a CONNECT size band (reuses C3 shaping).
            let ack_record = data_session.seal_payload_band_shaped(&ack, &mut OsRng)?;
            server.write_all(&ack_record).await?;
            // Retain the connection (Verified only) for the data relay. The server
            // retains on the SAME signal (the PX1P status just sent), so both ends
            // agree on whether the relay will use the QUIC stream.
            if retained.is_some() {
                if let Some(path) = build_path {
                    path.verified_probe = Some(attempt);
                } else {
                    reachability.finish_probe(attempt, true);
                }
            }
            retained_quic = retained;
        } else if UdpDecline::has_magic(&response) {
            // The server declines UDP (config asymmetry): trip the breaker so we
            // stop emitting the PX1G/PX1N pair on every connection to a server that
            // will keep declining.
            record_unusable();
            tracing::info!("UDP fast plane declined by server; continuing on TCP");
        } else {
            record_unusable();
            tracing::info!("UDP negotiation: unrecognized response; continuing on TCP");
        }
    }

    Ok((server, data_session, retained_quic))
}

#[derive(Clone)]
struct ServerAddrResolver {
    original: Arc<str>,
    cached: Arc<std::sync::Mutex<ServerAddrCache>>,
    literal: bool,
}

#[derive(Clone)]
struct ServerAddrCache {
    addresses: Vec<SocketAddr>,
    generation: u64,
    needs_refresh: bool,
}

impl ServerAddrCache {
    fn check_generation(&self, generation: u64) -> io::Result<()> {
        if self.generation == generation {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "server address lookup outlived its network",
            ))
        }
    }
}

// Leave room for the authenticated handshake inside CLIENT_ESTABLISH_TIMEOUT.
// Hostnames reserve half this budget for refreshing a failed cached answer.
const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

impl ServerAddrResolver {
    async fn new(server_addr: &str) -> Result<Self, ClientRuntimeError> {
        let parsed = server_addr.parse::<SocketAddr>().ok();
        let literal = parsed.is_some_and(|addr| !needs_nat64_synthesis(&addr));
        let initial = match parsed {
            Some(addr) if literal => vec![addr],
            _ => resolve_client_server_addr(server_addr).await?,
        };
        Ok(Self::with_initial_addrs(
            server_addr,
            literal,
            initial,
            false,
        ))
    }

    /// A resolver that performs no I/O until its first connect, so a client can
    /// be created synchronously (embedding) and resolve on first use.
    fn deferred(server_addr: &str) -> Self {
        let parsed = server_addr.parse::<SocketAddr>().ok();
        let literal = parsed.is_some_and(|addr| !needs_nat64_synthesis(&addr));
        Self::with_initial_addrs(server_addr, literal, parsed.into_iter().collect(), !literal)
    }

    fn with_initial_addrs(
        server_addr: &str,
        literal: bool,
        addresses: Vec<SocketAddr>,
        needs_refresh: bool,
    ) -> Self {
        Self {
            original: Arc::from(server_addr),
            cached: Arc::new(std::sync::Mutex::new(ServerAddrCache {
                addresses,
                generation: 0,
                needs_refresh,
            })),
            literal,
        }
    }

    fn mark_stale(&self) {
        if !self.literal {
            let mut cached = self.cached.lock().unwrap();
            cached.generation += 1;
            cached.needs_refresh = true;
        }
    }

    fn cache_addresses(&self, generation: u64, addresses: &[SocketAddr]) -> io::Result<()> {
        let mut cached = self.cached.lock().unwrap();
        cached.check_generation(generation)?;
        cached.addresses = addresses.to_vec();
        cached.needs_refresh = false;
        Ok(())
    }

    async fn connect(&self) -> Result<TcpStream, ClientRuntimeError> {
        self.connect_with_resolver(|| resolve_client_server_addr(self.original.as_ref()))
            .await
    }

    async fn connect_with_resolver<F, Fut>(
        &self,
        resolve: F,
    ) -> Result<TcpStream, ClientRuntimeError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<SocketAddr>, ClientRuntimeError>>,
    {
        let deadline = Instant::now() + CLIENT_CONNECT_TIMEOUT;
        timeout(CLIENT_CONNECT_TIMEOUT, async {
            let ServerAddrCache {
                mut addresses,
                generation,
                needs_refresh,
            } = self.cached.lock().unwrap().clone();
            if needs_refresh {
                // Leave the refresh pending until it succeeds. A cancelled
                // lookup must not let another build skip DNS on this network.
                match resolve().await {
                    Ok(refreshed) => {
                        self.cache_addresses(generation, &refreshed)?;
                        addresses = refreshed;
                    }
                    Err(err) => {
                        self.cached.lock().unwrap().check_generation(generation)?;
                        if addresses.is_empty() {
                            return Err(err);
                        }
                    }
                }
            }
            let cached_deadline = if self.literal {
                deadline
            } else {
                let now = Instant::now();
                now + deadline.saturating_duration_since(now) / 2
            };
            let stream = match connect_client_server_addrs(&addresses, cached_deadline).await {
                Ok(stream) => stream,
                Err(err) if self.literal => return Err(err.into()),
                Err(first_err) => {
                    let refreshed = resolve().await?;
                    self.cache_addresses(generation, &refreshed)?;
                    // An unchanged first answer must not hide usable later A/AAAA
                    // answers. Each cached address already failed in this call,
                    // so only newly resolved addresses need another attempt.
                    let untried: Vec<_> = refreshed
                        .into_iter()
                        .filter(|addr| !addresses.contains(addr))
                        .collect();
                    if untried.is_empty() {
                        return Err(first_err.into());
                    }
                    connect_client_server_addrs(&untried, deadline).await?
                }
            };
            self.cached.lock().unwrap().check_generation(generation)?;
            Ok(stream)
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "ParallaX server TCP connect timed out",
            )
        })?
    }
}

async fn connect_client_server_addrs(
    addrs: &[SocketAddr],
    deadline: Instant,
) -> io::Result<TcpStream> {
    connect_tuned_tcp_any(addrs, deadline).await
}

async fn resolve_client_server_addr(
    server_addr: &str,
) -> Result<Vec<SocketAddr>, ClientRuntimeError> {
    if let Ok(addr) = server_addr.parse::<SocketAddr>() {
        if !needs_nat64_synthesis(&addr) {
            return Ok(vec![addr]);
        }
    }

    let mut addrs = Vec::new();
    for addr in resolve_tcp_host(server_addr).await? {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    if addrs.is_empty() {
        return Err(ClientRuntimeError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("client.server_addr did not resolve: {server_addr}"),
        )));
    }
    Ok(addrs)
}

/// Reads the server's PQ key-exchange (PX1K), tolerating residual camouflage
/// records the fallback origin may have raced ahead, and reassembling the
/// key-exchange across its FramedChunk records (PAR-21). `pub(crate)` so the
/// server-side loopback test harness can drive the real client receive path.
pub(crate) async fn apply_server_key_exchange_after_residuals<R>(
    server: &mut R,
    data_session: &mut ClientDataSession,
    pending_rekey: &PendingPqRekey,
    psk: &[u8],
) -> Result<(), ClientRuntimeError>
where
    R: AsyncRead + Unpin,
{
    let mut server_records = TlsRecordReader::new(server);
    let mut record = Vec::new();
    // The budget is measured in BYTES (the record count rides along for logs):
    // the server's forward cap is a byte ceiling over a verbatim splice, so the
    // client must meter the same unit or small origin records overrun it (see
    // MAX_RESIDUAL_CAMOUFLAGE_BYTES_BEFORE_KEY_EXCHANGE).
    let mut skipped = 0;
    let mut skipped_bytes = 0;
    // The server now splits PX1K across several FramedChunk records (PAR-21);
    // accumulate them here. Residual camouflage records (the fallback origin's
    // H2 response racing ahead) fail to open and are skipped up to the budget,
    // exactly as before; the PX1K chunks arrive contiguously once they start.
    let mut reassembler = FramedReassembler::default();
    loop {
        server_records.read_record_into(&mut record).await?;
        match apply_server_key_exchange_record_blocking(
            data_session,
            &mut record,
            pending_rekey,
            psk,
            &mut reassembler,
        )
        .await
        {
            Ok(true) => {
                if skipped > 0 {
                    tracing::warn!(
                        skipped,
                        skipped_bytes,
                        budget_bytes = MAX_RESIDUAL_CAMOUFLAGE_BYTES_BEFORE_KEY_EXCHANGE,
                        "accepted server key exchange after skipping residual camouflage records"
                    );
                }
                return Ok(());
            }
            Ok(false) => {
                // Accepted one PX1K chunk; keep reading until the frame completes.
                continue;
            }
            Err(ClientRuntimeError::Handshake(err)) if is_residual_camouflage_record(&err) => {
                if skipped_bytes < MAX_RESIDUAL_CAMOUFLAGE_BYTES_BEFORE_KEY_EXCHANGE {
                    skipped += 1;
                    skipped_bytes += record.len();
                    // Loud-on-purpose: hitting this path at all means the
                    // camouflage host is racing ahead of the ParallaX server's
                    // key-exchange record. We still tolerate it up to the
                    // budget, but operators need to see it without bumping the
                    // global log level to trace.
                    tracing::warn!(
                        skipped,
                        skipped_bytes,
                        budget_bytes = MAX_RESIDUAL_CAMOUFLAGE_BYTES_BEFORE_KEY_EXCHANGE,
                        record_len = record.len(),
                        "skipping residual camouflage TLS record before ParallaX key exchange"
                    );
                } else {
                    // Fast-fail: do NOT silently keep reading. Surface this as
                    // a hard error with the exact diagnostic an operator needs
                    // (skipped count/bytes, last record length, underlying
                    // cause) so operators can diagnose the failure from logs.
                    tracing::error!(
                        skipped,
                        skipped_bytes,
                        budget_bytes = MAX_RESIDUAL_CAMOUFLAGE_BYTES_BEFORE_KEY_EXCHANGE,
                        record_len = record.len(),
                        error = %err,
                        "exceeded residual camouflage byte budget before ParallaX key exchange; \
                         fallback host likely answered the H2 camouflage GET ahead of the \
                         ParallaX server's key-exchange record"
                    );
                    return Err(ClientRuntimeError::Handshake(err));
                }
            }
            Err(err) => return Err(err),
        }
    }
}

async fn apply_server_key_exchange_record_blocking(
    data_session: &mut ClientDataSession,
    record: &mut Vec<u8>,
    pending_rekey: &PendingPqRekey,
    psk: &[u8],
    reassembler: &mut FramedReassembler,
) -> Result<bool, ClientRuntimeError> {
    // Opening fails on a residual camouflage record; the caller treats that as
    // skippable. A ParallaX record opens to a PX1K FramedChunk, which we
    // accumulate until the whole key-exchange frame is recovered (Ok(false) =>
    // need more chunks), then decode and apply the rekey once (Ok(true)).
    let chunk_range = data_session.open_server_record_in_place_payload_range(record)?;
    let mode = data_session.pq_mode();
    let exchange_payload = match reassembler
        .push(&record[chunk_range], mode.exchange_frame_limit())
        .map_err(ClientHandshakeError::from)?
    {
        Some(payload) => payload,
        None => return Ok(false),
    };
    let (exchange, cipher_suite) = ServerKeyExchange::decode_ref_with_suite(&exchange_payload)
        .map_err(ClientHandshakeError::from)?;
    data_session.check_data_cipher_suite(cipher_suite)?;
    let pq_identity_binding = pending_rekey.identity_binding(&exchange_payload);
    let x25519_shared =
        zeroize::Zeroizing::new(pending_rekey.x25519_shared_secret(&exchange.server_x25519_public));
    let ciphertext_end = exchange_payload.len() - 1;
    let ciphertext_range = ciphertext_end - exchange.mlkem_ciphertext.len()..ciphertext_end;
    let secret_key = zeroize::Zeroizing::new(pending_rekey.mlkem_secret_key().to_vec());
    let frodo_key = pending_rekey.frodo_secret_key();
    let pq_shared = tokio::task::spawn_blocking(move || {
        mode.decapsulate(
            &exchange_payload[ciphertext_range],
            secret_key.as_slice(),
            frodo_key.as_deref(),
            &pq_identity_binding,
        )
        .map_err(ClientHandshakeError::from)
    })
    .await??;
    data_session.apply_pq_rekey_shared_with_identity_binding(
        cipher_suite,
        &x25519_shared,
        &pq_shared,
        psk,
        pq_identity_binding,
    )?;
    Ok(true)
}

async fn verify_server_identity_payload_blocking(
    data_session: &ClientDataSession,
    payload: Vec<u8>,
    server_identity_public_key: Arc<[u8]>,
    server_x25519_public_key: &[u8; 32],
) -> Result<(), ClientRuntimeError> {
    let transcript_hash = data_session.transcript_hash();
    let server_x25519_public_key = *server_x25519_public_key;
    let pq_identity_binding = data_session.pq_identity_binding()?;
    let epoch = data_session.epoch();
    let mode = data_session.pq_mode();
    tokio::task::spawn_blocking(move || {
        let signature =
            ServerIdentityProof::signature(&payload).map_err(ClientHandshakeError::from)?;
        identity::verify_server_identity_for(
            mode,
            server_identity_public_key.as_ref(),
            signature,
            &transcript_hash,
            &server_x25519_public_key,
            &pq_identity_binding,
            epoch,
        )
        .map_err(ClientHandshakeError::from)
    })
    .await??;
    Ok(())
}

fn is_residual_camouflage_record(err: &ClientHandshakeError) -> bool {
    matches!(
        err,
        ClientHandshakeError::DataRecord(
            DataRecordError::Aead(_) | DataRecordError::NotApplicationData
        )
    )
}

async fn read_server_identity_payload(
    server: &mut TcpStream,
    data_session: &mut ClientDataSession,
) -> Result<Vec<u8>, ClientRuntimeError> {
    let mut expected_total = None;
    let mut assembled = Vec::new();
    let mut server_records = TlsRecordReader::new(server);
    let mut record = Vec::new();
    let high_proof_len = (data_session.pq_mode() == pq::PqMode::High)
        .then(|| 8 + identity::signature_bytes_for(pq::PqMode::High));
    let max_payload = high_proof_len.unwrap_or(MAX_SERVER_IDENTITY_PAYLOAD);

    loop {
        server_records.read_record_into(&mut record).await?;
        data_session.open_server_record_in_place(&mut record)?;
        let chunk = ServerIdentityChunk::decode_ref(&record).map_err(ClientHandshakeError::from)?;
        let total_len = chunk.total_len as usize;
        if total_len == 0 || total_len > max_payload {
            return Err(ClientRuntimeError::ServerIdentityTooLarge);
        }
        if high_proof_len.is_some_and(|len| len != total_len) {
            return Err(ClientRuntimeError::InvalidServerIdentityChunks);
        }
        match expected_total {
            Some(expected) if expected != total_len => {
                return Err(ClientRuntimeError::InvalidServerIdentityChunks);
            }
            None => {
                expected_total = Some(total_len);
                assembled.reserve(total_len);
            }
            _ => {}
        }
        if chunk.offset as usize != assembled.len() {
            return Err(ClientRuntimeError::InvalidServerIdentityChunks);
        }
        assembled.extend_from_slice(chunk.bytes);
        if assembled.len() == total_len {
            return Ok(assembled);
        }
        if assembled.len() > total_len {
            return Err(ClientRuntimeError::InvalidServerIdentityChunks);
        }
    }
}

async fn connect_and_establish_data_session(
    server_addr: &ServerAddrResolver,
    config: &ClientConfig,
    traffic: TrafficConfig,
    psk: &[u8],
    server_public: &[u8; 32],
    cert_verifier: Option<&Arc<dyn ServerCertVerifier>>,
) -> Result<(TcpStream, ClientDataSession), ClientRuntimeError> {
    // The first ML-KEM key generation can take tens of milliseconds. Prepare
    // a fresh key before opening TCP, then build the timestamped ClientHello
    // after connect so DNS and connect retries do not age its authentication.
    let key_share = Safari27TlsCamouflage::prepare_key_share()?;
    let mut server = server_addr.connect().await?;
    tune_tcp_stream(&server)?;
    let mut session = Safari27TlsCamouflage.start_with_key_share(
        config.sni.clone(),
        psk,
        server_public,
        key_share,
    )?;
    if let Some(al) = &config.accept_language {
        session = session.with_accept_language(al.clone());
    }
    if let Some(verifier) = cert_verifier {
        session = session.with_cert_verifier(Some(Arc::clone(verifier)));
    }
    let completed = session.complete(&mut server).await?;
    let session_keys = match &completed.hrr_exchange {
        None => client::derive_session_keys_from_shared(
            psk,
            completed.x25519_shared_secret(),
            &completed.client_hello,
            &completed.server_hello_record,
        )?,
        Some((hrr_record, second_client_hello)) => client::derive_hrr_session_keys_from_shared(
            psk,
            completed.x25519_shared_secret(),
            &completed.client_hello,
            hrr_record,
            second_client_hello,
            &completed.server_hello_record,
        )?,
    };
    Ok((
        server,
        ClientDataSession::new_with_data_aead(session_keys, traffic, config.data_aead)?,
    ))
}

struct ClientRelay {
    local_read: OwnedReadHalf,
    local_write: OwnedWriteHalf,
    server_read: OwnedReadHalf,
    server_write: OwnedWriteHalf,
    data_session: ClientDataSession,
    chunk_size: usize,
    cover: CoverTrafficProfile,
    tls_in_tls_shaping: bool,
    initial_inner_tls_ch: bool,
    /// Retained QUIC fast-plane endpoint + connection when the probe was Verified.
    /// `Some` => carry the relay over a reliable bidi stream (the client is the
    /// bidi opener); `None` => the relay stays on the TCP record legs exactly as
    /// before this slice.
    retained_quic: Option<RetainedClientQuic>,
    reachability: Arc<UdpReachability>,
    cid: u64,
}

/// Generous backstop on the teardown DONE read. The read is PRIMARILY bounded on
/// connection liveness (`conn.closed()`), but the 15s keep-alive masks the ~60s
/// idle timeout for a peer that is alive-but-stuck (e.g. a target that responds
/// then stops reading the request body, blocking the server's upload drain
/// forever). Without a backstop the completed side would park in the DONE
/// handshake indefinitely, pinning the QUIC connection + endpoint + TCP control
/// connection. This bound resets such a stuck teardown; it is deliberately large
/// so a legitimately slow-but-progressing drain is not cut.
const QUIC_RELAY_DONE_BACKSTOP: Duration = Duration::from_secs(120);

/// Brief grace, applied AFTER the teardown DONE `select!` takes its
/// `conn.closed()` arm, for the reliable TCP DONE to arrive. The peer sends its
/// DONE over the TCP control stream and THEN closes the QUIC connection, so the
/// CONNECTION_CLOSE can reorder ahead of the already-sent TCP DONE bytes and trip
/// the biased select's `conn.closed()` arm even on a fully-successful relay. No
/// data is lost (the app already has everything); without this grace the relay
/// would spuriously error. Small: the DONE was sent before the peer closed, so it
/// is at most one TCP delivery away.
const QUIC_RELAY_DONE_GRACE: Duration = Duration::from_secs(2);

impl ClientRelay {
    async fn run(self) -> Result<(), ClientRuntimeError> {
        let ClientRelay {
            local_read,
            local_write,
            server_read,
            server_write,
            data_session,
            chunk_size,
            cover,
            tls_in_tls_shaping,
            initial_inner_tls_ch,
            retained_quic,
            reachability,
            cid,
        } = self;
        let mut local_write = Some(local_write);
        let raw_buf_len = relay_read_buffer_len(chunk_size);
        let aligned_buf_len = raw_buf_len
            .checked_div(chunk_size)
            .map_or(0, |records| records.max(1) * chunk_size);
        let local_buf = vec![0_u8; aligned_buf_len];
        let (mut seal_to_server, open_from_server) = data_session.into_data_codecs();
        seal_to_server.set_tls_in_tls_shaping(tls_in_tls_shaping);
        if initial_inner_tls_ch {
            seal_to_server.note_initial_inner_tls_client_hello();
        }

        // Shared idle backstop for the relay (main's DoS hardening). Without it a
        // server that goes silent (e.g. an on-path adversary holding the single
        // configured server connection) keeps this relay's global connection permit
        // and both fds pinned forever; after enough such sessions the client
        // silently stops accepting new local SOCKS connections. Only real payload
        // bytes in either direction reset the clock; cover records do not. The
        // watchdog wraps BOTH relay paths (QUIC fast plane and TCP).
        let activity: ClientRelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));

        // QUIC fast-plane path: the probe was Verified on BOTH ends, so the client
        // (the bidi opener) opens a reliable bidi stream and carries both relay
        // directions over it. Direction mapping: open_bi gives (send = client->
        // server, recv = server->client), so client_upload (local->server) writes
        // the SendStream and client_download (server->client) reads the RecvStream.
        if let Some(retained) = retained_quic {
            let RetainedClientQuic {
                endpoint,
                conn,
                h3_control,
                relay_send,
                relay_recv,
            } = retained;
            conn.enable_large_stream_windows(relay_send.id());
            conn.watch_relay_path(relay_send.id());
            // Hold the endpoint + connection + H3 control streams alive for the
            // relay's whole duration. The control/encoder uni streams must stay
            // open per RFC 9114 §6.2.1; `_endpoint` must not drop early.
            let _endpoint = endpoint;
            let _h3_control = h3_control;
            // Keep the TCP control halves alive too so the outer TCP connection
            // stays open for the relay's duration (the server likewise holds its
            // TCP halves). They carry no relay DATA, but they DO carry the
            // teardown DONE handshake: the TCP control stream is reliable and
            // independent of the QUIC connection close, so it can coordinate a
            // safe, truncation-free teardown after the QUIC relay finishes.
            // `server_read` is consumed by the DONE handshake; `server_write`
            // needs `mut` to write our DONE marker.
            let mut server_read = server_read;
            let mut server_write = server_write;

            // The HTTP/3 control set and the request bidi were established during
            // the probe (control -> request[HEADERS+DATA probe] -> encoder), and
            // the probe round-trip already woke the server's `accept_bi`. The relay
            // continues on the SAME request bidi, now carrying DATA-framed sealed
            // records — no rendezvous trigger record is needed (the probe HEADERS
            // already triggered the stream). The relay leg wraps each record batch
            // in an H3 DATA frame and the reader strips DATA headers.
            let server_write_leg = H3DataFrameLegWriter(relay_send);
            let upload = client_upload_loop(
                local_read,
                server_write_leg,
                seal_to_server,
                local_buf,
                cover,
                activity.clone(),
                cid,
                ClientRelayLimits::STANDARD,
            );
            // The download loop shuts the local write half down on the server's
            // clean EOF (the app sees its response EOF immediately, decoupled from
            // the upload direction -- read-until-close apps depend on this).
            let download = client_download_loop(
                H3DataFrameLegReader::buffered(relay_recv),
                &mut local_write,
                open_from_server,
                activity.clone(),
                cid,
                ClientRelayLimits::STANDARD,
            );
            // Application-level DONE handshake over the reliable TCP control stream.
            // quinn 0.11.9's Connection::close ABANDONS undelivered stream data, so
            // closing the QUIC connection right after our own try_join could
            // silently truncate an upload tail the server is still draining into a
            // slow target. After both directions finish, each side seals a DONE on
            // its send codec, writes it over TCP, then reads the peer's DONE (bounded
            // on connection liveness via select against conn.closed(), so a slow-but-
            // alive drain is never cut short) before closing the QUIC connection. The
            // local app already saw its clean response EOF the instant the download
            // direction finished, so a DONE failure -- rare, a genuine connection
            // loss after the download completed while the upload was still draining --
            // surfaces as Err here but the app has already moved on (documented
            // residual, ~TCP-equivalent: a mid-relay network failure).
            //
            // The relay is also bounded by the shared idle backstop: if neither
            // direction moves a real payload byte for CLIENT_RELAY_IDLE_TIMEOUT, the
            // watchdog fires, we close the QUIC connection, and return Ok WITHOUT the
            // DONE handshake (a forced teardown of a genuinely-idle relay). A live-
            // but-slow drain keeps bumping `activity`, so the backstop never cuts it.
            let relay = async { tokio::try_join!(upload, download) };
            let control_closed = async {
                match server_read.peek(&mut [0]).await {
                    Ok(0) => io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "QUIC relay TCP control closed",
                    ),
                    Err(err) => err,
                    // The peer can send its authenticated DONE before we
                    // finish. Leave it queued for the normal teardown read.
                    Ok(_) => std::future::pending().await,
                }
            };
            let relay_outcome = tokio::select! {
                joined = relay => Some(joined),
                _ = conn.wait_relay_failure() => {
                    Some(Err(io::Error::new(io::ErrorKind::ConnectionReset, "QUIC relay failed").into()))
                }
                err = control_closed => {
                    conn.close_for_relay_control_failure();
                    Some(Err(err.into()))
                }
                _ = client_relay_idle_watchdog(activity, client_relay_idle_timeout()) => {
                    tracing::debug!(
                        cid,
                        "client QUIC fast-plane relay idle backstop reached; tearing down"
                    );
                    None
                }
            };
            if conn.take_relay_path_stall() {
                reachability.record_established_stall();
                tracing::warn!(cid, "QUIC carrier stalled; using TCP for new sessions");
                abort_local_writer(&mut local_write);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "QUIC carrier stalled during relay",
                )
                .into());
            }
            match relay_outcome {
                None => {
                    abort_local_writer(&mut local_write);
                    conn.close(RELAY_IDLE_CLOSE_CODE.into(), b"relay-idle");
                    Ok(())
                }
                Some(Ok((mut seal_to_server, mut open_from_server))) => {
                    let result = client_exchange_quic_done(
                        &conn,
                        &mut server_write,
                        server_read,
                        &mut seal_to_server,
                        &mut open_from_server,
                        cid,
                    )
                    .await;
                    if conn.take_relay_path_stall() {
                        reachability.record_established_stall();
                        tracing::warn!(cid, "QUIC carrier stalled; using TCP for new sessions");
                    }
                    conn.close(0u32.into(), b"relay-done");
                    result
                }
                Some(Err(err)) => {
                    // If the server's idle watchdog fired first, the relay error
                    // here is a benign mutual idle teardown — recognize it and
                    // return Ok instead of a spurious error, so an operator may
                    // tighten the server idle floor without the client reporting a
                    // failure. The close is an idempotent no-op (peer already closed).
                    if is_peer_idle_close(&conn) {
                        abort_local_writer(&mut local_write);
                        conn.close(RELAY_IDLE_CLOSE_CODE.into(), b"relay-idle");
                        return Ok(());
                    }
                    abort_local_writer(&mut local_write);
                    conn.close(0u32.into(), b"relay-error");
                    Err(err)
                }
            }
        } else {
            // No retained QUIC connection: TCP record legs, byte-identical to
            // before this slice. The download loop shuts the local write half down
            // on the server's clean EOF (immediate, decoupled from the upload
            // direction -- so read-until-close apps get their response EOF and can
            // close); the per-direction codecs are discarded (no DONE handshake on
            // the TCP path -- TCP delivers reliably and FIN/EOF is a clean,
            // fully-delivered close). The relay is bounded by the same idle backstop
            // as the server's DataRelay.
            let upload = client_upload_loop(
                local_read,
                TcpLegWriter(server_write),
                seal_to_server,
                local_buf,
                cover,
                activity.clone(),
                cid,
                ClientRelayLimits::STANDARD,
            );
            let download = client_download_loop(
                TcpLegReader::buffered(server_read),
                &mut local_write,
                open_from_server,
                activity.clone(),
                cid,
                ClientRelayLimits::STANDARD,
            );
            let result = tokio::select! {
                result = async {
                    tokio::try_join!(upload, download)
                        .map(|(_seal_to_server, _open_from_server)| ())
                } => result,
                _ = client_relay_idle_watchdog(activity, client_relay_idle_timeout()) => {
                    tracing::debug!(cid, "client relay idle backstop reached; tearing down");
                    Ok(())
                }
            };
            if result.is_err() || local_write.is_some() {
                abort_local_writer(&mut local_write);
            }
            result
        }
    }
}

/// Monotonic milliseconds since a process-local epoch, backing the lock-free
/// client relay activity clock. Coarse (ms) granularity is ample for the idle
/// backstop (timeouts are whole seconds) and lets the clock live in one atomic.
fn relay_now_millis() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Shared last-activity clock for a client relay, reset on every real payload
/// byte moved in either direction (cover records excluded). Lock-free: both relay
/// directions and the watchdog touch it with a single relaxed atomic, so the hot
/// path never contends on a mutex.
type ClientRelayActivity = Arc<AtomicU64>;

fn bump_client_relay_activity(activity: &ClientRelayActivity) {
    // Concurrent directions may publish their samples out of order.
    activity.fetch_max(relay_now_millis(), Ordering::Relaxed);
}

async fn client_relay_idle_watchdog(activity: ClientRelayActivity, idle_timeout: Duration) {
    let timeout_ms = idle_timeout.as_millis() as u64;
    loop {
        let elapsed_ms = relay_now_millis().saturating_sub(activity.load(Ordering::Relaxed));
        if elapsed_ms >= timeout_ms {
            return;
        }
        sleep(idle_timeout.saturating_sub(Duration::from_millis(elapsed_ms))).await;
    }
}

/// Performs the client side of the QUIC fast-plane teardown DONE handshake over
/// the held TCP control stream halves, using the SAME per-direction session
/// codecs the relay used so the sequence numbers continue uninterrupted. It
/// seals and writes our DONE, then reads, opens, and verifies the server's DONE.
/// The DONE read is bounded on CONNECTION LIVENESS (`conn.closed()`), not a wall
/// clock, so a slow-but-alive server draining a large upload tail is never
/// truncated. Returns Ok only when both DONEs are exchanged; the caller closes
/// the QUIC connection afterward (on Ok) or eagerly (on Err).
async fn client_exchange_quic_done(
    conn: &crate::transport::udp::quic::endpoint::Connection,
    server_write: &mut OwnedWriteHalf,
    server_read: OwnedReadHalf,
    seal_to_server: &mut DataRecordCodec,
    open_from_server: &mut DataRecordCodec,
    cid: u64,
) -> Result<(), ClientRuntimeError> {
    // Seal our DONE on the client->server (send) codec -- its next sequence
    // number -- and write it over the reliable TCP control stream.
    let mut done = Vec::new();
    let pad = crate::protocol::command::control_frame_shaping_pad(
        QUIC_RELAY_DONE_MARKER.len(),
        seal_to_server
            .max_plaintext_len()
            .saturating_sub(QUIC_RELAY_DONE_MARKER.len()),
        &mut OsRng,
    );
    seal_to_server
        .seal_into_exact_padded(QUIC_RELAY_DONE_MARKER, pad, &mut OsRng, &mut done)
        .map_err(ClientHandshakeError::from)?;
    // Bound the DONE write+flush with the same backstop as the DONE read below: a
    // peer that stops reading the reliable TCP control stream during teardown must
    // not pin the slot/fds forever.
    match tokio::time::timeout(QUIC_RELAY_DONE_BACKSTOP, async {
        server_write
            .write_all(&done)
            .await
            .map_err(ClientRuntimeError::Io)?;
        server_write.flush().await.map_err(ClientRuntimeError::Io)?;
        Ok::<(), ClientRuntimeError>(())
    })
    .await
    {
        Ok(res) => res?,
        Err(_) => {
            tracing::warn!(cid, "QUIC fast-plane teardown DONE write backstop elapsed");
            return Err(ClientRuntimeError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC fast-plane teardown DONE write backstop elapsed",
            )));
        }
    }

    // Read exactly ONE record (the server's DONE) over the TCP control stream.
    // The read is bounded on CONNECTION LIVENESS, not a wall clock: we `select!`
    // it against `conn.closed()`. While the server is alive (actively draining our
    // upload tail + the 15s keep-alive PINGs keeping the QUIC connection up),
    // `conn.closed()` pends and this read blocks for as long as the server
    // legitimately needs -- a multi-minute drain is fine, with no fixed cap to
    // truncate a slow-but-alive peer. If the server genuinely vanishes, the QUIC
    // connection idle-times-out (~60s, configured) and `conn.closed()` resolves,
    // yielding a clean Err. EOF on the TCP read is likewise NOT a clean close: we
    // require the server's explicit DONE record.
    let mut reader = TlsRecordReader::new(server_read);
    let mut record = Vec::new();
    // PRIMARY bound: connection liveness (`conn.closed()`), so a slow-but-alive
    // drain is never cut. BACKSTOP: a generous wall-clock timeout, because the 15s
    // keep-alive masks the idle timeout for an alive-but-stuck peer -- without it a
    // completed side would park here forever pinning the connection.
    //
    // The inner select yields a SENTINEL rather than concluding: `Ok(true)` means
    // the DONE record was read into `record`; `Ok(false)` means `conn.closed()`
    // fired first. The grace read runs AFTER the select returns (so the `reader`/
    // `record` borrows the select held are released -- no double-mutable borrow)
    // to absorb a teardown reorder: the peer sends its DONE over the reliable TCP
    // control stream and THEN closes the QUIC connection, so the CONNECTION_CLOSE
    // can reorder ahead of the already-sent TCP DONE bytes and trip the
    // `conn.closed()` arm even on a fully-successful relay. No data is lost (the
    // app already has everything); the grace just lets the in-flight DONE land
    // before we conclude failure.
    let read_done = async {
        tokio::select! {
            // `biased`: poll the DONE read FIRST so an already-arrived peer DONE
            // (sent over TCP before the peer closes QUIC) wins over a concurrently-
            // ready `conn.closed()`; otherwise a fully successful relay could be
            // reported as a failure.
            biased;
            res = reader.read_record_into(&mut record) => res.map(|()| true).map_err(ClientRuntimeError::Io),
            _ = crate::transport::udp::endpoint::conn_closed(conn) => Ok(false),
        }
    };
    let done_read = match tokio::time::timeout(QUIC_RELAY_DONE_BACKSTOP, read_done).await {
        Ok(res) => res?,
        Err(_) => {
            tracing::warn!(cid, "QUIC fast-plane teardown DONE backstop elapsed");
            return Err(ClientRuntimeError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC fast-plane teardown DONE backstop elapsed",
            )));
        }
    };
    if !done_read {
        // `conn.closed()` won the select. The peer's TCP DONE was sent BEFORE it
        // closed the QUIC connection, so give it a brief grace to arrive over the
        // reliable control stream before concluding failure. This read runs after
        // the select returned, so the `reader`/`record` borrows are free.
        match tokio::time::timeout(QUIC_RELAY_DONE_GRACE, reader.read_record_into(&mut record))
            .await
        {
            Ok(Ok(())) => {}
            _ => {
                return Err(ClientRuntimeError::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "QUIC connection closed before peer DONE",
                )));
            }
        }
    }
    let plaintext = open_from_server
        .open_in_place_payload_range(&mut record)
        .map_err(|err| ClientRuntimeError::Handshake(err.into()))?;
    if &record[plaintext] != QUIC_RELAY_DONE_MARKER {
        tracing::warn!(cid, "QUIC fast-plane teardown DONE marker mismatch");
        return Err(ClientRuntimeError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "QUIC fast-plane teardown DONE marker mismatch",
        )));
    }
    Ok(())
}

async fn finish_client_upload_leg<W: LegWriter>(
    server_write: &mut W,
    seal_to_server: &mut DataRecordCodec,
    rng: &mut StdRng,
) -> Result<(), ClientRuntimeError> {
    if server_write.requires_authenticated_eof() {
        let mut eof_record = Vec::new();
        seal_to_server
            .seal_eof_into(rng, &mut eof_record)
            .map_err(ClientHandshakeError::from)?;
        server_write.write_records(&eof_record).await?;
    }
    let _ = server_write.shutdown().await;
    Ok(())
}

/// Drains the local app -> server direction. Returns the owned `seal_to_server`
/// codec on a clean finish so the QUIC fast-plane teardown can seal the local
/// DONE marker on the SAME send-direction codec (sequence continues
/// uninterrupted). TCP-path callers discard the returned codec.
#[allow(clippy::too_many_arguments)]
async fn client_upload_loop<L, W>(
    mut local_read: L,
    mut server_write: W,
    mut seal_to_server: DataRecordCodec,
    mut local_buf: Vec<u8>,
    cover: CoverTrafficProfile,
    activity: ClientRelayActivity,
    cid: u64,
    limits: ClientRelayLimits,
) -> Result<DataRecordCodec, ClientRuntimeError>
where
    L: LocalReader,
    W: LegWriter,
{
    let mut seal_scratch = RelaySealScratch::with_payload_capacity(local_buf.len());
    let mut rng = StdRng::from_entropy();
    // Default hot path: no cover traffic. Read-ahead pipeline the next local read
    // against the in-flight server write so a high-BDP link keeps draining the
    // local app socket while `write_records` is throttled by TCP_NOTSENT_LOWAT/cwnd.
    //
    // Covertness gate: read-ahead is engaged ONLY while the source saturates the
    // whole read buffer (`drain_ready_tcp_read` filled it to capacity). When the
    // source is saturated the serial path ALSO reads full buffer -> full buffer, so
    // concurrently prefetching the next burst does not change the burst
    // segmentation (hence not the record-size/count histogram). A non-full burst
    // (short flow, interactive traffic, the tail of a transfer) takes the serial
    // write below and is NOT prefetched, so its segmentation is byte-for-byte the
    // serial path's. This confines the pipeline to the saturated-bulk case it
    // targets, where it is segmentation-equivalent, and avoids the distribution
    // drift a buffer-unconditional prefetch would introduce. The seal always runs
    // to completion before the concurrent read, so the codec stays strictly
    // sequential.
    if !cover.is_enabled() {
        let cap = local_buf.len();
        let max_chunk_len = seal_to_server.max_plaintext_len();
        // Spare buffers for the pipeline, allocated lazily on the first full-buffer
        // burst: a short flow that never saturates the buffer never pays the extra
        // ~256 KiB read buffer + seal scratch.
        let mut spare_buf: Option<Vec<u8>> = None;
        let mut spare_scratch: Option<RelaySealScratch> = None;

        // Prime: read the first burst.
        let mut n = local_read.read(&mut local_buf).await?;
        if n == 0 {
            finish_client_upload_leg(&mut server_write, &mut seal_to_server, &mut rng).await?;
            return Ok(seal_to_server);
        }
        bump_client_relay_activity(&activity);
        n = local_read.drain_ready(&mut local_buf, n)?;
        let mut flush_unaligned = false;

        loop {
            // For multi-record partial-buffer bulk bursts with a tiny
            // kernel-alignment remainder (<= BULK_RUNT_CARRY_MAX, e.g. 64 KiB =
            // 4*16383 + 4), seal and write the full records first, then carry
            // the tiny remainder into the next read (non-blocking drain first,
            // then a bounded 1ms tail-hold). Larger non-aligned keep-alive/RPC
            // writes and single-record interactive reads pay 0ms tail delay.
            const BULK_RUNT_CARRY_MAX: usize = 512;
            let (seal_len, rem) =
                if !flush_unaligned && n < cap && max_chunk_len > 0 && n > max_chunk_len {
                    let rem = n % max_chunk_len;
                    if rem > 0 && rem <= BULK_RUNT_CARRY_MAX {
                        (n - rem, rem)
                    } else {
                        (n, 0)
                    }
                } else {
                    (n, 0)
                };
            flush_unaligned = false;

            // Seal the current burst (sequential; codec state advances here, never
            // inside the concurrent read below).
            seal_client_data_records_chunked(
                &mut seal_to_server,
                &local_buf[..seal_len],
                &mut rng,
                &mut seal_scratch,
                RelayWriteLog::new(cid, "client->server", "client-upload-writer"),
                limits.parallel_aead,
            )?;

            if n == cap {
                // Saturated bulk: overlap the flush of this batch with reading the
                // next burst into the spare buffer (lazily allocated). The borrows
                // are disjoint (write: `server_write` + `seal_scratch.records_buf`;
                // read: `local_read` + `spare`), so neither aliases the codec. The
                // helper finishes the write before surfacing any read result; only a
                // write that completes FIRST with an error cancels the still-pending
                // read, matching the serial path's "write error before next read"
                // order (a read error never cancels the in-flight write).
                let spare = spare_buf.get_or_insert_with(|| vec![0_u8; cap]);
                let next_n = write_batch_with_read_ahead(
                    &mut server_write,
                    seal_scratch.records_buf.as_slice(),
                    local_read.read(spare),
                )
                .await?;
                if next_n == 0 {
                    finish_client_upload_leg(&mut server_write, &mut seal_to_server, &mut rng)
                        .await?;
                    return Ok(seal_to_server);
                }
                bump_client_relay_activity(&activity);
                let next_n = local_read.drain_ready(spare, next_n)?;

                // Swap: the just-read spare becomes the current burst; the
                // just-written scratch becomes the spare seal buffer.
                let scratch_slot = spare_scratch
                    .get_or_insert_with(|| RelaySealScratch::with_payload_capacity(cap));
                std::mem::swap(&mut local_buf, spare_buf.as_mut().unwrap());
                std::mem::swap(&mut seal_scratch, scratch_slot);
                n = next_n;
            } else {
                // Non-saturated burst: write serially (no prefetch), so this burst's
                // segmentation is identical to the pure serial loop.
                server_write
                    .write_records(seal_scratch.records_buf.as_slice())
                    .await?;
                let mut pending = 0;
                if rem > 0 {
                    local_buf.copy_within(seal_len..n, 0);
                    let drained = local_read.drain_ready(&mut local_buf, rem)?;
                    if drained > rem {
                        bump_client_relay_activity(&activity);
                        n = drained;
                        continue;
                    }
                    pending = rem;
                }
                let read_fut = local_read.read(&mut local_buf[pending..]);
                let next_read = if pending > 0 {
                    tokio::select! {
                        biased;
                        read = read_fut => Some(read?),
                        () = tokio::time::sleep(CLIENT_TCP_MUX_TAIL_HOLD) => None,
                    }
                } else {
                    Some(read_fut.await?)
                };
                match next_read {
                    Some(0) => {
                        if pending > 0 {
                            seal_client_data_records_chunked(
                                &mut seal_to_server,
                                &local_buf[..pending],
                                &mut rng,
                                &mut seal_scratch,
                                RelayWriteLog::new(cid, "client->server", "client-upload-writer"),
                                limits.parallel_aead,
                            )?;
                            server_write
                                .write_records(seal_scratch.records_buf.as_slice())
                                .await?;
                        }
                        finish_client_upload_leg(&mut server_write, &mut seal_to_server, &mut rng)
                            .await?;
                        return Ok(seal_to_server);
                    }
                    Some(read_n) => {
                        bump_client_relay_activity(&activity);
                        n = local_read.drain_ready(&mut local_buf, pending + read_n)?;
                    }
                    None => {
                        // Bounded 1ms tail-hold elapsed with no follow-on bulk
                        // burst: flush the carried remainder on the next pass.
                        n = pending;
                        flush_unaligned = true;
                    }
                }
            }
        }
    }

    let mut cover_sleep = Box::pin(sleep(cover.sample_interval(&mut rng)));

    loop {
        tokio::select! {
            _ = &mut cover_sleep, if cover.is_enabled() => {
                write_client_data_records_chunked(
                    &mut server_write,
                    &mut seal_to_server,
                    &[],
                    &mut rng,
                    &mut seal_scratch,
                    RelayWriteLog::new(cid, "client->server", "client-cover-writer"),
                    limits.parallel_aead,
                )
                .await?;
                cover_sleep.as_mut().reset(Instant::now() + cover.sample_interval(&mut rng));
            }
            read = local_read.read(&mut local_buf) => {
                let n = read?;
                if n == 0 {
                    finish_client_upload_leg(&mut server_write, &mut seal_to_server, &mut rng).await?;
                    return Ok(seal_to_server);
                }
                bump_client_relay_activity(&activity);
                let n = local_read.drain_ready(&mut local_buf, n)?;
                write_client_data_records_chunked(
                    &mut server_write,
                    &mut seal_to_server,
                    &local_buf[..n],
                    &mut rng,
                    &mut seal_scratch,
                    RelayWriteLog::new(cid, "client->server", "client-upload-writer"),
                    limits.parallel_aead,
                )
                .await?;
            }
        }
    }
}

/// Drains the server -> local app direction. On a clean finish it shuts down the
/// local write half (so the app sees its response EOF IMMEDIATELY, decoupled from
/// the upload direction -- read-until-close apps depend on this) and returns the
/// owned `open_from_server` codec (so the QUIC fast-plane teardown can open the
/// peer's DONE marker on the SAME receive-direction codec, sequence
/// uninterrupted). On a mid-download ERROR it returns Err and drops the write half
/// into a graceful FIN -- a mid-download failure breaks the app connection.
/// Opportunistically drain records already buffered behind `first_record` into
/// `batch_records`, so a bulk server burst is opened across the crypto pool in
/// one batch instead of pinning every AEAD-open on the reader task. Returns the
/// total record count (1 if nothing extra was ready) and any read error hit
/// mid-drain (deferred so the records that did arrive are relayed first).
///
/// `batch_records` is only populated when count > 1: the first extra record
/// triggers copying `first_record` in, so the count==1 fast path can keep
/// opening `first_record` in place. The on-wire and app-visible bytes are
/// identical to opening each record in order — only the AEAD's CPU placement
/// changes. Shared by the download and mux-download readers, which differ only
/// in their `task_name` log tag.
async fn drain_buffered_download_batch<R>(
    server_records: &mut R,
    first_record: &[u8],
    extra_record: &mut Vec<u8>,
    batch_records: &mut Vec<u8>,
    task_name: &'static str,
    cid: u64,
    max_batch_bytes: usize,
) -> (usize, Option<io::Error>)
where
    R: LegReader,
{
    let mut record_count = 1_usize;
    batch_records.clear();
    let mut batch_bytes = first_record.len();
    let mut deferred_read_error = None;
    while batch_bytes < max_batch_bytes {
        match server_records.try_read_record_into(extra_record).await {
            None => break,
            Some(Ok(())) => {
                log_record_read(cid, "server->client", task_name, extra_record);
                if record_count == 1 {
                    batch_records.extend_from_slice(first_record);
                }
                batch_records.extend_from_slice(extra_record);
                batch_bytes += extra_record.len();
                record_count += 1;
            }
            Some(Err(err)) => {
                deferred_read_error = Some(err);
                break;
            }
        }
    }
    (record_count, deferred_read_error)
}

fn abort_local_writer<W: LocalWriter>(local_write: &mut Option<W>) {
    if let Some(writer) = local_write.take() {
        Box::new(writer).abort();
    }
}

async fn finish_local_writer_gracefully<W: LocalWriter>(
    local_write: &mut Option<W>,
) -> Result<(), ClientRuntimeError> {
    let shutdown_res = {
        let writer = local_write.as_mut().expect("download writer is present");
        timeout(client_relay_idle_timeout(), writer.shutdown()).await
    };
    match shutdown_res {
        Ok(Ok(())) => {
            let _ = local_write.take();
            Ok(())
        }
        Ok(Err(err)) => {
            abort_local_writer(local_write);
            Err(ClientRuntimeError::Io(err))
        }
        Err(_) => {
            abort_local_writer(local_write);
            Err(ClientRuntimeError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "local writer shutdown timed out",
            )))
        }
    }
}

async fn client_download_loop<R, W>(
    mut server_records: R,
    local_write: &mut Option<W>,
    mut open_from_server: DataRecordCodec,
    activity: ClientRelayActivity,
    cid: u64,
    limits: ClientRelayLimits,
) -> Result<DataRecordCodec, ClientRuntimeError>
where
    R: LegReader,
    W: LocalWriter,
{
    let mut server_record = Vec::new();
    // Scratch reused across iterations for the opportunistic batch-open path
    // (mirrors the mux reader): one extra-record staging buffer, one concatenated
    // record buffer, and one concatenated plaintext buffer.
    let mut extra_record = Vec::new();
    let mut batch_records = Vec::new();
    let mut batch_plaintext = Vec::new();
    let mut deferred_read_error: Option<io::Error> = None;
    let require_auth_eof = server_records.requires_authenticated_eof();

    loop {
        let record = match deferred_read_error.take() {
            Some(err) => Err(err),
            None => server_records.read_record_into(&mut server_record).await,
        };
        if let Err(err) = record {
            if !require_auth_eof && server_records.is_clean_close(&err) {
                finish_local_writer_gracefully(local_write).await?;
                return Ok(open_from_server);
            }
            abort_local_writer(local_write);
            return Err(ClientRuntimeError::Io(err));
        }
        log_record_read(cid, "server->client", "client-outer-reader", &server_record);

        // Opportunistically grab any records already buffered so a bulk burst is
        // opened across the crypto pool instead of pinning every open on this task.
        let (record_count, deferred) = drain_buffered_download_batch(
            &mut server_records,
            &server_record,
            &mut extra_record,
            &mut batch_records,
            "client-outer-reader",
            cid,
            limits.open_batch_bytes,
        )
        .await;
        deferred_read_error = deferred;

        if record_count == 1 {
            let opened = if require_auth_eof {
                open_from_server.open_in_place_payload_range_or_eof(&mut server_record)
            } else {
                open_from_server
                    .open_in_place_payload_range(&mut server_record)
                    .map(crate::protocol::data::OpenedRecord::Data)
            };
            match opened {
                Ok(crate::protocol::data::OpenedRecord::Data(plaintext)) => {
                    if !plaintext.is_empty() {
                        bump_client_relay_activity(&activity);
                        let writer = local_write.as_mut().expect("download writer is present");
                        if let Err(err) = writer.write_all(&server_record[plaintext]).await {
                            abort_local_writer(local_write);
                            return Err(ClientRuntimeError::Io(err));
                        }
                    }
                }
                Ok(crate::protocol::data::OpenedRecord::Eof) => {
                    if let Some(err) = deferred_read_error.take() {
                        if !server_records.is_clean_close(&err) {
                            abort_local_writer(local_write);
                            return Err(ClientRuntimeError::Io(err));
                        }
                    }
                    finish_local_writer_gracefully(local_write).await?;
                    return Ok(open_from_server);
                }
                Err(err) => {
                    abort_local_writer(local_write);
                    return Err(ClientRuntimeError::Handshake(err.into()));
                }
            }
        } else {
            batch_plaintext.clear();
            let payload_bytes =
                batch_records.len() - record_count * crate::tls::record::TLS_HEADER_LEN;
            let opened = if require_auth_eof {
                if limits.parallel_open(&open_from_server, record_count, payload_bytes) {
                    open_from_server.open_concat_records_parallel_or_eof(
                        parallel::global(),
                        &batch_records,
                        &mut batch_plaintext,
                    )
                } else {
                    open_from_server
                        .open_concat_records_or_eof(&mut batch_records, &mut batch_plaintext)
                }
            } else if limits.parallel_open(&open_from_server, record_count, payload_bytes) {
                open_from_server
                    .open_concat_records_parallel(
                        parallel::global(),
                        &batch_records,
                        &mut batch_plaintext,
                    )
                    .map(|()| false)
            } else {
                open_from_server
                    .open_concat_records(&mut batch_records, &mut batch_plaintext)
                    .map(|()| false)
            };
            let saw_eof = match opened {
                Ok(saw_eof) => saw_eof,
                Err(err) => {
                    abort_local_writer(local_write);
                    return Err(ClientRuntimeError::Handshake(err.into()));
                }
            };
            if !batch_plaintext.is_empty() {
                bump_client_relay_activity(&activity);
                let writer = local_write.as_mut().expect("download writer is present");
                if let Err(err) = writer.write_all(&batch_plaintext).await {
                    abort_local_writer(local_write);
                    return Err(ClientRuntimeError::Io(err));
                }
            }
            if saw_eof {
                if let Some(err) = deferred_read_error.take() {
                    if !server_records.is_clean_close(&err) {
                        abort_local_writer(local_write);
                        return Err(ClientRuntimeError::Io(err));
                    }
                }
                finish_local_writer_gracefully(local_write).await?;
                return Ok(open_from_server);
            }
        }
    }
}

#[cfg(test)]
static CLIENT_MUX_UPLOAD_READ_BYTES: AtomicU64 = AtomicU64::new(0);

/// Nominal producer hold only: Tokio timer resolution and shared-channel/socket
/// backpressure can extend delivery. Explicit jitter keeps the original path.
const CLIENT_TCP_MUX_TAIL_HOLD: Duration = Duration::from_millis(1);

struct ClientMuxUploadTail {
    bytes: Vec<u8>,
    pool: MuxPayloadPool,
}

impl Drop for ClientMuxUploadTail {
    fn drop(&mut self) {
        // Cancellation never sends asynchronously; recycle only uncommitted
        // local bytes, including a tail parked behind channel backpressure.
        self.pool.put(std::mem::take(&mut self.bytes));
    }
}

fn client_mux_tail_append_len(buffered: usize, available: usize, capacity: usize) -> usize {
    available.min(capacity - buffered)
}

async fn flush_client_mux_upload_tail(
    frame_tx: &ClientMuxStreamTx,
    stream_id: u32,
    tail: &mut ClientMuxUploadTail,
    deadline: &mut Option<Instant>,
) -> Result<(), ClientRuntimeError> {
    *deadline = None;
    if !tail.bytes.is_empty() {
        // Reserve first so cancellation or receiver closure leaves the bytes
        // owned by the synchronous pool-return guard, never a pending send.
        let slot = frame_tx
            .reserve()
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        let payload = std::mem::replace(&mut tail.bytes, tail.pool.take());
        slot.send(MuxFrame {
            stream_id,
            kind: MuxFrameKind::Data,
            payload,
        });
    }
    Ok(())
}

#[cfg(kani)]
mod client_mux_tail_proofs {
    use super::client_mux_tail_append_len;

    // Actual shipping append plan, under the caller's bounded-tail invariant.
    // This covers arithmetic, not asynchronous scheduling or delivery latency.
    #[kani::proof]
    fn append_plan_bounds_one_payload_and_makes_progress() {
        let capacity = kani::any::<u16>() as usize;
        kani::assume(capacity > 0);
        let buffered = kani::any::<u16>() as usize;
        kani::assume(buffered < capacity);
        let available = kani::any::<u16>() as usize;
        let take = client_mux_tail_append_len(buffered, available, capacity);
        assert!(take <= available);
        assert!(buffered + take <= capacity);
        assert!(available == 0 || take > 0);
        if available >= capacity - buffered {
            assert_eq!(buffered + take, capacity);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn client_mux_upload_loop<L>(
    mut local_read: L,
    frame_tx: ClientMuxStreamTx,
    stream_id: u32,
    chunk_size: usize,
    cid: u64,
    payload_pool: MuxPayloadPool,
    hold: Duration,
    read_buffer_len: usize,
    // Set once the stream's Reset is in its queue, so that the caller sends no other.
    reset_queued: &AtomicBool,
) -> Result<(), ClientRuntimeError>
where
    L: LocalReader,
{
    let mut local_buf = vec![0_u8; read_buffer_len];
    let max_payload_len = MuxFrame::max_payload_len(chunk_size);
    if max_payload_len == 0 {
        return Err(ClientRuntimeError::TlsRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(0),
        ));
    }
    let mut tail = ClientMuxUploadTail {
        bytes: if hold.is_zero() {
            Vec::new()
        } else {
            payload_pool.take()
        },
        pool: payload_pool.clone(),
    };
    let mut tail_deadline = None;

    loop {
        // Check before polling even an always-ready socket. New input must not
        // postpone the oldest byte, and timeout_at alone polls its I/O first.
        let read = if let Some(deadline) = tail_deadline {
            if Instant::now() >= deadline {
                flush_client_mux_upload_tail(&frame_tx, stream_id, &mut tail, &mut tail_deadline)
                    .await?;
                continue;
            }
            match timeout_at(deadline, local_read.read(&mut local_buf)).await {
                Ok(read) => read,
                Err(_) => {
                    flush_client_mux_upload_tail(
                        &frame_tx,
                        stream_id,
                        &mut tail,
                        &mut tail_deadline,
                    )
                    .await?;
                    continue;
                }
            }
        } else {
            local_read.read(&mut local_buf).await
        };
        let mut n = match read {
            Ok(n) => n,
            Err(err) => {
                // What was read before a local RST still belongs to the server, so
                // the stream's Reset takes its turn behind it, as a Fin would.
                flush_client_mux_upload_tail(&frame_tx, stream_id, &mut tail, &mut tail_deadline)
                    .await?;
                send_mux_frame(&frame_tx, stream_id, MuxFrameKind::Reset, Vec::new()).await?;
                reset_queued.store(true, Ordering::Release);
                return Err(err.into());
            }
        };
        #[cfg(test)]
        CLIENT_MUX_UPLOAD_READ_BYTES.fetch_add(n as u64, Ordering::Relaxed);
        if n == 0 {
            if !tail.bytes.is_empty() && frame_tx.max_capacity() >= 2 {
                // Reserve both slots up front so the writer sees tail Data + Fin
                // back-to-back and coalesces them into a single outer TLS record
                // when they fit, while cancellation still recycles uncommitted bytes.
                let mut slots = frame_tx
                    .reserve_many(2)
                    .await
                    .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
                let payload = std::mem::replace(&mut tail.bytes, tail.pool.take());
                slots.next().expect("reserved data slot").send(MuxFrame {
                    stream_id,
                    kind: MuxFrameKind::Data,
                    payload,
                });
                slots.next().expect("reserved fin slot").send(MuxFrame {
                    stream_id,
                    kind: MuxFrameKind::Fin,
                    payload: Vec::new(),
                });
                return Ok(());
            }
            flush_client_mux_upload_tail(&frame_tx, stream_id, &mut tail, &mut tail_deadline)
                .await?;
            send_mux_frame(&frame_tx, stream_id, MuxFrameKind::Fin, Vec::new()).await?;
            return Ok(());
        }
        let received_at = Instant::now();
        if !hold.is_zero() && tail.bytes.is_empty() {
            tail_deadline = Some(received_at + hold);
        }
        // Held reads are appended before polling again: the drain helper's Err
        // cannot report a successfully consumed partial prefix. The zero-hold
        // path keeps its original opportunistic-drain behavior.
        if hold.is_zero() {
            n = local_read.drain_ready(&mut local_buf, n)?;
            for chunk in local_buf[..n].chunks(max_payload_len) {
                send_mux_frame(
                    &frame_tx,
                    stream_id,
                    MuxFrameKind::Data,
                    payload_pool.take_filled(chunk),
                )
                .await?;
            }
        } else {
            let mut input = &local_buf[..n];
            while !input.is_empty() {
                if tail.bytes.is_empty() {
                    // Full-frame sends can block; a remaining short suffix
                    // keeps this read's original receipt time, never a new hold.
                    tail_deadline = Some(received_at + hold);
                }
                let take =
                    client_mux_tail_append_len(tail.bytes.len(), input.len(), max_payload_len);
                tail.bytes.extend_from_slice(&input[..take]);
                input = &input[take..];
                if tail.bytes.len() == max_payload_len {
                    flush_client_mux_upload_tail(
                        &frame_tx,
                        stream_id,
                        &mut tail,
                        &mut tail_deadline,
                    )
                    .await?;
                }
            }
        }
        tracing::trace!(
            cid,
            stream_id,
            bytes = n,
            "queued client mux upload payload"
        );
    }
}

/// The reader loop's handle to a stream's download direction: a bounded data
/// channel to that stream's own download task, plus the shared terminal flag. The
/// reader `try_send`s decrypted data here (never touching the local socket, never
/// blocking), and stamps `terminal` for the end-of-stream outcome. The download
/// task (spawned at registration) owns the socket write half and the completion
/// one-shot.
struct ClientDownloadStream {
    events: mpsc::Sender<DownloadEvent>,
    terminal: StreamTerminal,
    /// `Some` for a datagram stream: a full channel drops the datagram (counted
    /// here) instead of back-pressuring the shared reader, as UDP would.
    datagram_drops: Option<Arc<AtomicU64>>,
    /// `Some` for a byte stream whose local writer accepts bytes without waiting.
    /// The reader uses it only while [`StreamTerminal::all_written`]: every earlier
    /// byte has reached the application, so the next one may skip the queue.
    direct: Option<Box<dyn DirectWriter>>,
    /// Moved to `half_closed_uploads` when download completes cleanly (`Fin`) so
    /// a later server `Reset` or carrier death still wakes a half-closed upload.
    upload_abort_tx: Option<oneshot::Sender<()>>,
}

impl Drop for ClientDownloadStream {
    fn drop(&mut self) {
        // First-writer-wins: if the reader task is aborted (for example when
        // the writer fails first) or the stream drops without Fin, stamp Reset
        // so a backpressured download task wakes promptly instead of hanging
        // until the 600s idle timeout.
        self.terminal.set(DownloadOutcome::Reset);
    }
}

/// Only an explicit Fin completes a download. The reader can stop before
/// handing a queued registration to its download task.
async fn client_mux_await_download(
    outcome_rx: oneshot::Receiver<DownloadOutcome>,
    cid: u64,
) -> Result<(), ClientRuntimeError> {
    match outcome_rx.await {
        Ok(DownloadOutcome::Fin) => Ok(()),
        Ok(DownloadOutcome::Reset) | Err(_) => Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("mux download ended without a clean FIN for cid {cid}"),
        )
        .into()),
    }
}

/// A stream's own download task: owns the local socket write half and drains its
/// bounded event channel to it. Because each stream has its OWN task and channel,
/// a slow (or non-reading) local app blocks only this task on `write_all`; the
/// shared reader loop keeps servicing every other stream. Reports the terminal
/// outcome (Fin/Reset) back to the per-connection task via `outcome_tx`.
///
/// An explicit `Fin`/`Reset` event sets the reported outcome. If the channel
/// closes without one (the reader/session dropped the sender on a hard error),
/// the outcome defaults to `Reset` so a truncated download surfaces as a
/// connection error rather than a clean, complete-looking EOF.
async fn client_mux_download_loop(
    mut guard: MuxDownloadWriter,
    mut events: mpsc::Receiver<DownloadEvent>,
    terminal: StreamTerminal,
    outcome_tx: oneshot::Sender<DownloadOutcome>,
    idle: Duration,
    epoch: Option<(watch::Receiver<u64>, u64)>,
    cancel_rx: Option<oneshot::Receiver<()>>,
) {
    // Drain queued data to the local socket. The channel closes (recv -> None)
    // once the reader has dropped its sender, which it does AFTER stamping the
    // terminal flag — so every queued byte is flushed before we read the outcome.
    //
    // Normal payload writes and graceful shutdown are bounded by `idle`
    // (CLIENT_RELAY_IDLE_TIMEOUT in production). Once `Reset` is stamped (server
    // reset, stall reset, or carrier failure), remaining queued payloads share
    // one aggregate `CLIENT_MUX_STALL_RESET_GRACE` deadline while polling the
    // SAME pinned `write_all` future so a live app finishes draining already-
    // authenticated bytes with zero duplication, whereas a backpressured sink
    // aborts promptly instead of hanging for 10+ minutes.
    let drain = async {
        let local_write = guard.writer();
        let mut reset_deadline: Option<Instant> = None;
        let reset_grace = idle.min(CLIENT_MUX_STALL_RESET_GRACE);
        while let Some(DownloadEvent(payload)) = events.recv().await {
            if !payload.is_empty() {
                if reset_deadline.is_none() && terminal.is_reset() {
                    reset_deadline = Some(Instant::now() + reset_grace);
                }
                let write = local_write.write_all(&payload);
                tokio::pin!(write);
                let write_ok = if let Some(deadline) = reset_deadline {
                    matches!(timeout_at(deadline, &mut write).await, Ok(Ok(())))
                } else {
                    let idle_sleep = sleep(idle);
                    tokio::pin!(idle_sleep);
                    tokio::select! {
                        biased;
                        res = &mut write => res.is_ok(),
                        () = &mut idle_sleep => false,
                        () = terminal.wait_reset() => {
                            let deadline = Instant::now() + reset_grace;
                            reset_deadline = Some(deadline);
                            matches!(timeout_at(deadline, &mut write).await, Ok(Ok(())))
                        }
                    }
                };
                if !write_ok {
                    return DownloadOutcome::Reset;
                }
            }
            terminal.note_written();
        }
        let outcome = terminal.outcome();
        if matches!(outcome, DownloadOutcome::Fin)
            && !matches!(timeout(idle, local_write.shutdown()).await, Ok(Ok(())))
        {
            return DownloadOutcome::Reset;
        }
        outcome
    };
    // Retiring the carrier or cancelling the owning stream interrupts a
    // download already parked on local write or graceful shutdown.
    let retired = async {
        match epoch {
            Some((mut epoch, birth)) => epoch_left(&mut epoch, birth).await,
            None => std::future::pending::<()>().await,
        }
    };
    let cancelled = async {
        match cancel_rx {
            Some(rx) => {
                let _ = rx.await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let outcome = tokio::select! {
        biased;
        () = retired => DownloadOutcome::Reset,
        () = cancelled => DownloadOutcome::Reset,
        outcome = drain => outcome,
    };
    if matches!(outcome, DownloadOutcome::Fin) {
        guard.0.take();
    }
    drop(guard);
    let _ = outcome_tx.send(outcome);
}

/// Keeps the reader's unanswered-Open set (stream id -> `relay_now_millis()` when
/// opened) in step with a control message: every queued Open waits for a receipt
/// acknowledgement; the per-connection task's exit disarms it.
fn track_unanswered_open(unanswered: &mut HashMap<u32, u64>, control: &ClientStreamControl) {
    match control {
        ClientStreamControl::Register(reg) => {
            unanswered.insert(reg.stream_id, relay_now_millis());
        }
        ClientStreamControl::RegisterDatagrams(reg) => {
            unanswered.insert(reg.stream_id, relay_now_millis());
        }
        ClientStreamControl::Deregister(stream_id) => {
            unanswered.remove(stream_id);
        }
    }
}

/// Applies a control message to the reader-owned download-stream map. Register
/// spawns the stream's download task and records its data sender + terminal flag;
/// Deregister drops the sender (the task drains any queued data, then exits with
/// whatever terminal outcome was stamped). Keeping this in one place ensures both
/// the select arm and the opportunistic drain handle deregistration identically.
fn apply_client_stream_control(
    local_writes: &mut HashMap<u32, ClientDownloadStream>,
    half_closed_uploads: &mut HashMap<u32, oneshot::Sender<()>>,
    control: ClientStreamControl,
    idle: Duration,
    stream_channel: usize,
) {
    match control {
        ClientStreamControl::Register(mut reg) => {
            half_closed_uploads.remove(&reg.stream_id);
            let (events_tx, events_rx) = mpsc::channel(stream_channel.max(1));
            let terminal = StreamTerminal::new();
            let direct = reg.local_write.writer().direct();
            tokio::spawn(client_mux_download_loop(
                reg.local_write,
                events_rx,
                terminal.clone(),
                reg.outcome_tx,
                idle,
                reg.epoch,
                reg.cancel_rx,
            ));
            local_writes.insert(
                reg.stream_id,
                ClientDownloadStream {
                    events: events_tx,
                    terminal,
                    datagram_drops: None,
                    direct,
                    upload_abort_tx: reg.upload_abort_tx,
                },
            );
        }
        ClientStreamControl::RegisterDatagrams(reg) => {
            half_closed_uploads.remove(&reg.stream_id);
            local_writes.insert(
                reg.stream_id,
                ClientDownloadStream {
                    events: reg.events,
                    terminal: reg.terminal,
                    datagram_drops: Some(reg.dropped),
                    direct: None,
                    upload_abort_tx: None,
                },
            );
        }
        ClientStreamControl::Deregister(stream_id) => {
            // Dropping the sender closes the channel; the download task drains any
            // queued frames, shuts the socket, and exits. No terminal stamp here:
            // deregister is the per-connection task's own exit, not a server
            // Fin/Reset, so the default (Reset) applies only if nothing else set it.
            local_writes.remove(&stream_id);
            half_closed_uploads.remove(&stream_id);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn client_mux_reader_loop<R>(
    server_records: R,
    mut open_from_server: DataRecordCodec,
    mut register_rx: mpsc::Receiver<ClientStreamControl>,
    cid: u64,
    idle: Duration,
    health: Arc<MuxCarrierHealth>,
    watchdog: MuxCarrierWatchdog,
    limits: ClientRelayLimits,
) -> Result<(), ClientRuntimeError>
where
    R: LegReader,
{
    let partial_record = Arc::new(PartialRecordWatch::new(relay_now_millis));
    let mut server_records = TrackedLegReader::new(server_records, Arc::clone(&partial_record));
    let mut server_record = Vec::new();
    let mut extra_record = Vec::new();
    let mut batch_records = Vec::new();
    let mut batch_plaintext = Vec::new();
    let mut deferred_read_error: Option<io::Error> = None;
    let mut feedback_rng = StdRng::from_entropy();
    let mut bulk_feedback = BulkFeedbackCadence::new(&mut feedback_rng);
    let mut local_writes: HashMap<u32, ClientDownloadStream> = HashMap::new();
    let mut half_closed_uploads: HashMap<u32, oneshot::Sender<()>> = HashMap::new();
    let mut unanswered_opens: HashMap<u32, u64> = HashMap::new();
    let mut register_open = true;
    // One backstop for the whole session: it re-arms from the activity clock by
    // itself, so a busy carrier neither creates nor cancels a timer per record.
    let idle_backstop = client_relay_idle_watchdog(health.relay_activity.clone(), idle);
    tokio::pin!(idle_backstop);
    loop {
        if server_records.at_record_boundary() {
            partial_record.clear();
        } else {
            partial_record.arm_if_unset();
        }
        let partial_since = partial_record.since();
        let watchdog_due = watchdog.next_check(&unanswered_opens, partial_since, &health);
        let read_result = if let Some(err) = deferred_read_error.take() {
            Err(err)
        } else {
            tokio::select! {
                biased;
                // Poll idle first so a continuously readable cover-only carrier
                // cannot starve the business-traffic backstop.
                _ = &mut idle_backstop => {
                    tracing::debug!(cid, "client mux idle backstop reached; tearing down session");
                    // Streams that finished cleanly already received an
                    // authenticated MuxFrameKind::Fin and left `local_writes`.
                    // Any remaining stream is incomplete and must reset.
                    shutdown_client_download_streams(
                        &mut local_writes,
                        &mut half_closed_uploads,
                        DownloadOutcome::Reset,
                    );
                    return Ok(());
                },
                registration = register_rx.recv(), if register_open => {
                    match registration {
                        Some(control) => {
                            track_unanswered_open(&mut unanswered_opens, &control);
                            apply_client_stream_control(
                                &mut local_writes,
                                &mut half_closed_uploads,
                                control,
                                idle,
                                limits.stream_channel,
                            );
                        }
                        None => register_open = false,
                    }
                    continue;
                }
                result = read_next_record(&mut server_records, &mut server_record) => result,
                // Dead-carrier watchdog: an Open the server must answer (with no
                // record or drained write since) OR an already-started incoming
                // TLS record that stops arriving mid-record. Steer new substreams
                // away first; past the dead threshold, reset every substream so
                // apps retry on a fresh session instead of hanging until the idle
                // backstop. Purely local: nothing is sent. Polled after the read
                // so a record that has already arrived counts.
                _ = carrier_check_due(
                    watchdog_due,
                    partial_since.is_none().then_some(partial_record.as_ref()),
                ) => {
                    match watchdog.verdict(&unanswered_opens, partial_record.since(), &health) {
                        CarrierVerdict::Dead => {
                            tracing::debug!(cid, "client mux carrier unresponsive; resetting its streams");
                            shutdown_client_download_streams(
                                &mut local_writes,
                                &mut half_closed_uploads,
                                DownloadOutcome::Reset,
                            );
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "client mux carrier unresponsive",
                            )
                            .into());
                        }
                        CarrierVerdict::Suspect => {
                            if !health.is_suspect() {
                                tracing::debug!(cid, "client mux carrier silent; steering new streams away");
                                health.mark_suspect();
                            }
                        }
                        CarrierVerdict::Alive => {}
                    }
                    continue;
                }
            }
        };
        match read_result {
            Ok(()) => {}
            Err(err) if server_records.is_clean_close(&err) => {
                // Record-aligned TCP EOF does not authenticate completion of
                // in-flight mux streams: streams without an authenticated
                // MuxFrameKind::Fin must reset rather than report graceful EOF.
                shutdown_client_download_streams(
                    &mut local_writes,
                    &mut half_closed_uploads,
                    DownloadOutcome::Reset,
                );
                return Ok(());
            }
            Err(err) => {
                shutdown_client_download_streams(
                    &mut local_writes,
                    &mut half_closed_uploads,
                    DownloadOutcome::Reset,
                );
                return Err(ClientRuntimeError::Io(err));
            }
        }
        health.mark_alive();
        // Records to open from this task's own buffers; zero when the leg lends
        // them out of its window instead.
        let mut copied_records = 0;
        if server_records.window().is_none() {
            log_record_read(
                cid,
                "server->client",
                "client-mux-outer-reader",
                &server_record,
            );

            // Opportunistically grab any records that are already buffered so a bulk
            // burst can be opened across the crypto pool instead of pinning every open
            // on this task.
            (copied_records, deferred_read_error) = drain_buffered_download_batch(
                &mut server_records,
                &server_record,
                &mut extra_record,
                &mut batch_records,
                "client-mux-outer-reader",
                cid,
                limits.open_batch_bytes,
            )
            .await;
        }

        // Absorb any control messages queued alongside these records so a
        // stream's write half is always present before its first Data, and a
        // deregister from an exited per-connection task is applied promptly.
        while let Ok(control) = register_rx.try_recv() {
            track_unanswered_open(&mut unanswered_opens, &control);
            apply_client_stream_control(
                &mut local_writes,
                &mut half_closed_uploads,
                control,
                idle,
                limits.stream_channel,
            );
        }

        // Open + dispatch the batch. Any AEAD-open, decode, or dispatch error
        // here (e.g. an on-path byte-flip surfacing as DataRecordError::Aead, or a
        // codec desync) must signal each in-flight stream a Reset, exactly like the
        // hard read-error arm above.
        let processed: Result<(), ClientRuntimeError> = async {
            loop {
                let frames_payload: &[u8] = if let Some(window) = server_records.window() {
                    // One record at a time, opened where the socket put it. Frames
                    // never span records, so this decodes the same frames in the
                    // same order as opening the records together.
                    let Some(record) = window.next_record()? else {
                        break;
                    };
                    log_record_read(cid, "server->client", "client-mux-outer-reader", record);
                    let payload = open_from_server
                        .open_slice_in_place(record)
                        .map_err(ClientHandshakeError::from)?;
                    &record[payload]
                } else {
                    let record_count = std::mem::take(&mut copied_records);
                    if record_count == 0 {
                        break;
                    }
                    if record_count == 1 {
                        let payload = open_from_server
                            .open_in_place_payload_range(&mut server_record)
                            .map_err(ClientHandshakeError::from)?;
                        &server_record[payload]
                    } else {
                        // Frames never span records (the sender keeps records
                        // frame-aligned), so decoding the concatenated plaintext is
                        // equivalent to decoding each record's plaintext in order.
                        batch_plaintext.clear();
                        let payload_bytes =
                            batch_records.len() - record_count * crate::tls::record::TLS_HEADER_LEN;
                        if limits.parallel_open(&open_from_server, record_count, payload_bytes) {
                            open_from_server
                                .open_concat_records_parallel(
                                    parallel::global(),
                                    &batch_records,
                                    &mut batch_plaintext,
                                )
                                .map_err(ClientHandshakeError::from)?;
                        } else {
                            open_from_server
                                .open_concat_records(&mut batch_records, &mut batch_plaintext)
                                .map_err(ClientHandshakeError::from)?;
                        }
                        batch_plaintext.as_slice()
                    }
                };
                let mut frames = frames_payload;
                while !frames.is_empty() {
                    let (frame, used) = MuxFrame::decode_ref_prefix(frames)?;
                    if frame.kind != MuxFrameKind::Cover {
                        bump_client_relay_activity(&health.relay_activity);
                    }
                    if health.bulk_feedback_enabled
                        && frame.kind == MuxFrameKind::Data
                        && !frame.payload.is_empty()
                        && bulk_feedback
                            .observe_payload_bytes(frame.payload.len(), &mut feedback_rng)
                    {
                        health.request_bulk_feedback();
                    }
                    unanswered_opens.remove(&frame.stream_id);
                    dispatch_client_mux_frame(
                        &mut local_writes,
                        &mut half_closed_uploads,
                        frame,
                        cid,
                        &health,
                    )
                    .await;
                    frames = &frames[used..];
                }
            }
            Ok::<(), ClientRuntimeError>(())
        }
        .await;
        if let Err(err) = processed {
            shutdown_client_download_streams(
                &mut local_writes,
                &mut half_closed_uploads,
                DownloadOutcome::Reset,
            );
            return Err(err);
        }
    }
}

/// Waits for the dead-carrier watchdog's next verdict or for an unfinished
/// incoming record to arm it. Building the sleep here means no timer exists
/// while idle at a record boundary with no unanswered Open.
async fn carrier_check_due(due: Option<Duration>, wait_partial: Option<&PartialRecordWatch>) {
    match (due, wait_partial) {
        (Some(due), Some(partial)) => {
            tokio::select! {
                _ = sleep(due) => {}
                _ = partial.wait_armed() => {}
            }
        }
        (Some(due), None) => sleep(due).await,
        (None, Some(partial)) => partial.wait_armed().await,
        (None, None) => std::future::pending().await,
    }
}

/// Waits for the next record from the carrier: in the leg's own window when it
/// has one, otherwise in `record`.
async fn read_next_record<R: LegReader>(leg: &mut R, record: &mut Vec<u8>) -> io::Result<()> {
    if leg.window().is_some() {
        leg.fill_window().await
    } else {
        leg.read_record_into(record).await
    }
}

/// Hands a decrypted download frame to its stream's own download task over the
/// stream's bounded channel. The common path is a NON-BLOCKING `try_send`, so the
/// reader keeps dispatching to every other stream and is never head-of-line-
/// blocked by one slow (or stalled) local app.
///
/// Back-pressure resolution on a full channel: a full channel does NOT by itself
/// mean the app has stalled — the reader can dispatch a whole open-batch of DATA
/// frames (up to ~1 MiB, far more than the channel depth) before a stream's
/// download task next gets to drain, so a live app that is merely slower than a
/// bulk burst transiently fills it too. So on a full channel the reader falls back
/// to a BOUNDED blocking send ([`CLIENT_MUX_STALL_RESET_GRACE`]): if a slot frees
/// within the window the app was just slow (the frame is delivered, nothing is
/// reset); if the window elapses with no drain the stream is genuinely stalled and
/// is RESET — signalled `Reset`, dropped from the map, and (via the download
/// task's Reset outcome) torn down upstream so the server releases its target
/// socket. This bounds per-stream memory to the channel depth and caps how long
/// one stalled app can hold the shared reader, while never falsely resetting a
/// live download that drains at the link rate.
///
/// The Data payload borrows the reused record buffer, so it is copied into the
/// channel event; this is the (bounded, per-frame) cost of decoupling the reader
/// from every local app's write speed — the alternative (reader-inline
/// `write_all`, or an UNBOUNDED blocking `send().await`) head-of-line-blocks the
/// whole carrier on the slowest local app.
///
/// A local writer with a [`DirectWriter`] avoids that cost while it keeps up: it
/// takes the payload straight from the record buffer, without waiting, as long as
/// nothing is queued ahead of it. What it does not take follows the path above.
async fn dispatch_client_mux_frame(
    local_writes: &mut HashMap<u32, ClientDownloadStream>,
    half_closed_uploads: &mut HashMap<u32, oneshot::Sender<()>>,
    frame: MuxFrameRef<'_>,
    cid: u64,
    health: &MuxCarrierHealth,
) {
    use tokio::sync::mpsc::error::TrySendError;
    match frame.kind {
        MuxFrameKind::Data => {
            if !frame.payload.is_empty() {
                if let Some(stream) = local_writes.get_mut(&frame.stream_id) {
                    let mut payload = frame.payload;
                    if let Some(direct) = &mut stream.direct {
                        if stream.terminal.all_written() {
                            payload = &payload[direct.write_now(payload).min(payload.len())..];
                            if payload.is_empty() {
                                return;
                            }
                        }
                    }
                    if stream.datagram_drops.is_none() {
                        stream.terminal.note_queued();
                    }
                    match stream.events.try_send(DownloadEvent(payload.to_vec())) {
                        Ok(()) => {}
                        Err(TrySendError::Closed(_)) => {
                            // The stream's download task is gone (local app
                            // closed): stop trying to feed it.
                            local_writes.remove(&frame.stream_id);
                        }
                        Err(TrySendError::Full(_)) if stream.datagram_drops.is_some() => {
                            // A datagram stream never back-pressures the shared
                            // reader: like a full socket buffer, drop and count.
                            if let Some(dropped) = &stream.datagram_drops {
                                dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(TrySendError::Full(event)) => {
                            // Channel full: the app is draining slower than this
                            // burst. Don't reset yet — wait UP TO the grace window
                            // for a slot to free. Clone the sender so the map
                            // borrow ends before the await (the reset arm re-takes
                            // it). A live app frees a slot in well under the grace;
                            // only a genuinely stalled one never drains.
                            let sender = stream.events.clone();
                            let sent = timeout(CLIENT_MUX_STALL_RESET_GRACE, sender.send(event));
                            match health.app_wait(sent).await {
                                // Drained within the window: live-but-slow stream.
                                Ok(Ok(())) => {}
                                // Download task vanished while we waited.
                                Ok(Err(_)) => {
                                    local_writes.remove(&frame.stream_id);
                                }
                                // No drain for the whole window: a real stall.
                                // Reset only this stream so the reader is freed and
                                // memory stays bounded. Stamp Reset, then drop the
                                // sender — the task's Reset outcome propagates
                                // upstream (server releases its target).
                                Err(_) => {
                                    tracing::debug!(
                                        cid,
                                        stream_id = frame.stream_id,
                                        "client mux download stalled; resetting the stream"
                                    );
                                    if let Some(stream) = local_writes.remove(&frame.stream_id) {
                                        stream.terminal.set(DownloadOutcome::Reset);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        MuxFrameKind::Fin => {
            if let Some(mut stream) = local_writes.remove(&frame.stream_id) {
                if let Some(upload_abort_tx) = stream.upload_abort_tx.take() {
                    half_closed_uploads.insert(frame.stream_id, upload_abort_tx);
                }
                // Stamp Fin, then drop the sender: the task flushes queued data,
                // then reads the flag and reports a clean EOF.
                stream.terminal.set(DownloadOutcome::Fin);
            }
        }
        MuxFrameKind::Reset => {
            if let Some(stream) = local_writes.remove(&frame.stream_id) {
                stream.terminal.set(DownloadOutcome::Reset);
            }
            if let Some(upload_abort_tx) = half_closed_uploads.remove(&frame.stream_id) {
                let _ = upload_abort_tx.send(());
            }
        }
        MuxFrameKind::Cover => {}
        MuxFrameKind::Open => {
            // The server never legitimately opens a stream toward the client
            // (the client is the mux initiator). Treat an unexpected Open as a
            // single-stream anomaly: reset that stream id if we know it and
            // otherwise ignore it. Crucially, do NOT propagate an error out of
            // the shared reader loop — doing so would tear down every concurrent
            // stream and (because the writer keeps the frame channel open) leave
            // the whole client mux session permanently poisoned until restart.
            tracing::debug!(
                cid,
                stream_id = frame.stream_id,
                "ignoring unexpected server-originated mux Open frame"
            );
            if let Some(stream) = local_writes.remove(&frame.stream_id) {
                stream.terminal.set(DownloadOutcome::Reset);
            }
            if let Some(upload_abort_tx) = half_closed_uploads.remove(&frame.stream_id) {
                let _ = upload_abort_tx.send(());
            }
        }
    }
}

/// Ends every download stream when the session ends, signaling each stream's
/// download task the REASON explicitly: a clean close sends Fin (graceful EOF)
/// while a hard session error sends Reset, so the local app sees a connection
/// error instead of a truncated response delivered as success. Draining the map
/// also drops each event sender, so any task still busy writing exits once its
/// queued frames flush. Any half-closed upload still waiting after its download
/// FIN is also signalled so it does not park indefinitely on a dead carrier.
fn shutdown_client_download_streams(
    local_writes: &mut HashMap<u32, ClientDownloadStream>,
    half_closed_uploads: &mut HashMap<u32, oneshot::Sender<()>>,
    outcome: DownloadOutcome,
) {
    for (_, stream) in local_writes.drain() {
        // Stamp the reason, then drop the sender (end of this scope): each task
        // flushes its queued data, reads the flag, and reports Fin or Reset.
        stream.terminal.set(outcome);
    }
    for (_, upload_abort_tx) in half_closed_uploads.drain() {
        let _ = upload_abort_tx.send(());
    }
}

async fn wait_optional_sleep(timer: &mut Option<Pin<Box<tokio::time::Sleep>>>) {
    match timer.as_mut() {
        Some(sleep) => sleep.await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn client_mux_writer_loop<W>(
    mut server_write: W,
    mut seal_to_server: DataRecordCodec,
    mut scheduler: ClientMuxScheduler,
    cover: CoverTrafficProfile,
    cid: u64,
    payload_pool: MuxPayloadPool,
    health: Arc<MuxCarrierHealth>,
    stall: Duration,
    limits: ClientRelayLimits,
) -> Result<(), ClientRuntimeError>
where
    W: LegWriter,
{
    let mut seal_scratch = if limits.parallel_aead {
        RelaySealScratch::with_payload_capacity(seal_to_server.max_plaintext_len())
    } else {
        RelaySealScratch::default()
    };
    let mut rng = StdRng::from_entropy();
    let mut sent_first_frame = false;
    let mut cover_sleep = cover
        .is_enabled()
        .then(|| Box::pin(sleep(cover.sample_interval(&mut rng))));
    // While set and in the future, the client->server link is the bottleneck:
    // cap Standard batches to `CLIENT_MUX_FAIR_BATCH_BYTES` (Constrained's
    // 4-frame batch is already <= 64 KiB).
    let mut link_bound_until: Option<Instant> = None;

    loop {
        if let Some(timer) = cover_sleep.as_mut() {
            if timer.is_elapsed() {
                health.clear_bulk_feedback();
                let _ = bounded_client_mux_write(
                    write_client_mux_frame(
                        &mut server_write,
                        &mut seal_to_server,
                        MuxFrame {
                            stream_id: 0,
                            kind: MuxFrameKind::Cover,
                            payload: Vec::new(),
                        },
                        &mut rng,
                        &mut seal_scratch,
                        cid,
                        "client-mux-cover-writer",
                        limits.parallel_aead,
                    ),
                    stall,
                    &health,
                    cid,
                )
                .await?;
                sent_first_frame = true;
                timer
                    .as_mut()
                    .reset(Instant::now() + cover.sample_interval(&mut rng));
                continue;
            }
        }

        scheduler.drain_control(&payload_pool);
        if let Some(first_frame) = scheduler.next_frame() {
            let max_bytes = if limits.parallel_aead
                && link_bound_until.is_some_and(|until| Instant::now() < until)
            {
                CLIENT_MUX_FAIR_BATCH_BYTES
            } else {
                usize::MAX
            };
            health.clear_bulk_feedback();
            // Encode, seal, and recycle every payload buffer BEFORE awaiting
            // socket space so `Constrained` holds zero queued frames across
            // `.await` and `waited` measures only the socket write.
            seal_client_mux_frames_batched(
                &mut seal_to_server,
                first_frame,
                ClientMuxBatchState {
                    scheduler: &mut scheduler,
                    limits,
                    max_bytes,
                },
                &mut rng,
                &mut seal_scratch,
                &payload_pool,
            )?;
            log_outer_write_batch(
                RelayWriteLog::new(cid, "client->server", "client-mux-writer"),
                &seal_scratch.record_lens,
                &seal_scratch.records_buf,
            );
            let waited = bounded_client_mux_write(
                async {
                    server_write
                        .write_records(seal_scratch.records_buf.as_slice())
                        .await
                        .map_err(ClientRuntimeError::from)
                },
                stall,
                &health,
                cid,
            )
            .await?;
            seal_scratch.records_buf.clear();
            if waited >= CLIENT_MUX_LINK_BOUND_WAIT {
                link_bound_until = Some(Instant::now() + CLIENT_MUX_LINK_BOUND_HOLD);
            }
            sent_first_frame = true;
            bump_client_relay_activity(&health.relay_activity);
            continue;
        }

        if scheduler.is_finished() {
            let _ = server_write.shutdown().await;
            return Ok(());
        }

        if sent_first_frame && health.bulk_feedback_enabled && health.take_bulk_feedback() {
            write_client_mux_bulk_feedback(
                &mut server_write,
                &mut seal_to_server,
                &mut rng,
                &mut seal_scratch,
                &health,
                stall,
                cid,
            )
            .await?;
            continue;
        }

        tokio::select! {
            biased;
            control = scheduler.control.recv(), if scheduler.control_open => match control {
                Some(control) => scheduler.apply_control(control, &payload_pool),
                None => scheduler.control_open = false,
            },
            _ = scheduler.wake.notified() => {}
            _ = wait_optional_sleep(&mut cover_sleep), if cover_sleep.is_some() => {}
            _ = health.bulk_feedback_wake.notified(), if sent_first_frame && health.bulk_feedback_enabled => {}
        }
    }
}

/// Emits one decode-transparent empty-plaintext outer TLS record sized to an
/// observed Safari H2 reverse-control bucket. Never bumps `relay_activity`.
async fn write_client_mux_bulk_feedback<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    health: &MuxCarrierHealth,
    stall: Duration,
    cid: u64,
) -> Result<(), ClientRuntimeError>
where
    W: LegWriter,
    R: rand::Rng + rand::RngCore + rand::CryptoRng + ?Sized,
{
    let pad_len = BulkFeedbackCadence::sample_empty_record_pad(true, rng);
    scratch.records_buf.clear();
    codec
        .seal_into_exact_padded(&[], pad_len, rng, &mut scratch.records_buf)
        .map_err(ClientHandshakeError::from)?;
    log_outer_write(
        cid,
        "client->server",
        "client-mux-bulk-feedback",
        0,
        scratch.records_buf.as_slice(),
    );
    let _ = bounded_client_mux_write(
        async {
            writer
                .write_records(scratch.records_buf.as_slice())
                .await
                .map_err(ClientRuntimeError::from)
        },
        stall,
        health,
        cid,
    )
    .await?;
    scratch.records_buf.clear();
    Ok(())
}

/// Bounds one client->server mux write by `stall` (the carrier is dead if it
/// cannot drain for that long; the error ends the session), records a write
/// that had to wait for socket space and then drained as proof the server is
/// still ACKing (see [`MUX_WRITE_WAIT_PROVES_LIVENESS`]), and returns the
/// elapsed socket wait duration so the caller can engage link-bound fair
/// batching without conflating AEAD CPU time with network backpressure.
async fn bounded_client_mux_write(
    write: impl std::future::Future<Output = Result<(), ClientRuntimeError>>,
    stall: Duration,
    health: &MuxCarrierHealth,
    cid: u64,
) -> Result<Duration, ClientRuntimeError> {
    let in_flight = WriteInFlight::start(health);
    let started = Instant::now();
    match timeout(stall, write).await {
        Ok(result) => result?,
        Err(_) => {
            tracing::debug!(cid, "client mux server-write stalled; tearing down session");
            return Err(io::Error::new(io::ErrorKind::TimedOut, "client mux write stalled").into());
        }
    }
    let waited = started.elapsed();
    if waited >= MUX_WRITE_WAIT_PROVES_LIVENESS {
        health.mark_alive();
    }
    // Only now: the proof of life above must be visible before the flag clears.
    drop(in_flight);
    Ok(waited)
}

/// Marks a client->server write in flight for the watchdog (see
/// [`MuxCarrierHealth`]'s `write_in_flight`), clearing it when dropped however
/// the write ends.
struct WriteInFlight<'a>(&'a MuxCarrierHealth);

impl<'a> WriteInFlight<'a> {
    fn start(health: &'a MuxCarrierHealth) -> Self {
        health.write_in_flight.store(true, Ordering::Relaxed);
        Self(health)
    }
}

impl Drop for WriteInFlight<'_> {
    fn drop(&mut self) {
        // Release pairs with the watchdog's Acquire load: a proof of life the
        // writer recorded before clearing the flag is seen along with the clear.
        self.0.write_in_flight.store(false, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_client_mux_frame<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    frame: MuxFrame,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    cid: u64,
    task_name: &'static str,
    parallel_aead: bool,
) -> Result<(), ClientRuntimeError>
where
    W: LegWriter,
    R: rand::Rng + rand::RngCore + rand::CryptoRng + ?Sized,
{
    let frame_payload = frame.encode()?;
    write_client_data_records_chunked(
        writer,
        codec,
        &frame_payload,
        rng,
        scratch,
        RelayWriteLog::new(cid, "client->server", task_name),
        parallel_aead,
    )
    .await
}

struct ClientMuxBatchState<'a> {
    scheduler: &'a mut ClientMuxScheduler,
    limits: ClientRelayLimits,
    max_bytes: usize,
}

/// Encodes and seals `first_frame` plus any immediately available frames from
/// `batch.scheduler` into `scratch.records_buf` — in place for profiles without
/// the crypto pool, or staged and fanned out across the crypto pool for bulk.
/// Every payload buffer is returned to `payload_pool` synchronously before
/// returning, so no frames are held across the subsequent socket `.await`.
#[allow(clippy::too_many_arguments)]
fn seal_client_mux_frames_batched<R>(
    codec: &mut DataRecordCodec,
    first_frame: MuxFrame,
    batch: ClientMuxBatchState<'_>,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    payload_pool: &MuxPayloadPool,
) -> Result<(), ClientRuntimeError>
where
    R: rand::Rng + rand::RngCore + rand::CryptoRng + ?Sized,
{
    let max_plaintext_len = codec.max_plaintext_len();
    if max_plaintext_len == 0 {
        return Err(ClientRuntimeError::TlsRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(0),
        ));
    }

    if !batch.limits.parallel_aead {
        return encode_and_seal_client_mux_frames(
            codec,
            first_frame,
            batch,
            max_plaintext_len,
            rng,
            scratch,
            payload_pool,
        );
    }

    // Phase A: drain frames into frame-aligned plaintext records, tracking
    // each record's length so the record boundaries are fixed before sealing.
    scratch.plaintext_buf.clear();
    scratch.record_lens.clear();
    let mut payload_bytes = first_frame.payload.len();
    let mut record_plaintext_len = encode_client_mux_frame(
        &mut scratch.plaintext_buf,
        first_frame,
        max_plaintext_len,
        payload_pool,
    )?;

    let mut drained = 0;
    while drained < batch.limits.frame_batch_limit && payload_bytes < batch.max_bytes {
        let Some(frame) = batch.scheduler.next_frame() else {
            break;
        };
        let frame_payload_len = frame.payload.len();
        let frame_len = MuxFrame::encoded_len(frame_payload_len)?;
        if record_plaintext_len + frame_len > max_plaintext_len {
            scratch.record_lens.push(record_plaintext_len);
            record_plaintext_len = 0;
        }
        record_plaintext_len += encode_client_mux_frame(
            &mut scratch.plaintext_buf,
            frame,
            max_plaintext_len,
            payload_pool,
        )?;
        payload_bytes += frame_payload_len;
        drained += 1;
    }
    scratch.record_lens.push(record_plaintext_len);

    // Phase B: seal every record with unchanged boundaries and sequence
    // order; only the bulk path pays the crypto-pool dispatch cost.
    scratch.records_buf.clear();
    if batch.limits.parallel_seal(
        codec,
        scratch.record_lens.len(),
        scratch.plaintext_buf.len(),
    ) {
        codec
            .seal_records_into_parallel(
                parallel::global(),
                &scratch.plaintext_buf,
                &scratch.record_lens,
                rng,
                &mut scratch.records_buf,
            )
            .map_err(ClientHandshakeError::from)?;
    } else {
        codec
            .seal_records_into(
                &scratch.plaintext_buf,
                &scratch.record_lens,
                rng,
                &mut scratch.records_buf,
            )
            .map_err(ClientHandshakeError::from)?;
    }
    Ok(())
}

/// Encodes, seals, and writes one batch of client mux frames (used by tests to
/// verify record framing directly without the writer loop).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn write_client_mux_frames_batched<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    first_frame: MuxFrame,
    batch: ClientMuxBatchState<'_>,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    log: RelayWriteLog,
    payload_pool: &MuxPayloadPool,
) -> Result<(), ClientRuntimeError>
where
    W: LegWriter,
    R: rand::Rng + rand::RngCore + rand::CryptoRng + ?Sized,
{
    seal_client_mux_frames_batched(codec, first_frame, batch, rng, scratch, payload_pool)?;
    log_outer_write_batch(log, &scratch.record_lens, &scratch.records_buf);
    writer.write_records(scratch.records_buf.as_slice()).await?;
    scratch.records_buf.clear();
    Ok(())
}

/// The batch step of [`seal_client_mux_frames_batched`] for a profile that never
/// uses the crypto pool. Frames are encoded into the outgoing records and sealed
/// there, so no plaintext batch is staged first. Frames, record boundaries, and
/// record order are the same.
#[allow(clippy::too_many_arguments)]
fn encode_and_seal_client_mux_frames<R>(
    codec: &mut DataRecordCodec,
    first_frame: MuxFrame,
    batch: ClientMuxBatchState<'_>,
    max_plaintext_len: usize,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    payload_pool: &MuxPayloadPool,
) -> Result<(), ClientRuntimeError>
where
    R: rand::Rng + rand::RngCore + rand::CryptoRng + ?Sized,
{
    let records = &mut scratch.records_buf;
    records.clear();
    scratch.record_lens.clear();
    let mut record = codec.begin_record(records);
    let mut payload_bytes = first_frame.payload.len();
    let mut record_plaintext_len =
        encode_client_mux_frame(records, first_frame, max_plaintext_len, payload_pool)?;
    let mut drained = 0;
    while drained < batch.limits.frame_batch_limit && payload_bytes < batch.max_bytes {
        let Some(frame) = batch.scheduler.next_frame() else {
            break;
        };
        let frame_payload_len = frame.payload.len();
        let frame_len = MuxFrame::encoded_len(frame_payload_len)?;
        if record_plaintext_len + frame_len > max_plaintext_len {
            codec
                .finish_record(record, rng, records)
                .map_err(ClientHandshakeError::from)?;
            scratch.record_lens.push(record_plaintext_len);
            record = codec.begin_record(records);
            record_plaintext_len = 0;
        }
        record_plaintext_len +=
            encode_client_mux_frame(records, frame, max_plaintext_len, payload_pool)?;
        payload_bytes += frame_payload_len;
        drained += 1;
    }
    codec
        .finish_record(record, rng, records)
        .map_err(ClientHandshakeError::from)?;
    scratch.record_lens.push(record_plaintext_len);
    Ok(())
}

/// Debug-logs each sealed record of a batch, mirroring the per-record
/// [`log_outer_write`] calls the serial writer used to make.
fn log_outer_write_batch(log: RelayWriteLog, record_lens: &[usize], records_buf: &[u8]) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    let mut offset = 0;
    for &plaintext_len in record_lens {
        let Ok(header) = crate::tls::record::parse_header(&records_buf[offset..]) else {
            return;
        };
        log_outer_write(
            log.cid,
            log.direction,
            log.task_name,
            plaintext_len,
            &records_buf[offset..offset + header.total_len],
        );
        offset += header.total_len;
    }
}

fn encode_client_mux_frame(
    out: &mut Vec<u8>,
    frame: MuxFrame,
    max_plaintext_len: usize,
    payload_pool: &MuxPayloadPool,
) -> Result<usize, ClientRuntimeError> {
    let frame_len = MuxFrame::encoded_len(frame.payload.len())?;
    if frame_len > max_plaintext_len {
        return Err(ClientRuntimeError::TlsRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(frame_len),
        ));
    }
    frame.encode_into(out)?;
    payload_pool.put(frame.payload);
    Ok(frame_len)
}

async fn send_mux_frame(
    stream_tx: &ClientMuxStreamTx,
    stream_id: u32,
    kind: MuxFrameKind,
    payload: Vec<u8>,
) -> Result<(), ClientRuntimeError> {
    stream_tx
        .send(MuxFrame {
            stream_id,
            kind,
            payload,
        })
        .await
}

async fn write_client_data_records_chunked<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    payload: &[u8],
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    log: RelayWriteLog,
    parallel_aead: bool,
) -> Result<(), ClientRuntimeError>
where
    W: LegWriter,
    R: rand::Rng + rand::RngCore + rand::CryptoRng + ?Sized,
{
    seal_client_data_records_chunked(codec, payload, rng, scratch, log, parallel_aead)?;
    writer.write_records(scratch.records_buf.as_slice()).await?;
    Ok(())
}

/// Seal `payload` into `scratch.records_buf` (clearing it first) using the same
/// chunking, parallel-AEAD, and debug-logging policy as
/// [`write_client_data_records_chunked`], but WITHOUT writing. Splitting the seal
/// from the write lets the bulk upload loop overlap the next local read with the
/// in-flight server write (read-ahead pipelining): the codec stays strictly
/// sequential (this runs to completion before any concurrent read), so record
/// boundaries, sequence order, padding distribution, and the on-wire byte stream
/// are unchanged.
fn seal_client_data_records_chunked<R>(
    codec: &mut DataRecordCodec,
    payload: &[u8],
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    log: RelayWriteLog,
    parallel_aead: bool,
) -> Result<(), ClientRuntimeError>
where
    R: rand::Rng + rand::RngCore + rand::CryptoRng + ?Sized,
{
    let max_chunk_len = codec.max_plaintext_len();
    if max_chunk_len == 0 {
        return Err(ClientRuntimeError::TlsRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(payload.len()),
        ));
    }
    scratch.records_buf.clear();
    let debug_records = tracing::enabled!(tracing::Level::DEBUG);
    if debug_records {
        codec
            .seal_chunks_into_reusing(payload, rng, &mut scratch.records_buf, &mut scratch.records)
            .map_err(ClientHandshakeError::from)?;
        for record in scratch.records.iter() {
            log_outer_write(
                log.cid,
                log.direction,
                log.task_name,
                record.plaintext_len,
                &scratch.records_buf[record.range.clone()],
            );
        }
    } else {
        // Fan the bulk seal across the crypto pool when the batch clears the
        // parallel threshold. The parallel path produces the SAME record
        // boundaries and advances the sequence counter identically to the serial
        // path, and each record's padding length is drawn from the identical
        // per-record distribution (`sample_padding_len` is a pure per-record draw),
        // so on-wire record sizes and the size/count histogram are unchanged.
        // NOTE: the two paths consume the RNG differently (the parallel path
        // re-seeds a per-group StdRng), so the concrete padding BYTES are not
        // bit-identical to the serial path for the same starting RNG — they are
        // only distributionally equivalent. That is fine because seal output is
        // written exactly once (no re-seal/resume relies on byte-identity). Small
        // batches stay on the low-latency serial path.
        let record_count = payload.len().div_ceil(max_chunk_len).max(1);
        if parallel_aead && codec.should_parallelize_seal(record_count, payload.len()) {
            codec
                .seal_chunks_into_parallel(
                    parallel::global(),
                    payload,
                    rng,
                    &mut scratch.records_buf,
                )
                .map_err(ClientHandshakeError::from)?;
        } else {
            codec
                .seal_chunks_into_untracked(payload, rng, &mut scratch.records_buf)
                .map_err(ClientHandshakeError::from)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct RelaySealScratch {
    records_buf: Vec<u8>,
    records: Vec<SealedRecord>,
    /// Frame-aligned record plaintext accumulated before sealing, so the seal
    /// can be fanned out across the crypto pool without changing record
    /// boundaries.
    plaintext_buf: Vec<u8>,
    record_lens: Vec<usize>,
}

impl RelaySealScratch {
    fn with_payload_capacity(capacity: usize) -> Self {
        Self {
            records_buf: Vec::with_capacity(capacity + crate::tls::record::TLS_HEADER_LEN),
            records: Vec::new(),
            plaintext_buf: Vec::with_capacity(capacity),
            record_lens: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct RelayWriteLog {
    cid: u64,
    direction: &'static str,
    task_name: &'static str,
}

impl RelayWriteLog {
    fn new(cid: u64, direction: &'static str, task_name: &'static str) -> Self {
        Self {
            cid,
            direction,
            task_name,
        }
    }
}

fn log_outer_write(
    cid: u64,
    direction: &'static str,
    task_name: &'static str,
    plaintext_len: usize,
    record: &[u8],
) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    if let Ok(header) = crate::tls::record::parse_header(record) {
        tracing::debug!(
            cid,
            direction,
            task_name,
            plaintext_len,
            sealed_len = header.payload_len,
            outer_tls_payload_len = header.payload_len,
            tls_content_type = header.content_type,
            "outer TLS record write"
        );
    }
}

/// True iff the QUIC connection was closed by the peer with the agreed
/// [`RELAY_IDLE_CLOSE_CODE`] (the server's idle watchdog fired first). Lets the
/// client treat that as a benign mutual idle teardown (Ok) instead of a relay
/// error, so a tightened server idle floor does not surface as client failures.
fn is_peer_idle_close(conn: &crate::transport::udp::quic::endpoint::Connection) -> bool {
    crate::protocol::data::is_relay_idle_close_reason(conn.close_reason().as_ref())
}

#[cfg(test)]
mod tests {
    #[tokio::test(start_paused = true)]
    async fn mux_build_failures_share_a_jittered_cooldown_and_reset_on_success() {
        let mut state = MuxPoolState::default();
        state.record_build_result(false);
        let first = state.retry_at.unwrap().duration_since(Instant::now());
        assert!((Duration::from_millis(187)..=Duration::from_millis(312)).contains(&first));
        state.record_build_result(false);
        let second = state.retry_at.unwrap().duration_since(Instant::now());
        assert!((Duration::from_millis(375)..=Duration::from_millis(625)).contains(&second));
        state.record_build_result(true);
        assert!(state.retry_at.is_none());
        assert_eq!(state.consecutive_failures, 0);
        assert!(retryable_mux_build_error(&ClientRuntimeError::Io(
            io::Error::from(io::ErrorKind::TimedOut)
        )));
        assert!(!retryable_mux_build_error(
            &ClientRuntimeError::MissingClient
        ));
        assert!(!retryable_mux_build_error(
            &ClientRuntimeError::Safari27Tls(Safari27TlsError::Certificate(
                "bad certificate".into()
            ))
        ));
    }
    use std::{io::Cursor, sync::Arc};

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::{
        io::{duplex, AsyncReadExt, AsyncWriteExt},
        time::{timeout, Duration},
    };

    use super::*;

    async fn client_mux_tail_test_producer(
        capacity: usize,
        channel_capacity: usize,
        hold: Duration,
    ) -> (
        TcpStream,
        mpsc::Receiver<MuxFrame>,
        tokio::task::JoinHandle<Result<(), ClientRuntimeError>>,
        MuxPayloadPool,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let peer = peer.unwrap();
        peer.set_nodelay(true).unwrap();
        let (local, _) = accepted.unwrap();
        local.set_nodelay(true).unwrap();
        let (read, _) = local.into_split();
        let (frames, receiver) = mpsc::channel(channel_capacity);
        let stream_tx = ClientMuxStreamTx {
            frames,
            wake: WakeOnDrop(Arc::new(Notify::new())),
        };
        let pool = MuxPayloadPool::new(capacity, 1);
        CLIENT_MUX_UPLOAD_READ_BYTES.store(0, Ordering::Relaxed);
        let upload_pool = pool.clone();
        let task = tokio::spawn(async move {
            client_mux_upload_loop(
                read,
                stream_tx,
                1,
                MuxFrame::encoded_len(capacity).unwrap(),
                1,
                upload_pool,
                hold,
                relay_read_buffer_len(capacity),
                &AtomicBool::new(false),
            )
            .await
        });
        (peer, receiver, task, pool)
    }

    async fn wait_for_client_mux_upload_bytes(bytes: u64) {
        // Keep the paused runtime runnable while actual loopback readiness is
        // delivered. Only this test advances the tail deadline's clock.
        for _ in 0..100_000 {
            if CLIENT_MUX_UPLOAD_READ_BYTES.load(Ordering::Relaxed) >= bytes {
                tokio::task::yield_now().await;
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("client mux upload did not consume the expected local bytes");
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_combines_80_and_545_before_the_oldest_deadline() {
        let (mut peer, mut frames, task, _) =
            client_mux_tail_test_producer(1024, 16, Duration::from_millis(1)).await;
        tokio::time::pause();
        peer.write_all(&[0x18; 80]).await.unwrap();
        wait_for_client_mux_upload_bytes(80).await;
        peer.write_all(&[0x29; 545]).await.unwrap();
        wait_for_client_mux_upload_bytes(625).await;
        tokio::time::advance(Duration::from_millis(2)).await;
        tokio::task::yield_now().await;
        let frame = frames.try_recv().expect("oldest tail deadline must flush");
        assert_eq!(frame.kind, MuxFrameKind::Data);
        assert_eq!(frame.payload, [&[0x18; 80][..], &[0x29; 545][..]].concat());
        assert!(frames.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    async fn wait_for_client_mux_tail_task(
        task: &tokio::task::JoinHandle<Result<(), ClientRuntimeError>>,
    ) {
        for _ in 0..100_000 {
            if task.is_finished() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("client mux tail task did not finish without advancing the clock");
    }

    #[test]
    fn client_mux_tail_append_plan_bounds_each_payload() {
        for capacity in [1, 16, 16370] {
            for buffered in 0..capacity {
                for available in [0, 1, capacity - buffered, capacity, usize::MAX] {
                    let take = client_mux_tail_append_len(buffered, available, capacity);
                    assert!(take <= available && buffered + take <= capacity);
                    assert!(available == 0 || take > 0);
                }
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_new_read_does_not_extend_the_oldest_deadline() {
        // A longer private test argument separates millisecond timer ticks; the
        // one production call still selects the nominal 1ms constant only.
        let (mut peer, mut frames, task, _) =
            client_mux_tail_test_producer(1024, 16, Duration::from_millis(10)).await;
        tokio::time::pause();
        peer.write_all(b"first").await.unwrap();
        wait_for_client_mux_upload_bytes(5).await;
        tokio::time::advance(Duration::from_millis(7)).await;
        peer.write_all(b"second").await.unwrap();
        wait_for_client_mux_upload_bytes(11).await;
        assert!(frames.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(4)).await;
        tokio::task::yield_now().await;
        assert_eq!(frames.try_recv().unwrap().payload, b"firstsecond");
        assert!(frames.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_full_frames_and_backpressured_suffix_keep_original_receipt_time() {
        let (mut peer, mut frames, task, _) =
            client_mux_tail_test_producer(16, 1, Duration::from_millis(1)).await;
        tokio::time::pause();
        let started = Instant::now();
        let bytes: Vec<_> = (0..35).collect();
        peer.write_all(&bytes).await.unwrap();
        wait_for_client_mux_upload_bytes(35).await;
        assert_eq!(
            frames.len(),
            1,
            "a complete frame is queued without advancing time"
        );
        assert_eq!(started.elapsed(), Duration::ZERO);
        // The second complete frame is held by channel backpressure, while the
        // same primary read also contains a three-byte short suffix.
        tokio::time::advance(Duration::from_millis(10)).await;
        assert_eq!(frames.try_recv().unwrap().payload, bytes[..16]);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(frames.try_recv().unwrap().payload, bytes[16..32]);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            frames.try_recv().unwrap().payload,
            bytes[32..],
            "suffix must use original receipt time, not a fresh hold after blocked sends"
        );
        assert_eq!(started.elapsed(), Duration::from_millis(10));
        peer.shutdown().await.unwrap();
        wait_for_client_mux_tail_task(&task).await;
        assert_eq!(frames.try_recv().unwrap().kind, MuxFrameKind::Fin);
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_eof_flushes_data_then_fin_without_advancing_time() {
        let (mut peer, mut frames, task, _) =
            client_mux_tail_test_producer(1024, 16, Duration::from_millis(1)).await;
        tokio::time::pause();
        let started = Instant::now();
        peer.write_all(b"short").await.unwrap();
        wait_for_client_mux_upload_bytes(5).await;
        assert!(frames.try_recv().is_err());
        peer.shutdown().await.unwrap();
        wait_for_client_mux_tail_task(&task).await;
        let data = frames.try_recv().unwrap();
        assert_eq!(
            (data.kind, data.payload),
            (MuxFrameKind::Data, b"short".to_vec())
        );
        assert_eq!(frames.try_recv().unwrap().kind, MuxFrameKind::Fin);
        assert!(frames.try_recv().is_err());
        task.await.unwrap().unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_continuously_ready_input_still_flushes_an_expired_short_tail() {
        let (mut peer, mut frames, task, _) =
            client_mux_tail_test_producer(16370, 16, Duration::from_millis(1)).await;
        tokio::time::pause();
        peer.write_all(b"oldest").await.unwrap();
        wait_for_client_mux_upload_bytes(6).await;
        for index in 0..6 {
            peer.write_all(&[index]).await.unwrap();
            wait_for_client_mux_upload_bytes(7 + index as u64).await;
            tokio::time::advance(Duration::from_micros(500)).await;
        }
        let frame = frames
            .try_recv()
            .expect("ready reads must not indefinitely starve the deadline");
        assert_eq!(frame.kind, MuxFrameKind::Data);
        assert!(frame.payload.starts_with(b"oldest"));
        assert!(frame.payload.len() < 16370);
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_receiver_close_and_cancellation_return_uncommitted_pool_buffer() {
        for cancel in [false, true] {
            let pool = MuxPayloadPool::new(1024, 1);
            let buffer = pool.take();
            let pointer = buffer.as_ptr();
            pool.put(buffer);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (peer, accepted) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let mut peer = peer.unwrap();
            let (local, _) = accepted.unwrap();
            let (local_read, _) = local.into_split();
            let (sender, mut frames) = mpsc::channel(1);
            let stream_tx = ClientMuxStreamTx {
                frames: sender,
                wake: WakeOnDrop(Arc::new(Notify::new())),
            };
            CLIENT_MUX_UPLOAD_READ_BYTES.store(0, Ordering::Relaxed);
            let upload_pool = pool.clone();
            let task = tokio::spawn(async move {
                client_mux_upload_loop(
                    local_read,
                    stream_tx,
                    1,
                    1037,
                    1,
                    upload_pool,
                    Duration::from_millis(1),
                    relay_read_buffer_len(MuxFrame::max_payload_len(1037)),
                    &AtomicBool::new(false),
                )
                .await
            });
            tokio::time::pause();
            peer.write_all(b"uncommitted").await.unwrap();
            wait_for_client_mux_upload_bytes(11).await;
            assert!(frames.try_recv().is_err());
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                assert!(
                    frames.recv().await.is_none(),
                    "Drop must never enqueue data or a terminal frame"
                );
            } else {
                drop(frames);
                tokio::time::advance(Duration::from_millis(2)).await;
                wait_for_client_mux_tail_task(&task).await;
                assert!(
                    matches!(task.await.unwrap(), Err(ClientRuntimeError::Io(ref err)) if err.kind() == io::ErrorKind::BrokenPipe)
                );
            }
            let recycled = pool.take();
            assert_eq!(recycled.as_ptr(), pointer);
            assert!(recycled.is_empty());
            tokio::time::resume();
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_cancel_while_full_channel_is_pending_never_reenters_send() {
        let (mut peer, mut frames, task, _) =
            client_mux_tail_test_producer(16, 1, Duration::from_millis(1)).await;
        tokio::time::pause();
        peer.write_all(&[0x61; 35]).await.unwrap();
        wait_for_client_mux_upload_bytes(35).await;
        assert_eq!(frames.len(), 1);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(frames.recv().await.unwrap().payload, vec![0x61; 16]);
        assert!(
            frames.recv().await.is_none(),
            "cancelled reserve must not enqueue or issue Fin"
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_zero_hold_preserves_immediate_per_read_sends() {
        let (mut peer, mut frames, task, _) =
            client_mux_tail_test_producer(1024, 16, Duration::ZERO).await;
        tokio::time::pause();
        peer.write_all(b"first").await.unwrap();
        wait_for_client_mux_upload_bytes(5).await;
        assert_eq!(frames.try_recv().unwrap().payload, b"first");
        peer.write_all(b"second").await.unwrap();
        wait_for_client_mux_upload_bytes(11).await;
        assert_eq!(frames.try_recv().unwrap().payload, b"second");
        task.abort();
        let _ = task.await;
    }

    async fn client_mux_tail_test_registered_connection() -> (
        TcpStream,
        ClientMuxScheduler,
        mpsc::Receiver<ClientStreamControl>,
        ClientStreamRegistration,
        tokio::task::JoinHandle<Result<(), ClientRuntimeError>>,
        MuxPayloadPool,
    ) {
        let (handle, mut frames, mut controls) = dummy_mux_handle();
        let MuxCarrier::Tcp { payload_pool, .. } = &handle.carrier else {
            unreachable!()
        };
        let payload_pool = payload_pool.clone();
        let pool = ClientMuxPool::new(
            Arc::new(ClientConfig {
                pq_mode: Default::default(),
                data_aead: Default::default(),
                listen: "127.0.0.1:0".parse().unwrap(),
                server_addr: "127.0.0.1:9".into(),
                sni: "example.invalid".into(),
                server_public_key: String::new(),
                server_identity_public_key: String::new(),
                accept_language: None,
            }),
            ServerAddrResolver::with_initial_addrs(
                "127.0.0.1:9",
                true,
                vec!["127.0.0.1:9".parse().unwrap()],
                false,
            ),
            TrafficConfig::default(),
            Arc::new(UdpConfig::default()),
            Arc::new(UdpReachability::new(UDP_BLACKHOLE_TTL)),
            Arc::new(Zeroizing::new(Vec::new())),
            [0; 32],
            Arc::from([]),
        );
        // Reuse an in-memory carrier queue; no handshake, DNS or remote dial.
        pool.inner.lock().await.sessions.push(handle);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut peer = peer.unwrap();
        peer.set_nodelay(true).unwrap();
        CLIENT_MUX_UPLOAD_READ_BYTES.store(0, Ordering::Relaxed);
        let task = tokio::spawn(handle_local_mux_connection_with_cid(
            accepted.unwrap().0,
            pool,
            1,
        ));
        peer.write_all(&[
            5, 1, 0, 5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
            b'm', 0, 80,
        ])
        .await
        .unwrap();
        let mut socks_reply = [0; 12];
        peer.read_exact(&mut socks_reply).await.unwrap();
        assert_eq!(&socks_reply[..4], &[5, 0, 5, 0]);
        let open = frames.recv_next().await.unwrap();
        assert_eq!(
            open.kind,
            MuxFrameKind::Open,
            "Open stays ahead of all upload bytes"
        );
        let ClientStreamControl::Register(registration) = controls.recv().await.unwrap() else {
            panic!("expected registration before Open")
        };
        (peer, frames, controls, registration, task, payload_pool)
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_read_reset_flushes_data_before_the_actual_caller_reset_without_fin() {
        let (mut peer, mut frames, mut controls, registration, task, _) =
            client_mux_tail_test_registered_connection().await;
        tokio::time::pause();
        let start = Instant::now();
        peer.write_all(b"successfully read tail").await.unwrap();
        wait_for_client_mux_upload_bytes(22).await;
        assert!(frames.try_recv_next().is_none());
        socket2::SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(peer);
        wait_for_client_mux_tail_task(&task).await;
        assert!(
            matches!(task.await.unwrap(), Err(ClientRuntimeError::Io(ref err)) if err.kind() == io::ErrorKind::ConnectionReset)
        );
        let data = frames.try_recv_next().unwrap();
        assert_eq!(
            (data.kind, data.payload),
            (MuxFrameKind::Data, b"successfully read tail".to_vec())
        );
        assert_eq!(frames.try_recv_next().unwrap().kind, MuxFrameKind::Reset);
        assert!(
            frames.try_recv_next().is_none(),
            "no Fin or duplicate Reset"
        );
        assert!(matches!(
            controls.recv().await.unwrap(),
            ClientStreamControl::Deregister(1)
        ));
        assert_eq!(start.elapsed(), Duration::ZERO);
        drop(registration);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets and a serial test-only read counter"]
    async fn client_mux_tail_remote_reset_cancels_uncommitted_bytes_and_sends_only_caller_reset() {
        let (mut peer, mut frames, mut controls, registration, task, pool) =
            client_mux_tail_test_registered_connection().await;
        tokio::time::pause();
        peer.write_all(b"cancel me").await.unwrap();
        wait_for_client_mux_upload_bytes(9).await;
        assert!(frames.try_recv_next().is_none());
        registration
            .outcome_tx
            .send(DownloadOutcome::Reset)
            .unwrap_or_else(|_| panic!("live download outcome"));
        wait_for_client_mux_tail_task(&task).await;
        assert!(
            matches!(task.await.unwrap(), Err(ClientRuntimeError::Io(ref err)) if err.kind() == io::ErrorKind::ConnectionReset)
        );
        assert_eq!(frames.try_recv_next().unwrap().kind, MuxFrameKind::Reset);
        assert!(
            frames.try_recv_next().is_none(),
            "cancelled tail must not send Data, Fin or another Reset"
        );
        assert!(matches!(
            controls.recv().await.unwrap(),
            ClientStreamControl::Deregister(1)
        ));
        assert!(pool.take().is_empty());
    }

    fn cached_server_addr_resolver(addrs: Vec<SocketAddr>) -> ServerAddrResolver {
        ServerAddrResolver::with_initial_addrs("server.invalid:443", false, addrs, false)
    }

    #[tokio::test]
    async fn server_addr_resolver_uses_cached_backup_before_refresh() {
        let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = unavailable.local_addr().unwrap();
        let available = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = available.local_addr().unwrap();
        drop(unavailable);
        let resolver = cached_server_addr_resolver(vec![first, second]);

        let stream = resolver
            .connect_with_resolver(|| async { panic!("cached backup should avoid DNS refresh") })
            .await
            .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), second);
        assert_eq!(
            resolver.cached.lock().unwrap().addresses,
            vec![first, second]
        );
    }

    #[tokio::test]
    async fn server_addr_resolver_cancelled_refresh_still_resolves_the_new_network() {
        let old_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_addr = old_listener.local_addr().unwrap();
        let new_addr = new_listener.local_addr().unwrap();
        let resolver = cached_server_addr_resolver(vec![old_addr]);
        resolver.mark_stale();
        let started = Arc::new(Notify::new());
        let cancelled = tokio::spawn({
            let resolver = resolver.clone();
            let started = Arc::clone(&started);
            async move {
                resolver
                    .connect_with_resolver(|| async {
                        started.notify_one();
                        std::future::pending().await
                    })
                    .await
            }
        });
        timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("stale resolver must start DNS before dialing");
        cancelled.abort();
        assert!(cancelled.await.unwrap_err().is_cancelled());

        let stream = resolver
            .connect_with_resolver(|| async { Ok(vec![new_addr]) })
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), new_addr);
    }

    #[tokio::test]
    async fn server_addr_resolver_old_lookup_cannot_replace_the_new_network_answer() {
        let old_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_addr = old_listener.local_addr().unwrap();
        let new_addr = new_listener.local_addr().unwrap();
        let resolver = cached_server_addr_resolver(vec![old_addr]);
        resolver.mark_stale();
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let old = tokio::spawn({
            let resolver = resolver.clone();
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            async move {
                resolver
                    .connect_with_resolver(|| async {
                        started.notify_one();
                        release.notified().await;
                        Ok(vec![old_addr])
                    })
                    .await
            }
        });
        timeout(Duration::from_secs(2), started.notified())
            .await
            .expect("first network's DNS must be in flight");

        resolver.mark_stale();
        let new = resolver
            .connect_with_resolver(|| async { Ok(vec![new_addr]) })
            .await
            .unwrap();
        assert_eq!(new.peer_addr().unwrap(), new_addr);
        release.notify_one();
        let old_result = timeout(Duration::from_secs(2), old).await.unwrap().unwrap();
        let reused = resolver
            .connect_with_resolver(|| async { panic!("replacement answer must remain cached") })
            .await
            .unwrap();
        assert_eq!(reused.peer_addr().unwrap(), new_addr);
        assert!(matches!(
            old_result,
            Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::ConnectionAborted
        ));
    }

    #[tokio::test]
    async fn server_addr_resolver_tries_cached_answers_beyond_first_race_batch() {
        let mut unavailable = Vec::new();
        let mut addrs = Vec::new();
        for _ in 0..4 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            addrs.push(listener.local_addr().unwrap());
            unavailable.push(listener);
        }
        let available = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable = available.local_addr().unwrap();
        addrs.push(reachable);
        drop(unavailable);
        let resolver = cached_server_addr_resolver(addrs.clone());

        let stream = resolver
            .connect_with_resolver(|| async { panic!("cached fifth answer should avoid refresh") })
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), reachable);
        assert_eq!(resolver.cached.lock().unwrap().addresses, addrs);
    }

    #[tokio::test]
    async fn server_addr_resolver_refresh_tries_backup_after_unchanged_first() {
        let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = unavailable.local_addr().unwrap();
        let available = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = available.local_addr().unwrap();
        drop(unavailable);
        let resolver = cached_server_addr_resolver(vec![first]);

        let stream = resolver
            .connect_with_resolver(|| async { Ok(vec![first, second]) })
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), second);
        assert_eq!(
            resolver.cached.lock().unwrap().addresses,
            vec![first, second]
        );
        drop(stream);

        let stream = resolver
            .connect_with_resolver(|| async { panic!("refreshed backup must remain cached") })
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), second);
    }

    #[tokio::test]
    async fn server_addr_resolver_reports_all_cached_and_refreshed_addresses_failing() {
        let first_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = first_listener.local_addr().unwrap();
        let second = second_listener.local_addr().unwrap();
        drop((first_listener, second_listener));
        let resolver = cached_server_addr_resolver(vec![first]);

        let error = resolver
            .connect_with_resolver(|| async { Ok(vec![first, second]) })
            .await
            .unwrap_err();
        assert!(
            matches!(error, ClientRuntimeError::Io(err) if err.kind() == io::ErrorKind::ConnectionRefused)
        );
        assert_eq!(
            resolver.cached.lock().unwrap().addresses,
            vec![first, second]
        );

        let refreshed = AtomicBool::new(false);
        let error = resolver
            .connect_with_resolver(|| async {
                refreshed.store(true, Ordering::Relaxed);
                Ok(vec![first, second])
            })
            .await
            .unwrap_err();
        assert!(
            matches!(error, ClientRuntimeError::Io(err) if err.kind() == io::ErrorKind::ConnectionRefused)
        );
        assert!(refreshed.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn server_addr_resolver_literal_skips_dns_refresh() {
        // On Apple platforms IPv4 literals go through the system resolver for NAT64
        // synthesis (see `needs_nat64_synthesis`); IPv6 literals never do.
        let bind = if cfg!(target_vendor = "apple") {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let available = TcpListener::bind(bind).await.unwrap();
        let addr = available.local_addr().unwrap();
        let resolver = ServerAddrResolver::new(&addr.to_string()).await.unwrap();
        assert_eq!(resolver.cached.lock().unwrap().addresses, vec![addr]);
        let stream = resolver
            .connect_with_resolver(|| async { panic!("literal address must not resolve DNS") })
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
        drop((stream, available));

        assert!(resolver
            .connect_with_resolver(|| async {
                panic!("failed literal address must not resolve DNS")
            })
            .await
            .is_err());
    }

    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn server_addr_resolver_resynthesizes_ipv4_literals_on_apple() {
        let resolver = ServerAddrResolver::deferred("192.0.2.1:443");
        assert!(!resolver.literal);
        assert!(resolver.cached.lock().unwrap().needs_refresh);
        resolver.mark_stale();
        let cached = resolver.cached.lock().unwrap();
        assert!(cached.needs_refresh);
        assert_eq!(cached.generation, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn server_addr_resolver_total_connect_deadline_includes_refresh() {
        let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = unavailable.local_addr().unwrap();
        drop(unavailable);
        let resolver = cached_server_addr_resolver(vec![first]);
        for _ in 0..2 {
            let started = Instant::now();
            let error = resolver
                .connect_with_resolver(std::future::pending)
                .await
                .unwrap_err();
            assert!(
                matches!(error, ClientRuntimeError::Io(err) if err.kind() == io::ErrorKind::TimedOut)
            );
            assert_eq!(started.elapsed(), CLIENT_CONNECT_TIMEOUT);
            resolver.mark_stale();
        }
    }

    #[test]
    fn udp_probe_budget_is_rtt_aware_with_a_floor() {
        use std::time::Duration as StdDuration;
        // Fast path: a tiny RTT keeps the budget at the configured floor.
        let fast = udp_probe_budget(1000, StdDuration::from_millis(5));
        assert_eq!(
            fast,
            StdDuration::from_millis(1000),
            "floor wins on a fast path"
        );
        // High-RTT path: ~280ms transcontinental RTT → 6× = 1680ms > floor, so the
        // budget grows with the path instead of starving the multi-RTT probe.
        let high = udp_probe_budget(1000, StdDuration::from_millis(280));
        assert_eq!(
            high,
            StdDuration::from_millis(1680),
            "RTT multiple wins on a slow path"
        );
        // Very high RTT: 6× would exceed the ceiling, so it is capped at 1.75×floor —
        // strictly below the server's 2×floor wait, so the server never times out
        // first (no desync between the client probe and the server's offer hold).
        let capped = udp_probe_budget(1000, StdDuration::from_millis(500));
        assert_eq!(
            capped,
            StdDuration::from_millis(1750),
            "capped below the server's 2x wait"
        );
        // The floor is a hard minimum: a near-zero RTT sample can never shrink it.
        let tiny = udp_probe_budget(1000, StdDuration::from_micros(1));
        assert_eq!(tiny, StdDuration::from_millis(1000));
        // config_ms is clamped to >= 1; the ceiling is relative to the floor, so a
        // pathological 0 floor (→ 1ms) caps the budget at 1.75ms rather than letting it
        // run unbounded past the server's wait.
        let zero_floor = udp_probe_budget(0, StdDuration::from_millis(100));
        assert_eq!(zero_floor, StdDuration::from_micros(1750));
    }

    // --- Track A1: lock-free relay activity clock — watchdog semantics ---
    // Below the `mod tests` boundary, so the no-timeout static ratchet is
    // unaffected. Locks the preserved idle-backstop semantics for the client.

    #[tokio::test]
    async fn client_relay_idle_watchdog_fires_after_idle_timeout() {
        let activity: ClientRelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let fired = timeout(
            Duration::from_secs(2),
            client_relay_idle_watchdog(activity, Duration::from_millis(20)),
        )
        .await;
        assert!(fired.is_ok(), "watchdog must fire once the relay is idle");
    }

    #[tokio::test]
    async fn client_relay_idle_watchdog_pending_before_idle_timeout() {
        let activity: ClientRelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let fired = timeout(
            Duration::from_millis(50),
            client_relay_idle_watchdog(activity, Duration::from_secs(30)),
        )
        .await;
        assert!(
            fired.is_err(),
            "watchdog must not fire before the idle timeout"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn client_relay_activity_ignores_older_samples() {
        // Seed another direction's newer sample to model reversed publication
        // order without depending on thread scheduling. The frozen clock makes
        // the helper's sampled timestamp deterministically older.
        let newer_sample = relay_now_millis() + 40;
        let activity: ClientRelayActivity = Arc::new(AtomicU64::new(newer_sample));
        bump_client_relay_activity(&activity);
        assert_eq!(activity.load(Ordering::Relaxed), newer_sample);

        tokio::time::advance(Duration::from_millis(20)).await;
        bump_client_relay_activity(&activity);
        assert_eq!(activity.load(Ordering::Relaxed), newer_sample);

        tokio::time::advance(Duration::from_millis(50)).await;
        assert!(
            timeout(
                Duration::from_millis(10),
                client_relay_idle_watchdog(activity.clone(), Duration::from_millis(50)),
            )
            .await
            .is_err(),
            "an older publication must not cause the newer activity to expire early"
        );
        tokio::time::advance(Duration::from_millis(11)).await;
        timeout(
            Duration::from_millis(1),
            client_relay_idle_watchdog(activity.clone(), Duration::from_millis(50)),
        )
        .await
        .expect("genuine silence must still expire after the newer activity");

        // A subsequent fresh sample must still move the clock forward.
        let fresh_sample = relay_now_millis();
        bump_client_relay_activity(&activity);
        assert_eq!(activity.load(Ordering::Relaxed), fresh_sample);
    }

    #[tokio::test]
    async fn bump_client_relay_activity_defers_watchdog() {
        let activity: ClientRelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let bumped = activity.clone();
        let bumper = tokio::spawn(async move {
            for _ in 0..10 {
                sleep(Duration::from_millis(15)).await;
                bump_client_relay_activity(&bumped);
            }
        });
        let fired = timeout(
            Duration::from_millis(100),
            client_relay_idle_watchdog(activity, Duration::from_millis(60)),
        )
        .await;
        assert!(
            fired.is_err(),
            "ongoing activity must defer the idle watchdog"
        );
        bumper.await.unwrap();
    }

    use crate::{
        config::ServerConfig,
        crypto::{
            identity, pq,
            session::{derive_client_keys, expand_epoch_keys, X25519KeyPair},
        },
        handshake::{client::data_codecs, server},
        protocol::command::{PqRekeyRequest, ServerKeyExchange},
        tls::record,
    };

    const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";

    /// A syntactically valid TLS ApplicationData record whose ciphertext is not a
    /// ParallaX record, so the client's `open_*` fails with an AEAD error — exactly
    /// what a forwarded camouflage-origin record looks like in the residual-skip
    /// loop before the ParallaX key exchange.
    fn camouflage_record(seed: u8) -> Vec<u8> {
        camouflage_record_with_len(seed, 40)
    }

    /// [`camouflage_record`] with a chosen payload length (a real origin's record
    /// sizes range from tiny H2 frames to full 16 KiB records).
    fn camouflage_record_with_len(seed: u8, payload_len: usize) -> Vec<u8> {
        let payload = vec![seed; payload_len];
        let len = payload.len() as u16;
        let mut rec = vec![0x17, 0x03, 0x03, (len >> 8) as u8, (len & 0xff) as u8];
        rec.extend_from_slice(&payload);
        rec
    }

    // Test helper: reassemble a PQ handshake frame (PX1Q/PX1K) from a buffer of
    // concatenated sealed FramedChunk records, mirroring production (PAR-21).
    fn open_framed_payload(codec: &mut DataRecordCodec, buf: &[u8]) -> Vec<u8> {
        let mut reassembler = FramedReassembler::default();
        let mut offset = 0;
        while offset < buf.len() {
            let payload_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
            let end = offset + crate::tls::record::TLS_HEADER_LEN + payload_len;
            let chunk = codec.open(&buf[offset..end]).unwrap();
            if let Some(payload) = reassembler
                .push(&chunk, pq::PqMode::Legacy.exchange_frame_limit())
                .unwrap()
            {
                assert_eq!(
                    end,
                    buf.len(),
                    "framed payload completed before consuming all sealed records"
                );
                return payload;
            }
            offset = end;
        }
        panic!("framed payload did not complete");
    }

    // Test helper: seal a PQ handshake payload the way production does — split
    // into several FramedChunk records (small chunk size to exercise reassembly).
    fn seal_framed<R: rand::Rng + rand::RngCore + ?Sized>(
        codec: &mut DataRecordCodec,
        payload: &[u8],
        rng: &mut R,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in crate::protocol::command::FramedChunk::encode_all(payload, 400).unwrap() {
            codec.seal_into(&chunk, rng, &mut out).unwrap();
        }
        out
    }

    // Test helper: a client session mid-PQ-rekey plus the matching sealed server
    // key-exchange record, built the same way an authenticated server would
    // (mirrors the `pq_rekey_changes_client_session_keys` roundtrip in
    // handshake::client). Shared by the `residual_skip_*` tests.
    fn session_with_server_key_exchange() -> (ClientDataSession, PendingPqRekey, Vec<u8>) {
        use rand::{rngs::StdRng, SeedableRng};

        use crate::{
            config::TrafficConfig,
            crypto::session::{derive_client_keys, CipherSuite},
            handshake::client::ClientDataSession,
        };

        let client = X25519KeyPair::generate();
        let server_static = X25519KeyPair::generate();
        let transcript = [7_u8; 32];
        let keys =
            derive_client_keys(PSK, &client.private, &server_static.public, &transcript).unwrap();
        let traffic = TrafficConfig::default();
        let mut session = ClientDataSession::new(keys.clone(), traffic).unwrap();
        let mut rng = StdRng::seed_from_u64(42);

        let (pq_record, pending) = session.build_pq_rekey_record(&mut rng).unwrap();
        let (mut server_open, _) = data_codecs(&keys, traffic).unwrap();
        let request =
            PqRekeyRequest::decode(&open_framed_payload(&mut server_open, &pq_record)).unwrap();
        let server_eph = X25519KeyPair::generate();
        let encapsulation = pq::encapsulate(&request.client_mlkem_public_key).unwrap();
        let (_, mut server_seal) = data_codecs(&keys, traffic).unwrap();
        let kx_record = seal_framed(
            &mut server_seal,
            &ServerKeyExchange {
                server_x25519_public: server_eph.public,
                mlkem_ciphertext: encapsulation.ciphertext,
            }
            .encode_with_suite(CipherSuite::ChaCha20Poly1305)
            .unwrap(),
            &mut rng,
        );
        (session, pending, kx_record)
    }

    async fn identity_reader_test_session() -> (ClientDataSession, DataRecordCodec, [u8; 32]) {
        let (mut session, pending, exchange) = session_with_server_key_exchange();
        let (_, mut before_rekey) =
            data_codecs(session.session_keys(), TrafficConfig::default()).unwrap();
        let exchange_payload = open_framed_payload(&mut before_rekey, &exchange);
        let binding = pending.identity_binding(&exchange_payload);
        let mut wire = exchange.as_slice();
        apply_server_key_exchange_after_residuals(&mut wire, &mut session, &pending, PSK)
            .await
            .unwrap();
        let (_, server_seal) =
            data_codecs(session.session_keys(), TrafficConfig::default()).unwrap();
        (session, server_seal, binding)
    }

    fn identity_reader_test_seal(seal: &mut DataRecordCodec, chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut wire = Vec::new();
        for chunk in chunks {
            seal.seal_into(chunk, &mut OsRng, &mut wire).unwrap();
        }
        wire
    }

    async fn identity_reader_test_receive(
        session: &mut ClientDataSession,
        wire: &[u8],
    ) -> Result<Vec<u8>, ClientRuntimeError> {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (connected, accepted) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let mut client = connected.unwrap();
            let (mut server, _) = accepted.unwrap();
            let send = async {
                // Split TLS headers and ciphertext across socket writes. The
                // production reader owns record framing as well as reassembly.
                for part in wire.chunks(3) {
                    server.write_all(part).await.unwrap();
                }
                server.shutdown().await.unwrap();
            };
            let (_, result) =
                tokio::join!(send, read_server_identity_payload(&mut client, session));
            result
        })
        .await
        .expect("identity reader must finish or reject after peer EOF")
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn identity_reader_reassembles_and_verifies_a_pq_bound_signature() {
        let (mut session, mut seal, binding) = identity_reader_test_session().await;
        let identity_keys = identity::keypair();
        let server_pin = [91; 32];
        let keys = session.session_keys();
        let signature = identity::sign_server_identity(
            &identity_keys.secret,
            &keys.transcript_hash,
            &server_pin,
            &binding,
            keys.epoch,
        )
        .unwrap();
        let proof = ServerIdentityProof { signature }.encode().unwrap();
        let chunks = ServerIdentityChunk::encode_all(&proof, 317).unwrap();
        assert!(chunks.len() > 1);
        let wire = identity_reader_test_seal(&mut seal, &chunks);
        let received = identity_reader_test_receive(&mut session, &wire)
            .await
            .unwrap();
        assert_eq!(received, proof);
        session
            .verify_server_identity_payload(&received, &identity_keys.public, &server_pin)
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn identity_reader_accepts_exactly_the_payload_limit() {
        let (mut session, mut seal, _) = identity_reader_test_session().await;
        let payload: Vec<_> = (0..16 * 1024).map(|i| (i % 251) as u8).collect();
        let chunks = ServerIdentityChunk::encode_all(&payload, 701).unwrap();
        let wire = identity_reader_test_seal(&mut seal, &chunks);
        assert_eq!(
            identity_reader_test_receive(&mut session, &wire)
                .await
                .unwrap(),
            payload
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn identity_reader_rejects_changed_total_and_noncontiguous_offsets() {
        for (total, offset) in [(9, 2), (8, 1), (8, 3), (8, 0)] {
            let (mut session, mut seal, _) = identity_reader_test_session().await;
            let chunks = [
                ServerIdentityChunk {
                    total_len: 8,
                    offset: 0,
                    bytes: b"ab".to_vec(),
                }
                .encode()
                .unwrap(),
                ServerIdentityChunk {
                    total_len: total,
                    offset,
                    bytes: b"cd".to_vec(),
                }
                .encode()
                .unwrap(),
            ];
            let wire = identity_reader_test_seal(&mut seal, &chunks);
            assert!(matches!(
                identity_reader_test_receive(&mut session, &wire).await,
                Err(ClientRuntimeError::InvalidServerIdentityChunks)
            ));
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn identity_reader_rejects_oversized_totals_before_reassembly() {
        for total_len in [16 * 1024 + 1, u32::MAX] {
            let (mut session, mut seal, _) = identity_reader_test_session().await;
            let chunk = ServerIdentityChunk {
                total_len,
                offset: 0,
                bytes: vec![1],
            }
            .encode()
            .unwrap();
            let wire = identity_reader_test_seal(&mut seal, &[chunk]);
            assert!(matches!(
                identity_reader_test_receive(&mut session, &wire).await,
                Err(ClientRuntimeError::ServerIdentityTooLarge)
            ));
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn identity_reader_rejects_eof_between_chunks_and_inside_records() {
        for truncate in [0, 1, 8] {
            let (mut session, mut seal, _) = identity_reader_test_session().await;
            let chunk = ServerIdentityChunk {
                total_len: 4,
                offset: 0,
                bytes: b"ab".to_vec(),
            }
            .encode()
            .unwrap();
            let mut wire = identity_reader_test_seal(&mut seal, &[chunk]);
            if truncate > 0 {
                wire.truncate(truncate);
            }
            assert!(matches!(
                identity_reader_test_receive(&mut session, &wire).await,
                Err(ClientRuntimeError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
            ));
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn identity_reader_rejects_bad_aead_and_prior_epoch_records() {
        for old_epoch in [false, true] {
            let (mut session, pending, exchange) = session_with_server_key_exchange();
            let (_, mut seal) =
                data_codecs(session.session_keys(), TrafficConfig::default()).unwrap();
            let mut exchange_wire = exchange.as_slice();
            apply_server_key_exchange_after_residuals(
                &mut exchange_wire,
                &mut session,
                &pending,
                PSK,
            )
            .await
            .unwrap();
            if !old_epoch {
                (_, seal) = data_codecs(session.session_keys(), TrafficConfig::default()).unwrap();
            }
            let chunks = ServerIdentityChunk::encode_all(b"identity", 20).unwrap();
            let mut wire = identity_reader_test_seal(&mut seal, &chunks);
            if !old_epoch {
                *wire.last_mut().unwrap() ^= 1;
            }
            assert!(matches!(
                identity_reader_test_receive(&mut session, &wire).await,
                Err(ClientRuntimeError::Handshake(
                    ClientHandshakeError::DataRecord(DataRecordError::Aead(_))
                ))
            ));
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn identity_reader_requires_px1i_framing_and_valid_chunk_bounds() {
        use crate::protocol::command::ServerIdentityChunkError;
        let bare_proof = ServerIdentityProof {
            signature: vec![1; crate::crypto::mldsa::SIG_BYTES],
        }
        .encode()
        .unwrap();
        let mut zero_total = ServerIdentityChunk {
            total_len: 1,
            offset: 0,
            bytes: vec![1],
        }
        .encode()
        .unwrap();
        zero_total[4..8].copy_from_slice(&0_u32.to_be_bytes());
        for (chunk, expected) in [
            (bare_proof, ServerIdentityChunkError::BadMagic),
            (b"PX1Ishort".to_vec(), ServerIdentityChunkError::Truncated),
            (zero_total, ServerIdentityChunkError::InvalidOffset),
        ] {
            let (mut session, mut seal, _) = identity_reader_test_session().await;
            let wire = identity_reader_test_seal(&mut seal, &[chunk]);
            assert!(matches!(
                identity_reader_test_receive(&mut session, &wire).await,
                Err(ClientRuntimeError::Handshake(ClientHandshakeError::ServerIdentityChunk(error))) if error == expected
            ));
        }
    }

    /// Regression for the original high-RTT handshake-failure bug (client budget
    /// 16 records vs server forward limit 64): the client must skip
    /// `MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_RECORDS` camouflage records (well under
    /// the byte budget) and still accept the key exchange. With the old budget
    /// this aborted with an AEAD/"residual budget" error on the 17th camouflage
    /// record.
    #[tokio::test]
    async fn residual_skip_tolerates_full_server_forward_limit() {
        let (mut session, pending, kx_record) = session_with_server_key_exchange();

        // Prepend one camouflage record per unit of the record-count window,
        // then the real key-exchange as the next record.
        let mut stream = Vec::new();
        for i in 0..crate::handshake::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_RECORDS {
            stream.extend_from_slice(&camouflage_record(i as u8));
        }
        stream.extend_from_slice(&kx_record);

        let mut cursor: &[u8] = &stream;
        apply_server_key_exchange_after_residuals(&mut cursor, &mut session, &pending, PSK)
            .await
            .expect(
                "client must skip all forwarded camouflage records and accept the key exchange",
            );
    }

    /// Regression for the camouflage-window UNIT mismatch: the server's pre-PQ
    /// forward cap is a BYTE ceiling (~1 MiB) over a verbatim splice, and real
    /// origins segment H2 response bodies into many sub-16KiB records, so far
    /// more than 64 records can legitimately precede the key exchange. The
    /// client's residual-skip budget counts the same bytes; with the old
    /// 64-RECORD budget this aborted on the 65th small record.
    #[tokio::test]
    async fn residual_skip_counts_bytes_not_records() {
        let (mut session, pending, kx_record) = session_with_server_key_exchange();

        // Far more records than the old record budget, still well under the
        // shared byte budget, then the real key-exchange as the next record.
        let mut stream = Vec::new();
        let mut camouflage_bytes = 0;
        for i in 0..512_usize {
            let rec = camouflage_record(i as u8);
            camouflage_bytes += rec.len();
            stream.extend_from_slice(&rec);
        }
        assert!(camouflage_bytes <= crate::handshake::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES);
        stream.extend_from_slice(&kx_record);

        let mut cursor: &[u8] = &stream;
        apply_server_key_exchange_after_residuals(&mut cursor, &mut session, &pending, PSK)
            .await
            .expect(
                "client must skip small residual camouflage records up to the byte budget, \
                 not a record count",
            );
    }

    /// The fast-fail must still fire on the byte budget: a peer that pushes more
    /// camouflage bytes than the shared window (65 full-size records here) is not
    /// a ParallaX server racing its key exchange, and the client aborts instead
    /// of reading forever.
    #[tokio::test]
    async fn residual_skip_aborts_past_byte_budget() {
        let (mut session, pending, kx_record) = session_with_server_key_exchange();

        // 64 full-size records fill the byte budget exactly; the 65th arrives
        // past it and must trip the fast-fail even with a valid key exchange
        // behind it.
        let full = record::MAX_TLS_RECORD_PAYLOAD;
        let mut stream = Vec::new();
        let mut camouflage_bytes = 0;
        for i in 0..=crate::handshake::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_RECORDS {
            let rec = camouflage_record_with_len(i as u8, full);
            camouflage_bytes += rec.len();
            stream.extend_from_slice(&rec);
        }
        assert!(camouflage_bytes > crate::handshake::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES);
        stream.extend_from_slice(&kx_record);

        let mut cursor: &[u8] = &stream;
        apply_server_key_exchange_after_residuals(&mut cursor, &mut session, &pending, PSK)
            .await
            .expect_err("residual camouflage bytes past the shared budget must abort");
    }

    /// The client's residual-skip budget must always be at least the server's
    /// pre-PQ fallback forward limit — measured in the same unit, BYTES — or
    /// high-RTT handshakes intermittently abort (the 16-vs-64 record bug, then
    /// the 64-records-vs-~1MiB unit bug). Both are bound to the shared byte
    /// constant, so this holds by construction; the test guards against a future
    /// divergence.
    #[test]
    fn residual_budget_covers_server_forward_limit() {
        const {
            assert!(
                MAX_RESIDUAL_CAMOUFLAGE_BYTES_BEFORE_KEY_EXCHANGE
                    >= crate::handshake::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES,
                "client residual-skip byte budget must cover the server's pre-PQ \
                 fallback forward byte limit"
            );
        }
    }

    #[derive(Clone, Copy)]
    enum ClientDonePeer {
        WrongMarker,
        BadAead,
        Eof,
        PartialEof,
        GraceDone,
        GraceMissing,
        LiveMissing,
    }

    async fn client_done_exchange_case(case: ClientDonePeer) -> Result<(), ClientRuntimeError> {
        use crate::crypto::session::AeadCodec;
        use crate::protocol::data::{CLIENT_TO_SERVER_AAD, SERVER_TO_CLIENT_AAD};
        use crate::traffic::PaddingProfile;
        use crate::transport::udp::test_support::loopback_pair;
        use std::future::Future as _;
        use std::task::Poll;

        fn codec(aad: &'static [u8]) -> DataRecordCodec {
            DataRecordCodec::new(
                AeadCodec::new([0x31; 32], [0x52; 12]),
                PaddingProfile::new(0, 0).unwrap(),
                aad,
            )
        }
        let (_server_ep, _client_ep, client_conn, server_conn) =
            timeout(Duration::from_secs(5), loopback_pair())
                .await
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (connected, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (client_read, mut client_write) = connected.unwrap().into_split();
        let (peer_read, mut peer_write) = accepted.unwrap().0.into_split();
        let mut seal = codec(CLIENT_TO_SERVER_AAD);
        let mut open = codec(SERVER_TO_CLIENT_AAD);
        let mut peer_open = codec(CLIENT_TO_SERVER_AAD);
        let mut peer_seal = codec(SERVER_TO_CLIENT_AAD);
        // DONE must continue the relay's nonce counters in both directions.
        assert_eq!(
            peer_open
                .open(&seal.seal(b"upload tail", &mut OsRng).unwrap())
                .unwrap(),
            b"upload tail"
        );
        assert_eq!(
            open.open(&peer_seal.seal(b"download tail", &mut OsRng).unwrap())
                .unwrap(),
            b"download tail"
        );
        let mut exchange = Box::pin(client_exchange_quic_done(
            &client_conn,
            &mut client_write,
            client_read,
            &mut seal,
            &mut open,
            1,
        ));
        let mut peer_reader = TlsRecordReader::new(peer_read);
        timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut exchange => panic!("client concluded before the peer DONE: {result:?}"),
                record = peer_reader.read_record() => {
                    assert_eq!(peer_open.open(&record.unwrap()).unwrap(), QUIC_RELAY_DONE_MARKER);
                }
            }
        }).await.expect("client must first send its correctly sequenced DONE");
        let payload = if matches!(case, ClientDonePeer::WrongMarker) {
            b"wrong marker".as_slice()
        } else {
            QUIC_RELAY_DONE_MARKER
        };
        let mut reply = peer_seal.seal(payload, &mut OsRng).unwrap();
        match case {
            ClientDonePeer::WrongMarker => peer_write.write_all(&reply).await.unwrap(),
            ClientDonePeer::BadAead => {
                *reply.last_mut().unwrap() ^= 1;
                peer_write.write_all(&reply).await.unwrap();
            }
            ClientDonePeer::Eof => peer_write.shutdown().await.unwrap(),
            ClientDonePeer::PartialEof => {
                peer_write.write_all(&reply[..3]).await.unwrap();
                peer_write.shutdown().await.unwrap();
            }
            ClientDonePeer::GraceDone | ClientDonePeer::GraceMissing => {
                peer_write.write_all(&reply[..3]).await.unwrap();
                tokio::select! {
                    result = &mut exchange => panic!("partial DONE was accepted: {result:?}"),
                    _ = sleep(Duration::from_millis(10)) => {}
                }
                server_conn.close(0u32.into(), b"done-test-peer-close");
                timeout(
                    Duration::from_secs(2),
                    crate::transport::udp::endpoint::conn_closed(&client_conn),
                )
                .await
                .unwrap();
                // No complete record exists yet: this poll must take the closed
                // arm and leave the production grace read pending.
                std::future::poll_fn(|cx| {
                    assert!(exchange.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                if matches!(case, ClientDonePeer::GraceDone) {
                    peer_write.write_all(&reply[3..]).await.unwrap();
                }
            }
            ClientDonePeer::LiveMissing => {
                let (mut alive_send, _unused) = client_conn.open_bi();
                alive_send.write_all(b"a").await.unwrap();
                let (_unused, mut alive_recv) =
                    timeout(Duration::from_secs(5), server_conn.accept_bi())
                        .await
                        .unwrap()
                        .unwrap();
                let mut byte = [0];
                alive_recv.read_exact(&mut byte).await.unwrap();
                tokio::time::pause();
                let wall = std::time::Instant::now();
                for _ in 0..=QUIC_RELAY_DONE_BACKSTOP.as_secs() {
                    tokio::time::advance(Duration::from_secs(1)).await;
                    let state =
                        std::future::poll_fn(|cx| Poll::Ready(exchange.as_mut().poll(cx))).await;
                    assert!(
                        !client_conn.is_closed() && !server_conn.is_closed(),
                        "live QUIC must not substitute an idle/grace failure for the DONE backstop"
                    );
                    if let Poll::Ready(result) = state {
                        return result;
                    }
                    alive_send.write_all(b"a").await.unwrap();
                    let mut read = Box::pin(alive_recv.read_exact(&mut byte));
                    loop {
                        tokio::select! {
                            biased;
                            result = &mut read => { result.unwrap(); break; }
                            _ = tokio::task::yield_now() => {
                                assert!(wall.elapsed() < Duration::from_secs(10), "QUIC liveness fixture stalled");
                            }
                        }
                    }
                }
                panic!("missing DONE exceeded its absolute backstop");
            }
        }
        timeout(Duration::from_secs(5), exchange)
            .await
            .expect("DONE result must be bounded")
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets"]
    async fn client_quic_done_rejects_wrong_marker_bad_aead_and_tcp_eof() {
        for case in [
            ClientDonePeer::WrongMarker,
            ClientDonePeer::BadAead,
            ClientDonePeer::Eof,
            ClientDonePeer::PartialEof,
        ] {
            let error = client_done_exchange_case(case).await.unwrap_err();
            match case {
                ClientDonePeer::WrongMarker => assert!(
                    matches!(error, ClientRuntimeError::Io(e) if e.kind() == io::ErrorKind::InvalidData)
                ),
                ClientDonePeer::BadAead => assert!(matches!(
                    error,
                    ClientRuntimeError::Handshake(ClientHandshakeError::DataRecord(
                        DataRecordError::Aead(_)
                    ))
                )),
                _ => assert!(
                    matches!(error, ClientRuntimeError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof)
                ),
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets"]
    async fn client_quic_done_grace_completes_only_a_valid_inflight_record() {
        client_done_exchange_case(ClientDonePeer::GraceDone)
            .await
            .unwrap();
        let error = client_done_exchange_case(ClientDonePeer::GraceMissing)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ClientRuntimeError::Io(e) if e.kind() == io::ErrorKind::ConnectionAborted)
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets and paused-clock liveness pumping"]
    async fn client_quic_done_missing_record_hits_backstop_while_quic_is_alive() {
        let error = client_done_exchange_case(ClientDonePeer::LiveMissing)
            .await
            .unwrap_err();
        assert!(
            matches!(error, ClientRuntimeError::Io(e) if e.kind() == io::ErrorKind::TimedOut && e.to_string() == "QUIC fast-plane teardown DONE backstop elapsed")
        );
    }

    /// The UDP circuit breaker: starts closed, trips on an unusable outcome and
    /// suppresses negotiation until the TTL elapses, then lets exactly ONE
    /// connection claim the half-open trial (concurrent callers in that window
    /// still skip); a usable outcome clears it. Driven via the `_at` time seam so
    /// the TTL boundary is deterministic without sleeping.
    #[test]
    fn udp_reachability_circuit_breaker_trips_and_half_opens() {
        let ttl = Duration::from_secs(30);
        let breaker = UdpReachability::new(ttl);
        let t0 = std::time::Instant::now();

        // Closed initially: every connection may attempt UDP (no claim, repeatable).
        assert_eq!(
            breaker.claim_attempt_at(t0, false),
            Some(UdpProbeAttempt::Ordinary)
        );
        let ordinary = breaker.claim_attempt_at(t0, false).unwrap();
        assert!(!breaker.recovery_due_at(t0));
        assert!(breaker.claim_attempt_at(t0, true).is_none());

        // Trip it (probe found UDP unusable): suppressed for the whole TTL window.
        assert!(breaker.finish_probe_at(ordinary, false, t0));
        assert!(breaker.claim_attempt_at(t0, false).is_none());
        assert!(breaker
            .claim_attempt_at(t0 + ttl - Duration::from_millis(1), false)
            .is_none());

        // Half-open: the FIRST caller at/after the TTL claims the single trial...
        let claim_at = t0 + ttl;
        assert!(breaker.recovery_due_at(claim_at));
        assert_eq!(
            breaker.claim_attempt_at(claim_at, true),
            Some(UdpProbeAttempt::HalfOpen(claim_at))
        );
        // ...and concurrent callers in the same window now see it as re-stamped
        // (still tripped) and skip — no thundering-herd re-probe.
        assert!(!breaker.recovery_due_at(claim_at));
        assert!(breaker.claim_attempt_at(claim_at, false).is_none());
        assert!(breaker.claim_attempt_at(claim_at, true).is_none());
        assert!(breaker
            .claim_attempt_at(claim_at + ttl - Duration::from_millis(1), false)
            .is_none());

        // If the trial connection died without recording, the next TTL (measured
        // from the claim) lets another connection reclaim — self-healing.
        let retry = breaker.claim_attempt_at(claim_at + ttl, false).unwrap();

        // A Verified outcome clears it immediately: back to attempting freely.
        assert!(breaker.finish_probe_at(retry, true, claim_at + ttl));
        assert!(breaker.allows_quic_reuse());
    }

    #[test]
    fn udp_reachability_rejects_probe_success_superseded_by_stall() {
        let ttl = Duration::from_secs(30);
        let breaker = UdpReachability::new(ttl);
        let now = std::time::Instant::now();
        let ordinary = breaker.claim_attempt_at(now, false).unwrap();
        breaker.record_established_stall_at(now);
        assert!(!breaker.finish_probe_at(ordinary, true, now));
        assert!(!breaker.allows_quic_reuse());

        let claim_at = now + ttl;
        let stale = breaker.claim_attempt_at(claim_at, true).unwrap();
        assert!(!breaker.finish_probe_at(ordinary, true, claim_at));
        breaker.record_established_stall_at(claim_at);
        assert!(!breaker.is_current_attempt(stale));
        assert!(!breaker.finish_probe_at(stale, true, claim_at));
        assert!(!breaker.allows_quic_reuse());

        let retry_at = claim_at + ttl;
        let current = breaker.claim_attempt_at(retry_at, true).unwrap();
        assert!(!breaker.finish_probe_at(stale, true, retry_at));
        assert!(!breaker.allows_quic_reuse());
        assert!(breaker.finish_probe_at(current, true, retry_at));
        assert!(breaker.allows_quic_reuse());
    }

    #[test]
    fn retired_network_cannot_change_udp_reachability() {
        let ttl = UDP_BLACKHOLE_TTL;
        let breaker = UdpReachability::new(ttl);
        let signals = MuxPoolSignals::new();
        let now = std::time::Instant::now();
        let ordinary = breaker.claim_attempt_at(now, false).unwrap();
        let previous = Some((&signals, signals.current_epoch()));
        signals.epoch.send_modify(|epoch| *epoch += 1);
        let current = Some((&signals, signals.current_epoch()));

        assert_eq!(
            breaker.on_current_path(previous, |path| path.finish_probe_at(ordinary, false, now)),
            None
        );
        assert!(breaker.allows_quic_reuse());
        assert_eq!(
            breaker.on_current_path(current, |path| path.record_established_stall_at(now)),
            Some(())
        );
        let claim = breaker.claim_attempt_at(now + ttl, true).unwrap();
        assert_eq!(
            breaker.on_current_path(previous, |path| path.finish_probe_at(
                claim,
                true,
                now + ttl
            )),
            None
        );
        assert!(!breaker.allows_quic_reuse());
    }

    /// Serializes the QUIC fast-plane e2e tests that share the process-global
    /// `RETAINED_QUIC_CONN_FOR_TEST` hook and the `QUIC_LEG_BYTES_WRITTEN`
    /// counter, so a parallel `--ignored` run cannot have one test grab/close the
    /// other's retained connection. Other tests still run concurrently. A tokio
    /// async mutex so the guard may be held across the tests' `.await` points.
    static QUIC_E2E_SERIAL: Mutex<()> = Mutex::const_new(());

    /// Acquires the QUIC e2e serial lock for the duration of a test.
    async fn quic_e2e_guard() -> tokio::sync::MutexGuard<'static, ()> {
        QUIC_E2E_SERIAL.lock().await
    }

    fn dummy_mux_handle() -> (
        ClientMuxHandle,
        ClientMuxScheduler,
        mpsc::Receiver<ClientStreamControl>,
    ) {
        let (uplink, scheduler) =
            client_mux_uplink(4, ClientRelayLimits::STANDARD.frame_channel_per_stream);
        let (register_tx, register_rx) = mpsc::channel(4);
        let handle = ClientMuxHandle {
            next_stream_id: Arc::new(AtomicU32::new(1)),
            stream_slots: Arc::new(Semaphore::new(4)),
            chunk_size: 1024,
            carrier: MuxCarrier::Tcp {
                uplink,
                register_tx,
                payload_pool: MuxPayloadPool::with_capacity(1024),
            },
            health: Arc::new(MuxCarrierHealth::new()),
            epoch: 0,
            quic_deferred: false,
        };
        (handle, scheduler, register_rx)
    }

    fn mux_admission_test_pool() -> ClientMuxPool {
        embedded_mux_pool(
            ClientConfig {
                pq_mode: Default::default(),
                data_aead: Default::default(),
                listen: "127.0.0.1:0".parse().unwrap(),
                server_addr: "127.0.0.1:0".to_owned(),
                sni: "localhost".to_owned(),
                server_public_key: String::new(),
                server_identity_public_key: String::new(),
                accept_language: None,
            },
            TrafficConfig {
                max_concurrent_streams: 4,
                ..TrafficConfig::default()
            },
            UdpConfig::default(),
            Zeroizing::new(PSK.to_vec()),
            [0; 32],
            Arc::from([]),
            ClientRelayLimits::STANDARD,
            None,
        )
    }

    #[tokio::test]
    async fn udp_open_retries_after_a_statusless_reset() {
        let pool = mux_admission_test_pool();
        let (handle, mut frames, mut controls) = dummy_mux_handle();
        pool.inner.lock().await.sessions.push(handle);

        timeout(Duration::from_secs(2), async {
            for attempt in 0..2 {
                let open = pool.open_udp("example.invalid".to_owned(), 53, 4);
                let peer = async {
                    let Some(ClientStreamControl::RegisterDatagrams(reg)) = controls.recv().await
                    else {
                        panic!("expected a new UDP registration");
                    };
                    let frame = frames.recv_next().await.unwrap();
                    assert_eq!(frame.kind, MuxFrameKind::Open);
                    assert_eq!(frame.stream_id, reg.stream_id);
                    if attempt == 0 {
                        reg.terminal.set(DownloadOutcome::Reset);
                    } else {
                        reg.events
                            .send(DownloadEvent(
                                UdpAssociateStatus::Accepted.encode().to_vec(),
                            ))
                            .await
                            .unwrap();
                    }
                };
                let (result, ()) = tokio::join!(open, peer);
                if attempt == 0 {
                    assert!(matches!(result, Err(UdpOpenError::Unsupported)));
                } else {
                    result.unwrap().close().await;
                }
            }
        })
        .await
        .expect("both attempts must reach the same carrier");
        pool.shutdown().await;
    }

    #[tokio::test]
    async fn udp_close_cancelled_while_deregistering_releases_both_routes() {
        use std::{
            future::{poll_fn, Future as _},
            task::Poll,
        };

        let (uplink, mut frames) = client_mux_uplink(2, 2);
        let (data_tx, data_rx) = uplink.new_udp_stream_channel(None);
        uplink
            .control
            .try_send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Open,
                    payload: Vec::new(),
                },
                data_rx,
            })
            .unwrap();
        assert_eq!(frames.try_recv_next().unwrap().kind, MuxFrameKind::Open);
        let (register_tx, mut controls) = mpsc::channel(1);
        assert!(register_tx
            .try_send(ClientStreamControl::Deregister(3))
            .is_ok());
        let (_events_tx, events) = mpsc::channel(1);
        let slots = Arc::new(Semaphore::new(1));
        let association = ClientUdpAssociation {
            stream_id: 1,
            uplink,
            data_tx,
            register_tx,
            events,
            terminal: StreamTerminal::new(),
            payload_pool: MuxPayloadPool::with_capacity(1024),
            max_datagram: 1024,
            dropped_inbound: Arc::new(AtomicU64::new(0)),
            dropped_outbound: AtomicU64::new(0),
            slot: Some(Arc::new(MuxStreamPermit::new(
                slots.clone().try_acquire_owned().unwrap(),
                &Arc::new(MuxPoolSignals::new()),
            ))),
            finished: false,
        };
        let mut close = Box::pin(association.close());
        poll_fn(|cx| {
            assert!(close.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(frames.try_recv_next().unwrap().kind, MuxFrameKind::Fin);
        drop(close);
        assert_eq!(slots.available_permits(), 1);
        assert!(matches!(
            controls.try_recv().unwrap(),
            ClientStreamControl::Deregister(3)
        ));
        let (reset, deregister) = timeout(Duration::from_secs(2), async {
            tokio::join!(frames.recv_next(), controls.recv())
        })
        .await
        .expect("cancelled close must complete teardown");
        let reset = reset.unwrap();
        assert_eq!(reset.kind, MuxFrameKind::Reset);
        assert_eq!(reset.stream_id, 1);
        assert!(matches!(
            deregister,
            Some(ClientStreamControl::Deregister(1))
        ));
    }

    #[tokio::test]
    async fn mux_quic_early_eof_finishes_upload_after_response() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        use crate::transport::udp::{
            h3::{read_business_request_headers, write_business_response_headers},
            quic::mux::server_substream_codecs,
            test_support::loopback_pair,
        };

        struct EofOnce(Option<oneshot::Sender<()>>);

        impl AsyncRead for EofOnce {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let Some(eof) = self.0.take() else {
                    return Poll::Ready(Err(io::Error::other("local reader polled after EOF")));
                };
                eof.send(()).unwrap();
                Poll::Ready(Ok(()))
            }
        }

        impl LocalReader for EofOnce {}

        let _serial = quic_e2e_guard().await;
        timeout(Duration::from_secs(5), async {
            let (_server_endpoint, _client_endpoint, client, server) = loopback_pair().await;
            let keys = derive_client_keys(
                PSK,
                &X25519KeyPair::generate().private,
                &X25519KeyPair::generate().public,
                &[7; 32],
            )
            .unwrap();
            let traffic = TrafficConfig::default();
            let pool = mux_admission_test_pool();
            let request = ConnectRequest {
                host: "localhost".to_owned(),
                port: 443,
                initial_payload: b"request body".to_vec(),
            };
            let (eof, wait_eof) = oneshot::channel();
            let (local_write, _local_peer) = tokio::io::duplex(64);
            let server_relay = async {
                let (mut send, mut recv) = server.accept_bi().await.unwrap();
                let (mut open, _) = server_substream_codecs(&keys, traffic, recv.id()).unwrap();
                read_business_request_headers(&mut recv).await.unwrap();
                let mut reader = H3DataFrameLegReader::buffered(recv);
                let mut record = Vec::new();
                reader.read_record_into(&mut record).await.unwrap();
                assert_eq!(
                    ConnectRequest::decode(&open.open(&record).unwrap()).unwrap(),
                    request
                );

                wait_eof.await.unwrap();
                write_business_response_headers(&mut send).await.unwrap();
                send.finish();
                reader.read_record_into(&mut record).await.unwrap_err()
            };
            let (client_result, upload_close) = tokio::join!(
                client_mux_quic_substream(
                    EofOnce(Some(eof)),
                    local_write,
                    client,
                    &keys,
                    traffic,
                    request.clone(),
                    "localhost",
                    None,
                    0,
                    &pool,
                    0,
                ),
                server_relay,
            );
            client_result.unwrap();
            assert_eq!(upload_close.kind(), io::ErrorKind::UnexpectedEof);
        })
        .await
        .expect("QUIC upload and download FINs must both arrive");
    }

    #[tokio::test]
    async fn mux_recovery_waits_for_activity_and_leaves_tcp_available() {
        use std::{future::Future, task::Context, task::Waker};

        let mut pool = mux_admission_test_pool();
        pool.udp = Arc::new(UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        });
        pool.reachability
            .record_established_stall_at(std::time::Instant::now() - UDP_BLACKHOLE_TTL);
        let (original, _frame_rx, _register_rx) = dummy_mux_handle();
        pool.inner
            .try_lock()
            .unwrap()
            .sessions
            .push(original.clone());

        pool.ensure_warm().await.unwrap();
        assert_eq!(pool.inner.try_lock().unwrap().builds_in_flight, 0);
        assert!(pool.reachability.recovery_due());

        // A live TCP request makes recovery eligible without losing its slot.
        let (active, _active_slot) = pool.acquire().await.unwrap();
        assert!(Arc::ptr_eq(&active.stream_slots, &original.stream_slots));
        let mut cx = Context::from_waker(Waker::noop());
        let mut recovery = std::pin::pin!(pool.ensure_warm());
        assert!(recovery.as_mut().poll(&mut cx).is_pending());
        assert!(!pool.reachability.recovery_due());
        pool.ensure_warm().await.unwrap();
        assert_eq!(pool.inner.try_lock().unwrap().builds_in_flight, 1);
        let (available_tcp, _slot) = pool.acquire_slot(true).await.unwrap();
        assert!(Arc::ptr_eq(
            &available_tcp.stream_slots,
            &original.stream_slots
        ));
        pool.shutdown().await;
    }

    #[tokio::test]
    async fn mux_overflow_builds_only_for_uncovered_waiters() {
        use std::{future::Future, task::Context, task::Waker};

        let pool = mux_admission_test_pool();
        let (handle, _frame_rx, _register_rx) = dummy_mux_handle();
        let _active = Arc::clone(&handle.stream_slots)
            .try_acquire_many_owned(4)
            .unwrap();
        pool.inner.try_lock().unwrap().sessions.push(handle);

        // Poll the callers on this runtime thread before the detached builds
        // can run. Four overflow requests need just one four-slot session.
        let mut cx = Context::from_waker(Waker::noop());
        let mut acquires = Vec::new();
        for _ in 0..4 {
            let mut acquire = Box::pin(pool.acquire());
            assert!(acquire.as_mut().poll(&mut cx).is_pending());
            acquires.push(acquire);
        }
        assert_eq!(pool.inner.try_lock().unwrap().builds_in_flight, 1);

        // Replacing a canceled waiter does not grow demand. A larger burst
        // still needs another build while the first is in flight.
        drop(acquires.pop());
        let mut replacement = Box::pin(pool.acquire());
        assert!(replacement.as_mut().poll(&mut cx).is_pending());
        acquires.push(replacement);
        assert_eq!(pool.inner.try_lock().unwrap().builds_in_flight, 1);
        for _ in 0..4 {
            let mut acquire = Box::pin(pool.acquire());
            assert!(acquire.as_mut().poll(&mut cx).is_pending());
            acquires.push(acquire);
        }
        assert_eq!(pool.inner.try_lock().unwrap().builds_in_flight, 2);
    }

    #[tokio::test]
    async fn mux_released_slot_wakes_waiter_before_in_flight_build_finishes() {
        use std::{
            future::Future,
            task::{Context, Poll, Wake, Waker},
        };

        #[derive(Default)]
        struct WakeFlag(AtomicBool);
        impl Wake for WakeFlag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let pool = mux_admission_test_pool();
        let (handle, _frame_rx, _register_rx) = dummy_mux_handle();
        let _active = Arc::clone(&handle.stream_slots)
            .try_acquire_many_owned(3)
            .unwrap();
        pool.inner.try_lock().unwrap().sessions.push(handle.clone());
        let (_, slot) = pool.acquire().await.unwrap();

        let flag = Arc::new(WakeFlag::default());
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);
        let mut builder = std::pin::pin!(pool.acquire());
        let mut waiter = std::pin::pin!(pool.acquire());
        assert!(builder.as_mut().poll(&mut cx).is_pending());
        assert!(waiter.as_mut().poll(&mut cx).is_pending());
        drop(slot);
        assert!(flag.0.load(Ordering::Relaxed));

        let Poll::Ready(Ok((reused, _slot))) = waiter.as_mut().poll(&mut cx) else {
            panic!("released slot must be reusable before the build finishes");
        };
        assert!(Arc::ptr_eq(&reused.stream_slots, &handle.stream_slots));
        assert_eq!(pool.inner.try_lock().unwrap().builds_in_flight, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn mux_reaps_idle_carriers_when_an_old_byte_slot_closes() {
        let mut pool = mux_admission_test_pool();
        pool.limits = ClientRelayLimits::CONSTRAINED;
        pool.udp = Arc::new(UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        });
        let (active, _active_frames, _active_registrations) = dummy_mux_handle();
        let (idle, _idle_frames, _idle_registrations) = dummy_mux_handle();
        pool.inner.lock().await.sessions.extend([active, idle]);

        let (_, byte_slot) = pool.acquire().await.unwrap();
        pool.signals.keeper_wake.notified().await;
        tokio::time::advance(MUX_WARM_KEEPER_ACTIVE_WINDOW + Duration::from_secs(1)).await;
        assert!(!mux_activity_is_recent(
            pool.last_activity.load(Ordering::Relaxed),
            relay_now_millis(),
        ));
        assert_eq!(pool.inner.lock().await.sessions.len(), 2);

        pool.start_keeper();
        drop(byte_slot);
        timeout(Duration::from_secs(1), async {
            loop {
                let state = pool.inner.lock().await;
                assert_eq!(state.builds_in_flight, 0);
                if state.sessions.len() == 1 {
                    break;
                }
                drop(state);
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("release must reap the surplus idle carrier after the activity window");
        pool.shutdown().await;
    }

    #[test]
    fn mux_retired_build_returns_capacity_without_delaying_the_new_network() {
        let mut state = MuxPoolState::default();
        state.start_build(MuxBuildMode::TcpOnly, 3);
        state.start_build(MuxBuildMode::Auto, 3);
        assert_eq!(state.unreserved_tcp_build_slots, 3);
        state.finish_build(MuxBuildMode::TcpOnly, 3, 0, 0, 1, false);
        assert_eq!(state.builds_in_flight, 1);
        assert_eq!(state.unreserved_build_slots, 3);
        assert_eq!(state.unreserved_tcp_build_slots, 0);
        assert!(state.retry_at.is_none());

        state.finish_build(MuxBuildMode::Auto, 3, 0, 1, 1, false);
        let retry_at = state.retry_at;
        assert_eq!(state.retry_epoch, 1);
        assert!(retry_at.is_some());
        assert_eq!(state.consecutive_failures, 1);
        assert_eq!(state.builds_in_flight, 0);
        assert_eq!(state.unreserved_build_slots, 0);
    }

    /// One incident that takes down many builds lengthens the cooldown once, also when
    /// some of them fail long after the first.
    #[tokio::test(start_paused = true)]
    async fn mux_builds_under_way_together_fail_as_one_wave() {
        let mut state = MuxPoolState::default();
        let build = |state: &mut MuxPoolState, succeeded| {
            let wave = state.start_build(MuxBuildMode::TcpOnly, 3);
            state.finish_build(MuxBuildMode::TcpOnly, 3, wave, 0, 0, succeeded);
        };
        for _ in 0..8 {
            assert_eq!(state.start_build(MuxBuildMode::TcpOnly, 3), 0);
        }
        for _ in 0..7 {
            state.finish_build(MuxBuildMode::TcpOnly, 3, 0, 0, 0, false);
        }
        let retry_at = state.retry_at.unwrap();
        assert!(retry_at - Instant::now() <= Duration::from_millis(312));
        tokio::time::advance(Duration::from_secs(5)).await;
        state.finish_build(MuxBuildMode::TcpOnly, 3, 0, 0, 0, false);
        assert_eq!(state.retry_at, Some(retry_at));
        assert_eq!(state.consecutive_failures, 1);

        // A build that starts after the failure is the next wave.
        build(&mut state, false);
        assert_eq!(state.consecutive_failures, 2);
        assert_eq!(state.failed_waves_since(0, 0), 2, "waited all along");
        assert_eq!(state.failed_waves_since(1, 0), 1, "joined after the first");
        assert_eq!(state.failed_waves_since(0, 1), 0, "waits on a new network");
        build(&mut state, true);
        build(&mut state, false);
        assert_eq!(state.failed_waves_since(0, 0), 1, "a success starts over");
    }

    /// Connections that wait together for a server that is down fail together, after
    /// the attempts one of them alone would make.
    #[tokio::test(start_paused = true)]
    async fn mux_waiters_give_up_together_when_no_session_can_be_built() {
        let mut pool = mux_admission_test_pool();
        // Nothing listens here, so every build is refused at once.
        pool.server_addr = ServerAddrResolver::deferred("127.0.0.1:1");
        let connection = || {
            let pool = pool.clone();
            tokio::spawn(async move { pool.acquire().await.is_err() })
        };
        let waiting: Vec<_> = (0..6).map(|_| connection()).collect();
        for connection in waiting {
            assert!(connection.await.unwrap());
        }
        let failures = || async { pool.inner.lock().await.consecutive_failures };
        assert_eq!(failures().await, MUX_ACQUIRE_MAX_BUILD_ATTEMPTS);

        // One that comes later does not answer for the attempts it has not seen.
        assert!(connection().await.unwrap());
        assert_eq!(failures().await, 2 * MUX_ACQUIRE_MAX_BUILD_ATTEMPTS);
    }

    #[tokio::test]
    async fn network_change_ends_tcp_mux_upload_after_the_download_half_closes() {
        let pool = mux_admission_test_pool();
        let (handle, mut frames, mut controls) = dummy_mux_handle();
        pool.inner.lock().await.sessions.push(handle);
        let (app, local) = tokio::io::duplex(64);
        let (read, write) = tokio::io::split(local);
        let mut relay = tokio::spawn({
            let pool = pool.clone();
            async move { relay_mux_stream("target.invalid".into(), 80, read, write, &pool, 1).await }
        });
        let Some(ClientStreamControl::Register(registration)) = controls.recv().await else {
            panic!("expected the TCP download to be registered");
        };
        assert_eq!(frames.recv_next().await.unwrap().kind, MuxFrameKind::Open);
        assert!(registration.outcome_tx.send(DownloadOutcome::Fin).is_ok());
        pool.network_changed().await;

        let result = timeout(Duration::from_secs(2), &mut relay).await;
        if result.is_err() {
            relay.abort();
            let _ = relay.await;
        }
        assert!(matches!(
            result.expect("network change must wake the remaining upload").unwrap(),
            Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::ConnectionReset
        ));
        drop(app);
    }

    /// A carrier the watchdog has flagged as silent gets no new substreams, so a
    /// browser's next connections land on a healthy (or new) session instead of
    /// the blackholed one; it is eligible again as soon as it proves alive.
    #[test]
    fn reserve_slot_skips_a_suspect_carrier_until_it_proves_alive() {
        let (handle, _frame_rx, _register_rx) = dummy_mux_handle();
        let sessions = vec![handle.clone()];
        assert!(reserve_slot(&sessions, true, 0).is_some());

        handle.health.mark_suspect();
        assert!(
            reserve_slot(&sessions, true, 0).is_none(),
            "a suspect carrier must not be given a new substream"
        );

        handle.health.mark_alive();
        assert!(reserve_slot(&sessions, true, 0).is_some());
    }

    /// As if a slow local application had long kept this session's reader waiting.
    fn hold_up(handle: &ClientMuxHandle) {
        let until = relay_now_millis() + MUX_APP_HOLD_MAX.as_millis() as u64;
        handle.health.app_hold_ms.store(until, Ordering::Relaxed);
    }

    /// A session whose reader waits for a slow local application gets no new substreams
    /// while another session can take them, and is back in use soon after.
    #[tokio::test(start_paused = true)]
    async fn reserve_slot_passes_over_sessions_a_slow_application_holds_up() {
        let (held, _held_frames, _held_controls) = dummy_mux_handle();
        let (free, _free_frames, _free_controls) = dummy_mux_handle();
        let (one, both) = ([held.clone()], [held.clone(), free.clone()]);
        let takes = |sessions: &[ClientMuxHandle], pass_over| {
            let (handle, _permit) = reserve_slot(sessions, true, pass_over)?;
            Some(Arc::ptr_eq(&handle.stream_slots, &free.stream_slots))
        };

        hold_up(&held);
        assert_eq!(takes(&one, 1), None, "another session is worth opening");
        assert_eq!(takes(&one, 0), Some(false), "no other session can be had");
        assert_eq!(takes(&both, 0), Some(true), "the other session comes first");

        // Slow applications on every session must not make the pool grow without end.
        hold_up(&free);
        assert_eq!(takes(&both, 2), None);
        assert_eq!(takes(&both, 1), Some(false));

        // Records from the server do not end the hold; time without a wait does.
        held.health.mark_alive();
        assert_eq!(takes(&one, 1), None);
        tokio::time::advance(MUX_APP_HOLD_MAX).await;
        assert_eq!(takes(&one, 1), Some(false));
    }

    /// Only an application that keeps the reader waiting holds its session up. One
    /// that needs a moment to drain a burst longer than its queue does not.
    #[tokio::test(start_paused = true)]
    async fn slow_application_holds_up_its_session_and_a_drained_burst_does_not() {
        for (millis_per_frame, held_up) in [(20, true), (1, false)] {
            let (mut app, local) = duplex(1000);
            tokio::spawn(async move {
                while app.read_exact(&mut [0; 1000]).await.is_ok() {
                    sleep(Duration::from_millis(millis_per_frame)).await;
                }
            });
            let (outcome_tx, _outcome_rx) = oneshot::channel::<DownloadOutcome>();
            let (mut streams, mut half_closed_uploads) = (HashMap::new(), HashMap::new());
            apply_client_stream_control(
                &mut streams,
                &mut half_closed_uploads,
                ClientStreamControl::Register(ClientStreamRegistration {
                    stream_id: 1,
                    local_write: MuxDownloadWriter::new(local),
                    outcome_tx,
                    epoch: None,
                    cancel_rx: None,
                    upload_abort_tx: None,
                }),
                Duration::from_secs(60),
                4,
            );
            let health = MuxCarrierHealth::new();
            for _burst in 0..10 {
                for _ in 0..60 {
                    let frame = MuxFrameRef {
                        stream_id: 1,
                        kind: MuxFrameKind::Data,
                        payload: &[0; 1000],
                    };
                    let (streams, uploads) = (&mut streams, &mut half_closed_uploads);
                    dispatch_client_mux_frame(streams, uploads, frame, 1, &health).await;
                }
                assert_eq!(health.is_held_up(), held_up);
                sleep(Duration::from_millis(500)).await;
            }
            assert!(!streams.is_empty(), "neither application has stalled");
        }
    }

    /// The hold counts while a wait is still under way: a single one can last seconds.
    #[tokio::test(start_paused = true)]
    async fn a_wait_under_way_already_holds_up_the_session() {
        let health = MuxCarrierHealth::new();
        let wait = health.app_wait(sleep(Duration::from_secs(1)));
        tokio::join!(wait, async {
            sleep(MUX_APP_HOLD_AFTER / 2).await;
            assert!(!health.is_held_up());
            sleep(MUX_APP_HOLD_AFTER).await;
            assert!(health.is_held_up());
        });
        assert!(health.is_held_up());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!health.is_held_up());
    }

    /// A held-up session is passed over for a better one, never for none at all.
    #[tokio::test]
    async fn mux_acquire_serves_on_a_held_up_session_when_no_other_opens() {
        let pool = mux_admission_test_pool();
        let (held, _frames, _controls) = dummy_mux_handle();
        pool.inner.lock().await.sessions.push(held.clone());

        hold_up(&held);
        let (served, _slot) = pool.acquire().await.unwrap();
        assert!(Arc::ptr_eq(&served.stream_slots, &held.stream_slots));
        {
            let mut state = pool.inner.lock().await;
            assert_eq!(
                state.consecutive_failures, 1,
                "a new session was tried first"
            );
            state.retry_at = Some(Instant::now() + Duration::from_secs(3600));
        }

        // No session can be built during a cooldown, so nothing is worth waiting for.
        hold_up(&held);
        let (served, _slot) = pool.acquire().await.unwrap();
        assert!(Arc::ptr_eq(&served.stream_slots, &held.stream_slots));
        assert_eq!(pool.inner.lock().await.consecutive_failures, 1);
    }

    /// A build that makes no progress, its own or another's, keeps an acquisition from
    /// a held-up session only for a while.
    #[tokio::test(start_paused = true)]
    async fn mux_acquire_settles_for_a_held_up_session_if_no_build_finishes() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for own_build in [true, false] {
            let mut pool = mux_admission_test_pool();
            let address = silent.local_addr().unwrap().to_string();
            pool.server_addr = ServerAddrResolver::new(&address).await.unwrap();
            pool.server_public = X25519KeyPair::generate().public;
            let (held, _frames, _controls) = dummy_mux_handle();
            let long = relay_now_millis() + 3_600_000;
            held.health.app_hold_ms.store(long, Ordering::Relaxed);
            {
                let mut state = pool.inner.lock().await;
                state.sessions.push(held.clone());
                if !own_build {
                    for _ in 0..MUX_MAX_CONCURRENT_SESSION_BUILDS {
                        state.start_build(MuxBuildMode::TcpOnly, 3);
                    }
                }
            }

            let started = Instant::now();
            let acquired = timeout(CLIENT_ESTABLISH_TIMEOUT / 2, pool.acquire()).await;
            let (served, _slot) = acquired.expect("must not wait for the build").unwrap();
            assert!(Arc::ptr_eq(&served.stream_slots, &held.stream_slots));
            assert!(started.elapsed() >= MUX_APP_HOLD_MAX);
            let builds = pool.inner.lock().await.builds_in_flight;
            assert_eq!(builds > 1, !own_build, "its own build goes on");
            assert!(builds > 0);
        }
    }

    #[test]
    fn mux_handle_reusable_only_while_both_tasks_alive() {
        // Both background tasks alive -> reusable.
        let (handle, frame_rx, register_rx) = dummy_mux_handle();
        assert!(handle.is_reusable());

        // Reader dead (its register_rx dropped) but writer alive: must NOT be
        // reused. This is the clean server->client half-close FIN case that
        // previously wedged the pool when only frame_tx was probed.
        drop(register_rx);
        assert!(
            !handle.is_reusable(),
            "a handle whose reader task has exited must not be reused"
        );
        drop(frame_rx);

        // Writer dead (frame_rx dropped) is likewise not reusable.
        let (handle, frame_rx, register_rx) = dummy_mux_handle();
        drop(frame_rx);
        assert!(!handle.is_reusable());
        drop(register_rx);
    }

    /// M-7: ClientMuxPool::handle() must NOT hold the pool mutex across the (up to
    /// CLIENT_ESTABLISH_TIMEOUT) network establishment, otherwise one stalling
    /// server blocks every new local connection behind the lock. A stalling TCP
    /// listener (accepts, never completes the camouflage handshake) keeps a
    /// builder parked in start_session(); the pool mutex must remain acquirable
    /// and show the in-flight `Building` state.
    #[tokio::test]
    async fn mux_handle_does_not_hold_lock_across_establishment() {
        // Accept connections but never speak: the client's wait for the origin
        // ServerHello stalls until the establish timeout (far longer than this test).
        let stalling = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stalling.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stalling.accept().await {
                held.push(stream); // keep the connection open, send nothing
            }
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_config = Arc::new(ClientConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: local.local_addr().unwrap(),
            server_addr: stall_addr.to_string(),
            sni: "example.com".to_owned(),
            server_public_key: STANDARD.encode(server_keys.public),
            server_identity_public_key: STANDARD.encode(&server_identity_keys.public),
            accept_language: None,
        });
        let server_addr = ServerAddrResolver::new(&client_config.server_addr)
            .await
            .unwrap();
        let pool = ClientMuxPool::new(
            Arc::clone(&client_config),
            server_addr,
            TrafficConfig::default(),
            Arc::new(UdpConfig::default()),
            Arc::new(UdpReachability::new(UDP_BLACKHOLE_TTL)),
            Arc::new(zeroize::Zeroizing::new(PSK.to_vec())),
            server_keys.public,
            Arc::from(server_identity_keys.public.clone().into_boxed_slice()),
        );

        // Kick off a builder; it parks in start_session() OFF-LOCK.
        let builder_pool = pool.clone();
        let builder = tokio::spawn(async move { builder_pool.acquire().await });

        // Let it record an in-flight build and enter the stalled handshake.
        tokio::time::sleep(Duration::from_millis(250)).await;

        // The pool mutex MUST be free (not held across establishment) and a build
        // MUST be in flight with no session yet published — the M-7 guarantee.
        {
            let state = pool
                .inner
                .try_lock()
                .expect("pool mutex must not be held across establishment");
            assert!(
                state.builds_in_flight > 0 && state.sessions.is_empty(),
                "a build must be in flight (no session yet) while establishing",
            );
        }

        // End the test without waiting the full establish timeout.
        builder.abort();
    }

    /// A LegReader that connected then went permanently silent: reads never
    /// resolve. Models the H-2 threat (a server that completes establishment then
    /// stops sending).
    struct SilentLegReader;
    impl LegReader for SilentLegReader {
        async fn read_record_into(&mut self, _buf: &mut Vec<u8>) -> io::Result<()> {
            std::future::pending().await
        }
        async fn try_read_record_into(&mut self, _buf: &mut Vec<u8>) -> Option<io::Result<()>> {
            None
        }

        fn is_clean_close(&self, _err: &io::Error) -> bool {
            false
        }
    }

    #[tokio::test(start_paused = true)]
    async fn client_mux_idle_tracks_upload_and_download_without_cover() {
        use crate::crypto::session::AeadCodec;
        use crate::traffic::PaddingProfile;

        struct RecordingWriter(mpsc::Sender<Vec<u8>>);
        impl LegWriter for RecordingWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                self.0.send(bytes.to_vec()).await.unwrap();
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let traffic = TrafficConfig::default();
        let codec = || {
            DataRecordCodec::new(
                AeadCodec::new([0x51; 32], [0x62; 12]),
                PaddingProfile::from_config(traffic).unwrap(),
                b"mux-idle",
            )
        };
        let idle = Duration::from_millis(100);
        let cover = CoverTrafficProfile::from_config(traffic);
        assert!(!cover.is_enabled());
        for (upload_only, kind) in [
            (true, MuxFrameKind::Data),
            (false, MuxFrameKind::Data),
            (false, MuxFrameKind::Cover),
        ] {
            let health = Arc::new(MuxCarrierHealth::new());
            let (_register_tx, register_rx) = mpsc::channel(1);
            let (mut peer_write, reader_io) = duplex(4096);
            let reader = tokio::spawn(client_mux_reader_loop(
                TcpLegReader::buffered(reader_io),
                codec(),
                register_rx,
                1,
                idle,
                health.clone(),
                MUX_CARRIER_WATCHDOG,
                ClientRelayLimits::STANDARD,
            ));
            let (uplink, scheduler) = client_mux_uplink(4, 4);
            let (stream_tx, data_rx) = uplink.new_byte_stream_channel(None);
            let (written_tx, mut written_rx) = mpsc::channel(4);
            let writer = tokio::spawn(client_mux_writer_loop(
                RecordingWriter(written_tx),
                codec(),
                scheduler,
                cover,
                1,
                MuxPayloadPool::with_capacity(1024),
                health,
                idle,
                ClientRelayLimits::STANDARD,
            ));
            if upload_only {
                uplink
                    .control
                    .send(ClientUplinkControl::Open {
                        frame: MuxFrame {
                            stream_id: 1,
                            kind: MuxFrameKind::Open,
                            payload: Vec::new(),
                        },
                        data_rx,
                    })
                    .await
                    .unwrap();
                let _ = written_rx.recv().await.unwrap();
            }
            let mut peer_seal = codec();
            tokio::task::yield_now().await;
            let rounds = if kind == MuxFrameKind::Cover { 1 } else { 5 };
            for _ in 0..rounds {
                tokio::time::advance(Duration::from_millis(60)).await;
                let frame = MuxFrame {
                    stream_id: if kind == MuxFrameKind::Cover { 0 } else { 1 },
                    kind,
                    payload: if kind == MuxFrameKind::Cover {
                        Vec::new()
                    } else {
                        b"payload".to_vec()
                    },
                };
                if upload_only {
                    let plaintext_len = MuxFrame::encoded_len(frame.payload.len()).unwrap();
                    stream_tx.send(frame).await.unwrap();
                    let record = written_rx.recv().await.unwrap();
                    let header = crate::tls::record::parse_header(&record).unwrap();
                    assert_eq!(
                        header.payload_len,
                        plaintext_len + 18,
                        "default mux padding"
                    );
                } else {
                    let record = peer_seal
                        .seal(&frame.encode().unwrap(), &mut OsRng)
                        .unwrap();
                    peer_write.write_all(&record).await.unwrap();
                }
                tokio::task::yield_now().await;
                assert!(
                    !reader.is_finished(),
                    "one-way traffic must extend mux idle"
                );
            }
            let silence = if kind == MuxFrameKind::Cover {
                Duration::from_millis(41)
            } else {
                idle + Duration::from_millis(1)
            };
            tokio::time::advance(silence).await;
            tokio::task::yield_now().await;
            assert!(reader.is_finished(), "complete silence must still expire");
            assert!(reader.await.unwrap().is_ok());
            writer.abort();
        }
    }

    /// What a [`PickyApp`] received, through either handle, in arrival order.
    #[derive(Default)]
    struct AppInbox {
        bytes: Vec<u8>,
        direct_calls: usize,
        queued_writes: usize,
        fail_queued: bool,
    }

    /// A local application whose direct handle takes a different share of every
    /// payload (all, part, or nothing) and whose queued writes are slow and short,
    /// so one stream keeps switching between the two paths.
    struct PickyApp(Arc<std::sync::Mutex<AppInbox>>);

    impl DirectWriter for PickyApp {
        fn write_now(&mut self, bytes: &[u8]) -> usize {
            let mut inbox = self.0.lock().unwrap();
            let take = match inbox.direct_calls % 4 {
                0 => bytes.len(),
                1 => bytes.len() / 3,
                2 => 0,
                _ => bytes.len().min(1),
            };
            inbox.direct_calls += 1;
            inbox.bytes.extend_from_slice(&bytes[..take]);
            take
        }
    }

    impl tokio::io::AsyncWrite for PickyApp {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let mut inbox = self.0.lock().unwrap();
            if inbox.fail_queued {
                return std::task::Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            inbox.queued_writes += 1;
            if inbox.queued_writes % 2 == 1 {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
            let take = buf.len().min(5000);
            inbox.bytes.extend_from_slice(&buf[..take]);
            std::task::Poll::Ready(Ok(take))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl LocalWriter for PickyApp {
        fn direct(&self) -> Option<Box<dyn DirectWriter>> {
            Some(Box::new(PickyApp(Arc::clone(&self.0))))
        }
    }

    pub(super) fn padded_codec(seed: u8) -> DataRecordCodec {
        DataRecordCodec::new(
            crate::crypto::session::AeadCodec::new([seed; 32], [0x62; 12]),
            crate::traffic::PaddingProfile::from_config(TrafficConfig::default()).unwrap(),
            b"mux-in-place",
        )
    }

    /// The constrained profile opens records in the receive window and writes
    /// straight to the application; both must be invisible in the byte streams.
    #[tokio::test]
    async fn client_mux_reader_keeps_order_between_direct_and_queued_delivery() {
        let (register_tx, register_rx) = mpsc::channel::<ClientStreamControl>(4);
        let mut apps = Vec::new();
        let mut outcomes = Vec::new();
        for stream_id in [1_u32, 2] {
            let inbox = Arc::new(std::sync::Mutex::new(AppInbox::default()));
            let (outcome_tx, outcome_rx) = oneshot::channel::<DownloadOutcome>();
            register_tx
                .send(ClientStreamControl::Register(ClientStreamRegistration {
                    stream_id,
                    local_write: MuxDownloadWriter::new(PickyApp(Arc::clone(&inbox))),
                    outcome_tx,
                    epoch: None,
                    cancel_rx: None,
                    upload_abort_tx: None,
                }))
                .await
                .unwrap();
            apps.push(inbox);
            outcomes.push(outcome_rx);
        }
        let (mut peer_write, reader_io) = duplex(40_000);
        let reader = tokio::spawn(client_mux_reader_loop(
            SessionLegReader::new(reader_io, ClientRelayLimits::CONSTRAINED.window_records),
            padded_codec(0x51),
            register_rx,
            1,
            Duration::from_secs(30),
            Arc::new(MuxCarrierHealth::new()),
            MUX_CARRIER_WATCHDOG,
            ClientRelayLimits::CONSTRAINED,
        ));

        let mut seal = padded_codec(0x51);
        let mut rng = StdRng::seed_from_u64(7);
        let mut sent = [Vec::new(), Vec::new()];
        let max_payload = MuxFrame::max_payload_len(seal.max_plaintext_len());
        for round in 0..200_usize {
            // Full records, short records, and records carrying both streams.
            let mut plaintext = Vec::new();
            for (stream, sent) in sent.iter_mut().enumerate() {
                let len = match round % 3 {
                    0 if stream == 0 => max_payload,
                    0 => continue,
                    1 => rng.gen_range(0..700),
                    _ => rng.gen_range(1..max_payload / 3),
                };
                let payload: Vec<u8> = (0..len).map(|_| rng.gen()).collect();
                sent.extend_from_slice(&payload);
                let frame = MuxFrame {
                    stream_id: stream as u32 + 1,
                    kind: MuxFrameKind::Data,
                    payload,
                };
                frame.encode_into(&mut plaintext).unwrap();
            }
            let record = seal.seal(&plaintext, &mut rng).unwrap();
            peer_write.write_all(&record).await.unwrap();
        }
        for stream_id in [1_u32, 2] {
            let fin = MuxFrame {
                stream_id,
                kind: MuxFrameKind::Fin,
                payload: Vec::new(),
            };
            let record = seal.seal(&fin.encode().unwrap(), &mut rng).unwrap();
            peer_write.write_all(&record).await.unwrap();
        }
        for (outcome, (inbox, sent)) in outcomes.into_iter().zip(apps.iter().zip(&sent)) {
            let outcome = timeout(Duration::from_secs(10), outcome).await.unwrap();
            assert!(matches!(outcome, Ok(DownloadOutcome::Fin)));
            let inbox = inbox.lock().unwrap();
            assert!(inbox.direct_calls > 4, "the direct path must be used");
            assert!(inbox.queued_writes > 4, "the queue must be used");
            assert!(inbox.bytes == *sent, "bytes must arrive complete, in order");
        }
        reader.abort();
        drop(register_tx);
    }

    /// Bytes that a failed queued write lost leave a hole; nothing may follow it.
    #[tokio::test]
    async fn client_mux_direct_delivery_stops_at_a_failed_queued_write() {
        let inbox = Arc::new(std::sync::Mutex::new(AppInbox {
            direct_calls: 2, // the next direct call takes nothing
            fail_queued: true,
            ..AppInbox::default()
        }));
        let (outcome_tx, outcome_rx) = oneshot::channel::<DownloadOutcome>();
        let mut streams = HashMap::new();
        let mut half_closed_uploads = HashMap::new();
        apply_client_stream_control(
            &mut streams,
            &mut half_closed_uploads,
            ClientStreamControl::Register(ClientStreamRegistration {
                stream_id: 1,
                local_write: MuxDownloadWriter::new(PickyApp(Arc::clone(&inbox))),
                outcome_tx,
                epoch: None,
                cancel_rx: None,
                upload_abort_tx: None,
            }),
            Duration::from_secs(5),
            4,
        );
        let data = |payload| MuxFrameRef {
            stream_id: 1,
            kind: MuxFrameKind::Data,
            payload,
        };
        let health = MuxCarrierHealth::new();
        dispatch_client_mux_frame(
            &mut streams,
            &mut half_closed_uploads,
            data(b"lost"),
            1,
            &health,
        )
        .await;
        assert!(matches!(outcome_rx.await, Ok(DownloadOutcome::Reset)));
        dispatch_client_mux_frame(
            &mut streams,
            &mut half_closed_uploads,
            data(b"after the hole"),
            1,
            &health,
        )
        .await;
        let inbox = inbox.lock().unwrap();
        assert_eq!(inbox.direct_calls, 3, "only the first payload was offered");
        assert!(inbox.bytes.is_empty());
        assert!(streams.is_empty(), "the dead stream is forgotten");
    }

    /// Sealing frames in the outgoing buffer must produce the records the staged
    /// path produces: same frames, same boundaries, same order.
    #[tokio::test]
    async fn client_mux_writer_seals_the_same_records_with_and_without_staging() {
        struct CollectingWriter(Vec<u8>);
        impl LegWriter for CollectingWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                self.0.extend_from_slice(bytes);
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let max_payload = MuxFrame::max_payload_len(padded_codec(0).max_plaintext_len());
        let lens = [
            0,
            1,
            300,
            max_payload,
            max_payload,
            7,
            9000,
            9000,
            2,
            0,
            5000,
            5000,
            5000,
        ];
        let mut outputs = Vec::new();
        for parallel_aead in [true, false] {
            let limits = ClientRelayLimits {
                parallel_aead,
                ..ClientRelayLimits::CONSTRAINED
            };
            let (uplink, mut scheduler) = client_mux_uplink(4, lens.len());
            let (stream_tx, data_rx) = uplink.new_byte_stream_channel(None);
            scheduler.queues.push_back((1, data_rx));
            for (i, len) in lens.into_iter().enumerate() {
                let frame = MuxFrame {
                    stream_id: i as u32 + 1,
                    kind: MuxFrameKind::Data,
                    payload: vec![i as u8; len],
                };
                stream_tx.send(frame).await.unwrap();
            }
            drop(stream_tx);
            drop(uplink);
            let mut writer = CollectingWriter(Vec::new());
            let mut seal = padded_codec(0x33);
            let mut scratch = RelaySealScratch::default();
            let mut rng = StdRng::seed_from_u64(1);
            let pool = MuxPayloadPool::new(max_payload, 2);
            while let Some(first) = scheduler.recv_next().await {
                write_client_mux_frames_batched(
                    &mut writer,
                    &mut seal,
                    first,
                    ClientMuxBatchState {
                        scheduler: &mut scheduler,
                        limits,
                        max_bytes: usize::MAX,
                    },
                    &mut rng,
                    &mut scratch,
                    RelayWriteLog::new(1, "client->server", "test"),
                    &pool,
                )
                .await
                .unwrap();
            }
            let mut open = padded_codec(0x33);
            let mut wire = writer.0.as_mut_slice();
            let mut records = Vec::new();
            while !wire.is_empty() {
                let len = crate::tls::record::parse_header(wire).unwrap().total_len;
                let (record, rest) = wire.split_at_mut(len);
                let plaintext = open.open_slice_in_place(record).unwrap();
                records.push((len, record[plaintext].to_vec()));
                wire = rest;
            }
            outputs.push(records);
        }
        assert!(outputs[0].len() > 4);
        assert!(outputs[0] == outputs[1]);
        let mut seen = 0;
        for (_, plaintext) in &outputs[1] {
            let mut frames = plaintext.as_slice();
            while !frames.is_empty() {
                let (frame, used) = MuxFrame::decode_ref_prefix(frames).unwrap();
                assert_eq!(frame.payload.len(), lens[seen]);
                seen += 1;
                assert_eq!(frame.stream_id as usize, seen);
                frames = &frames[used..];
            }
        }
        assert_eq!(seen, lens.len());
    }

    /// H-2: the SHARED per-session mux reader must tear down on an idle backstop, so
    /// a silent server cannot pin the connection permit and every parked
    /// per-connection task (each holding a stream permit + local fd) forever.
    #[tokio::test]
    async fn client_mux_reader_idle_backstop_tears_down_silent_session() {
        let (register_tx, register_rx) = mpsc::channel::<ClientStreamControl>(4);

        // A real OwnedWriteHalf for the registered download stream.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (_server_side, _) = listener.accept().await.unwrap();
        let (_local_read, local_write) = connect.await.unwrap().into_split();

        let (outcome_tx, outcome_rx) = oneshot::channel::<DownloadOutcome>();
        register_tx
            .send(ClientStreamControl::Register(ClientStreamRegistration {
                stream_id: 1,
                local_write: MuxDownloadWriter::new(local_write),
                outcome_tx,
                epoch: None,
                cancel_rx: None,
                upload_abort_tx: None,
            }))
            .await
            .unwrap();
        // Drop the sender so the register arm closes after delivering the buffered
        // registration; only the (silent) read arm then remains.
        drop(register_tx);

        let session_keys = derive_client_keys(
            &[0x5a_u8; 32],
            &X25519KeyPair::generate().private,
            &X25519KeyPair::generate().public,
            &[7_u8; 32],
        )
        .unwrap();
        let (open_from_server, _seal) =
            data_codecs(&session_keys, TrafficConfig::default()).unwrap();

        // A short injected idle so the per-session backstop fires in real time.
        // Without the H-2 timeout the reader parks on the silent read forever, so
        // the outer wall budget elapses — the fail-before signal.
        let loop_result = tokio::time::timeout(
            Duration::from_secs(5),
            client_mux_reader_loop(
                SilentLegReader,
                open_from_server,
                register_rx,
                1,
                Duration::from_millis(80),
                Arc::new(MuxCarrierHealth::new()),
                MUX_CARRIER_WATCHDOG,
                ClientRelayLimits::STANDARD,
            ),
        )
        .await
        .expect("mux reader must return within the wall budget once the backstop fires");
        assert!(
            matches!(loop_result, Ok(())),
            "mux reader must return Ok after the idle backstop, got {loop_result:?}",
        );

        // F-024: an unfinished download must NOT receive a clean Fin on idle
        // expiry; await_download resolves with a ConnectionReset error.
        assert!(
            client_mux_await_download(outcome_rx, 1).await.is_err(),
            "unfinished stream must reset when the mux idle backstop fires"
        );
    }

    #[tokio::test]
    async fn dropping_queued_mux_registration_resets_the_local_socket() {
        let (controls, outcome, _, (mut app, local_read), _) = registered_mux_stream().await;
        // The reader exits before it can spawn this stream's download task.
        drop(controls);
        assert!(client_mux_await_download(outcome, 1).await.is_err());
        drop(local_read);
        let closed = timeout(Duration::from_secs(5), app.read(&mut [0; 1]))
            .await
            .expect("queued writer must close promptly");
        assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }

    /// One registered substream on a reader-side mux session, over a real local
    /// socket: the reader's control receiver, the stream's outcome, the
    /// server->client codec, and the socket ends that must outlive the test.
    async fn registered_mux_stream() -> (
        mpsc::Receiver<ClientStreamControl>,
        oneshot::Receiver<DownloadOutcome>,
        DataRecordCodec,
        (TcpStream, OwnedReadHalf),
        DataRecordCodec,
    ) {
        let (register_tx, register_rx) = mpsc::channel::<ClientStreamControl>(4);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (app_side, _) = listener.accept().await.unwrap();
        let (local_read, local_write) = connect.await.unwrap().into_split();
        let (outcome_tx, outcome_rx) = oneshot::channel::<DownloadOutcome>();
        register_tx
            .send(ClientStreamControl::Register(ClientStreamRegistration {
                stream_id: 1,
                local_write: MuxDownloadWriter::new(local_write),
                outcome_tx,
                epoch: None,
                cancel_rx: None,
                upload_abort_tx: None,
            }))
            .await
            .unwrap();
        drop(register_tx);
        let session_keys = derive_client_keys(
            &[0x5a_u8; 32],
            &X25519KeyPair::generate().private,
            &X25519KeyPair::generate().public,
            &[7_u8; 32],
        )
        .unwrap();
        let (_, open_from_server) = data_codecs(&session_keys, TrafficConfig::default()).unwrap();
        let (_, seal_from_server) = data_codecs(&session_keys, TrafficConfig::default()).unwrap();
        (
            register_rx,
            outcome_rx,
            open_from_server,
            (app_side, local_read),
            seal_from_server,
        )
    }

    const TEST_WATCHDOG: MuxCarrierWatchdog = MuxCarrierWatchdog {
        suspect_after: Duration::from_millis(60),
        dead_after: Duration::from_millis(200),
    };

    /// Implicit receipt requires the WHOLE first authenticated record. A queued
    /// large response whose transport stalls mid-record cannot disarm the 5/25s
    /// watchdog. Positive receipt hold consumes existing path/queue margin.
    #[tokio::test]
    async fn client_mux_first_data_implicitly_confirms_only_after_the_complete_record() {
        for complete in [false, true] {
            let (register_rx, outcome_rx, opener, _sockets, mut sealer) =
                registered_mux_stream().await;
            let frame = MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload: vec![0x53; 4096],
            };
            let wire = sealer.seal(&frame.encode().unwrap(), &mut OsRng).unwrap();
            let (mut sender, receiver) = duplex(wire.len());
            let health = Arc::new(MuxCarrierHealth::new());
            tokio::time::pause();
            let reader = tokio::spawn(client_mux_reader_loop(
                TcpLegReader::buffered(receiver),
                opener,
                register_rx,
                1,
                Duration::from_secs(600),
                health.clone(),
                MUX_CARRIER_WATCHDOG,
                ClientRelayLimits::STANDARD,
            ));
            sender
                .write_all(if complete { &wire } else { &wire[..128] })
                .await
                .unwrap();
            tokio::task::yield_now().await;
            tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER + Duration::from_millis(1)).await;
            tokio::task::yield_now().await;
            assert_eq!(health.is_suspect(), !complete);
            tokio::time::advance(MUX_CARRIER_DEAD_AFTER).await;
            tokio::task::yield_now().await;
            if complete {
                assert!(
                    !reader.is_finished(),
                    "nonempty Data is already a receipt without empty Data"
                );
                reader.abort();
                assert!(reader.await.unwrap_err().is_cancelled());
            } else {
                assert!(
                    reader.is_finished(),
                    "partial-record traffic cannot extend the existing watchdog"
                );
                assert!(
                    matches!(reader.await.unwrap(), Err(ClientRuntimeError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
                );
                assert!(client_mux_await_download(outcome_rx, 1).await.is_err());
            }
            tokio::time::resume();
        }
    }

    /// The server acknowledges an Open with empty Data before waiting on the
    /// target. Its first application bytes may arrive after 25s without resetting
    /// this stream or its quiet sibling, and the acknowledgement adds no bytes.
    #[tokio::test]
    async fn client_mux_delayed_first_response_preserves_other_streams() {
        let (register_tx, register_rx) = mpsc::channel(4);
        let mut apps = Vec::new();
        let mut local_reads = Vec::new();
        let mut outcomes = Vec::new();
        for stream_id in [1, 3] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
            let (app, _) = listener.accept().await.unwrap();
            let (local_read, local_write) = connect.await.unwrap().into_split();
            let (outcome_tx, outcome_rx) = oneshot::channel();
            register_tx
                .send(ClientStreamControl::Register(ClientStreamRegistration {
                    stream_id,
                    local_write: MuxDownloadWriter::new(local_write),
                    outcome_tx,
                    epoch: None,
                    cancel_rx: None,
                    upload_abort_tx: None,
                }))
                .await
                .unwrap();
            apps.push(app);
            local_reads.push(local_read);
            outcomes.push(outcome_rx);
        }
        let keys = derive_client_keys(
            &[0x5a_u8; 32],
            &X25519KeyPair::generate().private,
            &X25519KeyPair::generate().public,
            &[7_u8; 32],
        )
        .unwrap();
        let (_, open_from_server) = data_codecs(&keys, TrafficConfig::default()).unwrap();
        let (_, mut seal_from_server) = data_codecs(&keys, TrafficConfig::default()).unwrap();
        let (mut server_write, server_read) = duplex(4096);
        let health = Arc::new(MuxCarrierHealth::new());
        let mut acknowledgements = Vec::new();
        for stream_id in [1, 3] {
            MuxFrame::encode_borrowed_into(
                stream_id,
                MuxFrameKind::Data,
                &[],
                &mut acknowledgements,
            )
            .unwrap();
        }
        let mut record = Vec::new();
        let mut rng = StdRng::seed_from_u64(7);
        seal_from_server
            .seal_into(&acknowledgements, &mut rng, &mut record)
            .unwrap();
        tokio::time::pause();
        let reader = tokio::spawn(client_mux_reader_loop(
            TcpLegReader::buffered(server_read),
            open_from_server,
            register_rx,
            1,
            Duration::from_secs(600),
            Arc::clone(&health),
            MUX_CARRIER_WATCHDOG,
            ClientRelayLimits::STANDARD,
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(health.is_suspect(), "every Open must wait for an ACK");
        server_write.write_all(&record).await.unwrap();
        tokio::task::yield_now().await;
        assert!(
            !health.is_suspect(),
            "an ACK must immediately clear suspicion"
        );
        for app in &apps {
            assert_eq!(
                app.try_read(&mut [0_u8; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "empty Data acknowledgements must not reach the application"
            );
        }
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert!(
            !reader.is_finished(),
            "a target's delayed response must not tear down the shared carrier"
        );
        assert!(
            !health.is_suspect(),
            "target silence is not carrier failure"
        );
        for outcome in &mut outcomes {
            assert!(matches!(
                outcome.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }
        tokio::time::resume();

        let mut plaintext = Vec::new();
        for stream_id in [1, 3] {
            for (kind, payload) in [
                (MuxFrameKind::Data, b"delayed response".to_vec()),
                (MuxFrameKind::Fin, Vec::new()),
            ] {
                MuxFrame::encode_borrowed_into(stream_id, kind, &payload, &mut plaintext).unwrap();
            }
        }
        record.clear();
        seal_from_server
            .seal_into(&plaintext, &mut rng, &mut record)
            .unwrap();
        server_write.write_all(&record).await.unwrap();
        for (mut app, outcome) in apps.into_iter().zip(outcomes) {
            let mut response = Vec::new();
            timeout(Duration::from_secs(5), app.read_to_end(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response, b"delayed response");
            assert!(matches!(outcome.await.unwrap(), DownloadOutcome::Fin));
        }
        drop(server_write);
        drop(register_tx);
        assert!(reader.await.unwrap().is_ok());
    }

    /// A carrier that silently died (blackholed: no FIN, no RST, reads just never
    /// return) must not hold an unanswered Open — and every other substream on
    /// it — until the 10-minute idle backstop. The watchdog first marks the
    /// carrier suspect (the pool steers new substreams away), then resets its
    /// substreams so apps retry on a fresh session.
    #[tokio::test]
    async fn client_mux_watchdog_resets_streams_on_an_unresponsive_carrier() {
        let (register_rx, outcome_rx, open_from_server, _sockets, _seal) =
            registered_mux_stream().await;
        let health = Arc::new(MuxCarrierHealth::new());

        let reader = tokio::spawn(client_mux_reader_loop(
            SilentLegReader,
            open_from_server,
            register_rx,
            1,
            Duration::from_secs(60),
            Arc::clone(&health),
            TEST_WATCHDOG,
            ClientRelayLimits::STANDARD,
        ));
        tokio::time::sleep(Duration::from_millis(130)).await;
        assert!(
            health.is_suspect(),
            "past the suspect threshold the carrier must stop getting new substreams"
        );

        let loop_result = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the watchdog must end the session long before the idle backstop")
            .unwrap();
        assert!(
            matches!(&loop_result, Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::TimedOut),
            "an unresponsive carrier ends the session with TimedOut, got {loop_result:?}",
        );
        assert!(
            client_mux_await_download(outcome_rx, 1).await.is_err(),
            "the waiting substream must see a Reset (so the app retries), not a clean EOF"
        );
    }

    /// Every Open gets a receipt acknowledgement, including an Open whose 2ms
    /// capture found no application bytes. A blackholed empty Open must not wait
    /// until the 10-minute relay idle backstop.
    #[tokio::test]
    async fn client_mux_watchdog_resets_an_empty_open_without_acknowledgement() {
        let (register_rx, outcome_rx, open_from_server, _sockets, _seal) =
            registered_mux_stream().await;
        let health = Arc::new(MuxCarrierHealth::new());
        tokio::time::pause();
        let reader = tokio::spawn(client_mux_reader_loop(
            SilentLegReader,
            open_from_server,
            register_rx,
            1,
            Duration::from_secs(600),
            Arc::clone(&health),
            MUX_CARRIER_WATCHDOG,
            ClientRelayLimits::STANDARD,
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER + Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(
            health.is_suspect(),
            "an empty Open must wait for an ACK too"
        );
        tokio::time::advance(MUX_CARRIER_DEAD_AFTER - MUX_CARRIER_SUSPECT_AFTER).await;
        tokio::task::yield_now().await;
        assert!(
            reader.is_finished(),
            "an unacknowledged Open expires at 25s"
        );
        tokio::time::resume();
        let loop_result = reader.await.unwrap();
        assert!(
            matches!(&loop_result, Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::TimedOut),
            "an unacknowledged empty Open must reset the carrier, got {loop_result:?}",
        );
        assert!(client_mux_await_download(outcome_rx, 1).await.is_err());
    }

    /// After frame 1 has already disarmed `unanswered_opens`, an unfinished
    /// incoming TLS record (either 1..4B partial header or partial payload)
    /// must still trip suspect at 5s and dead at 25s across both `Standard`
    /// (`TcpLegReader`) and `Constrained` (`WindowLegReader`), even while a
    /// concurrent C2S write is in flight or marks C2S liveness. Conversely, a
    /// quiet carrier sitting at a clean record boundary must stay alive until
    /// the idle backstop.
    #[tokio::test]
    async fn client_mux_watchdog_resets_mid_record_stalls_on_standard_and_constrained() {
        for limits in [ClientRelayLimits::STANDARD, ClientRelayLimits::CONSTRAINED] {
            for cut in [3_usize, 32_usize] {
                let (register_tx, register_rx) = mpsc::channel::<ClientStreamControl>(4);
                let (mut app, local_write) = duplex(64 * 1024);
                let (outcome_tx, outcome_rx) = oneshot::channel::<DownloadOutcome>();
                register_tx
                    .send(ClientStreamControl::Register(ClientStreamRegistration {
                        stream_id: 1,
                        local_write: MuxDownloadWriter::new(local_write),
                        outcome_tx,
                        epoch: None,
                        cancel_rx: None,
                        upload_abort_tx: None,
                    }))
                    .await
                    .unwrap();
                let session_keys = derive_client_keys(
                    &[0x5b_u8; 32],
                    &X25519KeyPair::generate().private,
                    &X25519KeyPair::generate().public,
                    &[8_u8; 32],
                )
                .unwrap();
                let (_, open_from_server) =
                    data_codecs(&session_keys, TrafficConfig::default()).unwrap();
                let (_, mut seal_from_server) =
                    data_codecs(&session_keys, TrafficConfig::default()).unwrap();
                let mut rng = StdRng::seed_from_u64(0x1234);

                let (mut wire_tx, wire_rx) = duplex(64 * 1024);
                let health = Arc::new(MuxCarrierHealth::new());
                tokio::time::pause();
                let reader = tokio::spawn(client_mux_reader_loop(
                    SessionLegReader::new(wire_rx, limits.window_records),
                    open_from_server,
                    register_rx,
                    1,
                    Duration::from_secs(600),
                    Arc::clone(&health),
                    MUX_CARRIER_WATCHDOG,
                    limits,
                ));

                // Frame 1 arrives completely and disarms `unanswered_opens`.
                let first_frame = MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Data,
                    payload: b"hello".to_vec(),
                }
                .encode()
                .unwrap();
                let rec1 = seal_from_server.seal(&first_frame, &mut rng).unwrap();
                wire_tx.write_all(&rec1).await.unwrap();
                let mut got = [0_u8; 5];
                app.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"hello");

                // Quiet at a clean record boundary for 40s (> DEAD_AFTER) must NOT
                // trip suspect or dead.
                tokio::time::advance(Duration::from_secs(40)).await;
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                assert!(
                    !health.is_suspect() && !reader.is_finished(),
                    "clean boundary must not false-trigger watchdog ({limits:?}, cut={cut})"
                );

                // Now deliver only `cut` bytes of record 2 (partial header or payload)
                // while holding `write_in_flight` to prove uploads cannot mask it.
                let second_frame = MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Data,
                    payload: vec![0x42; 512],
                }
                .encode()
                .unwrap();
                let rec2 = seal_from_server.seal(&second_frame, &mut rng).unwrap();
                let _writing = WriteInFlight::start(&health);
                wire_tx.write_all(&rec2[..cut]).await.unwrap();
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }

                tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER + Duration::from_millis(1)).await;
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                assert!(
                    health.is_suspect(),
                    "partial record stall must mark suspect at 5s ({limits:?}, cut={cut})"
                );
                // Even if a C2S write finishes and bumps `mark_alive`, the partial
                // incoming record's own deadline still expires at 25s.
                health.mark_alive();
                tokio::time::advance(MUX_CARRIER_DEAD_AFTER - MUX_CARRIER_SUSPECT_AFTER).await;
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                }
                assert!(
                    reader.is_finished(),
                    "partial record stall must expire at 25s ({limits:?}, cut={cut})"
                );
                tokio::time::resume();
                let loop_result = reader.await.unwrap();
                assert!(
                    matches!(&loop_result, Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::TimedOut),
                    "expected TimedOut on mid-record stall, got {loop_result:?}"
                );
                assert!(client_mux_await_download(outcome_rx, 1).await.is_err());
                drop(register_tx);
            }
        }
    }

    /// Dropping `ClientDownloadStream` (as happens when `reader.abort()` fires
    /// on writer-first carrier failure) must wake a backpressured download task
    /// without duplicating any prefix already written by a partial writer, cap
    /// total drain across multiple queued frames to one shared
    /// `CLIENT_MUX_STALL_RESET_GRACE` window, and invoke `LocalWriter::abort`.
    #[tokio::test]
    async fn client_mux_download_reset_and_abort_wake_backpressured_writer_without_duplication() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        struct PartialThenStallWriter {
            written: Arc<std::sync::Mutex<Vec<u8>>>,
            first_limit: usize,
            stalled: Arc<Notify>,
            notified: bool,
            aborted: Option<oneshot::Sender<()>>,
        }

        impl tokio::io::AsyncWrite for PartialThenStallWriter {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.first_limit > 0 {
                    let take = buf.len().min(self.first_limit);
                    self.first_limit -= take;
                    self.written.lock().unwrap().extend_from_slice(&buf[..take]);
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

        impl LocalWriter for PartialThenStallWriter {
            fn abort(mut self: Box<Self>) {
                if let Some(tx) = self.aborted.take() {
                    let _ = tx.send(());
                }
            }
        }

        tokio::time::pause();
        let (events_tx, events_rx) = mpsc::channel(4);
        let terminal = StreamTerminal::new();
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stalled = Arc::new(Notify::new());
        let (aborted_tx, aborted_rx) = oneshot::channel();
        let writer = PartialThenStallWriter {
            written: Arc::clone(&written),
            first_limit: 3,
            stalled: Arc::clone(&stalled),
            notified: false,
            aborted: Some(aborted_tx),
        };
        let stream_entry = ClientDownloadStream {
            events: events_tx,
            terminal: terminal.clone(),
            datagram_drops: None,
            direct: None,
            upload_abort_tx: None,
        };
        let task = tokio::spawn(client_mux_download_loop(
            MuxDownloadWriter::new(writer),
            events_rx,
            terminal,
            outcome_tx,
            Duration::from_secs(600),
            None,
            None,
        ));
        stream_entry
            .events
            .send(DownloadEvent(b"abcdefgh".to_vec()))
            .await
            .unwrap();
        stream_entry
            .events
            .send(DownloadEvent(b"ijklmnop".to_vec()))
            .await
            .unwrap();
        stalled.notified().await;
        assert_eq!(*written.lock().unwrap(), b"abc");

        // Drop `ClientDownloadStream` directly (without calling `terminal.set`),
        // simulating `reader.abort()` on writer-first carrier failure.
        drop(stream_entry);
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(
            !task.is_finished(),
            "grace window allows live sinks to flush before abort"
        );
        // Advancing past one shared grace window aborts the stalled write promptly.
        tokio::time::advance(CLIENT_MUX_STALL_RESET_GRACE + Duration::from_millis(1)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "backpressured writer must abort after one shared grace window, not 600s"
        );
        tokio::time::resume();
        task.await.unwrap();
        assert!(matches!(outcome_rx.await.unwrap(), DownloadOutcome::Reset));
        assert!(aborted_rx.await.is_ok(), "LocalWriter::abort must run");
        assert_eq!(
            *written.lock().unwrap(),
            b"abc",
            "pinned write_all must never duplicate already-written prefix bytes"
        );
    }

    /// Proof of life from the writer (a write that waited for socket space, then
    /// drained) keeps the watchdog quiet while the server has nothing to send —
    /// e.g. a large HTTP/1.1 upload — even with an Open still unanswered.
    #[tokio::test]
    async fn client_mux_watchdog_defers_to_proof_of_life() {
        let (register_rx, _outcome_rx, open_from_server, _sockets, _seal) =
            registered_mux_stream().await;
        let health = Arc::new(MuxCarrierHealth::new());
        let writer_health = Arc::clone(&health);
        let writer = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(20)).await;
                writer_health.mark_alive();
            }
        });

        let loop_result = tokio::time::timeout(
            Duration::from_secs(5),
            client_mux_reader_loop(
                SilentLegReader,
                open_from_server,
                register_rx,
                1,
                Duration::from_millis(600),
                Arc::clone(&health),
                TEST_WATCHDOG,
                ClientRelayLimits::STANDARD,
            ),
        )
        .await
        .unwrap();
        writer.abort();
        assert!(
            matches!(loop_result, Ok(())),
            "a carrier with fresh proof of life must reach the idle backstop, got {loop_result:?}",
        );
    }

    /// An Open queued behind a client->server write that is still draining (a
    /// slow uplink busy with earlier upload frames) has not reached the server,
    /// so the watchdog must not call the carrier dead while that write is in
    /// flight — only suspect — and must decide once the write is done.
    #[tokio::test]
    async fn client_mux_watchdog_holds_a_dead_verdict_while_a_write_drains() {
        let (register_rx, outcome_rx, open_from_server, _sockets, _seal) =
            registered_mux_stream().await;
        let health = Arc::new(MuxCarrierHealth::new());
        let writing = WriteInFlight::start(&health);

        let reader = tokio::spawn(client_mux_reader_loop(
            SilentLegReader,
            open_from_server,
            register_rx,
            1,
            Duration::from_secs(60),
            Arc::clone(&health),
            TEST_WATCHDOG,
            ClientRelayLimits::STANDARD,
        ));
        tokio::time::sleep(TEST_WATCHDOG.dead_after * 2).await;
        assert!(
            !reader.is_finished(),
            "a write still draining must hold back the dead verdict"
        );
        assert!(
            health.is_suspect(),
            "the carrier is still steered away from"
        );

        // The write ends without draining anything (no proof of life): the held
        // verdict lands at the next recheck.
        drop(writing);
        let loop_result = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the dead verdict must land soon after the write ends")
            .unwrap();
        assert!(
            matches!(&loop_result, Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::TimedOut),
            "an unresponsive carrier ends the session with TimedOut, got {loop_result:?}",
        );
        assert!(client_mux_await_download(outcome_rx, 1).await.is_err());
    }

    /// The session ends as soon as either direction ends, cleanly or not: a
    /// reader that finished (server FIN, idle backstop) must not leave the writer
    /// parked — on a dead socket or an open frame channel — until every frame
    /// sender happens to go away.
    #[tokio::test]
    async fn mux_session_supervisor_stops_the_writer_when_the_reader_ends_cleanly() {
        let reader = tokio::spawn(async { Ok::<(), ClientRuntimeError>(()) });
        let (writer_dropped_tx, writer_dropped_rx) = oneshot::channel::<()>();
        let writer = tokio::spawn(async move {
            // Dropped with this future when the task is aborted.
            let _dropped = writer_dropped_tx;
            std::future::pending::<Result<(), ClientRuntimeError>>().await
        });

        tokio::time::timeout(
            Duration::from_secs(5),
            supervise_client_mux_session(reader, writer, 1),
        )
        .await
        .expect("the supervisor returns once the reader has ended");
        assert!(
            tokio::time::timeout(Duration::from_secs(5), writer_dropped_rx)
                .await
                .is_ok(),
            "the writer task must be aborted once the reader has ended"
        );
    }

    /// A client->server mux write that cannot drain (dead carrier, full send
    /// buffer) must end the session after the stall bound instead of pinning the
    /// writer — and every substream queued behind it — forever.
    #[tokio::test]
    async fn client_mux_writer_ends_session_when_server_write_stalls() {
        struct StalledWriter;
        impl LegWriter for StalledWriter {
            async fn write_records(&mut self, _bytes: &[u8]) -> io::Result<()> {
                std::future::pending().await
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let session_keys = derive_client_keys(
            &[0x5a_u8; 32],
            &X25519KeyPair::generate().private,
            &X25519KeyPair::generate().public,
            &[7_u8; 32],
        )
        .unwrap();
        let (_open, seal_to_server) = data_codecs(&session_keys, TrafficConfig::default()).unwrap();
        let (uplink, scheduler) = client_mux_uplink(4, 4);
        let (_stream_tx, data_rx) = uplink.new_byte_stream_channel(None);
        uplink
            .control
            .send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Open,
                    payload: b"payload".to_vec(),
                },
                data_rx,
            })
            .await
            .unwrap();
        let cover = CoverTrafficProfile::from_config(TrafficConfig::default());

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client_mux_writer_loop(
                StalledWriter,
                seal_to_server,
                scheduler,
                cover,
                1,
                MuxPayloadPool::with_capacity(1024),
                Arc::new(MuxCarrierHealth::new()),
                Duration::from_millis(50),
                ClientRelayLimits::STANDARD,
            ),
        )
        .await
        .expect("the writer must give up on a stalled write within the wall budget");
        assert!(
            matches!(&result, Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::TimedOut),
            "a stalled server write ends the session with TimedOut, got {result:?}",
        );
        drop(uplink);
    }

    /// A local app that stops reading but holds its socket open wedges the
    /// download task's `write_all` once the kernel send buffer fills. Dropping the
    /// event sender (the reader's stall reset / session backstop) wakes only
    /// `recv()`, never a task parked in `write_all`, so without the write's idle
    /// bound the task — and its socket fd + stream permit — would leak forever.
    /// This proves the bound reaps it with a `Reset`.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn client_mux_download_task_reaps_a_wedged_local_writer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        // The local app: accept it and NEVER read, so the ParallaX write half fills
        // and stays full for the rest of the test.
        let (app_side, _) = listener.accept().await.unwrap();
        let (_parallax_read, parallax_write) = connect.await.unwrap().into_split();

        let (events_tx, events_rx) = mpsc::channel::<DownloadEvent>(CLIENT_MUX_STREAM_CHANNEL);
        let terminal = StreamTerminal::new();
        let (outcome_tx, outcome_rx) = oneshot::channel();

        // A short injected idle so the write bound fires in real time.
        let idle = Duration::from_millis(200);
        let task = tokio::spawn(client_mux_download_loop(
            MuxDownloadWriter::new(parallax_write),
            events_rx,
            terminal,
            outcome_tx,
            idle,
            None,
            None,
        ));

        // Continuously feed download data. The app never reads, so `write_all`
        // wedges once the socket buffer fills regardless of its (autotuned) size;
        // the feeder stops when the task's receiver is dropped.
        let feeder = tokio::spawn(async move {
            let chunk = vec![0x5A_u8; 256 * 1024];
            while events_tx.send(DownloadEvent(chunk.clone())).await.is_ok() {}
        });

        // The task MUST terminate (report Reset) within a wall budget thanks to the
        // idle bound — even though the app never reads and data keeps arriving.
        let outcome = tokio::time::timeout(Duration::from_secs(5), outcome_rx)
            .await
            .expect("download task must reap itself within the wall budget once write wedges")
            .expect("download task must report an outcome");
        assert!(
            matches!(outcome, DownloadOutcome::Reset),
            "a wedged local writer must be reaped with a Reset",
        );

        feeder.abort();
        drop(app_side);
        let _ = task.await;
    }

    #[tokio::test]
    async fn client_mux_stalled_download_reports_reset_while_its_write_is_parked() {
        let (_app, local) = tokio::io::duplex(16);
        let (events_tx, events_rx) = mpsc::channel(1);
        let terminal = StreamTerminal::new();
        let (outcome_tx, outcome_rx) = oneshot::channel();
        tokio::spawn(client_mux_download_loop(
            MuxDownloadWriter::new(local),
            events_rx,
            terminal.clone(),
            outcome_tx,
            Duration::from_secs(600),
            None,
            None,
        ));
        events_tx.send(DownloadEvent(vec![0; 1024])).await.unwrap();
        tokio::task::yield_now().await;
        terminal.set(DownloadOutcome::Reset);
        let outcome = timeout(Duration::from_secs(5), outcome_rx)
            .await
            .expect("a parked local write must not hide the reset")
            .unwrap();
        assert!(matches!(outcome, DownloadOutcome::Reset));
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn client_mux_download_preserves_reset_versus_fin_on_local_socket() {
        for outcome in [DownloadOutcome::Reset, DownloadOutcome::Fin] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (app, proxy) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            let mut app = app.unwrap();
            let (proxy_read, proxy_write) = proxy.unwrap().0.into_split();
            let (events_tx, events_rx) = mpsc::channel(1);
            let terminal = StreamTerminal::new();
            let (outcome_tx, outcome_rx) = oneshot::channel();
            let task = tokio::spawn(client_mux_download_loop(
                MuxDownloadWriter::new(proxy_write),
                events_rx,
                terminal.clone(),
                outcome_tx,
                Duration::from_secs(5),
                None,
                None,
            ));
            events_tx
                .send(DownloadEvent(b"tail".to_vec()))
                .await
                .unwrap();
            let mut tail = [0; 4];
            app.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"tail");
            terminal.set(outcome);
            drop(events_tx);
            task.await.unwrap();
            assert!(matches!(
                (outcome_rx.await.unwrap(), outcome),
                (DownloadOutcome::Fin, DownloadOutcome::Fin)
                    | (DownloadOutcome::Reset, DownloadOutcome::Reset)
            ));
            drop(proxy_read);
            let close = timeout(Duration::from_secs(5), app.read(&mut [0; 1]))
                .await
                .unwrap();
            match outcome {
                DownloadOutcome::Fin => assert_eq!(close.unwrap(), 0),
                DownloadOutcome::Reset => {
                    assert_eq!(close.unwrap_err().kind(), io::ErrorKind::ConnectionReset)
                }
            }
        }
    }

    const CAMOUFLAGE_CERT_DER_B64: &str = concat!(
        "MIIC9jCCAd6gAwIBAgIJAPNzR81y9p7pMA0GCSqGSIb3DQEBCwUAMBYxFDASBgNVBAMMC2V4YW1wbGUuY29tMB4X",
        "DTI2MDUxNjEyNDA0NloXDTI2MDUxNzEyNDA0NlowFjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3",
        "DQEBAQUAA4IBDwAwggEKAoIBAQCnjSfVPv1Xy5razuOYABOSvGvlddr0MMVWQCSmjE47PMQEzvETytmburNZEdqQ",
        "BzSjDVxTExxd8eIHFTp8ylkztsxma5yJftQo81uqxZEnwT00tJRaazg10OYTf0ZrH6PMNC2izwJML0GkYz7s6OMF",
        "qImMCG3v00PIAYknlDrlKoDjdmANco8V5FNrbQYp2kqIcFyXrbgYurcMIKCE9Wu8L2W0oKhW6DNyRVoBGTn5zN1w",
        "jXLBO+6TJsBj4thI4tM0mUcLc+YohOfoGVq7na/wgCESoK1B+m8PdrXIEuZ7gZ0x3ZqdZ7jxL23sTmkfm+AeNdp+",
        "XshxAS77l3dcrAV9AgMBAAGjRzBFMBYGA1UdEQQPMA2CC2V4YW1wbGUuY29tMAkGA1UdEwQCMAAwCwYDVR0PBAQD",
        "AgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMA0GCSqGSIb3DQEBCwUAA4IBAQA8KHWHoA4otNmYh9q+X8cZnYx9y0LU",
        "NfdbHLR8ebnk/9T+/WP5CgIGWvn3+L2ulEvuSMhDC23C20SnX0h815JfMBY/PiAbLKGp3UXrgIq1dWc8t40HQBGR",
        "uBKi2fc743Sup5kPQgNAqev+8kKs4WFDXaWBpdwqI55PADVPOX66h0WiObB7crp5YTEVEe37G6UsxX40HUAAZJXt",
        "CI9eqPLISNuuNOAjJEMDMjdRH7ZjcMyrqQSweuKLAwdvUam8UJQsUNe7rM2II6GlgPS/mKZx1Nihn70GIo0yu0Bs",
        "xc9cpSHbggzQarE3g8WRp+jI9GpWXXdjno7cyim5KEQVMZcz",
    );
    const CAMOUFLAGE_KEY_DER_B64: &str = concat!(
        "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCnjSfVPv1Xy5razuOYABOSvGvlddr0MMVWQCSm",
        "jE47PMQEzvETytmburNZEdqQBzSjDVxTExxd8eIHFTp8ylkztsxma5yJftQo81uqxZEnwT00tJRaazg10OYTf0Zr",
        "H6PMNC2izwJML0GkYz7s6OMFqImMCG3v00PIAYknlDrlKoDjdmANco8V5FNrbQYp2kqIcFyXrbgYurcMIKCE9Wu8",
        "L2W0oKhW6DNyRVoBGTn5zN1wjXLBO+6TJsBj4thI4tM0mUcLc+YohOfoGVq7na/wgCESoK1B+m8PdrXIEuZ7gZ0x",
        "3ZqdZ7jxL23sTmkfm+AeNdp+XshxAS77l3dcrAV9AgMBAAECggEAcsH8cVMWRAbBBnLDcX1D6rHBGMVy9ONelaeT",
        "MrtQbcQ94ak3dz3tc3sZkbznvNQimjbxcDjbqgCctgs1JvmUxRXDw7aa3ZWPjIi51SpCND9nQ20XWyKqujldDCeV",
        "PJPMJXXrd+JfCX0ocYZEOBF+RIbdxpqTabqCZz+eCAy/les95pv5YkkAjxEJkzhEfFTJtJRVIjIUBL/Gg8KwG4qs",
        "5nESoD1oiNGr8tgnbsS2KNXdozIsM1awitqNJ7drpDpEpkwDUoQGAqzuvyDiN2pPqsyg1UwZWH8kuA9RyXIAOWQo",
        "R9rIX/rUsYB5F4tKg6Tdy0n9Jb9ytTINYaletNjuIQKBgQDSEzvmO4Zan1Bz+0Eb4NWfnU1yyGKb7bBFBvcuigXP",
        "W/+as1yET2Zkc4qQBudye7DUgr+zXj0s+ZeXvv+HeGggD3Blnq5bl+gPkiPSeGd24QkfO38MF2RTpW5SoUT6Z9vT",
        "iaHjIgkwZIgQf3dfSPV/MskRVemqxB5o+Phd4NRzpQKBgQDMLhkoYeRurmFQ3iuWCLOaHWAwtA28j3ymknsHyP6E",
        "OkiHBVl3YWTpZ1ZcDGMJznHdkSrj4mNsnnDM71iFM0srgKKp07T4bumowOhmyeg/hYIblFGSoZS/nTl8tAusNzXt",
        "RJeVLa9GjkFjXihiC3E+t3J2s9ij2eE8bAM0tatC+QKBgCsAQuea0aKlL8u955L0T+YPRfYz7HNskQNgLKK7H/tV",
        "IpohEtQGiLgRKpDWyPOXPBgT93eY177oDE7EivvI+s9tOZ2jgJ9BFgBx8qE3gj5ETCC3hgcMlr3EhDOnzT3Qmp/P",
        "cXLT2butKGjwHphDj/UMiTniMyWAZZUpOXXF+tb9AoGAEKvG5BQyGZNlYLvzJRnqyC+T1gYthPLWQ6d8IiOYHGXB",
        "3DxklKnAGoqUc4mTYI6Zn3Sl4ttuMMUzApicSqvofFHRdjpR8WLk8yFlGFdt/hnBiMzwaB+HTKnisrrkpRgQ8CGE",
        "muqTABjHX/ylIXQ7t9o0n1qJ2r8Ec/GBxYD7zckCgYBZzU7u9Ujq8XL+Ok6T2Zqgf3O8H3VBlKPjeYpfH6mqBRdj",
        "+773IfoifCs19Y31OL8Sb28N98XnutTlHo6xs4li0zE2KDN1O3i00K7S0dO3250Fr1QSm86CML8fSDuS1BcuMHH+",
        "RNkQkMb9Q49K23t6B1s0xnIFfBarwbusw9onAw==",
    );

    #[tokio::test]
    async fn key_exchange_reader_skips_residual_camouflage_records() {
        let client_keys = X25519KeyPair::generate();
        let server_keys = X25519KeyPair::generate();
        let transcript_hash = [4_u8; 32];
        let session_keys = derive_client_keys(
            &[0x5a_u8; 32],
            &client_keys.private,
            &server_keys.public,
            &transcript_hash,
        )
        .unwrap();
        let traffic = TrafficConfig::default();
        let mut data_session = ClientDataSession::new(session_keys.clone(), traffic).unwrap();
        let mut rng = StdRng::seed_from_u64(90);

        let (pq_record, pending_rekey) = data_session.build_pq_rekey_record(&mut rng).unwrap();
        let (mut server_open, mut server_seal) = data_codecs(&session_keys, traffic).unwrap();
        let pq_request =
            PqRekeyRequest::decode(&open_framed_payload(&mut server_open, &pq_record)).unwrap();
        let server_ephemeral = X25519KeyPair::generate();
        let x25519_ephemeral_shared = crate::crypto::session::x25519_shared_secret(
            &server_ephemeral.private,
            &pq_request.client_x25519_public,
        );
        let pq_encapsulation = pq::encapsulate(&pq_request.client_mlkem_public_key).unwrap();
        let key_exchange_record = seal_framed(
            &mut server_seal,
            &ServerKeyExchange {
                server_x25519_public: server_ephemeral.public,
                mlkem_ciphertext: pq_encapsulation.ciphertext,
            }
            .encode_with_suite(crate::crypto::session::CipherSuite::ChaCha20Poly1305)
            .unwrap(),
            &mut rng,
        );

        let residual = record::wrap_application_data(b"residual camouflage TLS data").unwrap();
        let (mut client_side, mut server_side) = duplex(32 * 1024);
        server_side.write_all(&residual).await.unwrap();
        server_side.write_all(&key_exchange_record).await.unwrap();

        apply_server_key_exchange_after_residuals(
            &mut client_side,
            &mut data_session,
            &pending_rekey,
            PSK,
        )
        .await
        .unwrap();

        let chain_secret = pq::hybrid_sandwich_rekey(
            &session_keys.chain_secret,
            &x25519_ephemeral_shared,
            &pq_encapsulation.shared_secret,
            PSK,
        )
        .unwrap();
        let next_keys = expand_epoch_keys(
            chain_secret,
            session_keys.epoch + 1,
            session_keys.transcript_hash,
            x25519_ephemeral_shared,
        )
        .unwrap();
        server_seal.rekey(next_keys.server_key, next_keys.server_nonce);
        let post_rekey_record = server_seal.seal(b"ok", &mut rng).unwrap();

        assert_eq!(
            data_session.open_server_record(&post_rekey_record).unwrap(),
            b"ok"
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn socks_client_reaches_target_through_parallax_server_with_large_payloads() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_echo_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server(server_config).await;
        let (local_addr, client_task) =
            spawn_local_client(parallax_addr, &server_keys, &server_identity_keys).await;

        let app = connect_socks_target(local_addr, target_addr).await;
        assert_large_payload_round_trips(app).await;

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn socks_client_receives_response_after_local_write_half_close() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_eof_response_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server(server_config).await;
        let (local_addr, client_task) =
            spawn_local_client(parallax_addr, &server_keys, &server_identity_keys).await;

        let mut app = connect_socks_target(local_addr, target_addr).await;
        app.write_all(b"request-before-half-close").await.unwrap();
        app.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(5), app.read_to_end(&mut response))
            .await
            .unwrap_or_else(|_| panic!("half-close response timed out"))
            .unwrap();
        assert_eq!(response, b"response-after-half-close");

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    /// Regression: the camouflage origin closes (a bare FIN, no close_notify)
    /// before the authenticated client's PX1Q arrives. The server must treat the
    /// origin's pre-PX1Q close as benign camouflage debris — pause the splice and
    /// keep waiting for PX1Q so it can still send PX1K/PX1S — instead of aborting
    /// the handshake (which left the client reading a FIN where it expected PX1K:
    /// the "record_len=24 then TLS record header ended early" failure on high-RTT
    /// links). The relay must still complete end to end.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn socks_relay_survives_origin_close_before_pq_rekey() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_eager_close().await;
        let (target_addr, target_task) = spawn_eof_response_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server(server_config).await;
        let (local_addr, client_task) =
            spawn_local_client(parallax_addr, &server_keys, &server_identity_keys).await;

        let mut app = connect_socks_target(local_addr, target_addr).await;
        app.write_all(b"request-before-half-close").await.unwrap();
        app.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(5), app.read_to_end(&mut response))
            .await
            .unwrap_or_else(|_| {
                panic!("relay failed when origin closed before PX1Q (the teardown-leak regression)")
            })
            .unwrap();
        assert_eq!(response, b"response-after-half-close");

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    /// Regression (client-side sibling): the camouflage origin ends its side with a
    /// real TLS 1.3 `close_notify` alert (encrypted, level 1 desc 0) before its FIN.
    /// That alert can land while the client is still in `Safari27TlsSession::complete()`
    /// (drain_post_handshake / await_http2_peer_settings). Those loops must treat a
    /// warning close_notify as a clean end-of-stream — not abort with Err(Alert) —
    /// so the client finishes its camouflage, writes PX1Q, and the relay completes.
    /// End-to-end guard for the same integration path the server-side eager-close
    /// test covers, but exercising the client's alert tolerance rather than the
    /// server's origin-FIN handling.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn socks_relay_survives_origin_close_notify_before_pq_rekey() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_close_notify().await;
        let (target_addr, target_task) = spawn_eof_response_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server(server_config).await;
        let (local_addr, client_task) =
            spawn_local_client(parallax_addr, &server_keys, &server_identity_keys).await;

        let mut app = connect_socks_target(local_addr, target_addr).await;
        app.write_all(b"request-before-half-close").await.unwrap();
        app.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(5), app.read_to_end(&mut response))
            .await
            .unwrap_or_else(|_| {
                panic!("relay failed when origin sent close_notify before PX1Q (client-side alert-tolerance regression)")
            })
            .unwrap();
        assert_eq!(response, b"response-after-half-close");

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn socks_relay_succeeds_across_origin_hello_retry_request_without_leaking_pq_flight() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_hrr_strict_decrypt().await;
        let (target_addr, target_task) = spawn_eof_response_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server(server_config).await;
        let (local_addr, client_task) =
            spawn_local_client(parallax_addr, &server_keys, &server_identity_keys).await;

        let mut app = connect_socks_target(local_addr, target_addr).await;
        app.write_all(b"request-before-half-close").await.unwrap();
        app.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(5), app.read_to_end(&mut response))
            .await
            .expect("authenticated relay across HRR fallback origin timed out")
            .unwrap();
        assert_eq!(response, b"response-after-half-close");

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn socks_relay_succeeds_with_client_udp_negotiation_enabled() {
        // Turn on client-initiated UDP negotiation for this test's client only;
        // the server stays default (declines with PX1N). The relay must still
        // succeed, proving the PX1G/PX1N control-plane exchange keeps the AEAD
        // record stream in sync (record #1 each direction) before the real
        // command. Each test carries its own config, so no serial lock is needed.
        let client_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_eof_response_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server(server_config).await;
        let (local_addr, client_task) = spawn_local_client_with_udp(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            client_udp,
        )
        .await;

        let mut app = connect_socks_target(local_addr, target_addr).await;
        app.write_all(b"request-before-half-close").await.unwrap();
        app.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(5), app.read_to_end(&mut response))
            .await
            .unwrap_or_else(|_| panic!("relay response timed out with UDP negotiation enabled"))
            .unwrap();
        assert_eq!(response, b"response-after-half-close");

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn socks_relay_succeeds_with_full_udp_negotiation() {
        // Both sides enabled: the server offers the UDP fast plane (PX1O), the
        // client probes it over QUIC and reports PX1P; the SOCKS relay must still
        // complete, proving the full offer/probe/ack exchange keeps the control
        // stream aligned end to end. This path makes the server RETAIN a QUIC
        // connection (publishing the shared test hook), so it serializes against
        // the other QUIC fast-plane e2e tests.
        let _serial = quic_e2e_guard().await;
        let enabled_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_eof_response_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server_with_traffic_and_udp(
            server_config,
            TrafficConfig::default(),
            enabled_udp.clone(),
        )
        .await;
        let (local_addr, client_task) = spawn_local_client_with_udp(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            enabled_udp,
        )
        .await;

        let mut app = connect_socks_target(local_addr, target_addr).await;
        app.write_all(b"request-before-half-close").await.unwrap();
        app.shutdown().await.unwrap();

        let mut response = Vec::new();
        timeout(Duration::from_secs(10), app.read_to_end(&mut response))
            .await
            .unwrap_or_else(|_| panic!("relay response timed out with full UDP negotiation"))
            .unwrap();
        assert_eq!(response, b"response-after-half-close");

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    /// Full UDP negotiation, single-connect: push a multi-record (>64 KiB)
    /// request and response through the SOCKS relay and assert both round-trip
    /// BYTE-EXACT over the QUIC fast-plane stream. The `QUIC_LEG_BYTES_WRITTEN`
    /// instrument confirms application data actually traversed the QUIC stream
    /// (it would stay flat if the relay had silently fallen back to TCP).
    /// An existing client profile with the minimum UDP payload setting still
    /// receives the server's full-size QUIC packets.
    #[tokio::test]
    #[ignore = "requires loopback UDP+TCP sockets"]
    async fn socks_relay_round_trips_large_payload_over_quic_stream() {
        use crate::transport::leg::QUIC_LEG_BYTES_WRITTEN;
        use std::sync::atomic::Ordering;

        // Serialize against the other QUIC fast-plane e2e test (shared globals).
        let _serial = quic_e2e_guard().await;

        let enabled_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_echo_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server_with_traffic_and_udp(
            server_config,
            TrafficConfig::default(),
            enabled_udp.clone(),
        )
        .await;
        let (local_addr, client_task) = spawn_local_client_with_udp(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            UdpConfig {
                max_udp_payload_bytes: Some(crate::config::MIN_UDP_PAYLOAD_BYTES),
                ..enabled_udp
            },
        )
        .await;

        let before = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);
        let app = connect_socks_target(local_addr, target_addr).await;
        // Drives several payload sizes, the largest 5 MiB -> many records.
        assert_large_payload_round_trips(app).await;
        let after = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);
        assert!(
            after > before,
            "expected relay bytes to traverse the QUIC stream (before={before}, after={after})"
        );

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    /// Builds a client `Config` (with the [`crate::speed`] entry point's required
    /// shape) pointing at `parallax_addr`, using the test PSK and keys.
    fn speed_client_config(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        udp: UdpConfig,
    ) -> crate::config::Config {
        crate::config::Config {
            mode: crate::config::Mode::Client,
            crypto: crate::config::CryptoConfig {
                psk: STANDARD.encode(PSK).into(),
                absolute_key: None,
            },
            traffic: TrafficConfig::default(),
            udp,
            transport: Default::default(),
            client: Some(ClientConfig {
                pq_mode: Default::default(),
                data_aead: Default::default(),
                listen: "127.0.0.1:0".parse().unwrap(),
                server_addr: parallax_addr.to_string(),
                sni: "example.com".to_owned(),
                server_public_key: STANDARD.encode(server_keys.public),
                server_identity_public_key: STANDARD.encode(&server_identity_keys.public),
                accept_language: None,
            }),
            server: None,
        }
    }

    #[test]
    fn mux_activity_requires_a_real_request_even_at_clock_epoch_zero() {
        for now in [0, 1, 5_000, 90_000, u64::MAX] {
            assert!(!mux_activity_is_recent(0, now));
        }
        assert!(mux_activity_is_recent(1, 0));
        assert!(mux_activity_is_recent(1, 90_000));
        assert!(!mux_activity_is_recent(1, 90_001));
    }

    async fn assert_no_client_carrier(
        upstream: &TcpListener,
        upstream_udp: &tokio::net::UdpSocket,
        observation: Duration,
    ) {
        let mut packet = [0_u8; 2048];
        let observed = timeout(observation, async {
            tokio::select! {
                result = upstream.accept() => panic!("unsolicited TCP carrier: {result:?}"),
                result = upstream_udp.recv_from(&mut packet) => panic!("unsolicited UDP carrier: {result:?}"),
            }
        })
        .await;
        assert!(observed.is_err(), "observation must expire without traffic");
    }

    async fn client_carriers_wait_for_valid_socks(max_streams: u8, udp_enabled: bool) {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_udp = tokio::net::UdpSocket::bind(upstream_addr).await.unwrap();
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = reservation.local_addr().unwrap();
        drop(reservation);
        let server_keys = X25519KeyPair::generate();
        let identity = identity::keypair();
        let mut config = speed_client_config(
            upstream_addr,
            &server_keys,
            &identity,
            UdpConfig {
                enabled: udp_enabled,
                ..UdpConfig::default()
            },
        );
        config.client.as_mut().unwrap().listen = local_addr;
        config.traffic.max_concurrent_streams = max_streams;
        let runtime = tokio::spawn(super::run(config));

        // Cross the keeper's first poll: zero activity must not masquerade as
        // recent use merely because the process clock just started.
        assert_no_client_carrier(
            &upstream,
            &upstream_udp,
            MUX_WARM_KEEPER_INTERVAL + Duration::from_millis(200),
        )
        .await;

        let mut stalled = TcpStream::connect(local_addr).await.unwrap();
        assert_no_client_carrier(&upstream, &upstream_udp, Duration::from_millis(100)).await;
        stalled.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0_u8; 2];
        stalled.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        assert_no_client_carrier(&upstream, &upstream_udp, Duration::from_millis(100)).await;

        let mut malformed = TcpStream::connect(local_addr).await.unwrap();
        malformed.write_all(&[4]).await.unwrap();
        malformed.shutdown().await.unwrap();
        // A well-formed greeting followed by unsupported BIND is also not a
        // validated CONNECT and must leave the remote endpoint untouched.
        stalled
            .write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        assert_no_client_carrier(&upstream, &upstream_udp, Duration::from_millis(100)).await;

        let mut bad_reserved = TcpStream::connect(local_addr).await.unwrap();
        bad_reserved
            .write_all(&[5, 1, 0, 5, 1, 1, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        assert_no_client_carrier(&upstream, &upstream_udp, Duration::from_millis(100)).await;

        let mut valid = TcpStream::connect(local_addr).await.unwrap();
        valid
            .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut reply = [0_u8; 12];
        timeout(Duration::from_secs(2), valid.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..4], &[5, 0, 5, 0]);
        let (mut carrier, _) = timeout(Duration::from_secs(2), upstream.accept())
            .await
            .unwrap()
            .unwrap();
        let mut header = [0_u8; 5];
        timeout(Duration::from_secs(2), carrier.read_exact(&mut header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            header[0],
            record::TLS_CONTENT_HANDSHAKE,
            "valid request must start the real camouflage handshake, not a dead test client"
        );
        if max_streams == 1 {
            // One validated local request needs one carrier. Spare authenticated
            // sessions are observable even when startup itself stays silent.
            assert_no_client_carrier(&upstream, &upstream_udp, Duration::from_secs(1)).await;
            let mut second = TcpStream::connect(local_addr).await.unwrap();
            second
                .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            let (mut second_carrier, _) = timeout(Duration::from_secs(2), upstream.accept())
                .await
                .unwrap()
                .unwrap();
            timeout(
                Duration::from_secs(2),
                second_carrier.read_exact(&mut header),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(header[0], record::TLS_CONTENT_HANDSHAKE);
            assert_no_client_carrier(&upstream, &upstream_udp, Duration::from_secs(1)).await;
        }
        runtime.abort();
        let _ = runtime.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets"]
    async fn single_tcp_client_is_dormant_until_valid_socks() {
        client_carriers_wait_for_valid_socks(1, false).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets"]
    async fn mux_tcp_client_is_dormant_until_valid_socks() {
        client_carriers_wait_for_valid_socks(2, false).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets"]
    async fn single_udp_client_is_dormant_until_valid_socks() {
        client_carriers_wait_for_valid_socks(1, true).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets"]
    async fn mux_udp_client_is_dormant_until_valid_socks() {
        client_carriers_wait_for_valid_socks(2, true).await;
    }

    /// A small speed plan so the loopback e2e runs fast while still exercising every
    /// phase (warmup + one sample, both directions).
    fn tiny_speed_plan() -> crate::speed::SpeedPlan {
        crate::speed::SpeedPlan {
            warmup_bytes: 64 * 1024,
            download_bytes: 256 * 1024,
            upload_bytes: 256 * 1024,
            sample_count: 1,
        }
    }

    /// `parallax speed` with `udp.enabled`: the report must contain BOTH a TCP run
    /// and a QUIC run (the probe Verifies on loopback), each with positive
    /// throughput. Proves the speed path now measures the QUIC fast plane, not just
    /// TCP, and that both planes are reported for a fair comparison.
    #[tokio::test]
    #[ignore = "requires loopback UDP+TCP sockets"]
    async fn speed_measures_both_tcp_and_quic_when_udp_enabled() {
        use crate::speed::Transport;

        let _serial = quic_e2e_guard().await;
        let enabled_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        // Speed generates its own data; the target is unused but the config needs one.
        let (target_addr, target_task) = spawn_echo_target().await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server_with_traffic_and_udp(
            server_config,
            TrafficConfig::default(),
            enabled_udp.clone(),
        )
        .await;

        let config = speed_client_config(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            enabled_udp,
        );
        let report = crate::speed::run_with_plan(config, tiny_speed_plan())
            .await
            .expect("speed run with udp enabled");

        assert_eq!(
            report.runs.len(),
            2,
            "udp-enabled speed must measure both TCP and QUIC"
        );
        let tcp = report.run(Transport::Tcp).expect("tcp run present");
        let quic = report.run(Transport::Quic).expect("quic run present");
        assert!(
            tcp.download.summary.median_mbps > 0.0 && tcp.upload.summary.median_mbps > 0.0,
            "tcp run must have positive throughput"
        );
        assert!(
            quic.download.summary.median_mbps > 0.0 && quic.upload.summary.median_mbps > 0.0,
            "quic run must have positive throughput"
        );

        wait_for_task("server", server_task).await;
        target_task.abort();
        fallback_task.abort();
    }

    /// `parallax speed` with udp disabled: the report must contain ONLY the TCP run
    /// (byte-identical to before this feature).
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn speed_measures_tcp_only_when_udp_disabled() {
        use crate::speed::Transport;

        let _serial = quic_e2e_guard().await;

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_echo_target().await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) =
            spawn_parallax_server_with_traffic(server_config, TrafficConfig::default()).await;

        let config = speed_client_config(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            UdpConfig::default(),
        );
        let report = crate::speed::run_with_plan(config, tiny_speed_plan())
            .await
            .expect("speed run with udp disabled");

        assert_eq!(report.runs.len(), 1, "udp-disabled speed must be TCP-only");
        assert_eq!(report.runs[0].transport, Transport::Tcp);
        assert!(report.run(Transport::Quic).is_none());

        wait_for_task("server", server_task).await;
        target_task.abort();
        fallback_task.abort();
    }

    /// Full UDP negotiation, single-connect: after the QUIC relay is carrying a
    /// large in-flight transfer, kill the server's retained QUIC connection. The
    /// proxied SOCKS connection must end with an ERROR / short read (a clean
    /// reset), never hang and never report a corrupt "success" with the full
    /// payload. This is the accepted failure mode for this slice, and it also
    /// proves the data path is genuinely on QUIC (killing it breaks the transfer).
    #[tokio::test]
    #[ignore = "requires loopback UDP+TCP sockets"]
    async fn quic_relay_reset_mid_transfer_ends_proxied_connection_cleanly() {
        // Serialize against the other QUIC fast-plane e2e test (shared globals).
        let _serial = quic_e2e_guard().await;

        let enabled_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        // A large response so the transfer is still in flight when we reset.
        const RESPONSE_LEN: usize = 8 * 1024 * 1024;

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_slow_large_response_target(RESPONSE_LEN).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        // Reset the test hook so we observe THIS connection's retained conn.
        *server::retained_quic_conn_for_test()
            .lock()
            .expect("retained quic test hook poisoned") = None;

        let (parallax_addr, server_task) = spawn_parallax_server_with_traffic_and_udp_allow_err(
            server_config,
            TrafficConfig::default(),
            enabled_udp.clone(),
        )
        .await;
        let (local_addr, client_task) = spawn_local_client_with_udp_allow_err(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            enabled_udp,
        )
        .await;

        let mut app = connect_socks_target(local_addr, target_addr).await;
        app.write_all(b"start").await.unwrap();

        // Read a prefix to confirm the relay is flowing, then kill the QUIC
        // connection mid-transfer.
        let mut prefix = vec![0_u8; 64 * 1024];
        timeout(Duration::from_secs(10), app.read_exact(&mut prefix))
            .await
            .expect("prefix read timed out")
            .expect("prefix read failed");

        // Grab and close the server's retained QUIC fast-plane endpoint in flight
        // (closing the endpoint closes its single relay connection).
        let endpoint = {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if let Some(endpoint) = server::retained_quic_conn_for_test()
                    .lock()
                    .expect("retained quic test hook poisoned")
                    .clone()
                {
                    break endpoint;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "server never retained a QUIC connection"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        endpoint.close(0u32.into(), b"test-mid-relay-reset");

        // The proxied connection must terminate (error or short read), NOT hang
        // and NOT deliver the full payload.
        let mut rest = Vec::new();
        let read_result = timeout(Duration::from_secs(10), app.read_to_end(&mut rest)).await;
        match read_result {
            Err(_) => panic!("proxied connection hung after QUIC reset"),
            Ok(Ok(_)) => {
                let total = prefix.len() + rest.len();
                assert!(
                    total < RESPONSE_LEN,
                    "QUIC reset must not deliver the full payload (got {total} of {RESPONSE_LEN})"
                );
            }
            Ok(Err(_)) => { /* a hard read error is the cleanest expected outcome */ }
        }

        // The relay tasks must terminate (they return Err on the broken stream);
        // tolerate either outcome but require they do not hang.
        let _ = timeout(Duration::from_secs(10), client_task)
            .await
            .expect("client task hung after QUIC reset");
        let _ = timeout(Duration::from_secs(10), server_task)
            .await
            .expect("server task hung after QUIC reset");
        target_task.abort();
        fallback_task.abort();
    }

    /// ASYMMETRIC UPLOAD (the critical data-integrity repro). Full UDP
    /// negotiation, single-connect. The local app uploads a large (>=2 MiB,
    /// multi-record) body to a target that READS SLOWLY (throttled), while the
    /// target's response is empty (it half-closes its write side immediately) so
    /// the server->client direction finishes fast. The local app half-closes its
    /// write side after sending. The TARGET must receive ALL upload bytes
    /// byte-exact, and the proxied connection must complete successfully.
    ///
    /// On the pre-fix code the client closed the QUIC connection the instant its
    /// own `try_join` returned Ok (upload FIN sent + small download drained),
    /// while the server was still draining the upload tail into the slow target.
    /// quinn's close ABANDONS that undelivered stream data, truncating the upload
    /// yet returning a (silent) success to the local app. The DONE handshake
    /// keeps the QUIC connection alive until the server has fully drained every
    /// uploaded byte to the target and acknowledged with its own DONE, so the
    /// upload cannot be truncated.
    #[tokio::test]
    #[ignore = "requires loopback UDP+TCP sockets"]
    async fn quic_relay_asymmetric_slow_upload_is_not_truncated() {
        use crate::transport::leg::QUIC_LEG_BYTES_WRITTEN;
        use std::sync::atomic::Ordering;

        // Serialize against the other QUIC fast-plane e2e tests (shared globals).
        let _serial = quic_e2e_guard().await;

        let enabled_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        // A multi-record upload, large enough that the tail is still mid-drain in
        // the slow target when the client's directions finish.
        const UPLOAD_LEN: usize = 4 * 1024 * 1024;

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task, received_rx) = spawn_slow_reader_target(UPLOAD_LEN).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server_with_traffic_and_udp(
            server_config,
            TrafficConfig::default(),
            enabled_udp.clone(),
        )
        .await;
        let (local_addr, client_task) = spawn_local_client_with_udp(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            enabled_udp,
        )
        .await;

        let before = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);
        let app = connect_socks_target(local_addr, target_addr).await;
        let (mut app_read, mut app_write) = app.into_split();

        let payload = (0..UPLOAD_LEN)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();
        let upload_payload = payload.clone();
        let writer = tokio::spawn(async move {
            app_write.write_all(&upload_payload).await.unwrap();
            // Half-close the write side: the local app is done sending. This is
            // what makes the client's upload direction finish promptly while the
            // slow target is still draining the bytes.
            app_write.shutdown().await.unwrap();
        });

        // The target half-closed its write side immediately, so the local app
        // sees a prompt clean EOF with no response bytes.
        let mut response = Vec::new();
        timeout(Duration::from_secs(30), app_read.read_to_end(&mut response))
            .await
            .expect("download EOF timed out")
            .expect("download read failed");
        assert!(
            response.is_empty(),
            "target sent no response; got {} bytes",
            response.len()
        );
        writer.await.unwrap();

        // The relay must have run over the QUIC fast plane, not silently fallen
        // back to TCP: the upload bytes traverse the client's QUIC stream leg, so
        // the instrument must have advanced. A silent TCP fallback leaves it flat.
        let after = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);
        assert!(
            after > before,
            "expected relay bytes to traverse the QUIC stream (before={before}, after={after})"
        );

        // The proxied connection must have completed successfully on BOTH ends.
        // The relay tasks legitimately run for several seconds here (the target
        // drains slowly and the DONE handshake only completes once it has), so use
        // a generous join window rather than the default 5s.
        wait_for_task_within("client", client_task, Duration::from_secs(30)).await;
        wait_for_task_within("server", server_task, Duration::from_secs(30)).await;

        // And the target must have received EVERY uploaded byte, byte-exact.
        let received = timeout(Duration::from_secs(30), received_rx)
            .await
            .expect("target receive report timed out")
            .expect("target receive report dropped");
        assert_eq!(
            received.len(),
            UPLOAD_LEN,
            "target must receive the full upload (no truncation)"
        );
        assert_eq!(
            received, payload,
            "uploaded bytes must round-trip byte-exact"
        );

        wait_for_task_within("target", target_task, Duration::from_secs(30)).await;
        fallback_task.abort();
    }

    /// ASYMMETRIC DOWNLOAD (slow local-app drain). Full UDP negotiation,
    /// single-connect. The target sends a multi-record response fast and then
    /// closes, while the LOCAL app reads SLOWLY (throttled) so draining the
    /// response to it takes well over the old fixed 5s server grace. The local app
    /// must receive ALL response bytes byte-exact, and the proxied connection must
    /// complete successfully.
    ///
    /// This is the counterpart to the upload repro and the regression guard for
    /// removing the server's fixed 5s `QUIC_RELAY_DRAIN_GRACE` cap: a healthy
    /// download whose client takes >5s to drain to a slow local app must NOT be
    /// time-capped. The DONE handshake keeps the QUIC connection alive (the server
    /// blocks reading the client's DONE over the TCP control stream) until the
    /// client has drained every downloaded byte and acknowledged with its own
    /// DONE -- so wall-clock drain time no longer bounds correctness.
    ///
    /// Note: unlike the upload direction, this exact scenario does not *fail* on
    /// the pre-fix code on loopback -- empirically quinn 0.11 lets the application
    /// drain a FINISHED, fully-buffered RecvStream even after the peer's connection
    /// close, and a slow client whose RecvStream buffer fills instead
    /// backpressures the server so its `try_join` never completes early and the 5s
    /// grace never fires. The download truncation the fix removes is real in
    /// principle (quinn's close abandons undelivered stream data) but is not
    /// deterministically loopback-reproducible; this test therefore asserts the
    /// fixed behavior is correct and that the cap removal does not regress slow
    /// downloads. The deterministic pre-fix repro is the upload test above.
    #[tokio::test]
    #[ignore = "requires loopback UDP+TCP sockets"]
    async fn quic_relay_asymmetric_slow_download_is_not_truncated() {
        use crate::transport::leg::QUIC_LEG_BYTES_WRITTEN;
        use std::sync::atomic::Ordering;

        // Serialize against the other QUIC fast-plane e2e tests (shared globals).
        let _serial = quic_e2e_guard().await;

        let enabled_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        // Under quinn's default ~1.25 MB per-stream receive window so the server
        // sends the whole response without backpressure and the slow local-app
        // drain (>5s) is what would have tripped the old fixed 5s server grace.
        // Multi-record (64+ records of 16 KiB).
        const DOWNLOAD_LEN: usize = 1024 * 1024;

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_fast_large_response_target(DOWNLOAD_LEN).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let (parallax_addr, server_task) = spawn_parallax_server_with_traffic_and_udp(
            server_config,
            TrafficConfig::default(),
            enabled_udp.clone(),
        )
        .await;
        let (local_addr, client_task) = spawn_local_client_with_udp(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            enabled_udp,
        )
        .await;

        let before = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);
        let app = connect_socks_target(local_addr, target_addr).await;
        let (mut app_read, mut app_write) = app.into_split();

        // Small request, then half-close: the upload direction finishes promptly.
        app_write.write_all(b"start").await.unwrap();
        app_write.shutdown().await.unwrap();

        // Drain the response SLOWLY: small chunks with a sleep between them so
        // total drain time exceeds the old 5s grace by a wide margin.
        let expected = (0..DOWNLOAD_LEN)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();
        let mut response = Vec::with_capacity(DOWNLOAD_LEN);
        let mut chunk = vec![0_u8; 8 * 1024];
        loop {
            let n = timeout(Duration::from_secs(30), app_read.read(&mut chunk))
                .await
                .expect("slow download read timed out")
                .expect("slow download read failed");
            if n == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..n]);
            // ~128 chunks * 50ms ~= 6.4s drain, comfortably beyond the old 5s cap.
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            response.len(),
            DOWNLOAD_LEN,
            "local app must receive the full download (no 5s-cap truncation)"
        );
        assert_eq!(
            response, expected,
            "downloaded bytes must round-trip byte-exact"
        );

        // The relay must have run over the QUIC fast plane, not silently fallen
        // back to TCP: even this small upload (the request + the rendezvous
        // trigger record) traverses the client's QUIC stream leg, so the
        // instrument must have advanced. A silent TCP fallback leaves it flat.
        let after = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);
        assert!(
            after > before,
            "expected relay bytes to traverse the QUIC stream (before={before}, after={after})"
        );

        // The relay tasks legitimately run for several seconds here (the local app
        // drains slowly and the DONE handshake only completes once it has), so use
        // a generous join window rather than the default 5s.
        wait_for_task_within("client", client_task, Duration::from_secs(30)).await;
        wait_for_task_within("server", server_task, Duration::from_secs(30)).await;
        wait_for_task_within("target", target_task, Duration::from_secs(30)).await;
        fallback_task.abort();
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_client_reaches_two_targets_over_one_authenticated_session() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_multi_echo_target(2).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let mux_traffic = TrafficConfig {
            max_concurrent_streams: 2,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_with_traffic(server_config, mux_traffic).await;
        let (local_addr, client_task) =
            spawn_mux_local_client(parallax_addr, &server_keys, &server_identity_keys, 2).await;

        let app_one = connect_socks_target(local_addr, target_addr).await;
        let app_two = connect_socks_target(local_addr, target_addr).await;
        let first = assert_payload_round_trip(app_one, b"mux-stream-one".to_vec());
        let second = assert_payload_round_trip(app_two, b"mux-stream-two".to_vec());
        let ((), ()) = tokio::join!(first, second);

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    fn embedded_test_pool(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        traffic: TrafficConfig,
        udp: UdpConfig,
        limits: ClientRelayLimits,
    ) -> ClientMuxPool {
        let pool = embedded_mux_pool(
            ClientConfig {
                pq_mode: Default::default(),
                data_aead: Default::default(),
                listen: "127.0.0.1:0".parse().unwrap(),
                server_addr: parallax_addr.to_string(),
                sni: "example.com".to_owned(),
                server_public_key: STANDARD.encode(server_keys.public),
                server_identity_public_key: STANDARD.encode(&server_identity_keys.public),
                accept_language: None,
            },
            traffic,
            udp,
            Zeroizing::new(PSK.to_vec()),
            server_keys.public,
            Arc::from(server_identity_keys.public.clone().into_boxed_slice()),
            limits,
            None,
        );
        pool.start_keeper();
        pool
    }

    async fn spawn_allowed_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        server::allow_udp_test_target(addr);
        let task = tokio::spawn(async move {
            let mut buf = vec![0_u8; 65_536];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        (addr, task)
    }

    /// PX1A end to end (SPEC §6.7): real client pool, real server, real UDP
    /// target. Every datagram keeps its boundaries and comes back intact.
    #[tokio::test]
    #[ignore = "requires loopback TCP and UDP sockets"]
    async fn embedded_udp_association_round_trips_datagrams_through_px1a() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_multi().await;
        let (echo, echo_task) = spawn_allowed_udp_echo().await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let replay_dir = tempfile::tempdir().unwrap();
        let mut server_config = large_payload_server_config(
            fallback_addr,
            echo,
            &server_keys,
            &server_identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        server_config.data_target = None;
        server_config.allowed_targets = vec![crate::config::AllowedTarget::any()];
        let traffic = TrafficConfig {
            max_concurrent_streams: 4,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_multi(server_config, traffic).await;
        let pool = embedded_test_pool(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            traffic,
            UdpConfig::default(),
            ClientRelayLimits::CONSTRAINED,
        );

        let mut association = pool
            .open_udp(echo.ip().to_string(), echo.port(), 16)
            .await
            .expect("a PX1A server accepts a permitted UDP target");
        let mut buf = vec![0_u8; 2048];
        for datagram in [&b"a"[..], &[0x5A; 1350][..], &b"third"[..]] {
            assert_eq!(association.send(datagram), Ok(true));
            let len = timeout(Duration::from_secs(5), association.recv(&mut buf))
                .await
                .expect("echoed datagram")
                .expect("association open");
            assert_eq!(&buf[..len], datagram, "datagram boundaries survive the mux");
        }
        let max = association.max_datagram_len();
        assert_eq!(
            association.send(&vec![0_u8; max + 1]),
            Err(UdpSendError::TooLarge(max))
        );
        assert_eq!(
            association.send(&[]),
            Ok(false),
            "empty datagrams are not framed"
        );
        assert_eq!(association.dropped(), (0, 2));
        association.close().await;

        pool.shutdown().await;
        for task in [server_task, fallback_task, echo_task] {
            task.abort();
        }
    }

    struct EmbeddedMixedFixture {
        pool: ClientMuxPool,
        echo: SocketAddr,
        tasks: [tokio::task::JoinHandle<()>; 3],
        _replay_dir: tempfile::TempDir,
    }

    impl Drop for EmbeddedMixedFixture {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
            server::set_quic_carrier_for_test(None);
        }
    }

    async fn embedded_mixed_fixture() -> EmbeddedMixedFixture {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_multi().await;
        let (echo, echo_task) = spawn_allowed_udp_echo().await;
        let server_keys = X25519KeyPair::generate();
        let identity_keys = identity::keypair();
        let replay_dir = tempfile::tempdir().unwrap();
        let mut server_config = large_payload_server_config(
            fallback_addr,
            echo,
            &server_keys,
            &identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        server_config.data_target = None;
        server_config.allowed_targets = vec![crate::config::AllowedTarget::any()];
        let traffic = TrafficConfig {
            max_concurrent_streams: 4,
            ..TrafficConfig::default()
        };
        let udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };
        let (addr, server_task) =
            spawn_parallax_server_multi_with_udp(server_config, traffic, udp.clone()).await;
        EmbeddedMixedFixture {
            pool: embedded_test_pool(
                addr,
                &server_keys,
                &identity_keys,
                traffic,
                udp,
                ClientRelayLimits::CONSTRAINED,
            ),
            echo,
            tasks: [server_task, fallback_task, echo_task],
            _replay_dir: replay_dir,
        }
    }

    async fn expect_datagram_echo(association: &mut ClientUdpAssociation, datagram: &[u8]) {
        assert_eq!(association.send(datagram), Ok(true));
        let mut buf = [0; 2048];
        let len = timeout(Duration::from_secs(5), association.recv(&mut buf))
            .await
            .expect("echoed datagram")
            .expect("association open");
        assert_eq!(&buf[..len], datagram);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP and UDP sockets"]
    async fn embedded_mixed_quic_first_shares_one_tcp_datagram_carrier() {
        let _serial = quic_e2e_guard().await;
        let fixture = embedded_mixed_fixture().await;
        let pool = &fixture.pool;
        let (original, byte_slot) = pool.acquire().await.unwrap();
        assert!(matches!(original.carrier, MuxCarrier::Quic { .. }));
        assert_eq!(pool.inner.lock().await.sessions.len(), 1);

        let echo = fixture.echo;
        let (mut first, mut second) = tokio::try_join!(
            pool.open_udp(echo.ip().to_string(), echo.port(), 16),
            pool.open_udp(echo.ip().to_string(), echo.port(), 16),
        )
        .expect("concurrent datagram requests open a TCP mux beside the QUIC mux");
        tokio::join!(
            expect_datagram_echo(&mut first, b"first association"),
            expect_datagram_echo(&mut second, &[0x5C; 1350]),
        );
        let tcp_slots = {
            let state = pool.inner.lock().await;
            assert_eq!(state.sessions.len(), 2);
            assert_eq!(state.builds_in_flight, 0);
            let tcp = state
                .sessions
                .iter()
                .find(|handle| matches!(handle.carrier, MuxCarrier::Tcp { .. }))
                .expect("a shared TCP carrier");
            assert_eq!(
                tcp.stream_slots.available_permits(),
                pool.stream_limit() - 2
            );
            Arc::clone(&tcp.stream_slots)
        };
        let (next, next_slot) = pool.acquire().await.unwrap();
        assert!(Arc::ptr_eq(&original.stream_slots, &next.stream_slots));

        first.close().await;
        second.close().await;
        drop((byte_slot, next_slot));
        let mut next_datagram = pool
            .open_udp(echo.ip().to_string(), echo.port(), 16)
            .await
            .expect("a later datagram request reuses the idle TCP mux");
        expect_datagram_echo(&mut next_datagram, b"back-to-back association").await;
        assert_eq!(tcp_slots.available_permits(), pool.stream_limit() - 1);
        next_datagram.close().await;
        pool.shutdown().await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP and UDP sockets"]
    async fn embedded_mixed_datagram_first_promotes_byte_traffic_to_quic() {
        let _serial = quic_e2e_guard().await;
        let fixture = embedded_mixed_fixture().await;
        let pool = &fixture.pool;
        let echo = fixture.echo;
        let mut association = pool
            .open_udp(echo.ip().to_string(), echo.port(), 16)
            .await
            .expect("a cold datagram request opens a TCP mux");
        expect_datagram_echo(&mut association, b"datagram before byte traffic").await;
        assert_eq!(pool.last_activity.load(Ordering::Relaxed), 0);
        let initial_tcp_slots = {
            let state = pool.inner.lock().await;
            assert_eq!(state.builds_in_flight, 0);
            assert_eq!(state.sessions.len(), 1);
            let handle = &state.sessions[0];
            assert!(matches!(handle.carrier, MuxCarrier::Tcp { .. }));
            Arc::clone(&handle.stream_slots)
        };

        let (first_byte, _byte_slot) = pool.acquire().await.unwrap();
        assert!(Arc::ptr_eq(&initial_tcp_slots, &first_byte.stream_slots));
        let quic_slots = timeout(Duration::from_secs(10), async {
            loop {
                let changed = pool.signals.pool_changed.notified();
                {
                    let state = pool.inner.lock().await;
                    if let Some(quic) = state
                        .sessions
                        .iter()
                        .find(|handle| matches!(handle.carrier, MuxCarrier::Quic { .. }))
                    {
                        assert_eq!(state.sessions.len(), 2);
                        break Arc::clone(&quic.stream_slots);
                    }
                }
                changed.await;
            }
        })
        .await
        .expect("byte demand warms a verified QUIC carrier in the background");
        let (next_byte, _next_slot) = pool.acquire().await.unwrap();
        assert!(Arc::ptr_eq(&quic_slots, &next_byte.stream_slots));
        expect_datagram_echo(&mut association, b"datagram after QUIC promotion").await;

        association.close().await;
        pool.shutdown().await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP and UDP sockets"]
    async fn embedded_mixed_datagram_only_prunes_idle_tcp_carriers() {
        let _serial = quic_e2e_guard().await;
        let fixture = embedded_mixed_fixture().await;
        let pool = &fixture.pool;
        let echo = fixture.echo;
        let count = 2 * pool.stream_limit();
        let mut associations = Vec::with_capacity(count);
        for id in 0..count {
            let mut association = pool
                .open_udp(echo.ip().to_string(), echo.port(), 16)
                .await
                .expect("a datagram request obtains a TCP slot");
            expect_datagram_echo(&mut association, &id.to_le_bytes()).await;
            associations.push(association);
        }
        {
            let state = pool.inner.lock().await;
            assert_eq!(state.builds_in_flight, 0);
            assert_eq!(state.sessions.len(), 2);
            for handle in &state.sessions {
                assert!(matches!(handle.carrier, MuxCarrier::Tcp { .. }));
                assert_eq!(handle.stream_slots.available_permits(), 0);
            }
        }

        // Cover explicit close and drop. No byte or datagram acquisition follows.
        associations.pop().unwrap().close().await;
        drop(associations);
        timeout(Duration::from_secs(2), async {
            loop {
                {
                    let state = pool.inner.lock().await;
                    assert_eq!(pool.last_activity.load(Ordering::Relaxed), 0);
                    assert_eq!(state.builds_in_flight, 0);
                    assert!(state
                        .sessions
                        .iter()
                        .all(|handle| matches!(handle.carrier, MuxCarrier::Tcp { .. })));
                    if let [tcp] = state.sessions.as_slice() {
                        assert_eq!(tcp.stream_slots.available_permits(), pool.stream_limit());
                        break;
                    }
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the idle keeper prunes excess TCP mux carriers without a new request");
        pool.shutdown().await;
    }

    /// A server that relays only to an operator-fixed target answers PX1A with a
    /// statusless Reset — what a pre-PX1A server does too. The client reports
    /// Unsupported for each attempt, and the session keeps relaying TCP streams.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn embedded_udp_association_is_unsupported_after_a_statusless_reset() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_multi().await;
        let (target_addr, target_task) = spawn_multi_echo_target(1).await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let replay_dir = tempfile::tempdir().unwrap();
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        let traffic = TrafficConfig {
            max_concurrent_streams: 4,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_multi(server_config, traffic).await;
        let pool = embedded_test_pool(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            traffic,
            UdpConfig::default(),
            ClientRelayLimits::STANDARD,
        );

        let first = pool.open_udp("192.0.2.1".to_owned(), 53, 4).await;
        assert!(
            matches!(first, Err(UdpOpenError::Unsupported)),
            "{:?}",
            first.err()
        );
        let second = pool.open_udp("192.0.2.1".to_owned(), 53, 4).await;
        assert!(
            matches!(second, Err(UdpOpenError::Unsupported)),
            "{:?}",
            second.err()
        );

        // The statusless Reset cost one stream, not the session.
        let (app, relay_side) = tokio::io::duplex(64 * 1024);
        let (relay_read, relay_write) = tokio::io::split(relay_side);
        let relay = tokio::spawn({
            let pool = pool.clone();
            async move {
                relay_mux_stream(
                    "ignored.invalid".to_owned(),
                    443,
                    relay_read,
                    relay_write,
                    &pool,
                    1,
                )
                .await
            }
        });
        let (mut app_read, mut app_write) = tokio::io::split(app);
        app_write.write_all(b"after-px1a-reset").await.unwrap();
        app_write.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        timeout(Duration::from_secs(10), app_read.read_to_end(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, b"after-px1a-reset");
        timeout(Duration::from_secs(10), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        pool.shutdown().await;
        for task in [server_task, fallback_task, target_task] {
            task.abort();
        }
    }

    /// Regression cover for the mux concurrency-starvation bug.
    ///
    /// `max_concurrent_streams` is meant to bound SUBSTREAMS PER SESSION, but the
    /// client kept only ONE shared mux session, so the value became a GLOBAL cap on
    /// simultaneous proxied connections: once `max_concurrent_streams` keep-alive
    /// connections held every slot, each new local connection blocked FOREVER on the
    /// per-session slot semaphore. That is the reported "with max_concurrent_streams
    /// > 1, a new tab / new site never loads (while an already-open tab still works,
    /// slowly)" symptom; `=1` worked only because it takes the independent
    /// per-connection establishment path instead.
    ///
    /// The fix makes the pool open an ADDITIONAL session when the existing one is
    /// saturated, so a new connection is served on a fresh session instead of being
    /// starved. This test occupies both slots of a `max_concurrent_streams = 2`
    /// session with two held-open connections, then requires a third connection to
    /// still round-trip promptly.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_saturated_session_does_not_starve_new_connection() {
        // Both sessions (the saturated first one and the new second one) relay a
        // camouflage handshake to the fallback, so it must serve more than one.
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_multi().await;
        // Three substreams total (two held + one new) -> three target sockets.
        let (target_addr, target_task) = spawn_multi_echo_target(3).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let mux_traffic = TrafficConfig {
            max_concurrent_streams: 2,
            ..TrafficConfig::default()
        };
        // The server MUST accept more than one authenticated connection: after the
        // fix the client opens a second session for the third local connection.
        let (parallax_addr, server_task) =
            spawn_parallax_server_multi(server_config, mux_traffic).await;
        let (local_addr, client_task) = spawn_mux_local_client_accept_loop(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            2,
        )
        .await;

        // Two connections that each FULLY open a substream (the echo round-trip
        // proves the slot permit was acquired and held) and are then left open,
        // occupying both slots of the single session the buggy pool would share.
        let mut hold_one = connect_socks_target(local_addr, target_addr).await;
        hold_one.write_all(b"hold-one").await.unwrap();
        let mut echoed = [0_u8; 8];
        timeout(Duration::from_secs(8), hold_one.read_exact(&mut echoed))
            .await
            .expect("first holding connection did not open")
            .unwrap();
        assert_eq!(&echoed, b"hold-one");

        let mut hold_two = connect_socks_target(local_addr, target_addr).await;
        hold_two.write_all(b"hold-two").await.unwrap();
        let mut echoed = [0_u8; 8];
        timeout(Duration::from_secs(8), hold_two.read_exact(&mut echoed))
            .await
            .expect("second holding connection did not open")
            .unwrap();
        assert_eq!(&echoed, b"hold-two");

        // Both slots of the first session are now held. A third connection must NOT
        // be starved: on the buggy single-session pool it blocks forever on the slot
        // semaphore; with the fix it is served on a fresh session and round-trips.
        let third = async {
            let mut app = connect_socks_target(local_addr, target_addr).await;
            app.write_all(b"third").await.unwrap();
            let mut got = [0_u8; 5];
            app.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"third");
            app
        };
        let _third_app = timeout(Duration::from_secs(8), third)
            .await
            .expect("third mux connection was starved by the per-session slot cap");

        // Keep the two holding connections alive until here so they genuinely
        // occupied both slots for the whole duration of the third connection.
        drop(hold_one);
        drop(hold_two);

        client_task.abort();
        server_task.abort();
        target_task.abort();
        fallback_task.abort();
    }

    /// Regression cover for the serial-session-build latency bug: a burst of
    /// concurrent connections that needs SEVERAL sessions (here 12 connections
    /// with `max_concurrent_streams = 2` needs >= 6 sessions) must all be served
    /// promptly. The pool now grows sessions CONCURRENTLY; the previous
    /// single-flight build serialized one handshake after another, so a burst like
    /// this stacked many handshakes back-to-back (seconds of latency over a real
    /// RTT — the "new tabs are dead slow / never load" symptom). Every connection
    /// fully opening its substream (echo round-trip) proves the pool opened enough
    /// sessions without starving or serially stalling any of them.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_concurrent_burst_opens_multiple_sessions_promptly() {
        const CONNS: usize = 12;
        const STREAMS: u8 = 2;

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_multi().await;
        let (target_addr, target_task) = spawn_multi_echo_target(CONNS).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let mux_traffic = TrafficConfig {
            max_concurrent_streams: STREAMS,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_multi(server_config, mux_traffic).await;
        let (local_addr, client_task) = spawn_mux_local_client_accept_loop(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            STREAMS as usize,
        )
        .await;

        // Fire all connections at once and require each to round-trip a distinct
        // payload. With STREAMS=2 this needs >= CONNS/2 sessions built to satisfy
        // them concurrently; if builds serialized, the later ones would stall.
        let mut tasks = Vec::with_capacity(CONNS);
        for i in 0..CONNS {
            let payload = format!("burst-stream-{i:02}").into_bytes();
            tasks.push(tokio::spawn(assert_payload_round_trip(
                connect_socks_target(local_addr, target_addr).await,
                payload,
            )));
        }
        for task in tasks {
            timeout(Duration::from_secs(20), task)
                .await
                .expect("a concurrent-burst connection stalled (serial session builds?)")
                .expect("burst round-trip task panicked");
        }

        client_task.abort();
        server_task.abort();
        target_task.abort();
        fallback_task.abort();
    }

    /// Mux-over-QUIC: with `udp.enabled` and `max_concurrent_streams > 1`, several
    /// concurrent SOCKS streams must each round-trip BYTE-EXACT over their OWN QUIC
    /// bidi (native multiplexing). The `QUIC_LEG_BYTES_WRITTEN` instrument confirms
    /// the relay data actually traversed QUIC (it would stay flat if the mux had
    /// fallen back to TCP), and distinct per-stream payloads prove no cross-talk
    /// between substreams (each derives its own per-substream codec).
    #[tokio::test]
    #[ignore = "requires loopback UDP+TCP sockets"]
    async fn mux_over_quic_concurrent_streams_round_trip_without_crosstalk() {
        use crate::transport::leg::QUIC_LEG_BYTES_WRITTEN;
        use std::sync::atomic::Ordering;

        // Serialize against the other QUIC fast-plane e2e tests (shared globals).
        let _serial = quic_e2e_guard().await;
        const STREAMS: usize = 4;

        let enabled_udp = UdpConfig {
            enabled: true,
            ..UdpConfig::default()
        };

        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_multi_echo_target(STREAMS).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        // Observe THIS connection's retained carrier.
        *server::retained_quic_conn_for_test()
            .lock()
            .expect("retained quic test hook poisoned") = None;

        let mux_traffic = TrafficConfig {
            max_concurrent_streams: STREAMS as u8,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) = spawn_parallax_server_with_traffic_and_udp(
            server_config,
            mux_traffic,
            enabled_udp.clone(),
        )
        .await;
        let (local_addr, client_task) = spawn_mux_local_client_with_udp(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            STREAMS,
            enabled_udp,
        )
        .await;

        let before = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);

        // Open all substreams concurrently, each with a DISTINCT payload so a
        // cross-stream leak (wrong codec / wrong target socket) shows up as a
        // mismatch rather than being masked by identical bytes.
        let mut round_trips = Vec::with_capacity(STREAMS);
        for i in 0..STREAMS {
            let app = connect_socks_target(local_addr, target_addr).await;
            let payload = format!("mux-over-quic-stream-{i}").into_bytes();
            round_trips.push(tokio::spawn(assert_payload_round_trip(app, payload)));
        }
        for rt in round_trips {
            rt.await.expect("substream round-trip task");
        }

        let after = QUIC_LEG_BYTES_WRITTEN.load(Ordering::Relaxed);
        assert!(
            after > before,
            "expected mux relay bytes to traverse QUIC bidis (before={before}, after={after})"
        );

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    /// Regression cover for the mux data path: one stream carrying many small,
    /// consecutive payloads must deliver every byte in order in both directions,
    /// and a half-close FIN must never overtake queued DATA. This drives the
    /// batched mux writers/readers and the AEAD record batching end to end, so a
    /// reorder, drop, duplication, or premature FIN shows up as a byte mismatch
    /// or a timeout. The byte pattern is position-encoded so any such defect is
    /// detectable rather than masked by repeated bytes.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_single_stream_small_consecutive_payloads_preserve_order_and_fin() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_echo_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        // Force the mux data path; the reported regression only appears with
        // max_concurrent_streams > 1 (max_concurrent_streams == 1 is non-mux).
        let mux_traffic = TrafficConfig {
            max_concurrent_streams: 4,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_with_traffic(server_config, mux_traffic).await;
        let (local_addr, client_task) =
            spawn_mux_local_client(parallax_addr, &server_keys, &server_identity_keys, 1).await;

        let app = connect_socks_target(local_addr, target_addr).await;
        let (mut app_read, mut app_write) = app.into_split();

        const CHUNKS: usize = 4096;
        const CHUNK_LEN: usize = 13;
        let mut expected = Vec::with_capacity(CHUNKS * CHUNK_LEN);
        for i in 0..CHUNKS {
            for b in 0..CHUNK_LEN {
                expected.push((i.wrapping_mul(31).wrapping_add(b.wrapping_mul(7)) % 251) as u8);
            }
        }
        let total = expected.len();

        let writer_expected = expected.clone();
        let writer = async move {
            for chunk in writer_expected.chunks(CHUNK_LEN) {
                app_write.write_all(chunk).await.unwrap();
            }
            // Half-close the upload: the FIN must land after every queued DATA
            // frame so the echo target still sees and echoes all bytes.
            app_write.shutdown().await.unwrap();
        };
        let reader = async move {
            let mut got = vec![0_u8; total];
            app_read.read_exact(&mut got).await.unwrap();
            // Every echoed byte arrived; the stream must now cleanly reach EOF.
            let mut tail = [0_u8; 1];
            let extra = app_read.read(&mut tail).await.unwrap();
            (got, extra)
        };

        let (_, (got, extra)) = timeout(Duration::from_secs(20), async {
            tokio::join!(writer, reader)
        })
        .await
        .expect("mux small-payload round trip timed out");

        assert_eq!(
            extra, 0,
            "stream must EOF only after all echoed bytes (FIN overtook queued DATA)"
        );
        assert_eq!(
            got, expected,
            "echoed bytes must match byte-for-byte and in order"
        );

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    /// Regression cover for global mux ordering: with several streams active at
    /// once, each stream must receive its own bytes in order with no cross-stream
    /// mixing, even though the batched writer interleaves frames from every
    /// stream into shared sealed records. Each stream uses a distinct payload
    /// pattern so any cross-stream contamination is caught.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_concurrent_streams_keep_per_stream_payload_order() {
        const STREAMS: usize = 4;
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_multi_echo_target(STREAMS).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let mux_traffic = TrafficConfig {
            max_concurrent_streams: STREAMS as u8,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_with_traffic(server_config, mux_traffic).await;
        let (local_addr, client_task) =
            spawn_mux_local_client(parallax_addr, &server_keys, &server_identity_keys, STREAMS)
                .await;

        let mut apps = Vec::with_capacity(STREAMS);
        for _ in 0..STREAMS {
            apps.push(connect_socks_target(local_addr, target_addr).await);
        }
        let mut tasks = Vec::with_capacity(STREAMS);
        for (idx, app) in apps.into_iter().enumerate() {
            let payload: Vec<u8> = (0..8192)
                .map(|b| (idx as u8).wrapping_mul(101).wrapping_add((b % 251) as u8))
                .collect();
            tasks.push(tokio::spawn(assert_payload_round_trip(app, payload)));
        }
        for task in tasks {
            timeout(Duration::from_secs(20), task)
                .await
                .expect("mux concurrent stream round trip timed out")
                .unwrap();
        }

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;
    }

    /// Regression cover for head-of-line blocking on the shared TCP mux carrier.
    ///
    /// All SOCKS connections share ONE carrier with a single reader loop. When
    /// the reader wrote each stream's decrypted download frames inline to its
    /// local socket, a single local app that stopped reading blocked the reader
    /// on `write_all` — freezing the download direction of EVERY other stream on
    /// the carrier until that one app resumed (or the session timed out). This is
    /// the "connections pile up, then everything wedges" failure.
    ///
    /// The fix gives each stream its own bounded download channel + task, so a
    /// stalled app back-pressures only its own channel. This test proves it:
    /// stream A uploads a multi-MiB payload (echoed back as a large download) but
    /// NEVER reads its response, stalling A's download well past its channel
    /// depth. Stream B must still round-trip a small payload promptly. Pre-fix, B
    /// times out (the reader is wedged on A's socket); post-fix, B completes and
    /// only the stalled stream A is sacrificed (reset once its channel fills).
    ///
    /// The property under test is purely "B is not blocked by A". Stream A is
    /// deliberately reset, so its own target write / relay tasks legitimately end
    /// with errors — this test uses an error-tolerant target and does not require a
    /// clean session join (that is covered by the other mux e2e tests). It aborts
    /// the harness tasks once B has proven the carrier is not wedged.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_stalled_stream_does_not_block_other_streams() {
        const STREAMS: usize = 2;
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;

        // Error-tolerant echo target: a reset stream (stalled A) makes its target
        // socket error, which must NOT panic the target task (unlike the strict
        // shared `spawn_multi_echo_target`). Best-effort echo, swallow errors.
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            for _ in 0..STREAMS {
                let (mut stream, _) = match target_listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 64 * 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let mux_traffic = TrafficConfig {
            max_concurrent_streams: STREAMS as u8,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_with_traffic(server_config, mux_traffic).await;
        let (local_addr, client_task) =
            spawn_mux_local_client(parallax_addr, &server_keys, &server_identity_keys, STREAMS)
                .await;

        // Stream A: upload several MiB (echoed back as an equally large download),
        // then NEVER read the response. Its download backs up far past the 32-deep
        // per-stream channel + kernel socket buffer, so a reader that wrote A's
        // socket inline would wedge here — freezing every other stream.
        let mut stalled = connect_socks_target(local_addr, target_addr).await;
        let big = vec![0xA5_u8; 4 * 1024 * 1024];
        stalled.write_all(&big).await.unwrap();
        // Deliberately never read `stalled`'s response; keep the socket open so its
        // download direction stays stalled for the rest of the test.

        // Stream B must still complete quickly on the same carrier. This is the
        // assertion: pre-fix it times out (reader wedged on A); post-fix it passes.
        let healthy = connect_socks_target(local_addr, target_addr).await;
        let small: Vec<u8> = (0..4096).map(|b| (b % 251) as u8).collect();
        timeout(
            Duration::from_secs(10),
            assert_payload_round_trip(healthy, small),
        )
        .await
        .expect("healthy stream wedged behind a stalled peer (head-of-line blocking)");

        // Property proven. Tear down without requiring a clean join of the
        // intentionally-reset stalled stream.
        drop(stalled);
        client_task.abort();
        server_task.abort();
        target_task.abort();
        fallback_task.abort();
    }

    /// Tunables for one loopback mux benchmark run.
    struct MuxBenchParams {
        streams: usize,
        latency_round_trips: usize,
        latency_payload: usize,
        warmup_bytes_per_stream: u64,
        measure_bytes_per_stream: u64,
    }

    struct LatencyStats {
        samples: usize,
        min: Duration,
        median: Duration,
        p99: Duration,
    }

    struct MuxBenchResult {
        streams: usize,
        measure_bytes_per_stream: u64,
        elapsed: Duration,
        latency: Option<LatencyStats>,
    }

    impl MuxBenchResult {
        /// Bytes moved in one direction (echo doubles total work) per second.
        fn per_direction_mib_s(&self) -> f64 {
            let total = (self.measure_bytes_per_stream * self.streams as u64) as f64;
            (total / (1024.0 * 1024.0)) / self.elapsed.as_secs_f64()
        }

        fn report(&self, label: &str) {
            println!("---- mux loopback benchmark: {label} ----");
            println!("  streams                : {}", self.streams);
            if let Some(latency) = &self.latency {
                println!(
                    "  ping-pong RTT (n={})  : min={:?} median={:?} p99={:?}",
                    latency.samples, latency.min, latency.median, latency.p99
                );
            }
            println!(
                "  payload per stream     : {:.1} MiB",
                self.measure_bytes_per_stream as f64 / (1024.0 * 1024.0)
            );
            println!("  full-duplex elapsed    : {:?}", self.elapsed);
            println!(
                "  throughput/direction   : {:.1} MiB/s ({:.2} Gbps)",
                self.per_direction_mib_s(),
                self.per_direction_mib_s() * 8.0 / 1024.0
            );
        }
    }

    /// Sequentially ping-pongs `round_trips` small payloads through one stream
    /// and reports min/median/p99 RTT after a short warmup.
    async fn measure_mux_latency(
        app: &mut TcpStream,
        round_trips: usize,
        payload: usize,
    ) -> LatencyStats {
        let out = vec![0x5A_u8; payload];
        let mut back = vec![0_u8; payload];
        for _ in 0..16 {
            app.write_all(&out).await.unwrap();
            app.read_exact(&mut back).await.unwrap();
        }
        let mut samples = Vec::with_capacity(round_trips);
        for _ in 0..round_trips {
            let start = Instant::now();
            app.write_all(&out).await.unwrap();
            app.read_exact(&mut back).await.unwrap();
            samples.push(start.elapsed());
        }
        samples.sort_unstable();
        LatencyStats {
            samples: samples.len(),
            min: samples[0],
            median: samples[samples.len() / 2],
            p99: samples[(samples.len() * 99 / 100).min(samples.len() - 1)],
        }
    }

    /// Drives `bytes` of full-duplex echo traffic over one already-open stream,
    /// reading and writing concurrently on the same task. Echo guarantees every
    /// byte written returns, so reading exactly `bytes` drains the direction.
    async fn full_duplex_pump(r: &mut OwnedReadHalf, w: &mut OwnedWriteHalf, bytes: u64) {
        let write_fut = async {
            let chunk = vec![0xAB_u8; 64 * 1024];
            let mut remaining = bytes;
            while remaining > 0 {
                let n = remaining.min(chunk.len() as u64) as usize;
                w.write_all(&chunk[..n]).await.unwrap();
                remaining -= n as u64;
            }
            w.flush().await.unwrap();
        };
        let read_fut = async {
            let mut buf = vec![0_u8; 64 * 1024];
            let mut remaining = bytes;
            while remaining > 0 {
                let n = r.read(&mut buf).await.unwrap();
                assert!(n > 0, "unexpected EOF during throughput pump");
                remaining = remaining.saturating_sub(n as u64);
            }
        };
        tokio::join!(write_fut, read_fut);
    }

    async fn run_mux_loopback_benchmark(params: MuxBenchParams) -> MuxBenchResult {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback().await;
        let (target_addr, target_task) = spawn_multi_echo_target(params.streams).await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = replay_cache_dir.path().join("parallax-replay.cache");
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        let mux_traffic = TrafficConfig {
            max_concurrent_streams: params.streams as u8,
            ..TrafficConfig::default()
        };
        let (parallax_addr, server_task) =
            spawn_parallax_server_with_traffic(server_config, mux_traffic).await;
        let (local_addr, client_task) = spawn_mux_local_client(
            parallax_addr,
            &server_keys,
            &server_identity_keys,
            params.streams,
        )
        .await;

        let mut apps = Vec::with_capacity(params.streams);
        for _ in 0..params.streams {
            apps.push(connect_socks_target(local_addr, target_addr).await);
        }

        let latency = if params.latency_round_trips > 0 {
            Some(
                measure_mux_latency(
                    &mut apps[0],
                    params.latency_round_trips,
                    params.latency_payload,
                )
                .await,
            )
        } else {
            None
        };

        let barrier = Arc::new(tokio::sync::Barrier::new(params.streams + 1));
        let mut pump_handles = Vec::with_capacity(params.streams);
        for app in apps {
            let (mut r, mut w) = app.into_split();
            let barrier = Arc::clone(&barrier);
            let warmup = params.warmup_bytes_per_stream;
            let measure = params.measure_bytes_per_stream;
            pump_handles.push(tokio::spawn(async move {
                full_duplex_pump(&mut r, &mut w, warmup).await;
                barrier.wait().await;
                full_duplex_pump(&mut r, &mut w, measure).await;
                let _ = w.shutdown().await;
            }));
        }
        barrier.wait().await;
        let start = Instant::now();
        for handle in pump_handles {
            handle.await.unwrap();
        }
        let elapsed = start.elapsed();

        wait_for_task("client", client_task).await;
        wait_for_task("server", server_task).await;
        wait_for_task("target", target_task).await;
        wait_for_task("fallback", fallback_task).await;

        MuxBenchResult {
            streams: params.streams,
            measure_bytes_per_stream: params.measure_bytes_per_stream,
            elapsed,
            latency,
        }
    }

    /// Loopback latency (ping-pong RTT) and steady-state throughput benchmark
    /// for the mux data path. Ignored by default: it needs loopback sockets and
    /// prints timing evidence rather than asserting fixed numbers. Run with:
    ///   cargo test --lib -- --ignored --nocapture mux_loopback_benchmark
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "loopback latency/throughput benchmark; run with --ignored --nocapture"]
    async fn mux_loopback_benchmark() {
        let single = run_mux_loopback_benchmark(MuxBenchParams {
            streams: 1,
            latency_round_trips: 200,
            latency_payload: 64,
            warmup_bytes_per_stream: 4 * 1024 * 1024,
            measure_bytes_per_stream: 64 * 1024 * 1024,
        })
        .await;
        single.report("single-stream");

        let concurrent = run_mux_loopback_benchmark(MuxBenchParams {
            streams: 8,
            latency_round_trips: 0,
            latency_payload: 0,
            warmup_bytes_per_stream: 1024 * 1024,
            measure_bytes_per_stream: 8 * 1024 * 1024,
        })
        .await;
        concurrent.report("8-stream-concurrent");
    }

    async fn spawn_camouflage_fallback() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            run_camouflage_tls_server(stream).await;
        });
        (addr, task)
    }

    /// Camouflage-origin listener that serves EVERY inbound camouflage handshake
    /// (each authenticated session relays its ClientHello to the fallback once), so
    /// tests that open more than one session are not starved on a single accept.
    /// Aborted by the caller at test end.
    async fn spawn_camouflage_fallback_multi() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    run_camouflage_tls_server(stream).await;
                });
            }
        });
        (addr, task)
    }

    async fn spawn_multi_echo_target(count: usize) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut tasks = Vec::with_capacity(count);
            for _ in 0..count {
                let (mut stream, _) = listener.accept().await.unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0_u8; 64 * 1024];
                    loop {
                        let n = stream.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        stream.write_all(&buf[..n]).await.unwrap();
                    }
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });
        (addr, task)
    }

    async fn spawn_echo_target() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                stream.write_all(&buf[..n]).await.unwrap();
            }
        });
        (addr, task)
    }

    async fn spawn_eof_response_target() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request-before-half-close");
            stream
                .write_all(b"response-after-half-close")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });
        (addr, task)
    }

    /// A target that, after reading a small request, streams a large response in
    /// chunks with small pauses so the transfer is still in flight when a test
    /// kills the QUIC connection mid-relay. Best-effort writes (the relay may be
    /// reset mid-stream), so errors are swallowed rather than asserted.
    async fn spawn_slow_large_response_target(
        total_len: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 5];
            if stream.read_exact(&mut request).await.is_err() {
                return;
            }
            let chunk = vec![0xC7_u8; 64 * 1024];
            let mut written = 0;
            while written < total_len {
                let len = chunk.len().min(total_len - written);
                if stream.write_all(&chunk[..len]).await.is_err() {
                    return;
                }
                written += len;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        (addr, task)
    }

    /// A target that half-closes its WRITE side immediately (so the proxied
    /// server->client direction finishes promptly) and then READS its upload
    /// SLOWLY in small chunks with a pause between reads, accumulating every
    /// byte. The full received body is reported back over the returned oneshot
    /// once the upload reaches a clean EOF. Used by the asymmetric-upload
    /// truncation repro: the slow reads keep the upload tail mid-drain when the
    /// client's own directions finish, so a premature QUIC close would truncate
    /// it. `expected_len` only sizes the receive buffer; the target reads until
    /// EOF and reports whatever it actually received.
    async fn spawn_slow_reader_target(
        expected_len: usize,
    ) -> (
        SocketAddr,
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<Vec<u8>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (received_tx, received_rx) = oneshot::channel::<Vec<u8>>();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (mut read_half, mut write_half) = stream.split();
            // Half-close the response direction up front so the proxied
            // server->client direction reaches EOF quickly.
            write_half.shutdown().await.unwrap();

            let mut received = Vec::with_capacity(expected_len);
            let mut chunk = vec![0_u8; 16 * 1024];
            loop {
                let n = read_half.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
                // Throttle: keep the upload tail in flight while the client's
                // directions finish. ~256 chunks * 25ms across 4 MiB.
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let _ = received_tx.send(received);
        });
        (addr, task, received_rx)
    }

    /// A target that reads the small request, then sends a large deterministic
    /// response (the `(idx % 251)` pattern) as fast as it can and closes. Used by
    /// the asymmetric-download truncation repro, where the LOCAL app reads the
    /// response slowly: a premature server-side connection drop would truncate
    /// the in-flight download.
    async fn spawn_fast_large_response_target(
        total_len: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 5];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"start");
            let response = (0..total_len)
                .map(|idx| (idx % 251) as u8)
                .collect::<Vec<_>>();
            stream.write_all(&response).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        (addr, task)
    }

    fn large_payload_server_config(
        fallback_addr: SocketAddr,
        target_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        replay_cache_path: std::path::PathBuf,
    ) -> ServerConfig {
        ServerConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: "127.0.0.1:0".parse().unwrap(),
            fallback_addr: fallback_addr.to_string(),
            data_target: Some(target_addr.to_string()),
            allowed_targets: vec![],
            nat64_prefixes: vec![],
            private_key: STANDARD.encode(server_keys.private).into(),
            identity_secret_key: STANDARD.encode(&server_identity_keys.secret).into(),
            replay_cache_path,
            replay_cache_capacity: crate::config::DEFAULT_REPLAY_CACHE_CAPACITY,
            authorized_sni: vec![String::from("example.com")],
            strict_tls13: true,
            max_concurrent_per_source_v4: 256,
            max_concurrent_per_source_v6: 256,
            source_ipv6_prefix_len: 64,
            first_record_wait_floor_ms: 8_000,
            first_record_wait_jitter_ms: 7_000,
            fallback_idle_floor_ms: 600_000,
            fallback_idle_jitter_ms: 0,
            tcp_congestion: None,
        }
    }

    async fn spawn_parallax_server(
        server_config: ServerConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_parallax_server_with_traffic(server_config, TrafficConfig::default()).await
    }

    async fn spawn_parallax_server_with_traffic(
        server_config: ServerConfig,
        traffic: TrafficConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_parallax_server_with_traffic_and_udp(server_config, traffic, UdpConfig::default())
            .await
    }

    async fn spawn_parallax_server_with_traffic_and_udp(
        server_config: ServerConfig,
        traffic: TrafficConfig,
        udp: UdpConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        // run() builds the stable carrier at startup; these tests call
        // handle_connection directly, so inject it here when the fast plane is on.
        if udp.enabled {
            if let Ok(carrier) = server::build_quic_carrier_for_test(&server_config, PSK).await {
                server::set_quic_carrier_for_test(Some(carrier));
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            server::handle_connection(stream, &server_config, traffic, &udp, PSK)
                .await
                .unwrap();
        });
        (addr, task)
    }

    /// Like [`spawn_parallax_server_with_traffic_and_udp`] but tolerates a relay
    /// error (used by the mid-relay reset test, where killing the QUIC connection
    /// makes the relay return Err -- the expected clean-reset outcome).
    async fn spawn_parallax_server_with_traffic_and_udp_allow_err(
        server_config: ServerConfig,
        traffic: TrafficConfig,
        udp: UdpConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        if udp.enabled {
            if let Ok(carrier) = server::build_quic_carrier_for_test(&server_config, PSK).await {
                server::set_quic_carrier_for_test(Some(carrier));
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = server::handle_connection(stream, &server_config, traffic, &udp, PSK).await;
        });
        (addr, task)
    }

    async fn spawn_mux_local_client(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        stream_count: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_mux_local_client_with_udp(
            parallax_addr,
            server_keys,
            server_identity_keys,
            stream_count,
            UdpConfig::default(),
        )
        .await
    }

    /// A Parallax server that keeps accepting authenticated connections (each
    /// handled independently), used by the mux-starvation test where the fixed
    /// client opens more than one session. Aborted by the caller at test end.
    async fn spawn_parallax_server_multi(
        server_config: ServerConfig,
        traffic: TrafficConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_parallax_server_multi_with_udp(server_config, traffic, UdpConfig::default()).await
    }

    async fn spawn_parallax_server_multi_with_udp(
        mut server_config: ServerConfig,
        traffic: TrafficConfig,
        udp: UdpConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        if udp.enabled {
            server_config.listen = addr;
            let carrier = server::build_quic_carrier_for_test(&server_config, PSK)
                .await
                .expect("bind the test server's stable QUIC carrier");
            server::set_quic_carrier_for_test(Some(carrier));
        }
        let server_config = Arc::new(server_config);
        let udp = Arc::new(udp);
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let server_config = Arc::clone(&server_config);
                let udp = Arc::clone(&udp);
                tokio::spawn(async move {
                    let _ =
                        server::handle_connection(stream, &server_config, traffic, &udp, PSK).await;
                });
            }
        });
        (addr, task)
    }

    /// A mux client that shares one [`ClientMuxPool`] across an unbounded stream of
    /// accepted local connections (each spawned as its own task), so a test can
    /// hold several connections open at once. `stream_limit` sets
    /// `max_concurrent_streams`. Aborted by the caller at test end.
    async fn spawn_mux_local_client_accept_loop(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        stream_limit: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_config = Arc::new(ClientConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: addr,
            server_addr: parallax_addr.to_string(),
            sni: "example.com".to_owned(),
            server_public_key: STANDARD.encode(server_keys.public),
            server_identity_public_key: STANDARD.encode(&server_identity_keys.public),
            accept_language: None,
        });
        let traffic = TrafficConfig {
            max_concurrent_streams: stream_limit as u8,
            ..TrafficConfig::default()
        };
        let server_addr = ServerAddrResolver::new(&client_config.server_addr)
            .await
            .unwrap();
        let mux_pool = ClientMuxPool::new(
            Arc::clone(&client_config),
            server_addr,
            traffic,
            Arc::new(UdpConfig::default()),
            Arc::new(UdpReachability::new(UDP_BLACKHOLE_TTL)),
            Arc::new(zeroize::Zeroizing::new(PSK.to_vec())),
            server_keys.public,
            Arc::from(server_identity_keys.public.clone().into_boxed_slice()),
        );
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let mux_pool = mux_pool.clone();
                let cid = NEXT_CLIENT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = handle_local_mux_connection_with_cid(stream, mux_pool, cid).await;
                });
            }
        });
        (addr, task)
    }

    async fn spawn_mux_local_client_with_udp(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        stream_count: usize,
        udp: UdpConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_config = Arc::new(ClientConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: addr,
            server_addr: parallax_addr.to_string(),
            sni: "example.com".to_owned(),
            server_public_key: STANDARD.encode(server_keys.public),
            server_identity_public_key: STANDARD.encode(&server_identity_keys.public),
            accept_language: None,
        });
        let traffic = TrafficConfig {
            max_concurrent_streams: stream_count as u8,
            ..TrafficConfig::default()
        };
        let server_addr = ServerAddrResolver::new(&client_config.server_addr)
            .await
            .unwrap();
        let mux_pool = ClientMuxPool::new(
            Arc::clone(&client_config),
            server_addr,
            traffic,
            Arc::new(udp),
            Arc::new(UdpReachability::new(UDP_BLACKHOLE_TTL)),
            Arc::new(zeroize::Zeroizing::new(PSK.to_vec())),
            server_keys.public,
            Arc::from(server_identity_keys.public.clone().into_boxed_slice()),
        );
        let task = tokio::spawn(async move {
            let mut tasks = Vec::with_capacity(stream_count);
            for _ in 0..stream_count {
                let (stream, _) = listener.accept().await.unwrap();
                let mux_pool = mux_pool.clone();
                let cid = NEXT_CLIENT_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
                tasks.push(tokio::spawn(async move {
                    handle_local_mux_connection_with_cid(stream, mux_pool, cid)
                        .await
                        .unwrap();
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });
        (addr, task)
    }

    async fn spawn_local_client(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        spawn_local_client_with_udp(
            parallax_addr,
            server_keys,
            server_identity_keys,
            UdpConfig::default(),
        )
        .await
    }

    async fn spawn_local_client_with_udp(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        udp: UdpConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_config = ClientConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: addr,
            server_addr: parallax_addr.to_string(),
            sni: "example.com".to_owned(),
            server_public_key: STANDARD.encode(server_keys.public),
            server_identity_public_key: STANDARD.encode(&server_identity_keys.public),
            accept_language: None,
        };
        let server_public_key = server_keys.public;
        let server_identity_public_key = server_identity_keys.public.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_local_connection(
                stream,
                &client_config,
                TrafficConfig::default(),
                &udp,
                PSK,
                &server_public_key,
                &server_identity_public_key,
            )
            .await
            .unwrap();
        });
        (addr, task)
    }

    /// Like [`spawn_local_client_with_udp`] but tolerates a relay error (used by
    /// the mid-relay reset test).
    async fn spawn_local_client_with_udp_allow_err(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        udp: UdpConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_config = ClientConfig {
            pq_mode: Default::default(),
            data_aead: Default::default(),
            listen: addr,
            server_addr: parallax_addr.to_string(),
            sni: "example.com".to_owned(),
            server_public_key: STANDARD.encode(server_keys.public),
            server_identity_public_key: STANDARD.encode(&server_identity_keys.public),
            accept_language: None,
        };
        let server_public_key = server_keys.public;
        let server_identity_public_key = server_identity_keys.public.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = handle_local_connection(
                stream,
                &client_config,
                TrafficConfig::default(),
                &udp,
                PSK,
                &server_public_key,
                &server_identity_public_key,
            )
            .await;
        });
        (addr, task)
    }

    async fn connect_socks_target(local_addr: SocketAddr, target_addr: SocketAddr) -> TcpStream {
        let mut app = TcpStream::connect(local_addr).await.unwrap();
        app.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0_u8; 2];
        app.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);

        app.write_all(&[
            5,
            1,
            0,
            1,
            127,
            0,
            0,
            1,
            (target_addr.port() >> 8) as u8,
            (target_addr.port() & 0xff) as u8,
        ])
        .await
        .unwrap();
        let mut socks_reply = [0_u8; 10];
        app.read_exact(&mut socks_reply).await.unwrap();
        assert_eq!(socks_reply[0..2], [5, 0]);
        app
    }

    async fn assert_large_payload_round_trips(app: TcpStream) {
        let (mut app_read, mut app_write) = app.into_split();
        for len in [32 * 1024, 64 * 1024, 256 * 1024, 5 * 1024 * 1024] {
            let payload = (0..len).map(|idx| (idx % 251) as u8).collect::<Vec<_>>();
            let mut response = vec![0_u8; len];
            for (sent, expected) in response
                .chunks_mut(64 * 1024)
                .zip(payload.chunks(64 * 1024))
            {
                let (write_result, read_result) = timeout(Duration::from_secs(20), async {
                    tokio::join!(app_write.write_all(expected), app_read.read_exact(sent))
                })
                .await
                .unwrap_or_else(|_| panic!("payload round trip timed out for {len} bytes"));
                write_result.unwrap();
                read_result.unwrap();
            }
            assert_eq!(response, payload);
        }

        drop(app_read);
        drop(app_write);
    }

    async fn assert_payload_round_trip(mut app: TcpStream, payload: Vec<u8>) {
        app.write_all(&payload).await.unwrap();
        let mut response = vec![0_u8; payload.len()];
        timeout(Duration::from_secs(10), app.read_exact(&mut response))
            .await
            .unwrap_or_else(|_| panic!("mux payload round trip timed out"))
            .unwrap();
        assert_eq!(response, payload);
        app.shutdown().await.unwrap();
    }

    async fn wait_for_task(name: &str, task: tokio::task::JoinHandle<()>) {
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap_or_else(|_| panic!("{name} task timed out"))
            .unwrap();
    }

    /// Like [`wait_for_task`] but with a caller-chosen timeout, for the slow
    /// asymmetric e2e tests whose relay tasks legitimately run for several seconds
    /// (throttled drains) and must not be bounded by the default 5s join window.
    async fn wait_for_task_within(name: &str, task: tokio::task::JoinHandle<()>, within: Duration) {
        timeout(within, task)
            .await
            .unwrap_or_else(|_| panic!("{name} task timed out"))
            .unwrap();
    }

    async fn run_camouflage_tls_server(mut stream: TcpStream) {
        let mut server =
            rustls::ServerConnection::new(rustls_server_config()).expect("rustls server config");
        let mut buf = [0_u8; 4096];

        while server.is_handshaking() {
            flush_rustls_server(&mut server, &mut stream).await;
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let mut cursor = Cursor::new(&buf[..n]);
            server.read_tls(&mut cursor).unwrap();
            server.process_new_packets().unwrap();
        }

        flush_rustls_server(&mut server, &mut stream).await;
        let mut one = [0_u8; 1];
        let _ = timeout(Duration::from_millis(500), stream.read(&mut one)).await;
    }

    /// A camouflage origin that FINs the moment its TLS handshake completes — a
    /// bare FIN, no close_notify (see below) — modelling a real origin that tears a
    /// spliced connection down on its own schedule. Reproduction is deterministic
    /// by TCP ordering, not timing: in-order delivery guarantees the ParallaX
    /// server relays the origin's full handshake flight before it observes the
    /// `Ok(0)` FIN on its fallback read arm, and the server (causally upstream of
    /// the client's PX1Q) sees that FIN before the client can emit PX1Q — the exact
    /// pre-PX1Q ordering that the fix must survive. A bare FIN is used deliberately:
    /// a close_notify *alert* would abort the client's still-running `.complete()`
    /// (`await_http2_peer_settings`), a separate client-side concern out of scope
    /// here; this test pins the SERVER's pre-PX1Q origin-close handling. The client
    /// tolerates a bare origin FIN during `.complete()` (its post-handshake/H2
    /// waits exit via their record-boundary timeouts), so it still finishes its
    /// camouflage and writes PX1Q. Origin-agnostic: nothing here is vendor-specific.
    async fn run_camouflage_tls_server_eager_close(mut stream: TcpStream) {
        let mut server =
            rustls::ServerConnection::new(rustls_server_config()).expect("rustls server config");
        let mut buf = [0_u8; 4096];

        while server.is_handshaking() {
            flush_rustls_server(&mut server, &mut stream).await;
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let mut cursor = Cursor::new(&buf[..n]);
            server.read_tls(&mut cursor).unwrap();
            server.process_new_packets().unwrap();
        }
        flush_rustls_server(&mut server, &mut stream).await;
        // The origin FINs the moment its TLS handshake completes — before the
        // client's PX1Q can traverse the splice. The client's own
        // `Safari27TlsSession::complete()` tolerates a bare origin FIN (its H2
        // settings-ack wait treats a clean close as done), so the client still
        // finishes its camouflage and writes PX1Q; the ParallaX SERVER is the side
        // that must not treat this origin FIN as fatal. A bare FIN (no close_notify
        // alert) is used deliberately: an alert would abort the client's
        // still-running `.complete()` (a separate concern), whereas this test pins
        // the server's pre-PX1Q origin-FIN handling. The server sees `Ok(0)` on its
        // fallback read arm before any PX1Q arrives — the exact race this fixes.
        drop(server);
        let _ = stream.shutdown().await;
    }

    async fn spawn_camouflage_fallback_eager_close() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            run_camouflage_tls_server_eager_close(stream).await;
        });
        (addr, task)
    }

    /// Like `run_camouflage_tls_server_eager_close`, but the origin ends its side
    /// with a real TLS 1.3 `close_notify` alert (AEAD-encrypted, level 1 desc 0)
    /// before the FIN — what a real served origin actually sends. This exercises
    /// the CLIENT-side tolerance: the close_notify can land while the client is
    /// still in `Safari27TlsSession::complete()` (drain_post_handshake /
    /// await_http2_peer_settings), which must treat a warning close_notify as a
    /// clean end-of-stream rather than aborting the handshake, so the client still
    /// finishes its camouflage and writes PX1Q and the relay completes.
    async fn run_camouflage_tls_server_close_notify(mut stream: TcpStream) {
        let mut server =
            rustls::ServerConnection::new(rustls_server_config()).expect("rustls server config");
        let mut buf = [0_u8; 4096];

        while server.is_handshaking() {
            flush_rustls_server(&mut server, &mut stream).await;
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let mut cursor = Cursor::new(&buf[..n]);
            server.read_tls(&mut cursor).unwrap();
            server.process_new_packets().unwrap();
        }
        flush_rustls_server(&mut server, &mut stream).await;
        // Send an encrypted warning close_notify (rustls emits it under the app
        // keys once the handshake is complete), flush it, then FIN. This is the
        // real-origin teardown the client-side fix must tolerate.
        server.send_close_notify();
        flush_rustls_server(&mut server, &mut stream).await;
        drop(server);
        let _ = stream.shutdown().await;
    }

    async fn spawn_camouflage_fallback_close_notify() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            run_camouflage_tls_server_close_notify(stream).await;
        });
        (addr, task)
    }

    async fn spawn_camouflage_fallback_hrr_strict_decrypt(
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let cert_der = CertificateDer::from(STANDARD.decode(CAMOUFLAGE_CERT_DER_B64).unwrap());
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                STANDARD.decode(CAMOUFLAGE_KEY_DER_B64).unwrap(),
            ));
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            // Offer ONLY SECP256R1 so Safari 27's X25519 + X25519MLKEM768 initial
            // key_share forces a genuine TLS 1.3 HelloRetryRequest.
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
            let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec()];

            let mut server = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
            let mut buf = [0_u8; 4096];
            let mut client_flights = 0_usize;
            while server.is_handshaking() {
                flush_rustls_server(&mut server, &mut stream).await;
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0, "origin saw premature EOF during HRR handshake");
                client_flights += 1;
                let mut cursor = Cursor::new(&buf[..n]);
                server.read_tls(&mut cursor).unwrap();
                server.process_new_packets().unwrap();
            }
            assert!(
                client_flights >= 2,
                "SECP256R1-only origin must force a multi-flight HRR handshake"
            );
            flush_rustls_server(&mut server, &mut stream).await;

            // Decrypt EVERY post-handshake byte forwarded to the origin until EOF:
            // if the ParallaX server leaks the client's ParallaX-encrypted PX1Q
            // flight to the origin, rustls fails TLS AEAD decryption here.
            loop {
                match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        let mut pos = 0;
                        while pos < n {
                            let mut cursor = Cursor::new(&buf[pos..n]);
                            let consumed = server.read_tls(&mut cursor).unwrap();
                            assert!(consumed > 0);
                            pos += consumed;
                            server
                                .process_new_packets()
                                .expect("fallback origin received undecryptable post-handshake record (leaked PX1Q)");
                            flush_rustls_server(&mut server, &mut stream).await;
                        }
                    }
                    Ok(Err(err)) => panic!("fallback origin read error: {err}"),
                    Err(_) => break,
                }
            }
        });
        (addr, task)
    }

    async fn flush_rustls_server(server: &mut rustls::ServerConnection, stream: &mut TcpStream) {
        while server.wants_write() {
            let mut out = Vec::new();
            server.write_tls(&mut out).unwrap();
            if out.is_empty() {
                break;
            }
            stream.write_all(&out).await.unwrap();
        }
    }

    fn rustls_server_config() -> Arc<rustls::ServerConfig> {
        let cert_der = CertificateDer::from(STANDARD.decode(CAMOUFLAGE_CERT_DER_B64).unwrap());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            STANDARD.decode(CAMOUFLAGE_KEY_DER_B64).unwrap(),
        ));
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("aws_lc_rs provider supports rustls default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn run_client_udp_probe_uses_one_budget_for_response_and_settings() {
        use crate::protocol::command::UdpOffer;
        use crate::transport::udp::{
            endpoint::bind_server_endpoint,
            h3::{open_h3_control_stream, read_peer_h3_settings},
            probe::{serve_probe_over_bidi, ProbeOutcome},
        };

        let _serial = quic_e2e_guard().await;
        let psk = [0x51; 32];
        let reachability = UdpReachability::new(UDP_BLACKHOLE_TTL);
        let sni = "localhost";
        let budget = Duration::from_secs(1);
        let stage_delay = Duration::from_millis(650);
        let udp_server = bind_server_endpoint("127.0.0.1:0".parse().unwrap(), sni)
            .await
            .unwrap();
        let offer = UdpOffer {
            offer_id: [0x35; 16],
            udp_port: udp_server.local_addr().unwrap().port(),
            port_hop_seed: 0,
            cc: 0,
            fec_profile: 0,
            ignore_client_bandwidth: false,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_accepted_tcp, _) = listener.accept().await.unwrap();

        let serve = async {
            let conn = udp_server.accept().await.unwrap();
            read_peer_h3_settings(&conn).await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            sleep(stage_delay).await;
            serve_probe_over_bidi(&conn, &mut send, &mut recv, &psk, &offer.offer_id)
                .await
                .unwrap();
            // The client opens its encoder only after authenticating the response.
            // Keeping each delay shorter than the budget used to let this probe
            // verify even though their sum already exceeded the whole budget.
            let _encoder = conn.accept_uni().await.unwrap();
            sleep(stage_delay).await;
            let _control = open_h3_control_stream(&conn).await.unwrap();
        };
        let (_, probe) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                serve,
                run_client_udp_probe(&tcp, &offer, &reachability, &psk, &[0x55; 32], sni, budget),
            )
        })
        .await
        .expect("client completed the authenticated probe's setup stages");

        assert_eq!(probe.outcome, ProbeOutcome::Unreachable);
        assert!(probe.retained.is_none());
    }

    #[test]
    fn client_quic_ticket_is_taken_once_and_expiry_leaves_the_slot_empty() {
        let reachability = UdpReachability::new(UDP_BLACKHOLE_TTL);
        let ticket = crate::tls::quic::ClientTicket {
            ticket: vec![0x42],
            psk: Zeroizing::new(vec![0x51; 32]),
            suite: 0x1301,
            alpn: b"h3".to_vec(),
            peer_transport_params: Vec::new(),
            age_add: 0,
            lifetime_secs: 1,
            received_at_ms: 10_000,
        };
        reachability.store_quic_ticket(ticket.clone());
        assert!(reachability.take_quic_ticket(10_999).is_some());
        assert!(reachability.take_quic_ticket(10_999).is_none());

        reachability.store_quic_ticket(ticket.clone());
        assert!(reachability.take_quic_ticket(11_000).is_none());
        assert!(reachability.take_quic_ticket(10_999).is_none());

        reachability.store_quic_ticket(ticket);
        assert!(reachability.take_quic_ticket(9_999).is_none());
    }

    /// A verified cold probe supplies a ticket to its own runtime. An independent
    /// runtime starts cold even on the same endpoint, then the original runtime
    /// can still resume and send its probe in 0-RTT.
    #[tokio::test]
    async fn run_client_udp_probe_resumes_with_0rtt_on_the_second_session() {
        use crate::crypto::replay::ReplayCache;
        use crate::protocol::command::UdpOffer;
        use crate::tls::quic::derive_stek;
        use crate::transport::udp::endpoint::bind_server_endpoint_0rtt;
        use crate::transport::udp::h3::{open_h3_control_stream, open_h3_encoder_stream};
        use crate::transport::udp::probe::{serve_probe_over_bidi, ProbeOutcome};
        use crate::transport::udp::quic::endpoint::Endpoint;
        use crate::transport::udp::zero_rtt::ReplayCacheGuard;

        let _serial = quic_e2e_guard().await;
        let reachability = UdpReachability::new(UDP_BLACKHOLE_TTL);
        let other_reachability = UdpReachability::new(UDP_BLACKHOLE_TTL);

        const PSK: &[u8] = b"run-client-udp-probe-0rtt-test-ps";
        // The ephemeral test server sets no marker key, so it ignores the client's
        // marker (cold-start terminates everyone); any server_public works here.
        const SERVER_PUBLIC: [u8; 32] = [0x55; 32];
        let sni = "localhost";
        let timeout = Duration::from_secs(5);

        // Real 0-RTT server endpoint (production builder).
        let guard = Arc::new(ReplayCacheGuard::new(
            ReplayCache::new(64).with_window_secs(604_800),
        ));
        let server = bind_server_endpoint_0rtt(
            "127.0.0.1:0".parse().unwrap(),
            sni,
            derive_stek(&[0x71; 32]),
            guard,
        )
        .await
        .unwrap();
        let udp_port = server.local_addr().unwrap().port();
        let offer = UdpOffer {
            offer_id: [0x42; 16],
            udp_port,
            port_hop_seed: 0,
            cc: 0,
            fec_profile: 0,
            ignore_client_bandwidth: false,
        };

        // A throwaway loopback TCP connection so `run_client_udp_probe` can read the
        // server IP (127.0.0.1) off `peer_addr()`; it reuses `offer.udp_port`. The
        // listener accepts in a loop so all the sessions' connects succeed.
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let _tcp_accept = tokio::spawn(async move { while tcp_listener.accept().await.is_ok() {} });

        // Server mirror of `accept_probed_quic_from_peer`: accept, open the control
        // stream (Safari-27 SETTINGS the client verifies), serve one bidi probe, open
        // the encoder. Returns whether it accepted 0-RTT plus the held streams (kept
        // alive by `join!` until the client finishes reading).
        async fn serve_one(server: &Endpoint, psk: &[u8], offer_id: &[u8]) -> (bool, impl Send) {
            let conn = server.accept().await.expect("server accepts");
            let control = open_h3_control_stream(&conn).await.expect("server control");
            let (mut send, mut recv) = conn.accept_bi().await.expect("server accept_bi");
            serve_probe_over_bidi(&conn, &mut send, &mut recv, psk, offer_id)
                .await
                .expect("server serve_probe_over_bidi");
            let encoder = open_h3_encoder_stream(&conn).await.ok();
            let accepted = conn.accepted_early_data();
            (accepted, (conn, send, recv, control, encoder))
        }

        // Session 1: cold (empty cache) -> Verified, deposits a ticket.
        let tcp1 = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let ((accepted1, held1), probe1) = tokio::join!(
            serve_one(&server, PSK, &offer.offer_id),
            run_client_udp_probe(
                &tcp1,
                &offer,
                &reachability,
                PSK,
                &SERVER_PUBLIC,
                sni,
                timeout
            ),
        );
        assert!(
            matches!(probe1.outcome, ProbeOutcome::Verified { .. }),
            "cold probe must Verify, got {:?}",
            probe1.outcome
        );
        assert!(
            !accepted1,
            "cold session offers no ticket, so the server must NOT accept 0-RTT"
        );
        // Close both ends of session 1 before session 2 (fresh connections).
        drop(held1);
        drop(probe1);

        let other_tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let ((other_accepted, other_held), other_probe) = tokio::join!(
            serve_one(&server, PSK, &offer.offer_id),
            run_client_udp_probe(
                &other_tcp,
                &offer,
                &other_reachability,
                PSK,
                &SERVER_PUBLIC,
                sni,
                timeout,
            ),
        );
        assert!(matches!(other_probe.outcome, ProbeOutcome::Verified { .. }));
        assert!(!other_accepted, "an independent runtime must start cold");
        drop(other_held);
        drop(other_probe);

        // The original runtime's cache drives a 0-RTT resumption.
        let tcp2 = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        let ((accepted2, held2), probe2) = tokio::join!(
            serve_one(&server, PSK, &offer.offer_id),
            run_client_udp_probe(
                &tcp2,
                &offer,
                &reachability,
                PSK,
                &SERVER_PUBLIC,
                sni,
                timeout,
            ),
        );
        assert!(
            matches!(probe2.outcome, ProbeOutcome::Verified { .. }),
            "resumed probe must Verify, got {:?}",
            probe2.outcome
        );
        assert!(
            accepted2,
            "second session must resume via the cached ticket and the server ACCEPTS 0-RTT"
        );
        drop(held2);
        drop(probe2);
    }

    /// Read-ahead pipelining regression: the bulk `client_upload_loop` overlaps the
    /// next local read with the in-flight server write, ping-ponging two read
    /// buffers and two seal scratches. This proves the pipeline relays every byte
    /// exactly once, in order, with NO loss, reordering, or duplication across the
    /// buffer swaps — including bursts large enough to trigger the parallel-AEAD
    /// path — and that a clean local EOF is propagated as a FIN to the server side.
    #[tokio::test]
    async fn upload_pipeline_relays_bytes_byte_exact_across_buffer_swaps() {
        use rand::{rngs::StdRng, RngCore, SeedableRng};

        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{DataRecordCodec, CLIENT_TO_SERVER_AAD};
        use crate::traffic::PaddingProfile;

        // Matched seal (loop) / open (verifier) codec pair: same key + nonce base,
        // client->server direction, zero padding so the opened plaintext is exactly
        // the source bytes.
        fn codec() -> DataRecordCodec {
            let key = [0x33_u8; KEY_LEN];
            let nonce = [0x44_u8; NONCE_LEN];
            let padding = PaddingProfile::new(0, 0).unwrap();
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD)
        }

        // Source bytes: several MiB of deterministic pseudo-random data so multiple
        // 256 KiB relay reads (and hence multiple buffer swaps + parallel seals)
        // occur.
        let mut rng = StdRng::seed_from_u64(0xC0FFEE);
        let mut payload = vec![0_u8; 6 * 1024 * 1024 + 1234];
        rng.fill_bytes(&mut payload);

        // local app -> client upload loop: a real TCP pair, so `drain_ready_tcp_read`
        // and the `OwnedReadHalf` read path are exercised exactly as in production.
        let local_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_listener.local_addr().unwrap();
        let payload_for_feeder = payload.clone();
        let feeder = tokio::spawn(async move {
            let mut app = tokio::net::TcpStream::connect(local_addr).await.unwrap();
            app.write_all(&payload_for_feeder).await.unwrap();
            // Drop closes the write half -> the upload loop reads EOF and FINs.
        });
        let (local_for_loop, _) = local_listener.accept().await.unwrap();
        let (local_read, _local_write_unused) = local_for_loop.into_split();

        // client upload loop -> server side: a second TCP pair carrying the sealed
        // records, captured by the server end which opens them in order.
        let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_listener.local_addr().unwrap();
        let collector = tokio::spawn(async move {
            let (server_side, _) = server_listener.accept().await.unwrap();
            let (server_read, _server_write_unused) = server_side.into_split();
            let mut reader = TcpLegReader::buffered(server_read);
            let mut open = codec();
            let mut record = Vec::new();
            let mut plaintext = Vec::new();
            let mut saw_eof = false;
            loop {
                match reader.read_record_into(&mut record).await {
                    Ok(()) => match open
                        .open_in_place_payload_range_or_eof(&mut record)
                        .unwrap()
                    {
                        crate::protocol::data::OpenedRecord::Data(range) => {
                            plaintext.extend_from_slice(&record[range]);
                        }
                        crate::protocol::data::OpenedRecord::Eof => {
                            saw_eof = true;
                            break;
                        }
                    },
                    Err(err) if reader.is_clean_close(&err) => break,
                    Err(err) => panic!("unexpected reader error: {err}"),
                }
            }
            assert!(
                saw_eof,
                "TCP upload leg must end with an authenticated EOF record"
            );
            plaintext
        });
        let server_for_loop = tokio::net::TcpStream::connect(server_addr).await.unwrap();
        let (_server_read_unused, server_write) = server_for_loop.into_split();

        let local_buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
        let activity: ClientRelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let upload = client_upload_loop(
            local_read,
            TcpLegWriter(server_write),
            codec(),
            local_buf,
            CoverTrafficProfile::from_config(TrafficConfig::default()),
            activity,
            7,
            ClientRelayLimits::STANDARD,
        );

        let (loop_res, feeder_res, collected) = timeout(Duration::from_secs(30), async {
            tokio::join!(upload, feeder, collector)
        })
        .await
        .expect("pipeline relay must complete promptly");
        loop_res.expect("upload loop returns Ok on clean EOF");
        feeder_res.expect("feeder task");
        let collected = collected.expect("collector task");

        assert_eq!(
            collected.len(),
            payload.len(),
            "pipeline must relay exactly the source byte count (no loss/duplication)"
        );
        assert!(
            collected == payload,
            "pipeline must relay every byte in order, byte-exact across buffer swaps"
        );
    }

    #[tokio::test]
    async fn relay_mux_stream_retries_once_on_dead_pooled_tcp_session_preserving_initial_payload() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        struct DroppingReader {
            payload: Option<Vec<u8>>,
            drop_on_read: Option<mpsc::Receiver<ClientStreamControl>>,
        }
        impl AsyncRead for DroppingReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                // Simulate the pooled carrier's reader dying while initial_payload is read.
                drop(self.drop_on_read.take());
                if let Some(data) = self.payload.take() {
                    buf.put_slice(&data);
                }
                Poll::Ready(Ok(()))
            }
        }
        impl LocalReader for DroppingReader {}

        let pool = mux_admission_test_pool();
        let (dead_handle, mut dead_frames, dead_controls) = dummy_mux_handle();
        let (live_handle, mut live_frames, mut live_controls) = dummy_mux_handle();
        {
            let mut state = pool.inner.lock().await;
            state.sessions.push(dead_handle);
            state.sessions.push(live_handle);
        }

        let (mut app_read, local_write) = duplex(1024);
        let reader = DroppingReader {
            payload: Some(b"first-flight-bytes".to_vec()),
            drop_on_read: Some(dead_controls),
        };
        let relay = tokio::spawn({
            let pool = pool.clone();
            async move {
                relay_mux_stream("target.invalid".into(), 443, reader, local_write, &pool, 1).await
            }
        });

        let Some(ClientStreamControl::Register(mut reg)) =
            timeout(Duration::from_secs(2), live_controls.recv())
                .await
                .expect("retry must register on the live pooled session")
        else {
            panic!("expected Register on the live session");
        };
        let open = timeout(Duration::from_secs(2), live_frames.recv_next())
            .await
            .expect("retry must send Open on the live session")
            .unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);
        let decoded = ConnectRequest::decode(&open.payload).unwrap();
        assert_eq!(decoded.host, "target.invalid");
        assert_eq!(decoded.port, 443);
        assert_eq!(decoded.initial_payload, b"first-flight-bytes");
        assert!(
            dead_frames.try_recv_next().is_none(),
            "dead pooled carrier must receive zero frames"
        );

        // Complete the stream cleanly over the live session; local_write was never aborted.
        reg.local_write.writer().write_all(b"pong").await.unwrap();
        reg.local_write.writer().shutdown().await.unwrap();
        reg.local_write.0.take();
        assert!(reg.outcome_tx.send(DownloadOutcome::Fin).is_ok());

        let mut echoed = Vec::new();
        app_read.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"pong");
        let fin = timeout(Duration::from_secs(2), live_frames.recv_next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fin.kind, MuxFrameKind::Fin);
        timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .expect("pre-Open retry must succeed cleanly");
    }

    #[tokio::test]
    async fn relay_mux_stream_does_not_replay_open_when_carrier_dies_after_open() {
        let pool = mux_admission_test_pool();
        let (first_handle, mut first_frames, mut first_controls) = dummy_mux_handle();
        let (backup_handle, mut backup_frames, mut backup_controls) = dummy_mux_handle();
        {
            let mut state = pool.inner.lock().await;
            state.sessions.push(first_handle);
            state.sessions.push(backup_handle);
        }

        let (mut app, local) = duplex(1024);
        app.write_all(b"non-idempotent-write").await.unwrap();
        let (read, write) = tokio::io::split(local);
        let relay = tokio::spawn({
            let pool = pool.clone();
            async move { relay_mux_stream("target.invalid".into(), 443, read, write, &pool, 2).await }
        });

        let Some(ClientStreamControl::Register(reg)) =
            timeout(Duration::from_secs(2), first_controls.recv())
                .await
                .unwrap()
        else {
            panic!("expected Register on first session");
        };
        let open = timeout(Duration::from_secs(2), first_frames.recv_next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);

        // Carrier dies AFTER Open was queued: must error and NEVER replay onto backup.
        drop(reg);
        drop(first_controls);
        drop(first_frames);

        let result = timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay must end promptly after carrier death")
            .unwrap();
        assert!(
            result.is_err(),
            "post-Open carrier death must return an error"
        );
        assert!(
            backup_controls.try_recv().is_err() && backup_frames.try_recv_next().is_none(),
            "post-Open carrier death must never replay Open onto another session"
        );
    }

    #[tokio::test]
    async fn relay_mux_stream_pre_open_retry_is_capped_at_one_and_respects_shutdown() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        struct TriggerReader(Option<Box<dyn FnOnce() + Send>>);
        impl AsyncRead for TriggerReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if let Some(f) = self.0.take() {
                    f();
                }
                buf.put_slice(b"hi");
                Poll::Ready(Ok(()))
            }
        }
        impl LocalReader for TriggerReader {}

        // Case A: shutdown before Open must NOT retry onto the backup session.
        let pool = mux_admission_test_pool();
        let (first_handle, first_frames, first_controls) = dummy_mux_handle();
        let (backup_handle, mut backup_frames, mut backup_controls) = dummy_mux_handle();
        if let MuxCarrier::Tcp { uplink, .. } = &first_handle.carrier {
            for i in 0..uplink.control.max_capacity() {
                uplink
                    .control
                    .try_send(ClientUplinkControl::PurgeAndReset(100 + i as u32))
                    .unwrap();
            }
        }
        {
            let mut state = pool.inner.lock().await;
            state.sessions.push(first_handle);
            state.sessions.push(backup_handle);
        }
        let (parked_tx, parked_rx) = oneshot::channel::<()>();
        let shutdown_pool = pool.clone();
        tokio::spawn(async move {
            let _ = parked_rx.await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            shutdown_pool.signals.epoch.send_replace(MUX_POOL_SHUT_DOWN);
            drop(first_frames);
            drop(first_controls);
        });
        let reader = TriggerReader(Some(Box::new(move || {
            let _ = parked_tx.send(());
        })));
        let (_app, local_write) = duplex(64);
        let result = timeout(
            Duration::from_secs(2),
            relay_mux_stream("target.invalid".into(), 443, reader, local_write, &pool, 3),
        )
        .await
        .expect("shutdown during pre-Open wait must fail promptly");
        assert!(result.is_err());
        assert!(
            backup_controls.try_recv().is_err() && backup_frames.try_recv_next().is_none(),
            "shutdown must prevent pre-Open retry"
        );

        // Case B: two dead sessions in a row -> retry caps at 1 and surfaces BrokenPipe
        // without touching a 3rd live session.
        let pool = mux_admission_test_pool();
        let (dead1, _f1, c1) = dummy_mux_handle();
        let (dead2, f2, c2) = dummy_mux_handle();
        let (third, mut f3, mut c3) = dummy_mux_handle();
        // Make dead2 fail at reserve() after dead1 fails, while still starting reusable.
        // We simulate dead1 failing during initial_payload and dead2 failing when its
        // full control channel is dropped by a helper task.
        let (dead2_drop_tx, dead2_drop_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = dead2_drop_rx.await;
            drop(f2);
            drop(c2);
        });
        // Fill dead2's control channel so reserve() awaits until dead2_drop_tx fires.
        if let MuxCarrier::Tcp { uplink, .. } = &dead2.carrier {
            for i in 0..uplink.control.max_capacity() {
                uplink
                    .control
                    .try_send(ClientUplinkControl::PurgeAndReset(100 + i as u32))
                    .unwrap();
            }
        }
        {
            let mut state = pool.inner.lock().await;
            state.sessions.push(dead1);
            state.sessions.push(dead2);
            state.sessions.push(third);
        }
        let reader = TriggerReader(Some(Box::new(move || {
            drop(c1);
            let _ = dead2_drop_tx.send(());
        })));
        let (_app, local_write) = duplex(64);
        let result = timeout(
            Duration::from_secs(2),
            relay_mux_stream("target.invalid".into(), 443, reader, local_write, &pool, 4),
        )
        .await
        .expect("capped retry must terminate promptly");
        assert!(result.is_err(), "second pre-Open failure must surface Err");
        assert!(
            c3.try_recv().is_err() && f3.try_recv_next().is_none(),
            "retry cap of 1 must never attempt a 3rd session"
        );
    }

    #[tokio::test]
    async fn open_udp_retries_once_when_pooled_session_dies_before_open() {
        let pool = mux_admission_test_pool();
        let (dying_handle, dying_frames, dying_controls) = dummy_mux_handle();
        let (live_handle, mut live_frames, mut live_controls) = dummy_mux_handle();
        // Fill dying_handle's control channel so open_udp blocks in control.reserve()
        // until the carrier drops, triggering the pre-Open retry onto live_handle.
        if let MuxCarrier::Tcp { uplink, .. } = &dying_handle.carrier {
            for i in 0..uplink.control.max_capacity() {
                uplink
                    .control
                    .try_send(ClientUplinkControl::PurgeAndReset(100 + i as u32))
                    .unwrap();
            }
        }
        {
            let mut state = pool.inner.lock().await;
            state.sessions.push(dying_handle);
            state.sessions.push(live_handle);
        }

        let open_task = tokio::spawn({
            let pool = pool.clone();
            async move { pool.open_udp("198.51.100.1".into(), 53, 8).await }
        });
        tokio::task::yield_now().await;
        drop(dying_frames);
        drop(dying_controls);

        let Some(ClientStreamControl::RegisterDatagrams(reg)) =
            timeout(Duration::from_secs(2), live_controls.recv())
                .await
                .expect("open_udp must retry on the live TCP carrier")
        else {
            panic!("expected RegisterDatagrams on live session");
        };
        let open = timeout(Duration::from_secs(2), live_frames.recv_next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);
        assert_eq!(open.stream_id, reg.stream_id);
        assert!(UdpAssociateRequest::has_magic(&open.payload));
        reg.events
            .send(DownloadEvent(
                UdpAssociateStatus::Accepted.encode().to_vec(),
            ))
            .await
            .unwrap();

        let assoc = timeout(Duration::from_secs(2), open_task)
            .await
            .unwrap()
            .unwrap()
            .expect("open_udp must succeed after pre-Open retry");
        assoc.close().await;
        let fin = live_frames.recv_next().await.unwrap();
        assert_eq!(fin.kind, MuxFrameKind::Fin);
        assert!(
            live_frames.try_recv_next().is_none(),
            "PX1A OPEN must have been sent strictly once"
        );
    }

    #[tokio::test]
    async fn post_download_fin_server_reset_aborts_half_closed_upload_without_truncating_download()
    {
        let pool = mux_admission_test_pool();
        let (uplink, mut scheduler) = client_mux_uplink(16, 8);
        let (register_tx, register_rx) = mpsc::channel::<ClientStreamControl>(8);
        let (mut server_wire_tx, server_wire_rx) = duplex(16 * 1024);
        let health = Arc::new(MuxCarrierHealth::new());
        let reader_task = tokio::spawn(client_mux_reader_loop(
            SessionLegReader::new(server_wire_rx, None),
            padded_codec(0x41),
            register_rx,
            10,
            Duration::from_secs(30),
            Arc::clone(&health),
            MUX_CARRIER_WATCHDOG,
            ClientRelayLimits::STANDARD,
        ));
        let handle = ClientMuxHandle {
            next_stream_id: Arc::new(AtomicU32::new(1)),
            stream_slots: Arc::new(Semaphore::new(4)),
            chunk_size: max_plaintext_len(0),
            carrier: MuxCarrier::Tcp {
                uplink,
                register_tx,
                payload_pool: MuxPayloadPool::with_capacity(1024),
            },
            health,
            epoch: 0,
            quic_deferred: false,
        };
        pool.inner.lock().await.sessions.push(handle);

        let (mut app, local) = duplex(4096);
        let (local_read, local_write) = tokio::io::split(local);
        let relay = tokio::spawn({
            let pool = pool.clone();
            async move {
                relay_mux_stream(
                    "target.invalid".into(),
                    80,
                    local_read,
                    local_write,
                    &pool,
                    10,
                )
                .await
            }
        });
        let open = timeout(Duration::from_secs(2), scheduler.recv_next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);
        let stream_id = open.stream_id;

        // Server sends a complete error response + Fin, then immediately Resets
        // the stream because the target closed its read side while upload stays open.
        let mut seal = padded_codec(0x41);
        let mut rng = StdRng::seed_from_u64(0x413);
        let mut plain = Vec::new();
        MuxFrame::encode_borrowed_into(
            stream_id,
            MuxFrameKind::Data,
            b"HTTP/1.1 413 Payload Too Large",
            &mut plain,
        )
        .unwrap();
        MuxFrame::encode_borrowed_into(stream_id, MuxFrameKind::Fin, b"", &mut plain).unwrap();
        let rec1 = seal.seal(&plain, &mut rng).unwrap();
        server_wire_tx.write_all(&rec1).await.unwrap();

        let reset_plain = MuxFrame::encode_borrowed(stream_id, MuxFrameKind::Reset, b"").unwrap();
        let rec2 = seal.seal(&reset_plain, &mut rng).unwrap();
        server_wire_tx.write_all(&rec2).await.unwrap();

        // App MUST still receive the complete response + clean download EOF!
        let mut resp = Vec::new();
        timeout(Duration::from_secs(2), app.read_to_end(&mut resp))
            .await
            .expect("download half must flush and shut down cleanly")
            .unwrap();
        assert_eq!(resp, b"HTTP/1.1 413 Payload Too Large");

        // And relay_mux_stream MUST exit promptly with ConnectionReset even though
        // `app` never closed its write half!
        let relay_res = timeout(Duration::from_secs(2), relay)
            .await
            .expect("post-Fin Reset must wake the parked half-closed upload")
            .unwrap();
        assert!(matches!(
            relay_res,
            Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::ConnectionReset
        ));
        drop(app);
        drop(server_wire_tx);
        let _ = reader_task.await;
    }

    #[tokio::test]
    async fn post_download_fin_carrier_close_wakes_parked_half_closed_upload() {
        let pool = mux_admission_test_pool();
        let (uplink, mut scheduler) = client_mux_uplink(16, 8);
        let (register_tx, register_rx) = mpsc::channel::<ClientStreamControl>(8);
        let (mut server_wire_tx, server_wire_rx) = duplex(16 * 1024);
        let health = Arc::new(MuxCarrierHealth::new());
        let reader_task = tokio::spawn(client_mux_reader_loop(
            SessionLegReader::new(server_wire_rx, None),
            padded_codec(0x42),
            register_rx,
            11,
            Duration::from_secs(30),
            Arc::clone(&health),
            MUX_CARRIER_WATCHDOG,
            ClientRelayLimits::STANDARD,
        ));
        let handle = ClientMuxHandle {
            next_stream_id: Arc::new(AtomicU32::new(1)),
            stream_slots: Arc::new(Semaphore::new(4)),
            chunk_size: max_plaintext_len(0),
            carrier: MuxCarrier::Tcp {
                uplink,
                register_tx,
                payload_pool: MuxPayloadPool::with_capacity(1024),
            },
            health,
            epoch: 0,
            quic_deferred: false,
        };
        pool.inner.lock().await.sessions.push(handle);

        let (mut app, local) = duplex(4096);
        let (local_read, local_write) = tokio::io::split(local);
        let relay = tokio::spawn({
            let pool = pool.clone();
            async move {
                relay_mux_stream(
                    "target.invalid".into(),
                    80,
                    local_read,
                    local_write,
                    &pool,
                    11,
                )
                .await
            }
        });
        let open = timeout(Duration::from_secs(2), scheduler.recv_next())
            .await
            .unwrap()
            .unwrap();

        let mut seal = padded_codec(0x42);
        let mut rng = StdRng::seed_from_u64(0x42);
        let mut plain = Vec::new();
        MuxFrame::encode_borrowed_into(open.stream_id, MuxFrameKind::Data, b"done", &mut plain)
            .unwrap();
        MuxFrame::encode_borrowed_into(open.stream_id, MuxFrameKind::Fin, b"", &mut plain).unwrap();
        let rec = seal.seal(&plain, &mut rng).unwrap();
        server_wire_tx.write_all(&rec).await.unwrap();
        // Carrier closes cleanly while local app keeps its upload half parked open.
        drop(server_wire_tx);

        let mut resp = Vec::new();
        timeout(Duration::from_secs(2), app.read_to_end(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp, b"done");

        let relay_res = timeout(Duration::from_secs(2), relay)
            .await
            .expect("carrier EOF must wake a half-closed upload instead of hanging forever")
            .unwrap();
        assert!(matches!(
            relay_res,
            Err(ClientRuntimeError::Io(err)) if err.kind() == io::ErrorKind::ConnectionReset
        ));
        drop(app);
        assert!(reader_task.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn post_download_fin_completed_upload_wins_over_simultaneous_carrier_close() {
        let pool = mux_admission_test_pool();
        let (handle, mut frames, mut controls) = dummy_mux_handle();
        pool.inner.lock().await.sessions.push(handle);

        let (mut app, local) = duplex(1024);
        app.write_all(b"req").await.unwrap();
        app.shutdown().await.unwrap();
        let (read, write) = tokio::io::split(local);
        let relay = tokio::spawn({
            let pool = pool.clone();
            async move { relay_mux_stream("target.invalid".into(), 80, read, write, &pool, 12).await }
        });

        let Some(ClientStreamControl::Register(mut reg)) =
            timeout(Duration::from_secs(2), controls.recv())
                .await
                .unwrap()
        else {
            panic!("expected Register");
        };
        let open = frames.recv_next().await.unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);
        // Upload reaches EOF and sends Fin right as download completes with Fin
        // and carrier closes simultaneously.
        let fin = frames.recv_next().await.unwrap();
        assert_eq!(fin.kind, MuxFrameKind::Fin);
        reg.local_write.0.take();
        assert!(reg.outcome_tx.send(DownloadOutcome::Fin).is_ok());
        if let Some(tx) = reg.upload_abort_tx.take() {
            let _ = tx.send(());
        }
        drop(frames);

        timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap()
            .expect("completed upload + download Fin must return Ok even if carrier closes concurrently");
    }

    #[tokio::test]
    async fn relay_mux_stream_cancellation_during_teardown_still_sends_reset_and_deregister() {
        use std::{
            future::{poll_fn, Future as _},
            task::Poll,
        };

        // Part A: result is Err while uplink.control is full -> relay returns Err
        // immediately (non-blocking teardown via MuxStreamTeardown::drop) while
        // keeping `stream_permit` held until PurgeAndReset enqueues.
        let pool = mux_admission_test_pool();
        let (handle, mut frames, mut controls) = dummy_mux_handle();
        let streams_sem = Arc::clone(&handle.stream_slots);
        let initial_permits = streams_sem.available_permits();
        let uplink_clone = match &handle.carrier {
            MuxCarrier::Tcp { uplink, .. } => uplink.clone(),
            _ => unreachable!(),
        };
        pool.inner.lock().await.sessions.push(handle);

        let (_app, local) = duplex(128);
        let (read, write) = tokio::io::split(local);
        let mut relay = Box::pin(relay_mux_stream(
            "target.invalid".into(),
            80,
            read,
            write,
            &pool,
            13,
        ));
        // Poll until Register + Open are committed.
        let reg = loop {
            poll_fn(|cx| {
                assert!(relay.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if let Ok(ClientStreamControl::Register(reg)) = controls.try_recv() {
                break reg;
            }
            tokio::task::yield_now().await;
        };
        let open = frames.try_recv_next().unwrap();
        assert_eq!(open.kind, MuxFrameKind::Open);
        let stream_id = open.stream_id;

        // Saturate uplink.control so PurgeAndReset cannot enqueue immediately, then fail download.
        let cap = uplink_clone.control.max_capacity();
        for i in 0..cap {
            uplink_clone
                .control
                .try_send(ClientUplinkControl::PurgeAndReset(900 + i as u32))
                .unwrap();
        }
        assert!(reg.outcome_tx.send(DownloadOutcome::Reset).is_ok());
        // Poll relay: it must return Err promptly without blocking behind the full
        // uplink.control, delegating PurgeAndReset + Deregister to MuxStreamTeardown::drop.
        let err = timeout(Duration::from_secs(2), relay)
            .await
            .expect("error teardown must not block on a full uplink control channel");
        assert!(err.is_err());
        tokio::task::yield_now().await;
        assert_eq!(
            streams_sem.available_permits(),
            initial_permits - 1,
            "stream permit must remain held while detached Reset waits on full control channel"
        );
        // Drain filler resets and verify Reset + Deregister still arrive!
        let mut saw_reset = false;
        timeout(Duration::from_secs(2), async {
            while let Some(frame) = frames.recv_next().await {
                if frame.stream_id == stream_id && frame.kind == MuxFrameKind::Reset {
                    saw_reset = true;
                    break;
                }
            }
        })
        .await
        .expect("detached error teardown must still send Reset");
        assert!(saw_reset);
        let dereg = timeout(Duration::from_secs(2), controls.recv())
            .await
            .expect("detached error teardown must still send Deregister")
            .unwrap();
        assert!(matches!(dereg, ClientStreamControl::Deregister(id) if id == stream_id));
        timeout(Duration::from_secs(2), async {
            while streams_sem.available_permits() < initial_permits {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("stream permit must release after detached Reset + Deregister enqueue");

        // Part B: result is Ok, register_tx is full -> cancel while parked awaiting
        // Deregister -> Drop guard must send ONLY Deregister, NO spurious Reset!
        let pool = mux_admission_test_pool();
        let (handle, mut frames, mut controls) = dummy_mux_handle();
        let register_tx_clone = match &handle.carrier {
            MuxCarrier::Tcp { register_tx, .. } => register_tx.clone(),
            _ => unreachable!(),
        };
        pool.inner.lock().await.sessions.push(handle);

        let (mut app, local) = duplex(128);
        app.shutdown().await.unwrap();
        let (read, write) = tokio::io::split(local);
        let mut relay = Box::pin(relay_mux_stream(
            "target.invalid".into(),
            80,
            read,
            write,
            &pool,
            14,
        ));
        let mut reg = loop {
            poll_fn(|cx| {
                assert!(relay.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if let Ok(ClientStreamControl::Register(reg)) = controls.try_recv() {
                break reg;
            }
            tokio::task::yield_now().await;
        };
        let open = frames.try_recv_next().unwrap();
        let stream_id = open.stream_id;
        // Fill register_tx before completing both halves cleanly.
        for _ in 0..register_tx_clone.max_capacity() {
            register_tx_clone
                .try_send(ClientStreamControl::Deregister(999))
                .unwrap();
        }
        reg.local_write.0.take();
        assert!(reg.outcome_tx.send(DownloadOutcome::Fin).is_ok());
        poll_fn(|cx| {
            assert!(relay.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        // Drain upload Fin.
        assert_eq!(frames.try_recv_next().unwrap().kind, MuxFrameKind::Fin);
        // Cancel while parked awaiting Deregister!
        drop(relay);
        let mut saw_dereg = false;
        timeout(Duration::from_secs(2), async {
            while let Some(ctrl) = controls.recv().await {
                if matches!(ctrl, ClientStreamControl::Deregister(id) if id == stream_id) {
                    saw_dereg = true;
                    break;
                }
            }
        })
        .await
        .expect("cancelled clean teardown must still Deregister");
        assert!(saw_dereg);
        tokio::task::yield_now().await;
        assert!(
            frames.try_recv_next().is_none(),
            "cancelled clean teardown must NOT emit a spurious Reset"
        );
    }

    #[tokio::test]
    async fn server_addr_resolver_deferred_empty_failure_does_not_resolve_twice() {
        let resolver = ServerAddrResolver::deferred("nonexistent.invalid:443");
        let calls = AtomicUsize::new(0);
        let err = resolver
            .connect_with_resolver(|| {
                calls.fetch_add(1, Ordering::Relaxed);
                async {
                    Err(ClientRuntimeError::Io(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "simulated DNS failure",
                    )))
                }
            })
            .await
            .unwrap_err();
        assert_eq!(
            calls.load(Ordering::Relaxed),
            1,
            "failed initial deferred DNS lookup must not trigger a redundant second lookup"
        );
        assert!(
            matches!(err, ClientRuntimeError::Io(io) if io.kind() == io::ErrorKind::AddrNotAvailable)
        );
    }

    #[tokio::test]
    async fn client_mux_upload_eof_coalesces_short_tail_and_fin_into_one_record() {
        struct RecordCollector(Vec<Vec<u8>>);
        impl LegWriter for RecordCollector {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                let mut slice = bytes;
                while !slice.is_empty() {
                    let hdr = crate::tls::record::parse_header(slice).unwrap();
                    self.0.push(slice[..hdr.total_len].to_vec());
                    slice = &slice[hdr.total_len..];
                }
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (mut app, local_read) = duplex(1024);
        app.write_all(b"short-request-before-eof").await.unwrap();
        app.shutdown().await.unwrap();

        let (uplink, mut scheduler) =
            client_mux_uplink(4, ClientRelayLimits::CONSTRAINED.frame_channel_per_stream);
        let (stream_tx, data_rx) = uplink.new_byte_stream_channel(None);
        scheduler.queues.push_back((1, data_rx));
        let chunk_size = max_plaintext_len(0);
        let pool = MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(chunk_size));
        client_mux_upload_loop(
            local_read,
            stream_tx,
            1,
            chunk_size,
            1,
            pool.clone(),
            CLIENT_TCP_MUX_TAIL_HOLD,
            ClientRelayLimits::CONSTRAINED.read_buffer_len(MuxFrame::max_payload_len(chunk_size)),
            &AtomicBool::new(false),
        )
        .await
        .unwrap();

        // Both Data and Fin are already queued back-to-back -> writer packs into 1 TLS record!
        let first = scheduler.recv_next().await.unwrap();
        let mut collector = RecordCollector(Vec::new());
        let mut seal = padded_codec(0x55);
        let mut scratch = RelaySealScratch::default();
        let mut rng = StdRng::seed_from_u64(0x55);
        write_client_mux_frames_batched(
            &mut collector,
            &mut seal,
            first,
            ClientMuxBatchState {
                scheduler: &mut scheduler,
                limits: ClientRelayLimits::STANDARD,
                max_bytes: usize::MAX,
            },
            &mut rng,
            &mut scratch,
            RelayWriteLog::new(1, "client->server", "test"),
            &pool,
        )
        .await
        .unwrap();
        assert!(scheduler.try_recv_next().is_none());
        assert_eq!(
            collector.0.len(),
            1,
            "tail Data + Fin must coalesce into a single outer TLS record"
        );
        let mut open = padded_codec(0x55);
        let plain = open.open(&collector.0[0]).unwrap();
        let (f1, used) = MuxFrame::decode_ref_prefix(&plain).unwrap();
        assert_eq!(f1.kind, MuxFrameKind::Data);
        assert_eq!(f1.payload, b"short-request-before-eof");
        let (f2, used2) = MuxFrame::decode_ref_prefix(&plain[used..]).unwrap();
        assert_eq!(f2.kind, MuxFrameKind::Fin);
        assert_eq!(used + used2, plain.len());
    }

    #[tokio::test]
    async fn client_upload_loop_aligned_buffer_and_carryover_avoids_periodic_bulk_runts() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };

        // Delivers 8 x 65,536-byte bursts (the exact OS burst size that previously
        // caused period-5 22B runts because 65536 = 4*16383 + 4).
        struct BurstReader {
            remaining: Vec<u8>,
            pos: usize,
            burst: usize,
        }
        impl AsyncRead for BurstReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let avail = (self.remaining.len() - self.pos)
                    .min(self.burst)
                    .min(buf.remaining());
                if avail > 0 {
                    buf.put_slice(&self.remaining[self.pos..self.pos + avail]);
                    self.pos += avail;
                }
                Poll::Ready(Ok(()))
            }
        }
        impl LocalReader for BurstReader {
            fn drain_ready(&mut self, buf: &mut [u8], filled: usize) -> io::Result<usize> {
                if filled >= self.burst || self.pos >= self.remaining.len() {
                    return Ok(filled);
                }
                let take = (self.remaining.len() - self.pos)
                    .min(self.burst)
                    .min(buf.len() - filled);
                buf[filled..filled + take]
                    .copy_from_slice(&self.remaining[self.pos..self.pos + take]);
                self.pos += take;
                Ok(filled + take)
            }
        }

        struct SizeRecordingWriter {
            wire: Vec<u8>,
            record_payload_lens: Vec<usize>,
        }
        impl LegWriter for SizeRecordingWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                let mut slice = bytes;
                while !slice.is_empty() {
                    let hdr = crate::tls::record::parse_header(slice).unwrap();
                    self.record_payload_lens.push(hdr.payload_len);
                    slice = &slice[hdr.total_len..];
                }
                self.wire.extend_from_slice(bytes);
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let total = 8 * 65_536;
        let payload: Vec<u8> = (0..total).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
        let make_codec = || {
            DataRecordCodec::new(
                crate::crypto::session::AeadCodec::new([0x61; 32], [0x62; 12]),
                crate::traffic::PaddingProfile::new(0, 0).unwrap(),
                crate::protocol::data::CLIENT_TO_SERVER_AAD,
            )
        };
        let chunk_size = max_plaintext_len(0);
        let buf_len = ClientRelayLimits::STANDARD.unheld_read_buffer_len(chunk_size);
        assert_eq!(buf_len % chunk_size, 0);

        let reader = BurstReader {
            remaining: payload.clone(),
            pos: 0,
            burst: 65_536,
        };
        let mut writer = SizeRecordingWriter {
            wire: Vec::new(),
            record_payload_lens: Vec::new(),
        };
        // Wrap writer in a thin mutable adapter so we can inspect it after upload finishes.
        struct RefWriter<'a>(&'a mut SizeRecordingWriter);
        impl LegWriter for RefWriter<'_> {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                self.0.write_records(bytes).await
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                self.0.shutdown().await
            }
            fn requires_authenticated_eof(&self) -> bool {
                true
            }
        }

        client_upload_loop(
            reader,
            RefWriter(&mut writer),
            make_codec(),
            vec![0_u8; buf_len],
            CoverTrafficProfile::from_config(TrafficConfig::default()),
            Arc::new(AtomicU64::new(relay_now_millis())),
            15,
            ClientRelayLimits::STANDARD,
        )
        .await
        .unwrap();

        // Decode every record and confirm byte-exact transfer + zero intermediate runts!
        let mut open = make_codec();
        let mut cursor = writer.wire.as_slice();
        let mut recovered = Vec::new();
        let mut saw_eof = false;
        while !cursor.is_empty() {
            let hdr = crate::tls::record::parse_header(cursor).unwrap();
            let mut rec = cursor[..hdr.total_len].to_vec();
            cursor = &cursor[hdr.total_len..];
            match open.open_in_place_payload_range_or_eof(&mut rec).unwrap() {
                crate::protocol::data::OpenedRecord::Data(range) => {
                    recovered.extend_from_slice(&rec[range]);
                }
                crate::protocol::data::OpenedRecord::Eof => {
                    saw_eof = true;
                }
            }
        }
        assert!(saw_eof);
        assert_eq!(recovered, payload);
        // Strip the trailing authenticated EOF record; every data record before the
        // single final remainder must be exact 16401B (ZERO 22B/26B/34B periodic runts!).
        let data_lens = &writer.record_payload_lens[..writer.record_payload_lens.len() - 1];
        let non_full = data_lens.iter().filter(|&&l| l != 16_401).count();
        assert!(
            non_full <= 1,
            "bulk upload must emit at most 1 final tail record, got {non_full} non-16401 records: {data_lens:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_idle_carrier_killed_recovers_transparently_on_loopback() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_multi().await;
        let (target_addr, target_task) = spawn_multi_echo_target(4).await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let replay_dir = tempfile::tempdir().unwrap();
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        let traffic = TrafficConfig {
            max_concurrent_streams: 4,
            ..TrafficConfig::default()
        };
        let (server_addr, server_task) = spawn_parallax_server_multi(server_config, traffic).await;

        // Controllable TCP breaker between client and server so we can drop the
        // idle pooled carrier cleanly on demand (and drop the 2nd carrier mid-stream).
        let breaker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let breaker_addr = breaker_listener.local_addr().unwrap();
        let kill_first = Arc::new(Notify::new());
        let kill_second = Arc::new(Notify::new());
        let accepted_count = Arc::new(AtomicUsize::new(0));
        let breaker_task = tokio::spawn({
            let kill_first = Arc::clone(&kill_first);
            let kill_second = Arc::clone(&kill_second);
            let accepted_count = Arc::clone(&accepted_count);
            async move {
                while let Ok((mut client_leg, _)) = breaker_listener.accept().await {
                    let idx = accepted_count.fetch_add(1, Ordering::Relaxed);
                    let kill = if idx == 0 {
                        Some(Arc::clone(&kill_first))
                    } else if idx == 1 {
                        Some(Arc::clone(&kill_second))
                    } else {
                        None
                    };
                    tokio::spawn(async move {
                        let Ok(mut server_leg) = TcpStream::connect(server_addr).await else {
                            return;
                        };
                        if let Some(kill) = kill {
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut client_leg, &mut server_leg) => {}
                                _ = kill.notified() => {}
                            }
                        } else {
                            let _ = tokio::io::copy_bidirectional(&mut client_leg, &mut server_leg)
                                .await;
                        }
                    });
                }
            }
        });

        let pool = embedded_test_pool(
            breaker_addr,
            &server_keys,
            &server_identity_keys,
            traffic,
            UdpConfig::default(),
            ClientRelayLimits::CONSTRAINED,
        );

        let run_echo = |pool: &ClientMuxPool, data: Vec<u8>| {
            let pool = pool.clone();
            async move {
                let (mut app, relay_side) = duplex(64 * 1024);
                let (r, w) = tokio::io::split(relay_side);
                let relay = tokio::spawn(async move {
                    relay_mux_stream("echo.invalid".into(), 7, r, w, &pool, 100).await
                });
                app.write_all(&data).await.unwrap();
                app.shutdown().await.unwrap();
                let mut got = Vec::new();
                timeout(Duration::from_secs(10), app.read_to_end(&mut got))
                    .await
                    .unwrap()
                    .unwrap();
                timeout(Duration::from_secs(10), relay)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                got
            }
        };

        // Stream 1 warms pooled session #1.
        let p1 = b"stream-one-warms-pool".to_vec();
        assert_eq!(run_echo(&pool, p1.clone()).await, p1);
        assert_eq!(accepted_count.load(Ordering::Relaxed), 1);

        // Kill idle session #1 at the breaker and let EOF reach the client reader.
        kill_first.notify_waiters();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Stream 2 must transparently replace the dead idle session and succeed!
        let p2 = b"stream-two-after-idle-drop".to_vec();
        assert_eq!(run_echo(&pool, p2.clone()).await, p2);
        assert_eq!(accepted_count.load(Ordering::Relaxed), 2);

        // Stream 3 opens on live session #2, exchanges first bytes, then session #2
        // dies mid-stream -> must return Err (no silent truncation, no replay!).
        {
            let (mut app, relay_side) = duplex(64 * 1024);
            let (r, w) = tokio::io::split(relay_side);
            let relay = tokio::spawn({
                let pool = pool.clone();
                async move { relay_mux_stream("echo.invalid".into(), 7, r, w, &pool, 101).await }
            });
            app.write_all(b"mid-flight").await.unwrap();
            let mut echoed = [0_u8; 10];
            timeout(Duration::from_secs(5), app.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&echoed, b"mid-flight");
            kill_second.notify_waiters();
            let res = timeout(Duration::from_secs(5), relay)
                .await
                .expect("mid-stream carrier drop must fail promptly")
                .unwrap();
            assert!(
                res.is_err(),
                "mid-stream carrier drop must surface Err, not silent success"
            );
            assert_eq!(
                accepted_count.load(Ordering::Relaxed),
                2,
                "mid-stream drop must NOT transparently retry and build a 3rd session"
            );
        }

        pool.shutdown().await;
        breaker_task.abort();
        fallback_task.abort();
        target_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_bidirectional_half_close_and_cancellation_storm_under_constrained_profile() {
        let (fallback_addr, fallback_task) = spawn_camouflage_fallback_multi().await;
        // Custom target: supports both echo-until-EOF AND write-response-then-half-close-while-reading.
        let half_close_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = half_close_listener.local_addr().unwrap();
        let (hcls_done_tx, hcls_done_rx) = oneshot::channel::<Vec<u8>>();
        let hcls_done_tx = Arc::new(std::sync::Mutex::new(Some(hcls_done_tx)));
        let target_task = tokio::spawn({
            let hcls_done_tx = Arc::clone(&hcls_done_tx);
            async move {
                while let Ok((mut stream, _)) = half_close_listener.accept().await {
                    let hcls_done_tx = Arc::clone(&hcls_done_tx);
                    tokio::spawn(async move {
                        let mut tag = [0_u8; 4];
                        if stream.read_exact(&mut tag).await.is_err() {
                            return;
                        }
                        if &tag == b"HCLS" {
                            // Server-first half-close: send reply + shutdown write half,
                            // THEN keep reading client's remaining upload until client EOF.
                            let (mut r, mut w) = stream.into_split();
                            let _ = w.write_all(b"HALF-CLOSE-ACK").await;
                            let _ = w.shutdown().await;
                            let mut rest = Vec::new();
                            let _ = r.read_to_end(&mut rest).await;
                            if let Some(tx) = hcls_done_tx.lock().unwrap().take() {
                                let _ = tx.send(rest);
                            }
                        } else {
                            let (mut r, mut w) = stream.into_split();
                            let _ = w.write_all(&tag).await;
                            let _ = tokio::io::copy(&mut r, &mut w).await;
                            let _ = w.shutdown().await;
                        }
                    });
                }
            }
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = crate::crypto::identity::keypair();
        let replay_dir = tempfile::tempdir().unwrap();
        let server_config = large_payload_server_config(
            fallback_addr,
            target_addr,
            &server_keys,
            &server_identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        let client_traffic = TrafficConfig {
            max_concurrent_streams: 4,
            ..TrafficConfig::default()
        };
        // Give the server headroom above the client's 4-stream semaphore: the
        // server intentionally keeps aborted Reset slots charged until the task
        // exits (`ParallaXMux` `MuxResetKeepsSlotUntilExit` anti-DoS invariant),
        // so an immediate Open behind a cancellation storm needs server headroom.
        let server_traffic = TrafficConfig {
            max_concurrent_streams: 16,
            ..client_traffic
        };
        let (server_addr, server_task) =
            spawn_parallax_server_multi(server_config, server_traffic).await;

        let pool = embedded_test_pool(
            server_addr,
            &server_keys,
            &server_identity_keys,
            client_traffic,
            UdpConfig::default(),
            ClientRelayLimits::CONSTRAINED,
        );

        // 1. Server-first half-close: target sends HALF-CLOSE-ACK + FIN, then client
        //    uploads 128 KiB after download FIN and closes cleanly.
        {
            let (mut app, relay_side) = duplex(64 * 1024);
            let (r, w) = tokio::io::split(relay_side);
            let relay = tokio::spawn({
                let pool = pool.clone();
                async move { relay_mux_stream("target.invalid".into(), 80, r, w, &pool, 200).await }
            });
            app.write_all(b"HCLS").await.unwrap();
            let mut ack = Vec::new();
            timeout(Duration::from_secs(10), app.read_to_end(&mut ack))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ack, b"HALF-CLOSE-ACK");
            let post_fin_upload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
            app.write_all(&post_fin_upload).await.unwrap();
            app.shutdown().await.unwrap();
            timeout(Duration::from_secs(10), relay)
                .await
                .unwrap()
                .unwrap()
                .expect("server-first half-close relay must succeed");
            let uploaded = timeout(Duration::from_secs(10), hcls_done_rx)
                .await
                .expect("target must receive client's post-Fin upload and EOF")
                .unwrap();
            assert_eq!(uploaded, post_fin_upload);
        }

        // 2. Concurrent burst + cancellation storm (24 streams, 12 aborted mid-flight,
        //    12 complete cleanly under Constrained profile with max_concurrent_streams=4).
        let mut survivors = tokio::task::JoinSet::new();
        let mut cancelled = Vec::new();
        for i in 0..24_u8 {
            let pool = pool.clone();
            if i % 2 == 0 {
                survivors.spawn(async move {
                    let mut data = b"ECHO".to_vec();
                    data.extend((0..16 * 1024 + (i as usize) * 31).map(|j| (j as u8) ^ i));
                    let (app, relay_side) = duplex(64 * 1024);
                    let (r, w) = tokio::io::split(relay_side);
                    let relay = tokio::spawn(async move {
                        relay_mux_stream("echo.invalid".into(), 7, r, w, &pool, 300 + u64::from(i))
                            .await
                    });
                    let writer = tokio::spawn({
                        let data = data.clone();
                        async move {
                            let (mut ar, mut aw) = tokio::io::split(app);
                            let send = async {
                                aw.write_all(&data).await.unwrap();
                                aw.shutdown().await.unwrap();
                            };
                            let mut got = Vec::new();
                            let recv = ar.read_to_end(&mut got);
                            let ((), res) = tokio::join!(send, recv);
                            res.unwrap();
                            got
                        }
                    });
                    let got = timeout(Duration::from_secs(20), writer)
                        .await
                        .unwrap()
                        .unwrap();
                    timeout(Duration::from_secs(20), relay)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    assert_eq!(got, data, "survivor stream {i} must echo byte-exact");
                });
            } else {
                let task = tokio::spawn(async move {
                    let (mut app, relay_side) = duplex(8 * 1024);
                    let (r, w) = tokio::io::split(relay_side);
                    let _ = app.write_all(b"ECHOcancel-me").await;
                    let _ =
                        relay_mux_stream("echo.invalid".into(), 7, r, w, &pool, 300 + u64::from(i))
                            .await;
                });
                cancelled.push(task);
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        for task in cancelled {
            task.abort();
            let _ = task.await;
        }
        while let Some(res) = survivors.join_next().await {
            res.unwrap();
        }

        pool.shutdown().await;
        fallback_task.abort();
        target_task.abort();
        server_task.abort();
    }

    #[tokio::test]
    async fn client_mux_bulk_feedback_is_post_open_safari_sized_and_never_bumps_activity() {
        struct DuplexLegWriter(tokio::io::DuplexStream);
        impl LegWriter for DuplexLegWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                self.0.write_all(bytes).await
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                self.0.shutdown().await
            }
        }

        let (c2s_client, mut c2s_server) = duplex(128 * 1024);
        let (uplink, scheduler) = client_mux_uplink(8, 8);
        let health = Arc::new(MuxCarrierHealth::with_bulk_feedback(true));
        let mut seal = DataRecordCodec::new(
            crate::crypto::session::AeadCodec::new([0x11; 32], [0x22; 12]),
            crate::traffic::PaddingProfile::new(0, 0).unwrap(),
            crate::protocol::data::CLIENT_TO_SERVER_AAD,
        );
        seal.set_tls_in_tls_shaping(true);
        let mut server_open = DataRecordCodec::new(
            crate::crypto::session::AeadCodec::new([0x11; 32], [0x22; 12]),
            crate::traffic::PaddingProfile::new(0, 0).unwrap(),
            crate::protocol::data::CLIENT_TO_SERVER_AAD,
        );

        let writer = tokio::spawn(client_mux_writer_loop(
            DuplexLegWriter(c2s_client),
            seal,
            scheduler,
            CoverTrafficProfile::from_config(TrafficConfig::default()),
            999,
            MuxPayloadPool::new(16 * 1024, 4),
            Arc::clone(&health),
            Duration::from_secs(5),
            ClientRelayLimits::STANDARD,
        ));

        // 1) Pre-record-#0 feedback request MUST NOT emit anything before Open!
        health.request_bulk_feedback();
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut probe = [0u8; 64];
        assert!(
            timeout(Duration::from_millis(15), c2s_server.read(&mut probe))
                .await
                .is_err(),
            "bulk feedback must never emit before record #0 identifies the mux session"
        );

        // 2) Send record #0 (Open), which clears the stale pre-open request.
        let (_stream_tx, data_rx) = uplink.new_byte_stream_channel(None);
        uplink
            .control
            .send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Open,
                    payload: ConnectRequest {
                        host: "example.com".to_owned(),
                        port: 443,
                        initial_payload: Vec::new(),
                    }
                    .encode()
                    .unwrap(),
                },
                data_rx,
            })
            .await
            .unwrap();
        let mut reader = TlsRecordReader::new(c2s_server);
        let first_rec = reader.read_record().await.unwrap();
        let first_pt = server_open.open(&first_rec).unwrap();
        let (first_frame, _) = MuxFrame::decode_ref_prefix(&first_pt).unwrap();
        assert_eq!(first_frame.kind, MuxFrameKind::Open);

        // 3) Freeze activity clock far in the past, trigger feedback, and verify:
        //    (a) emitted record is exact Safari C2S H2 control size ({30,44,47,53,98}),
        //    (b) decrypts cleanly to empty plaintext (&[]), and
        //    (c) relay_activity is NOT bumped!
        health.relay_activity.store(1234, Ordering::SeqCst);
        health.request_bulk_feedback();
        let fb_rec = timeout(Duration::from_secs(2), reader.read_record())
            .await
            .unwrap()
            .unwrap();
        let fb_payload_len = fb_rec.len() - crate::tls::record::TLS_HEADER_LEN;
        assert!(
            [30, 44].contains(&fb_payload_len),
            "unexpected C2S feedback payload len {fb_payload_len}"
        );
        let fb_pt = server_open.open(&fb_rec).unwrap();
        assert!(
            fb_pt.is_empty(),
            "feedback record must carry empty plaintext"
        );
        assert_eq!(
            health.relay_activity.load(Ordering::SeqCst),
            1234,
            "bulk feedback must never bump relay_activity"
        );

        // 4) Zero idle emission when no further requests arrive.
        assert!(
            timeout(Duration::from_millis(25), reader.read_record())
                .await
                .is_err(),
            "idle mux session must emit zero feedback records"
        );

        drop(_stream_tx);
        drop(uplink);
        writer.await.unwrap().unwrap();
    }

    #[test]
    fn client_mux_uplink_enforces_per_stream_queue_caps_open_ordering_and_round_robin() {
        // 1) Constrained byte queue == 2 (enforcing 132 KiB stream peak budget),
        //    while UDP queue >= 8 (preventing single-threaded burst drops).
        let (constrained_uplink, _constrained_sched) =
            client_mux_uplink(32, ClientRelayLimits::CONSTRAINED.frame_channel_per_stream);
        let (byte_tx, _byte_rx) = constrained_uplink.new_byte_stream_channel(None);
        assert_eq!(byte_tx.max_capacity(), 2);
        for i in 0..2 {
            byte_tx
                .try_reserve()
                .expect("constrained byte channel must accept 2 frames")
                .send(MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Data,
                    payload: vec![i],
                });
        }
        assert!(
            matches!(
                byte_tx.try_reserve(),
                Err(mpsc::error::TrySendError::Full(()))
            ),
            "constrained byte channel must backpressure after 2 frames regardless of session cap"
        );
        let (udp_tx, _udp_rx) = constrained_uplink.new_udp_stream_channel(None);
        assert_eq!(udp_tx.max_capacity(), 8);
        for i in 0..8 {
            udp_tx
                .try_reserve()
                .expect("constrained UDP channel must accept an 8-datagram burst")
                .send(MuxFrame {
                    stream_id: 3,
                    kind: MuxFrameKind::Data,
                    payload: vec![i],
                });
        }
        assert!(matches!(
            udp_tx.try_reserve(),
            Err(mpsc::error::TrySendError::Full(()))
        ));

        // 2) Standard byte queue == 8, Open strictly precedes Data/Fin even when
        //    Data+Fin are pre-queued while `prefer_control == false`, and Data
        //    drains round-robin across streams.
        let (uplink, mut scheduler) =
            client_mux_uplink(8, ClientRelayLimits::STANDARD.frame_channel_per_stream);
        let pool = MuxPayloadPool::new(1024, 8);
        let (s1_tx, s1_rx) = uplink.new_byte_stream_channel(None);
        assert_eq!(s1_tx.max_capacity(), 8);
        uplink
            .control
            .try_send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Open,
                    payload: b"open1".to_vec(),
                },
                data_rx: s1_rx,
            })
            .unwrap();
        for i in 0..4_u8 {
            s1_tx.try_reserve().unwrap().send(MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload: vec![1, i],
            });
        }
        scheduler.drain_control(&pool);
        // Pop Open(1): flips `prefer_control` to `false`.
        let f = scheduler.next_frame().unwrap();
        assert_eq!((f.stream_id, f.kind), (1, MuxFrameKind::Open));
        assert!(!scheduler.prefer_control);

        // Queue Open(3) AND immediately push Data(3)+Fin(3) while `prefer_control == false`.
        let (s3_tx, s3_rx) = uplink.new_byte_stream_channel(None);
        uplink
            .control
            .try_send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 3,
                    kind: MuxFrameKind::Open,
                    payload: b"open3".to_vec(),
                },
                data_rx: s3_rx,
            })
            .unwrap();
        s3_tx.try_reserve().unwrap().send(MuxFrame {
            stream_id: 3,
            kind: MuxFrameKind::Data,
            payload: vec![3, 0],
        });
        s3_tx.try_reserve().unwrap().send(MuxFrame {
            stream_id: 3,
            kind: MuxFrameKind::Fin,
            payload: Vec::new(),
        });
        scheduler.drain_control(&pool);

        // Drain all remaining frames and verify:
        // (a) Data(3)/Fin(3) NEVER precede Open(3),
        // (b) Open(3) is interleaved ahead of bulk stream 1's remaining backlog,
        // (c) Stream 1 and Stream 3 Data frames interleave fairly.
        let mut emitted = Vec::new();
        while let Some(frame) = scheduler.next_frame() {
            emitted.push((frame.stream_id, frame.kind));
        }
        let open3_pos = emitted
            .iter()
            .position(|&x| x == (3, MuxFrameKind::Open))
            .expect("Open(3) must be emitted");
        let data3_pos = emitted
            .iter()
            .position(|&x| x == (3, MuxFrameKind::Data))
            .expect("Data(3) must be emitted");
        let fin3_pos = emitted
            .iter()
            .position(|&x| x == (3, MuxFrameKind::Fin))
            .expect("Fin(3) must be emitted");
        assert!(open3_pos < data3_pos && data3_pos < fin3_pos);
        assert_eq!(
            open3_pos, 1,
            "Open(3) must interleave right after one Data(1) turn, not behind all bulk frames: {emitted:?}"
        );
        assert!(
            data3_pos < emitted.len() - 1,
            "Data(3) must interleave fairly ahead of stream 1's tail: {emitted:?}"
        );
    }

    /// The server frees a stream's slot on its terminal frame. Were the client's own
    /// slot free before that frame is out, the next stream's Open could overtake it
    /// and be refused at the server's cap.
    #[test]
    fn client_mux_uplink_keeps_the_slot_of_a_stream_until_its_terminal_frame_is_out() {
        for terminal in [MuxFrameKind::Fin, MuxFrameKind::Reset] {
            let slots = Arc::new(Semaphore::new(1));
            let slot = Arc::new(MuxStreamPermit::new(
                Arc::clone(&slots).try_acquire_owned().unwrap(),
                &Arc::new(MuxPoolSignals::new()),
            ));
            let (uplink, mut scheduler) = client_mux_uplink(8, 4);
            let (stream, data_rx) = uplink.new_udp_stream_channel(Some(Arc::clone(&slot)));
            uplink
                .control
                .try_send(ClientUplinkControl::Open {
                    frame: MuxFrame {
                        stream_id: 1,
                        kind: MuxFrameKind::Open,
                        payload: Vec::new(),
                    },
                    data_rx,
                })
                .unwrap_or_else(|_| panic!("the control queue has room"));
            for kind in [MuxFrameKind::Data, terminal] {
                stream.try_reserve().unwrap().send(MuxFrame {
                    stream_id: 1,
                    kind,
                    payload: Vec::new(),
                });
            }
            // The stream's owner is done with it once its last frame is queued.
            drop((stream, slot));

            for kind in [MuxFrameKind::Open, MuxFrameKind::Data, terminal] {
                assert_eq!(slots.available_permits(), 0, "still to come: {kind:?}");
                assert_eq!(scheduler.try_recv_next().unwrap().kind, kind);
            }
            assert_eq!(slots.available_permits(), 1);
        }
    }

    /// A cancelled stream's Reset is ordered ahead of any later Open as soon as it is
    /// queued, so the next stream can have the slot before the writer has run.
    #[tokio::test]
    async fn client_mux_uplink_frees_the_slot_of_a_cancelled_stream_at_once() {
        // The control queue has room for the Reset, or gets it only later.
        for room in [true, false] {
            let slots = Arc::new(Semaphore::new(1));
            let slot = Arc::new(MuxStreamPermit::new(
                Arc::clone(&slots).try_acquire_owned().unwrap(),
                &Arc::new(MuxPoolSignals::new()),
            ));
            let (uplink, mut scheduler) = client_mux_uplink(2, 4);
            let (register_tx, _register_rx) = mpsc::channel(4);
            let (stream, data_rx) = uplink.new_byte_stream_channel(Some(Arc::clone(&slot)));
            let open = |stream_id, data_rx| ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id,
                    kind: MuxFrameKind::Open,
                    payload: Vec::new(),
                },
                data_rx,
            };
            let queue = |control| assert!(uplink.control.try_send(control).is_ok());
            queue(open(1, data_rx));
            assert_eq!(scheduler.try_recv_next().unwrap().kind, MuxFrameKind::Open);
            stream.try_reserve().unwrap().send(MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload: Vec::new(),
            });
            if !room {
                for other in [3, 5] {
                    queue(open(other, uplink.new_byte_stream_channel(None).1));
                }
            }

            drop(MuxStreamTeardown::armed(
                uplink.clone(),
                register_tx,
                1,
                None,
                Some(slot),
            ));
            assert_eq!(slots.available_permits(), usize::from(room));
            let mut reset_seen = false;
            while !reset_seen {
                let frame = scheduler.recv_next().await.unwrap();
                reset_seen = (frame.stream_id, frame.kind) == (1, MuxFrameKind::Reset);
            }
            tokio::task::yield_now().await;
            assert_eq!(slots.available_permits(), 1);
            drop(stream);
        }
    }

    /// What was read before a local RST reaches the server ahead of the stream's Reset,
    /// also when the upload queue has no room for both at once.
    #[tokio::test]
    async fn client_mux_upload_queues_its_reset_behind_the_bytes_read_before_it() {
        struct ResetAfter(Option<&'static [u8]>);
        impl AsyncRead for ResetAfter {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(match self.0.take() {
                    Some(bytes) => {
                        buf.put_slice(bytes);
                        Ok(())
                    }
                    None => Err(io::ErrorKind::ConnectionReset.into()),
                })
            }
        }
        impl LocalReader for ResetAfter {}

        for queue_depth in 1..=3 {
            let (uplink, mut scheduler) = client_mux_uplink(4, queue_depth);
            let (stream_tx, data_rx) = uplink.new_byte_stream_channel(None);
            scheduler.queues.push_back((1, data_rx));
            // An earlier frame that the carrier has not taken yet.
            stream_tx.try_reserve().unwrap().send(MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload: b"queued".to_vec(),
            });
            let chunk_size = max_plaintext_len(0);
            let reset_queued = AtomicBool::new(false);
            let uploading = client_mux_upload_loop(
                ResetAfter(Some(b"tail")),
                stream_tx,
                1,
                chunk_size,
                1,
                MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(chunk_size)),
                CLIENT_TCP_MUX_TAIL_HOLD,
                1024,
                &reset_queued,
            );
            let frames = async {
                let mut frames = Vec::new();
                while let Some(frame) = scheduler.recv_next().await {
                    let last = frame.kind == MuxFrameKind::Reset;
                    frames.push((frame.kind, frame.payload));
                    if last {
                        break;
                    }
                }
                frames
            };
            let (result, frames) = tokio::join!(uploading, frames);
            assert!(result.is_err());
            assert!(reset_queued.load(Ordering::Acquire));
            assert_eq!(
                frames,
                [
                    (MuxFrameKind::Data, b"queued".to_vec()),
                    (MuxFrameKind::Data, b"tail".to_vec()),
                    (MuxFrameKind::Reset, Vec::new()),
                ],
                "queue depth {queue_depth}"
            );
        }
    }

    #[test]
    fn client_mux_uplink_purge_recycles_payloads_elides_unemitted_open_and_resets_post_fin() {
        const CAP: usize = 1024;
        let pool = MuxPayloadPool::new(CAP, 8).allocating_eagerly(false);
        let (uplink, mut scheduler) = client_mux_uplink(8, 4);

        // Case A: stream 1 Open + 2 Data frames purged BEFORE Open hits the wire ->
        // Open and Data buffers recycle to `pool`, and ZERO frames (not even Reset) emit.
        let (s1_tx, s1_rx) = uplink.new_byte_stream_channel(None);
        let mut open_buf = Vec::with_capacity(CAP);
        open_buf.extend_from_slice(b"open-unemitted");
        uplink
            .control
            .try_send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Open,
                    payload: open_buf,
                },
                data_rx: s1_rx,
            })
            .unwrap();
        for b in [0x11_u8, 0x22] {
            let mut buf = Vec::with_capacity(CAP);
            buf.resize(CAP, b);
            s1_tx.try_reserve().unwrap().send(MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload: buf,
            });
        }
        uplink
            .control
            .try_send(ClientUplinkControl::PurgeAndReset(1))
            .unwrap();
        scheduler.drain_control(&pool);
        assert!(
            scheduler.next_frame().is_none(),
            "un-emitted Open cancelled before wire must elide Reset completely"
        );
        assert!(
            matches!(
                s1_tx.try_reserve(),
                Err(mpsc::error::TrySendError::Closed(()))
            ),
            "purged stream channel must close immediately"
        );
        // All 3 full-capacity buffers (Open + 2 Data) were returned to the non-eager pool.
        for _ in 0..3 {
            assert!(
                pool.take().capacity() >= CAP,
                "purged payload buffers must recycle back into payload_pool"
            );
        }
        assert_eq!(pool.take().capacity(), 0, "pool should now be empty");

        // Case B: stream 3 Open IS emitted, 2 Data queued, then PurgeAndReset(3) ->
        // queued Data frames are purged & recycled and Reset(3) IS emitted.
        let (s3_tx, s3_rx) = uplink.new_byte_stream_channel(None);
        uplink
            .control
            .try_send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 3,
                    kind: MuxFrameKind::Open,
                    payload: b"open-live".to_vec(),
                },
                data_rx: s3_rx,
            })
            .unwrap();
        scheduler.drain_control(&pool);
        assert_eq!(scheduler.next_frame().unwrap().kind, MuxFrameKind::Open);
        for b in [0x33_u8, 0x44] {
            let mut buf = Vec::with_capacity(CAP);
            buf.resize(CAP, b);
            s3_tx.try_reserve().unwrap().send(MuxFrame {
                stream_id: 3,
                kind: MuxFrameKind::Data,
                payload: buf,
            });
        }
        uplink
            .control
            .try_send(ClientUplinkControl::PurgeAndReset(3))
            .unwrap();
        scheduler.drain_control(&pool);
        let reset = scheduler.next_frame().unwrap();
        assert_eq!((reset.stream_id, reset.kind), (3, MuxFrameKind::Reset));
        assert!(scheduler.next_frame().is_none());
        for _ in 0..2 {
            assert!(pool.take().capacity() >= CAP);
        }
        assert_eq!(pool.take().capacity(), 0);

        // Case C: stream 5 Open + Fin emitted (queue already reaped), then PurgeAndReset(5)
        // must STILL emit Reset(5).
        let (s5_tx, s5_rx) = uplink.new_byte_stream_channel(None);
        uplink
            .control
            .try_send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 5,
                    kind: MuxFrameKind::Open,
                    payload: b"open5".to_vec(),
                },
                data_rx: s5_rx,
            })
            .unwrap();
        s5_tx.try_reserve().unwrap().send(MuxFrame {
            stream_id: 5,
            kind: MuxFrameKind::Fin,
            payload: Vec::new(),
        });
        scheduler.drain_control(&pool);
        assert_eq!(scheduler.next_frame().unwrap().kind, MuxFrameKind::Open);
        assert_eq!(scheduler.next_frame().unwrap().kind, MuxFrameKind::Fin);
        assert!(scheduler.queues.is_empty());
        uplink
            .control
            .try_send(ClientUplinkControl::PurgeAndReset(5))
            .unwrap();
        scheduler.drain_control(&pool);
        let reset5 = scheduler.next_frame().unwrap();
        assert_eq!((reset5.stream_id, reset5.kind), (5, MuxFrameKind::Reset));
    }

    #[tokio::test(start_paused = true)]
    async fn client_mux_writer_engages_link_bound_fair_batch_cap_on_slow_socket_write() {
        struct PacedRecordingWriter {
            delay: Duration,
            batch_lens: Arc<std::sync::Mutex<Vec<usize>>>,
        }
        impl LegWriter for PacedRecordingWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                sleep(self.delay).await;
                self.batch_lens.lock().unwrap().push(bytes.len());
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let batch_lens = Arc::new(std::sync::Mutex::new(Vec::new()));
        let max_payload = MuxFrame::max_payload_len(padded_codec(0x77).max_plaintext_len());

        // Wait 15 ms per socket write (>= CLIENT_MUX_LINK_BOUND_WAIT = 10 ms):
        // Batch 1 is unthrottled (exceeds 64 KiB); wait triggers link-bound mode;
        // subsequent batches are capped to ~64 KiB (~4 full records + headers).
        let (uplink, mut scheduler) = client_mux_uplink(8, 24);
        let (s_tx, s_rx) = uplink.new_byte_stream_channel(None);
        uplink
            .control
            .try_send(ClientUplinkControl::Open {
                frame: MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Open,
                    payload: vec![0xaa; max_payload],
                },
                data_rx: s_rx,
            })
            .unwrap();
        // Pre-populate batch 1 with 6 frames (~96 KiB) and let writer seal it first.
        for i in 0..5_u8 {
            s_tx.try_reserve().unwrap().send(MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload: vec![i; max_payload],
            });
        }
        scheduler.drain_control(&MuxPayloadPool::with_capacity(max_payload));
        let writer = tokio::spawn(client_mux_writer_loop(
            PacedRecordingWriter {
                delay: Duration::from_millis(15),
                batch_lens: Arc::clone(&batch_lens),
            },
            padded_codec(0x77),
            scheduler,
            CoverTrafficProfile::from_config(TrafficConfig::default()),
            77,
            MuxPayloadPool::with_capacity(max_payload),
            Arc::new(MuxCarrierHealth::new()),
            Duration::from_secs(5),
            ClientRelayLimits::STANDARD,
        ));

        // Let batch 1 write complete (15 ms simulated wait -> activates link-bound mode).
        tokio::time::sleep(Duration::from_millis(20)).await;
        for i in 0..12_u8 {
            s_tx.send(MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload: vec![i; max_payload],
            })
            .await
            .unwrap();
        }
        drop(s_tx);
        drop(uplink);
        writer.await.unwrap().unwrap();

        let lens = batch_lens.lock().unwrap();
        assert!(
            lens.len() >= 3,
            "link-bound fair batching must split 192 KiB into multiple <=~64 KiB batches, got {lens:?}"
        );
        assert!(
            lens[0] > CLIENT_MUX_FAIR_BATCH_BYTES + 16_384,
            "initial unthrottled batch should exceed fair cap: {lens:?}"
        );
        for &len in &lens[1..] {
            // At most 5 full sealed records (~82 KiB: 1st frame + up to 4 frames crossing 64 KiB).
            assert!(
                len <= CLIENT_MUX_FAIR_BATCH_BYTES + 2 * (max_payload + 64),
                "link-bound batch must stay near 64 KiB fair cap, got {len} in {lens:?}"
            );
        }
    }
}

#[cfg(test)]
#[path = "runtime_security_tests.rs"]
mod runtime_security_tests;
