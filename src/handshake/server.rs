use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    task::Poll,
    time::Duration,
};

use rand::{
    rngs::{OsRng, StdRng},
    Rng, RngCore, SeedableRng,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{
        tcp::{OwnedReadHalf, OwnedWriteHalf},
        TcpListener, TcpStream,
    },
    sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore, SemaphorePermit, TryAcquireError},
    task::JoinSet,
    time::{sleep, sleep_until, timeout, timeout_at, Instant},
};
use zeroize::{Zeroize, Zeroizing};

use super::queue_heap::{charge, try_charge, Charged};
use super::source_limit::{SourceLimiter, SourcePermit};
use super::transcript::{hrr_transcript_hash, transcript_hash};
use crate::protocol::command::MUX_CARRIER_SUSPECT_AFTER;

use crate::{
    config::{
        decode_base64_secret, decode_key32_secret, AllowedTarget, Config, ConfigError,
        DataAeadPolicy, Mode, Nat64Prefix, SecretSource, ServerConfig, TcpMuxRecordProfile,
        TrafficConfig, UdpConfig,
    },
    crypto::{
        auth::{
            derive_server_auth_key_from_shared, recover_stateful_auth_material_from_parsed,
            verify_masked_stateful_client_hello_auth_with_parsed_material, AuthError, ClientAuth,
        },
        frodo,
        identity::{self, IdentityError},
        parallel,
        pq::{self, PqError, PqMode},
        replay::{
            current_unix_timestamp, ReplayCache, ReplayCacheError, ReplayEntry,
            ReplayInsertOutcome, DEFAULT_REPLAY_WINDOW_SECS,
        },
        session::{
            derive_server_keys_from_shared, expand_epoch_keys, x25519_public_from_private,
            x25519_shared_secret, AeadCodec, CipherSuite, SessionError, SessionKeys, X25519KeyPair,
        },
    },
    protocol::{
        command::{
            ConnectRequest, ConnectRequestError, FramedChunk, FramedChunkError, FramedReassembler,
            MuxFrame, MuxFrameError, MuxFrameKind, MuxFrameRef, MuxPayloadPool, PqRekeyError,
            PqRekeyRequest, ServerIdentityChunk, ServerIdentityChunkError, ServerIdentityProof,
            ServerIdentityProofError, ServerKeyExchange, ServerKeyExchangeError, SpeedTestAck,
            SpeedTestRequest, SpeedTestRequestError, UdpAssociateRequest, UdpAssociateStatus,
            MUX_PAYLOAD_POOL_DEFAULT_MAX,
        },
        data::{
            max_plaintext_len, relay_read_buffer_len, DataRecordCodec, DataRecordError,
            SealedRecord, CLIENT_TO_SERVER_AAD, QUIC_RELAY_DONE_MARKER, RELAY_IDLE_CLOSE_CODE,
            SERVER_TO_CLIENT_AAD, SPEED_QUIC_DONE_MARKER,
        },
    },
    tls::{
        client_hello::parse_client_hello,
        record::{
            change_cipher_spec, log_record_read, parse_header, read_record,
            BufferedTlsRecordReader, TlsRecordReader, TLS_CONTENT_ALERT, TLS_HEADER_LEN,
        },
        server_hello::{
            is_compat_change_cipher_spec, parse_server_hello, parse_server_hello_records,
            ServerHello, ServerHelloError, ServerHelloReassembly, MAX_CHANGE_CIPHER_SPEC_RECORDS,
        },
    },
    traffic::{
        BulkFeedbackCadence, CoverTrafficProfile, PaddingProfile, TimingProfile, TrafficError,
    },
    transport::{
        leg::{
            log_mux_session_end, write_batch_with_read_ahead, H3DataFrameLegReader,
            H3DataFrameLegWriter, LegReader, LegWriter, MuxSessionEnd, TcpLegReader, TcpLegWriter,
        },
        tcp::{
            connect_tuned_tcp_any, connect_tuned_tcp_host, has_unsent_data, is_fd_exhaustion_error,
            is_transient_accept_error, min_rtt, resolve_tcp_host, server_relay_limits,
            try_enter_kernel_splice_relay, tune_tcp_stream, KernelSpliceSlot, MIN_FALLBACK_POOL,
        },
        udp::{quic::endpoint::ZeroRttKeys, zero_rtt::ReplayCacheGuard},
    },
    util::wipe::{wipe, wipe_vec, WipeOnDrop},
};

/// Fixed timeout for origin-facing handshake operations (dialing the camouflage
/// origin and reading its ServerHello). These gate genuine origin work, so they
/// stay constant -- jittering them would only add latency to legitimate clients.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// Floor for the client-facing wait on the first record. A real client sends its
/// ClientHello immediately, so only a slow/absent client (a probe or a broken
/// connection) ever reaches this; the floor matches the previous fixed value so
/// no legitimate client is given less time than before.
const FIRST_RECORD_WAIT_FLOOR: Duration = Duration::from_secs(8);
/// Upward jitter added to [`FIRST_RECORD_WAIT_FLOOR`] per connection. This does
/// not hide the give-up entirely -- the 8s floor is still the minimum a patient
/// prober converges to over many silent probes -- but it raises measuring the
/// wait from a single shot to a multi-sample minimum. Only ever extends the wait.
const FIRST_RECORD_WAIT_JITTER: Duration = Duration::from_secs(7);
/// How long a freshly accepted connection may stay silent before we speculatively
/// dial the camouflage origin (#197).
///
/// # What this fixes
///
/// The give-up wait above is client-facing, but it used to also gate when the
/// origin was *dialed*: a silent prober's connection sat locally for 8-15s and
/// only then established the origin connection, so the origin's own idle clock
/// started 8-15s late and the observed close landed at `8-15s + origin_idle` —
/// an additive offset against connecting to the bare origin, and the one close-
/// timing signal a keyless prober could converge on.
///
/// Pre-dialing decouples the two: the origin connection (and therefore the
/// origin's idle clock) starts at ~this delay, while the client-facing read keeps
/// its FULL [`FIRST_RECORD_WAIT_FLOOR`] + jitter budget. A silent probe's close
/// now lands at `~PREDIAL + origin_idle`, overlapping the bare-origin baseline.
///
/// # Why a delay at all rather than dialing on accept
///
/// A legitimate client's ClientHello arrives in the same flight as the handshake
/// ACK, so it is essentially always present within this window; gating on it
/// keeps ParallaX from opening (and immediately discarding) an origin connection
/// for every authenticated session, which would multiply load on the camouflage
/// origin for no anti-probing gain. The delay is deliberately far above a normal
/// LAN/WAN delivery gap and far below the give-up floor.
///
/// # Residual
///
/// Two, both bounded and documented rather than hidden:
///
/// 1. This delay itself is still additive (~150ms vs the 8-15s it replaces).
/// 2. An origin whose own idle timeout is SHORTER than the give-up wait would be
///    closed by us at the give-up instead of at its own close time. Real
///    camouflage origins sit far above it (nginx `ssl_handshake_timeout`
///    defaults to 60s), so this does not arise in practice, and where it did the
///    offset would be no worse than today's.
const FIRST_RECORD_PREDIAL_DELAY: Duration = Duration::from_millis(150);
/// Pure resource backstop for the camouflage relay idle cap -- NOT an
/// anti-probing measure. A legitimate relay resets it on every byte and a real
/// origin/client drives the close first, so this fires only on a deliberately
/// silent connection (a probe). Jittering it was theater: the floor, not the
/// ceiling, is the value a silent prober converges to, and a uniform band is
/// itself a synthetic signature no real origin produces. It is set high so
/// ParallaX rarely originates the close at all; genuinely matching an origin's
/// idle policy is an operational/Phase-3 concern. The *number* of concurrent
/// holds at this length is bounded by `relay_connection_limit`; the 600s length
/// itself is a deliberate fixed backstop -- a 5x raise from the prior 120s that
/// trades a longer fd hold on silent probes for fewer ParallaX-originated closes.
const FALLBACK_IDLE_TIMEOUT_FLOOR: Duration = Duration::from_secs(600);
/// Upward jitter on the idle backstop (M-3). In the all-silent corner case (the
/// origin never closes first, so ParallaX is the side that originates the close),
/// a fixed, round ~600.000s close is a synthetic signature no real origin
/// produces and is observable by a single long-lived silent probe. Jittering the
/// backstop into [600s, 660s] per connection removes that fixed tell;
/// `jittered_timeout` adds a uniform [0, jitter] grace over the floor.
const FALLBACK_IDLE_TIMEOUT_JITTER: Duration = Duration::from_secs(60);

/// Bounds concurrent cap-shed fallback relays (H-1). When the per-source or global
/// connection cap rejects a connection we must still look like the origin (relay
/// its ServerHello) rather than emit a bare ServerHello-less FIN, which a prober
/// could use to count our cap. Cap-shed relays draw from this SEPARATE budget
/// (the main slots are already exhausted). This hard concurrency ceiling — NOT a
/// tightened idle bound — is the real anti-amplification backstop: it bounds the
/// number of concurrent cap-shed origin connections regardless of flood volume, so
/// each relay can use the SAME idle distribution as a healthy splice
/// ([`fallback_idle_timeout`], [600s, 660s]).
/// Unifying the idle band (vs. the prior tight [10s, 90s] band, which was disjoint
/// from the healthy [600s, 660s] band and thus a probe-separable "box at cap" state
/// tell) is what keeps a cap-shed close's IDLE TIME indistinguishable from a healthy
/// one (a pre-existing handshake-start dial-RTT difference is separate and unchanged).
/// Cap-shed relays always use userspace, including on Linux: two fds each, reserved
/// by the server's connection budget, without splice pipes/clones or native
/// per-relay threads.
/// Admission happens before spawning, so the budget also bounds waiting readers
/// and lingering closes. When full, the relay idle for longest gives its slot to
/// the new connection, as nginx closes idle connections when it runs out of them.
/// [`run`] adds the slots that the host allows beyond [`MIN_FALLBACK_POOL`].
static CAP_SHED_FALLBACK_SLOTS: Semaphore = Semaphore::const_new(MIN_FALLBACK_POOL);

/// Holders of the slots above, for finding the one idle for longest.
static FALLBACK_RELAYS: Mutex<Vec<Arc<FallbackRelay>>> = Mutex::new(Vec::new());

/// Orders the activity of those relays.
static FALLBACK_CLOCK: AtomicU64 = AtomicU64::new(0);

/// No relay is evicted before this age, so that the origin can answer it. Without it,
/// a burst larger than the pool would have its connections evict each other unanswered.
const FALLBACK_MIN_AGE: Duration = Duration::from_millis(250);

/// How long a connection waits for the slot of a relay it has evicted.
const FALLBACK_EVICTION_LIMIT: Duration = Duration::from_millis(100);

/// Replayed-ClientHello close is detected only AFTER the full PQ exchange, so a
/// replay's teardown lands at a near-fixed moment in the handshake (no server PQ
/// response, then FIN) that a holder of the deployment PSK who recorded a genuine
/// client could time to confirm it was flagged as a replay (M-5). This residual is
/// invisible to a keyless censor (a non-PSK peer never reaches this arm; it splices
/// at the first record), so the bar is already very high — but to blur the one
/// measurable signal that remains, hold the connection for a WIDE jittered delay
/// before the graceful FIN, drawn from `[0, jitter]` so there is no fixed lower edge
/// that itself becomes a new constant. The connection is otherwise inert during the
/// wait (nothing is forwarded to the origin, unlike a relay), so there is no
/// origin-side DoS-amplification cost — it is a local socket held a little longer,
/// and replays are rare by construction.
const REPLAY_CLOSE_DELAY_FLOOR: Duration = Duration::from_secs(0);
const REPLAY_CLOSE_DELAY_JITTER: Duration = Duration::from_secs(60);

/// Admitted connections that fall back while the pool above is full and therefore
/// keep their connection slot. Holds half of the listener's connection limit, set
/// at startup: probes from many sources may fill that half, never the other one,
/// which stays with clients that authenticate.
static ADMITTED_FALLBACK_SLOTS: OnceLock<Semaphore> = OnceLock::new();

struct FallbackRelay {
    since: Instant,
    last_active: AtomicU64,
    evicted: Notify,
}

impl FallbackRelay {
    fn touch(&self) {
        let now = FALLBACK_CLOCK.fetch_add(1, Ordering::Relaxed);
        self.last_active.store(now, Ordering::Relaxed);
    }
}

/// RAII slot for a cap-shed fallback relay; releases the budget on drop.
struct CapShedFallbackSlot {
    relay: Arc<FallbackRelay>,
    _permit: SemaphorePermit<'static>,
}

impl CapShedFallbackSlot {
    fn new(permit: SemaphorePermit<'static>) -> Self {
        let relay = Arc::new(FallbackRelay {
            since: Instant::now(),
            last_active: AtomicU64::new(0),
            evicted: Notify::new(),
        });
        relay.touch();
        fallback_relays().push(Arc::clone(&relay));
        Self {
            relay,
            _permit: permit,
        }
    }

    /// Drives `relay` until it ends or a new connection needs its slot. Only its
    /// sockets and timers wake it, so it is idle from one poll to the next.
    async fn run<F: Future>(self, relay: F) -> Option<F::Output> {
        tokio::pin!(relay);
        tokio::select! {
            biased;
            () = self.relay.evicted.notified() => None,
            output = std::future::poll_fn(|cx| {
                self.relay.touch();
                relay.as_mut().poll(cx)
            }) => Some(output),
        }
    }
}

impl Drop for CapShedFallbackSlot {
    fn drop(&mut self) {
        fallback_relays().retain(|relay| !Arc::ptr_eq(relay, &self.relay));
    }
}

fn fallback_relays() -> std::sync::MutexGuard<'static, Vec<Arc<FallbackRelay>>> {
    FALLBACK_RELAYS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Takes a cap-shed fallback slot if the budget allows, else `None`.
fn try_enter_cap_shed_fallback() -> Option<CapShedFallbackSlot> {
    CAP_SHED_FALLBACK_SLOTS
        .try_acquire()
        .ok()
        .map(CapShedFallbackSlot::new)
}

/// Takes a cap-shed fallback slot, if need be from the relay idle for longest. `None`
/// if the pool is full of connections that have only just arrived.
async fn enter_cap_shed_fallback() -> Option<CapShedFallbackSlot> {
    let permit = CAP_SHED_FALLBACK_SLOTS.acquire();
    tokio::pin!(permit);
    tokio::select! {
        biased;
        permit = &mut permit => return permit.ok().map(CapShedFallbackSlot::new),
        // Only now, with this connection in the queue: else the slot this frees could
        // go to another one, and the accept loop would wait for a relay that stays.
        () = std::future::ready(()) => evict_longest_idle_fallback()?,
    }
    // An evicted relay leaves as soon as it is polled. The limit keeps the accept loop
    // from ever depending on that.
    let permit = timeout(FALLBACK_EVICTION_LIMIT, permit).await.ok()?;
    permit.ok().map(CapShedFallbackSlot::new)
}

/// Ends the relay idle for longest. `None` if all have only just arrived.
fn evict_longest_idle_fallback() -> Option<()> {
    let now = Instant::now();
    let mut relays = fallback_relays();
    let longest_idle = (0..relays.len())
        .filter(|&relay| now.duration_since(relays[relay].since) >= FALLBACK_MIN_AGE)
        .min_by_key(|&relay| relays[relay].last_active.load(Ordering::Relaxed))?;
    let relay = relays.swap_remove(longest_idle);
    drop(relays);
    relay.evicted.notify_one();
    Some(())
}

#[cfg(test)]
fn active_cap_shed_fallbacks() -> usize {
    MIN_FALLBACK_POOL - CAP_SHED_FALLBACK_SLOTS.available_permits()
}
const SERVER_IDENTITY_CHUNK_MIN_DELAY: Duration = Duration::from_millis(45);
// The client's residual-skip byte budget, mirrored here only for the
// operator-facing warning logged when the forward cap is reached. Bound to the
// shared constant so it can never drift from the client's actual budget again
// (the 16-vs-64 record and 64-records-vs-~1MiB unit high-RTT handshake-failure
// bugs).
const CLIENT_RESIDUAL_CAMOUFLAGE_BYTE_BUDGET: usize = super::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES;
/// Cap on the CLIENT's camouflage records read before its ParallaX PQ rekey
/// arrives (the client->fallback direction; the fallback->client direction is
/// byte-capped, see [`PRE_PQ_FALLBACK_FORWARD_BYTE_LIMIT`]). A legitimate client
/// emits only a handful of camouflage records before its PQ record, so 64 is far
/// above any real client flight while still bounding an abusive unbounded
/// client->fallback stream. Bound to the shared
/// [`super::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_RECORDS`].
const PRE_PQ_FALLBACK_FORWARD_RECORD_LIMIT: usize = super::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_RECORDS;
/// How long after the client's last record its PX1Q may still arrive once the
/// origin has closed. A client sends PX1Q about one round trip after its Finished,
/// or 1.5 s after its request if no SETTINGS arrive, so this covers a slow link. See
/// [`PrePqExchange::px1q_deadline`].
pub(crate) const PX1Q_AFTER_ORIGIN_CLOSE_GRACE: Duration = Duration::from_secs(2);
/// An encrypted TLS 1.3 alert: header, two alert bytes, inner type and AEAD tag.
const TLS13_ALERT_RECORD_LEN: usize = TLS_HEADER_LEN + 2 + 1 + 16;
/// Byte ceiling on the origin->client camouflage forward in the authenticated
/// pre-PQ phase (D5). That direction now forwards the origin's bytes VERBATIM —
/// preserving its native TCP segmentation — instead of re-framing each TLS record
/// into its own write (a "one record, one segment" shape that no direct-to-origin
/// connection and no `relay_fallback` byte pump produces, making the authenticated
/// splice separable from both). Because the forward is byte-oriented now, the
/// cap is byte-oriented too: ~1 MiB (64 full-size records) comfortably covers a
/// *full* fragmented TLS 1.3 server handshake flight (ServerHello,
/// EncryptedExtensions, a possibly large, heavily fragmented Certificate chain,
/// CertificateVerify, Finished); the client only sends its PQ record once
/// that flight completes its Safari TLS camouflage, so a ceiling smaller than
/// the origin's flight deadlocks the session (the server stops forwarding, the
/// client keeps waiting). The CLIENT enforces the SAME byte budget on the
/// reassembled record stream (both are bound to
/// [`super::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES`] — see its doc for why the
/// two ends must share a unit), and the forward's final read is capped at the
/// remaining budget so this end can never overshoot what the client tolerates.
const PRE_PQ_FALLBACK_FORWARD_BYTE_LIMIT: usize = super::MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_BYTES;
/// Keep room inside the shared ceiling to finish one origin record at cutover.
const PRE_PQ_ORIGIN_RECORD_RESERVE: usize =
    TLS_HEADER_LEN + crate::tls::record::MAX_TLS_RECORD_PAYLOAD + 256;
const PRE_PQ_FALLBACK_STREAM_BYTE_LIMIT: usize =
    PRE_PQ_FALLBACK_FORWARD_BYTE_LIMIT - PRE_PQ_ORIGIN_RECORD_RESERVE;
/// Ceiling on download frames one mux connection may hold queued toward the
/// client, summed over its substreams: each substream gets an equal share (see
/// [`server_mux_downlink`]), so the per-connection memory bound is the one the
/// old single shared FIFO had — but no substream ever queues behind another's.
const SERVER_MUX_DOWNLINK_FRAMES: usize = 1024;
/// Clamp on a single substream's own download queue. The upper bound also caps
/// how far a bulk stream can run ahead of its own later frames (~256 KiB).
const SERVER_MUX_STREAM_DOWNLINK_MIN: usize = 4;
const SERVER_MUX_STREAM_DOWNLINK_MAX: usize = 16;
/// Depth of the ordered reader->writer control channel (substream registrations,
/// purges, and Resets for queue-less substreams). A full channel back-pressures
/// the reader exactly as the old shared frame channel did.
const SERVER_MUX_CONTROL_CHANNEL: usize = 1024;
/// Payload budget of one mux write while the client link is the bottleneck. Once
/// a batch is sealed its order is fixed, so a newly active substream can wait
/// behind up to one whole batch: small batches keep that wait short on a slow
/// link, where they cost no throughput (the link, not the CPU, is the limit).
const SERVER_MUX_FAIR_BATCH_BYTES: usize = 64 * 1024;
/// A mux write that waits at least this long for socket space means the client
/// link is the bottleneck; the writer then uses fair-sized batches for
/// `SERVER_MUX_LINK_BOUND_HOLD`. Fair batches matter below ~20 MB/s, where a
/// full batch would hold other substreams back by 50ms+ per round trip and even
/// a fair batch waits far longer than this. Faster links, and the CPU-bound
/// loopback benchmark (whose brief stalls a smaller threshold mistook for a slow
/// link, costing ~10% of 8-stream throughput), keep the full
/// `SERVER_MUX_FRAME_BATCH_LIMIT` batches that let the crypto pool fan out.
const SERVER_MUX_LINK_BOUND_WAIT: Duration = Duration::from_millis(10);
const SERVER_MUX_LINK_BOUND_HOLD: Duration = Duration::from_secs(1);
/// Server-side ceilings on an authenticated speed-test request. The on-wire
/// format permits arbitrary u64 byte counts and a u16 sample count; without a
/// server-enforced bound a malicious authenticated client can request terabytes
/// of generated download or a never-ending upload, pinning bandwidth/CPU and a
/// connection slot. The CLI's own requests are orders of magnitude below these.
const MAX_SPEED_TEST_BYTES_PER_PHASE: u64 = 1024 * 1024 * 1024; // 1 GiB
const MAX_SPEED_TEST_SAMPLES: u16 = 32;
/// Aggregate ceiling across all phases (2x warmup + sample_count x (download +
/// upload)). The per-phase caps alone still permit tens of GiB of generated +
/// decrypt work per request; this bounds the whole request. The legitimate CLI
/// totals well under 30 MiB, far below this.
const MAX_SPEED_TEST_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB
const SERVER_MUX_FRAME_BATCH_LIMIT: usize = 64;
/// Backstop on one server->client mux write window (at most ~1 MiB, so >=17 KiB/s
/// never trips it): mirrors `CLIENT_MUX_WRITE_STALL_TIMEOUT` so a silently dead
/// or non-reading client sheds in 60s instead of pinning target sockets and
/// admission slots for the full 600–660s idle backstop.
const SERVER_MUX_WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Hard cap on concurrent mux substreams per authenticated connection. Excess
/// `Open` frames are answered with `Reset` and never establish an outbound
/// connection. The fd-based carrier limit reserves this many target sockets,
/// using the lower of this cap and the server's configured stream count. Enforced by
/// the server on its own terms rather than trusting the client's advertised
/// `max_concurrent_streams`.
const SERVER_MUX_MAX_STREAMS: usize = 256;
/// Cap on the ciphertext bytes batched per mux read before opening, bounding
/// scratch memory while leaving enough records for the crypto pool to fan out.
const MUX_OPEN_BATCH_BYTES: usize = 1024 * 1024;

/// What one mux session may hold outside its queues, which [`queue_heap`] counts: the
/// batch being opened and the one being written, each sealed and in plaintext, its
/// pooled buffers, and the read each stream has under way.
///
/// [`queue_heap`]: super::queue_heap
const fn mux_session_heap(max_streams: usize) -> usize {
    let records = 2 * SERVER_MUX_FRAME_BATCH_LIMIT + MUX_PAYLOAD_POOL_DEFAULT_MAX + max_streams;
    2 * MUX_OPEN_BATCH_BYTES + records * crate::tls::record::MAX_TLS_RECORD_PAYLOAD
}
/// Max consecutive zero-length (padding-only) upload records tolerated before
/// the speed-test upload phase tears the connection down, so a client streaming
/// only empty records cannot loop forever (the per-read idle timeout resets on
/// every record and so never fires under that input).
const MAX_CONSECUTIVE_EMPTY_UPLOAD_RECORDS: u32 = 1024;
/// Phase-level cap on the TOTAL zero-length records the upload phase tolerates,
/// counted cumulatively and never reset. The consecutive cap above is reset by
/// any progress-bearing record, so a client alternating a burst of empty records
/// with a single 1-byte data record keeps both that cap AND the per-read idle
/// timeout from ever firing, pinning the connection slot for ~`bytes` 1-byte
/// iterations. This cumulative cap bounds that input regardless of interleaving.
/// A legitimate upload carries its bytes in full ~16 KiB records and emits
/// essentially no empty records, so this is orders of magnitude above any honest
/// value while keeping the abusive case strictly bounded.
const MAX_TOTAL_EMPTY_UPLOAD_RECORDS: u64 = 256 * 1024;
/// Minimum sustained upload throughput (bytes/sec) the speed-test upload phase
/// requires once past the startup grace below. This is the backstop that actually
/// bounds the connection-slot hold: the empty-record caps above only bound
/// padding-only amplification, and the per-read idle timeout resets on EVERY
/// record, so a client dribbling a single small data record every ~599 s keeps
/// every other backstop from firing while pinning a slot/permit/fds for
/// `bytes / (tiny rate)` ~= unbounded wall-clock time. Enforcing a floor on the
/// average rate collapses that to a bounded `bytes / MIN_RATE` worst case.
///
/// Sized far below any honest client: a real speed test saturates the link (even
/// a badly congested mobile uplink moves tens of KiB/s+, and the CLI's own phases
/// are 1-4 MiB finishing in seconds at multi-MiB/s). 4 KiB/s (~32 kbit/s) is
/// slower than any useful measurement, so the floor only ever trips deliberate
/// trickle abuse — zero false-reject for legitimate uploads.
const MIN_UPLOAD_BYTES_PER_SEC: u64 = 4 * 1024;
/// Startup grace before the throughput floor is enforced: absorbs connection
/// ramp-up (TCP slow-start, RTT warmup, the first small records) so a slow START
/// is never mistaken for a trickle. The floor is checked only after this elapses.
const UPLOAD_RATE_GRACE: Duration = Duration::from_secs(15);

static NEXT_SERVER_CONNECTION_ID: AtomicU64 = AtomicU64::new(1);

/// Test-only publication of the server's retained QUIC fast-plane endpoint so a
/// mid-relay reset test can kill the fast plane in flight and assert a clean
/// teardown. Set to the accepted connection's `Endpoint` on the Verified+enabled
/// retain path (the hand-rolled `Connection` is not cloneable; closing the
/// endpoint closes its single relay connection, which is what the test needs).
/// Not compiled in release.
#[cfg(test)]
static RETAINED_QUIC_CONN_FOR_TEST: Mutex<Option<crate::transport::udp::quic::endpoint::Endpoint>> =
    Mutex::new(None);

/// Test-only counter of X25519 DH ops performed on the inbound-decision path, used
/// to assert the rejection path's DH count is input-independent (M-2). Not
/// compiled in release.
#[cfg(test)]
static REJECT_DH_OPS: AtomicUsize = AtomicUsize::new(0);

/// Fixed synthetic PSK used only to build the reject-path ballast context below.
/// It never touches a real connection: it masks/authenticates a throwaway
/// ClientHello whose verification work the reject arms replay. Using a constant
/// (not the live PSK) keeps the context a pure `OnceLock` and keeps the real PSK
/// out of the ballast code path entirely.
const REJECT_BALLAST_PSK: &[u8] = b"parallax reject-path ballast psk (not a real secret)";

/// Pre-built, read-only inputs that let the reject path replay the EXACT recover +
/// derive + verify crypto the `recover==Some` auth-fail arm runs — by calling the
/// SAME real functions on a fixed, legitimately-masked synthetic ClientHello,
/// rather than hand-mirroring each step. Built once per process.
struct RejectBallastCtx {
    record: Vec<u8>,
    parsed: crate::tls::client_hello::ClientHello,
    /// X25519(ballast_server_static, record_tls_key_share) — the mask-slot shared
    /// secret `recover` needs, precomputed so the ballast performs NO X25519 (the
    /// reject arms' DH op-count parity is owned by the `dh()` ballast calls).
    mask_ecdh: [u8; 32],
    /// X25519(ballast_server_static, recovered_parallax_public) — the auth-slot
    /// shared secret the HKDF auth-key derivation consumes, likewise precomputed.
    auth_shared: [u8; 32],
}

/// Build the ballast context, or `None` if the synthetic ClientHello could not be
/// produced/parsed (treated as "ballast unavailable" — the reject path then simply
/// performs no replay; it never changes the decision, only the timing).
fn build_reject_ballast_ctx() -> Option<RejectBallastCtx> {
    let server = X25519KeyPair::generate();
    let session = crate::tls::safari27::Safari27TlsCamouflage
        .start(
            "ballast.example".to_owned(),
            REJECT_BALLAST_PSK,
            &server.public,
        )
        .ok()?;
    let record = session.client_hello_bytes().to_vec();
    let parsed = parse_client_hello(&record).ok()?;
    let tls_key_share = parsed.x25519_key_share?;
    let mask_ecdh = x25519_shared_secret(&server.private, &tls_key_share);
    // Recover the embedded ParallaX ephemeral so we can precompute the auth-slot
    // shared secret the real verify path's HKDF would consume.
    let material = recover_stateful_auth_material_from_parsed(
        &record,
        REJECT_BALLAST_PSK,
        &mask_ecdh,
        &parsed,
    )
    .ok()??;
    let auth_shared = x25519_shared_secret(&server.private, &material.x25519_public);
    Some(RejectBallastCtx {
        record,
        parsed,
        mask_ecdh,
        auth_shared,
    })
}

/// Replay the `recover==Some` auth-fail crypto budget (recover + auth-key HKDF +
/// verify HMAC/compare/ClientAuth-build) so the no-key_share and recover==None
/// reject shapes are wall-clock indistinguishable from the auth-fail shape.
///
/// It calls the SAME real functions the auth-fail arm calls, on a fixed
/// synthetic ClientHello, so there is nothing to keep in sync and no
/// data-dependent branch — and it performs NO X25519 (DH op-count parity is
/// already owned by the reject arms' `dh()` ballast). Verifying the dudect gate
/// in `mod tests` proves the residual cross-shape timing is at the noise floor.
///
/// If the context failed to build (see `build_reject_ballast_ctx`), this is a
/// no-op: the security decision is unchanged, only the timing-equalisation is
/// skipped on that (degenerate, never-in-practice) platform.
fn reject_path_constant_work() {
    static CTX: OnceLock<Option<RejectBallastCtx>> = OnceLock::new();
    let Some(ctx) = CTX.get_or_init(build_reject_ballast_ctx) else {
        return;
    };
    let Ok(Some(material)) = recover_stateful_auth_material_from_parsed(
        &ctx.record,
        REJECT_BALLAST_PSK,
        &ctx.mask_ecdh,
        &ctx.parsed,
    ) else {
        return;
    };
    let Ok(auth_key) = derive_server_auth_key_from_shared(REJECT_BALLAST_PSK, &ctx.auth_shared)
    else {
        return;
    };
    let auth = verify_masked_stateful_client_hello_auth_with_parsed_material(
        &ctx.record,
        auth_key.as_slice(),
        &material,
        &ctx.parsed,
    );
    std::hint::black_box(&auth);
}

/// Test-only counter of how many times `server_download_loop` took the saturated
/// read-ahead (pipeline) branch, so a regression test can prove a short/non-bulk
/// flow stays on the serial branch (counter unchanged) while a saturating bulk
/// flow engages the pipeline (counter advances). Not compiled in release.
#[cfg(test)]
static DOWNLOAD_READ_AHEAD_ENGAGED: AtomicU64 = AtomicU64::new(0);

/// Test accessor for [`RETAINED_QUIC_CONN_FOR_TEST`] so the mid-relay reset e2e
/// (in the client runtime test module) can grab and kill the server's retained
/// QUIC fast plane in flight.
#[cfg(test)]
pub(crate) fn retained_quic_conn_for_test(
) -> &'static Mutex<Option<crate::transport::udp::quic::endpoint::Endpoint>> {
    &RETAINED_QUIC_CONN_FOR_TEST
}

#[derive(Debug, Error)]
pub enum HandshakeServerError {
    #[error("config error: {0}")]
    Config(#[from] ConfigError),
    #[error("server mode requires [server] config")]
    MissingServer,
    #[error("parallax server requires mode = \"server\"")]
    WrongMode,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("ClientHello authentication failed: {0}")]
    Auth(#[from] AuthError),
    #[error("ServerHello parse failed: {0}")]
    ServerHello(#[from] ServerHelloError),
    #[error("handshake timed out")]
    Timeout,
    #[error("outbound TCP connect timed out")]
    OutboundConnectTimeout,
    #[error("fallback ServerHello did not negotiate TLS 1.3")]
    Tls13Required,
    #[error("session key derivation failed: {0}")]
    Session(#[from] SessionError),
    #[error("data record error: {0}")]
    DataRecord(#[from] DataRecordError),
    #[error("traffic shaping error: {0}")]
    Traffic(#[from] TrafficError),
    #[error("connect request error: {0}")]
    ConnectRequest(#[from] ConnectRequestError),
    #[error("speed test request error: {0}")]
    SpeedTestRequest(#[from] SpeedTestRequestError),
    #[error("mux frame error: {0}")]
    MuxFrame(#[from] MuxFrameError),
    #[error("PQ rekey command error: {0}")]
    PqRekey(#[from] PqRekeyError),
    #[error("framed chunk command error: {0}")]
    FramedChunk(#[from] FramedChunkError),
    #[error("server key exchange command error: {0}")]
    ServerKeyExchange(#[from] ServerKeyExchangeError),
    #[error("PQ crypto error: {0}")]
    Pq(#[from] PqError),
    #[error("server identity proof command error: {0}")]
    ServerIdentityProof(#[from] ServerIdentityProofError),
    #[error("server identity chunk command error: {0}")]
    ServerIdentityChunk(#[from] ServerIdentityChunkError),
    #[error("server identity signing failed: {0}")]
    Identity(#[from] IdentityError),
    #[error("replay cache error: {0}")]
    ReplayCache(#[from] ReplayCacheError),
    #[error("missing encrypted connect request and no fixed server.data_target configured")]
    MissingConnectTarget,
    // Unit variant on purpose: the denied target is the client's decrypted
    // destination (host + resolved IP) and must never reach logs via either
    // Display or the derived Debug (the connection-close path renders errors with
    // `error = %err`). Carrying no payload keeps the secret off every error sink.
    #[error("client-selected outbound target is denied by server egress policy")]
    OutboundTargetDenied,
    #[error("blocking crypto task failed: {0}")]
    BlockingTask(#[from] tokio::task::JoinError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundDecision {
    Authenticated(AuthenticatedHello),
    Fallback(FallbackReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedHello {
    pub sni: String,
    /// ParallaX ephemeral X25519 public key carried in ClientHello.random.
    pub x25519_key_share: [u8; 32],
    pub timestamp: u64,
    pub nonce: [u8; 8],
    pub transcript_fingerprint: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallbackReason {
    AuthFailed,
    Replay,
    MissingSni,
    UnauthorizedSni(String),
}

#[derive(Debug)]
pub struct ForwardedServerHello {
    pub raw_record: Vec<u8>,
    pub parsed: ServerHello,
}

#[derive(Debug)]
pub struct AuthenticatedHandshake {
    pub client: TcpStream,
    pub fallback: TcpStream,
    pub client_hello: AuthenticatedHello,
    pub server_hello: ServerHello,
    pub session_keys: SessionKeys,
    pub server_public_key: [u8; 32],
    /// What the client already has of the origin's flight after `server_hello`.
    pub(crate) origin_flight: OriginFlight,
}

struct AuthenticatedInbound {
    hello: AuthenticatedHello,
    x25519_shared_secret: zeroize::Zeroizing<[u8; 32]>,
}

struct PendingReplayEntry {
    cache: Arc<Mutex<ReplayCache>>,
    entry: ReplayEntry,
    source: Option<IpAddr>,
    reserved: bool,
    admission: Option<Arc<OwnedSemaphorePermit>>,
    /// Held until the commit if another connection carried the same hello.
    _copy_slot: Option<SemaphorePermit<'static>>,
}

impl Drop for PendingReplayEntry {
    fn drop(&mut self) {
        if self.reserved {
            match self.cache.try_lock() {
                Ok(mut cache) => cache.release_pending(&self.entry),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    poisoned.into_inner().release_pending(&self.entry)
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    let cache = Arc::clone(&self.cache);
                    let entry = self.entry.clone();
                    let admission = self.admission.clone();
                    // A journal operation or concurrent staging may own the cache lock.
                    // Cleanup must not block the async executor behind it.
                    tokio::task::spawn_blocking(move || {
                        let _admission = admission;
                        cache
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .release_pending(&entry)
                    });
                }
            }
        }
    }
}

fn replay_source(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut bytes = v6.octets();
                bytes[6..].fill(0);
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
        },
        other => other,
    }
}

enum ConnectionDecision {
    Authenticated(AuthenticatedInbound),
    Fallback(FallbackReason),
}

#[derive(Debug, PartialEq, Eq)]
enum FirstClientRead {
    Record(Vec<u8>),
    FallbackPrefix(Vec<u8>),
}

/// Process-global stable origin-splice carrier (the shared QUIC `:server.listen`
/// endpoint), built once in [`run`] when `udp.enabled`. `None` (never set) leaves
/// the UDP fast plane on the per-session ephemeral path. A `Mutex` (not a `OnceLock`)
/// so tests that drive [`handle_connection`] directly — bypassing `run`'s startup —
/// can inject a carrier; production sets it exactly once at startup. See
/// [`crate::transport::udp::stable::QuicCarrier`].
static SERVER_QUIC_CARRIER: Mutex<Option<Arc<crate::transport::udp::stable::QuicCarrier>>> =
    Mutex::new(None);

/// Test-only injector for [`SERVER_QUIC_CARRIER`]: lets a test that calls
/// [`handle_connection`] directly supply a stable carrier (production sets it in
/// [`run`]).
#[cfg(test)]
pub(crate) fn set_quic_carrier_for_test(
    carrier: Option<Arc<crate::transport::udp::stable::QuicCarrier>>,
) {
    *SERVER_QUIC_CARRIER
        .lock()
        .expect("quic carrier mutex poisoned") = carrier;
}

/// Drop guard that unregisters a pending UDP `offer_id` from the stable carrier on
/// EVERY scope exit after [`crate::transport::udp::stable::QuicCarrier::register`]
/// (item #3a). Before this, only the probe-timeout arm unregistered, so an early
/// `?` on the offer seal / offer-record write returned first and leaked the
/// oneshot sender in the carrier registry (an unbounded per-failed-negotiation
/// leak). The guard unregisters unconditionally; after a successful handoff the
/// carrier's accept loop has already `remove`d the entry, so this is then a
/// harmless no-op. `unregister` is a synchronous lock+remove, so a `Drop` guard is
/// sufficient (no async-drop needed).
struct OfferRegistrationGuard {
    carrier: Arc<crate::transport::udp::stable::QuicCarrier>,
    offer_id: [u8; 16],
}

impl Drop for OfferRegistrationGuard {
    fn drop(&mut self) {
        self.carrier.unregister(&self.offer_id);
    }
}

/// Keep QUIC cleanup armed through PX1P validation, command dispatch and the
/// relay. A Connection handle's drop does not close its driver state, so every
/// session exit (including `?` and cancellation) needs an explicit close.
struct SessionQuicCloseGuard(Option<crate::transport::udp::quic::endpoint::Connection>);

impl Drop for SessionQuicCloseGuard {
    fn drop(&mut self) {
        if let Some(conn) = &self.0 {
            conn.close(0u32.into(), b"session-ended");
        }
    }
}

/// Bind the stable origin-splice carrier: marker key = the shared PSK + the server's
/// static X25519 private key (the same REALITY static key the TCP plane authenticates
/// with), splice origin = the camouflage origin's UDP `:443` (resolved from
/// `fallback_addr`), and the supplied ticket key and replay guard if 0-RTT is enabled.
/// The carrier binds UDP on `server.listen` so the QUIC port is the same stable port
/// as the TCP face (an HTTP/3 origin shape), not a per-session ephemeral port.
async fn build_quic_carrier(
    server: &crate::config::ServerConfig,
    psk: &[u8],
    private_key: &[u8; 32],
    zero_rtt: Option<ZeroRttKeys>,
    max_udp_payload: usize,
) -> Result<Arc<crate::transport::udp::stable::QuicCarrier>, crate::transport::udp::UdpTransportError>
{
    use crate::transport::udp::UdpTransportError;
    // The camouflage origin's HTTP/3 endpoint: the fallback host on UDP :443.
    let origin_ip = resolve_tcp_host(&server.fallback_addr)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| {
            UdpTransportError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "fallback_addr did not resolve",
            ))
        })?
        .ip();
    let origin = std::net::SocketAddr::new(origin_ip, 443);
    // The fronted domain (host part of fallback_addr) backs the carrier's self-signed
    // cert; our clients accept any cert (trust is the marker + exporter token) and GFW
    // does not inspect QUIC certs, so only the SNI label matters cosmetically.
    let front = server
        .fallback_addr
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(server.fallback_addr.as_str());
    let (cert, key) = crate::transport::udp::endpoint::ephemeral_self_signed(front)?;
    let marker_key = (
        zeroize::Zeroizing::new(psk.to_vec()),
        zeroize::Zeroizing::new(*private_key),
    );
    // Persistent single-use anti-replay for accepted origin-splice markers (issue
    // #74): a sibling `.marker` of the auth-handshake replay cache, keyed by the same
    // PSK, with a window >= the marker freshness window so a captured marker stays
    // replay-protected for as long as it is valid. If the journal cannot be
    // loaded, leave the optional stable carrier disabled.
    let mpath = marker_replay_cache_path(&server.replay_cache_path);
    match mpath.symlink_metadata() {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "marker replay journal must be a regular file",
            )
            .into());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let marker_cache = ReplayCache::load_or_create_authenticated_with_window(
        &mpath,
        server.replay_cache_capacity,
        psk,
        MARKER_REPLAY_WINDOW_SECS,
    )
    .map_err(|err| io::Error::other(format!("marker replay journal unavailable: {err}")))?;
    let marker_replay_guard = Some(Arc::new(
        crate::transport::udp::marker_replay::MarkerReplayGuard::new(marker_cache),
    ));
    let config = crate::transport::udp::server_config_stable(
        cert,
        key,
        zero_rtt,
        marker_key,
        marker_replay_guard,
        origin,
        // The same allowlist the TCP plane authenticates against: a marked QUIC client
        // may only front operator-approved domains; any other SNI splices to the origin.
        server.authorized_sni.clone(),
        max_udp_payload,
    )?;
    if let Some(keys) = &config.zero_rtt {
        crate::process_hardening::protect_secret_bytes(
            "server.quic_ticket_key",
            keys.stek.as_slice(),
        );
    }
    Ok(crate::transport::udp::stable::QuicCarrier::bind(server.listen, config).await?)
}

/// Test-only carrier builder for suites that drive [`handle_connection`] directly
/// (bypassing `run`): decodes the static X25519 private key from `server` and binds
/// a carrier under `psk`, so the UDP fast plane is offered exactly as in production.
#[cfg(test)]
pub(crate) async fn build_quic_carrier_for_test(
    server: &crate::config::ServerConfig,
    psk: &[u8],
) -> Result<Arc<crate::transport::udp::stable::QuicCarrier>, crate::transport::udp::UdpTransportError>
{
    let private_key = decode_key32_secret("server.private_key", server.private_key.as_b64())
        .map_err(|e| crate::transport::udp::UdpTransportError::TlsConfig(e.to_string()))?;
    // This helper binds a cold-start carrier with the default receive cap.
    build_quic_carrier(server, psk, &private_key, None, 0).await
}

/// 0-RTT resumption-ticket lifetime (RFC 8446 §4.6.1): 7 days, matching the
/// Safari-27 NewSessionTicket baseline. The anti-replay window is sized to this so
/// a ticket stays replay-protected for exactly as long as it is valid.
const ZERO_RTT_TICKET_LIFETIME_SECS: u64 = 604_800;
/// Bind the cross-file invariant at compile time: the replay window here must be
/// `>=` the ticket lifetime advertised by the QUIC server (`TICKET_LIFETIME_SECS`
/// in `crate::tls::quic::server`). Ticket expiry is enforced separately by the
/// lifetime check, so a window LONGER than the lifetime is strictly safer (more
/// replay coverage, no downside); only a window SHORTER than the lifetime is a
/// hole — a still-valid ticket would lose replay protection. Mirrors the marker
/// `>=` invariant above.
const _: () = assert!(
    ZERO_RTT_TICKET_LIFETIME_SECS >= crate::tls::quic::TICKET_LIFETIME_SECS as u64,
    "0-RTT replay window must outlast the advertised ticket lifetime"
);

/// The 0-RTT anti-replay cache path: a sibling of the auth-handshake replay cache
/// (so an operator protects one directory), kept distinct because the two caches
/// key different things (auth: handshake transcript fingerprint; 0-RTT: the
/// resumption-ticket digest).
fn zero_rtt_replay_cache_path(auth_cache_path: &std::path::Path) -> std::path::PathBuf {
    let mut name = auth_cache_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("parallax-replay.cache"));
    name.push(".0rtt");
    auth_cache_path.with_file_name(name)
}

fn load_quic_zero_rtt_keys(
    server: &ServerConfig,
    psk: &[u8],
) -> Result<ZeroRttKeys, HandshakeServerError> {
    let cache = ReplayCache::load_or_create_authenticated_with_window(
        zero_rtt_replay_cache_path(&server.replay_cache_path),
        server.replay_cache_capacity,
        psk,
        ZERO_RTT_TICKET_LIFETIME_SECS,
    )?;
    // Bind tickets to this replay guard's lifetime. Its disk writes are deferred,
    // so another process cannot rely on having observed all of its admissions.
    let mut stek = Zeroizing::new([0_u8; 32]);
    OsRng
        .try_fill_bytes(stek.as_mut_slice())
        .map_err(io::Error::other)?;
    Ok(ZeroRttKeys {
        stek,
        guard: Arc::new(ReplayCacheGuard::new(cache)),
    })
}

/// Retention window for the persistent origin-splice marker replay cache (issue #74).
/// MUST be `>=` the marker freshness window (`MARKER_WINDOW_SECS` in
/// `crate::tls::quic::server`) so a captured marker stays replay-protected for at
/// least as long as the server would still accept it.
const MARKER_REPLAY_WINDOW_SECS: u64 = 3600;
/// Bind the cross-file invariant at compile time: if a future change raises the
/// marker freshness window past the replay window, a captured marker would be
/// accepted after it left the replay cache (a validity-tail replay hole). A bare
/// comment cannot catch that drift; this assertion does.
const _: () = assert!(
    MARKER_REPLAY_WINDOW_SECS >= crate::tls::quic::MARKER_WINDOW_SECS,
    "marker replay window must outlast the marker freshness window"
);

/// The marker replay cache path: a sibling `.marker` of the auth-handshake replay
/// cache, kept distinct because it keys the marker `(nonce, timestamp)` rather than a
/// handshake transcript fingerprint or a resumption ticket.
fn marker_replay_cache_path(auth_cache_path: &std::path::Path) -> std::path::PathBuf {
    let mut name = auth_cache_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("parallax-replay.cache"));
    name.push(".marker");
    auth_cache_path.with_file_name(name)
}

/// Creates the replay journal's directory if it is missing, as `plx check`
/// announces. Without it the server would listen and then refuse every
/// authenticated session at its first journal write.
fn create_replay_cache_dir(journal: &std::path::Path) -> io::Result<()> {
    let Some(dir) = journal
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty() && !dir.exists())
    else {
        return Ok(());
    };
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "cannot create replay-cache directory {}: {err}",
                dir.display()
            ),
        )
    })
}

pub async fn run(mut config: Config) -> Result<(), HandshakeServerError> {
    if config.mode != Mode::Server {
        return Err(HandshakeServerError::WrongMode);
    }
    let psk = config.effective_psk()?;
    let mut server = config
        .server
        .take()
        .ok_or(HandshakeServerError::MissingServer)?;
    server.data_aead.validate_for(server.pq_mode)?;
    server.data_aead.validate_transport(config.udp.enabled)?;
    // Server UDP-offer parameters, read in run_authenticated_data_mode to decide
    // whether to offer the UDP fast plane (vs decline) and how long to wait on the
    // probe. Threaded as a cheap-to-clone Arc, mirroring how `traffic` flows down
    // the connection chain.
    let udp = Arc::new(config.udp.clone());
    if udp.enabled {
        tracing::info!(
            probe_timeout_ms = udp.probe_timeout_ms,
            "UDP fast plane ENABLED (experimental): offers a QUIC reliable-stream carrier \
             for the single-Connect relay; requires matched binaries on both ends"
        );
        let reserved = udp.reserved_knobs_in_use();
        if !reserved.is_empty() {
            tracing::warn!(
                reserved = ?reserved,
                "udp config sets RESERVED knobs that this version does not yet honor (no-op)"
            );
        }
    }

    // Install deployment-wide tuning before accepting any connection. First call
    // wins (run() is one-per-process); log if a second run somehow re-sets it.
    if TIMEOUT_TUNING
        .set(TimeoutTuning::from_server_config(&server))
        .is_err()
    {
        tracing::debug!("timeout tuning already set; keeping the first configuration");
    }
    crate::transport::tcp::configure_congestion_control(server.tcp_congestion.as_deref());
    crate::transport::tcp::configure_socket_buffers(
        config.transport.tcp_send_buffer_bytes,
        config.transport.tcp_recv_buffer_bytes,
    );
    // Same idea for the UDP carrier socket (wire-invisible: UDP has no advertised
    // window). Installed only when the fast plane is on; a no-op unless an operator
    // set the buffers, and the override is read at endpoint bind time.
    if udp.enabled {
        crate::transport::udp::quic::endpoint::configure_udp_socket_buffers(
            udp.send_buffer_bytes,
            udp.recv_buffer_bytes,
        );
    }
    let traffic = config.traffic;
    drop(config);
    crate::process_hardening::protect_secret_bytes("runtime.crypto.psk", psk.as_slice());
    let psk = Arc::new(psk);
    create_replay_cache_dir(&server.replay_cache_path)?;
    let replay_cache = Arc::new(Mutex::new(
        ReplayCache::load_or_create_authenticated_with_window(
            &server.replay_cache_path,
            server.replay_cache_capacity,
            &psk,
            replay_freshness_window_secs(),
        )?,
    ));
    let secrets = ServerRuntimeSecrets::decode(&server)?;
    // The shared runtime configuration needs neither source after decoding.
    // Drop the resolved (zeroizing) strings and scrub any directly supplied inline values.
    for source in [&mut server.private_key, &mut server.identity_secret_key] {
        if let SecretSource::Inline(value) = source {
            value.zeroize();
        }
        *source = "".into();
    }
    let server = Arc::new(server);
    // Install the memory-scrape seccomp denylist here: the PSK, replay cache and
    // server identity are loaded (so all key-loading ran unfiltered), and this
    // still precedes the UDP carrier bind below. That matters — `QuicCarrier::bind`
    // immediately spawns an endpoint driver that begins parsing attacker-controlled
    // QUIC Initials, so arming the filter after it left a window in which untrusted
    // input was already being parsed with the scrape/pivot syscalls untrapped.
    // Everything after this point (listener binds, ballast warm, the accept loop)
    // needs none of the denied syscalls. Best-effort by construction (it warns and
    // continues on an old kernel or a blocking container) and never touches the
    // wire, so it cannot introduce an externally observable behavior change.
    crate::process_hardening::install_runtime_sandbox(server.pq_mode == PqMode::High);
    if udp.enabled {
        // A single carrier shares the key and guard across connections. After a
        // restart, tickets from the previous carrier fall back to a full handshake.
        let zero_rtt = match load_quic_zero_rtt_keys(&server, &psk) {
            Ok(keys) => Some(keys),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "0-RTT ticket key or replay cache unavailable; UDP fast plane stays cold-start (1-RTT only)"
                );
                None
            }
        };
        // Bind the process-wide stable origin-splice carrier on the server's listen
        // address (UDP), with the ticket key and replay guard if available. It marker-
        // terminates authenticated clients and splices every other Initial verbatim
        // to the camouflage origin's UDP :443, so the stable QUIC port mirrors the
        // real origin to an active prober. If carrier startup fails, the server
        // continues to relay over TCP.
        match build_quic_carrier(
            &server,
            psk.as_slice(),
            secrets.private_key(),
            zero_rtt,
            udp.effective_max_udp_payload(),
        )
        .await
        {
            Ok(carrier) => {
                *SERVER_QUIC_CARRIER
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(carrier);
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "stable QUIC carrier unavailable; relaying over TCP"
                );
            }
        }
    }
    let listener = TcpListener::bind(server.listen).await?;
    let max_streams = (traffic.max_concurrent_streams as usize).min(SERVER_MUX_MAX_STREAMS);
    let (connection_limit, fallback_pool) =
        server_relay_limits(udp.enabled, max_streams, mux_session_heap(max_streams))?;
    let connection_slots = Arc::new(Semaphore::new(connection_limit));
    // Both fallback budgets belong to the process, so only its first listener sets them.
    ADMITTED_FALLBACK_SLOTS.get_or_init(|| {
        CAP_SHED_FALLBACK_SLOTS.add_permits(fallback_pool - MIN_FALLBACK_POOL);
        Semaphore::new(connection_limit / 2)
    });
    let source_limiter = SourceLimiter::new(
        server.max_concurrent_per_source_v4,
        server.max_concurrent_per_source_v6,
        server.source_ipv6_prefix_len,
        connection_limit,
    );
    tracing::info!(
        connection_limit,
        fallback_pool,
        "ParallaX server listening on {}",
        listener.local_addr()?
    );

    // Eagerly build the reject-path ballast context now (one X25519 keygen +
    // synthetic-ClientHello build), before the first connection. Otherwise the
    // process's FIRST rejected connection would pay that one-time `OnceLock`
    // initialisation and be measurably slower than later rejects — a "first-packet"
    // timing tell. Warming it here folds that cost into startup.
    reject_path_constant_work();

    loop {
        let (client, peer) = match listener.accept().await {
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
                // A remote peer can induce ECONNABORTED (RST between SYN and
                // accept) at will; treating it as fatal would let any peer shut
                // the listener down. Drop the would-be connection and keep serving.
                tracing::debug!(
                    error = %err,
                    "transient accept() error; dropping connection and continuing"
                );
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        // Per-source admission first, so a single source flooding the box is shed
        // before it can burn a global permit. Cap-shed admission must happen
        // before spawning, including for connections that only need closing.
        let source_permit = match Arc::clone(&source_limiter).try_admit(peer.ip()) {
            Some(permit) => permit,
            None => {
                tracing::warn!(
                    %peer,
                    "per-source connection limit reached; cap-shedding to origin"
                );
                // Relay to the camouflage origin (H-1) so a prober still sees the
                // origin ServerHello and cannot count our cap by the missing one;
                // bounded by the shared fallback pool. If that reserve is full,
                // close this socket without parking unrelated accepts.
                drop(spawn_cap_shed_fallback(client, &server.fallback_addr).await);
                continue;
            }
        };
        let connection_permit = match Arc::clone(&connection_slots).try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::NoPermits) => {
                tracing::warn!(
                    %peer,
                    connection_limit,
                    "server connection limit reached; cap-shedding to origin"
                );
                // Relay to the camouflage origin (H-1) so a prober still sees the
                // origin ServerHello and cannot count our cap by the missing one.
                // Release the unused source admission before attempting the
                // reserved fallback pool. Accept waits there for no network, only
                // for an idle relay to hand over its slot.
                drop(source_permit);
                drop(spawn_cap_shed_fallback(client, &server.fallback_addr).await);
                continue;
            }
            Err(TryAcquireError::Closed) => {
                return Err(io::Error::other("server connection limiter was closed").into());
            }
        };
        let cid = NEXT_SERVER_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
        let server = Arc::clone(&server);
        let connection_traffic = traffic;
        let connection_udp = Arc::clone(&udp);
        let psk = Arc::clone(&psk);
        let replay_cache = Arc::clone(&replay_cache);
        let secrets = secrets.clone();
        tokio::spawn(async move {
            let connection_permit = Arc::new(connection_permit);
            if let Err(err) = handle_connection_with_replay(
                client,
                &server,
                connection_traffic,
                &connection_udp,
                &psk,
                replay_cache,
                &secrets,
                cid,
                connection_permit,
                source_permit,
            )
            .await
            {
                tracing::debug!(cid, %peer, error = %err, "connection closed");
            }
        });
    }
}

/// One connection on the public entry.
///
/// Shares one authenticated replay cache per path, the same object every
/// direct caller uses, and passes it in. A per-call `load_or_create` used to
/// give concurrent callers distinct snapshots, so a ClientHello accepted by
/// one could be rekeyed by another before either fsync. A missing cache still
/// fails closed in `commit_pending_replay_entry`. The accept-loop admission
/// permit stays with [`run`], which keeps the cache it loaded at startup.
/// Pass the key returned by [`Config::effective_psk`].
pub async fn handle_connection(
    client: TcpStream,
    config: &ServerConfig,
    traffic: TrafficConfig,
    udp: &UdpConfig,
    psk: &[u8],
) -> Result<(), HandshakeServerError> {
    let cid = NEXT_SERVER_CONNECTION_ID.fetch_add(1, Ordering::Relaxed);
    let secrets = ServerRuntimeSecrets::decode(config)?;
    let replay_cache = shared_replay_cache(config, psk).await?;
    handle_connection_inner(
        client,
        config,
        traffic,
        udp,
        psk,
        Some(replay_cache),
        &secrets,
        cid,
        None,
        None,
    )
    .await
}

type ReplayCacheKey = (std::path::PathBuf, usize, [u8; 32]);
type SharedReplayCacheSlot = Arc<Mutex<Option<Arc<Mutex<ReplayCache>>>>>;

fn shared_replay_cache_table() -> &'static Mutex<HashMap<ReplayCacheKey, SharedReplayCacheSlot>> {
    static TABLE: OnceLock<Mutex<HashMap<ReplayCacheKey, SharedReplayCacheSlot>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn initialize_shared_replay_cache(
    slot: SharedReplayCacheSlot,
    load: impl FnOnce() -> Result<ReplayCache, ReplayCacheError> + Send + 'static,
) -> Result<Arc<Mutex<ReplayCache>>, HandshakeServerError> {
    tokio::task::spawn_blocking(move || {
        // Loading can compact/upgrade the journal. Keep the single-flight lock
        // inside the blocking task so cancelling its async waiter cannot let a
        // second loader rewrite the file while the first is still running.
        let mut initialized = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cache) = initialized.as_ref() {
            return Ok(Arc::clone(cache));
        }
        let cache = Arc::new(Mutex::new(load()?));
        *initialized = Some(Arc::clone(&cache));
        Ok::<_, ReplayCacheError>(cache)
    })
    .await?
    .map_err(Into::into)
}

/// The replay cache for `config.replay_cache_path`. The first caller loads it
/// on a blocking thread; every later caller with the same path, capacity, and
/// PSK receives that `Arc`. Publish the initialization slot before any load,
/// since recovery and legacy-format upgrades can rewrite the journal.
async fn shared_replay_cache(
    config: &ServerConfig,
    psk: &[u8],
) -> Result<Arc<Mutex<ReplayCache>>, HandshakeServerError> {
    let mut mac = Sha256::new();
    mac.update(psk);
    let key: ReplayCacheKey = (
        config.replay_cache_path.clone(),
        config.replay_cache_capacity,
        mac.finalize().into(),
    );
    let slot = {
        let mut table = shared_replay_cache_table()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            table
                .entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(None))),
        )
    };
    let path = config.replay_cache_path.clone();
    let capacity = config.replay_cache_capacity;
    let psk = Zeroizing::new(psk.to_vec());
    let window = replay_freshness_window_secs();
    initialize_shared_replay_cache(slot, move || {
        ReplayCache::load_or_create_authenticated_with_window(&path, capacity, &psk, window)
    })
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection_with_replay(
    client: TcpStream,
    config: &ServerConfig,
    traffic: TrafficConfig,
    udp: &UdpConfig,
    psk: &[u8],
    replay_cache: Arc<Mutex<ReplayCache>>,
    secrets: &ServerRuntimeSecrets,
    cid: u64,
    admission: Arc<OwnedSemaphorePermit>,
    source: SourcePermit,
) -> Result<(), HandshakeServerError> {
    handle_connection_inner(
        client,
        config,
        traffic,
        udp,
        psk,
        Some(replay_cache),
        secrets,
        cid,
        Some(admission),
        Some(source),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection_inner(
    mut client: TcpStream,
    config: &ServerConfig,
    traffic: TrafficConfig,
    udp: &UdpConfig,
    psk: &[u8],
    replay_cache: Option<Arc<Mutex<ReplayCache>>>,
    secrets: &ServerRuntimeSecrets,
    cid: u64,
    mut admission: Option<Arc<OwnedSemaphorePermit>>,
    mut source_slot: Option<SourcePermit>,
) -> Result<(), HandshakeServerError> {
    tune_tcp_stream(&client)?;
    tracing::debug!(
        cid,
        task_name = "server-connection",
        "accepted outer connection"
    );
    let server_private = secrets.private_key();
    let server_public_key = secrets.server_public_key();
    let FirstReadWithOrigin {
        read,
        predialed_origin,
    } = read_first_client_record_predialing(&mut client, &config.fallback_addr).await?;
    let first_record = match read {
        FirstClientRead::Record(record) => record,
        FirstClientRead::FallbackPrefix(prefix) => {
            tracing::debug!(
                cid,
                prefix_len = prefix.len(),
                predialed = predialed_origin.is_some(),
                "falling back to camouflage origin before a complete ClientHello"
            );
            relay_admitted_fallback(
                client,
                &config.fallback_addr,
                prefix,
                predialed_origin,
                &mut admission,
            )
            .await?;
            return Ok(());
        }
    };
    match decide_connection_inbound(&first_record, psk, &config.authorized_sni, server_private)? {
        ConnectionDecision::Fallback(reason) => {
            tracing::debug!(cid, ?reason, "falling back to camouflage origin");
            relay_admitted_fallback(
                client,
                &config.fallback_addr,
                first_record,
                predialed_origin,
                &mut admission,
            )
            .await?;
        }
        ConnectionDecision::Authenticated(authenticated) => {
            let AuthenticatedInbound {
                hello: client_hello,
                x25519_shared_secret,
            } = authenticated;
            let entry = ReplayEntry {
                timestamp: client_hello.timestamp,
                nonce: client_hello.nonce,
                transcript_fingerprint: client_hello.transcript_fingerprint,
            };
            let source = client.peer_addr().ok().map(|peer| replay_source(peer.ip()));
            let pending_replay = if let Some(cache) = replay_cache {
                let now = current_unix_timestamp()?;
                // Copies of a hello in flight draw on the share of connections without a
                // session, so a captured hello cannot occupy the whole limit.
                let mut copy_slot = None;
                let admit_copy = || {
                    let share = ADMITTED_FALLBACK_SLOTS.get();
                    copy_slot = share.and_then(|share| share.try_acquire().ok());
                    copy_slot.is_some()
                };
                let fresh = match cache.try_lock() {
                    Ok(mut cache) => cache.reserve_pending(&entry, now, admit_copy),
                    Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned
                        .into_inner()
                        .reserve_pending(&entry, now, admit_copy),
                    // Busy persistence is load-shed through the real origin;
                    // never block the executor or leave a cancelled reservation.
                    Err(std::sync::TryLockError::WouldBlock) => false,
                };
                if !fresh {
                    return relay_admitted_fallback(
                        client,
                        &config.fallback_addr,
                        first_record,
                        predialed_origin,
                        &mut admission,
                    )
                    .await;
                }
                Some(PendingReplayEntry {
                    cache,
                    entry,
                    source,
                    reserved: true,
                    admission: admission.clone(),
                    _copy_slot: copy_slot,
                })
            } else {
                None
            };
            let handshake = match accept_authenticated_with_origin(
                client,
                config,
                psk,
                server_public_key,
                x25519_shared_secret,
                first_record,
                client_hello,
                predialed_origin,
                true,
            )
            .await?
            {
                AuthenticatedAcceptOutcome::Established(handshake) => handshake,
                AuthenticatedAcceptOutcome::FallbackSplice {
                    client,
                    fallback,
                    pending_to_fallback,
                } => {
                    // Release the provisional replay reservation (and never derive
                    // epoch-0 ParallaX keys) before handing the live origin splice
                    // to the fallback relay pool so mutated-ClientHello active
                    // probes see the bare origin's complete TLS flight or alert.
                    drop(pending_replay);
                    return relay_admitted_fallback(
                        client,
                        "",
                        pending_to_fallback,
                        Some(PredialedOrigin::Ready(fallback)),
                        &mut admission,
                    )
                    .await;
                }
            };
            tracing::debug!(
                cid,
                sni = %handshake.client_hello.sni,
                tls13 = handshake.server_hello.tls13_selected,
                "authenticated ParallaX handshake accepted"
            );
            run_authenticated_data_mode(
                handshake,
                config.data_target.as_deref(),
                &config.allowed_targets,
                &config.nat64_prefixes,
                secrets.identity_secret_key(),
                config.pq_mode,
                config.data_aead,
                psk,
                traffic,
                udp,
                pending_replay,
                cid,
                admission.take(),
                source_slot.take(),
            )
            .await?;
        }
    }

    Ok(())
}

#[derive(Clone)]
struct ServerRuntimeSecrets {
    private_key: Arc<zeroize::Zeroizing<[u8; 32]>>,
    server_public_key: [u8; 32],
    // #3 (obfuscated residency): the ML-DSA identity signing key is used at most
    // once per connection, so it is kept XOR-masked while idle and unmasked only
    // for the brief sign window. The X25519 static private key stays a plain mlocked
    // `Zeroizing` because it is on every connection's key-derivation hot path, where
    // a per-use unmask would be the wrong trade.
    identity_secret_key: Arc<crate::process_hardening::MaskedSecret>,
}

impl ServerRuntimeSecrets {
    fn decode(config: &ServerConfig) -> Result<Self, ConfigError> {
        let private_key = decode_key32_secret("server.private_key", config.private_key.as_b64())?;
        let server_public_key = x25519_public_from_private(&private_key);
        let identity_secret_key = decode_base64_secret(
            "server.identity_secret_key",
            config.identity_secret_key.as_b64(),
        )?;

        // Pin the secrets at their FINAL, stable addresses. private_key is an
        // inline [u8;32]: protecting it before the Arc::new below would mlock the
        // stack local, which is then copied into the Arc's heap allocation by the
        // move — leaving the live key at a new, unpinned, dumpable address. Wrap
        // first, then protect through the Arc so the lock lands on the bytes that
        // actually persist. (identity_secret_key is a Vec whose heap buffer is
        // stable across the move, but we protect it after the wrap too for
        // consistency.)
        let private_key = Arc::new(private_key);
        crate::process_hardening::protect_secret_bytes(
            "runtime.server.private_key",
            &**private_key,
        );
        // #3: mask the identity key for idle residency. `decode_base64_secret`
        // returned it in a `Zeroizing`, which wipes the plaintext copy on drop at
        // the end of this scope once `MaskedSecret::new` has masked it. `MaskedSecret`
        // registers its own masked/mask regions with the dump/lock hardening, so no
        // separate `protect_secret_bytes` call is needed here.
        let identity_secret_key = Arc::new(crate::process_hardening::MaskedSecret::new(
            &identity_secret_key,
        ));
        Ok(Self {
            private_key,
            server_public_key,
            identity_secret_key,
        })
    }

    fn private_key(&self) -> &[u8; 32] {
        &self.private_key
    }

    fn server_public_key(&self) -> [u8; 32] {
        self.server_public_key
    }

    fn identity_secret_key(&self) -> Arc<crate::process_hardening::MaskedSecret> {
        Arc::clone(&self.identity_secret_key)
    }
}

fn client_hello_fingerprint(first_record: &[u8]) -> [u8; 32] {
    Sha256::digest(first_record).into()
}

pub fn decide_inbound(
    first_client_record: &[u8],
    psk: &[u8],
    authorized_sni: &[String],
    server_private: &[u8; 32],
) -> Result<InboundDecision, HandshakeServerError> {
    match decide_connection_inbound(first_client_record, psk, authorized_sni, server_private)? {
        ConnectionDecision::Authenticated(authenticated) => {
            Ok(InboundDecision::Authenticated(authenticated.hello))
        }
        ConnectionDecision::Fallback(reason) => Ok(InboundDecision::Fallback(reason)),
    }
}

fn decide_connection_inbound(
    first_client_record: &[u8],
    psk: &[u8],
    authorized_sni: &[String],
    server_private: &[u8; 32],
) -> Result<ConnectionDecision, HandshakeServerError> {
    let dh = |peer: &[u8; 32]| -> zeroize::Zeroizing<[u8; 32]> {
        #[cfg(test)]
        REJECT_DH_OPS.fetch_add(1, Ordering::Relaxed);
        zeroize::Zeroizing::new(x25519_shared_secret(server_private, peer))
    };
    let reject_unparsed = || {
        let _ = dh(&[0x42; 32]);
        let _ = dh(&[0x24; 32]);
        reject_path_constant_work();
        Ok(ConnectionDecision::Fallback(FallbackReason::AuthFailed))
    };
    let parsed = match parse_client_hello(first_client_record) {
        Ok(parsed) => parsed,
        Err(_) => return reject_unparsed(),
    };
    if !parsed.tls13_supported {
        return reject_unparsed();
    }
    // Constant-time-by-op-count DH (M-2): the auth-failing path must perform a
    // FIXED number of X25519 ops regardless of ClientHello shape, else an off-path
    // observer reads the per-DH latency step (no key_share / recover-None /
    // auth-fail) as a distinguisher. Route every DH through this closure and pad
    // with discarded ballast so EVERY path runs exactly 2 ops (mask slot + auth
    // slot); ballast results are Zeroizing to match the real-DH zeroize discipline.
    // Auth semantics unchanged.
    // v4 masked-stateful path. mask_ecdh = X25519(server_static, tls_ephemeral)
    // (the unmasked standalone key_share); distinct from the auth DH below (the
    // recovered ParallaX ephemeral). The mask-slot DH ALWAYS runs once — a real
    // point when a key_share is present, else discarded ballast — so a hello with
    // no key_share is not one DH cheaper than one with it.
    let mask_ecdh = match parsed.x25519_key_share {
        Some(tls_key_share) => Some(dh(&tls_key_share)),
        None => {
            let _ = dh(&parsed.client_random);
            None
        }
    };
    if let Some(mask_ecdh) = mask_ecdh.as_deref() {
        // `recover` runs after the mask-slot DH but before the auth-slot DH. Its
        // only error sources are EmptyPsk (config-enforced non-empty) and HKDF
        // (infallible over fixed-length output), so on attacker-controlled parsed
        // input it always resolves to Ok(None)/Ok(Some) -- never Err. That is a
        // deliberate property, not an accident: `derive_mask_key` specifically does
        // NOT reject a degenerate mask_ecdh, because a small-order TLS key_share
        // would otherwise let a prober divert an otherwise byte-identical
        // ClientHello from the auth-fail arm onto the ballast arm below and time the
        // difference (see `crypto::auth::reject_degenerate_shared_secret`). Handle
        // Err anyway, spending the auth-slot ballast and the same constant work the
        // recover==None arm spends, so neither the M-2 fixed 2-DH-op reject budget
        // nor the reject shape can regress if recover's error surface is ever
        // widened.
        let recovered = match recover_stateful_auth_material_from_parsed(
            first_client_record,
            psk,
            mask_ecdh,
            &parsed,
        ) {
            Ok(recovered) => recovered,
            Err(_) => {
                // Funnel to the origin exactly like a tag mismatch. Returning Err
                // here would bubble past the `ConnectionDecision` match in the
                // caller and bare-drop the socket (kernel RST once the client has
                // queued RX) — a proxy-specific reject shape that a prober can tell
                // apart from the real origin, which always answers. Spend the
                // auth-slot ballast and replay the same constant work as the
                // recover==None arm so this stays wall-clock equal to the other
                // reject shapes.
                let _ = dh(&parsed.client_random); // ballast: auth-slot, recover error
                reject_path_constant_work();
                return Ok(ConnectionDecision::Fallback(FallbackReason::AuthFailed));
            }
        };
        if let Some(material) = recovered {
            let x25519_key_share = material.x25519_public;
            let x25519_shared_secret = dh(&x25519_key_share);
            let auth_key = match derive_server_auth_key_from_shared(psk, &x25519_shared_secret) {
                Ok(auth_key) => auth_key,
                // Same funnel-to-origin fail-safe as the recover arm above: an
                // auth-crypto error must never produce a distinguishable
                // (bare-drop / RST) reject shape. Unreachable today — the PSK is
                // config-enforced non-empty, the fixed-length HKDF-Expand is
                // infallible, and the auth-slot degenerate guard's input is
                // PSK-derived, so a peer cannot steer it. Replay the constant work
                // the other reject arms spend so this arm cannot become the cheapest
                // (and therefore measurable) shape if it ever does become reachable.
                Err(_) => {
                    reject_path_constant_work();
                    return Ok(ConnectionDecision::Fallback(FallbackReason::AuthFailed));
                }
            };
            let auth = match verify_masked_stateful_client_hello_auth_with_parsed_material(
                first_client_record,
                auth_key.as_slice(),
                &material,
                &parsed,
            ) {
                Ok(auth) => auth,
                // Every verify failure — tag mismatch AND crypto error alike —
                // funnels to the origin, so the reject shape carries no signal.
                Err(_) => return Ok(ConnectionDecision::Fallback(FallbackReason::AuthFailed)),
            };
            if auth.authenticated {
                return authenticated_decision(
                    first_client_record,
                    auth,
                    authorized_sni,
                    x25519_key_share,
                    x25519_shared_secret,
                );
            }
            // Masked auth failed. The two real DH ops (mask slot + auth slot) are
            // already done; the recover + derive + verify crypto budget this arm
            // just spent is what the two reject arms below replay via
            // reject_path_constant_work, so the three reject shapes are equal up to
            // one residual: this arm HMACs the peer's ACTUAL SNI (three passes,
            // length attacker-chosen up to the record cap) while the ballast replays
            // a fixed 15-byte SNI, so the reject cost still carries a small
            // SNI-length term (~1-3us for a normal name, tens of us at the 16 KiB
            // extreme). It is not a usable distinguisher — it sits below remote RTT
            // jitter, is dwarfed by the origin-splice round trip that follows, and
            // the real origin's own processing is SNI-length-dependent too — but it
            // is a residual, not exact equality.
        } else {
            // recover==None: spend the auth-slot DH (op-count parity), then replay
            // the SAME recover+derive+verify crypto the auth-fail arm runs, so this
            // reject shape is wall-clock indistinguishable from it (op-count alone
            // cannot equalise the HKDF/HMAC the auth-fail arm runs and this skips).
            let _ = dh(&parsed.client_random); // ballast: auth-slot, recover==None
            reject_path_constant_work();
        }
    } else {
        // no key_share: same auth-slot DH (op-count parity) + recover+verify crypto
        // replay as the arms above.
        let _ = dh(&parsed.client_random); // ballast: auth-slot, no key_share
        reject_path_constant_work();
    }

    Ok(ConnectionDecision::Fallback(FallbackReason::AuthFailed))
}

fn authenticated_decision(
    first_client_record: &[u8],
    auth: ClientAuth,
    authorized_sni: &[String],
    x25519_key_share: [u8; 32],
    x25519_shared_secret: zeroize::Zeroizing<[u8; 32]>,
) -> Result<ConnectionDecision, HandshakeServerError> {
    let timestamp = match auth.timestamp {
        Some(timestamp) => timestamp,
        None => return Ok(ConnectionDecision::Fallback(FallbackReason::AuthFailed)),
    };
    let nonce = match auth.nonce {
        Some(nonce) => nonce,
        None => return Ok(ConnectionDecision::Fallback(FallbackReason::AuthFailed)),
    };

    let sni = match auth.sni {
        Some(sni) => sni,
        None => return Ok(ConnectionDecision::Fallback(FallbackReason::MissingSni)),
    };

    if !crate::handshake::is_authorized_sni(&sni, authorized_sni) {
        return Ok(ConnectionDecision::Fallback(
            FallbackReason::UnauthorizedSni(sni),
        ));
    }

    Ok(ConnectionDecision::Authenticated(AuthenticatedInbound {
        hello: AuthenticatedHello {
            sni,
            x25519_key_share,
            timestamp,
            nonce,
            transcript_fingerprint: client_hello_fingerprint(first_client_record),
        },
        x25519_shared_secret,
    }))
}

#[allow(clippy::large_enum_variant)]
enum AuthenticatedAcceptOutcome {
    Established(AuthenticatedHandshake),
    /// The origin rejected or downgraded the handshake (TLS alert, TLS 1.2 under
    /// `strict_tls13`, second HRR, or invalid HRR retry) BEFORE any ParallaX
    /// session keys were derived. Splice the live sockets transparently so a
    /// keyless active prober mutating unauthenticated ClientHello fields sees
    /// the bare origin's complete response.
    FallbackSplice {
        client: TcpStream,
        fallback: TcpStream,
        pending_to_fallback: Vec<u8>,
    },
}

enum ForwardedServerHelloOutcome {
    Hello(ForwardedServerHello),
    /// The origin emitted a TLS alert record, which was already forwarded
    /// verbatim to `client`. Strictly terminal: no ParallaX keys may be derived.
    OriginAlertForwarded,
}

enum ClientHrrRetryOutcome {
    Retry(Vec<u8>),
    /// Client sent a non-matching/malformed post-HRR record (or duplicate CCS
    /// or non-canonical alert). Forward `pending_to_fallback` verbatim to the
    /// origin via fallback splice instead of closing without the origin's alert.
    FallbackBytes(Vec<u8>),
}

pub async fn accept_authenticated(
    client: TcpStream,
    config: &ServerConfig,
    psk: &[u8],
    server_public_key: [u8; 32],
    x25519_shared_secret: zeroize::Zeroizing<[u8; 32]>,
    first_client_record: Vec<u8>,
    client_hello: AuthenticatedHello,
) -> Result<AuthenticatedHandshake, HandshakeServerError> {
    match accept_authenticated_with_origin(
        client,
        config,
        psk,
        server_public_key,
        x25519_shared_secret,
        first_client_record,
        client_hello,
        None,
        false,
    )
    .await?
    {
        AuthenticatedAcceptOutcome::Established(handshake) => Ok(handshake),
        AuthenticatedAcceptOutcome::FallbackSplice { .. } => {
            unreachable!("fallback splice handoff is disabled for direct accept_authenticated")
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_authenticated_with_origin(
    mut client: TcpStream,
    config: &ServerConfig,
    psk: &[u8],
    server_public_key: [u8; 32],
    x25519_shared_secret: zeroize::Zeroizing<[u8; 32]>,
    first_client_record: Vec<u8>,
    client_hello: AuthenticatedHello,
    origin: Option<PredialedOrigin>,
    splice_on_origin_reject: bool,
) -> Result<AuthenticatedAcceptOutcome, HandshakeServerError> {
    // Dialing the fallback origin fails before we own it, so only `client` needs a
    // graceful FIN here (a bare `?`-drop with client RX queued would RST).
    let mut fallback =
        match forward_first_record_to_origin(&config.fallback_addr, &first_client_record, origin)
            .await
        {
            Ok(fallback) => fallback,
            Err(err) => {
                graceful_close_tcp_stream(client).await;
                return Err(err);
            }
        };
    // From here both `client` and `fallback` are owned; every error must FIN BOTH
    // (never a bare drop → RST), even though the peer is already PSK-authenticated.
    // Always forward origin TLS alerts verbatim so mutating unauthenticated
    // ClientHello cipher suites/extensions never produces a 0-byte silent close.
    let mut flight = OriginFlight::default();
    let forward = async {
        tune_tcp_stream(&fallback)?;
        read_forwarded_server_hello(&mut flight, &mut fallback, &mut client).await
    }
    .await;
    let forwarded = match forward {
        Ok(ForwardedServerHelloOutcome::Hello(forwarded)) => forwarded,
        Ok(ForwardedServerHelloOutcome::OriginAlertForwarded) => {
            if splice_on_origin_reject {
                return Ok(AuthenticatedAcceptOutcome::FallbackSplice {
                    client,
                    fallback,
                    pending_to_fallback: Vec::new(),
                });
            }
            tokio::join!(
                graceful_close_tcp_stream(client),
                graceful_close_tcp_stream(fallback),
            );
            return Err(ServerHelloError::NotHandshakeRecord.into());
        }
        Err(err) => {
            close_after_failed_accept(client, fallback, &err).await;
            return Err(err);
        }
    };
    if config.strict_tls13 && !forwarded.parsed.tls13_selected {
        // The client has the origin's ServerHello. In live server handling
        // (`splice_on_origin_reject`), hand off to the fallback splice with NO
        // ParallaX keys derived so the origin's full TLS 1.2 flight reaches a
        // probe that mutated unauthenticated cipher suites; for direct
        // `accept_authenticated`, drain->FIN both sockets and return Tls13Required.
        if splice_on_origin_reject {
            return Ok(AuthenticatedAcceptOutcome::FallbackSplice {
                client,
                fallback,
                pending_to_fallback: Vec::new(),
            });
        }
        tokio::join!(
            graceful_close_tcp_stream(client),
            graceful_close_tcp_stream(fallback),
        );
        return Err(HandshakeServerError::Tls13Required);
    }
    // Complete at most one HelloRetryRequest round-trip when the origin requests a
    // key-share retry, then derive the epoch-0 keys; on any error FIN both sockets
    // rather than bare-dropping (post-auth, but still no RST tell).
    #[allow(clippy::large_enum_variant)]
    enum FinishStep {
        Established(ServerHello, SessionKeys),
        FallbackSplice(Vec<u8>),
    }
    let finish = async {
        let (final_server_hello, context) = if forwarded.parsed.is_hello_retry_request() {
            let first_ch = parse_client_hello(&first_client_record)
                .map_err(|_| ServerHelloError::RetryClientHelloInvalid)?;
            let second_client_hello = match forward_client_hrr_retry(
                &mut client,
                &mut fallback,
                &first_ch,
                &first_client_record,
                splice_on_origin_reject,
            )
            .await?
            {
                ClientHrrRetryOutcome::Retry(record) => record,
                ClientHrrRetryOutcome::FallbackBytes(pending) => {
                    return Ok::<_, HandshakeServerError>(FinishStep::FallbackSplice(pending));
                }
            };
            let next_forwarded =
                match read_forwarded_server_hello(&mut flight, &mut fallback, &mut client).await? {
                    ForwardedServerHelloOutcome::Hello(next_forwarded) => next_forwarded,
                    ForwardedServerHelloOutcome::OriginAlertForwarded => {
                        if splice_on_origin_reject {
                            return Ok(FinishStep::FallbackSplice(Vec::new()));
                        }
                        return Err(ServerHelloError::NotHandshakeRecord.into());
                    }
                };
            if config.strict_tls13 && !next_forwarded.parsed.tls13_selected {
                if splice_on_origin_reject {
                    return Ok(FinishStep::FallbackSplice(Vec::new()));
                }
                return Err(HandshakeServerError::Tls13Required);
            }
            if next_forwarded.parsed.is_hello_retry_request() {
                if splice_on_origin_reject {
                    return Ok(FinishStep::FallbackSplice(Vec::new()));
                }
                return Err(HandshakeServerError::ServerHello(
                    ServerHelloError::UnexpectedHelloRetryRequest,
                ));
            }
            let context = hrr_transcript_hash(
                &first_client_record,
                &forwarded.raw_record,
                &second_client_hello,
                &next_forwarded.raw_record,
            );
            (next_forwarded.parsed, context)
        } else {
            let context = transcript_hash(&first_client_record, &forwarded.raw_record);
            (forwarded.parsed, context)
        };
        let session_keys = derive_server_keys_from_shared(psk, &x25519_shared_secret, &context)?;
        Ok::<_, HandshakeServerError>(FinishStep::Established(final_server_hello, session_keys))
    }
    .await;
    let (final_server_hello, session_keys) = match finish {
        Ok(FinishStep::Established(hello, keys)) => (hello, keys),
        Ok(FinishStep::FallbackSplice(pending_to_fallback)) => {
            return Ok(AuthenticatedAcceptOutcome::FallbackSplice {
                client,
                fallback,
                pending_to_fallback,
            });
        }
        Err(err) => {
            close_after_failed_accept(client, fallback, &err).await;
            return Err(err);
        }
    };
    session_keys.protect_secret_memory();

    Ok(AuthenticatedAcceptOutcome::Established(
        AuthenticatedHandshake {
            client,
            fallback,
            client_hello,
            server_hello: final_server_hello,
            session_keys,
            server_public_key,
            origin_flight: flight,
        },
    ))
}

pub async fn relay_fallback(
    client: TcpStream,
    fallback_addr: &str,
    first_client_record: Vec<u8>,
) -> Result<(), HandshakeServerError> {
    let splice_slot = try_enter_kernel_splice_relay();
    relay_fallback_reusing_origin(
        client,
        fallback_addr,
        first_client_record,
        None,
        splice_slot,
    )
    .await
}

/// [`relay_fallback`], optionally adopting an origin connection that was already
/// dialed while waiting for the client's first record (#197).
///
/// Reusing it matters for more than efficiency: dialing a second time would make
/// a silent-then-talkative probe open TWO origin connections where a real client
/// opens one, and would put the give-up delay back in front of the connection
/// that actually carries the splice.
async fn relay_fallback_reusing_origin(
    client: TcpStream,
    fallback_addr: &str,
    first_client_record: Vec<u8>,
    predialed_origin: Option<PredialedOrigin>,
    splice_slot: Option<KernelSpliceSlot>,
) -> Result<(), HandshakeServerError> {
    // Acquire the camouflage origin and replay the bytes we already read. If any
    // of this fails we must not just drop `client`: a bare drop with bytes still
    // queued in its receive buffer makes the kernel emit a RST, which is an
    // observable difference from an ordinary origin. Drain and FIN it instead,
    // exactly like the relay teardown, so both fallback exits behave the same.
    let forwarded =
        forward_first_record_to_origin(fallback_addr, &first_client_record, predialed_origin).await;
    let fallback = match forwarded {
        Ok(fallback) => fallback,
        Err(err) => {
            graceful_close_tcp_stream(client).await;
            return Err(err);
        }
    };
    relay_fallback_with_idle_timeout(client, fallback, fallback_idle_timeout(), splice_slot).await
}

async fn relay_admitted_fallback(
    client: TcpStream,
    fallback_addr: &str,
    prefix: Vec<u8>,
    origin: Option<PredialedOrigin>,
    admission: &mut Option<Arc<OwnedSemaphorePermit>>,
) -> Result<(), HandshakeServerError> {
    // A kernel-splice slot covers all descriptors of its relay. Its workers could not be
    // evicted anyway, so such a relay stays out of the pool below.
    let splice_slot = try_enter_kernel_splice_relay();
    if splice_slot.is_some() {
        drop(admission.take());
        return relay_fallback_reusing_origin(client, fallback_addr, prefix, origin, splice_slot)
            .await;
    }
    // Fallback relays consume their reserved client/origin FD pool, leaving the
    // authenticated session pool available even for indefinitely active probes.
    // With that pool full, this connection keeps the admission it already holds:
    // the origin must still answer it, since a bare FIN is no origin's reply.
    // Such connections may hold only their share of the limit; the rest take the
    // slot of an idle relay.
    let mut slot = try_enter_cap_shed_fallback();
    if slot.is_none() {
        let share = ADMITTED_FALLBACK_SLOTS.get();
        if let Some(_slot) = share.and_then(|share| share.try_acquire().ok()) {
            return relay_fallback_reusing_origin(client, fallback_addr, prefix, origin, None)
                .await;
        }
        slot = enter_cap_shed_fallback().await;
    }
    let Some(slot) = slot else {
        if let Some(origin) = origin {
            if let Some(origin) = origin.into_stream().await {
                tokio::join!(
                    graceful_close_tcp_stream(client),
                    graceful_close_tcp_stream(origin)
                );
                return Ok(());
            }
        }
        graceful_close_tcp_stream(client).await;
        return Ok(());
    };
    drop(admission.take());
    let relay = relay_fallback_reusing_origin(client, fallback_addr, prefix, origin, None);
    slot.run(relay).await.unwrap_or(Ok(()))
}

async fn connect_and_forward_to_fallback(
    fallback_addr: &str,
    first_client_record: &[u8],
) -> Result<TcpStream, HandshakeServerError> {
    let mut fallback = connect_fallback_with_timeout(fallback_addr).await?;
    tune_tcp_stream(&fallback)?;
    fallback.write_all(first_client_record).await?;
    Ok(fallback)
}

/// Obtain the camouflage origin for a splice and replay the bytes already read,
/// adopting a pre-dialed connection when one is available (#197).
///
/// Shared by every splice entry point (healthy fallback AND cap-shed) so the
/// origin-acquisition behavior cannot drift between them: a path that dialed on
/// its own would put the give-up delay back in front of the origin's idle clock
/// and re-open the close-timing tell the pre-dial exists to remove.
async fn forward_first_record_to_origin(
    fallback_addr: &str,
    first_client_record: &[u8],
    predialed_origin: Option<PredialedOrigin>,
) -> Result<TcpStream, HandshakeServerError> {
    let (predialed_origin, forwarded) = match predialed_origin {
        Some(PredialedOrigin::Forwarded(stream, forwarded)) => (Some(stream), forwarded),
        Some(origin) => (origin.into_stream().await, 0),
        None => (None, 0),
    };
    match predialed_origin {
        // Already connected and tuned by the pre-dial; only the replay is left.
        Some(mut fallback) => fallback
            .write_all(&first_client_record[forwarded.min(first_client_record.len())..])
            .await
            .map(|()| fallback)
            .map_err(HandshakeServerError::Io),
        None => connect_and_forward_to_fallback(fallback_addr, first_client_record).await,
    }
}

/// Wall-clock budget for the FIN-first lingering drain. Bounded so a peer that
/// keeps sending and never closes after our FIN cannot pin the teardown; for
/// that adversarial case a residual RST at the bounded cutoff is unavoidable and
/// is indistinguishable from a real origin under memory pressure. Cooperating
/// peers (the overwhelming common case) close well within this window.
const GRACEFUL_FIN_DRAIN_BUDGET: Duration = Duration::from_secs(2);
/// Hard byte ceiling on the FIN-first lingering drain so an adversarial sender
/// flooding data during teardown cannot pin CPU/bandwidth for the full wall-clock
/// budget, while any normal peer's kernel RX buffer drains cleanly to EOF.
const GRACEFUL_FIN_DRAIN_MAX_BYTES: usize = 256 * 1024;

/// FIN-first graceful half-close of one direction. Sends our FIN (`shutdown`) on
/// the write half FIRST, then reads-and-discards the peer's remaining bytes until
/// it closes (`read` == 0) or the bounded time/byte budget elapses. Order matters:
/// only by draining to the peer's EOF *after* we FIN does the receive queue reach
/// empty at the final drop, making the close a clean FIN. A bare drop — or the old
/// drain-then-close under a fast sender — leaves queued bytes at close and the
/// kernel emits a RST, the exact censor-observable tell a real origin never
/// produces. (`shutdown(Read)` would NOT help: it neither flushes the receive
/// queue nor suppresses the RST.)
async fn graceful_fin_then_drain(read_half: &mut OwnedReadHalf, write_half: &mut OwnedWriteHalf) {
    let _ = write_half.shutdown().await;
    // Heap-allocate teardown scratch so every caller's async Future state
    // avoids embedding a multi-KiB array across `.await` points.
    let mut scratch = vec![0_u8; 4096];
    let deadline = tokio::time::Instant::now() + GRACEFUL_FIN_DRAIN_BUDGET;
    let mut drained = 0usize;
    loop {
        match tokio::time::timeout_at(deadline, read_half.read(&mut scratch)).await {
            Ok(Ok(0)) => break, // peer FIN: recv queue drained, clean close
            Ok(Ok(n)) => {
                drained = drained.saturating_add(n);
                if drained >= GRACEFUL_FIN_DRAIN_MAX_BYTES {
                    break;
                }
            }
            _ => break, // read error or budget elapsed
        }
    }
}

/// FIN-first graceful close of a whole `TcpStream` (by mutable ref, so callers can
/// close on an error path without giving up ownership on the success path).
/// `AsyncWriteExt::shutdown` on a `TcpStream` half-closes the write side (FIN);
/// we then drain the peer to EOF (bounded in time and bytes) so the final drop
/// carries no queued bytes and cannot RST. See [`graceful_fin_then_drain`].
async fn graceful_fin_then_drain_stream(stream: &mut TcpStream) {
    let _ = stream.shutdown().await;
    let mut scratch = vec![0_u8; 4096];
    let deadline = tokio::time::Instant::now() + GRACEFUL_FIN_DRAIN_BUDGET;
    let mut drained = 0usize;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut scratch)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                drained = drained.saturating_add(n);
                if drained >= GRACEFUL_FIN_DRAIN_MAX_BYTES {
                    break;
                }
            }
            _ => break,
        }
    }
}

async fn graceful_close_client_halves(
    client_records: BufferedTlsRecordReader<OwnedReadHalf>,
    mut client_write: OwnedWriteHalf,
) {
    let mut client_read = client_records.into_inner().into_inner();
    graceful_fin_then_drain(&mut client_read, &mut client_write).await;
}

/// Drains any ready receive bytes and then half-closes the write side so the
/// peer sees a graceful FIN. Dropping a socket with unread bytes still queued
/// makes the kernel emit a RST, an observable tell a real origin would not
/// produce; this keeps the close indistinguishable from an ordinary teardown.
async fn graceful_close_tcp_stream(mut stream: TcpStream) {
    graceful_fin_then_drain_stream(&mut stream).await;
}

/// Reserve the entire cap-shed lifetime before creating a task. Saturation
/// closes only this socket with bounded work and never parks the accept loop.
async fn spawn_cap_shed_fallback(
    mut client: TcpStream,
    fallback_addr: &str,
) -> Option<tokio::task::JoinHandle<Option<()>>> {
    let Some(slot) = enter_cap_shed_fallback().await else {
        // Never park the listener behind a full fallback pool. FIN first;
        // drain only bytes already ready, with a fixed work bound and no task.
        let _ = client.shutdown().await;
        let mut scratch = [0u8; 4096];
        for _ in 0..4 {
            match client.try_read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        drop(client);
        return None;
    };
    // Boxed, because `run` would otherwise keep room for this large future twice.
    let relay = Box::pin(cap_shed_fallback(client, fallback_addr.to_owned()));
    Some(tokio::spawn(slot.run(relay)))
}

/// Cap-rejection relay that stays indistinguishable from the origin (H-1): relay the
/// real ServerHello and use the healthy splice's idle band. Its slot covers
/// first-read, origin dial, relay and teardown.
///
/// L8: read the client's first record BEFORE dialing the origin, then forward it —
/// mirroring the healthy splice's dial-AFTER-read ordering. Dialing upfront with an
/// empty prefix (the old behavior) made a cap-shed connection's handshake-start
/// timing observably different from a healthy splice to a keyless prober that could
/// drive the box to its cap; reading first removes that establishment-ordering tell.
/// The read is bounded by `first_record_wait_timeout` and the whole path by the
/// cap-shed slots, so it cannot be amplified into a resource exhaustion.
///
/// The read uses the SAME pre-dialing reader as the healthy path (#197), not a plain
/// one: for a peer that stays silent, a plain read defers the origin dial until the
/// full [`first_record_wait_timeout`] ([8s, 15s]) elapses, so the ORIGIN's own idle
/// clock — which is what drives the close a prober times — starts that much later
/// and the observed close lands 8-15s after a healthy splice's. A prober can reach
/// this path pre-auth simply by tripping the connection cap from its own address, so
/// the difference is externally selectable; sharing the reader keeps both paths on
/// one origin-dial schedule.
async fn cap_shed_fallback(mut client: TcpStream, fallback_addr: String) {
    // Tune the client socket exactly as the healthy path does (`run_server_connection`).
    // Without this a cap-shed splice ran with Nagle on, default buffers and no
    // quickack while every other connection did not, so its ACK cadence, advertised
    // window and segmentation were separable at the TCP layer by anyone who could
    // trip the cap. Errors are ignored rather than propagated: the healthy path's `?`
    // has a caller to return to, and failing to tune is not a reason to deviate from
    // the origin-facing splice.
    let _ = tune_tcp_stream(&client);
    // Read the ClientHello (or the partial give-up prefix) first, exactly as the
    // healthy path does, so the origin dial happens AFTER the read on both paths —
    // and pre-dials on the same schedule for a silent peer.
    let FirstReadWithOrigin {
        read,
        predialed_origin,
    } = match read_first_client_record_predialing(&mut client, &fallback_addr).await {
        Ok(first) => first,
        Err(err) => {
            if !matches!(err, HandshakeServerError::Io(ref io) if io.kind() == io::ErrorKind::ConnectionReset)
            {
                graceful_close_tcp_stream(client).await;
            }
            return;
        }
    };
    let prefix = match read {
        FirstClientRead::Record(record) => record,
        FirstClientRead::FallbackPrefix(prefix) => prefix,
    };
    match forward_first_record_to_origin(&fallback_addr, &prefix, predialed_origin).await {
        Ok(fallback) => {
            // Draw the idle backstop from the SAME distribution as a healthy splice
            // ([`fallback_idle_timeout`], [600s, 660s]) rather than a separate tight
            // band. A separate band ([10s, 90s]) was disjoint from the healthy band,
            // so a prober that timed our server-originated FIN on a silent relay could
            // separate the two populations in a handful of samples and read "this box
            // is at its cap" — a threshold-triggered, externally observable state tell
            // (a real origin's idle policy does not switch on THIS front box's permit
            // accounting). Unifying the band removes that idle-close-time tell. The
            // former handshake-start difference (cap-shed dialed BEFORE reading a
            // ClientHello, healthy splice dials after) is now also gone: cap-shed
            // reads the first record first (L8), so both paths dial-after-read.
            //
            // The cap-as-DoS-amplifier concern is still defused by construction: the
            // hard [`CAP_SHED_FALLBACK_SLOTS`] ceiling bounds the CONCURRENCY of
            // cap-shed relays regardless of flood volume (the idle resets on every
            // byte, so a trickling prober can hold a slot past 660s — exactly as a
            // healthy splice can — but never more than the pool at once). That fixed
            // concurrency bound, not a tightened idle, is the actual resource
            // backstop.
            // The cap-shed fd reservation covers exactly the client/origin pair.
            // Bypass the Linux kernel-splice selector: its cloned descriptors,
            // pipes and native threads would exceed that two-fd reservation.
            let _ = relay_fallback_userspace_with_idle_timeout(
                client,
                fallback,
                cap_shed_fallback_idle(),
            )
            .await;
        }
        Err(_) => graceful_close_tcp_stream(client).await,
    }
}

async fn relay_fallback_with_idle_timeout(
    client: TcpStream,
    fallback: TcpStream,
    idle_timeout: Duration,
    splice_slot: Option<KernelSpliceSlot>,
) -> Result<(), HandshakeServerError> {
    #[cfg(target_os = "linux")]
    {
        if crate::transport::tcp::kernel_splice_available() {
            // The slot reserves all 8 splice fds from the shared optional pool as
            // well as native threads. Blocking workers retain that reservation if
            // the async caller is cancelled and releases its base admission.
            // Without headroom, use the userspace socket pair instead.
            if let Some(splice_slot) = splice_slot {
                tracing::debug!("using Linux splice(2) kernel relay for fallback TCP tunnel");
                crate::transport::tcp::record_kernel_splice_relay();
                return crate::transport::tcp::relay_kernel_splice_bidirectional_with_idle_timeout(
                    client,
                    fallback,
                    idle_timeout,
                    splice_slot,
                )
                .await
                .map_err(HandshakeServerError::Io);
            }
            tracing::debug!(
                "kernel splice relay cap or fd budget reached; using userspace fallback relay instead"
            );
            crate::transport::tcp::record_userspace_cap_hit_relay();
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = splice_slot;
        crate::transport::tcp::record_userspace_non_linux_relay();
    }

    relay_fallback_userspace_with_idle_timeout(client, fallback, idle_timeout).await
}

enum FallbackRelayEnd {
    Graceful,
    /// The camouflage origin itself sent an explicit TCP RST (`ECONNRESET`),
    /// e.g. on non-TLS `http_garbage` probes. Propagate that TCP RST to the
    /// client so ParallaX matches a direct connection to the bare origin.
    OriginReset,
}

/// Userspace splice with only its client/origin socket pair. Shared by ordinary
/// fallbacks that cannot use kernel splice and every cap-shed relay, whose fd
/// reservation deliberately excludes the kernel path's extra descriptors.
async fn relay_fallback_userspace_with_idle_timeout(
    client: TcpStream,
    fallback: TcpStream,
    idle_timeout: Duration,
) -> Result<(), HandshakeServerError> {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut fallback_read, mut fallback_write) = fallback.into_split();

    let outcome = relay_fallback_userspace_loop(
        &mut client_read,
        &mut client_write,
        &mut fallback_read,
        &mut fallback_write,
        idle_timeout,
    )
    .await;

    if matches!(outcome, Ok(FallbackRelayEnd::OriginReset)) {
        // Propagate the origin's explicit TCP RST to the client (matching bare
        // origin behavior on non-TLS garbage probes), while closing the origin
        // halves cleanly.
        close_with_rst_once_sent(client_write.as_ref()).await;
        // Dropping an `OwnedWriteHalf` shuts it down first, which would put a FIN
        // in front of the RST; the origin sent only the RST.
        client_write.forget();
        drop(client_read);
        graceful_fin_then_drain(&mut fallback_read, &mut fallback_write).await;
        return Ok(());
    }

    // For every other exit -- idle timeout, clean half-close/FIN, or a client
    // error -- tear both directions down with a graceful FIN rather than letting
    // split halves drop with unread RX (which would synthesize a spurious RST).
    graceful_close_fallback_halves(
        &mut client_read,
        &mut client_write,
        &mut fallback_read,
        &mut fallback_write,
    )
    .await;

    outcome.map(|_| ())
}

/// Reads what has arrived; empty at the end of the stream. Allocates only then, because
/// a pool full of idle relays would otherwise hold hundreds of MiB of buffers.
async fn read_arrived(reader: &OwnedReadHalf) -> io::Result<Vec<u8>> {
    loop {
        reader.readable().await?;
        let mut arrived = Vec::with_capacity(relay_read_buffer_len(max_plaintext_len(0)));
        match reader.try_read_buf(&mut arrived) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            read => return read.map(|_| arrived),
        }
    }
}

async fn relay_fallback_userspace_loop(
    client_read: &mut OwnedReadHalf,
    client_write: &mut OwnedWriteHalf,
    fallback_read: &mut OwnedReadHalf,
    fallback_write: &mut OwnedWriteHalf,
    idle_timeout: Duration,
) -> Result<FallbackRelayEnd, HandshakeServerError> {
    let idle_sleep = sleep(idle_timeout);
    tokio::pin!(idle_sleep);
    let mut client_closed = false;
    let mut fallback_closed = false;

    loop {
        if client_closed && fallback_closed {
            break;
        }

        tokio::select! {
            _ = &mut idle_sleep => {
                break;
            }
            read = read_arrived(client_read), if !client_closed => {
                let arrived = read?;
                if arrived.is_empty() {
                    client_closed = true;
                    // Propagate the half-close promptly; best-effort so a
                    // shutdown error never skips the final graceful teardown.
                    let _ = fallback_write.shutdown().await;
                } else {
                    // Bound the forward write with the SAME idle timeout (#262):
                    // this write is awaited INSIDE the selected arm, where the
                    // pinned `idle_sleep` is not polled, so a zero-window peer
                    // that never drains its receive buffer would otherwise stall
                    // `write_all` forever and pin the connection permit. The
                    // kernel splice path already polls the write fd against this
                    // idle bound; on elapse, break so the relay tears down.
                    match timeout(idle_timeout, fallback_write.write_all(&arrived)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionReset => {
                            return Ok(FallbackRelayEnd::OriginReset);
                        }
                        Ok(Err(err)) => return Err(err.into()),
                        Err(_) => break,
                    }
                    idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
                }
            }
            read = read_arrived(fallback_read), if !fallback_closed => {
                let arrived = match read {
                    Ok(arrived) => arrived,
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {
                        return Ok(FallbackRelayEnd::OriginReset);
                    }
                    Err(err) => return Err(err.into()),
                };
                if arrived.is_empty() {
                    fallback_closed = true;
                    let _ = client_write.shutdown().await;
                } else {
                    // Same write-side idle bound as the client->fallback arm.
                    match timeout(idle_timeout, client_write.write_all(&arrived)).await {
                        Ok(result) => result?,
                        Err(_) => break,
                    }
                    idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
                }
            }
        }
    }

    Ok(FallbackRelayEnd::Graceful)
}

async fn graceful_close_fallback_halves(
    client_read: &mut OwnedReadHalf,
    client_write: &mut OwnedWriteHalf,
    fallback_read: &mut OwnedReadHalf,
    fallback_write: &mut OwnedWriteHalf,
) {
    // FIN both directions first, then drain each to the peer's EOF (bounded), so
    // neither socket drops with queued bytes (which would RST). Concurrent so the
    // total teardown is bounded by one budget, not two.
    tokio::join!(
        graceful_fin_then_drain(client_read, client_write),
        graceful_fin_then_drain(fallback_read, fallback_write),
    );
}

/// Makes the coming close of `client` an RST, because its origin ended with one. That
/// discards unsent data, so first let the kernel transmit what the origin delivered
/// before its RST (bounded; not waiting for ACKs), as the kernel splice does.
async fn close_with_rst_once_sent(client: &TcpStream) {
    let _ = timeout(GRACEFUL_FIN_DRAIN_BUDGET, async {
        while has_unsent_data(client) {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    let _ = socket2::SockRef::from(client).set_linger(Some(Duration::ZERO));
}

/// Closes both ends before any session exists. An RST from the origin stays one.
async fn close_after_failed_accept(
    client: TcpStream,
    fallback: TcpStream,
    err: &HandshakeServerError,
) {
    if matches!(err, HandshakeServerError::Io(err) if err.kind() == io::ErrorKind::ConnectionReset)
    {
        close_with_rst_once_sent(&client).await;
        drop(client);
        graceful_close_tcp_stream(fallback).await;
    } else {
        tokio::join!(
            graceful_close_tcp_stream(client),
            graceful_close_tcp_stream(fallback),
        );
    }
}

/// Pre-PQ teardown: consume the buffered readers to recover the raw read halves,
/// then drain->FIN both directions (never a bare drop, which would RST). Used by
/// the pre-PQ deadline arm and by both forward-write deadline/peer-close arms so a
/// blocked forward write can no longer escape the phase deadline without a FIN.
async fn graceful_close_pre_pq(
    client_records: BufferedTlsRecordReader<OwnedReadHalf>,
    mut client_write: OwnedWriteHalf,
    fallback_records: BufferedTlsRecordReader<OwnedReadHalf>,
    mut fallback_write: OwnedWriteHalf,
) {
    let mut client_read = client_records.into_inner().into_inner();
    let mut fallback_read = fallback_records.into_inner().into_inner();
    graceful_close_fallback_halves(
        &mut client_read,
        &mut client_write,
        &mut fallback_read,
        &mut fallback_write,
    )
    .await;
}

/// The start of the origin's flight, up to its ServerHello. What one read returns goes to
/// the client in one write, as on the plain splice, so the segments keep the origin's
/// sizes. The records are taken from a copy.
#[derive(Debug, Default)]
pub(crate) struct OriginFlight {
    /// Bytes the client has beyond the last record taken.
    rest: Vec<u8>,
    sent_at: Option<Instant>,
}

impl OriginFlight {
    /// The next record, if the client has all of it.
    fn next_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.rest.len() < TLS_HEADER_LEN {
            return Ok(None);
        }
        let record_len = parse_header(&self.rest)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
            .total_len;
        if self.rest.len() < record_len {
            return Ok(None);
        }
        let rest = self.rest.split_off(record_len);
        Ok(Some(std::mem::replace(&mut self.rest, rest)))
    }
}

async fn read_forwarded_server_hello<
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
>(
    flight: &mut OriginFlight,
    fallback: &mut R,
    client: &mut W,
) -> Result<ForwardedServerHelloOutcome, HandshakeServerError> {
    timeout(HANDSHAKE_TIMEOUT, async {
        let mut buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
        let mut reassembly = ServerHelloReassembly::default();
        let mut ccs_records = 0;
        loop {
            let Some(record) = flight.next_record()? else {
                let n = fallback.read(&mut buf).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                }
                client.write_all(&buf[..n]).await?;
                flight.sent_at = Some(Instant::now());
                flight.rest.extend_from_slice(&buf[..n]);
                continue;
            };
            if record[0] == TLS_CONTENT_ALERT {
                return Ok(ForwardedServerHelloOutcome::OriginAlertForwarded);
            }
            if record[0] == 0x14 {
                if reassembly.started() || !is_compat_change_cipher_spec(&record) {
                    return Err(ServerHelloError::NotHandshakeRecord.into());
                }
                // The client has it, but it stays outside both endpoints'
                // ServerHello transcript/hash input.
                ccs_records += 1;
                if ccs_records > MAX_CHANGE_CIPHER_SPEC_RECORDS {
                    return Err(ServerHelloError::InvalidLength.into());
                }
                continue;
            }
            // TLS 1.2 can coalesce its plaintext Certificate after ServerHello.
            // Preserve the original first record for forwarding and strict-TLS
            // rejection, while TLS 1.3 still requires an exact handshake message.
            if !reassembly.started() {
                if let Ok(parsed) = parse_server_hello(&record) {
                    if !parsed.tls13_selected {
                        return Ok(ForwardedServerHelloOutcome::Hello(ForwardedServerHello {
                            raw_record: record,
                            parsed,
                        }));
                    }
                }
            }
            if reassembly.push_record(&record)? {
                let raw_record = reassembly.into_records();
                let parsed = parse_server_hello_records(&raw_record)?;
                return Ok(ForwardedServerHelloOutcome::Hello(ForwardedServerHello {
                    raw_record,
                    parsed,
                }));
            }
        }
    })
    .await
    .map_err(|_| HandshakeServerError::Timeout)?
}

#[cfg(test)]
pub(crate) async fn read_forwarded_server_hello_for_test(
    fallback: &mut TcpStream,
) -> Result<ForwardedServerHello, HandshakeServerError> {
    let mut flight = OriginFlight::default();
    match read_forwarded_server_hello(&mut flight, fallback, &mut tokio::io::sink()).await? {
        ForwardedServerHelloOutcome::Hello(hello) => Ok(hello),
        ForwardedServerHelloOutcome::OriginAlertForwarded => {
            Err(ServerHelloError::NotHandshakeRecord.into())
        }
    }
}

async fn forward_client_hrr_retry(
    client: &mut TcpStream,
    fallback: &mut TcpStream,
    first_ch: &crate::tls::client_hello::ClientHello,
    first_client_record: &[u8],
    splice_on_invalid: bool,
) -> Result<ClientHrrRetryOutcome, HandshakeServerError> {
    let compat_ccs = change_cipher_spec();
    let mut pending_ccs = false;
    let fallback_bytes = |pending_ccs: bool, record: Vec<u8>| -> Vec<u8> {
        if pending_ccs {
            let mut combined = Vec::with_capacity(compat_ccs.len() + record.len());
            combined.extend_from_slice(&compat_ccs);
            combined.extend_from_slice(&record);
            combined
        } else {
            record
        }
    };
    loop {
        let record = timeout(HANDSHAKE_TIMEOUT, read_record(client))
            .await
            .map_err(|_| HandshakeServerError::Timeout)??;
        if record.as_slice() == compat_ccs.as_slice() {
            if pending_ccs {
                if splice_on_invalid {
                    return Ok(ClientHrrRetryOutcome::FallbackBytes(fallback_bytes(
                        true, record,
                    )));
                }
                return Err(HandshakeServerError::ServerHello(
                    ServerHelloError::RetryClientHelloInvalid,
                ));
            }
            pending_ccs = true;
            continue;
        }
        let header = match parse_header(&record) {
            Ok(header) => header,
            Err(err) => {
                if splice_on_invalid {
                    return Ok(ClientHrrRetryOutcome::FallbackBytes(fallback_bytes(
                        pending_ccs,
                        record,
                    )));
                }
                return Err(ServerHelloError::Record(err).into());
            }
        };
        if header.content_type == TLS_CONTENT_ALERT {
            if splice_on_invalid {
                return Ok(ClientHrrRetryOutcome::FallbackBytes(fallback_bytes(
                    pending_ccs,
                    record,
                )));
            }
            // Relay ONLY a canonical 2-byte fatal TLS 1.3 alert (`15 03 03 00 02 02 <desc>`)
            // to the origin before tearing down so an active-probing origin observes
            // Safari's exact alert response, while rejecting oversized/malformed 0x15
            // records so an authenticated client cannot smuggle arbitrary bytes.
            if header.legacy_version == [0x03, 0x03]
                && header.payload_len == 2
                && record.len() == TLS_HEADER_LEN + 2
                && record[TLS_HEADER_LEN] == 0x02
            {
                let _ = write_all_with_handshake_timeout(fallback, &record).await;
            }
            return Err(HandshakeServerError::ServerHello(
                ServerHelloError::RetryClientHelloInvalid,
            ));
        }
        let parsed_ch2 = match parse_client_hello(&record) {
            Ok(parsed) => parsed,
            Err(_) => {
                if splice_on_invalid {
                    return Ok(ClientHrrRetryOutcome::FallbackBytes(fallback_bytes(
                        pending_ccs,
                        record,
                    )));
                }
                return Err(ServerHelloError::RetryClientHelloInvalid.into());
            }
        };
        if !single_handshake_message_fills_record(&record)
            || parsed_ch2.record_len != record.len()
            || !parsed_ch2.tls13_supported
            || parsed_ch2.client_random != first_ch.client_random
            || record[parsed_ch2.session_id_range.clone()]
                != first_client_record[first_ch.session_id_range.clone()]
            || parsed_ch2.sni != first_ch.sni
        {
            if splice_on_invalid {
                return Ok(ClientHrrRetryOutcome::FallbackBytes(fallback_bytes(
                    pending_ccs,
                    record,
                )));
            }
            return Err(HandshakeServerError::ServerHello(
                ServerHelloError::RetryClientHelloInvalid,
            ));
        }
        if pending_ccs {
            write_all_with_handshake_timeout(fallback, &compat_ccs).await?;
        }
        write_all_with_handshake_timeout(fallback, &record).await?;
        return Ok(ClientHrrRetryOutcome::Retry(record));
    }
}

fn single_handshake_message_fills_record(record: &[u8]) -> bool {
    if record.len() < TLS_HEADER_LEN + 4 {
        return false;
    }
    let body_len = ((record[TLS_HEADER_LEN + 1] as usize) << 16)
        | ((record[TLS_HEADER_LEN + 2] as usize) << 8)
        | (record[TLS_HEADER_LEN + 3] as usize);
    TLS_HEADER_LEN
        .checked_add(4)
        .and_then(|n| n.checked_add(body_len))
        == Some(record.len())
}

/// Adds a uniform `[0, jitter]` upward grace to `floor`. The floor is never
/// reduced, so this only ever extends a timeout: it removes the fixed constant a
/// prober could measure without ever giving a legitimate peer less time than the
/// previous behavior. Per-connection randomness (real thread RNG, not a seeded
/// stream) so the value is independent across connections.
fn jittered_timeout(floor: Duration, jitter: Duration) -> Duration {
    // Guard on the millisecond value actually used below, not on Duration::is_zero:
    // a sub-millisecond jitter is non-zero yet as_millis() == 0, which would make
    // gen_range(0..=0) silently return the bare floor while claiming to jitter.
    let jitter_ms = jitter.as_millis() as u64;
    if jitter_ms == 0 {
        return floor;
    }
    let extra = rand::thread_rng().gen_range(0..=jitter_ms);
    floor + Duration::from_millis(extra)
}

/// Client-facing first-record wait: floor + jitter. See [`FIRST_RECORD_WAIT_FLOOR`].
fn first_record_wait_timeout() -> Duration {
    let t = timeout_tuning();
    jittered_timeout(t.first_record_floor, t.first_record_jitter)
}

/// Camouflage relay idle backstop: floor + jitter. See [`FALLBACK_IDLE_TIMEOUT_FLOOR`].
fn fallback_idle_timeout() -> Duration {
    let t = timeout_tuning();
    jittered_timeout(t.fallback_idle_floor, t.fallback_idle_jitter)
}

/// Idle backstop for a cap-shed fallback relay. Deliberately the SAME distribution
/// as a healthy splice ([`fallback_idle_timeout`]) so a cap-shed close time is not a
/// probe-separable "box at cap" tell (the anti-amplification bound is carried by the
/// [`CAP_SHED_FALLBACK_SLOTS`] concurrency ceiling, not a tighter idle).
/// A named indirection so the test pins THIS — a future revert to a separate tight
/// band fails the guard instead of silently re-opening the disjoint-band tell.
fn cap_shed_fallback_idle() -> Duration {
    fallback_idle_timeout()
}

/// Replay freshness window sized to outlast the pre-PQ phase. The ClientHello
/// timestamp is committed only AFTER the client's PQ rekey, up to the pre-PQ
/// deadline (`fallback_idle_floor`) later, so the window must exceed that
/// deadline or a slow-but-legitimate client is rejected as Stale after the
/// server already did the full PQ exchange. `DEFAULT_REPLAY_WINDOW_SECS` is added
/// on top as clock-skew slack, and the window tracks the floor automatically so
/// the two budgets can never diverge.
///
/// NOTE: this window also sets replay-cache retention, so the cache fills at
/// `replay_cache_capacity / window` sustained handshakes/sec before fail-closing
/// with `CacheFull`. `DEFAULT_REPLAY_CACHE_CAPACITY` is sized against this window;
/// an operator who raises `fallback_idle_floor_ms` (widening the window) should
/// raise `replay_cache_capacity` to keep the same throughput headroom.
fn replay_freshness_window_secs() -> u64 {
    timeout_tuning()
        .fallback_idle_floor
        .as_secs()
        .saturating_add(DEFAULT_REPLAY_WINDOW_SECS)
}

/// Deployment-wide timeout tuning, set once at server startup from config.
/// Tests and any non-`run` caller fall back to the built-in constants.
#[derive(Clone, Copy)]
struct TimeoutTuning {
    first_record_floor: Duration,
    first_record_jitter: Duration,
    fallback_idle_floor: Duration,
    fallback_idle_jitter: Duration,
}

impl TimeoutTuning {
    fn defaults() -> Self {
        Self {
            first_record_floor: FIRST_RECORD_WAIT_FLOOR,
            first_record_jitter: FIRST_RECORD_WAIT_JITTER,
            fallback_idle_floor: FALLBACK_IDLE_TIMEOUT_FLOOR,
            fallback_idle_jitter: FALLBACK_IDLE_TIMEOUT_JITTER,
        }
    }

    fn from_server_config(config: &ServerConfig) -> Self {
        Self {
            first_record_floor: Duration::from_millis(config.first_record_wait_floor_ms),
            first_record_jitter: Duration::from_millis(config.first_record_wait_jitter_ms),
            fallback_idle_floor: Duration::from_millis(config.fallback_idle_floor_ms),
            fallback_idle_jitter: Duration::from_millis(config.fallback_idle_jitter_ms),
        }
    }
}

static TIMEOUT_TUNING: OnceLock<TimeoutTuning> = OnceLock::new();

fn timeout_tuning() -> TimeoutTuning {
    TIMEOUT_TUNING
        .get()
        .copied()
        .unwrap_or_else(TimeoutTuning::defaults)
}

/// Bounds a handshake-phase write so an authenticated peer that stops reading
/// cannot stall it indefinitely (pinning the slot/permits/fds between auth and
/// data mode). Reuses HANDSHAKE_TIMEOUT, the established handshake-phase bound.
async fn write_all_with_handshake_timeout<W>(
    stream: &mut W,
    buf: &[u8],
) -> Result<(), HandshakeServerError>
where
    W: AsyncWrite + Unpin,
{
    timeout(HANDSHAKE_TIMEOUT, stream.write_all(buf))
        .await
        .map_err(|_| HandshakeServerError::Timeout)?
        .map_err(HandshakeServerError::Io)
}

/// An origin connection opened speculatively while waiting for the first record.
///
/// Tracks any prefix already streamed so both authentication and fallback reuse
/// one origin connection without duplicating bytes.
enum PredialedOrigin {
    /// The dial completed before the read did.
    Ready(TcpStream),
    /// Prefix bytes already streamed while inspecting an incomplete record.
    Forwarded(TcpStream, usize),
    /// The read won while the dial was still in flight. Handed over rather than
    /// dropped so the splice path awaits THIS connect instead of starting a
    /// second one to the same origin.
    Pending(Pin<Box<dyn Future<Output = Result<TcpStream, HandshakeServerError>> + Send>>),
}

impl PredialedOrigin {
    /// Resolve to a connected origin, or `None` if the dial failed — in which case
    /// the caller falls back to dialing at give-up, the pre-existing behavior.
    async fn into_stream(self) -> Option<TcpStream> {
        match self {
            Self::Ready(stream) | Self::Forwarded(stream, _) => Some(stream),
            Self::Pending(dial) => dial.await.ok(),
        }
    }
}

fn release_predialed_origin(
    spare: PredialedOrigin,
    admission: Option<Arc<OwnedSemaphorePermit>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let _admission = admission;
        if let Some(spare) = spare.into_stream().await {
            graceful_close_tcp_stream(spare).await;
        }
    })
}

/// The first-record read plus any origin connection opened while waiting for it.
struct FirstReadWithOrigin {
    read: FirstClientRead,
    predialed_origin: Option<PredialedOrigin>,
}

/// Read the client's first record while starting the camouflage origin's clock
/// early for a silent peer (#197).
///
/// The client-facing budget is unchanged — a slow-but-legitimate client still gets
/// the full [`first_record_wait_timeout`]. The only thing that moves earlier is
/// the origin *dial*, which is what the prober's close-timing measurement actually
/// keys on. See [`FIRST_RECORD_PREDIAL_DELAY`].
///
/// A pre-dial failure is deliberately swallowed: the connection then behaves
/// exactly as before this change (the splice path dials at give-up), so a
/// broken/unreachable origin degrades into the pre-existing path rather than into
/// a new, separately observable one.
async fn read_first_client_record_predialing(
    client: &mut TcpStream,
    fallback_addr: &str,
) -> Result<FirstReadWithOrigin, HandshakeServerError> {
    let deadline = Instant::now() + first_record_wait_timeout();
    let predial_at = Instant::now() + FIRST_RECORD_PREDIAL_DELAY;
    let mut prefix = Vec::new();
    let mut expected = TLS_HEADER_LEN;
    let mut origin: Option<TcpStream> = None;
    let mut forwarded = 0;
    let mut dial_started = false;
    let mut dial_done = false;
    let addr = fallback_addr.to_owned();
    let mut dial: Pin<Box<dyn Future<Output = Result<TcpStream, HandshakeServerError>> + Send>> =
        Box::pin(async move {
            let stream = connect_fallback_with_timeout(&addr).await?;
            tune_tcp_stream(&stream)?;
            Ok::<TcpStream, HandshakeServerError>(stream)
        });
    let mut scratch = [0u8; 16 * 1024 + 256];
    let mut origin_reply = [0u8; 4096];
    loop {
        if let Some(stream) = origin.as_mut() {
            if forwarded < prefix.len() {
                if write_all_with_handshake_timeout(stream, &prefix[forwarded..])
                    .await
                    .is_err()
                {
                    // The pre-dialed origin already closed or reset before accepting
                    // more prefix bytes, possibly after writing a TLS alert into its
                    // RX buffer. Hand off with `forwarded = prefix.len()` so
                    // `relay_fallback` drains any pending origin reply or propagates
                    // an origin TCP RST instead of discarding the alert / bare-dropping.
                    let sent = prefix.len();
                    return Ok(FirstReadWithOrigin {
                        read: FirstClientRead::FallbackPrefix(prefix),
                        predialed_origin: origin
                            .map(|stream| PredialedOrigin::Forwarded(stream, sent)),
                    });
                }
                forwarded = prefix.len();
            }
        }
        let completed = prefix.len() >= expected;
        if completed || Instant::now() >= deadline {
            let valid_header = prefix.len() >= TLS_HEADER_LEN
                && prefix[0] == 0x16
                && prefix[1] == 3
                && matches!(prefix[2], 1..=3)
                && parse_header(&prefix).is_ok();
            if completed && expected == TLS_HEADER_LEN && valid_header {
                expected = parse_header(&prefix).expect("validated header").total_len;
                if prefix.len() < expected {
                    continue;
                }
            }
            let read = if completed && valid_header && expected > TLS_HEADER_LEN {
                FirstClientRead::Record(prefix)
            } else {
                FirstClientRead::FallbackPrefix(prefix)
            };
            let spare = origin
                .map(|stream| PredialedOrigin::Forwarded(stream, forwarded))
                .or_else(|| (dial_started && !dial_done).then_some(PredialedOrigin::Pending(dial)));
            return Ok(FirstReadWithOrigin {
                read,
                predialed_origin: spare,
            });
        }
        let read_len = (expected - prefix.len()).min(scratch.len());
        tokio::select! {
            biased;
            read = client.read(&mut scratch[..read_len]) => {
                match read {
                    Ok(0) => {
                        let spare = origin
                            .map(|stream| PredialedOrigin::Forwarded(stream, forwarded))
                            .or_else(|| (dial_started && !dial_done).then_some(PredialedOrigin::Pending(dial)));
                        return Ok(FirstReadWithOrigin { read: FirstClientRead::FallbackPrefix(prefix), predialed_origin: spare });
                    }
                    Ok(n) => {
                        prefix.extend_from_slice(&scratch[..n]);
                        // Inspect bytes already in the socket before starting a
                        // dial; promptly arriving complete hellos keep the fast path.
                        if prefix.len() < expected && !dial_started { dial_started = true; }
                    }
                    Err(err) => {
                        if let Some(stream) = origin { graceful_close_tcp_stream(stream).await; }
                        return Err(err.into());
                    }
                }
            }
            read = async { origin.as_mut().expect("guarded origin").read(&mut origin_reply).await }, if origin.is_some() => {
                let n = match read {
                    Ok(n) => n,
                    Err(err) => return Err(handle_predialed_origin_read_error(client, origin, err).await),
                };
                if n > 0 {
                    if let Err(err) = write_all_with_handshake_timeout(client, &origin_reply[..n]).await {
                        if let Some(stream) = origin { graceful_close_tcp_stream(stream).await; }
                        return Err(err);
                    }
                }
                // Origin alerts and FIN must reach a partial-hello probe without
                // waiting for the rest of the claimed record or our local timer.
                return Ok(FirstReadWithOrigin {
                    read: FirstClientRead::FallbackPrefix(prefix),
                    predialed_origin: origin.map(|stream| PredialedOrigin::Forwarded(stream, forwarded)),
                });
            }
            dialed = &mut dial, if dial_started && !dial_done => {
                dial_done = true;
                origin = dialed.ok();
            }
            _ = sleep_until(predial_at), if !dial_started => { dial_started = true; }
            _ = sleep_until(deadline) => {}
        }
    }
}

async fn handle_predialed_origin_read_error(
    client: &mut TcpStream,
    origin: Option<TcpStream>,
    err: io::Error,
) -> HandshakeServerError {
    if err.kind() == io::ErrorKind::ConnectionReset {
        // Propagate the origin's explicit TCP RST to the client.
        close_with_rst_once_sent(client).await;
        if let Some(stream) = origin {
            graceful_close_tcp_stream(stream).await;
        }
    } else if let Some(stream) = origin {
        tokio::join!(
            graceful_fin_then_drain_stream(client),
            graceful_close_tcp_stream(stream),
        );
    } else {
        graceful_fin_then_drain_stream(client).await;
    }
    err.into()
}

async fn connect_tcp_with_timeout(addr: &str) -> Result<TcpStream, HandshakeServerError> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    connect_future_with_timeout(connect_tuned_tcp_host(addr, deadline), HANDSHAKE_TIMEOUT).await
}

async fn connect_fallback_with_timeout(addr: &str) -> Result<TcpStream, HandshakeServerError> {
    type CachedDns = HashMap<String, (Instant, Result<Vec<SocketAddr>, io::ErrorKind>)>;
    static CACHE: OnceLock<tokio::sync::Mutex<CachedDns>> = OnceLock::new();
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    if let Ok(ip) = addr.parse::<SocketAddr>() {
        return connect_tuned_tcp_any(&[ip], deadline)
            .await
            .map_err(Into::into);
    }
    let resolve = async {
        // Only configured camouflage hosts enter this small cache. Holding the
        // async lock through resolution coalesces even failed concurrent lookups.
        let mut cache = CACHE.get_or_init(Default::default).lock().await;
        cache.retain(|_, (until, _)| *until > Instant::now());
        if !cache.contains_key(addr) {
            let resolved = crate::transport::tcp::resolve_tcp_host(addr)
                .await
                .map_err(|err| err.kind());
            let ttl = if resolved.is_ok() { 60 } else { 5 };
            if cache.len() >= 64 {
                cache.clear();
            }
            cache.insert(
                addr.to_owned(),
                (Instant::now() + Duration::from_secs(ttl), resolved),
            );
        }
        cache
            .get(addr)
            .expect("cached lookup")
            .1
            .clone()
            .map_err(|kind| io::Error::new(kind, "camouflage origin resolution failed"))
    };
    let addresses = timeout_at(deadline, resolve)
        .await
        .map_err(|_| HandshakeServerError::Timeout)??;
    connect_tuned_tcp_any(&addresses, deadline)
        .await
        .map_err(Into::into)
}

async fn connect_future_with_timeout<F>(
    connect: F,
    connect_timeout: Duration,
) -> Result<TcpStream, HandshakeServerError>
where
    F: Future<Output = io::Result<TcpStream>>,
{
    timeout(connect_timeout, connect)
        .await
        .map_err(|_| HandshakeServerError::OutboundConnectTimeout)?
        .map_err(HandshakeServerError::Io)
}

/// Tells whether a PX1Q can still follow once the origin has closed. The server
/// cannot read the TLS records it bridges, so their order, size and timing must do.
#[derive(Default)]
struct PrePqExchange {
    last_origin_data: Option<Instant>,
    last_client_record: Option<Instant>,
    /// The client's first record can be a Finished, which answers the whole flight.
    answered_flight: bool,
    /// Bytes the origin sent after such a record.
    reply_bytes: usize,
}

impl PrePqExchange {
    fn origin_data(&mut self, now: Instant, len: usize) {
        self.last_origin_data = Some(now);
        if self.answered_flight {
            self.reply_bytes += len;
        }
    }

    fn client_record(&mut self, now: Instant, min_rtt: Duration) {
        if self.last_client_record.is_none() {
            // A Finished comes a round trip after the flight. A record that overlaps
            // the flight does not, and the rest of that flight is no reply to it. Half
            // a round trip allows for an origin that sends more right after its flight.
            self.answered_flight = self
                .last_origin_data
                .is_some_and(|sent| now.duration_since(sent) >= min_rtt / 2);
        }
        self.last_client_record = Some(now);
    }

    /// Until when to wait for PX1Q once the origin has closed.
    ///
    /// An origin that rejects the client sends two alerts at most, and the client must
    /// see that close when a direct connection would. More, say session tickets or
    /// HTTP/2 SETTINGS, means that the origin accepted the client's Finished: this is a
    /// real client, whose PX1Q may have crossed the close.
    fn px1q_deadline(&self, now: Instant) -> Instant {
        match self.last_client_record {
            Some(record) if self.reply_bytes > 2 * TLS13_ALERT_RECORD_LEN => {
                record + PX1Q_AFTER_ORIGIN_CLOSE_GRACE
            }
            _ => now,
        }
    }
}

/// Tracks framing without buffering or re-segmenting the origin byte pump.
#[derive(Default)]
struct PrePqOriginBoundary {
    header: [u8; TLS_HEADER_LEN],
    header_pos: usize,
    payload_remaining: usize,
}

impl PrePqOriginBoundary {
    fn pending_bytes(&self) -> usize {
        if self.payload_remaining > 0 {
            self.payload_remaining
        } else if self.header_pos > 0 {
            TLS_HEADER_LEN - self.header_pos
        } else {
            0
        }
    }

    fn advance(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if self.payload_remaining > 0 {
                let consumed = self.payload_remaining.min(bytes.len());
                self.payload_remaining -= consumed;
                bytes = &bytes[consumed..];
                if self.payload_remaining == 0 {
                    self.header_pos = 0;
                }
            } else {
                let consumed = (TLS_HEADER_LEN - self.header_pos).min(bytes.len());
                self.header[self.header_pos..self.header_pos + consumed]
                    .copy_from_slice(&bytes[..consumed]);
                self.header_pos += consumed;
                bytes = &bytes[consumed..];
                if self.header_pos == TLS_HEADER_LEN {
                    self.payload_remaining = parse_header(&self.header)
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?
                        .payload_len;
                    if self.payload_remaining == 0 {
                        self.header_pos = 0;
                    }
                }
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_authenticated_data_mode(
    mut handshake: AuthenticatedHandshake,
    fixed_data_target: Option<&str>,
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
    identity_secret_key: Arc<crate::process_hardening::MaskedSecret>,
    pq_mode: PqMode,
    data_aead: DataAeadPolicy,
    sandwich_secret: &[u8],
    traffic: TrafficConfig,
    udp: &UdpConfig,
    mut pending_replay: Option<PendingReplayEntry>,
    cid: u64,
    mut admission: Option<Arc<OwnedSemaphorePermit>>,
    mut source_slot: Option<SourcePermit>,
) -> Result<(), HandshakeServerError> {
    handshake.session_keys.protect_secret_memory();
    let padding = PaddingProfile::from_config(traffic)?;
    let timing = TimingProfile::from_config(traffic);
    let cover = CoverTrafficProfile::from_config(traffic);
    let mut client_open = DataRecordCodec::new(
        AeadCodec::new(
            handshake.session_keys.client_key,
            handshake.session_keys.client_nonce,
        ),
        padding,
        CLIENT_TO_SERVER_AAD,
    );
    let mut server_seal = DataRecordCodec::new(
        AeadCodec::new(
            handshake.session_keys.server_key,
            handshake.session_keys.server_nonce,
        ),
        padding,
        SERVER_TO_CLIENT_AAD,
    );
    client_open.protect_secret_memory();
    server_seal.protect_secret_memory();

    let (client_read, mut client_write) = handshake.client.into_split();
    let (fallback_read, mut fallback_write) = handshake.fallback.into_split();
    let mut client_records = TlsRecordReader::buffered(client_read).tls13_only();
    let mut fallback_records = TlsRecordReader::buffered(fallback_read);
    // #1 (shrink the residency window): client->target plaintext is decrypted in
    // place into this buffer, so wrap it in `Zeroizing` to scrub on drop at every
    // exit of this relay. Best-effort: `Zeroizing` wipes the live `[0..len)` of the
    // final buffer only — a record larger than capacity reallocs and frees the old
    // (plaintext) buffer un-scrubbed, and a truncate leaves a stale capacity tail.
    // It removes the dominant exposure (the last record sitting in a long-lived
    // named buffer), not every fragment. See the realloc-scrub follow-up.
    let mut client_record = WipeOnDrop::default();
    // Raw byte scratch for the origin->client camouflage forward (D5). The origin
    // direction is now a verbatim byte pump (preserving the origin's native TCP
    // segmentation) rather than a per-record re-frame, so it reads into a fixed
    // buffer exactly like `relay_fallback_userspace_loop`, not into a record Vec.
    let mut fallback_relay_buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
    let mut client_camouflage_records_before_pq = 0usize;
    let mut client_camouflage_bytes_before_pq = 0usize;
    let mut fallback_bytes_before_pq = 0usize;
    let mut origin_boundary = PrePqOriginBoundary::default();
    // The camouflage origin can finish its side (TLS `close_notify` + FIN) before
    // the authenticated client's PX1Q reaches us — a real origin closes a
    // completed HTTP/2 GET whenever it likes, and on a high-RTT link the client's
    // PX1Q is still in flight when that close arrives. The origin closing is NOT a
    // session-fatal event: the server is about to drop the origin the instant
    // PX1Q arrives anyway (the splice exists only to cover the camouflage
    // handshake). So when the origin half closes, stop pumping it and keep waiting
    // for PX1Q on the client arm, rather than tearing the whole handshake down and
    // leaving the client to read a FIN where it expects PX1K. `false` disables the
    // fallback->client select arm (mirroring the byte-limit pause already there),
    // so the loop proceeds on the client and deadline arms with no busy-spin.
    // The wait lasts only while a PX1Q can still be under way: anyone else must see
    // the origin's close when the origin closes, see `PrePqExchange`.
    let mut fallback_open = true;
    // A failed forward write ends only that direction: what the origin sent before
    // it closed, and the close itself, still arrive on the fallback->client arm.
    let mut fallback_writable = true;
    let mut origin_reset = false;
    let mut px1q_started = false;
    let mut exchange = PrePqExchange::default();
    // Origin bytes that went to the client together with the ServerHello.
    let OriginFlight { rest, sent_at } = handshake.origin_flight;
    if let Some(sent_at) = sent_at.filter(|_| !rest.is_empty()) {
        exchange.origin_data(sent_at, rest.len());
        fallback_bytes_before_pq = rest.len();
    }
    if let Err(err) = origin_boundary.advance(&rest) {
        tracing::debug!(cid, error = %err, "invalid origin record after its ServerHello; graceful teardown");
        graceful_close_pre_pq(
            client_records,
            client_write,
            fallback_records,
            fallback_write,
        )
        .await;
        return Ok(());
    }
    drop(rest);
    // Reassembles the client's PQ rekey (PX1Q), now split across several
    // variable-length FramedChunk records (PAR-21). On this direction no
    // camouflage interleaves after the handshake — the client writes all chunks
    // contiguously in one flight — so successive opened records accumulate here
    // until the full rekey frame is recovered.
    let mut pq_rekey_reassembler = FramedReassembler::default();

    tracing::debug!(
        cid,
        sni = %handshake.client_hello.sni,
        "authenticated pre-data mode started; waiting for client PQ rekey"
    );

    // Hard deadline for the whole pre-PQ phase. A client that completes the
    // camouflage handshake (passing PSK/X25519 auth) must send its PQ rekey
    // record promptly (legitimately within milliseconds). This deadline is NOT
    // reset by incoming records: otherwise a malicious authenticated client could
    // trickle one camouflage record just under the timeout forever — never
    // sending the PQ rekey — pinning the global connection slot, the per-source
    // permit, and both fds, and forwarding each record to the fallback origin
    // unbounded. A fixed, generous deadline bounds the entire phase regardless.
    // Anchored as an absolute Instant so it also bounds a BLOCKED forward write
    // (via timeout_at below), not only an idle wait inside the select.
    let pre_pq_deadline = Instant::now() + fallback_idle_timeout();
    let mut px1q_deadline = pre_pq_deadline;

    // Leaves with the client bytes the origin has not seen, once this connection can
    // only be a plain one: it then goes back to the bare origin splice below.
    let mut unforwarded = loop {
        tokio::select! {
            // A PX1Q that has arrived counts, whatever the origin did meanwhile, and
            // a record sent ahead of the origin's flight is seen ahead of it.
            biased;
            read = client_records.read_record_into(&mut client_record) => {
                match read {
                    Ok(()) => {}
                    // Not TLS framing, or the client's half-close: a client that has
                    // PX1Q left to send does neither, and the origin must react to it.
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                        ) =>
                    {
                        break Vec::new();
                    }
                    Err(err) if client_records.at_record_boundary() && is_clean_close(&err) => {
                        graceful_close_pre_pq(
                            client_records,
                            client_write,
                            fallback_records,
                            fallback_write,
                        )
                        .await;
                        return Ok(());
                    }
                    Err(err) => {
                        graceful_close_pre_pq(
                            client_records,
                            client_write,
                            fallback_records,
                            fallback_write,
                        )
                        .await;
                        return Err(HandshakeServerError::Io(err));
                    }
                };
                log_record_read(
                    cid,
                    "client->server",
                    "server-predata-client-reader",
                    &client_record,
                );

                match client_open.open(&client_record) {
                    Ok(chunk_payload) => {
                        // Accumulate PX1Q chunks; proceed only once the whole
                        // rekey frame is reassembled. Incomplete => wait for the
                        // next chunk (still bounded by pre_pq_deadline, which is
                        // not reset by incoming records). Malformed framing/payload
                        // from the (already authenticated) client tears down
                        // gracefully (drain->FIN), never a bare-drop RST -- the
                        // no-RST contract every other arm in this loop honors.
                        let first_payload = match pq_rekey_reassembler
                            .push(&chunk_payload, pq_mode.request_frame_limit())
                        {
                            Ok(Some(payload)) => payload,
                            Ok(None) => {
                                // Only a real client can seal a chunk; the rest follows.
                                px1q_started = true;
                                px1q_deadline = pre_pq_deadline;
                                continue;
                            }
                            Err(err) => {
                                tracing::debug!(cid, error = %err, "malformed PX1Q chunk framing; graceful teardown");
                                graceful_close_pre_pq(
                                    client_records,
                                    client_write,
                                    fallback_records,
                                    fallback_write,
                                )
                                .await;
                                return Ok(());
                            }
                        };
                        let pq_rekey = match PqRekeyRequest::decode_ref(&first_payload)
                            .map_err(HandshakeServerError::from)
                            .and_then(|request| {
                                pq_mode.split_public_keys(request.client_mlkem_public_key)?;
                                Ok(request)
                            })
                        {
                            Ok(pq_rekey) => pq_rekey,
                            Err(err) => {
                                tracing::debug!(cid, error = %err, "malformed PX1Q payload; graceful teardown");
                                graceful_close_pre_pq(
                                    client_records,
                                    client_write,
                                    fallback_records,
                                    fallback_write,
                                )
                                .await;
                                return Ok(());
                            }
                        };
                        let client_x25519_public = pq_rekey.client_x25519_public;
                        if !commit_pending_replay_entry(&mut pending_replay).await? {
                            tracing::warn!(cid, "closing on replayed ClientHello after data proof");
                            // Blur the replay close-time tell (M-5): hold the inert
                            // connection for a WIDE jittered delay before tearing it
                            // down, so the FIN no longer lands at a near-fixed moment
                            // a PSK-holding observer could time to confirm a replay
                            // was flagged. Drawn from [0, jitter] so there is no fixed
                            // lower edge. Nothing is forwarded during the wait (no
                            // origin-side cost); replays are rare, so this never
                            // affects throughput.
                            sleep(jittered_timeout(
                                REPLAY_CLOSE_DELAY_FLOOR,
                                REPLAY_CLOSE_DELAY_JITTER,
                            ))
                            .await;
                            // Graceful drain->FIN instead of a bare drop (M-1). At
                            // this point the fallback origin's read half (and any
                            // client RX buffered in the record reader) may hold
                            // unread bytes, so dropping the sockets would make
                            // close() emit a RST -- the FIN/RST tell every other
                            // teardown here avoids. Mirrors the pre-PQ-deadline
                            // teardown above; covers Replayed/Stale/CacheFull.
                            let mut client_read = client_records.into_inner().into_inner();
                            let mut fallback_read = fallback_records.into_inner().into_inner();
                            graceful_close_fallback_halves(
                                &mut client_read,
                                &mut client_write,
                                &mut fallback_read,
                                &mut fallback_write,
                            )
                            .await;
                            return Ok(());
                        }
                        // PX1K is a new TLS record: first finish only the record
                        // whose prefix the raw origin pump already forwarded.
                        // The reserved headroom keeps this inside the unchanged
                        // client/server camouflage byte ceiling.
                        let finish_origin_record = async {
                            while origin_boundary.pending_bytes() > 0 {
                                let needed = origin_boundary.pending_bytes();
                                if needed > PRE_PQ_FALLBACK_FORWARD_BYTE_LIMIT.saturating_sub(fallback_bytes_before_pq) {
                                    return Err(io::Error::new(io::ErrorKind::InvalidData,
                                        "camouflage byte budget exhausted inside origin record"));
                                }
                                let n = timeout_at(pre_pq_deadline,
                                    fallback_records.get_mut().read(&mut fallback_relay_buf[..needed]))
                                    .await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut,
                                        "pre-PQ origin record completion timed out"))??;
                                if n == 0 {
                                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof,
                                        "origin closed inside a camouflage record"));
                                }
                                origin_boundary.advance(&fallback_relay_buf[..n])?;
                                timeout_at(pre_pq_deadline, client_write.write_all(&fallback_relay_buf[..n]))
                                    .await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut,
                                        "pre-PQ origin record forward timed out"))??;
                                fallback_bytes_before_pq += n;
                            }
                            Ok::<(), io::Error>(())
                        }.await;
                        if let Err(err) = finish_origin_record {
                            tracing::debug!(cid, error = %err, "incomplete origin record at PQ cutover; graceful teardown");
                            graceful_close_pre_pq(client_records, client_write, fallback_records, fallback_write).await;
                            return Ok(());
                        }
                        let (server_ephemeral_public, mut x25519_ephemeral_shared) = {
                            let server_ephemeral = X25519KeyPair::generate();
                            crate::process_hardening::protect_secret_bytes(
                                "pq_rekey.server_x25519_private",
                                &server_ephemeral.private,
                            );
                            let shared = Zeroizing::new(x25519_shared_secret(
                                &server_ephemeral.private,
                                &client_x25519_public,
                            ));
                            (server_ephemeral.public, shared)
                        };
                        let cipher_suite = server_data_cipher_suite(pq_mode, data_aead)?;
                        let (key_exchange_payload, mut pq_shared_secret, pq_identity_binding) =
                            encapsulate_pq_blocking(
                                pq_mode,
                                first_payload,
                                server_ephemeral_public,
                                cipher_suite,
                            )
                            .await?;
                        crate::process_hardening::protect_secret_bytes(
                            "pq_rekey.kem_shared_secret",
                            &*pq_shared_secret,
                        );
                        let mut rng = StdRng::from_entropy();
                        // Shape the key-exchange (PX1K) record into the SAME
                        // browser-modeled distribution + aggregate decorrelation pad as
                        // the client PX1Q and the identity proof below (PAR-35), so the
                        // whole post-handshake burst shares one coherent H2-page-like
                        // regime instead of reading as a second, heavier PQ exchange.
                        // Sealed into one buffer => one write => single flight.
                        let mut key_exchange_record = Vec::new();
                        // Cap the shaped chunk size to what `server_seal` can seal under
                        // its padding profile so a heavy `max_padding` config cannot push
                        // a shaped record past the TLS record limit (the aggregate pad on
                        // the last record is reserved too). The padding profile is
                        // unchanged by the PQ rekey below, so this cap also governs the
                        // identity flight.
                        let max_pq_chunk = crate::protocol::command::pq_flight_max_chunk_size(
                            server_seal.max_plaintext_len(),
                        );
                        let key_exchange_chunks = FramedChunk::encode_all_browser_shaped(
                            &key_exchange_payload,
                            max_pq_chunk,
                            &mut rng,
                        )?;
                        server_seal.seal_pq_flight(
                            &key_exchange_chunks,
                            &mut rng,
                            &mut key_exchange_record,
                        )?;
                        log_outer_write(
                            cid,
                            "server->client",
                            "server-key-exchange-writer",
                            key_exchange_payload.len(),
                            &key_exchange_record,
                        );
                        write_all_with_handshake_timeout(&mut client_write, &key_exchange_record)
                            .await?;
                        tracing::debug!(
                            cid,
                            client_camouflage_records_before_pq,
                            client_camouflage_bytes_before_pq,
                            fallback_bytes_before_pq,
                            key_exchange_record_len = key_exchange_record.len(),
                            "server key exchange record written"
                        );
                        let rekeyed_keys = apply_server_pq_rekey(
                            cipher_suite,
                            &mut client_open,
                            &mut server_seal,
                            &handshake.session_keys,
                            &x25519_ephemeral_shared,
                            &pq_shared_secret,
                            sandwich_secret,
                        )?;
                        // Wipe the slots in this future before moving their owners into drop.
                        x25519_ephemeral_shared.zeroize();
                        pq_shared_secret.zeroize();
                        drop(x25519_ephemeral_shared);
                        drop(pq_shared_secret);
                        // Advance the session's live keys to the post-rekey epoch so
                        // any later derivation root (mux-over-QUIC per-substream keys)
                        // matches the client's post-rekey `data_session` keys. Without
                        // this, substream codecs would derive from the stale epoch-0
                        // chain secret and every substream AEAD-open would fail.
                        handshake.session_keys = rekeyed_keys;
                        handshake.session_keys.protect_secret_memory();
                        let identity_signature = sign_server_identity_blocking(
                            pq_mode,
                            identity_secret_key,
                            handshake.session_keys.transcript_hash,
                            handshake.server_public_key,
                            pq_identity_binding,
                            handshake.session_keys.epoch,
                        )
                        .await?;
                        let identity_payload = ServerIdentityProof {
                            signature: identity_signature,
                        }
                        .encode()?;
                        // Shape the identity proof into the SAME browser-modeled
                        // record-size distribution as PX1Q/PX1K (PAR-35), so the whole
                        // server burst is one coherent regime with no observable
                        // [256,1024]->[960,1320] switch to segment on.
                        let identity_chunks = ServerIdentityChunk::encode_all_browser_shaped(
                            &identity_payload,
                            max_pq_chunk,
                            &mut rng,
                        )?;
                        // The high-mode proof spans many records. Keep it a single
                        // flight instead of paying a configured delay for each chunk.
                        let identity_timing = if pq_mode == PqMode::High {
                            TimingProfile::from_config(TrafficConfig::default())
                        } else {
                            timing
                        };
                        write_server_identity_chunks(
                            &mut client_write,
                            &mut server_seal,
                            identity_chunks,
                            &mut rng,
                            identity_timing,
                            cid,
                        )
                        .await?;

                        let origin = fallback_records.into_inner().into_inner()
                            .reunite(fallback_write).expect("paired origin halves");
                        drop(release_predialed_origin(PredialedOrigin::Ready(origin), admission.clone()));
                        // Release the fallback read half too: it owns the
                        // fallback origin's read-side fd, which is no longer
                        // needed once the client has switched to ParallaX data
                        // mode. Without this, the fd lingers for the entire
                        // proxied session (one extra fd per authenticated relay,
                        // beyond the 2 the connection limit budgets).
                        // Bound the wait for the first data-mode record. Without a
                        // deadline, an authenticated client that completes the PQ
                        // rekey but never sends a CONNECT/data record pins this
                        // connection's slot, per-source permit, and both fds
                        // indefinitely (the post-CONNECT relay watchdog is only
                        // reached after this read returns).
                        match timeout(
                            fallback_idle_timeout(),
                            client_records.read_record_into(&mut client_record),
                        )
                        .await
                        {
                            Ok(result) => match result {
                                Ok(()) => {}
                                Err(err) if client_records.at_record_boundary() && is_clean_close(&err) => {
                                    graceful_close_client_halves(client_records, client_write).await;
                                    return Ok(());
                                }
                                Err(err) => {
                                    graceful_close_client_halves(client_records, client_write).await;
                                    return Err(HandshakeServerError::Io(err));
                                }
                            },
                            Err(_) => {
                                tracing::debug!(
                                    cid,
                                    "no data-mode record before idle backstop; tearing down"
                                );
                                // Graceful drain->FIN on the client (the fallback
                                // halves were already dropped above): avoid a RST
                                // if the client left unread bytes buffered.
                                graceful_close_client_halves(client_records, client_write).await;
                                return Ok(());
                            }
                        }
                        log_record_read(
                            cid,
                            "client->server",
                            "server-connect-reader",
                            &client_record,
                        );
                        let mut first_payload_range =
                            match client_open.open_in_place_payload_range(&mut client_record) {
                                Ok(range) => range,
                                Err(err) => {
                                    // Post-handshake MITM bit-flip or invalid record:
                                    // FIN-first drain so queued client RX never emits TCP RST.
                                    graceful_close_client_halves(client_records, client_write)
                                        .await;
                                    return Err(err.into());
                                }
                            };
                        tracing::debug!(
                            cid,
                            client_camouflage_records_before_pq,
                            fallback_bytes_before_pq,
                            "ParallaX data mode switch confirmed"
                        );
                        // The first data record opened under the session keys:
                        // only the operator's own client gets here (a replayed or
                        // stalled hello never does), so the per-source cap, which
                        // bounds unauthenticated slot pinning, stops counting it.
                        // The global limit still bounds every session.
                        drop(source_slot.take());

                        // Keep the accepted QUIC connection and H3 streams only
                        // after a verified probe. Other sessions relay over TCP.
                        let mut retained_quic: Option<ServerProbedQuic> = None;
                        let mut quic_cleanup = SessionQuicCloseGuard(None);

                        // Client-initiated, fail-soft UDP negotiation (PX1G). The
                        // server NEVER offers UDP unsolicited. When udp.enabled it
                        // offers, probes, and -- only if the client reports the
                        // probe Verified (PX1P) -- RETAINS the QUIC connection for
                        // the single-Connect data relay. This keeps every
                        // config/version combination desync-free.
                        if crate::protocol::command::UdpRequest::has_magic(
                            &client_record[first_payload_range.clone()],
                        ) {
                            use crate::protocol::command::{
                                UdpDecline, UdpOffer, UdpProbeAck, UdpProbeStatus, UDP_CC_BBR,
                                UDP_DECLINE_DISABLED, UDP_FEC_ADAPTIVE,
                            };

                            let offered = if udp.enabled {
                                // Route through the process-wide stable carrier (bound
                                // on the server's listen address in `run`): register
                                // this session's offer_id and hand the client the
                                // stable QUIC port. The carrier marker-terminates the
                                // client and delivers the connection here by offer_id
                                // (the client sets it as its first-Initial DCID),
                                // splicing every unauthenticated Initial to the origin.
                                // No per-session endpoint is bound.
                                let carrier = SERVER_QUIC_CARRIER
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                                    .clone();
                                match carrier {
                                    Some(carrier) => match carrier.local_addr() {
                                        Ok(addr) if addr.port() != 0 => {
                                            let offer_id: [u8; 16] = rand::random();
                                            let rx = carrier.register(offer_id);
                                            // The client connects QUIC to the same
                                            // stable host:port it reached us on over
                                            // TCP (the carrier's bound port).
                                            Some((carrier, offer_id, addr.port(), rx))
                                        }
                                        _ => None,
                                    },
                                    None => None,
                                }
                            } else {
                                None
                            };

                            if let Some((carrier, offer_id, port, rx)) = offered {
                                // Item #3a: from the moment `carrier.register` ran
                                // (producing `rx`), guarantee the offer_id is
                                // unregistered on EVERY exit — including the offer
                                // seal / offer-record write `?` below, which return
                                // before the probe-timeout arm that used to be the
                                // sole unregister and would otherwise leak the
                                // registry entry.
                                let _offer_registration = OfferRegistrationGuard {
                                    carrier: carrier.clone(),
                                    offer_id,
                                };
                                let offer = UdpOffer {
                                    offer_id,
                                    udp_port: port,
                                    port_hop_seed: 0,
                                    cc: UDP_CC_BBR,
                                    fec_profile: UDP_FEC_ADAPTIVE,
                                    ignore_client_bandwidth: false,
                                }
                                .encode()
                                .expect("valid udp offer");
                                // C4: snap this PX1O onto a CONNECT size band (reuses
                                // C3 shaping) instead of a tiny fixed control record.
                                let offer_record = seal_control_frame_band_shaped(
                                    &mut server_seal,
                                    &offer,
                                    &mut rng,
                                )?;
                                write_all_with_handshake_timeout(&mut client_write, &offer_record)
                                    .await?;

                                // Allow slack for offer propagation and the client's
                                // RTT-aware budget. The handoff and H3 exchange share
                                // one deadline.
                                let probe_budget = Duration::from_millis(
                                    u64::from(udp.probe_timeout_ms.max(1)),
                                )
                                .saturating_mul(2);
                                let probe_deadline = Instant::now() + probe_budget;
                                let expect_ip = client_write.peer_addr().ok().map(|a| a.ip());
                                let (ack_status, probed_conn) = {
                                    let probe = async {
                                        let Ok(Ok(pending)) = timeout_at(probe_deadline, rx).await
                                        else {
                                            carrier.unregister(&offer_id);
                                            return None;
                                        };
                                        let conn = pending.into_connection();
                                        quic_cleanup.0 = Some(conn.clone());
                                        // Require the authenticated TCP peer's source IP
                                        // before using the carrier for this session.
                                        if expect_ip
                                            .is_none_or(|ip| conn.remote_address().ip() != ip)
                                        {
                                            tracing::debug!(
                                                cid,
                                                peer = %conn.remote_address(),
                                                "declining fast-plane QUIC (source IP / fail-closed)"
                                            );
                                            conn.close(0u32.into(), b"source-ip-mismatch");
                                            quic_cleanup.0 = None;
                                            return None;
                                        }
                                        let probed = serve_probed_quic_on_conn(
                                            conn,
                                            sandwich_secret,
                                            &offer_id,
                                            cid,
                                            probe_deadline,
                                        )
                                        .await;
                                        if probed.is_none() {
                                            quic_cleanup.0 = None;
                                        }
                                        probed
                                    };
                                    tokio::pin!(probe);

                                    // An authenticated negative outcome can end the
                                    // UDP wait early. Keep the same TCP read future
                                    // if QUIC finishes while a record is in progress.
                                    client_record.clear();
                                    let (ack_read, completed_probe) = {
                                        let ack = client_records.read_record_into(&mut client_record);
                                        tokio::pin!(ack);
                                        tokio::select! {
                                            ack = &mut ack => (Ok(ack), None),
                                            probed = &mut probe => (
                                                tokio::time::timeout(PX1_CONTROL_READ_TIMEOUT, ack).await,
                                                Some(probed),
                                            ),
                                        }
                                    };
                                    match ack_read {
                                        Ok(Ok(())) => {}
                                        Ok(Err(err)) if client_records.at_record_boundary() && is_clean_close(&err) => {
                                            graceful_close_client_halves(client_records, client_write).await;
                                            return Ok(());
                                        }
                                        Ok(Err(err)) => {
                                            graceful_close_client_halves(client_records, client_write).await;
                                            return Err(HandshakeServerError::Io(err));
                                        }
                                        Err(_) => {
                                            tracing::warn!(
                                                cid,
                                                "udp PX1P ack read timed out; releasing QUIC connection"
                                            );
                                            graceful_close_client_halves(client_records, client_write).await;
                                            return Err(HandshakeServerError::Io(io::Error::new(
                                                io::ErrorKind::TimedOut,
                                                "udp PX1P ack read timed out",
                                            )));
                                        }
                                    }
                                    let ack_range = match client_open
                                        .open_in_place_payload_range(&mut client_record)
                                    {
                                        Ok(range) => range,
                                        Err(err) => {
                                            graceful_close_client_halves(client_records, client_write).await;
                                            return Err(err.into());
                                        }
                                    };
                                    let ack_status =
                                        match UdpProbeAck::decode(&client_record[ack_range]) {
                                            Ok(ack) if ack.offer_id == offer_id => {
                                                tracing::info!(cid, status = ?ack.status, "udp probe ack");
                                                Some(ack.status)
                                            }
                                            Ok(ack) => {
                                                tracing::debug!(
                                                    cid,
                                                    status = ?ack.status,
                                                    "udp probe ack offer_id mismatch; declining"
                                                );
                                                None
                                            }
                                            Err(err) => {
                                                tracing::debug!(cid, error = %err, "udp probe ack decode failed");
                                                None
                                            }
                                        };
                                    let probed = match completed_probe {
                                        Some(probed) => probed,
                                        None if ack_status == Some(UdpProbeStatus::Verified) => {
                                            probe.await
                                        }
                                        None => None,
                                    };
                                    (ack_status, probed)
                                };

                                // Retain the QUIC connection for the data relay
                                // ONLY when the client reported the probe Verified.
                                // The PX1P status is the single authoritative
                                // cross-side fact (the server cannot otherwise
                                // observe whether its queued echo reached the
                                // client), so both ends gate on the SAME signal:
                                // the client commits its relay to QUIC iff its probe
                                // was Verified, and the server retains iff the ack
                                // says Verified. Otherwise close only the accepted
                                // connection and continue over TCP.
                                match udp_retention_decision(ack_status, probed_conn.is_some()) {
                                    UdpRetentionDecision::Retain => {
                                        let probed = probed_conn
                                            .expect("Retain implies a retained connection");
                                        probed
                                            .conn
                                            .enable_large_stream_windows(probed.relay_send.id());
                                        tracing::info!(
                                            cid,
                                            "retaining QUIC fast-plane connection for data relay"
                                        );
                                        #[cfg(test)]
                                        {
                                            *RETAINED_QUIC_CONN_FOR_TEST
                                                .lock()
                                                .expect("retained quic test hook poisoned") =
                                                Some(carrier.endpoint_handle());
                                        }
                                        retained_quic = Some(probed);
                                    }
                                    UdpRetentionDecision::HardFail => {
                                        // Verified ack but we no longer hold the
                                        // probed connection (the probe budget elapsed
                                        // after serve_probe queued its echo). The
                                        // client has committed its relay to QUIC and
                                        // will reset, so fail identically instead of
                                        // silently diverging onto TCP. The shared
                                        // carrier persists for other sessions. (L-7)
                                        tracing::warn!(
                                            cid,
                                            "Verified PX1P ack but server lost the probed QUIC \
                                             connection; resetting to stay aligned with the client"
                                        );
                                        return Err(HandshakeServerError::Io(io::Error::new(
                                            io::ErrorKind::ConnectionAborted,
                                            "Verified PX1P ack with no retained QUIC connection",
                                        )));
                                    }
                                    UdpRetentionDecision::StayOnTcp => {
                                        // Not Verified: the client also stays on TCP.
                                        // Close any accepted connection (the shared
                                        // carrier itself persists for other sessions).
                                        if let Some(conn) = quic_cleanup.0.take() {
                                            conn.close(0u32.into(), b"done");
                                        }
                                    }
                                }
                            } else {
                                let decline = UdpDecline {
                                    reason: UDP_DECLINE_DISABLED,
                                }
                                .encode();
                                // C6: snap this PX1N onto a CONNECT size band (reuses
                                // C3 shaping) instead of a tiny fixed control record.
                                let decline_record = seal_control_frame_band_shaped(
                                    &mut server_seal,
                                    &decline,
                                    &mut rng,
                                )?;
                                write_all_with_handshake_timeout(
                                    &mut client_write,
                                    &decline_record,
                                )
                                .await?;
                            }

                            // Read the client's real first command.
                            client_record.clear();
                            // BOUNDED read: on the Verified path we are now holding
                            // the retained QUIC endpoint + connection in
                            // `retained_quic` (and on the non-Verified path the
                            // endpoint was already closed above). A misbehaving
                            // client that sent a Verified PX1P but then withholds the
                            // real command would pin the retained UDP fd + connection
                            // indefinitely; bound the read and, on timeout, eagerly
                            // release whatever is held before failing.
                            match tokio::time::timeout(
                                PX1_CONTROL_READ_TIMEOUT,
                                client_records.read_record_into(&mut client_record),
                            )
                            .await
                            {
                                Ok(res) => match res {
                                    Ok(()) => {}
                                    Err(err) if client_records.at_record_boundary() && is_clean_close(&err) => {
                                        drop_retained_quic(retained_quic.take());
                                        graceful_close_client_halves(client_records, client_write).await;
                                        return Ok(());
                                    }
                                    Err(err) => {
                                        drop_retained_quic(retained_quic.take());
                                        graceful_close_client_halves(client_records, client_write).await;
                                        return Err(HandshakeServerError::Io(err));
                                    }
                                },
                                Err(_) => {
                                    tracing::warn!(
                                        cid,
                                        "udp real first-command read timed out; releasing QUIC"
                                    );
                                    drop_retained_quic(retained_quic.take());
                                    graceful_close_client_halves(client_records, client_write).await;
                                    return Err(HandshakeServerError::Io(io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "udp real first-command read timed out",
                                    )));
                                }
                            }
                            first_payload_range = match client_open
                                .open_in_place_payload_range(&mut client_record)
                            {
                                Ok(range) => range,
                                Err(err) => {
                                    drop_retained_quic(retained_quic.take());
                                    graceful_close_client_halves(client_records, client_write).await;
                                    return Err(err.into());
                                }
                            };
                        }

                        let first_payload = &mut client_record[first_payload_range];
                        if SpeedTestRequest::has_magic(first_payload) {
                            // Speed test: always measure TCP, then QUIC when the probe
                            // Verified (the retained bidi the relay would use). The
                            // request just decoded is the TCP run's opener; the QUIC
                            // run sends its own request on the bidi.
                            let request = match SpeedTestRequest::decode(first_payload) {
                                Ok(req) => req,
                                Err(err) => {
                                    drop_retained_quic(retained_quic.take());
                                    graceful_close_client_halves(client_records, client_write).await;
                                    return Err(err.into());
                                }
                            };
                            return run_authenticated_speed_test_mode(
                                client_records,
                                client_write,
                                client_open,
                                server_seal,
                                request,
                                max_plaintext_len(traffic.max_padding),
                                retained_quic,
                                &handshake.session_keys,
                                traffic,
                                cid,
                            )
                            .await;
                        }

                        if MuxFrame::has_magic(first_payload) {
                            let first_frames = match MuxFrame::decode_all(first_payload) {
                                Ok(frames) => frames,
                                Err(err) => {
                                    drop_retained_quic(retained_quic.take());
                                    graceful_close_client_halves(client_records, client_write).await;
                                    return Err(err.into());
                                }
                            };
                            // Mux-over-QUIC fast plane: enter ONLY when we hold the
                            // retained QUIC connection AND the TCP first record is
                            // exactly the mux-mode signal — a single zero-stream Cover
                            // frame carrying no substream. A real client on the QUIC
                            // fast plane sends precisely that and then opens substreams
                            // as QUIC bidis. If instead the frames carry actual Open
                            // requests (a version mismatch or a hostile peer mixing TCP
                            // Opens with a Verified probe), do NOT switch to QUIC — that
                            // would silently drop those Opens. Release the retained QUIC
                            // and fall through to the TCP mux path, which relays them.
                            if is_mux_quic_signal(&first_frames) {
                                if let Some(probed) = retained_quic {
                                    return run_authenticated_mux_quic_data_mode(
                                        client_records,
                                        client_write,
                                        probed,
                                        ServerMuxQuicContext {
                                            session_keys: &handshake.session_keys,
                                            traffic,
                                            fixed_data_target,
                                            allowed_targets,
                                            nat64_prefixes,
                                            cid,
                                            admission: admission.as_ref(),
                                        },
                                        fallback_idle_timeout(),
                                    )
                                    .await;
                                }
                                // The signal arrived but we hold no retained QUIC
                                // (config asymmetry / probe not Verified): fall
                                // through to the TCP mux path below, which treats the
                                // lone Cover frame as a no-op.
                            }
                            // Not the QUIC fast plane (no retained QUIC, or the first
                            // record is real TCP mux frames): release any retained QUIC
                            // and relay over TCP mux, byte-identical to before.
                            drop_retained_quic(retained_quic);
                            server_seal.set_tls_in_tls_shaping(traffic.tls_in_tls_shaping);
                            return run_authenticated_mux_data_mode(
                                client_records,
                                client_write,
                                client_open,
                                server_seal,
                                first_frames,
                                ServerMuxContext {
                                    fixed_data_target,
                                    allowed_targets,
                                    nat64_prefixes,
                                    timing,
                                    cover,
                                    chunk_size: max_plaintext_len(traffic.max_padding),
                                    // Use the server's own stream ceiling, clamped
                                    // to an absolute hard cap so a large configured
                                    // value can't inflate per-connection fd usage.
                                    max_streams: (traffic.max_concurrent_streams as usize)
                                        .min(SERVER_MUX_MAX_STREAMS),
                                    admission: admission.as_ref(),
                                    cid,
                                    target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
                                    idle_timeout: fallback_idle_timeout(),
                                },
                                traffic.tcp_mux_record_profile,
                            )
                            .await;
                        }

                        let connect_target = async {
                            let (target_addr, target_source, initial_payload) =
                                resolve_single_stream_connect_target(
                                    first_payload,
                                    fixed_data_target,
                                    retained_quic.is_none(),
                                )?;
                            let target = connect_outbound_target(
                                &target_addr,
                                target_source,
                                allowed_targets,
                                nat64_prefixes,
                            )
                            .await?;
                            tune_tcp_stream(&target)?;
                            write_initial_target_payload(
                                target,
                                initial_payload,
                                MUX_TARGET_WRITE_TIMEOUT,
                            )
                            .await
                        }
                        .await;
                        let (target_read, target_write) = match connect_target {
                            Ok(halves) => halves,
                            Err(err) => {
                                drop_retained_quic(retained_quic.take());
                                graceful_close_client_halves(client_records, client_write).await;
                                return Err(err);
                            }
                        };
                        server_seal.set_tls_in_tls_shaping(traffic.tls_in_tls_shaping);
                        return DataRelay {
                            client_records,
                            client_write,
                            target_read,
                            target_write,
                            client_open,
                            server_seal,
                            timing,
                            cover,
                            chunk_size: max_plaintext_len(traffic.max_padding),
                            retained_quic,
                            cid,
                        }
                        .run()
                        .await;
                    }
                    Err(_err) => {
                        // Any record that does not open as our epoch-0 PX1Q proof
                        // (including AEAD mismatch, non-AppData TLS handshake/alert
                        // records, or valid RFC 8446 records 16402..=16640B) belongs
                        // to the camouflage TLS stream toward the fallback origin.
                        client_camouflage_records_before_pq += 1;
                        client_camouflage_bytes_before_pq += client_record.len();
                        if client_camouflage_records_before_pq > PRE_PQ_FALLBACK_FORWARD_RECORD_LIMIT
                        {
                            // A replayed/mutated uncommitted ClientHello driving >64
                            // TLS records against the origin must NOT elicit an early
                            // close distinguishing ParallaX from bare origin. Drop and
                            // zeroize epoch-0 keys/codecs + release pending_replay, and
                            // hand off one-way to the fallback splice.
                            tracing::debug!(
                                cid,
                                client_camouflage_records_before_pq,
                                client_camouflage_bytes_before_pq,
                                pre_pq_forward_limit = PRE_PQ_FALLBACK_FORWARD_RECORD_LIMIT,
                                "client camouflage record cap reached before PQ rekey; handing off"
                            );
                            break client_record.to_vec();
                        }
                        exchange.client_record(Instant::now(), min_rtt(client_write.as_ref()));
                        if !fallback_open && !px1q_started {
                            px1q_deadline =
                                exchange.px1q_deadline(Instant::now()).min(pre_pq_deadline);
                        }
                        if client_camouflage_records_before_pq == 1
                            || client_camouflage_records_before_pq == 8
                        {
                            tracing::debug!(
                                cid,
                                client_camouflage_records_before_pq,
                                client_camouflage_bytes_before_pq,
                                record_len = client_record.len(),
                                "forwarding client camouflage record before ParallaX PQ rekey"
                            );
                        }
                        if !fallback_writable {
                            continue;
                        }
                        match timeout_at(
                            pre_pq_deadline,
                            fallback_write.write_all(&client_record),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) if is_write_peer_close(&err) => {
                                tracing::debug!(
                                    cid,
                                    error = %err,
                                    "fallback origin closed on forward write before client PQ rekey"
                                );
                                fallback_writable = false;
                                origin_reset |= err.kind() == io::ErrorKind::ConnectionReset;
                                continue;
                            }
                            Ok(Err(err)) => {
                                graceful_close_pre_pq(
                                    client_records,
                                    client_write,
                                    fallback_records,
                                    fallback_write,
                                )
                                .await;
                                return Err(HandshakeServerError::Io(err));
                            }
                            Err(_) => {
                                tracing::debug!(
                                    cid,
                                    "pre-PQ deadline reached during client camouflage forward; tearing down"
                                );
                                graceful_close_pre_pq(
                                    client_records,
                                    client_write,
                                    fallback_records,
                                    fallback_write,
                                )
                                .await;
                                return Ok(());
                            }
                        }
                    }
                }
            }
            _ = sleep_until(px1q_deadline) => {
                if !fallback_open {
                    // No PX1Q can follow any more: end like the origin did.
                    break Vec::new();
                }
                tracing::debug!(
                    cid,
                    "pre-PQ deadline reached before client PQ rekey; tearing down"
                );
                // Close both halves with a graceful drain->FIN, not a bare drop.
                // The pre-PQ phase is still forwarding camouflage records to the
                // fallback origin, so a stalled-but-trickling client may have
                // unread RX buffered; dropping the sockets would make close() emit
                // a RST — exactly the FIN/RST tell the relay-teardown gate forbids.
                graceful_close_pre_pq(
                    client_records,
                    client_write,
                    fallback_records,
                    fallback_write,
                )
                .await;
                return Ok(());
            }
            // D5: forward the origin's camouflage handshake to the client as a
            // VERBATIM byte stream, preserving its native TCP segmentation — the
            // same byte-pump shape `relay_fallback_userspace_loop` produces on the
            // unauthenticated splice. The prior per-record `read_record_into` +
            // per-record `write_all` re-framed the origin flight into "one TLS
            // record, one segment", a shape neither a direct-to-origin connection
            // nor the fallback splice emits, which made the authenticated splice
            // separable from both. Reading raw bytes off the buffered reader drains
            // any already-buffered bytes first, so nothing the record path left
            // behind is lost (we never read records off this half again in pre-PQ).
            // The cap is byte-oriented to match (see PRE_PQ_FALLBACK_FORWARD_BYTE_LIMIT),
            // leaving one maximum-record reserve inside the shared ceiling so a
            // record already started can finish before PX1K replaces the origin.
            read = fallback_records.get_mut().read({
                let remaining = PRE_PQ_FALLBACK_STREAM_BYTE_LIMIT
                    .saturating_sub(fallback_bytes_before_pq)
                    .min(fallback_relay_buf.len());
                &mut fallback_relay_buf[..remaining]
            }),
                if fallback_open && fallback_bytes_before_pq < PRE_PQ_FALLBACK_STREAM_BYTE_LIMIT => {
                let n = match read {
                    Ok(n) if n > 0 => n,
                    Err(err) if !is_clean_close(&err) => {
                        graceful_close_pre_pq(
                            client_records,
                            client_write,
                            fallback_records,
                            fallback_write,
                        )
                        .await;
                        return Err(HandshakeServerError::Io(err));
                    }
                    // Origin half-closed (FIN) or reset before PX1Q arrived. This is
                    // expected camouflage debris, not a failure: a real origin closes
                    // a finished session on its own schedule. Disable this arm and keep
                    // waiting for the client's PX1Q on the client arm; the splice was
                    // only ever covering the camouflage handshake, and the server drops
                    // the origin on PX1Q regardless. Bounded by `px1q_deadline`, which
                    // has already passed if no PX1Q can be under way.
                    closed => {
                        fallback_open = false;
                        origin_reset |= matches!(
                            closed,
                            Err(err) if err.kind() == io::ErrorKind::ConnectionReset
                        );
                        if !px1q_started {
                            px1q_deadline =
                                exchange.px1q_deadline(Instant::now()).min(pre_pq_deadline);
                        }
                        tracing::debug!(
                            cid,
                            fallback_bytes_before_pq,
                            origin_reset,
                            px1q_wait = ?px1q_deadline.saturating_duration_since(Instant::now()),
                            "fallback origin closed before client PQ rekey"
                        );
                        continue;
                    }
                };
                exchange.origin_data(Instant::now(), n);
                let before = fallback_bytes_before_pq;
                fallback_bytes_before_pq += n;
                if before == 0 {
                    tracing::debug!(
                        cid,
                        direction = "fallback->client",
                        task_name = "server-camouflage-writer",
                        forwarded_bytes = n,
                        "forwarding fallback camouflage bytes before ParallaX PQ rekey"
                    );
                } else if before < PRE_PQ_FALLBACK_STREAM_BYTE_LIMIT
                    && fallback_bytes_before_pq >= PRE_PQ_FALLBACK_STREAM_BYTE_LIMIT
                {
                    tracing::warn!(
                        cid,
                        direction = "fallback->client",
                        task_name = "server-camouflage-writer",
                        fallback_bytes_before_pq,
                        client_residual_byte_budget = CLIENT_RESIDUAL_CAMOUFLAGE_BYTE_BUDGET,
                        pre_pq_forward_byte_limit = PRE_PQ_FALLBACK_FORWARD_BYTE_LIMIT,
                        stream_pause_byte_limit = PRE_PQ_FALLBACK_STREAM_BYTE_LIMIT,
                        "pre-PQ fallback camouflage forward byte limit reached; pausing fallback \
                         reads until ParallaX PQ rekey"
                    );
                }
                match timeout_at(pre_pq_deadline, client_write.write_all(&fallback_relay_buf[..n]))
                    .await
                {
                    Ok(Ok(())) => {
                        if let Err(err) = origin_boundary.advance(&fallback_relay_buf[..n]) {
                            tracing::debug!(cid, error = %err, "invalid origin record before PQ cutover; graceful teardown");
                            graceful_close_pre_pq(client_records, client_write, fallback_records, fallback_write).await;
                            return Ok(());
                        }
                    }
                    Ok(Err(err)) if is_write_peer_close(&err) => {
                        // The client closed; the fallback origin is still live, so
                        // drain->FIN both halves instead of a bare drop (RST tell),
                        // matching the deadline arm below.
                        let _ = err;
                        graceful_close_pre_pq(
                            client_records,
                            client_write,
                            fallback_records,
                            fallback_write,
                        )
                        .await;
                        return Ok(());
                    }
                    Ok(Err(err)) => {
                        graceful_close_pre_pq(
                            client_records,
                            client_write,
                            fallback_records,
                            fallback_write,
                        )
                        .await;
                        return Err(HandshakeServerError::Io(err));
                    }
                    Err(_) => {
                        tracing::debug!(
                            cid,
                            "pre-PQ deadline reached during fallback camouflage forward; tearing down"
                        );
                        graceful_close_pre_pq(
                            client_records,
                            client_write,
                            fallback_records,
                            fallback_write,
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
        }
    };

    // An ordinary visitor of the origin from here on. Drop/zeroize epoch-0 session
    // keys and codecs one-way before splicing to the origin, and release provisional
    // replay admission.
    drop(handshake.session_keys);
    drop(client_open);
    drop(server_seal);
    drop(pending_replay.take());
    let (client_buffer, partial_record) = client_records.into_pending_parts();
    unforwarded.extend_from_slice(&partial_record);
    unforwarded.extend_from_slice(client_buffer.buffer());
    let mut client = client_buffer
        .into_inner()
        .reunite(client_write)
        .expect("paired client halves");
    let (fallback_buffer, mut reply) = fallback_records.into_pending_parts();
    reply.extend_from_slice(fallback_buffer.buffer());
    let mut fallback = fallback_buffer
        .into_inner()
        .reunite(fallback_write)
        .expect("paired origin halves");
    if fallback_writable {
        match timeout_at(pre_pq_deadline, fallback.write_all(&unforwarded)).await {
            Ok(sent) => {
                origin_reset |= sent.is_err_and(|err| err.kind() == io::ErrorKind::ConnectionReset);
            }
            // Nothing may follow a record that went out in part.
            Err(_) => {
                tokio::join!(
                    graceful_close_tcp_stream(client),
                    graceful_close_tcp_stream(fallback),
                );
                return Ok(());
            }
        }
    }
    if origin_reset {
        // The bridge consumed the origin's RST, so the splice could not see it. What
        // the origin sent before that still belongs to the client.
        let _ = timeout(HANDSHAKE_TIMEOUT, fallback.read_to_end(&mut reply)).await;
        let _ = write_all_with_handshake_timeout(&mut client, &reply).await;
        close_with_rst_once_sent(&client).await;
        drop(client);
        graceful_close_tcp_stream(fallback).await;
        return Ok(());
    }
    if !reply.is_empty() {
        if let Err(err) = write_all_with_handshake_timeout(&mut client, &reply).await {
            tokio::join!(
                graceful_close_tcp_stream(client),
                graceful_close_tcp_stream(fallback),
            );
            return Err(err);
        }
    }
    Box::pin(relay_admitted_fallback(
        client,
        "",
        Vec::new(),
        Some(PredialedOrigin::Ready(fallback)),
        &mut admission,
    ))
    .await
}

/// Who chose the egress target, so the outbound path's private-address policy is
/// keyed on an explicit fact rather than the implicit `fixed_data_target.is_some()`
/// coupling. The two were equivalent today only because `resolve_connect_target`
/// reads the same `Option` twice (once to pick the target, once to derive
/// `allow_private`); separating them keeps the SSRF screen correct if a future
/// feature ever lets the client influence the target while a fixed one is also set
/// — only an operator-fixed target may reach a private address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetSource {
    /// The operator's `data_target` config decided the destination; the client's
    /// requested target was ignored. Trusted, so private/loopback egress is allowed
    /// (e.g. a sidecar on localhost).
    OperatorFixed,
    /// The client's `ConnectRequest` decided the destination. Untrusted: it must
    /// pass the public-address SSRF screen ([`validate_public_target_addrs`]).
    ClientChosen,
}

fn resolve_connect_target<'a>(
    first_payload: &'a mut [u8],
    fixed_data_target: Option<&str>,
) -> Result<(String, TargetSource, &'a mut [u8]), HandshakeServerError> {
    crate::process_hardening::exclude_from_core_dump(
        "connect_request.first_payload",
        first_payload,
    );
    match ConnectRequest::decode_ref(first_payload) {
        Ok(request) => {
            request.protect_plaintext_memory();
            let payload_len = request.initial_payload.len();
            // A fixed target overrides the client's request (and is operator-chosen,
            // so trusted); otherwise the destination is the client's own request.
            let (target, source) = match fixed_data_target {
                Some(fixed) => (fixed.to_owned(), TargetSource::OperatorFixed),
                None => (request.target(), TargetSource::ClientChosen),
            };
            let start = first_payload.len().saturating_sub(payload_len);
            let initial_payload = &mut first_payload[start..];
            crate::process_hardening::exclude_from_core_dump(
                "connect_request.initial_payload",
                initial_payload,
            );
            Ok((target, source, initial_payload))
        }
        Err(ConnectRequestError::BadMagic | ConnectRequestError::Truncated) => {
            // Raw payload with no decodable request: only an operator-fixed target
            // can name the destination (the client named none).
            let target = fixed_data_target.ok_or(HandshakeServerError::MissingConnectTarget)?;
            crate::process_hardening::exclude_from_core_dump(
                "connect_request.fixed_target_payload",
                first_payload,
            );
            Ok((
                target.to_owned(),
                TargetSource::OperatorFixed,
                first_payload,
            ))
        }
        Err(err) => Err(HandshakeServerError::ConnectRequest(err)),
    }
}

/// Like [`resolve_connect_target`] for single-stream relays, additionally
/// enforcing the `PX1C` authenticated-EOF capability trailer on plain TCP
/// (`require_auth_eof == true`) so mixed-version peers fail closed before
/// opening a target rather than silently corrupting half-closed streams.
fn resolve_single_stream_connect_target<'a>(
    first_payload: &'a mut [u8],
    fixed_data_target: Option<&str>,
    require_auth_eof: bool,
) -> Result<(String, TargetSource, &'a mut [u8]), HandshakeServerError> {
    crate::process_hardening::exclude_from_core_dump(
        "connect_request.first_payload",
        first_payload,
    );
    match ConnectRequest::decode_ref_with_auth_eof(first_payload) {
        Ok((request, auth_eof)) => {
            if auth_eof != require_auth_eof {
                return Err(HandshakeServerError::ConnectRequest(
                    ConnectRequestError::InvalidPayloadLength,
                ));
            }
            request.protect_plaintext_memory();
            let payload_len = request.initial_payload.len();
            let (target, source) = match fixed_data_target {
                Some(fixed) => (fixed.to_owned(), TargetSource::OperatorFixed),
                None => (request.target(), TargetSource::ClientChosen),
            };
            let end = first_payload.len().saturating_sub(usize::from(auth_eof));
            let start = end.saturating_sub(payload_len);
            let initial_payload = &mut first_payload[start..end];
            crate::process_hardening::exclude_from_core_dump(
                "connect_request.initial_payload",
                initial_payload,
            );
            Ok((target, source, initial_payload))
        }
        Err(ConnectRequestError::BadMagic | ConnectRequestError::Truncated)
            if !require_auth_eof =>
        {
            let target = fixed_data_target.ok_or(HandshakeServerError::MissingConnectTarget)?;
            crate::process_hardening::exclude_from_core_dump(
                "connect_request.fixed_target_payload",
                first_payload,
            );
            Ok((
                target.to_owned(),
                TargetSource::OperatorFixed,
                first_payload,
            ))
        }
        Err(err) => Err(HandshakeServerError::ConnectRequest(err)),
    }
}

/// Pre-DNS forwarding-target authorization check for a client-chosen `host:port`.
///
/// Fails closed if `allowed_targets` is empty, if no rule authorizes the port,
/// or if the requested host matches no rule and no IP/CIDR rule authorizes the
/// port (preventing unnecessary DNS lookups for unauthorized destinations).
/// Returns `(port, host_matched)` for the post-DNS IP/CIDR check.
fn authorize_client_target_pre_dns(
    target_addr: &str,
    allowed_targets: &[AllowedTarget],
) -> Result<(u16, bool), HandshakeServerError> {
    if allowed_targets.is_empty() {
        return Err(HandshakeServerError::OutboundTargetDenied);
    }
    let Some((host_raw, port_raw)) = target_addr.rsplit_once(':') else {
        return Err(HandshakeServerError::OutboundTargetDenied);
    };
    if port_raw.is_empty() || !port_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HandshakeServerError::OutboundTargetDenied);
    }
    let Ok(port) = port_raw.parse::<u16>() else {
        return Err(HandshakeServerError::OutboundTargetDenied);
    };
    if port == 0 || !AllowedTarget::is_valid_target_host(host_raw) {
        return Err(HandshakeServerError::OutboundTargetDenied);
    }
    let host_matched = allowed_targets
        .iter()
        .any(|rule| rule.matches_port(port) && rule.matches_host(host_raw));
    if host_matched {
        return Ok((port, true));
    }
    // If the host is an IP literal (bracketed IPv6 or bare IPv4/IPv6) and failed
    // `matches_host` (which checks IP/CIDR rules directly), DNS cannot change it;
    // fail closed immediately.
    let is_ip_literal = host_raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .is_some_and(|inner| inner.parse::<Ipv6Addr>().is_ok())
        || host_raw.parse::<IpAddr>().is_ok();
    if is_ip_literal {
        return Err(HandshakeServerError::OutboundTargetDenied);
    }
    let has_ip_rule_for_port = allowed_targets
        .iter()
        .any(|rule| rule.matches_port(port) && rule.is_ip_or_cidr());
    if !has_ip_rule_for_port {
        return Err(HandshakeServerError::OutboundTargetDenied);
    }
    Ok((port, false))
}

/// Post-DNS check for a client-chosen target: enforces the mandatory public-IP
/// SSRF screen first (never weakened by `allowed_targets`, including `"*:*"`),
/// then—when authorization depended on an IP/CIDR rule—requires EVERY resolved
/// address to match an authorized IP/CIDR rule for `port` (fail-closed against
/// split-DNS).
fn authorize_client_target_addrs(
    port: u16,
    host_matched: bool,
    addrs: &[SocketAddr],
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
) -> Result<(), HandshakeServerError> {
    validate_public_target_addrs_with_nat64(addrs, nat64_prefixes)?;
    if !host_matched
        && !addrs.iter().all(|addr| {
            allowed_targets
                .iter()
                .any(|rule| rule.matches_port(port) && rule.matches_ip(addr.ip()))
        })
    {
        return Err(HandshakeServerError::OutboundTargetDenied);
    }
    Ok(())
}

async fn connect_outbound_target(
    target_addr: &str,
    source: TargetSource,
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
) -> Result<TcpStream, HandshakeServerError> {
    // Only an operator-fixed destination may reach a private/loopback address; a
    // client-chosen target is always screened against both the forwarding target
    // allowlist and the public-address SSRF policy.
    if matches!(source, TargetSource::OperatorFixed) {
        return connect_tcp_with_timeout(target_addr).await;
    }

    // Bound the DNS resolve too: it now runs concurrently across up to `max_streams`
    // substream tasks, so an unbounded `getaddrinfo` toward a blackholed resolver
    // could otherwise pin blocking-pool threads process-wide. The connect itself is
    // already `HANDSHAKE_TIMEOUT`-bounded below.
    let addrs = timeout(
        HANDSHAKE_TIMEOUT,
        resolve_public_target_addrs(target_addr, allowed_targets, nat64_prefixes),
    )
    .await
    .map_err(|_| {
        HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "target DNS resolve timed out",
        ))
    })??;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    connect_future_with_timeout(
        connect_tuned_tcp_any(addrs.as_slice(), deadline),
        HANDSHAKE_TIMEOUT,
    )
    .await
}

async fn resolve_public_target_addrs(
    target_addr: &str,
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
) -> Result<Vec<SocketAddr>, HandshakeServerError> {
    let (port, host_matched) = authorize_client_target_pre_dns(target_addr, allowed_targets)?;
    // Map the resolver error to a host-free message too: std's getaddrinfo
    // wrapper does not normally echo the queried host, but the raw error would
    // otherwise be the one decrypted-target path left unscrubbed (this is logged
    // via `error = %err` on the connection-close line).
    let addrs = resolve_tcp_host(target_addr).await.map_err(|_| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "client-selected target lookup failed",
        )
    })?;
    if addrs.is_empty() {
        // No host detail in the message: it is the client's decrypted destination
        // and the connection-close path logs errors via Display.
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "client-selected target did not resolve",
        )
        .into());
    }
    authorize_client_target_addrs(port, host_matched, &addrs, allowed_targets, nat64_prefixes)?;
    Ok(addrs)
}

#[cfg(test)]
fn validate_public_target_addrs(addrs: &[SocketAddr]) -> Result<(), HandshakeServerError> {
    validate_public_target_addrs_with_nat64(addrs, &[])
}

fn validate_public_target_addrs_with_nat64(
    addrs: &[SocketAddr],
    nat64_prefixes: &[Nat64Prefix],
) -> Result<(), HandshakeServerError> {
    for addr in addrs {
        if is_denied_outbound_ip_with_nat64(addr.ip(), nat64_prefixes) {
            return Err(HandshakeServerError::OutboundTargetDenied);
        }
    }
    Ok(())
}

#[cfg(test)]
fn is_denied_outbound_ip(ip: IpAddr) -> bool {
    is_denied_outbound_ip_with_nat64(ip, &[])
}

fn is_denied_outbound_ip_with_nat64(ip: IpAddr, nat64_prefixes: &[Nat64Prefix]) -> bool {
    match ip {
        IpAddr::V4(ip) => is_denied_outbound_ipv4(ip),
        IpAddr::V6(ip) => {
            // `to_ipv4` covers both v4-mapped (::ffff:a.b.c.d) and the deprecated
            // v4-compatible (::a.b.c.d) embeddings, so an embedded private/special
            // IPv4 is screened by the IPv4 policy. (::1 maps to 0.0.0.1, which the
            // IPv4 policy denies via the octets[0]==0 rule.)
            if ip.to_ipv4().is_some_and(is_denied_outbound_ipv4) {
                return true;
            }
            if ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || is_ipv6_unique_local(ip)
                || is_ipv6_unicast_link_local(ip)
                || (ip.segments()[0] & 0xffc0) == 0xfec0
                || is_ipv6_documentation(ip)
                || is_ipv6_teredo(ip)
                || is_ipv6_6to4(ip)
                || is_ipv6_special_non_global(ip)
            {
                return true;
            }
            let mut explicit_match = false;
            for prefix in nat64_prefixes {
                if let Some(embedded) = prefix.embedded_ipv4(ip) {
                    explicit_match = true;
                    if is_denied_outbound_ipv4(embedded) {
                        return true;
                    }
                }
            }
            // A configured translator determines its embedding layout. Do not
            // decode the same address again using an implicit aggregate layout.
            !explicit_match && is_ipv6_nat64(ip)
        }
    }
}

fn is_denied_outbound_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip == Ipv4Addr::new(168, 63, 129, 16)
        || octets[0] == 0
        || octets[0] >= 240
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        // 6to4 relay anycast 192.88.99.0/24 (RFC 7526): the deprecated 6to4 relay
        // anycast prefix, which can be used to bounce traffic through relays; deny
        // it outbound alongside the other special-use v4 ranges.
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
}

fn is_ipv6_unique_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_ipv6_documentation(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
}

fn is_ipv6_teredo(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2001 && segments[1] == 0
}

fn is_ipv6_6to4(ip: Ipv6Addr) -> bool {
    ip.segments()[0] == 0x2002
}

/// Additional IANA Special-Purpose IPv6 prefixes that are not globally
/// reachable (`Globally Reachable: False`), closing SSRF bypasses such as
/// RFC 2765 SIIT IPv4-translated addresses (`::ffff:0:a.b.c.d`, which
/// `Ipv6Addr::to_ipv4` does NOT decode).
fn is_ipv6_special_non_global(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // ::ffff:0:0:0/96 — RFC 2765 SIIT IPv4-translated
    let is_siit_v4_translated =
        s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0;
    // 100::/64 — RFC 6666 Discard-Only
    let is_discard_only = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
    // 2001:2::/48 — RFC 5180 Benchmarking (IPv6 twin of 198.18.0.0/15)
    let is_benchmarking = s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0;
    // 2001:10::/28 (ORCHID, RFC 4843) & 2001:20::/28 (ORCHIDv2, RFC 7343)
    let is_orchid = s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020);
    // 3fff::/20 — RFC 9637 IPv6 Documentation
    let is_rfc9637_doc = s[0] == 0x3fff && (s[1] & 0xf000) == 0;
    // 5f00::/16 — RFC 9602 SRv6 SIDs
    let is_srv6 = s[0] == 0x5f00;
    is_siit_v4_translated
        || is_discard_only
        || is_benchmarking
        || is_orchid
        || is_rfc9637_doc
        || is_srv6
}

/// NAT64 embedding prefixes that carry an IPv4 destination and would otherwise
/// tunnel to an arbitrary IPv4 host without passing through the IPv4 egress
/// policy:
///
///   * RFC 6052 well-known prefix `64:ff9b::/96`, and
///   * RFC 8215 local-use prefix `64:ff9b:1::/48`.
///
/// These are fallback layout defaults. A configured matching translator prefix
/// supplies its actual layout; the local-use /48 aggregate alone does not define
/// the embedded IPv4 location for every more-specific translator.
///
/// For an address in EITHER prefix, the embedded IPv4 is extracted with the
/// per-prefix-length layout of RFC 6052 §2.2 and re-screened through
/// [`is_denied_outbound_ipv4`], so a NAT64-embedded private/metadata address
/// (e.g. `64:ff9b::10.0.0.1`) is denied while a legitimate public NAT64 target
/// (e.g. `64:ff9b::8.8.8.8`) is ALLOWED rather than the whole prefix being
/// wholesale-denied. This screens the ultimate IPv4 destination the NAT64
/// tunnel would reach — closing the SSRF gap for the RFC 8215 prefix, which
/// was not embedding-screened before.
///
/// Extraction layouts (RFC 6052 §2.2):
///
///   * `/96`: the IPv4 sits in bits 96..127 (the low 32 bits).
///   * `/48`: the IPv4 sits in bits 48..63 (high two octets) and 72..87 (low
///     two octets), skipping the reserved `u` octet at bits 64..71.
///
/// The per-prefix layout matters both ways: reading the low 32 bits for a /48
/// address would screen suffix bits instead of the real destination (an
/// attacker parks a public-looking decoy in the suffix while the translator
/// connects to a private embedded target), and it would deny a legitimate /48
/// public target whose zero suffix extracts as `0.0.0.0`.
fn is_ipv6_nat64(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    let in_well_known_96 = segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0;
    let in_rfc8215_48 = segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001;
    let embedded = if in_well_known_96 {
        Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            (segments[6] & 0xff) as u8,
            (segments[7] >> 8) as u8,
            (segments[7] & 0xff) as u8,
        )
    } else if in_rfc8215_48 {
        Ipv4Addr::new(
            (segments[3] >> 8) as u8,
            (segments[3] & 0xff) as u8,
            (segments[4] & 0xff) as u8,
            (segments[5] >> 8) as u8,
        )
    } else {
        return false;
    };
    is_denied_outbound_ipv4(embedded)
}

async fn encapsulate_pq_blocking(
    mode: PqMode,
    request_payload: Vec<u8>,
    server_x25519_public: [u8; 32],
    cipher_suite: CipherSuite,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>, [u8; 32]), HandshakeServerError> {
    tokio::task::spawn_blocking(move || {
        // The worker owns the encoded request for both encapsulation and the
        // transcript binding, avoiding a copy of the large Frodo public key.
        let request = PqRekeyRequest::decode_ref(&request_payload)?;
        let (mlkem_public_key, frodo_public_key) =
            mode.split_public_keys(request.client_mlkem_public_key)?;
        let mut encapsulation = pq::encapsulate(mlkem_public_key)?;
        let frodo_secret = if let Some(public_key) = frodo_public_key {
            let (ciphertext, shared_secret) =
                frodo::encapsulate(public_key).map_err(PqError::from)?;
            encapsulation.ciphertext.extend_from_slice(&ciphertext);
            Some(shared_secret)
        } else {
            None
        };
        let exchange_payload = ServerKeyExchange {
            server_x25519_public,
            mlkem_ciphertext: encapsulation.ciphertext,
        }
        .encode_with_suite(cipher_suite)?;
        let binding = identity::pq_rekey_binding(&request_payload, &exchange_payload);
        let shared_secret =
            mode.combine_kem_secrets(encapsulation.shared_secret, frodo_secret, &binding);
        Ok((exchange_payload, shared_secret, binding))
    })
    .await?
}

async fn sign_server_identity_blocking(
    mode: PqMode,
    identity_secret_key: Arc<crate::process_hardening::MaskedSecret>,
    transcript_hash: [u8; 32],
    server_public_key: [u8; 32],
    pq_rekey_binding: [u8; 32],
    epoch: u64,
) -> Result<Vec<u8>, HandshakeServerError> {
    // #3: the identity key is masked while idle; unmask it only inside this brief
    // sign window (the `with_plaintext` scratch is wiped the moment signing returns).
    Ok(tokio::task::spawn_blocking(move || {
        identity_secret_key.with_plaintext(|sk| {
            identity::sign_server_identity_for(
                mode,
                sk,
                &transcript_hash,
                &server_public_key,
                &pq_rekey_binding,
                epoch,
            )
        })
    })
    .await??)
}

async fn insert_replay_entry_blocking(
    replay_cache: Arc<Mutex<ReplayCache>>,
    entry: ReplayEntry,
    source: Option<IpAddr>,
) -> Result<bool, HandshakeServerError> {
    let outcome = tokio::task::spawn_blocking(move || {
        let now = current_unix_timestamp()?;
        ReplayCache::commit_shared(&replay_cache, entry, now, source)
    })
    .await??;
    Ok(match outcome {
        ReplayInsertOutcome::Inserted => true,
        ReplayInsertOutcome::Replayed | ReplayInsertOutcome::Stale => false,
        ReplayInsertOutcome::CacheFull => {
            // Capacity exhaustion is an operational load-shed, NOT a replay. We
            // still close this connection (we cannot prove it is not a replay
            // without evicting a fresh entry), but we surface it distinctly so it
            // is not misdiagnosed as an attack and so operators can raise
            // replay_cache capacity if it recurs.
            tracing::warn!(
                "replay cache at capacity with fresh entries; shedding handshake \
                 (raise replay cache capacity if persistent)"
            );
            false
        }
    })
}

async fn commit_pending_replay_entry(
    pending_replay: &mut Option<PendingReplayEntry>,
) -> Result<bool, HandshakeServerError> {
    // No cache means this handshake was not recorded. Treating that as a fresh
    // insert let a caller rekey with replay protection skipped. Fail closed the
    // same way a replay does: the data path returns before `apply_server_pq_rekey`.
    let Some(pending) = pending_replay.take() else {
        return Ok(false);
    };
    insert_replay_entry_blocking(
        Arc::clone(&pending.cache),
        pending.entry.clone(),
        pending.source,
    )
    .await
    .inspect_err(|err| {
        // Every session fails while this lasts, so say so at the default level.
        tracing::error!(error = %err, "replay journal write failed; refusing the authenticated session");
    })
}

fn apply_server_pq_rekey(
    suite: CipherSuite,
    client_open: &mut DataRecordCodec,
    server_seal: &mut DataRecordCodec,
    keys: &SessionKeys,
    x25519_shared_secret: &[u8; 32],
    pq_shared_secret: &[u8; 32],
    sandwich_secret: &[u8],
) -> Result<SessionKeys, HandshakeServerError> {
    let chain_secret = zeroize::Zeroizing::new(pq::hybrid_sandwich_rekey(
        &keys.chain_secret,
        x25519_shared_secret,
        pq_shared_secret,
        sandwich_secret,
    )?);
    let next_keys = expand_epoch_keys(
        *chain_secret,
        keys.epoch.saturating_add(1),
        keys.transcript_hash,
        // The raw DH output has already been mixed into the chain.
        [0; 32],
    )?;
    client_open.rekey_with_suite(suite, next_keys.client_key, next_keys.client_nonce);
    server_seal.rekey_with_suite(suite, next_keys.server_key, next_keys.server_nonce);
    Ok(next_keys)
}

/// A configured pin selects the authenticated response suite. Automatic mode
/// prefers hardware AES except where Absolute requires ChaCha20-Poly1305.
fn server_data_cipher_suite(
    pq_mode: PqMode,
    data_aead: DataAeadPolicy,
) -> Result<CipherSuite, ConfigError> {
    data_aead.validate_for(pq_mode)?;
    if let Some(suite) = data_aead.pinned_suite() {
        return Ok(suite);
    }
    if pq_mode == PqMode::High {
        return Ok(CipherSuite::ChaCha20Poly1305);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        if std::arch::is_x86_feature_detected!("aes") {
            return Ok(CipherSuite::Aes256Gcm);
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            return Ok(CipherSuite::Aes256Gcm);
        }
    }
    Ok(CipherSuite::ChaCha20Poly1305)
}

fn server_identity_chunk_delay<R>(timing: TimingProfile, rng: &mut R) -> Duration
where
    R: Rng + ?Sized,
{
    if timing.is_enabled() {
        SERVER_IDENTITY_CHUNK_MIN_DELAY + timing.sample_delay(rng)
    } else {
        Duration::ZERO
    }
}

async fn write_server_identity_chunks<W, R>(
    client_write: &mut W,
    server_seal: &mut DataRecordCodec,
    identity_chunks: Vec<Vec<u8>>,
    rng: &mut R,
    timing: TimingProfile,
    cid: u64,
) -> Result<(), HandshakeServerError>
where
    W: AsyncWrite + Unpin,
    R: Rng + rand::RngCore + ?Sized,
{
    // Per-session aggregate decorrelation pad (PAR-35), applied to the LAST identity
    // record so the identity flight's total on-wire size varies across sessions.
    // Stripped transparently by the client's per-record padding trailer; never touches
    // the relay codec.
    let aggregate_pad = FramedChunk::aggregate_pad_len(rng);
    let last = identity_chunks.len().saturating_sub(1);

    if timing.is_enabled() {
        let identity_chunk_count = identity_chunks.len();
        for (idx, chunk) in identity_chunks.into_iter().enumerate() {
            let identity_record = if idx == last {
                let mut buf = Vec::new();
                server_seal.seal_into_extra_padded(&chunk, aggregate_pad, rng, &mut buf)?;
                buf
            } else {
                server_seal.seal(&chunk, rng)?
            };
            log_outer_write(
                cid,
                "server->client",
                "server-identity-writer",
                chunk.len(),
                &identity_record,
            );
            write_all_with_handshake_timeout(client_write, &identity_record).await?;
            if idx + 1 < identity_chunk_count {
                let delay = server_identity_chunk_delay(timing, rng);
                if !delay.is_zero() {
                    sleep(delay).await;
                }
            }
        }
        return Ok(());
    }

    // Reservation hint only (a loose over-estimate is harmless): the sealed records
    // plus the aggregate pad and its 2-byte length trailer on the last record.
    let capacity = identity_chunks
        .iter()
        .map(|chunk| server_seal.max_sealed_len(chunk.len()))
        .sum::<usize>()
        + aggregate_pad
        + 2;
    let mut identity_records = Vec::with_capacity(capacity);
    for (idx, chunk) in identity_chunks.iter().enumerate() {
        let range = if idx == last {
            server_seal.seal_into_extra_padded(chunk, aggregate_pad, rng, &mut identity_records)?
        } else {
            server_seal.seal_into(chunk, rng, &mut identity_records)?
        };
        log_outer_write(
            cid,
            "server->client",
            "server-identity-writer",
            chunk.len(),
            &identity_records[range],
        );
    }
    write_all_with_handshake_timeout(client_write, &identity_records).await?;
    Ok(())
}

struct DataRelay {
    client_records: BufferedTlsRecordReader<OwnedReadHalf>,
    client_write: OwnedWriteHalf,
    target_read: OwnedReadHalf,
    target_write: TargetWriteAbortGuard,
    client_open: DataRecordCodec,
    server_seal: DataRecordCodec,
    timing: TimingProfile,
    cover: CoverTrafficProfile,
    chunk_size: usize,
    /// Retained QUIC fast-plane endpoint + probed connection (with its HTTP/3
    /// stream set) when the client's probe was Verified. `Some` => carry the relay
    /// over the SAME request bidi (DATA-framed); `None` => the relay stays on the
    /// TCP record legs exactly as before this slice.
    retained_quic: Option<ServerProbedQuic>,
    cid: u64,
}

/// Cross-side carrier decision at the PX1P retention gate (L-7). Both ends gate
/// the relay carrier on the SAME signal (the client's reported probe status), so
/// the server's local view must agree. The one state that can DESYNC is a Verified
/// ack with no retained connection: the client has already committed its relay to
/// QUIC (and will hard-error if the stream never materializes), so the server must
/// reset too rather than silently fall back to TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpRetentionDecision {
    /// Verified + we still hold the connection: carry the relay over QUIC.
    Retain,
    /// Verified but the probed connection was lost (probe budget elapsed after
    /// serve_probe queued its echo): reset so both ends fail identically.
    HardFail,
    /// Not Verified: the client also stays on TCP. Drop the conn, close, continue.
    StayOnTcp,
}

fn udp_retention_decision(
    ack_status: Option<crate::protocol::command::UdpProbeStatus>,
    have_probed_conn: bool,
) -> UdpRetentionDecision {
    use crate::protocol::command::UdpProbeStatus;
    match (ack_status, have_probed_conn) {
        (Some(UdpProbeStatus::Verified), true) => UdpRetentionDecision::Retain,
        (Some(UdpProbeStatus::Verified), false) => UdpRetentionDecision::HardFail,
        _ => UdpRetentionDecision::StayOnTcp,
    }
}

/// Accept the QUIC connection for the fast-plane probe, but ONLY from the
/// authenticated TCP peer's source IP (L-6). The ephemeral endpoint is reachable
/// by anyone who learns the port, so a racing/off-path connector could otherwise
/// steal the single accept slot and force a TCP downgrade. Connectors from a
/// different source IP are `ignore()`d — dropped WITHOUT a response packet, so the
/// "nothing here" probe-resistance posture is preserved (a `refuse()` would emit
/// an observable CONNECTION_CLOSE). `serve_probe` still gates authenticity on the
/// exporter-bound token, so a peer that spoofs the IP cannot pass; this only closes
/// the free downgrade. `expect_ip == None` fails closed (declines the QUIC offer;
/// the session stays on TCP). The caller wraps this in the probe-budget timeout,
/// which bounds the loop.
/// The QUIC fast-plane connection the server accepted and probed, together with
/// the HTTP/3 stream set established during the probe. On the Verified retain path
/// these are kept alive (with the endpoint) for the single-Connect relay, which
/// continues on the SAME request bidi (`relay_send`/`relay_recv`). The control +
/// encoder uni streams (`h3_control`) must stay open per RFC 9114 §6.2.1.
struct ServerProbedQuic {
    conn: crate::transport::udp::quic::endpoint::Connection,
    h3_control: crate::transport::udp::h3::H3ControlStreams,
    relay_send: crate::transport::udp::quic::endpoint::SendStream,
    relay_recv: crate::transport::udp::quic::endpoint::RecvStream,
}

/// Per-session ephemeral accept path: loop `accept()` with the L-6 source-IP filter
/// to pick the authenticated peer's connection, then serve the probe on it. Retained
/// as a focused test of the accept-loop + [`serve_probed_quic_on_conn`]; the live
/// runtime now routes through the stable carrier (which does its own IP check before
/// calling `serve_probed_quic_on_conn`), so this is exercised only by tests.
#[cfg(test)]
async fn accept_probed_quic_from_peer(
    udp_ep: &crate::transport::udp::quic::endpoint::Endpoint,
    expect_ip: Option<std::net::IpAddr>,
    sandwich_secret: &[u8],
    offer_id: &[u8; 16],
    cid: u64,
    deadline: Instant,
) -> Option<ServerProbedQuic> {
    // Fail closed: if the authenticated TCP peer IP could not be determined, do
    // not accept a fast-plane QUIC connection from any source (which would let a
    // racing off-path connector occupy the single accept slot and force a TCP
    // downgrade). Staying on TCP is the safe fallback.
    let Some(expect_ip) = expect_ip else {
        tracing::warn!(
            cid,
            "peer IP unknown; declining fast-plane QUIC (fail closed)"
        );
        return None;
    };
    // L-6 source-IP filter: the ephemeral endpoint is reachable by anyone who
    // learns the port, so accept ONLY a connection whose source IP matches the
    // authenticated TCP peer. A connection from any other IP is an off-path racer
    // trying to steal the single accept slot and force a TCP downgrade — drop it
    // SILENTLY (no CONNECTION_CLOSE, so the port stays unobservable; the dropped
    // connection idle-times-out in the endpoint) and keep waiting. The whole call
    // is bounded by `probe_budget` at the call site, so a flood of mismatched
    // connectors just times out to a safe TCP fallback.
    let conn = loop {
        let c = udp_ep.accept().await?;
        if c.remote_address().ip() == expect_ip {
            break c;
        }
        tracing::debug!(
            cid,
            peer = %c.remote_address(),
            "declining fast-plane QUIC from an unexpected source IP (L-6)"
        );
        drop(c); // silent: no CONNECTION_CLOSE on the wire (no response oracle)
    };

    serve_probed_quic_on_conn(conn, sandwich_secret, offer_id, cid, deadline).await
}

/// Serve the H3 reachability probe on an already-accepted (and source-IP-validated)
/// fast-plane connection: open the control stream, accept + serve the request bidi,
/// open the encoder stream, verify the client's Safari-27 H3 SETTINGS, and return the
/// retained streams. Shared by the per-session ephemeral accept path
/// ([`accept_probed_quic_from_peer`]) and the stable carrier handoff (which performs
/// its own source-IP check on the routed connection before calling this).
async fn serve_probed_quic_on_conn(
    conn: crate::transport::udp::quic::endpoint::Connection,
    sandwich_secret: &[u8],
    offer_id: &[u8; 16],
    cid: u64,
    deadline: Instant,
) -> Option<ServerProbedQuic> {
    // The carrier handoff and every H3 operation share one absolute deadline.
    // Dropping our Connection handle does not close the custom QUIC transport,
    // so retain a handle and explicitly close on timeout or failed negotiation.
    // The timed future is polled inline: cancellation leaves no probe task behind.
    let probe = negotiate_probed_quic_on_conn(conn.clone(), sandwich_secret, offer_id, cid);
    match timeout_at(deadline, probe).await {
        Ok(Some(probed)) => Some(probed),
        result => {
            let reason: &[u8] = if result.is_err() {
                tracing::debug!(
                    cid,
                    "udp H3 negotiation deadline reached; declining fast plane"
                );
                b"probe-timeout"
            } else {
                b"probe-failed"
            };
            conn.close(0u32.into(), reason);
            None
        }
    }
}

async fn negotiate_probed_quic_on_conn(
    conn: crate::transport::udp::quic::endpoint::Connection,
    sandwich_secret: &[u8],
    offer_id: &[u8; 16],
    cid: u64,
) -> Option<ServerProbedQuic> {
    // H3 stream order mirrors the client: open this endpoint's control stream
    // (SETTINGS) first, accept the client's request bidi and serve the bidi
    // probe (HEADERS + DATA), then open the QPACK encoder stream. The
    // exporter-bound auth inside `serve_probe_over_bidi` is unchanged; only the
    // carrier is H3 framing. A failure to open a control stream means the QUIC
    // connection is unusable for H3 — decline (stay on TCP).
    //
    // ACTIVE-PROBING (resolved by the stable carrier): this is reached ONLY for a
    // connection the carrier already marker-terminated — i.e. a genuine ParallaX
    // client that proved knowledge of the PSK + the server's static X25519 key in its
    // first Initial. Every unauthenticated v1 Initial (no / forged / replayed marker)
    // is spliced verbatim to the real origin at datagram zero, BEFORE any ParallaX
    // QUIC byte is emitted, so an active prober reads the TRUE origin's SETTINGS +
    // auth-failure behaviour, never this code path. The Safari-27 *client* SETTINGS
    // sent here are therefore seen only by our own client (which expects them — the
    // LOCKSTEP below); they are not an origin-facing tell, and "drop on H3-probe
    // failure" only ever drops our own misbehaving client (a prober was already
    // spliced), so it matches no origin a prober can compare against.
    let control_send = crate::transport::udp::h3::open_h3_control_stream(&conn)
        .await
        .ok()?;
    let (mut relay_send, mut relay_recv) = conn.accept_bi().await?;
    if let Err(err) = crate::transport::udp::probe::serve_probe_over_bidi(
        &conn,
        &mut relay_send,
        &mut relay_recv,
        sandwich_secret,
        offer_id,
    )
    .await
    {
        // A malformed probe means the client's probe will be Failed and it will
        // report PX1P=Failed -> the retention gate keeps the session on TCP, so
        // returning the (now-suspect) streams is harmless. Log and continue:
        // parity with the uni `serve_probe`.
        tracing::debug!(cid, error = %err, "udp serve_probe_over_bidi failed");
    }
    let encoder_send = crate::transport::udp::h3::open_h3_encoder_stream(&conn)
        .await
        .ok()?;
    // Read + verify the client's H3 SETTINGS off its control stream (opened
    // before the bidi probe, so already in flight; no deadlock). A client that
    // does not advertise Safari-27's SETTINGS is a protocol divergence; decline
    // (return None) so the session stays on TCP — the client, having seen a
    // Verified probe response, reports PX1P=Verified and the retention gate's
    // HardFail arm resets both ends cleanly.
    //
    // LOCKSTEP: this requires the client's SETTINGS to be Safari-27-SHAPED — the
    // two QPACK params exact, the GREASE setting per-connection random so only its
    // reserved form is checked (see `is_safari27_settings`). The client sends those
    // (client runtime SETTINGS check). Both ends keep the Safari-27 client shape:
    // since the carrier already spliced every unauthenticated Initial to the origin,
    // this SETTINGS exchange happens only between our own client and server (a prober
    // sees the TRUE origin's SETTINGS via the splice, never these), so the two sides
    // simply have to agree — they do.
    match crate::transport::udp::h3::read_peer_h3_settings(&conn).await {
        Ok(settings) if crate::fingerprint::http3::is_safari27_settings(&settings) => {}
        _ => {
            tracing::debug!(
                cid,
                "client H3 SETTINGS missing/mismatched; declining fast plane"
            );
            return None;
        }
    }
    Some(ServerProbedQuic {
        conn,
        h3_control: crate::transport::udp::h3::H3ControlStreams::new(control_send, encoder_send),
        relay_send,
        relay_recv,
    })
}

/// Drops a retained QUIC endpoint + connection (and its held H3 streams),
/// application-closing the connection promptly so no idle fast-plane connection
/// lingers when a dispatch path (Mux/SpeedTest) stays on TCP. A bare drop would
/// also close it, but the explicit close gives the peer an immediate
/// CONNECTION_CLOSE rather than waiting for an idle timeout. The shared carrier
/// endpoint is process-wide and is never closed here.
fn drop_retained_quic(retained: Option<ServerProbedQuic>) {
    if let Some(probed) = retained {
        probed.conn.close(0u32.into(), b"tcp-path");
    }
}

/// Bound on the two PX1G control-plane reads (the PX1P probe-ack and the real
/// first-command re-read) that run WHILE the server is holding the ephemeral QUIC
/// endpoint (a live UDP-socket fd) and the accepted `quinn::Connection`. These
/// reads are reached ONLY on the UDP-negotiated path; without a bound a
/// misbehaving authenticated client that sends PX1G, lets the server bind+offer+
/// accept, then withholds PX1P (or the real command) would pin the UDP fd +
/// connection indefinitely (quinn's keep-alive masks the idle timeout, so the
/// connection would not self-collect). On timeout the server eagerly closes
/// whatever QUIC resources it holds (releasing the UDP fd promptly) and fails the
/// connection. A real client always sends both records immediately, so this never
/// trips a legitimate peer. The non-PX1G first-command read elsewhere is NOT
/// affected, so the udp-off baseline is byte-identical.
const PX1_CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound on a single client->target mux write (H-3). The mux reader loop
/// processes every substream's frames serially, so a wedged target — its kernel
/// send buffer full because the peer advertises a zero receive window and never
/// drains — blocking `write_all` would park the loop and pin the WHOLE
/// connection: every other substream, all permits, every fd. A live target
/// accepts one <=chunk_size (~16 KiB) frame far inside 30s, so this never trips a
/// slow-but-draining peer; only a genuinely wedged stream is shed (with a Reset).
/// Distinct from the 600s idle backstop, which bounds whole-relay SILENCE, not
/// single-stream backpressure — using 600s here would still pin for ten minutes.
const MUX_TARGET_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Depth of a single substream's client->target upload channel: how many decrypted
/// upload frames the shared mux reader may queue ahead of that substream's own
/// task before it must wait for the task to drain to the target socket. Bounds
/// per-stream memory while giving the task enough slack that a live-but-slow target
/// never forces the reader to block. Mirrors the client's `CLIENT_MUX_STREAM_CHANNEL`.
const SERVER_MUX_UPLOAD_CHANNEL: usize = 32;

/// Grace the shared mux reader waits on a FULL upload channel before shedding the
/// substream. A full channel alone does NOT mean the target is wedged: a live app
/// draining slower than a bulk upload burst fills it transiently too. So on a full
/// channel the reader waits UP TO this long for a slot instead of shedding at once
/// (deliver, no reset, if the target drains within the window; shed only a genuine
/// stall). Kept SHORT and equal to the client's `CLIENT_MUX_STALL_RESET_GRACE` so
/// one stalled substream can hold the shared reader only briefly — this, plus the
/// reader's own Reset sends on the frame channel, are the residual head-of-line
/// terms after connect/target-write moved onto per-stream tasks. A client that
/// pipelines a >channel-depth upload burst to a target still taking longer than this
/// to connect may see that substream reset (and retried) rather than the reader
/// parking the whole carrier on it — the deliberate non-HOL tradeoff.
const SERVER_MUX_STALL_RESET_GRACE: Duration = Duration::from_secs(2);
/// Longest an Open at the stream cap waits for a stream the client already ended.
/// The ended task normally exits within one scheduler turn.
const SERVER_MUX_ENDED_STREAM_GRACE: Duration = Duration::from_millis(100);

/// Brief grace, applied AFTER the teardown DONE `select!` returns its
/// `conn.closed()` sentinel, for the reliable TCP DONE to arrive. The peer sends
/// its DONE over the TCP control stream and THEN closes the QUIC connection; the
/// CONNECTION_CLOSE can reorder ahead of the already-sent TCP DONE bytes, so the
/// biased select can take the `conn.closed()` arm even though a fully-successful
/// relay's DONE is in flight. No data is lost (the app already has everything),
/// but it would spuriously error without this grace. Small: the DONE was sent
/// before the peer closed, so it is at most one TCP delivery away.
const QUIC_RELAY_DONE_GRACE: Duration = Duration::from_secs(2);

/// Generous backstop on the teardown DONE read (see the client-side twin). The
/// read is primarily bounded on connection liveness, but the 15s keep-alive masks
/// the idle timeout for an alive-but-stuck peer, so without a backstop a completed
/// side could park in the DONE handshake indefinitely, pinning the connection.
const QUIC_RELAY_DONE_BACKSTOP: Duration = Duration::from_secs(120);

#[derive(Clone, Copy)]
struct ServerMuxContext<'a> {
    fixed_data_target: Option<&'a str>,
    allowed_targets: &'a [AllowedTarget],
    nat64_prefixes: &'a [Nat64Prefix],
    timing: TimingProfile,
    cover: CoverTrafficProfile,
    chunk_size: usize,
    /// Server-enforced ceiling on concurrent substreams for this connection.
    max_streams: usize,
    /// Keep the carrier's reserved target fds charged until spawned tasks drop.
    admission: Option<&'a Arc<OwnedSemaphorePermit>>,
    cid: u64,
    /// Per-write deadline on a client->target mux write (H-3): a wedged target
    /// must not park the serial reader loop. Injectable so tests can use a short
    /// value; production passes `MUX_TARGET_WRITE_TIMEOUT`.
    target_write_timeout: Duration,
    /// Shared session/substream silence bound; either traffic direction renews it.
    idle_timeout: Duration,
}

/// Tracks the live substreams of one authenticated mux connection.
///
/// Each live substream is ONE spawned supervisor task ([`server_mux_upstream_task`])
/// that owns the target socket, connects it OFF the shared reader, and runs BOTH
/// relay directions. The maps split routing from lifetime:
///   - `uploads` holds the sender of each substream's client->target upload channel.
///     The shared reader `try_send`s decrypted upload frames here and NEVER blocks
///     on target I/O. A client `Fin` drops the sender (removed from the map); the
///     channel then closes and the task half-closes the target write while the
///     target keeps streaming back.
///   - `tasks` holds each substream's supervisor `JoinHandle`. A stream occupies a
///     `max_streams` slot for as long as its task is unfinished — and the task runs
///     until BOTH directions finish — so `live_count` (the admission gate) counts
///     exactly the streams with either direction still open. This is the same
///     union-across-half-close bound the previous write/reader split enforced,
///     collapsed onto one task per stream.
///
/// A `Reset` (or connection teardown) aborts the task so no target fd is orphaned.
struct ServerMuxStreams {
    /// Per-substream client->target upload channel senders. Items are `Zeroizing`
    /// so decrypted plaintext is scrubbed when the task drops each frame after
    /// writing it (and when queued frames are dropped on shed/teardown), matching
    /// the reader's own `Zeroizing` plaintext buffers.
    uploads: HashMap<u32, mpsc::Sender<Charged<WipeOnDrop>>>,
    tasks: HashMap<u32, tokio::task::JoinHandle<()>>,
    /// `PX1A` datagram streams: a full upload channel drops the datagram instead
    /// of waiting (and never sheds the stream), as a full UDP socket buffer would.
    datagrams: std::collections::HashSet<u32>,
}

impl ServerMuxStreams {
    fn new() -> Self {
        Self {
            uploads: HashMap::new(),
            tasks: HashMap::new(),
            datagrams: std::collections::HashSet::new(),
        }
    }

    /// Drop finished supervisor tasks (both directions done) and their now-defunct
    /// upload senders so `live_count` reflects only streams still doing work.
    fn prune_finished(&mut self) {
        self.tasks.retain(|_, h| !h.is_finished());
        self.uploads.retain(|id, _| self.tasks.contains_key(id));
        self.datagrams.retain(|id| self.tasks.contains_key(id));
    }

    /// Number of substreams still holding a target fd (the `max_streams` admission
    /// gate). Each live substream is exactly one supervisor task, which runs until
    /// BOTH relay directions finish, so the unfinished-task count is precisely the
    /// set of streams with either direction open — bounding the per-connection fd
    /// footprint to `max_streams` across half-closes.
    fn live_count(&mut self) -> usize {
        self.prune_finished();
        self.tasks.len()
    }

    /// Gives streams the client has already ended a moment to release their slot.
    ///
    /// The client reuses a slot as soon as it has queued the old stream's Fin or
    /// Reset, so the next Open often arrives in the same record, before the ended
    /// stream's task has run. Refusing that Open would reset a connection the
    /// client was entitled to open. The cap itself is unchanged: a stream still
    /// relaying after its Fin keeps its slot, and the Open is then refused. This
    /// runs on the shared reader, so it returns at once if no stream has ended.
    async fn wait_for_ended_stream(&mut self, max_streams: usize) {
        let deadline = Instant::now() + SERVER_MUX_ENDED_STREAM_GRACE;
        while self.live_count() >= max_streams
            && self.tasks.keys().any(|id| !self.uploads.contains_key(id))
        {
            let ended = std::future::poll_fn(|cx| {
                for (id, task) in &mut self.tasks {
                    if !self.uploads.contains_key(id) && Pin::new(task).poll(cx).is_ready() {
                        return Poll::Ready(*id);
                    }
                }
                Poll::Pending
            });
            let Ok(id) = timeout_at(deadline, ended).await else {
                return;
            };
            // A finished handle must not be polled again, so drop it here.
            self.tasks.remove(&id);
        }
    }

    /// Tear down every substream and wait until aborted tasks close their targets.
    async fn teardown(&mut self) {
        self.uploads.clear();
        self.datagrams.clear();
        for handle in self.tasks.values() {
            handle.abort();
        }
        for (_, handle) in self.tasks.drain() {
            let _ = handle.await;
        }
    }
}

impl Drop for ServerMuxStreams {
    /// Backstop against orphaned per-stream tasks: a `JoinHandle` dropped without
    /// `abort()` leaves its task (and the target fds it holds) running. Aborting on
    /// drop guarantees that any return path out of the reader loop — including `?`
    /// error propagation — reclaims every spawned task.
    fn drop(&mut self) {
        for (_, handle) in self.tasks.drain() {
            handle.abort();
        }
    }
}

/// Ordered reader -> writer instructions for a mux connection's download path.
enum DownlinkControl {
    /// A newly opened substream's own download queue.
    Register(u32, mpsc::Receiver<Charged<MuxFrame>>),
    /// Discard everything still queued for this substream (client Reset, or shed).
    Purge(u32),
    /// A frame for a substream that has no queue: a refused Open, or the Reset that
    /// follows a shed. Scheduled alongside substream data.
    Frame(MuxFrame),
}

/// Keeps one registered substream's download queue counted against the
/// connection's `max_streams` admission ceiling for its entire retention
/// lifetime — across pending `DownlinkControl` messages, `ServerMuxScheduler`
/// ownership, and unread completed-stream queues — until the scheduler drains
/// and reaps the closed queue, purges it, or drops.
struct RetainedQueueGuard {
    retained: Arc<AtomicUsize>,
}

impl Drop for RetainedQueueGuard {
    fn drop(&mut self) {
        self.retained.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Internal channel envelope carrying `DownlinkControl` alongside the
/// `RetainedQueueGuard` attached to registered download queues.
enum QueuedDownlinkControl {
    TrackedRegister(u32, mpsc::Receiver<Charged<MuxFrame>>, RetainedQueueGuard),
    Control(DownlinkControl),
}

/// Substream download queue held by [`ServerMuxScheduler`], retaining its
/// admission guard until the queue is drained/closed, purged, or dropped.
struct RegisteredMuxQueue {
    rx: mpsc::Receiver<Charged<MuxFrame>>,
    _retained: Option<RetainedQueueGuard>,
}

impl Deref for RegisteredMuxQueue {
    type Target = mpsc::Receiver<Charged<MuxFrame>>;

    fn deref(&self) -> &Self::Target {
        &self.rx
    }
}

impl DerefMut for RegisteredMuxQueue {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.rx
    }
}

/// Reader-side handle of a mux connection's download path.
///
/// The download direction used to be ONE shared FIFO (1024 frames, ~16 MiB): a
/// bulk substream filled it and every other substream's response — a page's HTML,
/// a TLS ServerHello — waited behind the whole backlog for backlog/link-rate
/// seconds, and kept waiting after the bulk stream was reset because its queued
/// frames were never dropped. On a slow China->VPS link that was tens of seconds
/// to minutes of "nothing loads". Now each substream queues into its OWN bounded
/// channel and the writer serves the channels round-robin
/// ([`ServerMuxScheduler`]), so a substream waits behind at most one frame of
/// each busy substream, and a Reset purges the reset substream's backlog.
struct ServerMuxDownlink {
    control: mpsc::Sender<QueuedDownlinkControl>,
    wake: Arc<Notify>,
    stream_queue_depth: usize,
    retained_queues: Arc<AtomicUsize>,
    bulk_feedback_enabled: bool,
    bulk_feedback_pending: Arc<AtomicBool>,
}

impl ServerMuxDownlink {
    fn request_bulk_feedback(&self) {
        if self.bulk_feedback_enabled && !self.bulk_feedback_pending.swap(true, Ordering::AcqRel) {
            self.wake.notify_one();
        }
    }
    /// Creates `stream_id`'s own download queue and hands it to the writer. The
    /// registration is ordered before any frame the substream sends.
    async fn register(&self, stream_id: u32) -> Result<ServerMuxStreamTx, HandshakeServerError> {
        // Start before registration can wait on a full control queue. Neither
        // spawning nor target I/O may grant the receipt a fresh delay window.
        let receipt_deadline = Instant::now() + MUX_CARRIER_SUSPECT_AFTER / 2;
        let (frames, queue) = mpsc::channel(self.stream_queue_depth);
        self.send_control(DownlinkControl::Register(stream_id, queue))
            .await?;
        Ok(ServerMuxStreamTx {
            stream_id,
            frames,
            wake: Arc::clone(&self.wake),
            first_publication: Arc::new(AtomicBool::new(false)),
            receipt_deadline,
            request_sent: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Number of registered download queues currently retained in pending
    /// registrations or the writer scheduler (including completed streams whose
    /// replies have not yet been drained or purged).
    fn retained_queues(&self) -> usize {
        self.retained_queues.load(Ordering::Acquire)
    }

    fn track_retained_queue(&self) -> RetainedQueueGuard {
        self.retained_queues.fetch_add(1, Ordering::AcqRel);
        RetainedQueueGuard {
            retained: Arc::clone(&self.retained_queues),
        }
    }

    /// Drops every download frame still queued for `stream_id`.
    async fn purge(&self, stream_id: u32) -> Result<(), HandshakeServerError> {
        self.send_control(DownlinkControl::Purge(stream_id)).await
    }

    /// Resets a substream that has no download queue (duplicate id, stream cap, or
    /// the Reset after a purge). Centralizes the `Reset + empty payload` shape.
    async fn reset_unregistered(&self, stream_id: u32) -> Result<(), HandshakeServerError> {
        self.send_control(DownlinkControl::Frame(MuxFrame {
            stream_id,
            kind: MuxFrameKind::Reset,
            payload: Vec::new(),
        }))
        .await
    }

    async fn send_control(&self, control: DownlinkControl) -> Result<(), HandshakeServerError> {
        let queued = match control {
            DownlinkControl::Register(stream_id, queue) => {
                let guard = self.track_retained_queue();
                QueuedDownlinkControl::TrackedRegister(stream_id, queue, guard)
            }
            other => QueuedDownlinkControl::Control(other),
        };
        self.control.send(queued).await.map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "mux downlink writer is gone").into()
        })
    }
}

/// One substream's producer handle on its own download queue: a full queue
/// back-pressures only this substream's target reader, never the others.
#[derive(Clone)]
struct ServerMuxStreamTx {
    stream_id: u32,
    frames: mpsc::Sender<Charged<MuxFrame>>,
    wake: Arc<Notify>,
    first_publication: Arc<AtomicBool>,
    receipt_deadline: Instant,
    /// Set when client data reaches the target, taken by the next target read:
    /// that read answers a request, so its reply must not wait for more bytes.
    request_sent: Arc<AtomicBool>,
}

/// Linearization point for the first queued response/receipt. Queue capacity
/// must already be reserved and publication must follow without another await.
fn claim_mux_publication(first_publication: &AtomicBool) -> bool {
    !first_publication.swap(true, Ordering::AcqRel)
}

#[cfg(kani)]
mod mux_receipt_proofs {
    use super::*;

    // The actual atomic claim used after queue reservation. This proves two
    // sequential claims/monotonicity, not Tokio queue or concurrent scheduling.
    #[kani::proof]
    fn first_publication_can_be_claimed_only_once() {
        let receipt_delay = MUX_CARRIER_SUSPECT_AFTER / 2;
        assert!(receipt_delay > Duration::ZERO && receipt_delay < MUX_CARRIER_SUSPECT_AFTER);
        let initial: bool = kani::any();
        let state = AtomicBool::new(initial);
        assert_eq!(claim_mux_publication(&state), !initial);
        assert!(!claim_mux_publication(&state));
        assert!(state.load(Ordering::Acquire));
    }
}

impl ServerMuxStreamTx {
    async fn send(&self, kind: MuxFrameKind, payload: Vec<u8>) -> Result<(), HandshakeServerError> {
        let charge = match payload.is_empty() {
            true => None,
            false => Some(charge().await),
        };
        let permit = self
            .frames
            .reserve()
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        if matches!(
            kind,
            MuxFrameKind::Data | MuxFrameKind::Fin | MuxFrameKind::Reset
        ) {
            claim_mux_publication(&self.first_publication);
        }
        // Ordinary frames are NEVER suppressed by the receipt claim result.
        let frame = MuxFrame {
            stream_id: self.stream_id,
            kind,
            payload,
        };
        permit.send(Charged::new(frame, charge));
        self.wake.notify_one();
        Ok(())
    }

    async fn send_receipt_if_unanswered(&self) -> Result<(), HandshakeServerError> {
        if self.first_publication.load(Ordering::Acquire) {
            return Ok(());
        }
        let permit = self
            .frames
            .reserve()
            .await
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
        if claim_mux_publication(&self.first_publication) {
            let receipt = MuxFrame {
                stream_id: self.stream_id,
                kind: MuxFrameKind::Data,
                payload: Vec::new(),
            };
            permit.send(Charged::new(receipt, None));
            self.wake.notify_one();
        }
        Ok(())
    }

    /// Queues a final non-empty `Data` frame and its trailing `Fin` back-to-back
    /// without yielding between them when the channel holds at least 2 slots,
    /// letting the writer pack both into a single outer TLS record (avoiding a
    /// standalone `31B` `Fin` record). Falls back to sequential sends if the
    /// queue capacity is 1.
    async fn send_data_and_fin(&self, payload: Vec<u8>) -> Result<(), HandshakeServerError> {
        if self.frames.max_capacity() >= 2 {
            let charge = charge().await;
            let mut permits = self
                .frames
                .reserve_many(2)
                .await
                .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()))?;
            claim_mux_publication(&self.first_publication);
            if let Some(data_permit) = permits.next() {
                let data = MuxFrame {
                    stream_id: self.stream_id,
                    kind: MuxFrameKind::Data,
                    payload,
                };
                data_permit.send(Charged::new(data, Some(charge)));
            }
            if let Some(fin_permit) = permits.next() {
                let fin = MuxFrame {
                    stream_id: self.stream_id,
                    kind: MuxFrameKind::Fin,
                    payload: Vec::new(),
                };
                fin_permit.send(Charged::new(fin, None));
            }
            self.wake.notify_one();
            return Ok(());
        }
        self.send(MuxFrameKind::Data, payload).await?;
        self.send(MuxFrameKind::Fin, Vec::new()).await
    }

    /// Resets this substream (empty-payload Reset, queued after its data).
    async fn reset(&self) -> Result<(), HandshakeServerError> {
        self.send(MuxFrameKind::Reset, Vec::new()).await
    }

    /// Queues one datagram as a Data frame without waiting. `false` when the
    /// stream's queue is full (or gone) or the queue heap is: a datagram stream drops
    /// instead of back-pressuring, and the payload buffer is only taken once a slot
    /// is held.
    fn try_send_datagram(&self, datagram: &[u8], payload_pool: &MuxPayloadPool) -> bool {
        let (Ok(permit), Some(charge)) = (self.frames.try_reserve(), try_charge()) else {
            return false;
        };
        claim_mux_publication(&self.first_publication);
        let frame = MuxFrame {
            stream_id: self.stream_id,
            kind: MuxFrameKind::Data,
            payload: payload_pool.take_filled(datagram),
        };
        permit.send(Charged::new(frame, Some(charge)));
        self.wake.notify_one();
        true
    }
}

impl Drop for ServerMuxStreamTx {
    /// A finished substream gives no frame to wake the writer on, so wake it here:
    /// once every handle is gone the writer sees the queue disconnected, drops it,
    /// and — with the reader gone too — flushes and shuts the client write down.
    fn drop(&mut self) {
        self.wake.notify_one();
    }
}

/// Both complete futures stay polled while a receipt waits for queue capacity.
/// One timer lives in the existing supervisor; cancellation drops both futures.
async fn with_mux_open_receipt(downlink: &ServerMuxStreamTx, upstream: impl Future<Output = ()>) {
    let receipt = async {
        sleep_until(downlink.receipt_deadline).await;
        downlink.send_receipt_if_unanswered().await
    };
    tokio::pin!(upstream, receipt);
    tokio::select! {
        biased;
        _ = &mut upstream => {}
        result = &mut receipt => {
            if result.is_ok() {
                upstream.await;
            }
        }
    }
}

/// Writer-side half of the download path: serves substream queues round-robin.
struct ServerMuxScheduler {
    control: mpsc::Receiver<QueuedDownlinkControl>,
    control_open: bool,
    wake: Arc<Notify>,
    /// Substream queues in service order; the front is served next.
    queues: VecDeque<(u32, RegisteredMuxQueue)>,
    /// Frames for queue-less substreams, interleaved with substream data.
    unqueued: VecDeque<MuxFrame>,
    prefer_unqueued: bool,
    bulk_feedback_enabled: bool,
    bulk_feedback_pending: Arc<AtomicBool>,
}

impl ServerMuxScheduler {
    fn take_bulk_feedback(&self) -> bool {
        self.bulk_feedback_enabled && self.bulk_feedback_pending.swap(false, Ordering::AcqRel)
    }

    fn clear_bulk_feedback(&self) {
        if self.bulk_feedback_enabled {
            self.bulk_feedback_pending.store(false, Ordering::Release);
        }
    }
    fn apply_queued(&mut self, control: QueuedDownlinkControl) {
        match control {
            QueuedDownlinkControl::TrackedRegister(stream_id, rx, guard) => {
                self.register_queue(
                    stream_id,
                    RegisteredMuxQueue {
                        rx,
                        _retained: Some(guard),
                    },
                );
            }
            QueuedDownlinkControl::Control(control) => self.apply(control),
        }
    }

    fn apply(&mut self, control: DownlinkControl) {
        match control {
            DownlinkControl::Register(stream_id, rx) => {
                #[cfg(not(test))]
                {
                    let _ = (stream_id, rx);
                    unreachable!(
                        "DownlinkControl::Register must be routed through MuxDownlink::send_control"
                    );
                }
                #[cfg(test)]
                self.register_queue(
                    stream_id,
                    RegisteredMuxQueue {
                        rx,
                        _retained: None,
                    },
                );
            }
            DownlinkControl::Purge(stream_id) => self.purge(stream_id),
            DownlinkControl::Frame(frame) => self.unqueued.push_back(frame),
        }
    }

    fn register_queue(&mut self, stream_id: u32, queue: RegisteredMuxQueue) {
        // A client reusing a stream id must never see the old
        // incarnation's tail (e.g. its Fin) interleave with the new one.
        self.purge(stream_id);
        self.queues.push_back((stream_id, queue));
    }

    fn purge(&mut self, stream_id: u32) {
        self.queues.retain(|(queued, _)| *queued != stream_id);
    }

    fn drain_control(&mut self) {
        let mut remaining = SERVER_MUX_CONTROL_CHANNEL;
        while self.control_open
            && remaining > 0
            && self.unqueued.len() < SERVER_MUX_FRAME_BATCH_LIMIT
            && self.queues.len() < SERVER_MUX_DOWNLINK_FRAMES
        {
            remaining -= 1;
            match self.control.try_recv() {
                Ok(control) => self.apply_queued(control),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => self.control_open = false,
            }
        }
    }

    /// Alternates queue-less controls with round-robin substream service so
    /// refused Opens cannot starve data or collection of finished queues.
    fn fill(&mut self, batch: &mut Vec<MuxFrame>, max_frames: usize, max_bytes: usize) {
        self.queues
            .retain(|(_, queue)| !queue.is_closed() || !queue.is_empty());
        let mut bytes = 0;
        while batch.len() < max_frames && bytes < max_bytes {
            let frame = if self.prefer_unqueued {
                self.unqueued.pop_front().or_else(|| self.next_queued())
            } else {
                self.next_queued().or_else(|| self.unqueued.pop_front())
            };
            let Some(frame) = frame else {
                break;
            };
            self.prefer_unqueued = !self.prefer_unqueued;
            bytes += frame.payload.len();
            batch.push(frame);
        }
    }

    fn next_queued(&mut self) -> Option<MuxFrame> {
        for _ in 0..self.queues.len() {
            let (stream_id, mut queue) = self.queues.pop_front()?;
            match queue.try_recv() {
                Ok(queued) => {
                    let frame = queued.into_inner();
                    // Keep the queue open after download Fin while the stream's
                    // sender is still alive so an upload-side failure can still
                    // deliver a trailing Reset; release immediately on Reset or
                    // once the closed queue is drained.
                    let terminal = matches!(frame.kind, MuxFrameKind::Reset);
                    if !terminal && (!queue.is_closed() || !queue.is_empty()) {
                        self.queues.push_back((stream_id, queue));
                    }
                    return Some(frame);
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => continue,
            }
            self.queues.push_back((stream_id, queue));
        }
        None
    }

    /// The reader is gone and everything it and the substreams queued is written.
    fn is_finished(&self) -> bool {
        !self.control_open && self.queues.is_empty() && self.unqueued.is_empty()
    }
}

/// Builds the two halves of a mux connection's fair download path. Each
/// substream's queue depth is an equal share of [`SERVER_MUX_DOWNLINK_FRAMES`].
#[cfg(test)]
fn server_mux_downlink(max_streams: usize) -> (ServerMuxDownlink, ServerMuxScheduler) {
    server_mux_downlink_with_feedback(max_streams, false)
}

fn server_mux_downlink_with_feedback(
    max_streams: usize,
    bulk_feedback_enabled: bool,
) -> (ServerMuxDownlink, ServerMuxScheduler) {
    let (control_tx, control_rx) = mpsc::channel(SERVER_MUX_CONTROL_CHANNEL);
    let wake = Arc::new(Notify::new());
    let bulk_feedback_pending = Arc::new(AtomicBool::new(false));
    let stream_queue_depth = (SERVER_MUX_DOWNLINK_FRAMES / max_streams.max(1)).clamp(
        SERVER_MUX_STREAM_DOWNLINK_MIN,
        SERVER_MUX_STREAM_DOWNLINK_MAX,
    );
    (
        ServerMuxDownlink {
            control: control_tx,
            wake: Arc::clone(&wake),
            stream_queue_depth,
            retained_queues: Arc::new(AtomicUsize::new(0)),
            bulk_feedback_enabled,
            bulk_feedback_pending: Arc::clone(&bulk_feedback_pending),
        },
        ServerMuxScheduler {
            control: control_rx,
            control_open: true,
            wake,
            queues: VecDeque::new(),
            unqueued: VecDeque::new(),
            prefer_unqueued: true,
            bulk_feedback_enabled,
            bulk_feedback_pending,
        },
    )
}

/// Owned, `'static` slice of [`ServerMuxContext`] handed to a spawned per-substream
/// task, which outlives the borrowed reader-loop context.
struct ServerMuxStreamContext {
    fixed_data_target: Option<String>,
    allowed_targets: Vec<AllowedTarget>,
    nat64_prefixes: Vec<Nat64Prefix>,
    timing: TimingProfile,
    chunk_size: usize,
    cid: u64,
    target_write_timeout: Duration,
    idle_timeout: Duration,
}

/// Per-substream supervisor, spawned by the shared mux reader on every `Open`. It
/// performs the per-destination blocking work — DNS resolve, outbound connect
/// (`HANDSHAKE_TIMEOUT`), and the initial-payload write (`target_write_timeout`) —
/// OFF the shared reader, so a slow/blackholed/unreachable target stalls ONLY this
/// substream and never head-of-line-blocks the carrier's other concurrent streams
/// (the China-path failure this fixes). On any setup failure it sheds just this
/// stream (Reset to the client). On success it runs both relay directions to
/// completion; either direction's error tears down the other (its half of the
/// target socket drops).
async fn server_mux_upstream_task(
    stream_id: u32,
    mut connect_payload: WipeOnDrop,
    upload_rx: mpsc::Receiver<Charged<WipeOnDrop>>,
    downlink: ServerMuxStreamTx,
    ctx: ServerMuxStreamContext,
    payload_pool: MuxPayloadPool,
) {
    let upstream = async {
        // The decrypted request is already scrub-on-drop before this task is spawned;
        // copy out the target + initial payload (also scrub-on-drop) so the request
        // buffer is dropped (scrubbed) before the connect await.
        let (target_addr, target_source, initial) = match resolve_connect_target(
            connect_payload.as_mut_slice(),
            ctx.fixed_data_target.as_deref(),
        ) {
            Ok((addr, source, initial)) => (addr, source, WipeOnDrop::new(initial.to_vec())),
            Err(_) => {
                tracing::debug!(
                    cid = ctx.cid,
                    stream_id,
                    "mux connect target resolve failed; resetting stream"
                );
                let _ = downlink.reset().await;
                return;
            }
        };
        drop(connect_payload);
        crate::process_hardening::exclude_from_core_dump("mux.upstream.initial_payload", &initial);

        let mut target = match connect_outbound_target(
            &target_addr,
            target_source,
            &ctx.allowed_targets,
            &ctx.nat64_prefixes,
        )
        .await
        {
            Ok(target) => target,
            Err(_) => {
                tracing::debug!(
                    cid = ctx.cid,
                    stream_id,
                    "mux outbound connect failed; resetting stream"
                );
                let _ = downlink.reset().await;
                return;
            }
        };
        if tune_tcp_stream(&target).is_err() {
            tracing::debug!(
                cid = ctx.cid,
                stream_id,
                "mux target tune failed; resetting stream"
            );
            let _ = downlink.reset().await;
            return;
        }
        if !initial.is_empty() {
            match timeout(ctx.target_write_timeout, target.write_all(&initial)).await {
                Ok(Ok(())) => {}
                _ => {
                    tracing::debug!(
                        cid = ctx.cid,
                        stream_id,
                        "mux target initial-payload write failed/stalled; resetting stream"
                    );
                    let _ = downlink.reset().await;
                    return;
                }
            }
        }
        drop(initial);

        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let (target_read, target_write) = target.into_split();
        let reader = server_mux_target_reader_loop(
            target_read,
            downlink.clone(),
            stream_id,
            ctx.timing,
            ctx.chunk_size,
            ctx.cid,
            payload_pool,
            activity.clone(),
        );
        let writer = server_mux_upload_drain(
            upload_rx,
            target_write,
            stream_id,
            ctx.cid,
            ctx.target_write_timeout,
            &downlink,
            activity.clone(),
        );
        // Run both directions; an error in either drops the other's half of the target
        // socket. Half-close (client Fin) resolves `writer` Ok while `reader` keeps
        // streaming the target back until its EOF.
        tokio::select! {
            _ = async { tokio::try_join!(reader, writer) } => {}
            _ = relay_idle_watchdog(activity, ctx.idle_timeout) => {
                tracing::debug!(cid = ctx.cid, stream_id, "mux target idle backstop reached");
                let _ = downlink.send(MuxFrameKind::Fin, Vec::new()).await;
            }
        }
    };
    with_mux_open_receipt(&downlink, upstream).await;
}

/// Drains a substream's client->target upload channel to its target socket, OFF the
/// shared mux reader. Each write is bounded by `write_timeout`; a stall sheds ONLY
/// this substream (Reset to the client + `Err`, which drops the paired target
/// reader). The channel closing (client `Fin` — the reader dropped the upload
/// sender) half-closes the target write and returns Ok, so the target can keep
/// streaming back (the paired reader stays live).
async fn write_all_vectored_chunks(
    writer: &mut OwnedWriteHalf,
    chunks: &[Charged<WipeOnDrop>],
) -> io::Result<()> {
    let mut chunk_idx = 0usize;
    let mut byte_off = 0usize;
    let mut slices = [io::IoSlice::new(&[]); 16];
    while chunk_idx < chunks.len() {
        let mut count = 0usize;
        for (i, chunk) in chunks[chunk_idx..].iter().enumerate() {
            if count == slices.len() {
                break;
            }
            let start = if i == 0 { byte_off } else { 0 };
            if start < chunk.len() {
                slices[count] = io::IoSlice::new(&chunk[start..]);
                count += 1;
            }
        }
        if count == 0 {
            break;
        }
        let written = writer.write_vectored(&slices[..count]).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "mux target vectored write returned 0 bytes",
            ));
        }
        let mut rem = written;
        while chunk_idx < chunks.len() && rem > 0 {
            let avail = chunks[chunk_idx].len() - byte_off;
            if rem < avail {
                byte_off += rem;
                rem = 0;
            } else {
                rem -= avail;
                chunk_idx += 1;
                byte_off = 0;
            }
        }
    }
    Ok(())
}

async fn server_mux_upload_drain(
    mut upload_rx: mpsc::Receiver<Charged<WipeOnDrop>>,
    mut target_write: OwnedWriteHalf,
    stream_id: u32,
    cid: u64,
    write_timeout: Duration,
    downlink: &ServerMuxStreamTx,
    activity: RelayActivity,
) -> Result<(), HandshakeServerError> {
    let mut batch: Vec<Charged<WipeOnDrop>> = Vec::with_capacity(16);
    while let Some(payload) = upload_rx.recv().await {
        batch.clear();
        if !payload.is_empty() {
            batch.push(payload);
        }
        while batch.len() < 16 {
            match upload_rx.try_recv() {
                Ok(next) => {
                    if !next.is_empty() {
                        batch.push(next);
                    }
                }
                Err(_) => break,
            }
        }
        if batch.is_empty() {
            continue;
        }
        let write_res = if batch.len() == 1 {
            timeout(write_timeout, target_write.write_all(&batch[0])).await
        } else {
            timeout(
                write_timeout,
                write_all_vectored_chunks(&mut target_write, &batch),
            )
            .await
        };
        batch.clear();
        match write_res {
            Ok(Ok(())) => {
                bump_relay_activity(&activity);
                downlink.request_sent.store(true, Ordering::Relaxed);
            }
            Ok(Err(err)) => {
                tracing::debug!(cid, stream_id, "mux target write failed; resetting stream");
                let _ = downlink.reset().await;
                return Err(HandshakeServerError::Io(err));
            }
            Err(_) => {
                tracing::debug!(cid, stream_id, "mux target write stalled; resetting stream");
                let _ = downlink.reset().await;
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "mux target write stalled",
                )));
            }
        }
    }
    // Client Fin (upload sender dropped): half-close the target write half so the
    // target can keep streaming back; the paired reader remains live.
    let _ = target_write.shutdown().await;
    Ok(())
}

/// Monotonic milliseconds since a process-local epoch, backing the lock-free
/// relay activity clock. Coarse (ms) granularity is ample for the idle backstop
/// (timeouts are whole seconds) and lets the clock live in a single atomic.
fn relay_now_millis() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Shared last-activity clock for an authenticated relay, reset on every byte
/// moved in either direction. Lock-free: both relay directions and the watchdog
/// touch it with a single relaxed atomic, so the hot path never contends on a
/// mutex (the previous `Arc<Mutex<Instant>>` bounced a cache line between the two
/// relay tasks on every relayed chunk).
type RelayActivity = Arc<AtomicU64>;

fn bump_relay_activity(activity: &RelayActivity) {
    activity.store(relay_now_millis(), Ordering::Relaxed);
}

/// Resolves once the relay has been idle (no bytes either direction) for
/// `idle_timeout`. Without this, a `try_join!` relay where the client has gone
/// but the target stays open and silent (e.g. a malicious PSK holder dialing an
/// attacker target that holds the socket after EOF) would block on the target
/// read forever, pinning a connection slot, both fds, and the per-source/global
/// permits indefinitely. Reusing the configurable fallback idle backstop keeps a
/// generous, operator-tunable grace. Only real payload bytes (either direction)
/// reset the clock; server-generated cover records deliberately do NOT, so the
/// backstop still fires on a genuinely-idle relay even when cover traffic is on.
async fn relay_idle_watchdog(activity: RelayActivity, idle_timeout: Duration) {
    let timeout_ms = idle_timeout.as_millis() as u64;
    loop {
        let elapsed_ms = relay_now_millis().saturating_sub(activity.load(Ordering::Relaxed));
        if elapsed_ms >= timeout_ms {
            return;
        }
        sleep(idle_timeout.saturating_sub(Duration::from_millis(elapsed_ms))).await;
    }
}

impl DataRelay {
    async fn run(self) -> Result<(), HandshakeServerError> {
        let DataRelay {
            client_records,
            client_write,
            target_read,
            target_write,
            client_open,
            server_seal,
            timing,
            cover,
            chunk_size,
            retained_quic,
            cid,
        } = self;
        let target_buf = ZeroizePrefixBuf::new(relay_read_buffer_len(chunk_size));

        // QUIC fast-plane path: the client (the bidi opener) ran the probe over an
        // HTTP/3 request bidi during establishment and committed its relay to that
        // SAME stream, so the server already holds the bidi (`relay_send`/
        // `relay_recv`) and its H3 control set. The relay continues on the request
        // bidi, DATA-framed. The endpoint + connection + control streams are held
        // alive for the whole relay. Direction mapping: the bidi's (send =
        // server->client, recv = client->server), so server_download (server->
        // client) writes the SendStream and server_upload (client->server) reads
        // the RecvStream.
        if let Some(probed) = retained_quic {
            let ServerProbedQuic {
                conn,
                h3_control,
                relay_send,
                relay_recv,
            } = probed;
            conn.watch_relay_path(relay_send.id());
            // Hold the connection + H3 control streams alive across the relay.
            // `_h3_control` must not drop early (the control/encoder uni streams must
            // stay open per RFC 9114 §6.2.1). The carrier endpoint is process-wide.
            let _h3_control = h3_control;
            // Keep the TCP control halves alive for the relay's duration so the
            // outer TCP connection stays open (the client likewise holds its TCP
            // halves). They carry no relay DATA, but they DO carry the teardown
            // DONE handshake: the TCP control stream is reliable and independent
            // of the QUIC connection close, so it coordinates a safe,
            // truncation-free teardown after the QUIC relay finishes.
            // `client_records` is read for the client's DONE; `client_write`
            // needs `mut` to write our DONE marker.
            let mut client_records = client_records;
            let mut client_write = client_write;
            // Idle backstop shared by both QUIC relay directions (main's DoS
            // hardening, carried onto the fast plane): a silent-but-open target
            // must not pin the connection slot, the fds, and the per-source/global
            // permits forever. Only real payload bytes (either direction) reset the
            // clock. The QUIC connection's own idle-timeout is a separate, coarser
            // bound; this is the operator-tunable backstop that matches the TCP
            // path's behavior.
            let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
            let idle_timeout = fallback_idle_timeout();

            tracing::info!(
                cid,
                "QUIC fast-plane relay continuing on the H3 request bidi (DATA-framed)"
            );
            // The relay legs wrap each record batch in an H3 DATA frame and strip
            // DATA headers on read. No accept_bi / trigger / SETTINGS read is needed
            // here — the probe established and rendezvoused the bidi already.
            let mut quic_reader = H3DataFrameLegReader::buffered(relay_recv);
            let mut quic_writer = H3DataFrameLegWriter(relay_send);
            let upload = server_upload_loop(
                &mut quic_reader,
                target_write,
                client_open,
                activity.clone(),
                cid,
                idle_timeout,
            );
            let download = server_download_loop_with_idle_timeout(
                target_read,
                &mut quic_writer,
                server_seal,
                target_buf,
                timing,
                cover,
                activity.clone(),
                cid,
                idle_timeout,
            );
            // Application-level DONE handshake over the reliable TCP
            // control stream. quinn 0.11.9's `Connection::close` ABANDONS
            // undelivered stream data, and `finish`/`stopped` only signal
            // FIN / ack -- none prove the PEER's application consumed every
            // byte. The earlier fixed 5s `conn.closed()` grace was also
            // wrong: it dropped a HEALTHY large/slow server->client
            // download whose client took >5s to drain to a slow local app.
            // Instead:
            //   1. Our `try_join` Ok means BOTH directions finished here --
            //      we sent our FIN (download) AND fully drained the
            //      client->server stream to the target (upload). The loops
            //      hand back their owned codecs.
            //   2. We seal a DONE marker on the SAME server->client (send)
            //      codec -- its next sequence number -- and write it over the
            //      TCP control stream, then flush.
            //   3. We BLOCK reading exactly one record over the TCP
            //      control stream and open it on the SAME client->server
            //      (recv) codec; that is the client's DONE. The read is
            //      bounded on CONNECTION LIVENESS, not a wall clock: we
            //      `select!` it against `conn.closed()`. Because we have NOT
            //      closed the QUIC connection yet, it stays alive while we
            //      block, so the client keeps draining our download tail
            //      (kept up by the 15s keep-alive PINGs) for as long as it
            //      legitimately needs -- a multi-minute drain is fine, with
            //      no fixed cap to truncate a slow-but-alive client. Only if
            //      the client genuinely vanishes does the QUIC connection
            //      idle-time-out (~60s, configured), resolving
            //      `conn.closed()` into a clean Err.
            //   4. Receiving the client's DONE proves the client fully
            //      drained every byte we sent, so nothing is in flight --
            //      only THEN do we close.
            // On any relay error, or any DONE seal/write/read/liveness/open/
            // marker mismatch, we close and return Err: a clean, VISIBLE
            // reset (the accepted v1 failure mode), never a silent success.
            //
            // The whole relay is additionally bounded by the idle backstop
            // (main's DoS hardening): if neither direction moves a real
            // payload byte for `idle_timeout`, the watchdog fires, we close
            // the QUIC connection, and return Ok WITHOUT the DONE handshake
            // (a forced teardown -- a genuinely-idle relay has nothing left
            // to drain). A live-but-slow drain keeps bumping `activity`, so
            // the backstop never truncates it.
            let relay = async { tokio::try_join!(upload, download) };
            let relay_outcome = tokio::select! {
                () = conn.wait_relay_failure() => {
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, "QUIC carrier failed during relay").into());
                }
                joined = relay => Some(joined),
                _ = relay_idle_watchdog(activity, idle_timeout) => {
                    tracing::debug!(
                        cid,
                        "QUIC fast-plane relay idle backstop reached; tearing down"
                    );
                    None
                }
            };
            let join_result = match relay_outcome {
                Some(joined) => joined,
                None => {
                    conn.close(RELAY_IDLE_CLOSE_CODE.into(), b"relay-idle");
                    return Ok(());
                }
            };
            match join_result {
                Ok((mut client_open, mut server_seal)) => {
                    let result = server_exchange_quic_done(
                        &conn,
                        &mut client_write,
                        &mut client_records,
                        &mut server_seal,
                        &mut client_open,
                        cid,
                    )
                    .await;
                    match result {
                        Ok(()) => {
                            conn.close(0u32.into(), b"relay-done");
                            return Ok(());
                        }
                        Err(err) => {
                            conn.close(0u32.into(), b"relay-done-failed");
                            return Err(err);
                        }
                    }
                }
                Err(err) => {
                    // If the peer's own idle watchdog fired first it
                    // surfaces as a connection error here; recognize that
                    // benign mutual idle teardown and return Ok rather than
                    // a relay failure (symmetric outcome regardless of which
                    // side's watchdog fires first).
                    if is_peer_idle_close(&conn) {
                        return Ok(());
                    }
                    conn.close(0u32.into(), b"relay-error");
                    return Err(err);
                }
            }
        }

        // No retained QUIC connection: TCP record legs, byte-identical to before
        // this slice. The idle backstop (main's DoS hardening) bounds the relay so
        // a silent target cannot pin resources forever; only real payload bytes
        // (either direction) reset the clock.
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let idle_timeout = fallback_idle_timeout();
        let mut client_reader = TcpLegReader(client_records);
        let mut client_writer = TcpLegWriter(client_write);
        let (result, idle_fired) = {
            let upload = server_upload_loop(
                &mut client_reader,
                target_write,
                client_open,
                activity.clone(),
                cid,
                idle_timeout,
            );
            let download = server_download_loop_with_idle_timeout(
                target_read,
                &mut client_writer,
                server_seal,
                target_buf,
                timing,
                cover,
                activity.clone(),
                cid,
                idle_timeout,
            );
            tokio::select! {
                res = async {
                    tokio::try_join!(upload, download).map(|(_client_open, _server_seal)| ())
                } => (res, false),
                _ = relay_idle_watchdog(activity, idle_timeout) => {
                    tracing::debug!(cid, "authenticated relay idle backstop reached; tearing down");
                    (Ok(()), true)
                }
            }
        };
        if result.is_err() || idle_fired {
            // Post-handshake MITM bit-flip, error, or idle teardown: send FIN
            // first and drain bounded RX so unread bytes in the client socket
            // never cause the kernel to emit a distinguishable TCP RST.
            graceful_close_client_halves(client_reader.0, client_writer.0).await;
        }
        result
    }
}

/// Performs the server side of the QUIC fast-plane teardown DONE handshake over
/// the held TCP control stream halves, using the SAME per-direction session
/// codecs the relay used so the sequence numbers continue uninterrupted. It
/// seals and writes our DONE, then reads, opens, and verifies the client's DONE.
/// The DONE read is bounded on CONNECTION LIVENESS (`conn.closed()`), not a wall
/// clock, so a slow-but-alive client draining a large download tail is never
/// truncated. Returns Ok only when both DONEs are exchanged; the caller closes
/// the QUIC connection afterward (on Ok) or eagerly (on Err).
async fn server_exchange_quic_done(
    conn: &crate::transport::udp::quic::endpoint::Connection,
    client_write: &mut OwnedWriteHalf,
    client_records: &mut BufferedTlsRecordReader<OwnedReadHalf>,
    server_seal: &mut DataRecordCodec,
    client_open: &mut DataRecordCodec,
    cid: u64,
) -> Result<(), HandshakeServerError> {
    // Seal our DONE on the server->client (send) codec -- its next sequence
    // number -- and write it over the reliable TCP control stream.
    let mut rng = StdRng::from_entropy();
    let done = seal_control_frame_band_shaped(server_seal, QUIC_RELAY_DONE_MARKER, &mut rng)?;
    // Bound the DONE write+flush with the same backstop as the DONE read below: a
    // peer that completes its data directions but then stops reading the TCP
    // control stream must not pin the slot/fds/permits forever.
    match tokio::time::timeout(QUIC_RELAY_DONE_BACKSTOP, async {
        client_write.write_all(&done).await?;
        client_write.flush().await?;
        Ok::<(), HandshakeServerError>(())
    })
    .await
    {
        Ok(res) => res?,
        Err(_) => {
            tracing::warn!(cid, "QUIC fast-plane teardown DONE write backstop elapsed");
            return Err(HandshakeServerError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC fast-plane teardown DONE write backstop elapsed",
            )));
        }
    }

    // Read exactly ONE record (the client's DONE) over the TCP control stream.
    // The read is bounded on CONNECTION LIVENESS, not a wall clock: we `select!`
    // it against `conn.closed()`. While the client is alive (actively draining our
    // download tail + the 15s keep-alive PINGs keeping the QUIC connection up),
    // `conn.closed()` pends and this read blocks for as long as the client
    // legitimately needs -- a multi-minute drain is fine, with no fixed cap to
    // truncate a slow-but-alive peer. If the client genuinely vanishes, the QUIC
    // connection idle-times-out (~60s, configured) and `conn.closed()` resolves,
    // yielding a clean Err. EOF on the TCP read is likewise NOT a clean close: we
    // require the client's explicit DONE record.
    let mut record = Vec::new();
    // PRIMARY bound: connection liveness; BACKSTOP: generous wall-clock timeout
    // (the keep-alive masks the idle timeout for an alive-but-stuck peer).
    //
    // The inner select yields a SENTINEL rather than concluding: `Ok(true)` means
    // the DONE record was read into `record`; `Ok(false)` means `conn.closed()`
    // fired first. The grace read runs AFTER the select returns (so the
    // `client_records`/`record` borrows the select held are released -- no double-
    // mutable borrow) to absorb a teardown reorder: the client sends its DONE over
    // the reliable TCP control stream and THEN closes the QUIC connection, so the
    // CONNECTION_CLOSE can reorder ahead of the already-sent TCP DONE bytes and
    // trip the `conn.closed()` arm even on a fully-successful relay. No data is
    // lost; the grace just lets the in-flight DONE land before concluding failure.
    let read_done = async {
        tokio::select! {
            // `biased`: poll the DONE read FIRST so an already-arrived peer DONE wins
            // over a concurrently-ready `conn.closed()` (the client sends its DONE
            // over TCP then closes the QUIC connection).
            biased;
            res = client_records.read_record_into(&mut record) => res.map(|()| true).map_err(HandshakeServerError::Io),
            _ = crate::transport::udp::endpoint::conn_closed(conn) => Ok(false),
        }
    };
    let done_read = match tokio::time::timeout(QUIC_RELAY_DONE_BACKSTOP, read_done).await {
        Ok(res) => res?,
        Err(_) => {
            tracing::warn!(cid, "QUIC fast-plane teardown DONE backstop elapsed");
            return Err(HandshakeServerError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC fast-plane teardown DONE backstop elapsed",
            )));
        }
    };
    if !done_read {
        // `conn.closed()` won the select. The peer's TCP DONE was sent BEFORE it
        // closed the QUIC connection, so give it a brief grace to arrive over the
        // reliable control stream before concluding failure. This read runs after
        // the select returned, so the `client_records`/`record` borrows are free.
        match tokio::time::timeout(
            QUIC_RELAY_DONE_GRACE,
            client_records.read_record_into(&mut record),
        )
        .await
        {
            Ok(Ok(())) => {}
            _ => {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "QUIC connection closed before peer DONE",
                )));
            }
        }
    }
    let plaintext = client_open.open_in_place_payload_range(&mut record)?;
    if &record[plaintext] != QUIC_RELAY_DONE_MARKER {
        tracing::warn!(cid, "QUIC fast-plane teardown DONE marker mismatch");
        return Err(HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "QUIC fast-plane teardown DONE marker mismatch",
        )));
    }
    Ok(())
}

async fn run_authenticated_mux_data_mode(
    client_records: BufferedTlsRecordReader<OwnedReadHalf>,
    client_write: OwnedWriteHalf,
    client_open: DataRecordCodec,
    server_seal: DataRecordCodec,
    first_frames: Vec<MuxFrame>,
    context: ServerMuxContext<'_>,
    record_profile: TcpMuxRecordProfile,
) -> Result<(), HandshakeServerError> {
    tracing::info!(cid = context.cid, "ParallaX mux data mode started");
    let opened = Instant::now();
    let (downlink, scheduler) = server_mux_downlink_with_feedback(
        context.max_streams,
        server_seal.tls_in_tls_shaping_enabled(),
    );
    let payload_pool = MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(context.chunk_size))
        .allocating_eagerly(false);
    let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
    let mut client_reader = TcpLegReader(client_records);
    let mut client_writer = TcpLegWriter(client_write);
    let result = {
        let reader = server_mux_client_reader_loop(
            &mut client_reader,
            client_open,
            downlink,
            first_frames,
            context,
            payload_pool.clone(),
            activity.clone(),
        );
        let writer = server_mux_writer_loop(
            &mut client_writer,
            server_seal,
            scheduler,
            context.cover,
            context.cid,
            payload_pool,
            context.idle_timeout,
            activity,
            record_profile,
        );
        tokio::try_join!(reader, writer).map(|(end, ())| end)
    };
    log_mux_session_end(context.cid, opened.elapsed(), &result);
    if result.is_err() {
        // Post-handshake MITM bit-flip, corrupted mux frame, or stalled-client
        // shed: FIN-first bounded drain so queued client RX never emits TCP RST.
        graceful_close_client_halves(client_reader.0, client_writer.0).await;
    }
    result.map(|_| ())
}

/// Whether the TCP first record is the mux-over-QUIC mode signal: exactly one
/// zero-stream `Cover` frame and nothing else. The client emits precisely this to
/// say "I am multiplexing over QUIC bidis; expect no further TCP mux frames". Any
/// other shape (real `Open`/`Data` frames, extra frames) is NOT the signal, so the
/// server must stay on the TCP mux path and relay those frames rather than silently
/// dropping them by switching to QUIC.
fn is_mux_quic_signal(frames: &[MuxFrame]) -> bool {
    matches!(
        frames,
        [MuxFrame {
            stream_id: 0,
            kind: MuxFrameKind::Cover,
            ..
        }]
    )
}

/// Context for the mux-over-QUIC data mode: the per-substream key-derivation root
/// plus the target-resolution config. Mirrors the fields [`ServerMuxContext`] needs
/// that still apply when each substream is its own QUIC bidi (no shared frame
/// channel / cover / chunk plumbing — those are per-substream concerns here).
struct ServerMuxQuicContext<'a> {
    session_keys: &'a crate::crypto::session::SessionKeys,
    traffic: TrafficConfig,
    fixed_data_target: Option<&'a str>,
    allowed_targets: &'a [AllowedTarget],
    nat64_prefixes: &'a [Nat64Prefix],
    cid: u64,
    admission: Option<&'a Arc<OwnedSemaphorePermit>>,
}

/// Mux-over-QUIC data mode: accept business substreams as QUIC bidis on the probed
/// connection and relay each independently (native multiplexing — no head-of-line
/// blocking). The TCP connection (`_client_records`/`_client_write`) is parked alive
/// for the session so the authenticated channel stays up; all relay traffic is on
/// QUIC. Each accepted bidi derives its own per-substream codec from the bidi's wire
/// stream id (matching the client), reads the `ConnectRequest` as its first record,
/// connects the target, and relays over the H3 DATA-frame legs.
///
/// A per-connection ceiling (`max_streams`) bounds concurrent substreams; excess
/// bidis are reset. The accept loop ends when the client closes the connection,
/// or when the whole-session idle backstop fires: `idle_timeout` (drawn from
/// [`fallback_idle_timeout`] by the production call site; injected so tests can
/// run the backstop on a short clock) bounds how long the session may sit with
/// zero admitted and zero live substreams before it is reclaimed.
async fn run_authenticated_mux_quic_data_mode(
    client_records: BufferedTlsRecordReader<OwnedReadHalf>,
    client_write: OwnedWriteHalf,
    probed: ServerProbedQuic,
    context: ServerMuxQuicContext<'_>,
    idle_timeout: Duration,
) -> Result<(), HandshakeServerError> {
    let ServerProbedQuic {
        conn,
        h3_control,
        mut relay_send,
        relay_recv,
    } = probed;
    // The probe bidi carried raw H3 probe DATA; the client does not reuse it, so
    // quiesce it (finish our send half, drop the recv half). Business substreams
    // arrive as fresh bidis below.
    conn.enable_mux_stream_fairness(relay_send.id());
    conn.watch_relay_path(relay_send.id() + 4);
    relay_send.finish();
    drop(relay_recv);
    // Hold the H3 control set alive for the session's duration.
    let _h3_control = h3_control;

    // Watch the parked TCP control connection in this task so cancelling the
    // session also closes both control halves. Any TCP read result ends the
    // whole session; per-substream teardown remains independent (QUIC FIN/RESET).
    let mut client_read = client_records.into_inner().into_inner();
    let _client_write = client_write;
    let mut control_byte = [0_u8; 1];
    let mut tasks = JoinSet::new();

    let max_streams = (context.traffic.max_concurrent_streams as usize).min(SERVER_MUX_MAX_STREAMS);
    let live = Arc::new(Semaphore::new(max_streams));
    tracing::info!(
        cid = context.cid,
        "ParallaX mux-over-QUIC data mode started"
    );

    // Application-level idle backstop for the whole session, mirroring the
    // sibling relay modes (which all bound whole-relay silence with
    // `fallback_idle_timeout`). The QUIC connection's own idle timeout is NOT a
    // bound here: it is refreshed by ANY received packet, and keep-alive PINGs
    // keep both ends exchanging packets, so a client that ACKs keep-alives while
    // opening zero substreams (and sending zero TCP bytes to trip the watcher
    // above) would otherwise pin the connection, both fds, and the admission
    // permit forever. The clock resets ONLY when a substream is admitted; live
    // substreams defer expiry (each is bounded by its own idle watchdog, which
    // releases its permit on teardown, so a later expiry still reclaims the
    // session).
    let idle_sleep = sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        let accepted = tokio::select! {
            accepted = conn.accept_bi() => accepted,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
            _ = client_read.read(&mut control_byte) => {
                conn.close(0u32.into(), b"mux-session-end");
                return Ok(());
            },
            _ = &mut idle_sleep => {
                if live.available_permits() < max_streams {
                    // Substreams are still relaying: the session is not idle.
                    idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
                    continue;
                }
                tracing::debug!(
                    cid = context.cid,
                    "mux-over-QUIC session idle backstop reached; tearing down"
                );
                conn.close(RELAY_IDLE_CLOSE_CODE.into(), b"mux-idle");
                return Ok(());
            }
        };
        let Some((send, recv)) = accepted else {
            // The QUIC connection closed (client dropped the session, surfaced via
            // the TCP watcher, or a transport close): no further substreams.
            return Ok(());
        };
        let stream_id = recv.id();
        // Admission: cap concurrent substreams per connection. If full, reset the
        // excess bidi (release the client's slot) rather than queue it.
        let Ok(permit) = Arc::clone(&live).try_acquire_owned() else {
            let mut send = send;
            send.reset(crate::transport::udp::quic::endpoint::VarInt::from_u32(0));
            tracing::debug!(
                cid = context.cid,
                stream_id,
                "mux-over-QUIC substream cap reached; resetting bidi"
            );
            continue;
        };
        // An admitted substream is real client activity: reset the session idle
        // clock. (Rejected bidis deliberately do not.)
        idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
        let (client_open, server_seal) =
            match crate::transport::udp::quic::mux::server_substream_codecs(
                context.session_keys,
                context.traffic,
                stream_id,
            ) {
                Ok(codecs) => codecs,
                Err(err) => {
                    tracing::warn!(cid = context.cid, stream_id, error = %err, "substream codec derivation failed");
                    let mut send = send;
                    send.reset(crate::transport::udp::quic::endpoint::VarInt::from_u32(0));
                    continue;
                }
            };
        let traffic = context.traffic;
        let fixed_data_target = context.fixed_data_target.map(str::to_owned);
        let allowed_targets = context.allowed_targets.to_vec();
        let nat64_prefixes = context.nat64_prefixes.to_vec();
        let cid = context.cid;
        let substream_conn = conn.clone();
        let admission = context.admission.cloned();
        tasks.spawn(async move {
            let _admission = admission;
            let _permit = permit;
            if let Err(err) = serve_mux_quic_substream(
                substream_conn,
                send,
                recv,
                client_open,
                server_seal,
                traffic,
                fixed_data_target.as_deref(),
                &allowed_targets,
                &nat64_prefixes,
                cid,
                stream_id,
            )
            .await
            {
                tracing::debug!(cid, stream_id, error = %err, "mux-over-QUIC substream ended");
            }
        });
    }
}

/// Arm the reset before forwarding any bytes. The guard stays armed across
/// the initial write, the QUIC response HEADERS and the upload loop.
async fn write_initial_target_payload(
    target: TcpStream,
    initial_payload: &mut [u8],
    write_timeout: Duration,
) -> Result<(OwnedReadHalf, TargetWriteAbortGuard), HandshakeServerError> {
    let (read, write) = target.into_split();
    let mut guard = TargetWriteAbortGuard::new(write);
    if initial_payload.is_empty() {
        return Ok((read, guard));
    }
    let writer = guard
        .target_write
        .as_mut()
        .expect("target write half present");
    let result = match timeout(write_timeout, writer.write_all(initial_payload)).await {
        Ok(res) => res.map_err(HandshakeServerError::Io),
        Err(_) => Err(HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "initial target payload write timed out",
        ))),
    };
    initial_payload.zeroize();
    result?;
    Ok((read, guard))
}

/// Bounds the HTTP/3 response HEADERS write on a newly-connected QUIC business
/// substream so exhausted aggregate QUIC send capacity cannot pin the handler
/// and defer session idle expiry before the substream watchdog starts.
async fn write_business_response_headers_bounded(
    send: &mut crate::transport::udp::quic::endpoint::SendStream,
    write_timeout: Duration,
) -> Result<(), HandshakeServerError> {
    match timeout(
        write_timeout,
        crate::transport::udp::h3::write_business_response_headers(send),
    )
    .await
    {
        Ok(res) => res.map_err(HandshakeServerError::Io),
        Err(_) => Err(HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "mux-over-QUIC substream response HEADERS write timed out",
        ))),
    }
}

/// Relay one mux-over-QUIC substream: read the `ConnectRequest` first record off
/// the bidi (under the per-substream codec), connect the target, then run the
/// upload/download loops over the H3 DATA-frame legs. Teardown is per-stream: a
/// clean finish on the server's send half, a `RESET_STREAM` on error.
#[allow(clippy::too_many_arguments)]
async fn serve_mux_quic_substream(
    conn: crate::transport::udp::quic::endpoint::Connection,
    send: crate::transport::udp::quic::endpoint::SendStream,
    recv: crate::transport::udp::quic::endpoint::RecvStream,
    client_open: DataRecordCodec,
    server_seal: DataRecordCodec,
    traffic: TrafficConfig,
    fixed_data_target: Option<&str>,
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
    cid: u64,
    stream_id: u64,
) -> Result<(), HandshakeServerError> {
    serve_mux_quic_substream_with_timeouts(
        conn,
        send,
        recv,
        client_open,
        server_seal,
        traffic,
        fixed_data_target,
        allowed_targets,
        nat64_prefixes,
        cid,
        stream_id,
        MUX_TARGET_WRITE_TIMEOUT,
        PX1_CONTROL_READ_TIMEOUT,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn serve_mux_quic_substream_with_timeouts(
    conn: crate::transport::udp::quic::endpoint::Connection,
    send: crate::transport::udp::quic::endpoint::SendStream,
    recv: crate::transport::udp::quic::endpoint::RecvStream,
    client_open: DataRecordCodec,
    server_seal: DataRecordCodec,
    traffic: TrafficConfig,
    fixed_data_target: Option<&str>,
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
    cid: u64,
    stream_id: u64,
    target_write_timeout: Duration,
    response_headers_timeout: Duration,
) -> Result<(), HandshakeServerError> {
    // Any failure (a withheld/garbled ConnectRequest, a target-connect error, a
    // mid-relay fault, or an idle teardown) must RESET_STREAM so the peer sees a
    // prompt reset instead of waiting on the connection idle-timeout. The send half
    // is moved into the relay writer below, so reset by id via the connection. A
    // clean relay finish already FINs the stream inside the download loop, so the
    // reset on the Ok path is a no-op.
    let result = serve_mux_quic_substream_inner(
        send,
        recv,
        client_open,
        server_seal,
        traffic,
        fixed_data_target,
        allowed_targets,
        nat64_prefixes,
        cid,
        stream_id,
        target_write_timeout,
        response_headers_timeout,
    )
    .await;
    // Reset unless the relay finished cleanly (`Ok(true)`): an error or an idle
    // teardown (`Ok(false)`) RESET_STREAMs so the peer recovers promptly.
    let clean_finish = matches!(result, Ok(true));
    if !clean_finish {
        conn.reset_stream(
            stream_id,
            crate::transport::udp::quic::endpoint::VarInt::from_u32(0),
        );
    }
    result.map(|_| ())
}

#[allow(clippy::too_many_arguments)]
async fn serve_mux_quic_substream_inner(
    mut send: crate::transport::udp::quic::endpoint::SendStream,
    mut recv: crate::transport::udp::quic::endpoint::RecvStream,
    mut client_open: DataRecordCodec,
    server_seal: DataRecordCodec,
    traffic: TrafficConfig,
    fixed_data_target: Option<&str>,
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
    cid: u64,
    stream_id: u64,
    target_write_timeout: Duration,
    response_headers_timeout: Duration,
) -> Result<bool, HandshakeServerError> {
    use crate::transport::udp::h3::read_business_request_headers;

    let chunk_size = max_plaintext_len(traffic.max_padding);

    // A business bidi opens with a Safari-27 request HEADERS frame (browser-plausible
    // HTTP/3 request lifecycle) before its relay DATA frames. Read+validate it off
    // the raw recv BEFORE wrapping the rest of the stream in the DATA-frame de-framer.
    // BOUNDED by the same control-read timeout as the ConnectRequest below: a client
    // that opens a bidi but never sends HEADERS must not pin this task + its permit.
    match tokio::time::timeout(
        PX1_CONTROL_READ_TIMEOUT,
        read_business_request_headers(&mut recv),
    )
    .await
    {
        Ok(res) => res.map_err(HandshakeServerError::Io)?,
        Err(_) => {
            return Err(HandshakeServerError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "mux-over-QUIC substream request HEADERS read timed out",
            )));
        }
    }

    let mut client_reader = H3DataFrameLegReader::buffered(recv);

    // First record on the substream: the ConnectRequest (mirrors MuxFrame::Open).
    // BOUNDED: a client that opens a bidi but withholds its ConnectRequest would
    // otherwise pin this task + its admission permit indefinitely. Same bound the
    // TCP path's real-first-command read uses (`PX1_CONTROL_READ_TIMEOUT`).
    let mut first_record = Vec::new();
    match tokio::time::timeout(
        PX1_CONTROL_READ_TIMEOUT,
        client_reader.read_record_into(&mut first_record),
    )
    .await
    {
        Ok(res) => res.map_err(HandshakeServerError::Io)?,
        Err(_) => {
            return Err(HandshakeServerError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "mux-over-QUIC substream ConnectRequest read timed out",
            )));
        }
    }
    let first_range = client_open.open_in_place_payload_range(&mut first_record)?;
    // PX1A datagram streams exist only on the TCP plane (SPEC §6.7); reset one
    // here rather than letting a fixed `data_target` treat it as raw bytes.
    if UdpAssociateRequest::has_magic(&first_record[first_range.clone()]) {
        return Err(HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP association is not defined on the QUIC plane",
        )));
    }
    let (target_addr, target_source, initial_payload) =
        resolve_connect_target(&mut first_record[first_range], fixed_data_target)?;
    let target =
        connect_outbound_target(&target_addr, target_source, allowed_targets, nat64_prefixes)
            .await?;
    tune_tcp_stream(&target)?;
    let (target_read, target_write) =
        write_initial_target_payload(target, initial_payload, target_write_timeout).await?;

    // Answer with the `:status 200` response HEADERS frame before the download DATA
    // frames, completing the browser-plausible request/response lifecycle (the
    // client opened the bidi with request HEADERS). Sent only after the target
    // connect succeeds, mirroring a real origin emitting response headers once it
    // has something to serve.
    write_business_response_headers_bounded(&mut send, response_headers_timeout).await?;

    let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
    let idle_timeout = fallback_idle_timeout();
    let timing = TimingProfile::from_config(traffic);
    let cover = CoverTrafficProfile::from_config(traffic);
    let target_buf = ZeroizePrefixBuf::new(relay_read_buffer_len(chunk_size));
    let mut server_seal = server_seal;
    server_seal.set_tls_in_tls_shaping(traffic.tls_in_tls_shaping);

    // Direction mapping mirrors the single-Connect QUIC relay: the bidi's recv is
    // client->server (upload to target), its send is server->client (download).
    let mut client_reader = client_reader;
    let mut quic_writer = H3DataFrameLegWriter(send);
    let upload = server_upload_loop(
        &mut client_reader,
        target_write,
        client_open,
        activity.clone(),
        cid,
        idle_timeout,
    );
    let download = server_download_loop_with_idle_timeout(
        target_read,
        &mut quic_writer,
        server_seal,
        target_buf,
        timing,
        cover,
        activity.clone(),
        cid,
        idle_timeout,
    );
    let relay = async { tokio::try_join!(upload, download) };
    let outcome = tokio::select! {
        joined = relay => Some(joined),
        _ = relay_idle_watchdog(activity, idle_timeout) => {
            tracing::debug!(cid, stream_id, "mux-over-QUIC substream idle backstop reached");
            None
        }
    };
    match outcome {
        // Both directions finished cleanly: the download loop already FINned the
        // send half. `true` => no reset needed.
        Some(Ok(_)) => Ok(true),
        // Idle teardown: the relay was forced down, so the caller resets the stream
        // (`false`) — a genuinely-idle substream has nothing left to drain.
        None => Ok(false),
        Some(Err(err)) => Err(err),
    }
}

async fn server_mux_client_reader_loop<R>(
    client_records: &mut R,
    mut client_open: DataRecordCodec,
    downlink: ServerMuxDownlink,
    first_frames: Vec<MuxFrame>,
    context: ServerMuxContext<'_>,
    payload_pool: MuxPayloadPool,
    activity: RelayActivity,
) -> Result<MuxSessionEnd, HandshakeServerError>
where
    R: LegReader,
{
    let mut streams = ServerMuxStreams::new();
    let mut feedback_rng = StdRng::from_entropy();
    let mut bulk_feedback = BulkFeedbackCadence::new(&mut feedback_rng);
    for mut frame in first_frames {
        if frame.kind != MuxFrameKind::Cover {
            bump_relay_activity(&activity);
        }
        if downlink.bulk_feedback_enabled
            && frame.kind == MuxFrameKind::Data
            && !frame.payload.is_empty()
            && bulk_feedback.observe_payload_bytes(frame.payload.len(), &mut feedback_rng)
        {
            downlink.request_bulk_feedback();
        }
        let dispatch = process_server_mux_frame(
            MuxFrameRef {
                stream_id: frame.stream_id,
                kind: frame.kind,
                payload: &frame.payload,
            },
            &mut streams,
            &downlink,
            context,
            &payload_pool,
        )
        .await;
        frame.payload.zeroize();
        dispatch?;
    }

    // #1 (shrink the residency window): the relay plaintext buffers are wrapped in
    // `Zeroizing` so every exit from this multi-`return` loop scrubs the relayed
    // plaintext on drop, rather than leaving it in a freed page. `client_record`/
    // `batch_plaintext` hold decrypted client->target plaintext; `batch_records`/
    // `extra_record` stage the ciphertext records opened in place, so they too
    // transit plaintext and are wiped. Drop-scrub keeps the hot loop body untouched
    // (no per-record zeroize). Best-effort: only the final buffer's live `[0..len)`
    // is wiped — reallocated-and-freed buffers and post-truncate capacity tails are
    // not scrubbed (tracked follow-up).
    let mut client_record = WipeOnDrop::default();
    let mut extra_record = WipeOnDrop::default();
    let mut batch_records = WipeOnDrop::default();
    let mut batch_plaintext = WipeOnDrop::default();
    let mut deferred_read_error: Option<io::Error> = None;
    // The whole session is idle only when neither client direction moves real
    // frames. Downloads renew this clock in the writer; cover does not.
    loop {
        let read_result = match deferred_read_error.take() {
            Some(err) => Err(err),
            None => tokio::select! {
                result = client_records.read_record_into(&mut client_record) => result,
                _ = relay_idle_watchdog(activity.clone(), context.idle_timeout) => {
                    streams.teardown().await;
                    return Ok(MuxSessionEnd::Idle);
                },
            },
        };
        match read_result {
            Ok(()) => {}
            Err(err) if client_records.is_clean_close(&err) => {
                streams.teardown().await;
                return Ok(MuxSessionEnd::PeerClosed);
            }
            Err(err) => {
                streams.teardown().await;
                return Err(HandshakeServerError::Io(err));
            }
        };
        log_record_read(
            context.cid,
            "client->server",
            "server-mux-client-reader",
            &client_record,
        );

        // Opportunistically grab any records that are already buffered so a
        // bulk burst can be opened across the crypto pool instead of pinning
        // every open on this task. A would-block leaves partial reader state
        // intact; a read error is surfaced on the next iteration, after the
        // records that did arrive have been relayed.
        let mut record_count = 1_usize;
        batch_records.clear();
        // Explicit byte accumulator seeded with the first record's length so the
        // batch budget counts each record exactly once (the first record is
        // appended into `batch_records` lazily on the first extra read).
        let mut batch_bytes = client_record.len();
        while batch_bytes < MUX_OPEN_BATCH_BYTES {
            match client_records.try_read_record_into(&mut extra_record).await {
                None => break,
                Some(Ok(())) => {
                    log_record_read(
                        context.cid,
                        "client->server",
                        "server-mux-client-reader",
                        &extra_record,
                    );
                    if record_count == 1 {
                        batch_records.extend_from_slice(&client_record);
                    }
                    batch_records.extend_from_slice(&extra_record);
                    batch_bytes += extra_record.len();
                    record_count += 1;
                }
                Some(Err(err)) => {
                    deferred_read_error = Some(err);
                    break;
                }
            }
        }

        let frames_payload: &[u8] = if record_count == 1 {
            let payload = client_open.open_in_place_payload_range(&mut client_record)?;
            &client_record[payload]
        } else {
            // Frames never span records (the sender keeps records
            // frame-aligned), so decoding the concatenated plaintext is
            // equivalent to decoding each record's plaintext in order.
            batch_plaintext.clear();
            let payload_bytes =
                batch_records.len() - record_count * crate::tls::record::TLS_HEADER_LEN;
            if client_open.should_parallelize_open(record_count, payload_bytes) {
                client_open.open_concat_records_parallel(
                    parallel::global(),
                    &batch_records,
                    &mut batch_plaintext,
                )?;
            } else {
                client_open.open_concat_records(&mut batch_records, &mut batch_plaintext)?;
            }
            batch_plaintext.as_slice()
        };
        let mut frames = frames_payload;
        while !frames.is_empty() {
            let (frame, used) = MuxFrame::decode_ref_prefix(frames)?;
            if frame.kind != MuxFrameKind::Cover {
                bump_relay_activity(&activity);
            }
            if downlink.bulk_feedback_enabled
                && frame.kind == MuxFrameKind::Data
                && !frame.payload.is_empty()
                && bulk_feedback.observe_payload_bytes(frame.payload.len(), &mut feedback_rng)
            {
                downlink.request_bulk_feedback();
            }
            process_server_mux_frame(frame, &mut streams, &downlink, context, &payload_pool)
                .await?;
            frames = &frames[used..];
        }
    }
}

async fn process_server_mux_frame(
    frame: MuxFrameRef<'_>,
    streams: &mut ServerMuxStreams,
    downlink: &ServerMuxDownlink,
    context: ServerMuxContext<'_>,
    payload_pool: &MuxPayloadPool,
) -> Result<(), HandshakeServerError> {
    match frame.kind {
        MuxFrameKind::Open => {
            let is_udp = UdpAssociateRequest::has_magic(frame.payload);
            // Drop finished tasks so a stream_id whose task just exited (target EOF /
            // idle) is not treated as a live duplicate below.
            streams.prune_finished();
            if streams.uploads.contains_key(&frame.stream_id)
                || streams.tasks.contains_key(&frame.stream_id)
            {
                downlink.reset_unregistered(frame.stream_id).await?;
                return Ok(());
            }
            streams.wait_for_ended_stream(context.max_streams).await;
            if streams.live_count() < context.max_streams
                && downlink.retained_queues() >= context.max_streams
            {
                // When a finished substream has already exited (`live_count < max_streams`)
                // on normal Fin completion, its closed empty download queue may still be
                // awaiting one writer poll to be reaped from `retained_queues`. Wake the
                // writer and yield briefly ONLY when `live_count < max_streams` (never
                // bypassing active or aborted-not-yet-finished tasks in `streams.tasks`).
                downlink.wake.notify_one();
                for _ in 0..4 {
                    tokio::task::yield_now().await;
                    if downlink.retained_queues() < context.max_streams {
                        break;
                    }
                }
            }
            if streams.live_count() >= context.max_streams
                || downlink.retained_queues() >= context.max_streams
            {
                // Per-connection substream ceiling reached: refuse the new stream
                // and do not spawn a supervisor (no outbound connection). The client
                // maps Reset to a ConnectionReset on that stream. Gating on both
                // live tasks (each runs while EITHER direction is open) and
                // retained download queues (pending registrations + scheduler
                // queues whose replies have not yet been drained or purged)
                // prevents a Fin-then-Open loop from bypassing either the target
                // fd cap or the session-wide downlink frame budget.
                tracing::debug!(
                    cid = context.cid,
                    stream_id = frame.stream_id,
                    max_streams = context.max_streams,
                    "mux stream cap reached; resetting"
                );
                if is_udp && context.fixed_data_target.is_none() {
                    // Older clients cache a statusless reset as UDP unsupported.
                    downlink
                        .send_control(DownlinkControl::Frame(MuxFrame {
                            stream_id: frame.stream_id,
                            kind: MuxFrameKind::Data,
                            payload: UdpAssociateStatus::Refused.encode().to_vec(),
                        }))
                        .await?;
                }
                downlink.reset_unregistered(frame.stream_id).await?;
                return Ok(());
            }
            // A PX1A Open is a datagram stream (SPEC §6.7): same slot accounting and
            // admission as a CONNECT stream, its own relay task and drop-not-wait
            // upload policy.
            if is_udp {
                let (upload_tx, upload_rx) =
                    mpsc::channel::<Charged<WipeOnDrop>>(SERVER_MUX_UDP_UPLOAD_CHANNEL);
                let stream_id = frame.stream_id;
                let stream_downlink = downlink.register(stream_id).await?;
                let admission = context.admission.cloned();
                let request = WipeOnDrop::new(frame.payload.to_vec());
                let udp_ctx = ServerMuxUdpContext {
                    fixed_data_target: context.fixed_data_target.is_some(),
                    allowed_targets: context.allowed_targets.to_vec(),
                    nat64_prefixes: context.nat64_prefixes.to_vec(),
                    max_datagram: MuxFrame::max_payload_len(context.chunk_size),
                    cid: context.cid,
                    idle: UDP_ASSOCIATION_IDLE,
                };
                let stream_payload_pool = payload_pool.clone();
                let handle = tokio::spawn(async move {
                    let _admission = admission;
                    server_mux_udp_task(
                        stream_id,
                        request,
                        upload_rx,
                        stream_downlink,
                        udp_ctx,
                        stream_payload_pool,
                    )
                    .await;
                });
                streams.uploads.insert(stream_id, upload_tx);
                streams.datagrams.insert(stream_id);
                streams.tasks.insert(stream_id, handle);
                return Ok(());
            }
            // Route this substream's client->target uploads over a BOUNDED channel to
            // its own supervisor task, which performs ALL per-destination blocking
            // work (resolve / connect / initial-payload write / relay) OFF this shared
            // reader. This is the fix: a slow/blackholed/unreachable target can no
            // longer head-of-line-block the carrier's other concurrent substreams —
            // the reader only ever `try_send`s upload frames and spawns the task.
            let (upload_tx, upload_rx) =
                mpsc::channel::<Charged<WipeOnDrop>>(SERVER_MUX_UPLOAD_CHANNEL);
            let stream_ctx = ServerMuxStreamContext {
                fixed_data_target: context.fixed_data_target.map(str::to_owned),
                allowed_targets: context.allowed_targets.to_vec(),
                nat64_prefixes: context.nat64_prefixes.to_vec(),
                timing: context.timing,
                chunk_size: context.chunk_size,
                cid: context.cid,
                target_write_timeout: context.target_write_timeout,
                idle_timeout: context.idle_timeout,
            };
            let stream_id = frame.stream_id;
            // The substream's own download queue, registered with the writer before
            // the task can send on it.
            let stream_downlink = downlink.register(stream_id).await?;
            let admission = context.admission.cloned();
            let open_payload = WipeOnDrop::new(frame.payload.to_vec());
            let stream_payload_pool = payload_pool.clone();
            let handle = tokio::spawn(async move {
                let _admission = admission;
                server_mux_upstream_task(
                    stream_id,
                    open_payload,
                    upload_rx,
                    stream_downlink,
                    stream_ctx,
                    stream_payload_pool,
                )
                .await;
            });
            streams.uploads.insert(stream_id, upload_tx);
            streams.tasks.insert(stream_id, handle);
        }
        MuxFrameKind::Data => {
            if !frame.payload.is_empty() {
                use tokio::sync::mpsc::error::TrySendError;
                // Route to the substream's upload channel with a NON-BLOCKING
                // `try_send` on the common path, so one slow local target never
                // head-of-line-blocks this shared reader. Decide the outcome while
                // borrowing the map (cloning the sender only for the rare full-channel
                // grace); apply any shed AFTER the borrow ends.
                enum UploadOutcome {
                    Delivered,
                    Shed,
                    Grace(mpsc::Sender<Charged<WipeOnDrop>>, WipeOnDrop),
                }
                let datagram = streams.datagrams.contains(&frame.stream_id);
                let outcome = match streams.uploads.get(&frame.stream_id) {
                    Some(sender) => {
                        let payload = WipeOnDrop::new(frame.payload.to_vec());
                        let sent = match try_charge() {
                            Some(charge) => sender.try_send(Charged::new(payload, Some(charge))),
                            None => Err(TrySendError::Full(Charged::new(payload, None))),
                        };
                        match sent {
                            Ok(()) => UploadOutcome::Delivered,
                            // Task gone (setup failed / relay ended): shed this stream.
                            Err(TrySendError::Closed(_)) => UploadOutcome::Shed,
                            // A datagram stream drops on a full queue, like a full UDP
                            // socket buffer; it never holds the shared reader.
                            Err(TrySendError::Full(_)) if datagram => UploadOutcome::Delivered,
                            // Full: the target is draining slower than this burst (or has not
                            // finished connecting), or the queue heap is in use. Wait UP TO the
                            // SHORT grace for room instead of shedding at once — but never
                            // longer, so one substream can hold the shared reader only briefly
                            // (client-parity with `dispatch_client_mux_frame`), never for the
                            // whole connect budget.
                            Err(TrySendError::Full(payload)) => {
                                UploadOutcome::Grace(sender.clone(), payload.into_inner())
                            }
                        }
                    }
                    // Unknown / already-Fin'd stream: ignore (matches half-close).
                    None => UploadOutcome::Delivered,
                };
                match outcome {
                    UploadOutcome::Delivered => {}
                    UploadOutcome::Shed => {
                        shed_server_mux_substream(streams, downlink, frame.stream_id).await?;
                    }
                    UploadOutcome::Grace(sender, payload) => {
                        let send = async {
                            let charge = charge().await;
                            sender.send(Charged::new(payload, Some(charge))).await
                        };
                        match timeout(SERVER_MUX_STALL_RESET_GRACE, send).await {
                            // Drained within the window: live-but-slow (or still-connecting)
                            // target.
                            Ok(Ok(())) => {}
                            // Task vanished while we waited (setup failed / stream ended).
                            Ok(Err(_)) => {
                                shed_server_mux_substream(streams, downlink, frame.stream_id)
                                    .await?;
                            }
                            // No slot freed for the whole window: a genuine stall.
                            Err(_) => {
                                tracing::debug!(
                                    cid = context.cid,
                                    stream_id = frame.stream_id,
                                    "mux upload stalled; resetting the stream"
                                );
                                shed_server_mux_substream(streams, downlink, frame.stream_id)
                                    .await?;
                            }
                        }
                    }
                }
            }
        }
        MuxFrameKind::Fin => {
            // Client is done sending on this stream: drop the upload sender so the
            // channel closes and the substream's task half-closes the target write
            // (the target can keep streaming back). The task (and its slot) stays live
            // until the target->client direction also finishes.
            streams.uploads.remove(&frame.stream_id);
        }
        MuxFrameKind::Reset => {
            // Full stream teardown: drop the upload sender AND abort the task.
            // Keep its slot charged until cancellation actually closes the target.
            // Drop the download frames
            // still queued for it — the client no longer wants them, and writing
            // them would only delay every other substream.
            streams.uploads.remove(&frame.stream_id);
            if let Some(handle) = streams.tasks.get(&frame.stream_id) {
                handle.abort();
            }
            downlink.purge(frame.stream_id).await?;
        }
        MuxFrameKind::Cover => {}
    }
    Ok(())
}

/// Shed a single mux substream without disturbing the rest of the connection: drop
/// its upload sender, abort its supervisor while retaining its slot until it exits,
/// drop its queued download frames, and tell the client to tear down that stream
/// id with a Reset. Used when a substream's upload channel stalls or its task has
/// gone, so one bad target never poisons the whole mux session.
async fn shed_server_mux_substream(
    streams: &mut ServerMuxStreams,
    downlink: &ServerMuxDownlink,
    stream_id: u32,
) -> Result<(), HandshakeServerError> {
    streams.uploads.remove(&stream_id);
    if let Some(handle) = streams.tasks.get(&stream_id) {
        handle.abort();
    }
    downlink.purge(stream_id).await?;
    downlink.reset_unregistered(stream_id).await
}

/// Depth of a `PX1A` stream's client->target datagram queue. Datagrams beyond it
/// are dropped (UDP semantics), never waited for.
const SERVER_MUX_UDP_UPLOAD_CHANNEL: usize = 64;

/// Largest datagram a UDP association reads from its target socket (the IPv4/IPv6
/// UDP payload ceiling); anything larger than the stream's DATA payload limit is
/// dropped and counted.
const UDP_ASSOCIATION_RECV_BUFFER: usize = 65_536;

/// Longest a datagram waits for its target socket to accept it before it is
/// dropped (UDP semantics; normally the send completes at once).
const UDP_ASSOCIATION_SEND_WAIT: Duration = Duration::from_millis(50);

/// Silence bounds of a `PX1A` association (SPEC §6.7): no datagram in either
/// direction for this long ends it.
#[derive(Debug, Clone, Copy)]
struct UdpAssociationIdle {
    default: Duration,
    dns: Duration,
}

const UDP_ASSOCIATION_IDLE: UdpAssociationIdle = UdpAssociationIdle {
    default: Duration::from_secs(60),
    dns: Duration::from_secs(30),
};

impl UdpAssociationIdle {
    fn for_port(&self, port: u16) -> Duration {
        if port == 53 {
            self.dns
        } else {
            self.default
        }
    }
}

/// Owned per-association settings handed to [`server_mux_udp_task`].
struct ServerMuxUdpContext {
    /// An operator-fixed `data_target` is a TCP service: UDP is refused outright.
    fixed_data_target: bool,
    allowed_targets: Vec<AllowedTarget>,
    nat64_prefixes: Vec<Nat64Prefix>,
    /// Largest datagram one DATA frame can carry on this session.
    max_datagram: usize,
    cid: u64,
    idle: UdpAssociationIdle,
}

/// Loopback targets a test may reach through `PX1A` (the egress policy otherwise
/// denies them). Per-address, so concurrent tests cannot widen each other's policy.
#[cfg(test)]
static UDP_TEST_ALLOWED_TARGETS: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

/// Lets this crate's tests reach one loopback UDP fixture through `PX1A`.
#[cfg(test)]
pub(crate) fn allow_udp_test_target(addr: SocketAddr) {
    UDP_TEST_ALLOWED_TARGETS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(addr);
}

/// Resolves a client-chosen UDP target under the same egress policy as a
/// `CONNECT` target and opens one connected UDP socket toward the first permitted
/// address.
async fn connect_udp_association_target(
    target_addr: &str,
    allowed_targets: &[AllowedTarget],
    nat64_prefixes: &[Nat64Prefix],
) -> Result<(tokio::net::UdpSocket, SocketAddr), HandshakeServerError> {
    #[cfg(test)]
    let test_allowed = target_addr
        .parse::<SocketAddr>()
        .ok()
        .filter(|addr| {
            UDP_TEST_ALLOWED_TARGETS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .contains(addr)
        })
        .map(|addr| vec![addr]);
    #[cfg(not(test))]
    let test_allowed: Option<Vec<SocketAddr>> = None;
    let addrs = match test_allowed {
        Some(addrs) => {
            authorize_client_target_pre_dns(target_addr, allowed_targets)?;
            addrs
        }
        None => timeout(
            HANDSHAKE_TIMEOUT,
            resolve_public_target_addrs(target_addr, allowed_targets, nat64_prefixes),
        )
        .await
        .map_err(|_| {
            HandshakeServerError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "UDP target DNS resolve timed out",
            ))
        })??,
    };
    let target = *addrs.first().ok_or_else(|| {
        HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "client-selected UDP target did not resolve",
        ))
    })?;
    // A loopback target needs a loopback-bound socket: macOS refuses to send
    // (EADDRNOTAVAIL) from a wildcard-bound socket connected to 127.0.0.1.
    let local: SocketAddr = match target {
        SocketAddr::V4(v4) if v4.ip().is_loopback() => (Ipv4Addr::LOCALHOST, 0).into(),
        SocketAddr::V6(v6) if v6.ip().is_loopback() => (Ipv6Addr::LOCALHOST, 0).into(),
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = tokio::net::UdpSocket::bind(local).await?;
    socket.connect(target).await?;
    Ok((socket, target))
}

/// One `PX1A` datagram stream (SPEC §6.7), spawned by the shared mux reader like
/// [`server_mux_upstream_task`]: resolves and screens the target off the reader,
/// answers with a status, then relays datagrams both ways through one connected
/// UDP socket until the client's `FIN`, a `RESET` (task abort), or idle expiry.
/// Neither direction ever waits on a full queue: datagrams are dropped and
/// counted instead, so a busy association cannot stall the session.
async fn server_mux_udp_task(
    stream_id: u32,
    request: WipeOnDrop,
    mut upload_rx: mpsc::Receiver<Charged<WipeOnDrop>>,
    downlink: ServerMuxStreamTx,
    ctx: ServerMuxUdpContext,
    payload_pool: MuxPayloadPool,
) {
    let association = async {
        if ctx.fixed_data_target {
            // An operator-fixed target is a TCP service. Reset with no status
            // to report UDP unsupported for this attempt.
            tracing::debug!(
                cid = ctx.cid,
                stream_id,
                "UDP association refused: data_target is set"
            );
            let _ = downlink.reset().await;
            return;
        }
        let (target_addr, port) = match UdpAssociateRequest::decode_ref(&request) {
            Ok(parsed) => (parsed.target(), parsed.port),
            Err(_) => {
                tracing::debug!(cid = ctx.cid, stream_id, "malformed UDP associate request");
                let _ = downlink.reset().await;
                return;
            }
        };
        drop(request);
        let socket = match connect_udp_association_target(
            &target_addr,
            &ctx.allowed_targets,
            &ctx.nat64_prefixes,
        )
        .await
        {
            Ok((socket, _)) => socket,
            Err(_) => {
                tracing::debug!(cid = ctx.cid, stream_id, "UDP associate target refused");
                let _ = downlink
                    .send(
                        MuxFrameKind::Data,
                        UdpAssociateStatus::Refused.encode().to_vec(),
                    )
                    .await;
                let _ = downlink.reset().await;
                return;
            }
        };
        if downlink
            .send(
                MuxFrameKind::Data,
                UdpAssociateStatus::Accepted.encode().to_vec(),
            )
            .await
            .is_err()
        {
            return;
        }

        let idle = ctx.idle.for_port(port);
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let mut datagram = WipeOnDrop::new(vec![0_u8; UDP_ASSOCIATION_RECV_BUFFER]);
        let mut dropped: u64 = 0;
        loop {
            tokio::select! {
                upload = upload_rx.recv() => match upload {
                    Some(payload) => {
                        if payload.is_empty() {
                            continue;
                        }
                        // A UDP send waits only for socket readiness (a fresh socket
                        // is not marked writable until the reactor's first turn); a
                        // send buffer that stays full drops the datagram, as the
                        // kernel would, instead of holding this loop.
                        match timeout(UDP_ASSOCIATION_SEND_WAIT, socket.send(&payload)).await {
                            Ok(Ok(_)) => bump_relay_activity(&activity),
                            _ => dropped = dropped.saturating_add(1),
                        }
                    }
                    // Client FIN: the association is over.
                    None => break,
                },
                received = socket.recv(datagram.as_mut_slice()) => match received {
                    Ok(len) if len == 0 || len > ctx.max_datagram => {
                        // A zero-length datagram cannot be framed (empty DATA is
                        // control); an oversize one does not fit one DATA frame.
                        dropped = dropped.saturating_add(1);
                    }
                    Ok(len) => {
                        if downlink.try_send_datagram(&datagram[..len], &payload_pool) {
                            bump_relay_activity(&activity);
                        } else {
                            dropped = dropped.saturating_add(1);
                        }
                    }
                    // A connected UDP socket surfaces an ICMP error (e.g. port
                    // unreachable) once on the next receive: transient, keep going.
                    Err(_) => dropped = dropped.saturating_add(1),
                },
                _ = relay_idle_watchdog(activity.clone(), idle) => {
                    tracing::debug!(cid = ctx.cid, stream_id, "UDP association idle expiry");
                    break;
                }
            }
        }
        if dropped > 0 {
            tracing::debug!(
                cid = ctx.cid,
                stream_id,
                dropped,
                "UDP association dropped datagrams"
            );
        }
        let _ = downlink.send(MuxFrameKind::Fin, Vec::new()).await;
    };
    with_mux_open_receipt(&downlink, association).await;
}

/// Nominal deadline for retaining an incomplete TCP mux payload. Full payloads
/// bypass this timer. Timer resolution/scheduling, queue backpressure and
/// explicitly configured jitter are separate from this intentional hold.
const SERVER_MUX_TAIL_HOLD: Duration = Duration::from_millis(5);
/// An isolated short reply can be a flow-control update that unblocks upload.
const SERVER_MUX_SHORT_REPLY_MAX: usize = 64;

fn mux_tail_append_len(buffered: usize, available: usize, capacity: usize) -> usize {
    available.min(capacity - buffered)
}

async fn flush_server_mux_tail(
    downlink: &ServerMuxStreamTx,
    payload_pool: &MuxPayloadPool,
    tail: &mut Vec<u8>,
    deadline: &mut Option<Instant>,
) -> Result<(), HandshakeServerError> {
    *deadline = None;
    if !tail.is_empty() {
        let payload = std::mem::replace(tail, payload_pool.take());
        downlink.send(MuxFrameKind::Data, payload).await?;
    }
    Ok(())
}

#[cfg(kani)]
mod mux_tail_proofs {
    use super::mux_tail_append_len;

    // This is the actual append/slice plan used below, not a proof of Tokio's
    // scheduling, the deadline, or network delivery latency.
    #[kani::proof]
    fn append_plan_bounds_capacity_and_makes_progress() {
        let capacity: usize = kani::any();
        kani::assume(capacity > 0);
        let buffered: usize = kani::any();
        kani::assume(buffered < capacity);
        let available: usize = kani::any();
        let take = mux_tail_append_len(buffered, available, capacity);
        assert!(take <= available);
        assert!(buffered + take <= capacity);
        assert!(available == 0 || take > 0);
        if available >= capacity - buffered {
            assert_eq!(buffered + take, capacity);
        }
    }
}

/// The target's read half as the download relays use it.
struct TargetReader {
    half: OwnedReadHalf,
    /// An error met behind ready bytes. The kernel reports it only once, so it waits
    /// here for the next read, after those bytes have gone to the client.
    deferred: Option<io::Error>,
}

impl TargetReader {
    fn new(half: OwnedReadHalf) -> Self {
        Self {
            half,
            deferred: None,
        }
    }

    /// Adds immediately-readable bytes to `buf[..limit]`, of which `filled` are in use.
    /// Returns how many are now, and whether the target's EOF comes right behind them.
    fn top_up(
        &mut self,
        buf: &mut ZeroizePrefixBuf,
        limit: usize,
        mut filled: usize,
    ) -> (usize, bool) {
        while filled < limit {
            match self.half.try_read(&mut buf.as_mut_slice()[filled..limit]) {
                Ok(0) => return (filled, true),
                Ok(n) => {
                    filled += n;
                    buf.note_written(filled);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    self.deferred = Some(err);
                    break;
                }
            }
        }
        (filled, false)
    }
}

impl tokio::io::AsyncRead for TargetReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.deferred.take() {
            Some(err) => Poll::Ready(Err(err)),
            None => Pin::new(&mut self.half).poll_read(cx, buf),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn server_mux_target_reader_loop(
    target_read: OwnedReadHalf,
    downlink: ServerMuxStreamTx,
    stream_id: u32,
    timing: TimingProfile,
    chunk_size: usize,
    cid: u64,
    payload_pool: MuxPayloadPool,
    activity: RelayActivity,
) -> Result<(), HandshakeServerError> {
    let max_payload_len = MuxFrame::max_payload_len(chunk_size);
    if max_payload_len == 0 {
        return Err(HandshakeServerError::DataRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(0).into(),
        ));
    }
    let mut target_read = TargetReader::new(target_read);
    let mut target_buf = ZeroizePrefixBuf::new(relay_read_buffer_len(max_payload_len));
    let mut rng = StdRng::from_entropy();
    let mut tail = payload_pool.take();
    let mut tail_deadline = None;
    let mut first_reply = true;
    let mut past_first_exchange = false;
    loop {
        // The supervisor bounds silence across BOTH target directions. A
        // per-read timeout would truncate a sustained upload-only stream.
        // Only a nonempty tail has a deadline. Check it before polling ready
        // reads too, so a continuously readable peer cannot postpone the flush.
        let read = if let Some(deadline) = tail_deadline {
            if Instant::now() >= deadline {
                flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline)
                    .await?;
                continue;
            }
            match timeout_at(deadline, target_read.read(&mut target_buf)).await {
                Ok(read) => read,
                Err(_) => {
                    flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline)
                        .await?;
                    continue;
                }
            }
        } else {
            target_read.read(&mut target_buf).await
        };
        let n = match read {
            Ok(n) => {
                target_buf.note_written(n);
                n
            }
            Err(err) => {
                // Target read failed: tell the client to tear down this substream
                // promptly (best-effort) instead of letting it dangle until the
                // whole-session idle backstop, mirroring the Fin-on-EOF handling.
                // What the target sent before it still goes first.
                flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline)
                    .await?;
                let _ = downlink.reset().await;
                return Err(HandshakeServerError::Io(err));
            }
        };
        if n == 0 {
            if !tail.is_empty() {
                let payload = std::mem::replace(&mut tail, payload_pool.take());
                downlink.send_data_and_fin(payload).await?;
            } else {
                downlink.send(MuxFrameKind::Fin, Vec::new()).await?;
            }
            payload_pool.put(tail);
            return Ok(());
        }
        let received_at = Instant::now();
        bump_relay_activity(&activity);
        let limit = target_buf.len();
        let (n, eof_ready) = target_read.top_up(&mut target_buf, limit, n);
        let delay = timing.sample_delay(&mut rng);
        if !delay.is_zero() {
            sleep(delay).await;
        }
        if eof_ready {
            // Target already closed immediately after this payload: flush any
            // buffered tail + full chunks and atomically pair the final payload
            // chunk with `Fin` so the writer packs `Data + Fin` in one record.
            let mut input = &target_buf.as_slice()[..n];
            if !tail.is_empty() {
                let take = mux_tail_append_len(tail.len(), input.len(), max_payload_len);
                tail.extend_from_slice(&input[..take]);
                input = &input[take..];
                if input.is_empty() {
                    let payload = std::mem::replace(&mut tail, payload_pool.take());
                    downlink.send_data_and_fin(payload).await?;
                    payload_pool.put(tail);
                    return Ok(());
                }
                flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline)
                    .await?;
            }
            let mut chunks = input.chunks(max_payload_len).peekable();
            while let Some(chunk) = chunks.next() {
                if chunks.peek().is_none() {
                    downlink
                        .send_data_and_fin(payload_pool.take_filled(chunk))
                        .await?;
                } else {
                    downlink
                        .send(MuxFrameKind::Data, payload_pool.take_filled(chunk))
                        .await?;
                }
            }
            payload_pool.put(tail);
            return Ok(());
        }
        // Let an opening reply, the reply to a request, or an isolated
        // control-sized reply advance the other direction promptly. Ready bytes
        // still drain into one buffer, and a reply's later reads are held, so
        // bulk data keeps filling whole records. The first exchange after the
        // opening reply usually ends an inner TLS handshake, the part a traffic
        // classifier looks at, so it keeps the held timing and record sizes.
        let answers_request = downlink.request_sent.swap(false, Ordering::Relaxed) && !first_reply;
        let flush_short_reply = tail.is_empty()
            && n < max_payload_len
            && (first_reply
                || (answers_request && past_first_exchange)
                || n <= SERVER_MUX_SHORT_REPLY_MAX);
        past_first_exchange |= answers_request;
        first_reply = false;
        if timing.is_enabled() || flush_short_reply {
            for chunk in target_buf.as_slice()[..n].chunks(max_payload_len) {
                downlink
                    .send(MuxFrameKind::Data, payload_pool.take_filled(chunk))
                    .await?;
            }
        } else {
            let mut input = &target_buf.as_slice()[..n];
            while !input.is_empty() {
                if tail.is_empty() && input.len() >= max_payload_len {
                    downlink
                        .send(
                            MuxFrameKind::Data,
                            payload_pool.take_filled(&input[..max_payload_len]),
                        )
                        .await?;
                    input = &input[max_payload_len..];
                    continue;
                }
                if tail.is_empty() {
                    tail_deadline = Some(received_at + SERVER_MUX_TAIL_HOLD);
                }
                let take = mux_tail_append_len(tail.len(), input.len(), max_payload_len);
                tail.extend_from_slice(&input[..take]);
                input = &input[take..];
                if tail.len() == max_payload_len {
                    flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline)
                        .await?;
                }
            }
        }
        tracing::trace!(
            cid,
            stream_id,
            bytes = n,
            "read server mux download payload"
        );
    }
}

/// Writes the mux connection's download path: substream frames served
/// round-robin by `downlink` (see [`ServerMuxDownlink`]), plus cover frames.
///
/// Item #3b: bound every client-facing write window. One scheduler input batch
/// may require several windows; with no bound, an authenticated client that
/// stops reading wedges that write once its kernel receive buffer fills, pinning
/// this session, every substream queue, and every relayed target fd for the life
/// of the process (dropping the frame senders never wakes a task already parked
/// in `write_records`). Mirror the client's `client_mux_download_loop`: bound each
/// write by the `idle` backstop (the production caller passes
/// [`fallback_idle_timeout`]) and SHED (tear the session down) on expiry. A
/// live-but-slow client keeps making progress well inside the (600s-scale) window
/// and is never falsely shed; `idle` is a parameter so the wedge-shed path is
/// testable without a 600s wait.
#[allow(clippy::too_many_arguments)]
async fn server_mux_writer_loop<W>(
    client_write: &mut W,
    mut server_seal: DataRecordCodec,
    mut downlink: ServerMuxScheduler,
    cover: CoverTrafficProfile,
    cid: u64,
    payload_pool: MuxPayloadPool,
    idle: Duration,
    activity: RelayActivity,
    record_profile: TcpMuxRecordProfile,
) -> Result<(), HandshakeServerError>
where
    W: LegWriter,
{
    let mut seal_scratch = RelaySealScratch::with_payload_capacity(server_seal.max_plaintext_len());
    let mut rng = StdRng::from_entropy();
    let mut cover_sleep = Box::pin(sleep(cover.sample_interval(&mut rng)));
    let mut batch = Vec::with_capacity(SERVER_MUX_FRAME_BATCH_LIMIT);
    let mut record_budget = MuxRecordBudget::new(record_profile);
    let write_stall = idle.min(SERVER_MUX_WRITE_STALL_TIMEOUT);
    // While set and in the future, the client link is the bottleneck: write
    // fair-sized batches (see `SERVER_MUX_FAIR_BATCH_BYTES`).
    let mut link_bound_until: Option<Instant> = None;

    loop {
        if cover.is_enabled() && cover_sleep.is_elapsed() {
            match timeout(
                write_stall,
                write_server_mux_frame(
                    client_write,
                    &mut server_seal,
                    MuxFrame {
                        stream_id: 0,
                        kind: MuxFrameKind::Cover,
                        payload: Vec::new(),
                    },
                    &mut rng,
                    &mut seal_scratch,
                    cid,
                    "server-mux-cover-writer",
                ),
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => return Err(shed_mux_writer_on_stalled_client(cid)),
            }
            cover_sleep
                .as_mut()
                .reset(Instant::now() + cover.sample_interval(&mut rng));
            continue;
        }

        downlink.drain_control();
        let max_bytes = if link_bound_until.is_some_and(|until| Instant::now() < until) {
            SERVER_MUX_FAIR_BATCH_BYTES
        } else {
            usize::MAX
        };
        downlink.fill(&mut batch, SERVER_MUX_FRAME_BATCH_LIMIT, max_bytes);
        if batch.is_empty() {
            if downlink.is_finished() {
                let _ = client_write.shutdown().await;
                return Ok(());
            }
            if downlink.take_bulk_feedback() {
                match timeout(
                    write_stall,
                    write_server_mux_bulk_feedback(
                        client_write,
                        &mut server_seal,
                        &mut rng,
                        &mut seal_scratch,
                        cid,
                    ),
                )
                .await
                {
                    Ok(res) => res?,
                    Err(_) => return Err(shed_mux_writer_on_stalled_client(cid)),
                }
                continue;
            }
            tokio::select! {
                _ = &mut cover_sleep, if cover.is_enabled() => {}
                control = downlink.control.recv(), if downlink.control_open => match control {
                    Some(control) => downlink.apply_queued(control),
                    None => downlink.control_open = false,
                },
                _ = downlink.wake.notified() => {}
            }
            continue;
        }

        downlink.clear_bulk_feedback();
        let waited = write_server_mux_frames_planned(
            client_write,
            &mut server_seal,
            &mut batch,
            &mut rng,
            &mut seal_scratch,
            RelayWriteLog::new(cid, "server->client", "server-mux-writer"),
            &payload_pool,
            &mut record_budget,
            (write_stall, Some(&activity)),
        )
        .await?;
        if waited >= SERVER_MUX_LINK_BOUND_WAIT {
            link_bound_until = Some(Instant::now() + SERVER_MUX_LINK_BOUND_HOLD);
        }
    }
}

/// Item #3b: the shed outcome when the mux writer's client-facing write exceeds
/// the idle backstop (a non-reading authenticated client). Logs once and maps to
/// a `Timeout` error so the writer loop returns and `try_join!` tears the whole
/// session down, releasing every substream queue and relayed target fd.
fn shed_mux_writer_on_stalled_client(cid: u64) -> HandshakeServerError {
    tracing::warn!(
        cid,
        "server mux client-write idle backstop elapsed; shedding session"
    );
    HandshakeServerError::Timeout
}

async fn write_server_mux_frame<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    frame: MuxFrame,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    cid: u64,
    task_name: &'static str,
) -> Result<(), HandshakeServerError>
where
    W: LegWriter,
    R: Rng + rand::RngCore + ?Sized,
{
    let frame_payload = frame.encode()?;
    write_server_data_records_chunked(
        writer,
        codec,
        &frame_payload,
        rng,
        scratch,
        RelayWriteLog::new(cid, "server->client", task_name),
    )
    .await
}

/// Emits one decode-transparent empty-plaintext outer TLS record sized to an
/// observed Safari H2 S2C `WINDOW_UPDATE` bucket. Never bumps `relay_activity`.
async fn write_server_mux_bulk_feedback<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    cid: u64,
) -> Result<(), HandshakeServerError>
where
    W: LegWriter,
    R: Rng + rand::RngCore + ?Sized,
{
    let pad_len = BulkFeedbackCadence::sample_empty_record_pad(false, rng);
    scratch.records_buf.clear();
    codec.seal_into_exact_padded(&[], pad_len, rng, &mut scratch.records_buf)?;
    log_outer_write(
        cid,
        "server->client",
        "server-mux-bulk-feedback",
        0,
        scratch.records_buf.as_slice(),
    );
    writer.write_records(scratch.records_buf.as_slice()).await?;
    scratch.records_buf.clear();
    Ok(())
}

/// The experimental profile follows the public Cloudflare dynamic-record patch:
/// counter >40 / >80 selects the next stage, and idle >1000ms resets it. Starting
/// from zero therefore emits 41 small records, then 40 medium records. This
/// counter covers only the mux data phase, never guessed setup records or a
/// claim about the actual origin's deployed implementation.
/// https://github.com/cloudflare/sslconfig/blob/master/patches/nginx__dynamic_tls_records.patch
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MuxRecordBudget {
    profile: TcpMuxRecordProfile,
    records_sent: u64,
    last_write: Option<Instant>,
}

impl MuxRecordBudget {
    fn new(profile: TcpMuxRecordProfile) -> Self {
        Self {
            profile,
            records_sent: 0,
            last_write: None,
        }
    }

    fn for_write(self, now: Instant) -> Self {
        let mut next = self;
        if next.profile == TcpMuxRecordProfile::CloudflareDynamic
            && next
                .last_write
                .is_some_and(|last| now.duration_since(last) > Duration::from_millis(1000))
        {
            next.records_sent = 0;
        }
        next
    }

    fn plaintext_limit(self, codec_max: usize) -> usize {
        // ParallaX adds a two-byte trailer and 16-byte tag, not normal TLS's
        // one-byte inner type. Budgets are TLS payload lengths, excluding header.
        const CODEC_OVERHEAD: usize = 18;
        match self.profile {
            TcpMuxRecordProfile::Off => codec_max,
            TcpMuxRecordProfile::CloudflareDynamic if self.records_sent > 80 => codec_max,
            TcpMuxRecordProfile::CloudflareDynamic if self.records_sent > 40 => {
                codec_max.min(4246 - CODEC_OVERHEAD)
            }
            TcpMuxRecordProfile::CloudflareDynamic => codec_max.min(1386 - CODEC_OVERHEAD),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct MuxFrameCursor {
    frame: usize,
    offset: usize,
}

impl MuxFrameCursor {
    fn advance(&mut self, payload_len: usize, take: usize) {
        self.offset += take;
        if self.offset == payload_len {
            self.frame += 1;
            self.offset = 0;
        }
    }
}

/// A generic capacity rule: split an at-most-half-full final tail evenly over
/// the final two pieces. No producer/packet length or handshake bucket is used.
fn mux_record_data_piece_len(remaining: usize, capacity: usize) -> usize {
    if remaining <= capacity {
        remaining
    } else if remaining - capacity <= capacity / 2 {
        remaining.div_ceil(2)
    } else {
        capacity
    }
}

/// Exact padding is confined to the explicit profile's records containing real
/// Data. Off still uses its normal codec padding; control-only records are not
/// inflated. Return both the suffix length and checked TLS wire length.
fn mux_record_padding_plan(
    profile: TcpMuxRecordProfile,
    has_positive_data: bool,
    plaintext_len: usize,
    limit: usize,
) -> Option<(usize, usize)> {
    if plaintext_len == 0 || plaintext_len > limit {
        return None;
    }
    let pad = if profile == TcpMuxRecordProfile::CloudflareDynamic && has_positive_data {
        limit.checked_sub(plaintext_len)?
    } else {
        0
    };
    if pad > u16::MAX as usize {
        return None;
    }
    let tls_len = plaintext_len.checked_add(pad)?.checked_add(18)?;
    if tls_len > crate::protocol::data::OUTER_TLS_RECORD_LIMIT {
        return None;
    }
    Some((pad, tls_len.checked_add(TLS_HEADER_LEN)?))
}

fn ready_mux_data_run(
    frames: &[MuxFrame],
    cursor: MuxFrameCursor,
) -> Result<(usize, usize), MuxFrameError> {
    let stream_id = frames[cursor.frame].stream_id;
    let mut end = cursor.frame;
    let mut bytes = 0usize;
    while let Some(frame) = frames.get(end) {
        if frame.kind != MuxFrameKind::Data || frame.stream_id != stream_id {
            break;
        }
        let offset = if end == cursor.frame {
            cursor.offset
        } else {
            0
        };
        bytes = bytes
            .checked_add(frame.payload.len() - offset)
            .ok_or(MuxFrameError::PayloadTooLong)?;
        end += 1;
    }
    Ok((end, bytes))
}

fn encode_mux_data_piece(
    out: &mut Vec<u8>,
    frames: &[MuxFrame],
    cursor: &mut MuxFrameCursor,
    mut remaining: usize,
) -> Result<(), MuxFrameError> {
    let stream_id = frames[cursor.frame].stream_id;
    let payload_len = u32::try_from(remaining).map_err(|_| MuxFrameError::PayloadTooLong)?;
    MuxFrame::encode_borrowed_into(stream_id, MuxFrameKind::Data, &[], out)?;
    let header_end = out.len();
    while remaining > 0 {
        let frame = frames
            .get(cursor.frame)
            .ok_or(MuxFrameError::InvalidPayloadLength)?;
        if frame.kind != MuxFrameKind::Data || frame.stream_id != stream_id {
            return Err(MuxFrameError::InvalidPayloadLength);
        }
        let available = frame.payload.len() - cursor.offset;
        let take = remaining.min(available);
        out.extend_from_slice(&frame.payload[cursor.offset..cursor.offset + take]);
        remaining -= take;
        cursor.advance(frame.payload.len(), take);
    }
    // The final four bytes of the validated mux header carry its payload length.
    out[header_end - 4..header_end].copy_from_slice(&payload_len.to_be_bytes());
    crate::process_hardening::exclude_transient_from_core_dump("mux_frame.payload", out.as_slice());
    Ok(())
}

fn mux_record_capacity_error(len: usize) -> HandshakeServerError {
    HandshakeServerError::DataRecord(
        crate::tls::record::TlsRecordError::PayloadTooLarge(len).into(),
    )
}

#[cfg(kani)]
mod mux_record_proofs {
    use super::*;

    #[kani::proof]
    fn exact_padding_is_profile_scoped_and_the_record_always_fits() {
        let profile = if kani::any() {
            TcpMuxRecordProfile::Off
        } else {
            TcpMuxRecordProfile::CloudflareDynamic
        };
        let has_data: bool = kani::any();
        let len: usize = kani::any();
        let limit: usize = kani::any();
        let should_pad = profile == TcpMuxRecordProfile::CloudflareDynamic && has_data;
        let target = if should_pad { limit } else { len };
        let permitted = len > 0
            && len <= limit
            && target as u128 + 18 <= crate::protocol::data::OUTER_TLS_RECORD_LIMIT as u128;
        let result = mux_record_padding_plan(profile, has_data, len, limit);
        assert_eq!(result.is_some(), permitted);
        if let Some((pad, wire_len)) = result {
            assert!(wire_len <= crate::protocol::data::OUTER_TLS_RECORD_LIMIT + TLS_HEADER_LEN);
            assert_eq!(
                len as u128 + pad as u128 + 18 + TLS_HEADER_LEN as u128,
                wire_len as u128
            );
            if should_pad {
                assert_eq!(len.checked_add(pad), Some(limit));
            } else {
                assert_eq!(pad, 0);
            }
        }
    }

    // Actual production arithmetic/state transitions. These do not model Tokio,
    // AEAD, OS writes or the complete encoder; wire-order tests cover encoding.
    #[kani::proof]
    fn data_piece_is_bounded_positive_and_balances_the_final_pair() {
        let remaining: usize = kani::any();
        let capacity: usize = kani::any();
        kani::assume(remaining > 0 && capacity > 0);
        let take = mux_record_data_piece_len(remaining, capacity);
        assert!(take > 0 && take <= remaining && take <= capacity);
        if remaining > capacity && remaining - capacity <= capacity / 2 {
            assert!(take.abs_diff(remaining - take) <= 1);
        }
    }

    #[kani::proof]
    fn cursor_consumes_exactly_the_selected_prefix_without_skipping_frames() {
        let frame: usize = kani::any();
        let offset: usize = kani::any();
        let payload_len: usize = kani::any();
        let remaining: usize = kani::any();
        kani::assume(frame < usize::MAX && offset <= payload_len && remaining > 0);
        let take = remaining.min(payload_len - offset);
        let mut cursor = MuxFrameCursor { frame, offset };
        cursor.advance(payload_len, take);
        if offset + take == payload_len {
            assert_eq!(cursor.frame, frame + 1);
            assert_eq!(cursor.offset, 0);
        } else {
            assert_eq!(cursor.frame, frame);
            assert_eq!(cursor.offset, offset + take);
            assert!(cursor.offset > offset && cursor.offset < payload_len);
        }
    }

    #[kani::proof]
    fn profile_plaintext_budget_stays_inside_codec_and_outer_record_limits() {
        let profile = if kani::any() {
            TcpMuxRecordProfile::Off
        } else {
            TcpMuxRecordProfile::CloudflareDynamic
        };
        let records_sent: u64 = kani::any();
        let codec_max: usize = kani::any();
        kani::assume((14..=max_plaintext_len(0)).contains(&codec_max));
        let budget = MuxRecordBudget {
            profile,
            records_sent,
            last_write: None,
        };
        let limit = budget.plaintext_limit(codec_max);
        assert!(limit >= 14 && limit <= codec_max);
        assert!(limit + 18 <= crate::protocol::data::OUTER_TLS_RECORD_LIMIT);
        if profile == TcpMuxRecordProfile::Off {
            assert_eq!(limit, codec_max);
        }
    }
}

/// Consume only the scheduler's already-ready batch. Original payloads remain
/// owned by `frames`; the cursor borrows slices, never allocates a Vec per piece.
/// At most 64 complete plaintext records are staged before a seal/write.
fn plan_ready_mux_records(
    frames: &[MuxFrame],
    cursor: &mut MuxFrameCursor,
    scratch: &mut RelaySealScratch,
    budget: &mut MuxRecordBudget,
    codec_max: usize,
) -> Result<(), HandshakeServerError> {
    scratch.plaintext_buf.clear();
    scratch.record_lens.clear();
    scratch.exact_pad_lens.clear();
    let mut window_wire_bytes = 0usize;
    let header_len = MuxFrame::encoded_len(0)?;
    while cursor.frame < frames.len() && scratch.record_lens.len() < SERVER_MUX_FRAME_BATCH_LIMIT {
        let limit = budget.plaintext_limit(codec_max);
        if budget.profile == TcpMuxRecordProfile::CloudflareDynamic {
            // Conservative experiment policy: even fast links use <=64KiB
            // padded-wire windows. This bounds ONE write, not end-to-end
            // scheduler fairness. A maximum legal record always fits alone.
            let (_, maximum_wire_len) = mux_record_padding_plan(budget.profile, true, 1, limit)
                .ok_or_else(|| mux_record_capacity_error(limit))?;
            let next_wire_bound = window_wire_bytes
                .checked_add(maximum_wire_len)
                .ok_or_else(|| mux_record_capacity_error(usize::MAX))?;
            if next_wire_bound > SERVER_MUX_FAIR_BATCH_BYTES {
                break;
            }
        }
        let record_start = scratch.plaintext_buf.len();
        let mut has_positive_data = false;
        while cursor.frame < frames.len() {
            let used = scratch.plaintext_buf.len() - record_start;
            let room = limit - used;
            let frame = &frames[cursor.frame];
            if frame.kind == MuxFrameKind::Data {
                let (run_end, run_bytes) = ready_mux_data_run(frames, *cursor)?;
                if run_bytes > 0 {
                    if room <= header_len {
                        if used == 0 {
                            return Err(mux_record_capacity_error(header_len + 1));
                        }
                        break;
                    }
                    has_positive_data = true;
                    let take = mux_record_data_piece_len(run_bytes, room - header_len);
                    encode_mux_data_piece(&mut scratch.plaintext_buf, frames, cursor, take)?;
                    if take < run_bytes {
                        break;
                    }
                    // Empty Data ACKs adjacent to real data share that Data frame.
                    cursor.frame = run_end;
                    cursor.offset = 0;
                    continue;
                }
            }
            let frame_len = MuxFrame::encoded_len(frame.payload.len())?;
            if frame_len > limit {
                return Err(mux_record_capacity_error(frame_len));
            }
            if frame_len > room {
                break;
            }
            frame.encode_into(&mut scratch.plaintext_buf)?;
            cursor.frame += 1;
        }
        let len = scratch.plaintext_buf.len() - record_start;
        if len == 0 || len > limit {
            return Err(mux_record_capacity_error(len));
        }
        let (pad, wire_len) =
            mux_record_padding_plan(budget.profile, has_positive_data, len, limit)
                .ok_or_else(|| mux_record_capacity_error(len))?;
        if budget.profile == TcpMuxRecordProfile::CloudflareDynamic {
            window_wire_bytes = window_wire_bytes
                .checked_add(wire_len)
                .filter(|&bytes| bytes <= SERVER_MUX_FAIR_BATCH_BYTES)
                .ok_or_else(|| mux_record_capacity_error(usize::MAX))?;
            scratch.exact_pad_lens.push(pad);
        }
        scratch.record_lens.push(len);
        budget.records_sent = budget.records_sent.saturating_add(1);
    }
    Ok(())
}

/// Default/benchmark entry point. Record boundaries depend on ready bytes and
/// codec capacity, rather than preserving each producer frame boundary.
pub(crate) async fn write_server_mux_frames_batched<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    frames: &mut Vec<MuxFrame>,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    log: RelayWriteLog,
    payload_pool: &MuxPayloadPool,
) -> Result<Duration, HandshakeServerError>
where
    W: LegWriter,
    R: Rng + rand::RngCore + ?Sized,
{
    let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::Off);
    write_server_mux_frames_planned(
        writer,
        codec,
        frames,
        rng,
        scratch,
        log,
        payload_pool,
        &mut budget,
        (fallback_idle_timeout(), None),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_server_mux_frames_planned<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    frames: &mut Vec<MuxFrame>,
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    log: RelayWriteLog,
    payload_pool: &MuxPayloadPool,
    budget: &mut MuxRecordBudget,
    write_policy: (Duration, Option<&RelayActivity>),
) -> Result<Duration, HandshakeServerError>
where
    W: LegWriter,
    R: Rng + rand::RngCore + ?Sized,
{
    let (idle, activity) = write_policy;
    let max_plaintext_len = codec.max_plaintext_len();
    if max_plaintext_len == 0 {
        return Err(HandshakeServerError::DataRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(0).into(),
        ));
    }
    if frames.is_empty() {
        return Ok(Duration::ZERO);
    }

    let mut cursor = MuxFrameCursor::default();
    let mut waited = Duration::ZERO;
    while cursor.frame < frames.len() {
        let mut planned_budget = budget.for_write(Instant::now());
        plan_ready_mux_records(
            frames,
            &mut cursor,
            scratch,
            &mut planned_budget,
            max_plaintext_len,
        )?;
        scratch.records_buf.clear();
        if planned_budget.profile == TcpMuxRecordProfile::CloudflareDynamic {
            codec.seal_records_into_exact_padded(
                &scratch.plaintext_buf,
                &scratch.record_lens,
                &scratch.exact_pad_lens,
                rng,
                &mut scratch.records_buf,
            )?;
        } else if codec
            .should_parallelize_seal(scratch.record_lens.len(), scratch.plaintext_buf.len())
        {
            codec.seal_records_into_parallel(
                parallel::global(),
                &scratch.plaintext_buf,
                &scratch.record_lens,
                rng,
                &mut scratch.records_buf,
            )?;
        } else {
            codec.seal_records_into(
                &scratch.plaintext_buf,
                &scratch.record_lens,
                rng,
                &mut scratch.records_buf,
            )?;
        }
        log_outer_write_batch(log, &scratch.record_lens, &scratch.records_buf);
        let write_started = Instant::now();
        match timeout(idle, writer.write_records(scratch.records_buf.as_slice())).await {
            Ok(result) => result?,
            Err(_) => return Err(shed_mux_writer_on_stalled_client(log.cid)),
        }
        if let Some(activity) = activity {
            bump_relay_activity(activity);
        }
        waited = waited.saturating_add(write_started.elapsed());
        planned_budget.last_write = Some(Instant::now());
        *budget = planned_budget;
        scratch.records_buf.clear();
    }
    for frame in frames.drain(..) {
        payload_pool.put(frame.payload);
    }
    Ok(waited)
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

/// Validate a speed request against the server's per-phase and aggregate ceilings.
/// Applied to EACH transport run (TCP and QUIC each send their own request).
fn validate_speed_request(
    request: &SpeedTestRequest,
    cid: u64,
) -> Result<(), HandshakeServerError> {
    if request.warmup_bytes > MAX_SPEED_TEST_BYTES_PER_PHASE
        || request.download_bytes > MAX_SPEED_TEST_BYTES_PER_PHASE
        || request.upload_bytes > MAX_SPEED_TEST_BYTES_PER_PHASE
        || request.sample_count > MAX_SPEED_TEST_SAMPLES
    {
        tracing::warn!(
            cid,
            warmup_bytes = request.warmup_bytes,
            download_bytes = request.download_bytes,
            upload_bytes = request.upload_bytes,
            sample_count = request.sample_count,
            "rejecting speed test request that exceeds server limits"
        );
        return Err(HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "speed test request exceeds server limits",
        )));
    }
    // Aggregate ceiling: bound total generated + decrypted work per request, which
    // the individual per-phase caps do not (2x warmup + sample_count x (down+up)).
    let total_bytes = request.warmup_bytes.saturating_mul(2).saturating_add(
        (request.sample_count as u64)
            .saturating_mul(request.download_bytes.saturating_add(request.upload_bytes)),
    );
    if total_bytes > MAX_SPEED_TEST_TOTAL_BYTES {
        tracing::warn!(
            cid,
            total_bytes,
            "rejecting speed test request whose aggregate work exceeds the server limit"
        );
        return Err(HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "speed test request exceeds server aggregate limit",
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_authenticated_speed_test_mode(
    mut client_records: BufferedTlsRecordReader<OwnedReadHalf>,
    mut client_write: OwnedWriteHalf,
    mut client_open: DataRecordCodec,
    mut server_seal: DataRecordCodec,
    request: SpeedTestRequest,
    chunk_size: usize,
    retained_quic: Option<ServerProbedQuic>,
    session_keys: &crate::crypto::session::SessionKeys,
    traffic: TrafficConfig,
    cid: u64,
) -> Result<(), HandshakeServerError> {
    tracing::info!(
        cid,
        warmup_bytes = request.warmup_bytes,
        download_bytes = request.download_bytes,
        upload_bytes = request.upload_bytes,
        sample_count = request.sample_count,
        quic = retained_quic.is_some(),
        "ParallaX speed test mode started"
    );
    if chunk_size == 0 {
        drop_retained_quic(retained_quic);
        return Err(HandshakeServerError::DataRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(0).into(),
        ));
    }
    // The TCP request was already decoded; reject (releasing QUIC) before measuring.
    if let Err(err) = validate_speed_request(&request, cid) {
        drop_retained_quic(retained_quic);
        return Err(err);
    }

    let mut rng = StdRng::from_entropy();
    let mut scratch = RelaySealScratch::with_payload_capacity(chunk_size);
    let batch_len = relay_read_buffer_len(chunk_size);
    let payload = vec![0xA5; batch_len];

    // TCP run: the request just decoded opens it.
    {
        let mut tcp_reader = TcpLegReader(client_records);
        let mut tcp_writer = TcpLegWriter(client_write);
        run_speed_phases_over_legs(
            &mut tcp_reader,
            &mut tcp_writer,
            &mut client_open,
            &mut server_seal,
            &mut rng,
            &mut scratch,
            &payload,
            &request,
            cid,
        )
        .await?;
        client_records = tcp_reader.0;
        client_write = tcp_writer.0;
    }

    // QUIC run: when the probe Verified, continue on the retained single-Connect
    // bidi. The client sends a fresh request on the bidi as the first record; we
    // read it, validate, and run the same phases — a fair same-stream comparison.
    if let Some(probed) = retained_quic {
        let ServerProbedQuic {
            conn,
            h3_control,
            relay_send,
            relay_recv,
        } = probed;
        let _h3_control = h3_control;
        // The QUIC run uses an INDEPENDENT codec derived from the bidi's stream id
        // (mux-over-QUIC mechanism), NOT the shared TCP-run codec: the two
        // transports' record/ack streams are not byte-symmetric, so a shared AEAD
        // sequence would desync. Both ends derive the same codec by stream id.
        let stream_id = relay_recv.id();
        let result = match crate::transport::udp::quic::mux::server_substream_codecs(
            session_keys,
            traffic,
            stream_id,
        ) {
            Ok((mut quic_open, mut quic_seal)) => {
                run_quic_speed_run(
                    &mut quic_open,
                    &mut quic_seal,
                    &mut rng,
                    &mut scratch,
                    &payload,
                    relay_send,
                    relay_recv,
                    chunk_size,
                    cid,
                )
                .await
            }
            Err(err) => Err(HandshakeServerError::Io(io::Error::other(err.to_string()))),
        };
        result?;
        // Race-free teardown over the RELIABLE TCP control connection (held alive on
        // both ends): read the client's DONE marker, which the client sends only
        // AFTER it has received the QUIC final ack. This proves nothing is in flight,
        // so closing the QUIC connection now cannot truncate a buffered ack. The DONE
        // continues the TCP-run's AEAD sequence on the shared codecs.
        let mut tcp_reader = TcpLegReader(client_records);
        let done = read_speed_tcp_done(&mut tcp_reader, &mut client_open, cid).await;
        client_records = tcp_reader.0;
        conn.close(0u32.into(), b"speed-done");
        done?;
    }

    // Keep the TCP control halves alive until here so the connection is not torn
    // down before the QUIC run + teardown complete.
    let _client_records = client_records;
    let _client_write = client_write;

    tracing::info!(cid, "ParallaX speed test mode finished");
    Ok(())
}

/// Read the client's speed QUIC-run DONE marker off the TCP control connection,
/// bounded by an absolute deadline so neither a vanished client nor an
/// empty-record trickle can pin the server.
async fn read_speed_tcp_done<R>(
    reader: &mut R,
    client_open: &mut DataRecordCodec,
    cid: u64,
) -> Result<(), HandshakeServerError>
where
    R: LegReader,
{
    let mut record = Vec::new();
    let mut consecutive_empty: u32 = 0;
    let mut total_empty: u64 = 0;
    // Absolute phase deadline: a per-read timeout is reset by every record
    // received, so a client trickling empty records just inside the backstop
    // could hold the teardown for MAX_CONSECUTIVE_EMPTY_UPLOAD_RECORDS *
    // backstop (~34 h). Anchoring one deadline before the loop bounds the WHOLE
    // wait regardless of how many records arrive (the upload phase's throughput
    // floor plays this role there; the DONE read carries no data to rate-check,
    // so a wall-clock bound is the equivalent backstop).
    let deadline = Instant::now() + QUIC_RELAY_DONE_BACKSTOP;
    loop {
        match timeout_at(deadline, reader.read_record_into(&mut record)).await {
            Ok(res) => res.map_err(HandshakeServerError::Io)?,
            Err(_) => {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "speed QUIC-run TCP DONE read timed out",
                )))
            }
        }
        let range = client_open.open_in_place_payload_range(&mut record)?;
        if range.is_empty() {
            // Padding-only record carries no progress. Bound how many may arrive
            // back-to-back so a client streaming only empty records cannot pin the
            // teardown (the same cap the upload phase applies).
            consecutive_empty += 1;
            if consecutive_empty > MAX_CONSECUTIVE_EMPTY_UPLOAD_RECORDS {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "speed QUIC-run TCP DONE sent too many consecutive empty records",
                )));
            }
            // Cumulative cap, mirroring the upload phase: counted across the whole
            // read and never reset, so no record interleaving can extend it.
            total_empty += 1;
            if total_empty > MAX_TOTAL_EMPTY_UPLOAD_RECORDS {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "speed QUIC-run TCP DONE sent too many empty records",
                )));
            }
            continue;
        }
        if &record[range] != SPEED_QUIC_DONE_MARKER {
            tracing::warn!(cid, "speed QUIC-run TCP DONE marker mismatch");
            return Err(HandshakeServerError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "speed QUIC-run TCP DONE marker mismatch",
            )));
        }
        return Ok(());
    }
}

/// Read + validate the QUIC run's opening request off the bidi, then run the speed
/// phases over the H3 DATA-frame legs (same protocol as TCP).
#[allow(clippy::too_many_arguments)]
async fn run_quic_speed_run(
    client_open: &mut DataRecordCodec,
    server_seal: &mut DataRecordCodec,
    rng: &mut StdRng,
    scratch: &mut RelaySealScratch,
    payload: &[u8],
    relay_send: crate::transport::udp::quic::endpoint::SendStream,
    relay_recv: crate::transport::udp::quic::endpoint::RecvStream,
    chunk_size: usize,
    cid: u64,
) -> Result<(), HandshakeServerError> {
    let mut quic_reader = H3DataFrameLegReader::buffered(relay_recv);
    let mut quic_writer = H3DataFrameLegWriter(relay_send);

    // The QUIC run's opening SpeedTestRequest, bounded so a client that opens the
    // bidi but withholds the request cannot pin this task.
    let mut request_record = Vec::new();
    match tokio::time::timeout(
        PX1_CONTROL_READ_TIMEOUT,
        quic_reader.read_record_into(&mut request_record),
    )
    .await
    {
        Ok(res) => res.map_err(HandshakeServerError::Io)?,
        Err(_) => {
            return Err(HandshakeServerError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "speed QUIC-run request read timed out",
            )))
        }
    }
    let range = client_open.open_in_place_payload_range(&mut request_record)?;
    if !SpeedTestRequest::has_magic(&request_record[range.clone()]) {
        return Err(HandshakeServerError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "speed QUIC-run first record is not a SpeedTestRequest",
        )));
    }
    let request = SpeedTestRequest::decode(&request_record[range])?;
    validate_speed_request(&request, cid)?;
    let _ = chunk_size; // chunk_size is the same as the TCP run's; payload reused.

    run_speed_phases_over_legs(
        &mut quic_reader,
        &mut quic_writer,
        client_open,
        server_seal,
        rng,
        scratch,
        payload,
        &request,
        cid,
    )
    .await?;
    // FIN our send half so the final ack is DELIVERED (quinn `finish` flushes
    // buffered data, unlike `close`). The deterministic teardown handshake then
    // happens over the reliable TCP control connection (see the caller), not on the
    // QUIC streams, so it is race-free.
    quic_writer.0.finish();
    Ok(())
}

/// The transport-agnostic speed measurement: warmup + sample sets in both
/// directions over a `LegReader`/`LegWriter` pair. Shared by the TCP and QUIC runs.
#[allow(clippy::too_many_arguments)]
async fn run_speed_phases_over_legs<Reader, Writer>(
    reader: &mut Reader,
    writer: &mut Writer,
    client_open: &mut DataRecordCodec,
    server_seal: &mut DataRecordCodec,
    rng: &mut StdRng,
    scratch: &mut RelaySealScratch,
    payload: &[u8],
    request: &SpeedTestRequest,
    cid: u64,
) -> Result<(), HandshakeServerError>
where
    Reader: LegReader,
    Writer: LegWriter,
{
    let mut io = SpeedServerIo {
        client_records: reader,
        client_write: writer,
        client_open,
        server_seal,
        rng,
        scratch,
        cid,
    };

    write_speed_download_phase(
        &mut io,
        payload,
        request.warmup_bytes,
        SpeedTestAck::warmup_download_done(request.warmup_bytes),
        fallback_idle_timeout(),
    )
    .await?;
    read_speed_upload_phase(
        &mut io,
        request.warmup_bytes,
        SpeedTestAck::warmup_upload_done(request.warmup_bytes),
    )
    .await?;

    for _ in 0..request.sample_count {
        write_speed_download_phase(
            &mut io,
            payload,
            request.download_bytes,
            SpeedTestAck::download_done(request.download_bytes),
            fallback_idle_timeout(),
        )
        .await?;
    }
    for _ in 0..request.sample_count {
        read_speed_upload_phase(
            &mut io,
            request.upload_bytes,
            SpeedTestAck::upload_done(request.upload_bytes),
        )
        .await?;
    }
    Ok(())
}

struct SpeedServerIo<'a, Reader, Writer, R: ?Sized> {
    client_records: &'a mut Reader,
    client_write: &'a mut Writer,
    client_open: &'a mut DataRecordCodec,
    server_seal: &'a mut DataRecordCodec,
    rng: &'a mut R,
    scratch: &'a mut RelaySealScratch,
    cid: u64,
}

async fn write_speed_download_phase<Reader, Writer, R>(
    io: &mut SpeedServerIo<'_, Reader, Writer, R>,
    payload: &[u8],
    bytes: u64,
    ack: SpeedTestAck,
    idle: Duration,
) -> Result<(), HandshakeServerError>
where
    Reader: LegReader,
    Writer: LegWriter,
    R: Rng + rand::RngCore + ?Sized,
{
    let phase_deadline = Instant::now()
        + UPLOAD_RATE_GRACE
        + Duration::from_secs(bytes.div_ceil(MIN_UPLOAD_BYTES_PER_SEC));
    let mut remaining = bytes;
    while remaining > 0 {
        if Instant::now() >= phase_deadline {
            return Err(HandshakeServerError::Timeout);
        }
        let len = remaining.min(payload.len() as u64) as usize;
        // Stall backstop (M-8): a client that advertises a zero receive window and
        // stops draining would otherwise block this write forever, pinning the
        // slot, both fds, and the per-source/global permits. Mirrors the upload
        // phase's per-read idle timeout; reclaims the connection after `idle`.
        timeout(
            idle.min(phase_deadline.saturating_duration_since(Instant::now())),
            write_server_data_records_chunked(
                io.client_write,
                io.server_seal,
                &payload[..len],
                io.rng,
                io.scratch,
                RelayWriteLog::new(io.cid, "server->client", "server-speed-download-writer"),
            ),
        )
        .await
        .map_err(|_| HandshakeServerError::Timeout)??;
        remaining -= len as u64;
    }
    if Instant::now() >= phase_deadline {
        return Err(HandshakeServerError::Timeout);
    }
    let ack = ack.encode();
    // C6: band-shape the PX1*-done ack onto a CONNECT size band (reuses C3
    // shaping) instead of a tiny fixed control record. Keep the same idle stall
    // backstop the bulk download writes use.
    timeout(
        idle.min(phase_deadline.saturating_duration_since(Instant::now())),
        write_server_control_frame_band_shaped(io.client_write, io.server_seal, &ack, io.rng),
    )
    .await
    .map_err(|_| HandshakeServerError::Timeout)?
}

async fn read_speed_upload_phase<Reader, Writer, R>(
    io: &mut SpeedServerIo<'_, Reader, Writer, R>,
    bytes: u64,
    ack: SpeedTestAck,
) -> Result<(), HandshakeServerError>
where
    Reader: LegReader,
    Writer: LegWriter,
    R: Rng + rand::RngCore + ?Sized,
{
    let mut uploaded = 0_u64;
    let mut consecutive_empty: u32 = 0;
    let mut total_empty: u64 = 0;
    // #1: speed-test upload carries throwaway measurement bytes, but wrap the
    // buffer in `Zeroizing` anyway so every relay-reader call site is uniformly
    // scrub-on-drop (the reader's internal buffer is already `Zeroizing`).
    let mut client_record = WipeOnDrop::default();
    let idle = fallback_idle_timeout();
    let phase_start = Instant::now();
    while uploaded < bytes {
        let read = timeout(idle, io.client_records.read_record_into(&mut client_record))
            .await
            .map_err(|_| HandshakeServerError::Timeout)?;
        match read {
            Ok(()) => {}
            Err(err) if io.client_records.is_clean_close(&err) => return Ok(()),
            Err(err) => return Err(HandshakeServerError::Io(err)),
        };
        log_record_read(
            io.cid,
            "client->server",
            "server-speed-upload-reader",
            &client_record,
        );
        let plaintext = io
            .client_open
            .open_in_place_payload_range(&mut client_record)?;
        let len = plaintext.len() as u64;
        if len == 0 {
            // Padding-only record carries no progress. Bound how many may arrive
            // back-to-back so a client streaming only empty records cannot pin the
            // phase forever (the idle timeout resets on every record received).
            consecutive_empty += 1;
            if consecutive_empty > MAX_CONSECUTIVE_EMPTY_UPLOAD_RECORDS {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "speed upload sent too many consecutive empty records",
                )));
            }
            // Cumulative cap: the consecutive cap below is reset by any data
            // record, so an empty/1-byte alternation never trips it. Counting all
            // empty records across the phase bounds that interleaving too.
            total_empty += 1;
            if total_empty > MAX_TOTAL_EMPTY_UPLOAD_RECORDS {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "speed upload sent too many empty records",
                )));
            }
        } else {
            consecutive_empty = 0;
            if uploaded + len > bytes {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "speed upload sent more bytes than requested",
                )));
            }
            uploaded += len;
        }
        // Minimum-throughput floor: the empty-record caps above and the per-read
        // idle timeout can all be reset indefinitely by a slow data-record dribble,
        // so they do not bound the wall-clock slot hold. Past a startup grace,
        // require the average upload rate to stay above a floor far below any honest
        // speed test; a deliberate trickle trips this and is torn down. Evaluated
        // AFTER crediting this record's bytes (so a valid record that arrives just
        // past the grace boundary is not rejected on the stale prior total), and on
        // every record so a pure empty-record stall is caught too. Reuses the
        // existing InvalidData teardown shape (no new close behavior). This path is
        // reached only by an AUTHENTICATED peer, so it adds no externally probeable
        // signal.
        let elapsed = phase_start.elapsed();
        if elapsed > UPLOAD_RATE_GRACE {
            let active = elapsed - UPLOAD_RATE_GRACE;
            let floor = MIN_UPLOAD_BYTES_PER_SEC.saturating_mul(active.as_secs());
            if uploaded < floor {
                return Err(HandshakeServerError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "speed upload fell below the minimum throughput floor",
                )));
            }
        }
    }

    let ack = ack.encode();
    // C6: band-shape the PX1*-done ack onto a CONNECT size band (reuses C3 shaping).
    timeout(
        idle,
        write_server_control_frame_band_shaped(io.client_write, io.server_seal, &ack, io.rng),
    )
    .await
    .map_err(|_| HandshakeServerError::Timeout)?
}

fn abort_tcp_write_half(target_write: Option<OwnedWriteHalf>) {
    if let Some(write_half) = target_write {
        let _ = socket2::SockRef::from(write_half.as_ref()).set_linger(Some(Duration::ZERO));
        // Avoid OwnedWriteHalf::drop sending a clean TCP FIN before the peer
        // half drops; SO_LINGER(0) emits a TCP RST when the socket closes.
        write_half.forget();
    }
}

/// Abort an incomplete upload on error or cancellation. Only authenticated
/// EOF or a clean QUIC FIN transfers ownership to graceful shutdown.
#[derive(Debug)]
struct TargetWriteAbortGuard {
    target_write: Option<OwnedWriteHalf>,
}

impl TargetWriteAbortGuard {
    fn new(write: OwnedWriteHalf) -> Self {
        Self {
            target_write: Some(write),
        }
    }
}

impl Drop for TargetWriteAbortGuard {
    fn drop(&mut self) {
        abort_tcp_write_half(self.target_write.take());
    }
}

/// Drains the client->server direction to the target. Returns the owned
/// `client_open` codec on a clean finish so the QUIC fast-plane teardown can
/// open the peer's DONE marker on the SAME receive-direction codec (sequence
/// continues uninterrupted). TCP-path callers discard the returned codec.
async fn server_upload_loop<R>(
    client_records: &mut R,
    mut guard: TargetWriteAbortGuard,
    mut client_open: DataRecordCodec,
    activity: RelayActivity,
    cid: u64,
    idle_timeout: Duration,
) -> Result<DataRecordCodec, HandshakeServerError>
where
    R: LegReader,
{
    let target_write = &mut guard.target_write;
    // #1 (shrink the residency window): this is the production client->target TCP
    // upload relay, so its plaintext buffers are `Zeroizing` to scrub on drop at
    // every exit, matching the mux relay loop and the reader's internal buffer.
    // `client_record`/`batch_plaintext` carry decrypted client->target plaintext;
    // `batch_records`/`extra_record` stage the ciphertext records opened in place.
    // Best-effort (same caveat as the mux loop): only the final buffer's live bytes
    // are wiped; reallocated/truncated remnants are not (tracked follow-up).
    let mut client_record = WipeOnDrop::default();
    // Scratch reused across iterations for the opportunistic batch-open path
    // (mirrors the mux reader): extra-record staging, concatenated records, and
    // concatenated plaintext.
    let mut extra_record = WipeOnDrop::default();
    let mut batch_records = WipeOnDrop::default();
    let mut batch_plaintext = WipeOnDrop::default();
    let mut deferred_read_error: Option<io::Error> = None;
    let require_auth_eof = client_records.requires_authenticated_eof();

    loop {
        match deferred_read_error.take() {
            Some(err) if !require_auth_eof && client_records.is_clean_close(&err) => {
                if let Some(mut tw) = target_write.take() {
                    let _ = tw.shutdown().await;
                }
                return Ok(client_open);
            }
            Some(err) => return Err(HandshakeServerError::Io(err)),
            None => match client_records.read_record_into(&mut client_record).await {
                Ok(()) => {}
                Err(err) if !require_auth_eof && client_records.is_clean_close(&err) => {
                    if let Some(mut tw) = target_write.take() {
                        let _ = tw.shutdown().await;
                    }
                    return Ok(client_open);
                }
                Err(err) => return Err(HandshakeServerError::Io(err)),
            },
        }
        log_record_read(
            cid,
            "client->server",
            "server-data-client-reader",
            &client_record,
        );

        // Opportunistically drain any already-buffered records so a bulk burst is
        // opened across the crypto pool instead of pinning every open on this
        // task. A would-block (`None`) ends the drain with partial reader state
        // intact; a read error is deferred and surfaced on the next iteration,
        // after the records that did arrive have been relayed. The bytes written
        // to the target are identical to opening each record in order — only the
        // CPU placement of the AEAD changes.
        let mut record_count = 1_usize;
        batch_records.clear();
        let mut batch_bytes = client_record.len();
        while batch_bytes < MUX_OPEN_BATCH_BYTES {
            match client_records.try_read_record_into(&mut extra_record).await {
                None => break,
                Some(Ok(())) => {
                    log_record_read(
                        cid,
                        "client->server",
                        "server-data-client-reader",
                        &extra_record,
                    );
                    if record_count == 1 {
                        batch_records.extend_from_slice(&client_record);
                    }
                    batch_records.extend_from_slice(&extra_record);
                    batch_bytes += extra_record.len();
                    record_count += 1;
                }
                Some(Err(err)) => {
                    deferred_read_error = Some(err);
                    break;
                }
            }
        }

        // Open the batch (or single record). The batch-open fans the AEAD across
        // the crypto pool, but the *write* below is deliberately re-split into
        // <= max_plaintext_len slices so each bounded write stays the same size as
        // the pre-batch per-record write (see the write loop's NOTE).
        let mut saw_eof = false;
        let payload: &[u8] = if record_count == 1 {
            if require_auth_eof {
                match client_open
                    .open_in_place_payload_range_or_eof(&mut client_record)
                    .map_err(HandshakeServerError::DataRecord)?
                {
                    crate::protocol::data::OpenedRecord::Data(range) => &client_record[range],
                    crate::protocol::data::OpenedRecord::Eof => {
                        if let Some(err) = deferred_read_error.take() {
                            if !client_records.is_clean_close(&err) {
                                return Err(HandshakeServerError::Io(err));
                            }
                        }
                        if let Some(mut tw) = target_write.take() {
                            let _ = tw.shutdown().await;
                        }
                        return Ok(client_open);
                    }
                }
            } else {
                let range = client_open
                    .open_in_place_payload_range(&mut client_record)
                    .map_err(HandshakeServerError::DataRecord)?;
                &client_record[range]
            }
        } else {
            batch_plaintext.clear();
            let payload_bytes =
                batch_records.len() - record_count * crate::tls::record::TLS_HEADER_LEN;
            if require_auth_eof {
                saw_eof = if client_open.should_parallelize_open(record_count, payload_bytes) {
                    client_open
                        .open_concat_records_parallel_or_eof(
                            parallel::global(),
                            &batch_records,
                            &mut batch_plaintext,
                        )
                        .map_err(HandshakeServerError::DataRecord)?
                } else {
                    client_open
                        .open_concat_records_or_eof(&mut batch_records, &mut batch_plaintext)
                        .map_err(HandshakeServerError::DataRecord)?
                };
            } else if client_open.should_parallelize_open(record_count, payload_bytes) {
                client_open
                    .open_concat_records_parallel(
                        parallel::global(),
                        &batch_records,
                        &mut batch_plaintext,
                    )
                    .map_err(HandshakeServerError::DataRecord)?;
            } else {
                client_open
                    .open_concat_records(&mut batch_records, &mut batch_plaintext)
                    .map_err(HandshakeServerError::DataRecord)?;
            }
            batch_plaintext.as_slice()
        };
        // Write in <= max_plaintext_len slices, each under its OWN idle_timeout
        // and bumping `activity` per slice. Records are sealed at most
        // max_plaintext_len of plaintext each, so a slice never splits a record;
        // it may coalesce several small adjacent records into one write, but every
        // write stays bounded by the same max_plaintext_len the pre-batch
        // per-record write was bounded by — so the per-write timeout budget is
        // unchanged. Wrapping the whole batch (up to MUX_OPEN_BATCH_BYTES) in a
        // single timeout would instead force a slow-but-alive target to absorb
        // ~1 MiB within one idle_timeout instead of ~16 KiB, tearing down
        // legitimately-progressing relays at aggressive (low but valid) idle
        // floors. NOTE: this per-write timeout reliably fires
        // only when the relay is otherwise progressing (the download direction
        // keeps bumping `activity`); in the pure "client keeps sending, target
        // accepts-then-stalls, no download traffic" case the shared idle-watchdog
        // (anchored to the last activity bump, hence an equal-or-earlier deadline)
        // wins the race and tears the relay down at the idle backstop.
        // Both paths drop the armed guard and reset the unfinished upload.
        if !payload.is_empty() {
            let write_slice = client_open.max_plaintext_len().max(1);
            let tw = target_write.as_mut().expect("target write half present");
            for slice in payload.chunks(write_slice) {
                timeout(idle_timeout, tw.write_all(slice))
                    .await
                    .map_err(|_| HandshakeServerError::Timeout)??;
                bump_relay_activity(&activity);
            }
        }
        if saw_eof {
            if let Some(err) = deferred_read_error.take() {
                if !client_records.is_clean_close(&err) {
                    return Err(HandshakeServerError::Io(err));
                }
            }
            if let Some(mut tw) = target_write.take() {
                let _ = tw.shutdown().await;
            }
            return Ok(client_open);
        }
    }
}

async fn finish_server_download_leg<W: LegWriter>(
    client_write: &mut W,
    server_seal: &mut DataRecordCodec,
    rng: &mut StdRng,
) -> Result<(), HandshakeServerError> {
    if client_write.requires_authenticated_eof() {
        let mut eof_record = Vec::new();
        server_seal
            .seal_eof_into(rng, &mut eof_record)
            .map_err(HandshakeServerError::DataRecord)?;
        client_write.write_records(&eof_record).await?;
    }
    let _ = client_write.shutdown().await;
    Ok(())
}

/// Drains the server->client direction (target response) into the client leg.
/// Returns the owned `server_seal` codec on a clean finish so the QUIC
/// fast-plane teardown can seal the local DONE marker on the SAME send-direction
/// codec (sequence continues uninterrupted). TCP-path callers discard it.
///
/// No-RST teardown (item #1): this thin wrapper owns the client-facing (censor-
/// facing) write half and FINs it on ANY mid-relay error. The inner relay's
/// clean-EOF paths already `shutdown()` their write half; before this, a mid-relay
/// `?` bare-dropped `client_write`, which for the QUIC fast-plane leg
/// (`H3DataFrameLegWriter` over a quinn `SendStream`) emits a `RESET_STREAM`
/// (the QUIC analog of an RST / a visible truncation) instead of a clean stream
/// finish. FIN-ing on error (mirroring `client_mux_download_loop` and
/// `graceful_fin_then_drain`) turns that abrupt reset into a clean half-close on
/// the error path too. (On the concrete TCP leg tokio's `OwnedWriteHalf` already
/// FINs on drop, so there the explicit FIN just makes the send prompt/explicit.)
/// Bounds every client-facing write on single-stream downloads by `idle_timeout`
/// so a malicious client trickling 1-byte uploads (resetting shared `activity`)
/// while holding TCP zero-window on download cannot pin the relay indefinitely.
/// Kept outside `server_download_relay` so the static untimed-read ratchet's
/// per-read window scan remains clean and exact.
struct BoundedLegWriter<'a, W> {
    inner: &'a mut W,
    idle_timeout: Duration,
}

impl<W: LegWriter> LegWriter for BoundedLegWriter<'_, W> {
    async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
        timeout(self.idle_timeout, self.inner.write_records(bytes))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "server download client write timed out",
                )
            })?
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }

    fn requires_authenticated_eof(&self) -> bool {
        self.inner.requires_authenticated_eof()
    }
}

/// Maximum sub-record remainder (bytes) held for up to 1 ms on non-saturated
/// multi-record single-stream reads so kernel socket alignment tails
/// (`64 KiB % 16383 = 4`, `128 KiB % 16383 = 8`, `256 KiB % 16383 = 16`, etc.)
/// coalesce into full records without delaying normal keep-alive responses.
const BULK_RUNT_CARRY_MAX: usize = 512;

/// Zero-initialized read buffer that tracks the high-water written prefix and
/// zeroizes only `&mut buf[..written]` on drop. Prevents faulting untouched
/// demand-zero OS pages on short substreams while guaranteeing every byte read
/// from a target socket is wiped before the buffer is freed.
struct ZeroizePrefixBuf {
    buf: Vec<u8>,
    written: usize,
}

impl ZeroizePrefixBuf {
    fn new(len: usize) -> Self {
        Self {
            buf: vec![0_u8; len],
            written: 0,
        }
    }

    #[cfg(test)]
    fn from_vec(buf: Vec<u8>) -> Self {
        let written = buf.len();
        Self { buf, written }
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    fn note_written(&mut self, end: usize) {
        self.written = self.written.max(end.min(self.buf.len()));
    }
}

impl std::ops::Deref for ZeroizePrefixBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl std::ops::DerefMut for ZeroizePrefixBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Drop for ZeroizePrefixBuf {
    fn drop(&mut self) {
        wipe(&mut self.buf[..self.written]);
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn server_download_loop<W>(
    target_read: OwnedReadHalf,
    mut client_write: W,
    server_seal: DataRecordCodec,
    target_buf: Vec<u8>,
    timing: TimingProfile,
    cover: CoverTrafficProfile,
    activity: RelayActivity,
    cid: u64,
) -> Result<DataRecordCodec, HandshakeServerError>
where
    W: LegWriter,
{
    server_download_loop_with_idle_timeout(
        target_read,
        &mut client_write,
        server_seal,
        ZeroizePrefixBuf::from_vec(target_buf),
        timing,
        cover,
        activity,
        cid,
        fallback_idle_timeout(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn server_download_loop_with_idle_timeout<W>(
    target_read: OwnedReadHalf,
    client_write: &mut W,
    server_seal: DataRecordCodec,
    target_buf: ZeroizePrefixBuf,
    timing: TimingProfile,
    cover: CoverTrafficProfile,
    activity: RelayActivity,
    cid: u64,
    idle_timeout: Duration,
) -> Result<DataRecordCodec, HandshakeServerError>
where
    W: LegWriter,
{
    let result = {
        let mut bounded_write = BoundedLegWriter {
            inner: client_write,
            idle_timeout,
        };
        server_download_relay(
            target_read,
            &mut bounded_write,
            server_seal,
            target_buf,
            timing,
            cover,
            activity,
            cid,
        )
        .await
    };
    if result.is_err() {
        // FIN the censor-facing write half before propagating so teardown is a
        // clean half-close, not an abrupt reset (see the fn doc). Best-effort:
        // the relay is already failing, so a shutdown error is not actionable.
        let _ = client_write.shutdown().await;
    }
    result
}

/// The actual server->client relay body. Borrows the client-facing write half so
/// [`server_download_loop_with_idle_timeout`] retains ownership to FIN it on
/// error; every clean-EOF path here still `shutdown()`s it directly.
#[allow(clippy::too_many_arguments)]
async fn server_download_relay<W>(
    target_read: OwnedReadHalf,
    client_write: &mut W,
    mut server_seal: DataRecordCodec,
    mut target_buf: ZeroizePrefixBuf,
    timing: TimingProfile,
    cover: CoverTrafficProfile,
    activity: RelayActivity,
    cid: u64,
) -> Result<DataRecordCodec, HandshakeServerError>
where
    W: LegWriter,
{
    let mut target_read = TargetReader::new(target_read);
    let mut seal_scratch = RelaySealScratch::with_payload_capacity(target_buf.len());
    let mut rng = StdRng::from_entropy();
    // Default hot path: no cover traffic and no timing jitter. Read-ahead pipeline
    // the next source read against the in-flight client write so a high-BDP link
    // keeps draining the origin socket while `write_records` is throttled by
    // TCP_NOTSENT_LOWAT/cwnd.
    //
    // Align the read capacity down to an exact multiple of `max_chunk_len`
    // (e.g. `16 * 16383 = 262,128` rather than `262,144`) so saturated reads
    // emit exact `16401B` full records with zero periodic `34B` runt remainder.
    // On non-saturated multi-record bulk reads with a tiny kernel-alignment tail
    // (e.g. 64 KiB = 4*16383 + 4 or 128 KiB = 8*16383 + 8, `rem <= 512`), flush
    // the aligned full-record prefix first and check non-blocking
    // `drain_ready_tcp_read` before holding the tiny tail for at most 1ms.
    if !cover.is_enabled() && !timing.is_enabled() {
        let max_chunk_len = server_seal.max_plaintext_len().max(1);
        let cap = if target_buf.len() > max_chunk_len {
            (target_buf.len() / max_chunk_len) * max_chunk_len
        } else {
            target_buf.len()
        };
        let mut spare_buf: Option<ZeroizePrefixBuf> = None;
        let mut spare_scratch: Option<RelaySealScratch> = None;

        // Prime: read the first burst.
        let mut n = target_read
            .read(&mut target_buf.as_mut_slice()[..cap])
            .await?;
        target_buf.note_written(n);
        if n == 0 {
            finish_server_download_leg(client_write, &mut server_seal, &mut rng).await?;
            return Ok(server_seal);
        }
        bump_relay_activity(&activity);
        (n, _) = target_read.top_up(&mut target_buf, cap, n);

        loop {
            if n == cap {
                seal_server_data_records_chunked(
                    &mut server_seal,
                    &target_buf.as_slice()[..n],
                    &mut rng,
                    &mut seal_scratch,
                    RelayWriteLog::new(cid, "server->client", "server-download-writer"),
                )?;
                #[cfg(test)]
                DOWNLOAD_READ_AHEAD_ENGAGED.fetch_add(1, Ordering::Relaxed);
                let spare = spare_buf.get_or_insert_with(|| ZeroizePrefixBuf::new(cap));
                let next_n = match write_batch_with_read_ahead(
                    &mut *client_write,
                    seal_scratch.records_buf.as_slice(),
                    target_read.read(&mut spare.as_mut_slice()[..cap]),
                )
                .await
                {
                    Ok(n) => {
                        spare.note_written(n);
                        n
                    }
                    Err(err) => {
                        spare.note_written(cap);
                        return Err(err.into());
                    }
                };
                if next_n == 0 {
                    finish_server_download_leg(client_write, &mut server_seal, &mut rng).await?;
                    return Ok(server_seal);
                }
                bump_relay_activity(&activity);
                let (next_n, _) = target_read.top_up(spare, cap, next_n);

                let scratch_slot = spare_scratch
                    .get_or_insert_with(|| RelaySealScratch::with_payload_capacity(cap));
                std::mem::swap(&mut target_buf, spare_buf.as_mut().unwrap());
                std::mem::swap(&mut seal_scratch, scratch_slot);
                n = next_n;
            } else {
                // Non-saturated burst: if multiple full records arrived with a
                // tiny kernel-alignment tail (rem <= BULK_RUNT_CARRY_MAX, e.g.
                // 65536 = 4*16383 + 4 or 131072 = 8*16383 + 8), seal/write the
                // aligned full records first, try non-blocking
                // `drain_ready_tcp_read` (0us), and if still pending hold the
                // tiny tail for at most 1ms so bulk socket chunks never emit
                // clockwork 22B/26B/34B runts while larger non-aligned
                // keep-alive/RPC responses flush with 0ms tail delay.
                let full_len = (n / max_chunk_len) * max_chunk_len;
                let rem = n - full_len;
                let mut pending = 0usize;
                if full_len > 0 && rem > 0 && rem <= BULK_RUNT_CARRY_MAX {
                    seal_server_data_records_chunked(
                        &mut server_seal,
                        &target_buf.as_slice()[..full_len],
                        &mut rng,
                        &mut seal_scratch,
                        RelayWriteLog::new(cid, "server->client", "server-download-writer"),
                    )?;
                    client_write
                        .write_records(seal_scratch.records_buf.as_slice())
                        .await?;
                    target_buf.as_mut_slice().copy_within(full_len..n, 0);
                    let (carried, _) = target_read.top_up(&mut target_buf, cap, rem);
                    if carried > rem {
                        bump_relay_activity(&activity);
                        n = carried;
                        continue;
                    }
                    pending = rem;
                } else {
                    seal_server_data_records_chunked(
                        &mut server_seal,
                        &target_buf.as_slice()[..n],
                        &mut rng,
                        &mut seal_scratch,
                        RelayWriteLog::new(cid, "server->client", "server-download-writer"),
                    )?;
                    client_write
                        .write_records(seal_scratch.records_buf.as_slice())
                        .await?;
                }
                let next_read = tokio::select! {
                    biased;
                    read = target_read.read(&mut target_buf.as_mut_slice()[pending..cap]) => Some(read),
                    _ = sleep(Duration::from_millis(1)), if pending > 0 => None,
                };
                let next_n = match next_read {
                    Some(Ok(read_n)) if read_n > 0 => {
                        target_buf.note_written(pending + read_n);
                        read_n
                    }
                    Some(ended) => {
                        if pending > 0 {
                            seal_server_data_records_chunked(
                                &mut server_seal,
                                &target_buf.as_slice()[..pending],
                                &mut rng,
                                &mut seal_scratch,
                                RelayWriteLog::new(cid, "server->client", "server-download-writer"),
                            )?;
                            client_write
                                .write_records(seal_scratch.records_buf.as_slice())
                                .await?;
                        }
                        ended?;
                        finish_server_download_leg(client_write, &mut server_seal, &mut rng)
                            .await?;
                        return Ok(server_seal);
                    }
                    None => {
                        // 1ms carry window elapsed without more bytes: flush the
                        // pending tail immediately so keep-alive responses never stall.
                        n = pending;
                        continue;
                    }
                };
                bump_relay_activity(&activity);
                (n, _) = target_read.top_up(&mut target_buf, cap, pending + next_n);
            }
        }
    }

    if !cover.is_enabled() {
        loop {
            let n = target_read.read(target_buf.as_mut_slice()).await?;
            target_buf.note_written(n);
            if n == 0 {
                finish_server_download_leg(client_write, &mut server_seal, &mut rng).await?;
                return Ok(server_seal);
            }
            bump_relay_activity(&activity);
            let limit = target_buf.len();
            let (n, _) = target_read.top_up(&mut target_buf, limit, n);

            let delay = timing.sample_delay(&mut rng);
            if !delay.is_zero() {
                sleep(delay).await;
            }

            write_server_data_records_chunked(
                &mut *client_write,
                &mut server_seal,
                &target_buf.as_slice()[..n],
                &mut rng,
                &mut seal_scratch,
                RelayWriteLog::new(cid, "server->client", "server-download-writer"),
            )
            .await?;
        }
    }

    let mut cover_sleep = Box::pin(sleep(cover.sample_interval(&mut rng)));

    loop {
        tokio::select! {
            _ = &mut cover_sleep, if cover.is_enabled() => {
                write_server_data_records_chunked(
                    &mut *client_write,
                    &mut server_seal,
                    &[],
                    &mut rng,
                    &mut seal_scratch,
                    RelayWriteLog::new(cid, "server->client", "server-cover-writer"),
                )
                .await?;
                cover_sleep.as_mut().reset(
                    Instant::now() + cover.sample_interval(&mut rng),
                );
            }
            read = target_read.read(target_buf.as_mut_slice()) => {
                let n = read?;
                target_buf.note_written(n);
                if n == 0 {
                    finish_server_download_leg(client_write, &mut server_seal, &mut rng).await?;
                    return Ok(server_seal);
                }
                bump_relay_activity(&activity);
                let limit = target_buf.len();
                let (n, _) = target_read.top_up(&mut target_buf, limit, n);

                let delay = timing.sample_delay(&mut rng);
                if !delay.is_zero() {
                    sleep(delay).await;
                }

                write_server_data_records_chunked(
                    &mut *client_write,
                    &mut server_seal,
                    &target_buf.as_slice()[..n],
                    &mut rng,
                    &mut seal_scratch,
                    RelayWriteLog::new(cid, "server->client", "server-download-writer"),
                )
                .await?;
            }
        }
    }
}

/// Seal a fixed-length server->client in-band control frame (C4 PX1O offer /
/// PX1N decline; C6 the PX1W/PX1V/PX1D/PX1U speed acks) onto a randomly chosen
/// CONNECT size band, instead of its tiny fixed wire size. Reuses the CONNECT
/// (C3) shaping primitives: `control_frame_shaping_pad` picks the band, and
/// `seal_into_exact_padded` writes EXACTLY that pad while bypassing the codec's
/// profile sampling so the record lands on its band even under a non-default
/// padding profile. The pad rides the self-describing 2-byte trailer, so the
/// client decodes the exact `payload` unchanged.
fn seal_control_frame_band_shaped<R>(
    codec: &mut DataRecordCodec,
    payload: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, HandshakeServerError>
where
    R: rand::Rng + rand::RngCore + ?Sized,
{
    let max_extra_pad = codec.max_plaintext_len().saturating_sub(payload.len());
    let shaping_pad =
        crate::protocol::command::control_frame_shaping_pad(payload.len(), max_extra_pad, rng);
    let mut out = Vec::new();
    codec.seal_into_exact_padded(payload, shaping_pad, rng, &mut out)?;
    Ok(out)
}

/// Band-shape a single server->client control frame (the C6 PX1W/PX1V/PX1D/PX1U
/// speed acks) and write it out as one record. Used in place of
/// [`write_server_data_records_chunked`] for the speed-test acks specifically, so
/// the tiny fixed-length ack lands on a CONNECT size band instead of a constant
/// tiny record; the bulk speed payload keeps using the chunked writer unchanged.
async fn write_server_control_frame_band_shaped<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    payload: &[u8],
    rng: &mut R,
) -> Result<(), HandshakeServerError>
where
    W: LegWriter,
    R: rand::Rng + rand::RngCore + ?Sized,
{
    let record = seal_control_frame_band_shaped(codec, payload, rng)?;
    writer.write_records(record.as_slice()).await?;
    Ok(())
}

async fn write_server_data_records_chunked<W, R>(
    writer: &mut W,
    codec: &mut DataRecordCodec,
    payload: &[u8],
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    log: RelayWriteLog,
) -> Result<(), HandshakeServerError>
where
    W: LegWriter,
    R: rand::Rng + rand::RngCore + ?Sized,
{
    seal_server_data_records_chunked(codec, payload, rng, scratch, log)?;
    writer.write_records(scratch.records_buf.as_slice()).await?;
    Ok(())
}

/// Seal `payload` into `scratch.records_buf` (clearing it first) using the same
/// chunking, parallel-AEAD, and debug-logging policy as
/// [`write_server_data_records_chunked`], but WITHOUT writing. Splitting the seal
/// from the write lets the bulk download loop overlap the next source read with
/// the in-flight client write (read-ahead pipelining): the codec stays strictly
/// sequential (this runs to completion before any concurrent read), so record
/// boundaries, sequence order, padding distribution, and the on-wire byte stream
/// are unchanged.
fn seal_server_data_records_chunked<R>(
    codec: &mut DataRecordCodec,
    payload: &[u8],
    rng: &mut R,
    scratch: &mut RelaySealScratch,
    log: RelayWriteLog,
) -> Result<(), HandshakeServerError>
where
    R: rand::Rng + rand::RngCore + ?Sized,
{
    let max_chunk_len = codec.max_plaintext_len();
    if max_chunk_len == 0 {
        return Err(HandshakeServerError::DataRecord(
            crate::tls::record::TlsRecordError::PayloadTooLarge(payload.len()).into(),
        ));
    }
    scratch.records_buf.clear();
    let debug_records = tracing::enabled!(tracing::Level::DEBUG);
    if debug_records {
        codec.seal_chunks_into_reusing(
            payload,
            rng,
            &mut scratch.records_buf,
            &mut scratch.records,
        )?;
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
        if codec.should_parallelize_seal(record_count, payload.len()) {
            codec.seal_chunks_into_parallel(
                parallel::global(),
                payload,
                rng,
                &mut scratch.records_buf,
            )?;
        } else {
            codec.seal_chunks_into_untracked(payload, rng, &mut scratch.records_buf)?;
        }
    }
    Ok(())
}

pub(crate) struct RelaySealScratch {
    records_buf: Vec<u8>,
    records: Vec<SealedRecord>,
    /// Frame-aligned record plaintext accumulated before sealing, so the seal
    /// can be fanned out across the crypto pool without changing record
    /// boundaries.
    plaintext_buf: Vec<u8>,
    record_lens: Vec<usize>,
    /// Allocates only when the explicit CF experiment records its pad plan.
    exact_pad_lens: Vec<usize>,
}

impl RelaySealScratch {
    pub(crate) fn with_payload_capacity(capacity: usize) -> Self {
        Self {
            records_buf: Vec::with_capacity(capacity + crate::tls::record::TLS_HEADER_LEN),
            records: Vec::new(),
            plaintext_buf: Vec::with_capacity(capacity),
            record_lens: Vec::new(),
            exact_pad_lens: Vec::new(),
        }
    }
}

impl Drop for RelaySealScratch {
    /// Wipe the relay plaintext on teardown (#1, shrink the residency window).
    /// `plaintext_buf` accumulates frame-aligned relay plaintext before sealing
    /// and `records_buf` holds the staged (plaintext-then-sealed) record bytes; a
    /// bare `Vec` drop only frees, it does not scrub, leaving relay plaintext in a
    /// freed page until the allocator reuses it. Zeroizing at scratch teardown (one
    /// call per relay, NOT per record) keeps the hot seal path untouched while
    /// denying a post-relay scrape the final buffers' plaintext. Best-effort: wipes
    /// the live `[0..len)` only — buffers reallocated as the session grew were freed
    /// un-scrubbed, so this is residency reduction, not a guarantee every byte is
    /// gone. `records`/`record_lens` are offset/length bookkeeping, not secret.
    fn drop(&mut self) {
        wipe_vec(&mut self.plaintext_buf);
        wipe_vec(&mut self.records_buf);
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RelayWriteLog {
    cid: u64,
    direction: &'static str,
    task_name: &'static str,
}

impl RelayWriteLog {
    pub(crate) fn new(cid: u64, direction: &'static str, task_name: &'static str) -> Self {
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
    if !tracing::enabled!(tracing::Level::TRACE) {
        return;
    }
    if let Ok(header) = crate::tls::record::parse_header(record) {
        tracing::trace!(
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

// Camouflage and handshake close convention. Relay readers use the stricter
// record-boundary and reset checks in `LegReader::is_clean_close`.
fn is_clean_close(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

/// True when a WRITE failed because the receiving peer has closed its end
/// (BrokenPipe / ConnectionReset). Deliberately separate from `is_clean_close`
/// (a read-side predicate): a normal peer close observed on a forward write
/// should end the phase gracefully, not be reported as a hard I/O error.
fn is_write_peer_close(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    )
}

/// True iff the QUIC connection was closed by the peer with the agreed
/// [`RELAY_IDLE_CLOSE_CODE`], i.e. the peer's idle watchdog fired first. Lets this
/// side treat that as a benign mutual idle teardown (Ok) instead of a relay error.
fn is_peer_idle_close(conn: &crate::transport::udp::quic::endpoint::Connection) -> bool {
    crate::protocol::data::is_relay_idle_close_reason(conn.close_reason().as_ref())
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        net::SocketAddr,
        pin::Pin,
        task::{Context, Poll},
    };

    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rand::{rngs::StdRng, SeedableRng};
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::*;

    #[test]
    fn lean_policy_correspondence_server() {
        use crate::handshake::client::lean_policy_witness::{
            assert_record_cipher, fixture_codec, rows, suite_code, REKEY_PQ, REKEY_SANDWICH,
            REKEY_X25519,
        };

        // Lean computes both feature outcomes. The production selector uses
        // this process's native feature detection rather than a test override.
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        let prefer_aes = std::arch::is_x86_feature_detected!("aes");
        #[cfg(target_arch = "aarch64")]
        let prefer_aes = std::arch::is_aarch64_feature_detected!("aes");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
        let prefer_aes = false;

        rows(|mode, pin, [no_aes, with_aes, _, _]| {
            let expected = if prefer_aes { with_aes } else { no_aes };
            let selected = match server_data_cipher_suite(mode, pin) {
                Ok(suite) => Some(suite),
                Err(ConfigError::AbsoluteDataAead) => None,
                Err(other) => panic!("unexpected cipher selection error: {other}"),
            };
            assert_eq!(
                &[suite_code(selected)],
                expected.as_bytes(),
                "server profile {mode:?}, pin {pin:?}, AES support {prefer_aes} differs from Lean"
            );
            if let Some(suite) = selected {
                let bootstrap = CipherSuite::ChaCha20Poly1305;
                let keys = derive_server_keys_from_shared(&[0x11; 32], &[0x22; 32], &[0x33; 32])
                    .expect("derive fixture keys");
                let mut client_open = fixture_codec(
                    bootstrap,
                    keys.client_key,
                    keys.client_nonce,
                    CLIENT_TO_SERVER_AAD,
                );
                let mut server_seal = fixture_codec(
                    bootstrap,
                    keys.server_key,
                    keys.server_nonce,
                    SERVER_TO_CLIENT_AAD,
                );
                let next_keys = apply_server_pq_rekey(
                    suite,
                    &mut client_open,
                    &mut server_seal,
                    &keys,
                    &REKEY_X25519,
                    &REKEY_PQ,
                    &REKEY_SANDWICH,
                )
                .unwrap();
                assert_eq!(next_keys.epoch, 1);
                assert!(
                    next_keys.x25519_shared_secret == [0; 32],
                    "epoch-1 session retained the raw DH output"
                );
                assert_record_cipher(
                    &mut client_open,
                    suite,
                    next_keys.client_key,
                    next_keys.client_nonce,
                    CLIENT_TO_SERVER_AAD,
                );
                assert_record_cipher(
                    &mut server_seal,
                    suite,
                    next_keys.server_key,
                    next_keys.server_nonce,
                    SERVER_TO_CLIENT_AAD,
                );
            }
        });
    }

    #[test]
    fn high_mode_uses_chacha20_poly1305() {
        assert_eq!(
            server_data_cipher_suite(PqMode::High, DataAeadPolicy::Auto).unwrap(),
            CipherSuite::ChaCha20Poly1305
        );
        assert!(matches!(
            server_data_cipher_suite(PqMode::High, DataAeadPolicy::Aes256Gcm),
            Err(ConfigError::AbsoluteDataAead)
        ));
    }

    #[test]
    fn configured_tcp_data_aead_overrides_automatic_selection() {
        for mode in [PqMode::Legacy, PqMode::Frodo] {
            assert_eq!(
                server_data_cipher_suite(mode, DataAeadPolicy::Aes256Gcm).unwrap(),
                CipherSuite::Aes256Gcm,
            );
            assert_eq!(
                server_data_cipher_suite(mode, DataAeadPolicy::ChaCha20Poly1305).unwrap(),
                CipherSuite::ChaCha20Poly1305,
            );
        }
    }

    #[tokio::test]
    async fn fragmented_server_hello_preserves_forwarded_wire_bytes() {
        let record = crate::tls::server_hello::tests::server_hello_fixture();
        let wire =
            crate::tls::server_hello::tests::fragment_handshake_record(&record, &[1, 3, 40, 55]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (reader, writer) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut reader = reader.unwrap();
        let mut writer = writer.unwrap().0;
        writer.write_all(&wire).await.unwrap();
        drop(writer);
        let forwarded = read_forwarded_server_hello_for_test(&mut reader)
            .await
            .unwrap();
        assert_eq!(forwarded.raw_record, wire);
        assert_eq!(forwarded.parsed.random, [0x44; 32]);
        assert!(forwarded.parsed.tls13_selected);
    }

    #[tokio::test]
    async fn origin_flight_goes_out_in_the_segments_it_arrives_in() {
        let hello = server_hello_fixture();
        let ccs = change_cipher_spec();
        let encrypted = opaque_records(670);
        let session_id = parse_server_hello(&hello).unwrap().session_id_range;
        let retry = hrr_fixture_echoing_session_id(&hello[session_id]);
        // The origin's segments, and the hellos in them with the bytes behind each.
        for (segments, hellos) in [
            (
                vec![[&hello[..], &encrypted].concat()],
                vec![(&hello, &encrypted[..])],
            ),
            (
                vec![
                    hello[..50].to_vec(),
                    [&hello[50..], &encrypted[..9]].concat(),
                ],
                vec![(&hello, &encrypted[..9])],
            ),
            (
                vec![
                    [&retry[..], &ccs].concat(),
                    [&hello[..], &encrypted].concat(),
                ],
                vec![(&retry, &ccs[..]), (&hello, &encrypted[..])],
            ),
        ] {
            let (mut origin, mut fallback) = tokio::io::duplex(4096);
            let mut client = CountingWriter::default();
            let reading = async {
                let mut flight = OriginFlight::default();
                for (hello, behind) in hellos {
                    let forwarded =
                        read_forwarded_server_hello(&mut flight, &mut fallback, &mut client);
                    match forwarded.await.unwrap() {
                        ForwardedServerHelloOutcome::Hello(forwarded) => {
                            assert_eq!(&forwarded.raw_record, hello);
                        }
                        ForwardedServerHelloOutcome::OriginAlertForwarded => panic!("no alert"),
                    }
                    assert_eq!(flight.rest, behind);
                }
            };
            let sending = async {
                for segment in &segments {
                    origin.write_all(segment).await.unwrap();
                    tokio::task::yield_now().await;
                }
            };
            // The reader goes first, so it takes each segment before the next arrives.
            tokio::join!(biased; reading, sending);
            assert_eq!(client.writes, segments.len());
            assert_eq!(client.bytes, segments.concat());
        }
    }

    #[tokio::test]
    async fn origin_reset_before_its_server_hello_reaches_an_authenticated_client() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_keys = X25519KeyPair::generate();
        let replay_dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            origin_listener.local_addr().unwrap(),
            &server_keys,
            &identity::keypair(),
            replay_dir.path().join("parallax-replay.cache"),
        );
        let hello = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let expected = hello.clone();
        let origin = async {
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            assert_eq!(read_record(&mut origin).await.unwrap(), expected);
            socket2::SockRef::from(&origin)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, client) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut peer = peer.unwrap();
        let accepted = accept_authenticated(
            client.unwrap().0,
            &config,
            PSK,
            server_keys.public,
            zeroize::Zeroizing::new([0x42; 32]),
            hello,
            AuthenticatedHello {
                sni: "example.com".into(),
                x25519_key_share: [0x22; 32],
                timestamp: 1_700_000_001,
                nonce: [7; 8],
                transcript_fingerprint: [8; 32],
            },
        );
        let mut byte = [0; 1];
        let ((), accepted, end) = tokio::join!(
            origin,
            accepted,
            timeout(Duration::from_secs(5), peer.read(&mut byte))
        );
        assert!(accepted.is_err());
        assert_eq!(
            end.expect("the reset must reach the client")
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fragmented_server_hello_uses_one_whole_handshake_deadline() {
        let record = crate::tls::server_hello::tests::server_hello_fixture();
        let wire = crate::tls::server_hello::tests::fragment_handshake_record(&record, &[2, 3]);
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        writer.write_all(&wire[..TLS_HEADER_LEN + 2]).await.unwrap();
        let started = Instant::now();
        let reading = tokio::spawn(async move {
            let mut flight = OriginFlight::default();
            read_forwarded_server_hello(&mut flight, &mut reader, &mut tokio::io::sink()).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(HANDSHAKE_TIMEOUT - Duration::from_secs(1)).await;
        assert!(!reading.is_finished());
        writer
            .write_all(&wire[TLS_HEADER_LEN + 2..2 * TLS_HEADER_LEN + 3])
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            reading.await.unwrap(),
            Err(HandshakeServerError::Timeout)
        ));
        assert_eq!(Instant::now() - started, HANDSHAKE_TIMEOUT);
    }

    #[tokio::test]
    async fn tls13_forwarder_rejects_coalesced_handshake_tail() {
        let mut record = crate::tls::server_hello::tests::server_hello_fixture();
        record.extend_from_slice(&[11, 0, 0, 0]);
        let payload_len = (record.len() - TLS_HEADER_LEN) as u16;
        record[3..5].copy_from_slice(&payload_len.to_be_bytes());
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        writer.write_all(&record).await.unwrap();
        let mut flight = OriginFlight::default();
        let result =
            read_forwarded_server_hello(&mut flight, &mut reader, &mut tokio::io::sink()).await;
        assert!(matches!(
            result,
            Err(HandshakeServerError::ServerHello(
                ServerHelloError::InvalidLength
            ))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn prefix_ccs_forwarding_write_uses_the_whole_handshake_deadline() {
        let mut wire = crate::tls::record::change_cipher_spec();
        wire.extend_from_slice(&server_hello_fixture());
        let (mut origin, mut fallback) = tokio::io::duplex(1024);
        origin.write_all(&wire).await.unwrap();
        // One byte of capacity forces forwarding the flight to block.
        let (mut client_write, mut client_read) = tokio::io::duplex(1);
        let started = Instant::now();
        let reading = tokio::spawn(async move {
            let mut flight = OriginFlight::default();
            read_forwarded_server_hello(&mut flight, &mut fallback, &mut client_write).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(HANDSHAKE_TIMEOUT).await;
        assert!(matches!(
            reading.await.unwrap(),
            Err(HandshakeServerError::Timeout)
        ));
        assert_eq!(Instant::now() - started, HANDSHAKE_TIMEOUT);
        let mut first_byte = [0];
        client_read.read_exact(&mut first_byte).await.unwrap();
        assert_eq!(first_byte, [0x14]);
    }

    #[derive(Default)]
    struct MuxRecordTestWriter {
        writes: Vec<Vec<u8>>,
        fail_after: Option<usize>,
        delay: Duration,
    }

    impl LegWriter for MuxRecordTestWriter {
        async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
            if self.fail_after == Some(self.writes.len()) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if !self.delay.is_zero() {
                sleep(self.delay).await;
            }
            self.writes.push(bytes.to_vec());
            Ok(())
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn mux_record_test_codec(padding: (u16, u16)) -> DataRecordCodec {
        DataRecordCodec::new(
            AeadCodec::new([0x31; 32], [0x42; 12]),
            PaddingProfile::new(padding.0, padding.1).unwrap(),
            SERVER_TO_CLIENT_AAD,
        )
    }

    fn mux_data(stream_id: u32, payload: &[u8]) -> MuxFrame {
        MuxFrame {
            stream_id,
            kind: MuxFrameKind::Data,
            payload: payload.to_vec(),
        }
    }

    fn decode_mux_record_writes(
        writes: &[Vec<u8>],
        opener: &mut DataRecordCodec,
    ) -> (Vec<MuxFrame>, Vec<usize>) {
        let mut frames = Vec::new();
        let mut lengths = Vec::new();
        for bytes in writes {
            let mut offset = 0;
            let mut records = 0;
            while offset < bytes.len() {
                let header = parse_header(&bytes[offset..]).unwrap();
                let plaintext = opener
                    .open(&bytes[offset..offset + header.total_len])
                    .unwrap();
                frames.extend(MuxFrame::decode_all(&plaintext).unwrap());
                lengths.push(header.payload_len);
                offset += header.total_len;
                records += 1;
            }
            assert!(records <= SERVER_MUX_FRAME_BATCH_LIMIT);
            assert!(
                bytes.len()
                    <= SERVER_MUX_FRAME_BATCH_LIMIT
                        * (crate::protocol::data::OUTER_TLS_RECORD_LIMIT + TLS_HEADER_LEN)
            );
        }
        (frames, lengths)
    }

    async fn write_mux_record_test_batch(
        frames: &mut Vec<MuxFrame>,
        writer: &mut MuxRecordTestWriter,
        codec: &mut DataRecordCodec,
        budget: &mut MuxRecordBudget,
    ) -> Result<(), HandshakeServerError> {
        let max_plaintext = codec.max_plaintext_len();
        write_server_mux_frames_planned(
            writer,
            codec,
            frames,
            &mut StdRng::seed_from_u64(13),
            &mut RelaySealScratch::with_payload_capacity(max_plaintext),
            RelayWriteLog::new(1, "server->client", "test-mux-records"),
            &MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(max_plaintext)),
            budget,
            (FALLBACK_IDLE_TIMEOUT_FLOOR, None),
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn mux_record_exact_padding_shapes_positive_data_but_not_controls_and_returns_payloads() {
        for (sent, target) in [(0, 1386), (41, 4246), (81, 16401)] {
            let pool = MuxPayloadPool::new(16, 2);
            let payload = pool.take_filled(b"x");
            let original_pointer = payload.as_ptr();
            let mut input = vec![MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Data,
                payload,
            }];
            let mut scratch = RelaySealScratch::with_payload_capacity(max_plaintext_len(0));
            let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic);
            budget.records_sent = sent;
            let mut writer = MuxRecordTestWriter::default();
            let mut codec = mux_record_test_codec((0, 0));
            write_server_mux_frames_planned(
                &mut writer,
                &mut codec,
                &mut input,
                &mut StdRng::seed_from_u64(141),
                &mut scratch,
                RelayWriteLog::new(1, "server->client", "test-exact-padding"),
                &pool,
                &mut budget,
                (FALLBACK_IDLE_TIMEOUT_FLOOR, None),
            )
            .await
            .unwrap();
            assert!(input.is_empty());
            let recycled = pool.take();
            assert_eq!(recycled.as_ptr(), original_pointer);
            assert!(recycled.is_empty());
            let mut opener = mux_record_test_codec((0, 0));
            let (decoded, lengths) = decode_mux_record_writes(&writer.writes, &mut opener);
            assert_eq!(decoded, vec![mux_data(1, b"x")]);
            assert_eq!(lengths, vec![target]);
            // This is the real short-message cost of the opt-in experiment,
            // not an assertion that padding is free or improves camouflage.
            assert!(target > MuxFrame::encoded_len(1).unwrap() + 18);
            writer.writes.clear();
            let controls = vec![
                mux_data(3, b""),
                MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Fin,
                    payload: Vec::new(),
                },
                MuxFrame {
                    stream_id: 3,
                    kind: MuxFrameKind::Reset,
                    payload: Vec::new(),
                },
            ];
            write_server_mux_frames_planned(
                &mut writer,
                &mut codec,
                &mut controls.clone(),
                &mut StdRng::seed_from_u64(142),
                &mut scratch,
                RelayWriteLog::new(1, "server->client", "test-control-padding"),
                &pool,
                &mut budget,
                (FALLBACK_IDLE_TIMEOUT_FLOOR, None),
            )
            .await
            .unwrap();
            let (decoded, lengths) = decode_mux_record_writes(&writer.writes, &mut opener);
            assert_eq!(decoded, controls);
            assert_eq!(lengths, vec![3 * MuxFrame::encoded_len(0).unwrap() + 18]);
            assert_eq!(scratch.exact_pad_lens, vec![0]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn mux_record_writer_keeps_progressing_windows_alive_and_refreshes_each_activity() {
        #[derive(Default)]
        struct Progress {
            // Activity seen on entry, then the completed window's time/clock.
            windows: Vec<(u64, Instant, u64, Vec<u8>)>,
            shutdown: bool,
        }
        struct SlowWriter {
            progress: Arc<Mutex<Progress>>,
            activity: RelayActivity,
        }
        impl LegWriter for SlowWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                let activity_before = self.activity.load(Ordering::Relaxed);
                sleep(Duration::from_millis(60)).await;
                self.progress.lock().unwrap().windows.push((
                    activity_before,
                    Instant::now(),
                    relay_now_millis(),
                    bytes.to_vec(),
                ));
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                self.progress.lock().unwrap().shutdown = true;
                Ok(())
            }
        }
        let activity = Arc::new(AtomicU64::new(u64::MAX));
        let progress = Arc::new(Mutex::new(Progress::default()));
        let (downlink, scheduler) = server_mux_downlink(4);
        let stream = downlink.register(1).await.unwrap();
        let payload = vec![0x53; 200_000];
        stream
            .send(MuxFrameKind::Data, payload.clone())
            .await
            .unwrap();
        stream.send(MuxFrameKind::Fin, Vec::new()).await.unwrap();
        drop((stream, downlink));
        let start = Instant::now();
        let idle = Duration::from_millis(100);
        let mut slow_writer = SlowWriter {
            progress: progress.clone(),
            activity: activity.clone(),
        };
        let result = server_mux_writer_loop(
            &mut slow_writer,
            mux_record_test_codec((0, 0)),
            scheduler,
            CoverTrafficProfile::from_config(TrafficConfig::default()),
            1,
            MuxPayloadPool::with_capacity(16370),
            idle,
            activity.clone(),
            TcpMuxRecordProfile::CloudflareDynamic,
        )
        .await;
        assert!(
            result.is_ok(),
            "each window progresses before idle, got {result:?}"
        );
        let progress = progress.lock().unwrap();
        assert!(progress.shutdown);
        assert!(progress.windows.len() >= 3);
        assert!(
            start.elapsed() > idle,
            "the complete input batch exceeds idle"
        );
        assert_eq!(progress.windows[0].0, u64::MAX);
        let mut previous_completion = start;
        let mut writes = Vec::new();
        for (index, (activity_before, completed, clock, bytes)) in
            progress.windows.iter().enumerate()
        {
            assert!(*completed - previous_completion < idle);
            assert!(bytes.len() <= SERVER_MUX_FAIR_BATCH_BYTES);
            if index > 0 {
                assert_eq!(
                    *activity_before,
                    progress.windows[index - 1].2,
                    "every completed window refreshes activity before the next write"
                );
            }
            previous_completion = *completed;
            writes.push(bytes.clone());
            assert_ne!(*clock, u64::MAX);
        }
        assert_eq!(
            activity.load(Ordering::Relaxed),
            progress.windows.last().unwrap().2
        );
        let (decoded, _) = decode_mux_record_writes(&writes, &mut mux_record_test_codec((0, 0)));
        assert_eq!(decoded.last().unwrap().kind, MuxFrameKind::Fin);
        assert_eq!(
            decoded
                .into_iter()
                .flat_map(|frame| frame.payload)
                .collect::<Vec<_>>(),
            payload
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mux_record_write_windows_accumulate_wait_but_a_stalled_window_keeps_uncommitted_state()
    {
        for stalled in [false, true] {
            let idle = Duration::from_millis(100);
            let delay = if stalled {
                idle + Duration::from_millis(1)
            } else {
                Duration::from_millis(60)
            };
            let mut writer = MuxRecordTestWriter {
                delay,
                ..Default::default()
            };
            let mut input = vec![mux_data(1, &vec![0x61; 200_000])];
            let mut codec = mux_record_test_codec((0, 0));
            let mut scratch = RelaySealScratch::with_payload_capacity(codec.max_plaintext_len());
            let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic);
            budget.records_sent = 81;
            budget.last_write = Some(Instant::now());
            let original_budget = budget;
            let activity = Arc::new(AtomicU64::new(u64::MAX));
            let started = Instant::now();
            let result = write_server_mux_frames_planned(
                &mut writer,
                &mut codec,
                &mut input,
                &mut StdRng::seed_from_u64(13),
                &mut scratch,
                RelayWriteLog::new(1, "server->client", "test-window-backstop"),
                &MuxPayloadPool::with_capacity(16370),
                &mut budget,
                (idle, Some(&activity)),
            )
            .await;
            if stalled {
                assert!(matches!(result, Err(HandshakeServerError::Timeout)));
                assert_eq!(started.elapsed(), idle);
                assert!(writer.writes.is_empty());
                assert_eq!(budget, original_budget);
                assert_eq!(activity.load(Ordering::Relaxed), u64::MAX);
                let mut opener = mux_record_test_codec((0, 0));
                decode_mux_record_writes(&[scratch.records_buf.clone()], &mut opener);
                let next = codec
                    .seal(b"counter probe", &mut StdRng::seed_from_u64(3))
                    .unwrap();
                assert_eq!(
                    opener.open(&next).unwrap(),
                    b"counter probe",
                    "a terminal network timeout must not rewind sealed nonces"
                );
            } else {
                let waited = result.unwrap();
                assert!(writer.writes.len() >= 3);
                assert_eq!(waited, delay * writer.writes.len() as u32);
                assert_eq!(waited, started.elapsed());
                assert!(waited > idle);
                assert_eq!(activity.load(Ordering::Relaxed), relay_now_millis());
            }
        }
    }

    #[tokio::test]
    async fn mux_record_exact_padding_recovers_mixed_streams_and_fin_in_order() {
        let expected = vec![
            mux_data(1, b"first"),
            mux_data(3, b"second"),
            MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Fin,
                payload: Vec::new(),
            },
            MuxFrame {
                stream_id: 3,
                kind: MuxFrameKind::Fin,
                payload: Vec::new(),
            },
        ];
        let mut input = expected.clone();
        let mut writer = MuxRecordTestWriter::default();
        write_mux_record_test_batch(
            &mut input,
            &mut writer,
            &mut mux_record_test_codec((0, 0)),
            &mut MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic),
        )
        .await
        .unwrap();
        let (decoded, lengths) =
            decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
        assert_eq!(decoded, expected);
        assert_eq!(lengths, vec![1386]);
    }

    #[tokio::test]
    async fn mux_record_exact_padding_off_matches_the_existing_parallel_wire_path_without_metadata_allocation(
    ) {
        let capacity = MuxFrame::max_payload_len(max_plaintext_len(0));
        let mut input: Vec<_> = (0..64)
            .map(|_| mux_data(1, &vec![0x51; capacity]))
            .collect();
        let mut scratch = RelaySealScratch::with_payload_capacity(max_plaintext_len(0));
        let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::Off);
        let mut cursor = MuxFrameCursor::default();
        plan_ready_mux_records(
            &input,
            &mut cursor,
            &mut scratch,
            &mut budget,
            max_plaintext_len(0),
        )
        .unwrap();
        assert!(scratch.exact_pad_lens.is_empty());
        assert_eq!(scratch.exact_pad_lens.capacity(), 0);
        assert!(crate::protocol::data::should_parallelize_aead(
            scratch.record_lens.len(),
            scratch.plaintext_buf.len()
        ));
        let mut expected = Vec::new();
        mux_record_test_codec((0, 0))
            .seal_records_into_parallel(
                parallel::global(),
                &scratch.plaintext_buf,
                &scratch.record_lens,
                &mut StdRng::seed_from_u64(13),
                &mut expected,
            )
            .unwrap();
        let mut writer = MuxRecordTestWriter::default();
        write_mux_record_test_batch(
            &mut input,
            &mut writer,
            &mut mux_record_test_codec((0, 0)),
            &mut MuxRecordBudget::new(TcpMuxRecordProfile::Off),
        )
        .await
        .unwrap();
        assert_eq!(writer.writes.concat(), expected);
        assert_eq!(writer.writes.len(), 1);
        assert!(
            writer.writes[0].len() > SERVER_MUX_FAIR_BATCH_BYTES,
            "Off retains its existing 64-record fast-link window"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mux_record_exact_padding_bounds_each_slow_write_by_padded_wire_bytes() {
        let bytes: Vec<u8> = (0..100_000).map(|index| (index % 251) as u8).collect();
        let mut input = vec![
            mux_data(1, &bytes),
            MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Fin,
                payload: Vec::new(),
            },
        ];
        let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic);
        budget.records_sent = 81;
        let mut writer = MuxRecordTestWriter {
            delay: Duration::from_millis(15),
            ..Default::default()
        };
        write_mux_record_test_batch(
            &mut input,
            &mut writer,
            &mut mux_record_test_codec((0, 0)),
            &mut budget,
        )
        .await
        .unwrap();
        assert!(writer.writes.len() > 1);
        assert!(writer
            .writes
            .iter()
            .all(|wire| wire.len() <= SERVER_MUX_FAIR_BATCH_BYTES));
        let (decoded, _) =
            decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
        assert_eq!(decoded.last().unwrap().kind, MuxFrameKind::Fin);
        assert_eq!(
            decoded
                .iter()
                .filter(|frame| frame.kind == MuxFrameKind::Data)
                .flat_map(|frame| frame.payload.iter().copied())
                .collect::<Vec<_>>(),
            bytes
        );
        // This bounds individual writes under a slow writer; it does not prove
        // the complete scheduler's end-to-end fairness or fast-link throughput.
    }

    #[tokio::test]
    async fn mux_record_planning_is_independent_of_producer_data_boundaries() {
        let bytes: Vec<u8> = (0..40_000).map(|index| (index % 251) as u8).collect();
        for profile in [
            TcpMuxRecordProfile::Off,
            TcpMuxRecordProfile::CloudflareDynamic,
        ] {
            let mut expected = None;
            for chunk in [997, 5000, 16370] {
                let mut input = bytes
                    .chunks(chunk)
                    .map(|chunk| mux_data(1, chunk))
                    .collect();
                let mut writer = MuxRecordTestWriter::default();
                let mut budget = MuxRecordBudget::new(profile);
                write_mux_record_test_batch(
                    &mut input,
                    &mut writer,
                    &mut mux_record_test_codec((0, 0)),
                    &mut budget,
                )
                .await
                .unwrap();
                assert!(input.is_empty());
                let (decoded, _) =
                    decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
                assert_eq!(
                    decoded
                        .iter()
                        .flat_map(|frame| frame.payload.iter().copied())
                        .collect::<Vec<_>>(),
                    bytes
                );
                let wire = writer.writes.concat();
                if let Some(expected) = &expected {
                    assert_eq!(&wire, expected);
                } else {
                    expected = Some(wire);
                }
            }
        }
    }

    #[tokio::test]
    async fn mux_record_planning_merges_data_ack_and_preserves_stream_control_barriers() {
        let control = |stream_id, kind| MuxFrame {
            stream_id,
            kind,
            payload: Vec::new(),
        };
        let mut input = vec![
            mux_data(1, b""),
            mux_data(1, b"ab"),
            mux_data(1, b"cd"),
            mux_data(1, b""),
            mux_data(3, b"e"),
            mux_data(1, b"f"),
            control(1, MuxFrameKind::Fin),
            mux_data(1, b"g"),
            control(3, MuxFrameKind::Reset),
            mux_data(3, b"h"),
            control(0, MuxFrameKind::Cover),
        ];
        let mut writer = MuxRecordTestWriter::default();
        let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::Off);
        write_mux_record_test_batch(
            &mut input,
            &mut writer,
            &mut mux_record_test_codec((0, 0)),
            &mut budget,
        )
        .await
        .unwrap();
        let (decoded, lengths) =
            decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
        let expected = vec![
            mux_data(1, b"abcd"),
            mux_data(3, b"e"),
            mux_data(1, b"f"),
            control(1, MuxFrameKind::Fin),
            mux_data(1, b"g"),
            control(3, MuxFrameKind::Reset),
            mux_data(3, b"h"),
            control(0, MuxFrameKind::Cover),
        ];
        assert_eq!(decoded, expected);
        assert_eq!(
            lengths.len(),
            1,
            "different streams' complete frames can share a record"
        );
    }

    #[tokio::test]
    async fn mux_record_planning_preserves_silent_target_ack_and_balances_one_byte_tail() {
        let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic);
        let mut writer = MuxRecordTestWriter::default();
        let mut codec = mux_record_test_codec((0, 0));
        write_mux_record_test_batch(
            &mut vec![mux_data(1, b"")],
            &mut writer,
            &mut codec,
            &mut budget,
        )
        .await
        .unwrap();
        let (ack, lengths) =
            decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
        assert_eq!(ack, vec![mux_data(1, b"")]);
        assert_eq!(lengths, vec![31]);
        for (profile, capacity) in [
            (TcpMuxRecordProfile::Off, 16370),
            (TcpMuxRecordProfile::CloudflareDynamic, 1355),
        ] {
            let bytes = vec![0x53; capacity + 1];
            let mut input = vec![
                mux_data(1, &bytes[..capacity]),
                mux_data(1, &bytes[capacity..]),
            ];
            let mut writer = MuxRecordTestWriter::default();
            write_mux_record_test_batch(
                &mut input,
                &mut writer,
                &mut mux_record_test_codec((0, 0)),
                &mut MuxRecordBudget::new(profile),
            )
            .await
            .unwrap();
            let (decoded, _) =
                decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
            assert_eq!(decoded.len(), 2);
            assert!(decoded[0].payload.len().abs_diff(decoded[1].payload.len()) <= 1);
            assert_eq!(
                decoded
                    .into_iter()
                    .flat_map(|frame| frame.payload)
                    .collect::<Vec<_>>(),
                bytes
            );
        }
    }

    #[tokio::test]
    async fn mux_record_planning_warms_by_written_records_and_bounds_expanded_output() {
        let capacity = MuxFrame::max_payload_len(max_plaintext_len(0));
        let bytes: Vec<u8> = (0..capacity).map(|index| (index % 251) as u8).collect();
        let mut input: Vec<_> = (0..64).map(|_| mux_data(1, &bytes)).collect();
        let mut writer = MuxRecordTestWriter::default();
        let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic);
        write_mux_record_test_batch(
            &mut input,
            &mut writer,
            &mut mux_record_test_codec((0, 0)),
            &mut budget,
        )
        .await
        .unwrap();
        let (decoded, lengths) =
            decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
        assert_eq!(&lengths[..41], &[1386; 41]);
        assert_eq!(&lengths[41..81], &[4246; 40]);
        assert!(lengths[81..].iter().all(|&len| len <= 16401));
        assert!(
            writer.writes.len() > 1,
            "64 input frames may expand past 64 records"
        );
        assert_eq!(budget.records_sent as usize, lengths.len());
        assert_eq!(
            decoded
                .into_iter()
                .flat_map(|frame| frame.payload)
                .collect::<Vec<_>>(),
            bytes.repeat(64)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mux_record_planning_shares_phase_across_streams_and_resets_only_after_real_idle() {
        let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic);
        let mut writer = MuxRecordTestWriter::default();
        let mut codec = mux_record_test_codec((0, 0));
        let mut opener = mux_record_test_codec((0, 0));
        let mut input = (0..41).map(|_| mux_data(1, &[0x41; 1355])).collect();
        write_mux_record_test_batch(&mut input, &mut writer, &mut codec, &mut budget)
            .await
            .unwrap();
        let (_, lengths) = decode_mux_record_writes(&writer.writes, &mut opener);
        assert_eq!(lengths, vec![1386; 41]);
        writer.writes.clear();
        tokio::time::advance(Duration::from_millis(5)).await;
        write_mux_record_test_batch(
            &mut vec![mux_data(3, &[0x52; 4215])],
            &mut writer,
            &mut codec,
            &mut budget,
        )
        .await
        .unwrap();
        let (_, lengths) = decode_mux_record_writes(&writer.writes, &mut opener);
        assert_eq!(lengths, vec![4246]);
        let last = budget.last_write.unwrap();
        assert_eq!(
            budget
                .for_write(last + Duration::from_millis(1000))
                .records_sent,
            42
        );
        assert_eq!(
            budget
                .for_write(last + Duration::from_millis(1001))
                .records_sent,
            0
        );
        writer.writes.clear();
        tokio::time::advance(Duration::from_millis(1001)).await;
        write_mux_record_test_batch(
            &mut vec![mux_data(7, &[0x63; 1355])],
            &mut writer,
            &mut codec,
            &mut budget,
        )
        .await
        .unwrap();
        let (_, lengths) = decode_mux_record_writes(&writer.writes, &mut opener);
        assert_eq!(lengths, vec![1386]);
        assert_eq!(budget.records_sent, 1);
    }

    #[tokio::test]
    async fn mux_record_planning_failed_write_does_not_commit_phase_or_rollback_nonce() {
        let capacity = MuxFrame::max_payload_len(max_plaintext_len(0));
        for fail_after in [0, 1] {
            let mut input = (0..64)
                .map(|_| mux_data(1, &vec![0x51; capacity]))
                .collect();
            let mut writer = MuxRecordTestWriter {
                fail_after: Some(fail_after),
                ..Default::default()
            };
            let mut budget = MuxRecordBudget::new(TcpMuxRecordProfile::CloudflareDynamic);
            let mut codec = mux_record_test_codec((0, 0));
            let mut scratch = RelaySealScratch::with_payload_capacity(codec.max_plaintext_len());
            let activity = Arc::new(AtomicU64::new(u64::MAX));
            let result = write_server_mux_frames_planned(
                &mut writer,
                &mut codec,
                &mut input,
                &mut StdRng::seed_from_u64(13),
                &mut scratch,
                RelayWriteLog::new(1, "server->client", "test-failed-write"),
                &MuxPayloadPool::with_capacity(capacity),
                &mut budget,
                (FALLBACK_IDLE_TIMEOUT_FLOOR, Some(&activity)),
            )
            .await;
            assert!(matches!(result, Err(HandshakeServerError::Io(_))));
            let (_, committed_lens) =
                decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((0, 0)));
            assert_eq!(budget.records_sent as usize, committed_lens.len());
            assert_eq!(budget.last_write.is_some(), fail_after != 0);
            assert_eq!(
                activity.load(Ordering::Relaxed) != u64::MAX,
                fail_after != 0
            );
            let mut opener = mux_record_test_codec((0, 0));
            decode_mux_record_writes(&writer.writes, &mut opener);
            decode_mux_record_writes(&[scratch.records_buf.clone()], &mut opener);
            // A failed network write is terminal in production. Inspecting the
            // next seal here proves the already reserved nonces were not undone.
            let next = codec
                .seal(b"counter probe", &mut StdRng::seed_from_u64(3))
                .unwrap();
            assert_eq!(opener.open(&next).unwrap(), b"counter probe");
        }
    }

    #[tokio::test]
    async fn mux_record_planning_off_retains_existing_padding_support() {
        let mut codec = mux_record_test_codec((7, 32));
        let mut input = (0..8).map(|_| mux_data(1, &[0x65; 8000])).collect();
        let mut writer = MuxRecordTestWriter::default();
        write_mux_record_test_batch(
            &mut input,
            &mut writer,
            &mut codec,
            &mut MuxRecordBudget::new(TcpMuxRecordProfile::Off),
        )
        .await
        .unwrap();
        let (decoded, lengths) =
            decode_mux_record_writes(&writer.writes, &mut mux_record_test_codec((7, 32)));
        assert!(lengths
            .iter()
            .all(|&len| len <= crate::protocol::data::OUTER_TLS_RECORD_LIMIT));
        assert_eq!(
            decoded
                .into_iter()
                .flat_map(|frame| frame.payload)
                .collect::<Vec<_>>(),
            vec![0x65; 64_000]
        );
    }

    async fn mux_record_test_carrier() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let client = client.unwrap();
        let (server, _) = server.unwrap();
        client.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        (client, server)
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_record_planning_real_tcp_preserves_ack_and_short_stream_during_bulk() {
        for profile in [
            TcpMuxRecordProfile::Off,
            TcpMuxRecordProfile::CloudflareDynamic,
        ] {
            let (mut client, server) = mux_record_test_carrier().await;
            let (_, server_write) = server.into_split();
            let (downlink, scheduler) = server_mux_downlink(4);
            let bulk = downlink.register(1).await.unwrap();
            let small = downlink.register(3).await.unwrap();
            small.send(MuxFrameKind::Data, Vec::new()).await.unwrap();
            let writer = tokio::spawn(async move {
                let mut writer = TcpLegWriter(server_write);
                server_mux_writer_loop(
                    &mut writer,
                    mux_record_test_codec((0, 0)),
                    scheduler,
                    CoverTrafficProfile::from_config(TrafficConfig::default()),
                    1,
                    MuxPayloadPool::with_capacity(16370),
                    Duration::from_secs(2),
                    Arc::new(AtomicU64::new(relay_now_millis())),
                    profile,
                )
                .await
            });
            let mut opener = mux_record_test_codec((0, 0));
            let wire = timeout(Duration::from_secs(1), read_record(&mut client))
                .await
                .unwrap()
                .unwrap();
            let ack = MuxFrame::decode_all(&opener.open(&wire).unwrap()).unwrap();
            assert_eq!(
                ack,
                vec![mux_data(3, b"")],
                "silent targets must receive an immediate ACK"
            );
            let capacity = MuxFrame::max_payload_len(max_plaintext_len(0));
            let producer = tokio::spawn(async move {
                for index in 0..128 {
                    bulk.send(MuxFrameKind::Data, vec![(index % 251) as u8; capacity])
                        .await
                        .unwrap();
                }
                bulk.send(MuxFrameKind::Fin, Vec::new()).await.unwrap();
            });
            let short = tokio::spawn(async move {
                small
                    .send(MuxFrameKind::Data, b"short stream".to_vec())
                    .await
                    .unwrap();
                small.send(MuxFrameKind::Fin, Vec::new()).await.unwrap();
            });
            drop(downlink);
            let mut received = HashMap::<u32, Vec<u8>>::new();
            let mut finished = Vec::new();
            while finished.len() < 2 {
                let wire = timeout(Duration::from_secs(2), read_record(&mut client))
                    .await
                    .unwrap()
                    .unwrap();
                for frame in MuxFrame::decode_all(&opener.open(&wire).unwrap()).unwrap() {
                    match frame.kind {
                        MuxFrameKind::Data => received
                            .entry(frame.stream_id)
                            .or_default()
                            .extend_from_slice(&frame.payload),
                        MuxFrameKind::Fin => finished.push(frame.stream_id),
                        other => panic!("unexpected frame {other:?}"),
                    }
                }
            }
            producer.await.unwrap();
            short.await.unwrap();
            writer.await.unwrap().unwrap();
            assert_eq!(received[&3], b"short stream");
            assert_eq!(
                received[&1],
                (0..128)
                    .flat_map(|index| vec![(index % 251) as u8; capacity])
                    .collect::<Vec<_>>()
            );
            assert_eq!(finished, vec![3, 1]);
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_record_planning_real_tcp_nonreader_keeps_write_backstop() {
        let (client, server) = mux_record_test_carrier().await;
        socket2::SockRef::from(&client)
            .set_recv_buffer_size(8192)
            .unwrap();
        socket2::SockRef::from(&server)
            .set_send_buffer_size(8192)
            .unwrap();
        let (_, server_write) = server.into_split();
        let (downlink, scheduler) = server_mux_downlink(4);
        let bulk = downlink.register(1).await.unwrap();
        let producer = tokio::spawn(async move {
            for _ in 0..1024 {
                if bulk
                    .send(MuxFrameKind::Data, vec![0x71; 16370])
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        drop(downlink);
        let mut writer = TcpLegWriter(server_write);
        let result = timeout(
            Duration::from_secs(5),
            server_mux_writer_loop(
                &mut writer,
                mux_record_test_codec((0, 0)),
                scheduler,
                CoverTrafficProfile::from_config(TrafficConfig::default()),
                1,
                MuxPayloadPool::with_capacity(16370),
                Duration::from_millis(50),
                Arc::new(AtomicU64::new(relay_now_millis())),
                TcpMuxRecordProfile::CloudflareDynamic,
            ),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(HandshakeServerError::Timeout)));
        producer.await.unwrap();
        drop(client);
    }

    #[test]
    fn mux_quic_signal_accepts_only_lone_zero_stream_cover() {
        let cover = |sid: u32| MuxFrame {
            stream_id: sid,
            kind: MuxFrameKind::Cover,
            payload: Vec::new(),
        };
        let open = MuxFrame {
            stream_id: 1,
            kind: MuxFrameKind::Open,
            payload: b"connect".to_vec(),
        };

        // The canonical signal: exactly one zero-stream Cover frame.
        let lone_cover = vec![cover(0)];
        assert!(is_mux_quic_signal(&lone_cover));

        // Anything else must NOT be treated as the QUIC mux signal (so the server
        // stays on TCP mux and never silently drops real frames):
        let empty: Vec<MuxFrame> = Vec::new();
        let lone_open = vec![open.clone()];
        let cover_plus_open = vec![cover(0), open];
        let two_covers = vec![cover(0), cover(0)];
        assert!(!is_mux_quic_signal(&empty), "empty is not the signal");
        assert!(
            !is_mux_quic_signal(&lone_open),
            "a real Open is not the signal"
        );
        assert!(
            !is_mux_quic_signal(&cover_plus_open),
            "Cover plus a real frame is not the signal"
        );
        assert!(
            !is_mux_quic_signal(&two_covers),
            "two frames are not the signal"
        );
    }

    // --- Track A1: lock-free relay activity clock — watchdog semantics ---
    // Below the `mod tests` boundary, so the no-timeout static ratchet (which
    // scans the production region) is unaffected. Lock the preserved idle
    // semantics so a future coarsening that broke the DoS backstop turns red.

    #[tokio::test]
    async fn relay_idle_watchdog_fires_after_idle_timeout() {
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let fired = tokio::time::timeout(
            Duration::from_secs(2),
            relay_idle_watchdog(activity, Duration::from_millis(20)),
        )
        .await;
        assert!(fired.is_ok(), "watchdog must fire once the relay is idle");
    }

    #[tokio::test]
    async fn relay_idle_watchdog_pending_before_idle_timeout() {
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let fired = tokio::time::timeout(
            Duration::from_millis(50),
            relay_idle_watchdog(activity, Duration::from_secs(30)),
        )
        .await;
        assert!(
            fired.is_err(),
            "watchdog must not fire before the idle timeout"
        );
    }

    #[tokio::test]
    async fn bump_relay_activity_defers_watchdog() {
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let bumped = activity.clone();
        let bumper = tokio::spawn(async move {
            for _ in 0..10 {
                sleep(Duration::from_millis(15)).await;
                bump_relay_activity(&bumped);
            }
        });
        let fired = tokio::time::timeout(
            Duration::from_millis(100),
            relay_idle_watchdog(activity, Duration::from_millis(60)),
        )
        .await;
        assert!(
            fired.is_err(),
            "ongoing activity must defer the idle watchdog"
        );
        bumper.await.unwrap();
    }

    use crate::{
        crypto::{
            auth::{
                build_auth_tail_at, build_masked_stateful_auth_session_id,
                build_masked_stateful_client_random, derive_client_auth_key,
            },
            session::X25519KeyPair,
        },
        handshake::client::ClientDataSession,
        protocol::command::{ConnectRequest, ConnectRequestError},
        tls::{
            client_hello::tests::{
                client_hello_fixture_no_key_share, client_hello_fixture_with_key_share,
                client_hello_fixture_with_key_share_no_sni,
                client_hello_fixture_with_random_and_key_share,
            },
            server_hello::{parse_server_hello, tests::server_hello_fixture},
        },
    };

    const PSK: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[tokio::test]
    async fn outbound_connect_timeout_maps_to_server_timeout_error() {
        let err = connect_future_with_timeout(
            std::future::pending::<io::Result<TcpStream>>(),
            Duration::from_millis(1),
        )
        .await
        .unwrap_err();

        assert!(matches!(err, HandshakeServerError::OutboundConnectTimeout));
    }

    #[tokio::test]
    async fn first_client_record_streams_partial_prefix_and_origin_fin() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = origin_listener.local_addr().unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let inspector = tokio::spawn(async move {
            read_first_client_record_predialing(&mut server, &fallback)
                .await
                .unwrap()
        });
        let prefix = [0x16, 3, 3, 0, 64, 1];
        peer.write_all(&prefix).await.unwrap();
        let (mut origin, _) = timeout(Duration::from_secs(1), origin_listener.accept())
            .await
            .expect("partial record must dial without the 8s assembly wait")
            .unwrap();
        let mut received = [0; 6];
        timeout(Duration::from_secs(1), origin.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, prefix);
        origin.shutdown().await.unwrap();
        let outcome = timeout(Duration::from_secs(1), inspector)
            .await
            .expect("origin EOF must end inspection immediately")
            .unwrap();
        assert_eq!(
            outcome.read,
            FirstClientRead::FallbackPrefix(prefix.to_vec())
        );
    }

    #[tokio::test]
    async fn slow_complete_hello_reuses_streamed_origin_without_duplicate_bytes() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = origin_listener.local_addr().unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        let read_fallback = fallback.clone();
        let inspector = tokio::spawn(async move {
            read_first_client_record_predialing(&mut server, &read_fallback)
                .await
                .unwrap()
        });
        let hello = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        peer.write_all(&hello[..6]).await.unwrap();
        let (mut origin, _) = timeout(Duration::from_secs(1), origin_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut prefix = [0; 6];
        origin.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, hello[..6]);
        peer.write_all(&hello[6..]).await.unwrap();
        let outcome = inspector.await.unwrap();
        assert_eq!(outcome.read, FirstClientRead::Record(hello.clone()));
        let mut origin_connection =
            forward_first_record_to_origin(&fallback, &hello, outcome.predialed_origin)
                .await
                .unwrap();
        let mut tail = vec![0; hello.len() - 6];
        origin.read_exact(&mut tail).await.unwrap();
        assert_eq!(tail, hello[6..]);
        let mut extra = [0];
        assert!(
            timeout(Duration::from_millis(20), origin.read(&mut extra))
                .await
                .is_err(),
            "prefix must be forwarded exactly once"
        );
        origin_connection.shutdown().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires loopback sockets and the process-global fallback budget; run serially"]
    async fn fallback_transfer_releases_authenticated_admission_while_relay_is_live() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = origin_listener.local_addr().unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let relay = tokio::spawn(async move {
            relay_admitted_fallback(server, &fallback, Vec::new(), None, &mut Some(admission))
                .await
                .unwrap();
        });
        let (origin, _) = timeout(Duration::from_secs(1), origin_listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admissions.available_permits(), 1);
        assert!(!relay.is_finished());
        drop(peer);
        drop(origin);
        timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap();
    }

    /// Nothing could end such a relay early, so it must not count as one that can.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires loopback sockets and the process-global fallback budget; run serially"]
    async fn admitted_fallback_on_the_kernel_splice_takes_no_pool_slot() {
        crate::transport::tcp::server_relay_limits(false, 1, mux_session_heap(1)).unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = origin_listener.local_addr().unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let relay = tokio::spawn(async move {
            relay_admitted_fallback(server, &fallback, Vec::new(), None, &mut Some(admission))
                .await
                .unwrap();
        });
        let (origin, _) = timeout(Duration::from_secs(5), origin_listener.accept())
            .await
            .unwrap()
            .unwrap();
        assert!(!relay.is_finished());
        assert_eq!(active_cap_shed_fallbacks(), 0);
        assert_eq!(admissions.available_permits(), 1);
        drop(peer);
        drop(origin);
        timeout(Duration::from_secs(5), relay)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires loopback sockets and the process-global fallback budget; run serially"]
    async fn full_fallback_pool_still_relays_an_admitted_connection() {
        let _splices: Vec<_> = std::iter::from_fn(try_enter_kernel_splice_relay).collect();
        let slots: Vec<_> = std::iter::from_fn(try_enter_cap_shed_fallback).collect();
        assert!(!slots.is_empty());
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = origin_listener.local_addr().unwrap().to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let share = ADMITTED_FALLBACK_SLOTS.get_or_init(|| Semaphore::new(1));
        let free = share.available_permits();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let relay = tokio::spawn(async move {
            relay_admitted_fallback(server, &fallback, Vec::new(), None, &mut Some(admission))
                .await
                .unwrap();
        });
        let (origin, _) = timeout(Duration::from_secs(5), origin_listener.accept())
            .await
            .expect("a full pool must not keep the origin from answering")
            .unwrap();
        assert_eq!(
            admissions.available_permits(),
            0,
            "without a pool slot the connection keeps its own admission"
        );
        assert_eq!(share.available_permits(), free - 1);
        drop(peer);
        drop(origin);
        timeout(Duration::from_secs(5), relay)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admissions.available_permits(), 1);
        assert_eq!(share.available_permits(), free);
    }

    #[tokio::test]
    #[ignore = "requires loopback sockets and the process-global fallback budget; run serially"]
    async fn admitted_fallbacks_beyond_their_share_release_the_admission() {
        let _splices: Vec<_> = std::iter::from_fn(try_enter_kernel_splice_relay).collect();
        let pool: Vec<_> = std::iter::from_fn(try_enter_cap_shed_fallback).collect();
        let share = ADMITTED_FALLBACK_SLOTS.get_or_init(|| Semaphore::new(1));
        let held: Vec<_> = std::iter::from_fn(|| share.try_acquire().ok()).collect();
        assert!(!pool.is_empty() && !held.is_empty());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = origin_listener.local_addr().unwrap().to_string();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let relay = tokio::spawn(async move {
            relay_admitted_fallback(server, &fallback, Vec::new(), None, &mut Some(admission))
                .await
                .unwrap();
        });
        let mut reply = Vec::new();
        timeout(Duration::from_secs(5), peer.read_to_end(&mut reply))
            .await
            .expect("a connection beyond the share must be closed, not relayed")
            .unwrap();
        drop(peer);
        timeout(Duration::from_secs(5), relay)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admissions.available_permits(), 1);
        assert!(
            timeout(Duration::from_millis(50), origin_listener.accept())
                .await
                .is_err(),
            "the origin must not be dialed"
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback sockets and the process-global fallback budget; run serially"]
    async fn admitted_fallback_beyond_the_share_takes_the_slot_of_an_idle_relay() {
        let _splices: Vec<_> = std::iter::from_fn(try_enter_kernel_splice_relay).collect();
        let idle = try_enter_cap_shed_fallback().unwrap();
        let idle = tokio::spawn(idle.run(std::future::pending::<()>()));
        sleep(FALLBACK_MIN_AGE).await;
        let pool: Vec<_> = std::iter::from_fn(try_enter_cap_shed_fallback).collect();
        let share = ADMITTED_FALLBACK_SLOTS.get_or_init(|| Semaphore::new(1));
        let held: Vec<_> = std::iter::from_fn(|| share.try_acquire().ok()).collect();
        assert!(!pool.is_empty() && !held.is_empty());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = origin_listener.local_addr().unwrap().to_string();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let relay = tokio::spawn(async move {
            relay_admitted_fallback(server, &fallback, Vec::new(), None, &mut Some(admission))
                .await
                .unwrap();
        });
        let (origin, _) = timeout(Duration::from_secs(5), origin_listener.accept())
            .await
            .expect("the origin must answer every connection")
            .unwrap();
        assert_eq!(idle.await.unwrap(), None, "its slot must change hands");
        assert_eq!(admissions.available_permits(), 1);
        drop(peer);
        drop(origin);
        timeout(Duration::from_secs(5), relay)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires loopback sockets and the process-global fallback budget; run serially"]
    async fn malformed_pre_pq_fallback_releases_replay_and_authenticated_admission() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (client, _) = listener.accept().await.unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback = TcpStream::connect(origin_listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut origin, _) = origin_listener.accept().await.unwrap();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let cache = Arc::new(Mutex::new(ReplayCache::new(8)));
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [7; 8],
            transcript_fingerprint: [8; 32],
        };
        assert!(cache.lock().unwrap().reserve_pending(&entry, now, || false));
        let pending = PendingReplayEntry {
            cache: Arc::clone(&cache),
            entry: entry.clone(),
            source: None,
            reserved: true,
            admission: Some(Arc::clone(&admission)),
            _copy_slot: None,
        };
        let handshake = AuthenticatedHandshake {
            client,
            fallback,
            client_hello: AuthenticatedHello {
                sni: "example.com".into(),
                x25519_key_share: [2; 32],
                timestamp: now,
                nonce: entry.nonce,
                transcript_fingerprint: entry.transcript_fingerprint,
            },
            server_hello: ServerHello {
                record_len: 0,
                random: [0; 32],
                session_id_range: 0..0,
                tls13_selected: true,
            },
            session_keys: expand_epoch_keys([3; 32], 0, [4; 32], [5; 32]).unwrap(),
            server_public_key: [6; 32],
            origin_flight: OriginFlight::default(),
        };
        let relay = tokio::spawn(async move {
            run_authenticated_data_mode(
                handshake,
                None,
                &[],
                &[],
                Arc::new(crate::process_hardening::MaskedSecret::new(&[1; 32])),
                PqMode::Legacy,
                DataAeadPolicy::Auto,
                PSK,
                TrafficConfig::default(),
                &UdpConfig::default(),
                Some(pending),
                1,
                Some(admission),
                None,
            )
            .await
            .unwrap();
        });
        let malformed = [0x17, 3, 3, 0xff, 0xff, 1, 2, 3];
        peer.write_all(&malformed).await.unwrap();
        let mut received = [0; 8];
        timeout(Duration::from_secs(1), origin.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, malformed);
        assert_eq!(
            admissions.available_permits(),
            1,
            "provisional replay receipt must not retain authenticated admission during fallback"
        );
        assert!(!relay.is_finished());
        assert!(
            cache.lock().unwrap().reserve_pending(&entry, now, || false),
            "the provisional replay reservation must also release"
        );
        cache.lock().unwrap().release_pending(&entry);
        let alert = [0x15, 3, 3, 0, 2, 2, 50];
        origin.write_all(&alert).await.unwrap();
        let mut reply = [0; 7];
        timeout(Duration::from_secs(1), peer.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, alert);
        drop(peer);
        drop(origin);
        timeout(Duration::from_secs(1), relay)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn pre_pq_cutover_finishes_fragmented_origin_record_before_px1k() {
        // The prefix arrives on its own, or it came along with the ServerHello.
        for (prefix_len, payload_len, truncate, with_hello) in [
            (2, 64, false, false),
            (2, 64, false, true),
            (TLS_HEADER_LEN + 7, 64, false, false),
            (TLS_HEADER_LEN + 7, 64, false, true),
            (TLS_HEADER_LEN + 64, 64, false, false),
            (
                PRE_PQ_FALLBACK_STREAM_BYTE_LIMIT,
                crate::tls::record::MAX_TLS_RECORD_PAYLOAD + 256,
                false,
                false,
            ),
            (TLS_HEADER_LEN + 7, 64, true, false),
        ] {
            let mut camouflage_record = vec![0x17, 3, 3];
            camouflage_record.extend_from_slice(&(payload_len as u16).to_be_bytes());
            camouflage_record.resize(TLS_HEADER_LEN + payload_len, 0xa5);
            let camouflage = camouflage_record.repeat(if prefix_len > camouflage_record.len() {
                64
            } else {
                1
            });
            let origin_flight = if with_hello {
                OriginFlight {
                    rest: camouflage[..prefix_len].to_vec(),
                    sent_at: Some(Instant::now()),
                }
            } else {
                OriginFlight::default()
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (client, _) = listener.accept().await.unwrap();
            let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fallback = TcpStream::connect(origin_listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            let cache = Arc::new(Mutex::new(ReplayCache::new(8)));
            let admissions = Arc::new(Semaphore::new(1));
            let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
            let entry = ReplayEntry {
                timestamp: current_unix_timestamp().unwrap(),
                nonce: [17; 8],
                transcript_fingerprint: [18; 32],
            };
            let keys = expand_epoch_keys([3; 32], 0, [4; 32], [5; 32]).unwrap();
            let traffic = TrafficConfig::default();
            let mut data_session = ClientDataSession::new(keys.clone(), traffic).unwrap();
            let identity_keys = identity::keypair();
            let identity_secret = Arc::new(crate::process_hardening::MaskedSecret::new(
                &identity_keys.secret,
            ));
            let handshake = AuthenticatedHandshake {
                client,
                fallback,
                client_hello: AuthenticatedHello {
                    sni: "example.com".into(),
                    x25519_key_share: [2; 32],
                    timestamp: entry.timestamp,
                    nonce: entry.nonce,
                    transcript_fingerprint: entry.transcript_fingerprint,
                },
                server_hello: ServerHello {
                    record_len: 0,
                    random: [0; 32],
                    session_id_range: 0..0,
                    tls13_selected: true,
                },
                session_keys: keys,
                server_public_key: [6; 32],
                origin_flight,
            };
            let pending = PendingReplayEntry {
                cache: Arc::clone(&cache),
                entry: entry.clone(),
                source: None,
                reserved: false,
                admission: Some(Arc::clone(&admission)),
                _copy_slot: None,
            };
            let relay = tokio::spawn(async move {
                run_authenticated_data_mode(
                    handshake,
                    None,
                    &[],
                    &[],
                    identity_secret,
                    PqMode::Legacy,
                    DataAeadPolicy::Auto,
                    PSK,
                    traffic,
                    &UdpConfig::default(),
                    Some(pending),
                    1,
                    Some(admission),
                    None,
                )
                .await
            });

            let offset = prefix_len % camouflage_record.len();
            let tail_len = if offset == 0 {
                0
            } else {
                camouflage_record.len() - offset
            };
            let boundary = prefix_len + tail_len;
            assert!(boundary <= PRE_PQ_FALLBACK_FORWARD_BYTE_LIMIT);
            if !with_hello {
                let mut forwarded = vec![0; prefix_len];
                let (sent, received) = timeout(Duration::from_secs(5), async {
                    tokio::join!(
                        origin.write_all(&camouflage[..prefix_len]),
                        peer.read_exact(&mut forwarded)
                    )
                })
                .await
                .unwrap();
                sent.unwrap();
                received.unwrap();
                assert_eq!(forwarded, camouflage[..prefix_len]);
            }

            let (pq_record, pending_rekey) = data_session
                .build_pq_rekey_record(&mut StdRng::seed_from_u64(91))
                .unwrap();
            peer.write_all(&pq_record).await.unwrap();
            // Replay commit proves the server consumed the complete data proof.
            // The origin remainder stays unavailable until then, making the cutover
            // occur inside an already-forwarded TLS record without scheduler races.
            timeout(Duration::from_secs(5), async {
                loop {
                    let committed = {
                        let mut cache = cache.lock().unwrap();
                        let unseen = cache.reserve_pending(&entry, entry.timestamp, || false);
                        if unseen {
                            cache.release_pending(&entry);
                        }
                        !unseen
                    };
                    if committed {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("server did not consume the valid PX1Q proof");
            if truncate {
                origin.shutdown().await.unwrap();
                let mut byte = [0];
                assert_eq!(
                    timeout(Duration::from_secs(5), peer.read(&mut byte))
                        .await
                        .unwrap()
                        .unwrap(),
                    0,
                    "truncated origin record must close gracefully without emitting PX1K"
                );
                peer.shutdown().await.unwrap();
                timeout(Duration::from_secs(5), relay)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert_eq!(admissions.available_permits(), 1);
                continue;
            }
            origin.write_all(&camouflage[prefix_len..]).await.unwrap();
            let mut remainder = vec![0; tail_len];
            timeout(Duration::from_secs(5), peer.read_exact(&mut remainder))
                .await
                .unwrap()
                .unwrap();
            if remainder != camouflage[prefix_len..boundary] {
                relay.abort();
                let _ = relay.await;
                assert_eq!(
                    remainder,
                    camouflage[prefix_len..boundary],
                    "PX1K must not replace the unfinished origin TLS record's payload"
                );
                return;
            }
            let first_record = timeout(Duration::from_secs(5), read_record(&mut peer))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(
                first_record, camouflage_record,
                "cutover must not forward the next origin record"
            );
            {
                let mut records = std::io::Cursor::new(first_record).chain(&mut peer);
                timeout(
                    Duration::from_secs(5),
                    crate::client::runtime::apply_server_key_exchange_after_residuals(
                        &mut records,
                        &mut data_session,
                        &pending_rekey,
                        PSK,
                    ),
                )
                .await
                .unwrap()
                .unwrap();
            }
            let mut proof = Vec::new();
            loop {
                let record = timeout(Duration::from_secs(5), read_record(&mut peer))
                    .await
                    .unwrap()
                    .unwrap();
                let chunk = data_session.open_server_identity_chunk(&record).unwrap();
                assert_eq!(chunk.offset as usize, proof.len());
                proof.extend_from_slice(&chunk.bytes);
                if proof.len() == chunk.total_len as usize {
                    break;
                }
            }
            data_session
                .verify_server_identity_payload(&proof, &identity_keys.public, &[6; 32])
                .unwrap();
            origin.shutdown().await.unwrap();
            drop(origin);
            relay.abort();
            let _ = relay.await;
            timeout(Duration::from_secs(5), async {
                while admissions.available_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("origin cleanup must release authenticated admission");
        }
    }

    #[test]
    fn pre_pq_origin_boundary_rejects_oversized_tail_header() {
        let mut boundary = PrePqOriginBoundary::default();
        boundary.advance(&[0x17, 3]).unwrap();
        assert_eq!(boundary.pending_bytes(), 3);
        assert_eq!(
            boundary.advance(&[3, 0xff, 0xff]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn pending_replay_entry_commits_once_after_data_proof() {
        let cache = Arc::new(Mutex::new(ReplayCache::new(8)));
        let entry = ReplayEntry {
            timestamp: current_unix_timestamp().unwrap(),
            nonce: [7; 8],
            transcript_fingerprint: [8; 32],
        };
        let mut first = Some(PendingReplayEntry {
            cache: Arc::clone(&cache),
            entry: entry.clone(),
            source: None,
            reserved: false,
            admission: None,
            _copy_slot: None,
        });
        let mut replayed = Some(PendingReplayEntry {
            cache: Arc::clone(&cache),
            entry,
            source: None,
            reserved: false,
            admission: None,
            _copy_slot: None,
        });

        assert!(commit_pending_replay_entry(&mut first).await.unwrap());
        assert!(first.is_none());
        assert!(!commit_pending_replay_entry(&mut replayed).await.unwrap());
        assert!(replayed.is_none());

        let mut missing = None;
        assert!(
            !commit_pending_replay_entry(&mut missing).await.unwrap(),
            "a missing replay cache is not a fresh insert"
        );
    }

    #[tokio::test]
    async fn direct_connections_share_one_replay_cache() {
        let dir = tempfile::tempdir().unwrap();
        let server_keys = X25519KeyPair::generate();
        let identity_keys = identity::keypair();
        let config = authenticated_server_config(
            "127.0.0.1:1".parse().unwrap(),
            &server_keys,
            &identity_keys,
            dir.path().join("replay.cache"),
        );
        let (first, second) = tokio::join!(
            shared_replay_cache(&config, PSK),
            shared_replay_cache(&config, PSK)
        );
        let (first, second) = (first.unwrap(), second.unwrap());
        assert!(
            Arc::ptr_eq(&first, &second),
            "two direct callers of one path must commit into the same cache"
        );
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [9; 8],
            transcript_fingerprint: [9; 32],
        };
        assert_eq!(
            first
                .lock()
                .unwrap()
                .insert_new_outcome(entry.clone(), now)
                .unwrap(),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(
            second
                .lock()
                .unwrap()
                .insert_new_outcome(entry, now)
                .unwrap(),
            ReplayInsertOutcome::Replayed
        );
    }

    #[tokio::test]
    async fn cancelled_replay_cache_waiter_does_not_start_a_second_journal_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.cache");
        let slot: SharedReplayCacheSlot = Arc::new(Mutex::new(None));
        let loads = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let first_slot = Arc::clone(&slot);
        let first_loads = Arc::clone(&loads);
        let first_path = path.clone();
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [19; 8],
            transcript_fingerprint: [29; 32],
        };
        let first_entry = entry.clone();
        let first = tokio::spawn(initialize_shared_replay_cache(first_slot, move || {
            first_loads.fetch_add(1, Ordering::SeqCst);
            let mut cache = ReplayCache::load_or_create_authenticated(&first_path, 8, PSK)?;
            started_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(
                cache.insert_new_outcome(first_entry, now)?,
                ReplayInsertOutcome::Inserted
            );
            Ok(cache)
        }));
        started_rx.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let second_loads = Arc::clone(&loads);
        let second_path = path.clone();
        let mut second = tokio::spawn(initialize_shared_replay_cache(slot, move || {
            second_loads.fetch_add(1, Ordering::SeqCst);
            ReplayCache::load_or_create_authenticated(&second_path, 8, PSK)
        }));
        // The first blocking loader still owns initialization after its waiter
        // is cancelled. A competing caller must wait rather than load a stale
        // snapshot that can later compact over the first loader's durable entry.
        assert!(timeout(Duration::from_millis(100), &mut second)
            .await
            .is_err());
        release_tx.send(()).unwrap();
        let cache = timeout(Duration::from_secs(5), second)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        assert_eq!(
            cache
                .lock()
                .unwrap()
                .insert_new_outcome(entry.clone(), now)
                .unwrap(),
            ReplayInsertOutcome::Replayed
        );
        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, PSK).unwrap();
        assert_eq!(
            reloaded.insert_new_outcome(entry, now).unwrap(),
            ReplayInsertOutcome::Replayed
        );
    }

    #[tokio::test]
    async fn replay_cache_initialization_failure_can_be_retried() {
        let slot: SharedReplayCacheSlot = Arc::new(Mutex::new(None));
        assert!(initialize_shared_replay_cache(Arc::clone(&slot), || {
            Err(ReplayCacheError::Io(io::Error::other("load failure")))
        })
        .await
        .is_err());
        initialize_shared_replay_cache(slot, || Ok(ReplayCache::new(8)))
            .await
            .unwrap();
    }

    #[test]
    fn identity_chunk_delay_is_zero_for_speed_first_traffic() {
        let timing = TimingProfile::from_config(TrafficConfig::default());
        let mut rng = StdRng::seed_from_u64(101);

        assert_eq!(
            server_identity_chunk_delay(timing, &mut rng),
            Duration::ZERO
        );
    }

    #[test]
    fn identity_chunk_delay_keeps_camouflage_floor_when_timing_enabled() {
        let timing = TimingProfile::from_config(TrafficConfig {
            min_delay_ms: 1,
            max_delay_ms: 1,
            ..TrafficConfig::default()
        });
        let mut rng = StdRng::seed_from_u64(102);

        assert_eq!(
            server_identity_chunk_delay(timing, &mut rng),
            SERVER_IDENTITY_CHUNK_MIN_DELAY + Duration::from_millis(1)
        );
    }

    #[tokio::test]
    async fn speed_first_identity_writer_batches_chunks_into_one_write() {
        let traffic = TrafficConfig::default();
        let padding = PaddingProfile::from_config(traffic).unwrap();
        let timing = TimingProfile::from_config(traffic);
        let mut server_seal = DataRecordCodec::new(
            AeadCodec::new([3_u8; 32], [4_u8; crate::crypto::session::NONCE_LEN]),
            padding,
            SERVER_TO_CLIENT_AAD,
        );
        let mut client_open = DataRecordCodec::new(
            AeadCodec::new([3_u8; 32], [4_u8; crate::crypto::session::NONCE_LEN]),
            padding,
            SERVER_TO_CLIENT_AAD,
        );
        let payload = vec![0x42_u8; 4096];
        let mut rng = StdRng::seed_from_u64(103);
        let max_chunk =
            crate::protocol::command::pq_flight_max_chunk_size(server_seal.max_plaintext_len());
        let chunks =
            ServerIdentityChunk::encode_all_browser_shaped(&payload, max_chunk, &mut rng).unwrap();
        let expected_chunks = chunks.clone();
        let mut writer = CountingWriter::default();

        write_server_identity_chunks(&mut writer, &mut server_seal, chunks, &mut rng, timing, 7)
            .await
            .unwrap();

        // Speed-first (timing disabled) path batches the whole identity flight into a
        // single write; the per-record padding (incl. the aggregate decorrelation pad
        // on the last record) is stripped transparently by client_open, so the opened
        // chunks equal the FramedChunk records that went in.
        assert_eq!(writer.writes, 1);
        let mut opened_chunks = Vec::new();
        let mut offset = 0;
        while offset < writer.bytes.len() {
            let header = crate::tls::record::parse_header(&writer.bytes[offset..]).unwrap();
            let end = offset + header.total_len;
            opened_chunks.push(client_open.open(&writer.bytes[offset..end]).unwrap());
            offset = end;
        }
        assert_eq!(opened_chunks, expected_chunks);
    }

    #[derive(Default)]
    struct CountingWriter {
        writes: usize,
        bytes: Vec<u8>,
    }

    impl AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            self.bytes.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Builds a v4 masked-stateful authenticated ClientHello: `parallax_public`
    /// (the ParallaX ephemeral the server recovers) rides behind the carrier
    /// mask, `tls_key_share` is the standalone TLS key_share the server uses to
    /// derive mask_ecdh, and the masked auth tag is keyed by `auth_key`. Pass a
    /// wrong `auth_key` for a record that recovers (recover==Some) but fails
    /// masked auth -- the M-2 "shape D" reject case.
    fn masked_authed_client_hello(
        server_private: &[u8; 32],
        parallax_public: &[u8; 32],
        tls_key_share: &[u8; 32],
        sni: &str,
        auth_key: &[u8],
        timestamp: u64,
    ) -> Vec<u8> {
        let mut record =
            client_hello_fixture_with_random_and_key_share(sni, parallax_public, tls_key_share);
        let parsed = parse_client_hello(&record).unwrap();
        let mut rng = StdRng::seed_from_u64(3);
        let tail = build_auth_tail_at(timestamp, &mut rng);
        let mask_ecdh = x25519_shared_secret(server_private, tls_key_share);
        let encoded_random =
            build_masked_stateful_client_random(PSK, &mask_ecdh, sni, parallax_public, &tail)
                .unwrap();
        let session_id = build_masked_stateful_auth_session_id(
            PSK,
            &mask_ecdh,
            auth_key,
            sni,
            parallax_public,
            &encoded_random,
            &tail,
        )
        .unwrap();
        let random_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2;
        record[random_offset..random_offset + 32].copy_from_slice(&encoded_random);
        record[parsed.session_id_range].copy_from_slice(&session_id);
        record
    }

    #[test]
    fn decides_authenticated_inbound() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let auth_key = *derive_client_auth_key(PSK, &client.private, &server.public).unwrap();
        let record = masked_authed_client_hello(
            &server.private,
            &client.public,
            &[0x44_u8; 32],
            "example.com",
            &auth_key,
            1_700_000_001,
        );

        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();

        match decision {
            InboundDecision::Authenticated(hello) => {
                assert_eq!(hello.sni, "example.com");
                assert_eq!(hello.x25519_key_share, client.public);
            }
            other => panic!("unexpected decision: {other:?}"),
        }

        let decision = decide_connection_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();
        match decision {
            ConnectionDecision::Authenticated(authenticated) => {
                assert_eq!(
                    *authenticated.x25519_shared_secret,
                    x25519_shared_secret(&server.private, &client.public)
                );
            }
            ConnectionDecision::Fallback(reason) => panic!("unexpected fallback: {reason:?}"),
        }
    }

    #[test]
    fn decides_masked_stateful_inbound() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let auth_key = *derive_client_auth_key(PSK, &client.private, &server.public).unwrap();
        let mut record = client_hello_fixture_with_random_and_key_share(
            "example.com",
            &client.public,
            &[0x44_u8; 32],
        );
        let parsed = parse_client_hello(&record).unwrap();
        let mut rng = StdRng::seed_from_u64(3);
        let tail = build_auth_tail_at(1_700_000_001, &mut rng);
        // The fixture's standalone X25519 key_share is [0x44; 32]; the server
        // derives mask_ecdh = X25519(server.private, [0x44;32]), so build the
        // masks with the same value.
        let mask_ecdh = x25519_shared_secret(&server.private, &[0x44_u8; 32]);
        let encoded_random = build_masked_stateful_client_random(
            PSK,
            &mask_ecdh,
            "example.com",
            &client.public,
            &tail,
        )
        .unwrap();
        let session_id = build_masked_stateful_auth_session_id(
            PSK,
            &mask_ecdh,
            &auth_key,
            "example.com",
            &client.public,
            &encoded_random,
            &tail,
        )
        .unwrap();
        let random_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2;
        record[random_offset..random_offset + 32].copy_from_slice(&encoded_random);
        record[parsed.session_id_range].copy_from_slice(&session_id);

        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();

        match decision {
            InboundDecision::Authenticated(hello) => {
                assert_eq!(hello.sni, "example.com");
                assert_eq!(hello.x25519_key_share, client.public);
                assert_eq!(hello.timestamp, 1_700_000_001);
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn masked_stateful_without_tls13_support_falls_back() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let auth_key = *derive_client_auth_key(PSK, &client.private, &server.public).unwrap();
        let mut record = client_hello_fixture_with_random_and_key_share(
            "example.com",
            &client.public,
            &[0x44_u8; 32],
        );
        let parsed = parse_client_hello(&record).unwrap();
        let mut rng = StdRng::seed_from_u64(3);
        let tail = build_auth_tail_at(1_700_000_001, &mut rng);
        let mask_ecdh = x25519_shared_secret(&server.private, &[0x44_u8; 32]);
        let encoded_random = build_masked_stateful_client_random(
            PSK,
            &mask_ecdh,
            "example.com",
            &client.public,
            &tail,
        )
        .unwrap();
        let session_id = build_masked_stateful_auth_session_id(
            PSK,
            &mask_ecdh,
            &auth_key,
            "example.com",
            &client.public,
            &encoded_random,
            &tail,
        )
        .unwrap();
        let random_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2;
        record[random_offset..random_offset + 32].copy_from_slice(&encoded_random);
        record[parsed.session_id_range].copy_from_slice(&session_id);
        replace_tls13_supported_version_with_tls12(&mut record);

        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();

        assert_eq!(
            decision,
            InboundDecision::Fallback(FallbackReason::AuthFailed)
        );
    }

    #[test]
    fn v4_real_start_authenticates_against_decide_inbound() {
        // End-to-end agreement across the REAL client start() and the REAL server
        // decide path: proves the client mask_key = X25519(tls.private, server.pub)
        // equals the server mask_key = X25519(server.private, tls.pub), so the v4
        // carrier masks round-trip.
        let server = X25519KeyPair::generate();
        let session = crate::tls::safari27::Safari27TlsCamouflage
            .start("example.com".to_owned(), PSK, &server.public)
            .unwrap();
        let record = session.client_hello_bytes().to_vec();
        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();
        assert!(
            matches!(decision, InboundDecision::Authenticated(_)),
            "a real v4 client must authenticate, got {decision:?}"
        );
    }

    #[test]
    fn v4_mask_ecdh_mismatch_falls_back_not_authenticated() {
        // Simulates a version/peer mismatch (e.g. v3 client ↔ v4 server): masks
        // built with a mask_ecdh the server will not derive yield garbage material
        // → tag mismatch → Fallback, never Authenticated (fail-closed).
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let auth_key = *derive_client_auth_key(PSK, &client.private, &server.public).unwrap();
        let mut record = client_hello_fixture_with_random_and_key_share(
            "example.com",
            &client.public,
            &[0x44_u8; 32],
        );
        let parsed = parse_client_hello(&record).unwrap();
        let mut rng = StdRng::seed_from_u64(3);
        let tail = build_auth_tail_at(1_700_000_001, &mut rng);
        // != X25519(server.private, [0x44;32]) that decide_inbound will derive.
        let wrong_mask_ecdh = [0x99_u8; 32];
        let encoded_random = build_masked_stateful_client_random(
            PSK,
            &wrong_mask_ecdh,
            "example.com",
            &client.public,
            &tail,
        )
        .unwrap();
        let session_id = build_masked_stateful_auth_session_id(
            PSK,
            &wrong_mask_ecdh,
            &auth_key,
            "example.com",
            &client.public,
            &encoded_random,
            &tail,
        )
        .unwrap();
        let random_offset = crate::tls::record::TLS_HEADER_LEN + 4 + 2;
        record[random_offset..random_offset + 32].copy_from_slice(&encoded_random);
        record[parsed.session_id_range].copy_from_slice(&session_id);

        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();
        assert!(
            matches!(decision, InboundDecision::Fallback(_)),
            "mask_ecdh mismatch must fall back, got {decision:?}"
        );
    }

    #[test]
    fn falls_back_on_bad_auth() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        // Unsigned fixture: 32-byte session_id placeholder + SNI -> recover==Some,
        // but the placeholder is not a valid masked auth tag, so auth fails.
        let record = client_hello_fixture_with_key_share("example.com", &client.public);

        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();

        assert_eq!(
            decision,
            InboundDecision::Fallback(FallbackReason::AuthFailed)
        );
    }

    /// Run `decide_connection_inbound` once and return how many X25519 DH ops it
    /// performed (via the #[cfg(test)] REJECT_DH_OPS counter). Shared by the
    /// constant-work / timing tests below, all #[ignore]d + serial because the
    /// counter is process-global.
    fn dh_ops_for(record: &[u8], server_priv: &[u8; 32]) -> usize {
        REJECT_DH_OPS.store(0, Ordering::Relaxed);
        let _ = decide_connection_inbound(record, PSK, &[String::from("example.com")], server_priv);
        REJECT_DH_OPS.load(Ordering::Relaxed)
    }

    /// M-2: the inbound-decision rejection path must perform an input-INDEPENDENT
    /// number of X25519 DH ops, else the per-DH latency step (no key_share vs
    /// auth-fail) is a timing distinguisher. Ignored + serial: it reads
    /// the process-global REJECT_DH_OPS counter that parallel decide_* tests perturb.
    #[test]
    #[ignore = "reads the process-global REJECT_DH_OPS counter; run serially"]
    fn rejection_path_x25519_count_is_input_independent() {
        let server = X25519KeyPair::generate();

        // Shape B: no x25519 key_share -> mask-slot ballast + auth-slot ballast (2).
        let no_ks = client_hello_fixture_no_key_share("example.com");
        // Shape D: key_share present, recover==Some, masked auth fails. The unsigned
        // fixture's 32-byte session_id placeholder recovers Some but is not a valid
        // masked auth tag, so the mask-slot and auth-slot DH both run (2).
        let auth_fail = client_hello_fixture_with_key_share("example.com", &[0x66; 32]);

        let b = dh_ops_for(&no_ks, &server.private);
        let d = dh_ops_for(&auth_fail, &server.private);
        assert_eq!(
            b, d,
            "no-key_share vs auth-fail DH count differs (timing distinguisher)"
        );
        assert_eq!(
            b, 2,
            "rejection path must perform a constant 2 X25519 DH ops"
        );
    }

    /// M-2 (coverage extension): the THIRD attacker-reachable parseable reject
    /// shape — a key_share IS present but `recover_stateful_auth_material` returns
    /// None — must also perform the constant 2 DH ops, so ALL parseable-but-
    /// rejected ClientHello shapes (no-key_share, recover==None, masked-auth-fail)
    /// are mutually timing-indistinguishable, not just two of the three.
    ///
    /// To actually reach recover==None WITH a key_share present, the fixture must
    /// trip one of recover's early-None gates while still carrying a key_share. A
    /// fixture with an SNI and a 32-byte session_id (e.g.
    /// `client_hello_fixture_with_key_share`) recovers `Some` — it would silently
    /// re-test the masked-auth-fail (recover==Some) shape, not this one. So we use
    /// a key_share-present fixture with NO SNI, which makes recover return None via
    /// its missing-SNI gate. We assert that None as independent ground truth so the
    /// test cannot silently mis-cover.
    #[test]
    #[ignore = "reads the process-global REJECT_DH_OPS counter; run serially"]
    fn rejection_path_x25519_count_covers_recover_none_shape() {
        let server = X25519KeyPair::generate();
        // key_share present, but NO SNI -> recover hits its missing-SNI early-None
        // gate and the code takes the `ballast: v4 auth-slot, recover==None` path.
        const KEY_SHARE: [u8; 32] = [0x66; 32];
        let key_share_no_recover = client_hello_fixture_with_key_share_no_sni(&KEY_SHARE);

        // Independent ground truth: prove the intended branch is actually taken —
        // recover returns None for this fixture. mask_ecdh is computed exactly as
        // the server does for a present key_share: X25519(server_static, key_share).
        let parsed = parse_client_hello(&key_share_no_recover).expect("fixture parses");
        assert!(
            parsed.x25519_key_share.is_some(),
            "fixture must carry a key_share so the recover==None path is the \
             key_share-present shape, not the no-key_share shape"
        );
        let mask_ecdh = x25519_shared_secret(&server.private, &KEY_SHARE);
        let recovered = recover_stateful_auth_material_from_parsed(
            &key_share_no_recover,
            PSK,
            &mask_ecdh,
            &parsed,
        )
        .expect("recover must not error on a parseable record");
        assert!(
            recovered.is_none(),
            "ground truth: recover must return None for this fixture, else the test \
             re-covers the recover==Some shape instead of the intended recover==None"
        );

        assert_eq!(
            dh_ops_for(&key_share_no_recover, &server.private),
            2,
            "key_share + recover==None reject path must perform the constant 2 X25519 DH ops"
        );
    }

    /// Malformed records must spend the same reject budget as parsed hellos.
    #[test]
    #[ignore = "reads the process-global REJECT_DH_OPS counter; run serially"]
    fn constant_work_budget_covers_unparseable_records() {
        let server = X25519KeyPair::generate();
        let unparseable = dh_ops_for(b"this is not a TLS ClientHello", &server.private);
        let mut tls12 = client_hello_fixture_no_key_share("example.com");
        let version_ext = tls12
            .windows(4)
            .position(|bytes| bytes == [0, 0x2b, 0, 3])
            .expect("fixture supported_versions extension");
        tls12[version_ext + 1] = 0x2c;
        assert!(!parse_client_hello(&tls12).unwrap().tls13_supported);
        assert_eq!(dh_ops_for(&tls12, &server.private), 2);
        let valid_unauth = dh_ops_for(
            &client_hello_fixture_no_key_share("example.com"),
            &server.private,
        );
        assert_eq!(unparseable, 2, "an unparseable record performs two DH ops");
        assert_eq!(
            valid_unauth, 2,
            "a parseable-but-unauthenticated record performs 2 DH ops"
        );
        assert_eq!(
            unparseable, valid_unauth,
            "all rejection shapes must have the same DH work"
        );
    }

    /// Median of a sample (sorts in place). Robust to scheduler/GC outliers.
    #[cfg(test)]
    fn timing_median_ns(mut samples: Vec<u64>) -> u64 {
        assert!(!samples.is_empty());
        samples.sort_unstable();
        samples[samples.len() / 2]
    }

    /// META-TEST (deterministic teeth for the timing gate's STATISTICS): the
    /// self-normalized separability used by the dynamic test below must correctly
    /// FLAG a shifted distribution and PASS an unshifted one — otherwise a green
    /// dynamic-timing result would be meaningless. We test the pure median logic
    /// on synthetic data so this is fast and never flaky.
    #[test]
    fn timing_separability_statistic_is_non_vacuous() {
        // Same distribution split in two -> medians ~equal -> tiny gap.
        let a: Vec<u64> = (0..1000).map(|i| 1000 + (i % 7)).collect();
        let a2: Vec<u64> = (0..1000).map(|i| 1000 + ((i + 3) % 7)).collect();
        let same_gap = (timing_median_ns(a.clone()) as i64 - timing_median_ns(a2) as i64).abs();
        // A clearly shifted distribution (+200) -> large gap the gate must catch.
        let shifted: Vec<u64> = (0..1000).map(|i| 1200 + (i % 7)).collect();
        let shift_gap = (timing_median_ns(a) as i64 - timing_median_ns(shifted) as i64).abs();
        assert!(
            same_gap <= 3,
            "same-distribution median gap must be ~0, got {same_gap}"
        );
        assert!(
            shift_gap >= 150,
            "a 200ns shift must produce a large median gap, got {shift_gap}"
        );
    }

    /// WORLD-FIRST-FOR-THIS-REPO dynamic side-channel MEASUREMENT. The
    /// counter tests above prove the DH OP COUNT is input-independent; this
    /// proves the actual WALL-CLOCK latency of the rejection decision is not
    /// grossly input-dependent either (catching a data-dependent branch or
    /// memory pattern a pure op-count cannot see). It is SELF-NORMALIZED — the
    /// cross-shape median gap is compared against a same-shape control gap
    /// measured in the same run — and gated GENEROUSLY so it documents the
    /// signal and catches only a gross asymmetry without flaking on shared CI
    /// runners; the precise 1-DH-asymmetry guard is the deterministic counter
    /// test, not this one. #[ignore]: wall-clock + global counter, serial lane.
    #[test]
    #[ignore = "dynamic wall-clock timing; run serially in the --ignored lane"]
    fn rejection_path_timing_is_not_grossly_input_dependent() {
        use std::time::Instant;
        let server = X25519KeyPair::generate();
        let shape_b = client_hello_fixture_no_key_share("example.com");
        let shape_d = client_hello_fixture_with_key_share("example.com", &[0x66; 32]);

        let reject = |record: &[u8]| {
            let _ = decide_connection_inbound(
                record,
                PSK,
                &[String::from("example.com")],
                &server.private,
            );
        };
        // Warm up code/data caches and the branch predictor for both shapes.
        for _ in 0..2000 {
            reject(&shape_b);
            reject(&shape_d);
        }

        // Interleaved paired sampling cancels environmental drift: in each round
        // we time shape_b, shape_d, then shape_b again (the second b is the
        // same-shape control). Drift over a round hits all three equally.
        let n = 3000usize;
        let (mut tb, mut td, mut tb2) = (
            Vec::with_capacity(n),
            Vec::with_capacity(n),
            Vec::with_capacity(n),
        );
        for _ in 0..n {
            let s = Instant::now();
            reject(&shape_b);
            tb.push(s.elapsed().as_nanos() as u64);
            let s = Instant::now();
            reject(&shape_d);
            td.push(s.elapsed().as_nanos() as u64);
            let s = Instant::now();
            reject(&shape_b);
            tb2.push(s.elapsed().as_nanos() as u64);
        }
        let med_b = timing_median_ns(tb);
        let med_d = timing_median_ns(td);
        let med_b2 = timing_median_ns(tb2);

        let cross_gap = (med_b as i64 - med_d as i64).unsigned_abs();
        let control_gap = (med_b as i64 - med_b2 as i64).unsigned_abs();
        eprintln!(
            "decide_inbound reject timing: med_b={med_b}ns med_d={med_d}ns med_b2={med_b2}ns \
             cross_gap={cross_gap}ns control_gap={control_gap}ns"
        );

        // Generous, self-normalized bound: the cross-shape gap must not exceed a
        // large multiple of the same-shape noise floor, with an absolute slack
        // floor so a near-zero control_gap cannot make this spuriously strict.
        let slack = (med_b.min(med_d) / 4)
            .max(control_gap.saturating_mul(6))
            .max(2_000);
        assert!(
            cross_gap <= slack,
            "rejection latency is grossly input-dependent: cross_gap={cross_gap}ns exceeds \
             slack={slack}ns (control_gap={control_gap}ns). A timing distinguisher between \
             reject shapes may have been introduced."
        );
    }

    // ====================================================================
    // dudect-style constant-time WALL-CLOCK proof of the inbound-reject path.
    //
    // The REJECT_DH_OPS counter tests above prove the X25519 OP COUNT is
    // input-independent (exactly 2 per reject shape). That is necessary but NOT
    // sufficient: it cannot see a data-dependent branch, cache pattern, or
    // memcmp/HKDF/HMAC timing step that runs *within* a fixed op count. This
    // section is the load-bearing measurement that closes that gap.
    //
    // Method (after Reparaz/Balasch/Verbauwhede, "Dude, is my code constant
    // time?", DATE 2017): for each ordered pair of reject shapes we collect
    // ~1e5–1e6 paired latency samples, accumulate them ONLINE (Welford — O(1)
    // memory, no million-element vectors), and compute a Welch two-sample
    // t-statistic. Per dudect we also evaluate a percentile-CROPPED variant that
    // discards the slow tail (scheduler/IRQ outliers that swamp the real signal)
    // and take the most significant |t| across crops.
    //
    // The gate is SELF-CALIBRATED: alongside every cross-shape pair we measure a
    // same-shape control (shape vs itself, two independent interleaved streams).
    // The control's |t| is the statistical noise floor of THIS run on THIS
    // runner. A cross-shape |t| is a real distinguisher only if it materially
    // exceeds the control. An absolute dudect floor (T_ABS) backstops the case
    // where the control itself is pathologically large. This is what makes the
    // test a hard gate that survives shared CI runners instead of an advisory.
    // ====================================================================

    /// Online (Welford) accumulator: streaming mean + variance over an unbounded
    /// number of samples in O(1) memory. Used so the t-test never materialises a
    /// million-element vector per shape.
    #[cfg(test)]
    #[derive(Clone, Default)]
    struct WelfordAcc {
        n: u64,
        mean: f64,
        m2: f64,
    }

    #[cfg(test)]
    impl WelfordAcc {
        fn push(&mut self, x: f64) {
            self.n += 1;
            let delta = x - self.mean;
            self.mean += delta / self.n as f64;
            let delta2 = x - self.mean;
            self.m2 += delta * delta2;
        }
        /// Sample variance (n-1 denominator). 0.0 if fewer than 2 samples.
        fn variance(&self) -> f64 {
            if self.n < 2 {
                0.0
            } else {
                self.m2 / (self.n - 1) as f64
            }
        }
    }

    /// Welch's two-sample t-statistic for unequal variances/sizes:
    ///   t = (mean_a - mean_b) / sqrt(var_a/n_a + var_b/n_b)
    /// Returns 0.0 when the pooled standard error is zero (degenerate/identical
    /// constant streams) so the caller's |t| comparison stays well-defined.
    #[cfg(test)]
    fn welch_t(a: &WelfordAcc, b: &WelfordAcc) -> f64 {
        if a.n < 2 || b.n < 2 {
            return 0.0;
        }
        let se2 = a.variance() / a.n as f64 + b.variance() / b.n as f64;
        if se2 <= 0.0 {
            return 0.0;
        }
        (a.mean - b.mean) / se2.sqrt()
    }

    /// META-TEST (deterministic teeth for the t-statistic itself): Welch's t must
    /// be ~0 for two draws of the same distribution and large for a clearly
    /// shifted one. Pure arithmetic on synthetic data — fast, never flaky — so a
    /// green dudect result below is not resting on a broken statistic.
    #[test]
    fn welch_t_statistic_is_non_vacuous() {
        // Two interleaved halves of one ramp: same mean -> |t| small.
        let (mut a, mut a2) = (WelfordAcc::default(), WelfordAcc::default());
        for i in 0..2000u64 {
            let x = 1000.0 + (i % 11) as f64;
            if i % 2 == 0 {
                a.push(x);
            } else {
                a2.push(x);
            }
        }
        let same = welch_t(&a, &a2).abs();
        assert!(
            same < 4.5,
            "same-distribution |t| must be small, got {same}"
        );

        // A shifted distribution (+50, same spread, same n) -> |t| huge.
        let (mut lo, mut hi) = (WelfordAcc::default(), WelfordAcc::default());
        for i in 0..2000u64 {
            lo.push(1000.0 + (i % 11) as f64);
            hi.push(1050.0 + (i % 11) as f64);
        }
        let shifted = welch_t(&lo, &hi).abs();
        assert!(
            shifted > 50.0,
            "a clear mean shift must produce a large |t|, got {shifted}"
        );
    }

    /// Self-calibrated Welch |t| ceiling for the dudect gate (item #4): the largest
    /// cross-shape |t| tolerated, given the SAME-run same-shape control |t| that is
    /// the per-runner statistical noise floor. Structured exactly like the physical
    /// mean-gap gate (`max(FLOOR, MULT × control)`):
    ///
    ///   allow = max(t_abs, t_mult × t_ctrl)
    ///
    /// This is what makes gating |t| robust despite |t| ∝ √n: cross and control are
    /// measured together at the SAME sample count in the SAME interleaved loop, so
    /// the √n inflation hits both equally and cancels in the ratio. A real
    /// data-dependent distinguisher (the µs-scale asymmetry this test exists to
    /// catch) blows the cross |t| into the thousands+ — orders of magnitude past the
    /// control — while the already-bounded sub-µs SNI-length residue keeps the cross
    /// |t| in the control's neighbourhood. The `t_abs` floor keeps the gate from
    /// tripping on pure ratio noise when the control |t| happens to be tiny.
    #[cfg(test)]
    fn dudect_t_allow(t_ctrl: f64, t_abs: f64, t_mult: f64) -> f64 {
        t_abs.max(t_mult * t_ctrl)
    }

    /// META-TEST (deterministic teeth for the |t| GATE itself, item #4): proves the
    /// self-calibrated |t| ceiling is non-vacuous — it REJECTS a gross statistical
    /// distinguisher (the kind a µs-scale timing regression produces) yet ACCEPTS a
    /// residue whose |t| tracks the control, and widens with a noisy control so it
    /// cannot false-positive on per-runner jitter. Pure arithmetic, never flaky, and
    /// compiled in every test build (not behind `--features dudect`), so the gate
    /// logic is guarded even when the slow measurement job does not run.
    #[test]
    fn dudect_t_gate_is_non_vacuous() {
        // The production defaults used by the dudect test below.
        let (t_abs, t_mult) = (1_000.0_f64, 10.0_f64);

        // A real distinguisher: cross |t| in the thousands against a quiet control
        // MUST be rejected (this is the µs-scale regression signature).
        let regression_t_cross = 6_000.0;
        let quiet_ctrl = 8.0;
        assert!(
            regression_t_cross > dudect_t_allow(quiet_ctrl, t_abs, t_mult),
            "a µs-scale distinguisher (|t| in the thousands) must exceed the gate"
        );

        // A constant-time-but-not-perfect residue: cross |t| a few tens, tracking a
        // similar control, MUST be accepted (no false positive on the SNI residue).
        assert!(
            45.0 <= dudect_t_allow(20.0, t_abs, t_mult),
            "a sub-µs residue whose |t| tracks the control must be within the gate"
        );

        // Self-calibration: a pathologically noisy control widens the allowance so a
        // proportionally-noisy cross does not trip purely on per-runner jitter.
        assert!(
            1_500.0 <= dudect_t_allow(200.0, t_abs, t_mult),
            "the gate must scale with the control noise floor (t_mult × t_ctrl)"
        );

        // Non-vacuous floor: when the control |t| is ~0, the absolute floor (not an
        // ill-defined ratio) is what bounds the cross |t| — and it is finite, so a
        // huge cross |t| is still caught.
        assert_eq!(
            dudect_t_allow(0.0, t_abs, t_mult),
            t_abs,
            "with a ~0 control the absolute floor governs the gate"
        );
        assert!(
            10_000.0 > dudect_t_allow(0.0, t_abs, t_mult),
            "the absolute floor must still reject a gross |t| when the control is ~0"
        );
    }

    /// Time a single `decide_connection_inbound` reject in nanoseconds. The result
    /// is discarded; only the latency matters. Marked #[inline(never)] so the
    /// optimiser cannot hoist or fold the call out of the timing loop.
    #[cfg(all(test, feature = "dudect"))]
    #[inline(never)]
    fn time_one_reject(record: &[u8], server_priv: &[u8; 32]) -> u64 {
        use std::time::Instant;
        let start = Instant::now();
        let decision =
            decide_connection_inbound(record, PSK, &[String::from("example.com")], server_priv);
        // Consume the result through a black box so it is observably used.
        std::hint::black_box(&decision);
        start.elapsed().as_nanos() as u64
    }

    /// dudect crop levels: keep the fastest P% of samples, discarding the slow
    /// tail where scheduler/IRQ noise dwarfs the (sub-ns) real signal. 100% = no
    /// crop. We report the most significant |t| across all crops, as dudect does.
    #[cfg(all(test, feature = "dudect"))]
    const DUDECT_CROPS: &[u64] = &[100, 90, 70, 50, 30];

    /// Run the dudect measurement for ONE ordered pair of byte records. Returns
    /// `(t_cross, t_control)`:
    ///   * `t_cross`   = max over crops of |Welch t(stream of `a`, stream of `b`)|
    ///   * `t_control` = max over crops of |Welch t(two interleaved streams of `a`)|
    ///
    /// Both are measured in the SAME interleaved loop so environmental drift hits
    /// them equally; the control is the per-run noise floor the gate calibrates
    /// against. Sampling order within each round is permuted by a deterministic,
    /// seeded RNG (dudect randomises class order to defeat systematic per-slot
    /// bias) — deterministic so the test is reproducible without wall-clock RNG.
    #[cfg(all(test, feature = "dudect"))]
    fn dudect_pair(a: &[u8], b: &[u8], server_priv: &[u8; 32], samples: usize) -> DudectPair {
        // Per-crop accumulators. Index 0 of each tuple is the "a"/"control-a"
        // stream, index 1 is the "b"/"control-a2" stream.
        let crops = DUDECT_CROPS.len();
        let mut cross: Vec<(WelfordAcc, WelfordAcc)> = vec![Default::default(); crops];
        let mut ctrl: Vec<(WelfordAcc, WelfordAcc)> = vec![Default::default(); crops];

        // Pass 1: warm caches/branch predictor for BOTH shapes and estimate the
        // per-crop latency cutoff from the combined a+b distribution, so cropping
        // is data-driven rather than a magic constant. A small reservoir keeps
        // this O(1)-ish without storing every warm-up sample.
        let warm = (samples / 20).clamp(2_000, 50_000);
        let mut reservoir: Vec<u64> = Vec::with_capacity(warm * 2);
        for _ in 0..warm {
            reservoir.push(time_one_reject(a, server_priv));
            reservoir.push(time_one_reject(b, server_priv));
        }
        reservoir.sort_unstable();
        // cutoff[c] = the P-th percentile latency for crop DUDECT_CROPS[c].
        let cutoffs: Vec<u64> = DUDECT_CROPS
            .iter()
            .map(|&p| {
                if p >= 100 {
                    u64::MAX
                } else {
                    let idx = ((reservoir.len() as u64 * p) / 100) as usize;
                    reservoir[idx.min(reservoir.len() - 1)]
                }
            })
            .collect();

        // Deterministic xorshift64* — seeded constant, no wall-clock entropy, so
        // the permutation of measurement order is reproducible across runs.
        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_bit = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng & 1 == 1
        };

        // Pass 2: interleaved paired sampling. Each round measures, in a
        // randomised order, one sample of `a` and one of `b` for the cross test,
        // plus two further independent `a` samples for the control. Feeding each
        // latency into every crop whose cutoff it satisfies.
        let feed = |accs: &mut [(WelfordAcc, WelfordAcc)], cutoffs: &[u64], slot: usize, x: u64| {
            for (acc, &cut) in accs.iter_mut().zip(cutoffs.iter()) {
                if x <= cut {
                    if slot == 0 {
                        acc.0.push(x as f64);
                    } else {
                        acc.1.push(x as f64);
                    }
                }
            }
        };

        for _ in 0..samples {
            // Cross pair: randomise whether `a` or `b` is timed first this round.
            if next_bit() {
                let xa = time_one_reject(a, server_priv);
                let xb = time_one_reject(b, server_priv);
                feed(&mut cross, &cutoffs, 0, xa);
                feed(&mut cross, &cutoffs, 1, xb);
            } else {
                let xb = time_one_reject(b, server_priv);
                let xa = time_one_reject(a, server_priv);
                feed(&mut cross, &cutoffs, 1, xb);
                feed(&mut cross, &cutoffs, 0, xa);
            }
            // Control pair: two independent `a` streams, same randomisation.
            if next_bit() {
                let c0 = time_one_reject(a, server_priv);
                let c1 = time_one_reject(a, server_priv);
                feed(&mut ctrl, &cutoffs, 0, c0);
                feed(&mut ctrl, &cutoffs, 1, c1);
            } else {
                let c1 = time_one_reject(a, server_priv);
                let c0 = time_one_reject(a, server_priv);
                feed(&mut ctrl, &cutoffs, 1, c1);
                feed(&mut ctrl, &cutoffs, 0, c0);
            }
        }

        let max_abs_t = |accs: &[(WelfordAcc, WelfordAcc)]| -> f64 {
            accs.iter()
                .map(|(x, y)| welch_t(x, y).abs())
                .fold(0.0_f64, f64::max)
        };
        // Absolute mean-latency gap (ns) on the UNCROPPED (crop 100%, index 0)
        // accumulators — the physical effect size, used as the second gate. Unlike
        // |t| (which ∝ √n and flags sub-ns structure at scale), this is invariant
        // to sample count, so it cleanly separates a µs-scale regression from the
        // sub-µs SNI-length residue.
        let mean_gap_ns = |accs: &[(WelfordAcc, WelfordAcc)]| -> f64 {
            let (a, b) = &accs[0];
            (a.mean - b.mean).abs()
        };
        DudectPair {
            t_cross: max_abs_t(&cross),
            t_ctrl: max_abs_t(&ctrl),
            mean_gap_cross_ns: mean_gap_ns(&cross),
            mean_gap_ctrl_ns: mean_gap_ns(&ctrl),
        }
    }

    /// Result of one `dudect_pair` measurement: the self-calibrated Welch |t|
    /// (statistical, √n-sensitive) and the absolute mean-latency gap in ns
    /// (physical effect size, sample-count-invariant), each with its same-shape
    /// control counterpart for self-normalisation.
    #[cfg(all(test, feature = "dudect"))]
    struct DudectPair {
        t_cross: f64,
        t_ctrl: f64,
        mean_gap_cross_ns: f64,
        mean_gap_ctrl_ns: f64,
    }

    /// LOAD-BEARING constant-time gate. For all three ordered pairs of the three
    /// attacker-reachable parseable reject shapes (no-key_share `B`,
    /// key_share+recover==None `R`, key_share+auth-fail `D`), the cross-shape
    /// latency must be indistinguishable from a same-shape control on BOTH a
    /// physical effect-size measure (absolute mean-latency gap, ns) AND a
    /// statistical measure (self-calibrated Welch |t|). A real data-dependent
    /// timing distinguisher between reject shapes turns this RED.
    ///
    /// Gated behind `--features dudect` (NOT #[ignore]): it is too slow for the
    /// default `cargo test`, but when built it is a hard, non-ignored gate so a
    /// regression cannot pass CI silently. The dedicated `dudect.yml` job runs it.
    /// Sample count: env `DUDECT_SAMPLES` (default 1e5; nightly sets 1e6).
    #[cfg(feature = "dudect")]
    #[test]
    fn rejection_path_timing_is_constant_dudect() {
        let server = X25519KeyPair::generate();

        // Minimum sample count for the gate to have statistical power. A tiny (or
        // zero) sample count would make the loop below run too few iterations for
        // the mean/variance to be meaningful — and `DUDECT_SAMPLES=0` would skip
        // sampling entirely, leaving the accumulators empty and the assertions
        // vacuously green. Reject anything below the floor LOUDLY rather than
        // silently clamping, so the load-bearing gate cannot be neutered via env.
        const MIN_DUDECT_SAMPLES: usize = 1_000;
        let samples: usize = match std::env::var("DUDECT_SAMPLES") {
            Ok(v) => {
                let n: usize = v
                    .parse()
                    .unwrap_or_else(|_| panic!("DUDECT_SAMPLES={v:?} is not a valid usize"));
                assert!(
                    n >= MIN_DUDECT_SAMPLES,
                    "DUDECT_SAMPLES={n} is below the {MIN_DUDECT_SAMPLES} floor; too few \
                     samples would make this load-bearing constant-time gate vacuous"
                );
                n
            }
            Err(_) => 100_000,
        };

        // The three parseable reject shapes, matching the REJECT_DH_OPS counter
        // tests' coverage exactly (B / recover==None / D).
        let shape_b = client_hello_fixture_no_key_share("example.com");
        let shape_r = client_hello_fixture_with_key_share_no_sni(&[0x66; 32]);
        let shape_d = client_hello_fixture_with_key_share("example.com", &[0x66; 32]);
        let shapes: [(&str, &[u8]); 3] = [
            ("B(no-key_share)", &shape_b),
            ("R(recover-None)", &shape_r),
            ("D(auth-fail)", &shape_d),
        ];

        // DECISION CRITERIA — physical effect size AND a self-calibrated |t|, both
        // self-calibrated against the same-run same-shape control (item #4). A pair
        // must pass BOTH gates.
        //
        // GATE 1 (physical, sample-count-invariant): the absolute mean-latency gap
        // (ns) between reject shapes, bounded against the same-run control gap. The
        // mean gap is the EFFECT SIZE and does NOT inflate at 1e6 samples. The
        // distinguisher this test exists to catch — the original ~93µs auth-fail
        // asymmetry — is µs-scale and blows this gate out by orders of magnitude;
        // the sub-µs residue that survives the constant-work replay (an
        // SNI-length-dependent HMAC cost of a few ns) sits far below it.
        //   phys_allow = max(PHYS_FLOOR_NS, PHYS_MULT × control_gap_ns)
        //
        // GATE 2 (statistical, self-calibrated): the Welch |t| is now GATED too, but
        // NOT against a fixed absolute threshold — that would be flaky, because at
        // 1e5–1e6 samples |t| ∝ √n flags even a constant-time path's few-ns residue
        // as "significant" and swings with per-run jitter (the dudect literature's
        // |t|>4.5 rule assumes a fixed, modest sample budget). Instead the cross |t|
        // is bounded against the SAME-RUN control |t|, which is measured at the SAME
        // sample count in the SAME interleaved loop — so the √n inflation and the
        // per-runner jitter hit both and cancel in the ratio:
        //   t_allow = max(T_ABS, T_MULT × control_t)
        // A real µs-scale distinguisher pushes the cross |t| into the thousands+
        // (orders of magnitude past control), so this gate has teeth; the bounded
        // sub-µs residue keeps the cross |t| in the control's neighbourhood, so it is
        // robust. The `T_ABS` floor keeps a tiny control |t| from turning pure ratio
        // noise into a false positive. `dudect_t_gate_is_non_vacuous` unit-tests this
        // decision directly. Tunable via env for the nightly job; defaults chosen so
        // the residue (few-ns → |t| ≲ 100 even at 1e6) is far under T_ABS while the
        // µs regression (|t| in the thousands) is far over it.
        let phys_floor_ns: f64 = env_f64("DUDECT_PHYS_FLOOR_NS", 3_000.0);
        let phys_mult: f64 = env_f64("DUDECT_PHYS_MULT", 8.0);
        let t_abs: f64 = env_f64("DUDECT_T_ABS", 1_000.0);
        let t_mult: f64 = env_f64("DUDECT_T_MULT", 10.0);

        for i in 0..shapes.len() {
            for j in 0..shapes.len() {
                if i == j {
                    continue;
                }
                let (na, a) = shapes[i];
                let (nb, b) = shapes[j];
                let r = dudect_pair(a, b, &server.private, samples);
                let phys_allow = phys_floor_ns.max(phys_mult * r.mean_gap_ctrl_ns);
                let t_allow = dudect_t_allow(r.t_ctrl, t_abs, t_mult);
                eprintln!(
                    "dudect {na} vs {nb}: mean_gap={:.0}ns (ctrl {:.0}ns, allow {:.0}ns) \
                     |t|={:.2} (ctrl {:.2}, allow {:.2}) samples={samples}",
                    r.mean_gap_cross_ns,
                    r.mean_gap_ctrl_ns,
                    phys_allow,
                    r.t_cross,
                    r.t_ctrl,
                    t_allow,
                );
                assert!(
                    r.mean_gap_cross_ns <= phys_allow,
                    "TIMING DISTINGUISHER ({na} vs {nb}): mean latency gap {:.0}ns \
                     exceeds allow {:.0}ns (control {:.0}ns, samples={samples}, \
                     diag |t|={:.2}). The inbound-reject path has a µs-scale data-\
                     dependent latency the X25519 op-count guard cannot see — the \
                     anti-active-probing argument is breached.",
                    r.mean_gap_cross_ns,
                    phys_allow,
                    r.mean_gap_ctrl_ns,
                    r.t_cross,
                );
                assert!(
                    r.t_cross <= t_allow,
                    "TIMING DISTINGUISHER ({na} vs {nb}): Welch |t|={:.2} exceeds the \
                     self-calibrated allow {:.2} (control |t|={:.2}, T_ABS={t_abs}, \
                     T_MULT={t_mult}, mean_gap={:.0}ns, samples={samples}). The cross-\
                     shape latency is statistically distinguishable from the same-shape \
                     control by orders of magnitude past per-run noise.",
                    r.t_cross,
                    t_allow,
                    r.t_ctrl,
                    r.mean_gap_cross_ns,
                );
            }
        }
    }

    /// Parse an `f64` from an env var, falling back to `default` when unset/invalid.
    #[cfg(all(test, feature = "dudect"))]
    fn env_f64(key: &str, default: f64) -> f64 {
        std::env::var(key)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// L-7: a Verified PX1P ack with no retained connection must map to HardFail
    /// (reset), not silently stay on TCP, so the carrier choice cannot desync from
    /// the client (which has already committed its relay to QUIC).
    #[test]
    fn udp_retention_decision_verified_without_conn_is_hard_fail() {
        use crate::protocol::command::UdpProbeStatus;
        assert_eq!(
            udp_retention_decision(Some(UdpProbeStatus::Verified), true),
            UdpRetentionDecision::Retain
        );
        assert_eq!(
            udp_retention_decision(Some(UdpProbeStatus::Verified), false),
            UdpRetentionDecision::HardFail,
        );
        assert_eq!(
            udp_retention_decision(Some(UdpProbeStatus::Unreachable), false),
            UdpRetentionDecision::StayOnTcp
        );
        assert_eq!(
            udp_retention_decision(Some(UdpProbeStatus::Unreachable), true),
            UdpRetentionDecision::StayOnTcp
        );
        assert_eq!(
            udp_retention_decision(Some(UdpProbeStatus::Failed), true),
            UdpRetentionDecision::StayOnTcp
        );
        assert_eq!(
            udp_retention_decision(None, true),
            UdpRetentionDecision::StayOnTcp
        );
        assert_eq!(
            udp_retention_decision(None, false),
            UdpRetentionDecision::StayOnTcp
        );
    }

    #[tokio::test]
    async fn udp_probe_deadline_closes_peer_that_never_opens_bidi() {
        use crate::transport::udp::{h3, test_support::loopback_pair};

        let (_server_ep, _client_ep, client_conn, server_conn) = loopback_pair().await;
        let server_observer = server_conn.clone();
        let deadline = Instant::now() + Duration::from_secs(1);
        let server = tokio::spawn(async move {
            serve_probed_quic_on_conn(server_conn, PSK, &[0x61; 16], 0, deadline).await
        });
        // Receiving SETTINGS proves negotiation has passed the carrier handoff
        // and opened the server control stream. The client never opens a bidi.
        timeout(
            Duration::from_secs(5),
            h3::read_peer_h3_settings(&client_conn),
        )
        .await
        .expect("server opened its H3 control stream")
        .unwrap();

        let result = timeout_at(deadline + Duration::from_secs(1), server)
            .await
            .expect("missing bidi must not escape the negotiation deadline")
            .unwrap();
        assert!(
            result.is_none(),
            "timed-out negotiation must not retain QUIC"
        );
        assert!(server_observer.is_closed(), "timeout must close QUIC");
        timeout(
            Duration::from_secs(5),
            crate::transport::udp::endpoint::conn_closed(&client_conn),
        )
        .await
        .expect("peer must observe the explicit QUIC close");
    }

    #[tokio::test]
    async fn udp_probe_deadline_closes_peer_that_withholds_settings() {
        use crate::transport::udp::{
            h3,
            probe::{probe_client_over_bidi, ProbeOutcome},
            test_support::loopback_pair,
        };

        let (_server_ep, _client_ep, client_conn, server_conn) = loopback_pair().await;
        let server_observer = server_conn.clone();
        let offer_id = [0x62; 16];
        let deadline = Instant::now() + Duration::from_secs(1);
        let server = tokio::spawn(async move {
            serve_probed_quic_on_conn(server_conn, PSK, &offer_id, 0, deadline).await
        });
        // Materialize the client's control stream, but send no SETTINGS frame.
        let mut incomplete_control = client_conn.open_uni();
        incomplete_control.write_all(&[0]).await.unwrap();
        let (mut send, mut recv) = client_conn.open_bi();
        let outcome = probe_client_over_bidi(
            &client_conn,
            &mut send,
            &mut recv,
            "localhost",
            PSK,
            &offer_id,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, ProbeOutcome::Verified { .. }));
        h3::read_peer_h3_settings(&client_conn).await.unwrap();
        let mut encoder = timeout(Duration::from_secs(5), client_conn.accept_uni())
            .await
            .expect("server reached the SETTINGS verification phase")
            .unwrap();
        assert_eq!(encoder.read_u8().await.unwrap(), 2);

        let result = timeout_at(deadline + Duration::from_secs(1), server)
            .await
            .expect("missing SETTINGS must not escape the original deadline")
            .unwrap();
        assert!(result.is_none());
        assert!(server_observer.is_closed(), "timeout must close QUIC");
        timeout(
            Duration::from_secs(5),
            crate::transport::udp::endpoint::conn_closed(&client_conn),
        )
        .await
        .expect("peer must observe the explicit QUIC close");
    }

    #[tokio::test]
    async fn udp_probe_deadline_retains_a_completed_negotiation() {
        use crate::transport::udp::{
            h3,
            probe::{probe_client_over_bidi, ProbeOutcome},
            test_support::loopback_pair,
        };

        let (_server_ep, _client_ep, client_conn, server_conn) = loopback_pair().await;
        let offer_id = [0x63; 16];
        let server = serve_probed_quic_on_conn(
            server_conn,
            PSK,
            &offer_id,
            0,
            Instant::now() + Duration::from_secs(5),
        );
        let client = async {
            let control = h3::open_h3_control_stream(&client_conn).await.unwrap();
            let (mut send, mut recv) = client_conn.open_bi();
            let outcome = probe_client_over_bidi(
                &client_conn,
                &mut send,
                &mut recv,
                "localhost",
                PSK,
                &offer_id,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let encoder = h3::open_h3_encoder_stream(&client_conn).await.unwrap();
            (outcome, control, encoder, send, recv)
        };
        let (probed, (outcome, _control, _encoder, _send, _recv)) =
            timeout(Duration::from_secs(5), async {
                tokio::join!(server, client)
            })
            .await
            .expect("normal H3 negotiation completes within its budget");
        assert!(matches!(outcome, ProbeOutcome::Verified { .. }));
        let probed = probed.expect("a complete negotiation retains QUIC");
        assert!(!probed.conn.is_closed());
        probed.conn.close(0u32.into(), b"test-done");
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP + UDP sockets and the shared carrier injector"]
    async fn udp_ack_failure_closes_quic_and_releases_offer() {
        use crate::protocol::command::{
            UdpOffer, UdpProbeAck, UdpProbeStatus, UdpRequest, UDP_NEGOTIATION_VERSION,
        };
        use crate::tls::quic::{AcceptAnyServerCert, ClientConfig, QuicMarkerConfig};
        use crate::transport::udp::{
            h3,
            probe::{probe_client_over_bidi, ProbeOutcome},
            quic::{endpoint::Endpoint, packet::ConnectionId},
            stable::offer_dcid,
        };

        // Serial with other injector-based integration tests. Restore the prior
        // carrier even if a regression makes one of the assertions panic.
        struct RestoreCarrier(Option<Arc<crate::transport::udp::stable::QuicCarrier>>);
        impl Drop for RestoreCarrier {
            fn drop(&mut self) {
                set_quic_carrier_for_test(self.0.take());
            }
        }
        let _restore = RestoreCarrier(SERVER_QUIC_CARRIER.lock().unwrap().clone());

        for invalid_tls in [true, false] {
            let (fallback_addr, fallback_task) = spawn_server_hello_fallback().await;
            let server_keys = X25519KeyPair::generate();
            let identity_keys = identity::keypair();
            let replay_dir = tempfile::tempdir().unwrap();
            let config = authenticated_server_config(
                fallback_addr,
                &server_keys,
                &identity_keys,
                replay_dir.path().join("replay.cache"),
            );
            let carrier = build_quic_carrier_for_test(&config, PSK).await.unwrap();
            set_quic_carrier_for_test(Some(carrier.clone()));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let traffic = TrafficConfig::default();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let udp = UdpConfig {
                    enabled: true,
                    probe_timeout_ms: 5_000,
                    ..UdpConfig::default()
                };
                handle_connection(tcp, &config, traffic, &udp, PSK).await
            });
            let (mut tcp, mut session, mut rng) = open_authenticated_data_session(
                addr,
                &server_keys,
                &identity_keys.public,
                &X25519KeyPair::generate(),
                traffic,
            )
            .await;
            let request = UdpRequest {
                version: UDP_NEGOTIATION_VERSION,
            }
            .encode();
            tcp.write_all(&session.seal_payload(&request, &mut rng).unwrap())
                .await
                .unwrap();
            let mut offer_record = read_record(&mut tcp).await.unwrap();
            session
                .open_server_record_in_place(&mut offer_record)
                .unwrap();
            let offer = UdpOffer::decode(&offer_record).unwrap();

            let client = Endpoint::client("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            client.set_default_client_config(Arc::new(
                ClientConfig::new(Arc::new(AcceptAnyServerCert), vec![b"h3".to_vec()]).with_marker(
                    QuicMarkerConfig {
                        psk: Zeroizing::new(PSK.to_vec()),
                        server_static_public: server_keys.public,
                    },
                ),
            ));
            let conn = client
                .connect_with_dcid(
                    carrier.local_addr().unwrap(),
                    "example.com",
                    ConnectionId::new(&offer_dcid(&offer.offer_id)),
                )
                .await
                .unwrap();
            let _control = h3::open_h3_control_stream(&conn).await.unwrap();
            let (mut send, mut recv) = conn.open_bi();
            let probe = probe_client_over_bidi(
                &conn,
                &mut send,
                &mut recv,
                "example.com",
                PSK,
                &offer.offer_id,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(matches!(probe, ProbeOutcome::Verified { .. }));
            let _encoder = h3::open_h3_encoder_stream(&conn).await.unwrap();

            if invalid_tls {
                // The real TCP record reader rejects the oversized TLS length
                // with InvalidData, which is not one of its clean-close errors.
                tcp.write_all(&[0x17, 0x03, 0x03, 0xff, 0xff])
                    .await
                    .unwrap();
            } else {
                let ack = UdpProbeAck {
                    offer_id: offer.offer_id,
                    status: UdpProbeStatus::Verified,
                    rtt_micros: 0,
                }
                .encode();
                let mut corrupt = session.seal_payload(&ack, &mut rng).unwrap();
                *corrupt.last_mut().unwrap() ^= 1;
                tcp.write_all(&corrupt).await.unwrap();
            }
            let error = timeout(Duration::from_secs(5), server)
                .await
                .expect("failed PX1P must release the authenticated session")
                .unwrap()
                .unwrap_err();
            if invalid_tls {
                assert!(matches!(error, HandshakeServerError::Io(ref err)
                    if err.kind() == io::ErrorKind::InvalidData));
            } else {
                assert!(matches!(
                    error,
                    HandshakeServerError::DataRecord(DataRecordError::Aead(_))
                ));
            }
            timeout(
                Duration::from_secs(5),
                crate::transport::udp::endpoint::conn_closed(&conn),
            )
            .await
            .expect("PX1P failure must explicitly close the successfully probed QUIC peer");
            assert_eq!(carrier.pending_offers_for_test(), 0);
            fallback_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn accept_probed_quic_pins_to_authenticated_peer_ip() {
        let server_ep = crate::transport::udp::endpoint::bind_server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            "localhost",
        )
        .await
        .expect("bind server endpoint");
        let server_addr = server_ep.local_addr().unwrap();

        // A loopback client connects (source IP 127.0.0.1). Establish it FIRST and
        // assert the QUIC handshake actually completes, so the rejection below is
        // proven to be the L-6 source-IP filter and not a failed/incomplete connect.
        let client_ep = crate::transport::udp::endpoint::bind_client_endpoint_accept_any(
            "127.0.0.1:0".parse().unwrap(),
        )
        .await
        .expect("bind client endpoint");
        let _client_conn = client_ep
            .connect(server_addr, "localhost")
            .await
            .expect("loopback client completes the QUIC handshake (reaches the server)");

        // Expect a DIFFERENT source IP (TEST-NET-3) than the loopback connector, so
        // the now-established connection is declined (L-6 source-IP filter) and NO
        // connection is accepted within the budget.
        let offer_id = [7_u8; 16];
        let accepted = tokio::time::timeout(
            Duration::from_millis(300),
            accept_probed_quic_from_peer(
                &server_ep,
                Some("203.0.113.1".parse().unwrap()),
                PSK,
                &offer_id,
                0,
                Instant::now() + Duration::from_millis(300),
            ),
        )
        .await;
        assert!(
            matches!(accepted, Err(_) | Ok(None)),
            "a connector from a non-authenticated source IP must not be accepted",
        );
    }

    #[test]
    fn falls_back_on_unauthorized_sni() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let auth_key = *derive_client_auth_key(PSK, &client.private, &server.public).unwrap();
        let record = masked_authed_client_hello(
            &server.private,
            &client.public,
            &[0x44_u8; 32],
            "example.com",
            &auth_key,
            1_700_000_001,
        );

        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("allowed.com")],
            &server.private,
        )
        .unwrap();

        assert_eq!(
            decision,
            InboundDecision::Fallback(FallbackReason::UnauthorizedSni(String::from("example.com")))
        );
    }

    #[test]
    fn authorized_sni_matching_is_case_insensitive() {
        let client = X25519KeyPair::generate();
        let server = X25519KeyPair::generate();
        let auth_key = *derive_client_auth_key(PSK, &client.private, &server.public).unwrap();
        let record = masked_authed_client_hello(
            &server.private,
            &client.public,
            &[0x44_u8; 32],
            "Example.COM",
            &auth_key,
            1_700_000_001,
        );

        let decision = decide_inbound(
            &record,
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();

        match decision {
            InboundDecision::Authenticated(hello) => {
                assert_eq!(hello.sni, "Example.COM");
                assert_eq!(hello.x25519_key_share, client.public);
            }
            other => panic!("unexpected decision: {other:?}"),
        }
    }

    #[test]
    fn malformed_probe_falls_back_instead_of_closing() {
        let server = X25519KeyPair::generate();
        let decision = decide_inbound(
            b"not a TLS ClientHello",
            PSK,
            &[String::from("example.com")],
            &server.private,
        )
        .unwrap();

        assert_eq!(
            decision,
            InboundDecision::Fallback(FallbackReason::AuthFailed)
        );
    }

    #[test]
    fn resolve_connect_target_decodes_explicit_request() {
        let request = ConnectRequest {
            host: "2001:db8::1".to_owned(),
            port: 443,
            initial_payload: b"hello".to_vec(),
        };

        let mut encoded = request.encode().unwrap();
        let (target, source, initial_payload) = resolve_connect_target(&mut encoded, None).unwrap();

        assert_eq!(target, "[2001:db8::1]:443");
        assert_eq!(source, TargetSource::ClientChosen);
        assert_eq!(initial_payload, b"hello");
    }

    #[test]
    fn resolve_connect_target_honors_fixed_target_for_connect_request() {
        let request = ConnectRequest {
            host: "2001:db8::1".to_owned(),
            port: 443,
            initial_payload: b"hello".to_vec(),
        };

        let mut encoded = request.encode().unwrap();
        let (target, source, initial_payload) =
            resolve_connect_target(&mut encoded, Some("target.example:443")).unwrap();

        assert_eq!(target, "target.example:443");
        // A fixed target overrides the client request and is operator-chosen.
        assert_eq!(source, TargetSource::OperatorFixed);
        assert_eq!(initial_payload, b"hello");
    }

    #[test]
    fn resolve_connect_target_uses_fixed_target_for_raw_payload() {
        let mut raw = *b"GET / HTTP/1.1\r\n\r\n";
        let (target, source, initial_payload) =
            resolve_connect_target(&mut raw, Some("target.example:443")).unwrap();

        assert_eq!(target, "target.example:443");
        assert_eq!(source, TargetSource::OperatorFixed);
        assert_eq!(initial_payload, b"GET / HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn resolve_connect_target_requires_fixed_target_for_raw_payload() {
        let mut raw = *b"raw";
        assert!(matches!(
            resolve_connect_target(&mut raw, None).unwrap_err(),
            HandshakeServerError::MissingConnectTarget
        ));
    }

    #[test]
    fn resolve_connect_target_rejects_malformed_connect_request() {
        let mut encoded = Vec::new();
        encoded.extend_from_slice(b"PX1C");
        encoded.extend_from_slice(&0_u16.to_be_bytes());

        assert!(matches!(
            resolve_connect_target(&mut encoded, Some("target.example:443")).unwrap_err(),
            HandshakeServerError::ConnectRequest(ConnectRequestError::EmptyHost)
        ));
    }

    #[test]
    fn client_selected_egress_policy_denies_private_addresses() {
        let denied = [
            "127.0.0.1:80",
            "0.1.2.3:80",
            "10.0.0.1:80",
            "172.16.0.1:80",
            "192.168.0.1:80",
            "192.0.2.1:80",
            "198.18.0.1:80",
            "198.51.100.1:80",
            "203.0.113.1:80",
            "240.0.0.1:80",
            "169.254.169.254:80",
            "168.63.129.16:80",
            "[::ffff:168.63.129.16]:80",
            "[64:ff9b::a83f:8110]:80",
            "100.64.0.1:80",
            "[::1]:80",
            "[fc00::1]:80",
            "[fd00::1]:80",
            "[fe80::1]:80",
            "[febf::1]:80",
            "[fec0::1]:80",
            "[feff:ffff::1]:80",
            "[2001:db8::1]:80",
            "[2001::1]:80",
            "[2002:c000:0201::1]:80",
        ];

        for target in denied {
            let addr: SocketAddr = target.parse().unwrap();
            assert!(
                validate_public_target_addrs(&[addr]).is_err(),
                "{target} should be denied"
            );
        }
    }

    #[test]
    fn client_selected_egress_policy_allows_public_addresses() {
        let allowed = [
            "93.184.216.34:443",
            "168.63.129.15:443",
            "168.63.129.17:443",
            "[::ffff:168.63.129.17]:443",
            "[2606:2800:220:1:248:1893:25c8:1946]:443",
        ];

        for target in allowed {
            let addr: SocketAddr = target.parse().unwrap();
            validate_public_target_addrs(&[addr]).unwrap();
        }
    }

    #[test]
    fn configured_nat64_prefixes_screen_every_rfc6052_layout() {
        // Explicit RFC 6052 layouts: private destinations carry public-looking
        // suffixes, and public destinations carry private-looking suffixes.
        let cases = [
            (
                "2606:4700::/32",
                "2606:4700:a00:1:0:0:5db8:d822",
                "2606:4700:5db8:d822:0:0:0:1",
            ),
            (
                "2606:4700:1200::/40",
                "2606:4700:120a:0:1:0:5db8:d822",
                "2606:4700:125d:b8d8:22:0:0:1",
            ),
            (
                "2606:4700:1234::/48",
                "2606:4700:1234:a00:0:100:5db8:d822",
                "2606:4700:1234:5db8:d8:2200:0:1",
            ),
            (
                "2606:4700:1234:5600::/56",
                "2606:4700:1234:560a:0:1:5db8:d822",
                "2606:4700:1234:565d:b8:d822:0:1",
            ),
            (
                "2606:4700:1234:5678::/64",
                "2606:4700:1234:5678:a:0:100:abcd",
                "2606:4700:1234:5678:5d:b8d8:2200:1",
            ),
            (
                "2606:4700:1234:5678:9abc:def0::/96",
                "2606:4700:1234:5678:9abc:def0:a00:1",
                "2606:4700:1234:5678:9abc:def0:5db8:d822",
            ),
            (
                "64:ff9b:1:fffe::/96",
                "64:ff9b:1:fffe::a00:1",
                "64:ff9b:1:fffe::5db8:d822",
            ),
        ];
        for (prefix, private, public) in cases {
            let prefix: Nat64Prefix = prefix.parse().unwrap();
            let private: Ipv6Addr = private.parse().unwrap();
            let public: Ipv6Addr = public.parse().unwrap();
            assert_eq!(
                prefix.embedded_ipv4(private),
                Some(Ipv4Addr::new(10, 0, 0, 1))
            );
            assert_eq!(
                prefix.embedded_ipv4(public),
                Some(Ipv4Addr::new(93, 184, 216, 34))
            );
            let private = SocketAddr::new(IpAddr::V6(private), 443);
            let public = SocketAddr::new(IpAddr::V6(public), 443);
            assert!(
                validate_public_target_addrs_with_nat64(&[public, private], &[prefix]).is_err()
            );
            validate_public_target_addrs_with_nat64(&[public], &[prefix]).unwrap();
            assert_eq!(prefix.embedded_ipv4("2607:4700::1".parse().unwrap()), None);
        }
    }

    #[test]
    fn configured_nat64_prefix_preserves_native_and_embedded_denials() {
        let prefix: Nat64Prefix = "64:ff9b:1:fffe::/96".parse().unwrap();
        for denied in [
            "10.0.0.1:443",
            "168.63.129.16:443",
            "[::ffff:10.0.0.1]:443",
            "[::ffff:168.63.129.16]:443",
            "[64:ff9b:1:fffe::a9fe:a9fe]:443",
            "[64:ff9b:1:fffe::a83f:8110]:443",
        ] {
            let address = denied.parse().unwrap();
            assert!(
                validate_public_target_addrs_with_nat64(&[address], &[prefix]).is_err(),
                "{denied}"
            );
        }
        // A configured public IPv4 embedding cannot override a native IPv6
        // exclusion, even when that configured prefix matches exactly.
        for (prefix, address) in [
            ("fd00::/96", "fd00::5db8:d822"),
            ("fe80::/96", "fe80::5db8:d822"),
            ("fec0::/96", "fec0::5db8:d822"),
        ] {
            let prefix: Nat64Prefix = prefix.parse().unwrap();
            let address = address.parse().unwrap();
            assert_eq!(
                prefix.embedded_ipv4(address),
                Some(Ipv4Addr::new(93, 184, 216, 34))
            );
            assert!(validate_public_target_addrs_with_nat64(
                &[SocketAddr::new(IpAddr::V6(address), 443)],
                &[prefix]
            )
            .is_err());
        }
        // All explicit matching layouts retain their denials. Only an implicit
        // built-in layout yields to the operator's configured interpretation.
        let broad: Nat64Prefix = "64:ff9b:1::/48".parse().unwrap();
        let public = "[64:ff9b:1:fffe::5db8:d822]:443".parse().unwrap();
        for prefixes in [[prefix, broad], [broad, prefix]] {
            assert!(validate_public_target_addrs_with_nat64(&[public], &prefixes).is_err());
        }
    }

    #[test]
    fn client_selected_egress_policy_rejects_any_denied_dns_result() {
        let addrs = [
            "93.184.216.34:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ];

        assert!(matches!(
            validate_public_target_addrs(&addrs).unwrap_err(),
            HandshakeServerError::OutboundTargetDenied
        ));
    }

    #[test]
    fn egress_policy_denies_embedded_and_nat64_ipv6() {
        // v4-mapped private (::ffff:10.0.0.1)
        let v4_mapped_private = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001));
        // v4-compatible private (::10.0.0.1) — only caught by to_ipv4(), not to_ipv4_mapped()
        let v4_compatible_private = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x0a00, 0x0001));
        // NAT64 well-known prefix wrapping a PRIVATE v4 (64:ff9b::10.0.0.1): the
        // embedded low-32-bit IPv4 is re-screened, so a NAT64-tunnelled private
        // destination is denied (a public-v4 NAT64 target is allowed — covered by
        // the dedicated NAT64 embedding test).
        let nat64_private = IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001));
        for denied in [
            v4_mapped_private,
            v4_compatible_private,
            nat64_private,
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            assert!(
                is_denied_outbound_ip(denied),
                "expected {denied} to be denied"
            );
        }

        // A global unicast IPv6 address must still be allowed.
        let public_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946,
        ));
        assert!(!is_denied_outbound_ip(public_v6));
    }

    #[tokio::test(start_paused = true)]
    async fn mux_session_idle_tracks_upload_and_download_without_cover() {
        struct RecordingWriter(mpsc::Sender<usize>);
        impl LegWriter for RecordingWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                self.0.send(bytes.len()).await.unwrap();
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
        let context = ServerMuxContext {
            fixed_data_target: None,
            allowed_targets: &[],
            nat64_prefixes: &[],
            timing: TimingProfile::from_config(traffic),
            cover: CoverTrafficProfile::from_config(traffic),
            chunk_size: max_plaintext_len(0),
            max_streams: 1,
            admission: None,
            cid: 1,
            target_write_timeout: idle,
            idle_timeout: idle,
        };
        assert!(!context.cover.is_enabled());
        for (upload_only, kind) in [
            (true, MuxFrameKind::Data),
            (false, MuxFrameKind::Data),
            (true, MuxFrameKind::Cover),
        ] {
            let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
            let (downlink, scheduler) = server_mux_downlink(1);
            let stream = downlink.register(1).await.unwrap();
            let payload_pool = MuxPayloadPool::with_capacity(1024);
            let (mut peer_write, reader_io) = tokio::io::duplex(4096);
            let reader_codec = codec();
            let writer_codec = codec();
            let reader_pool = payload_pool.clone();
            let reader_activity = activity.clone();
            let reader = tokio::spawn(async move {
                let mut client_records = TcpLegReader::buffered(reader_io);
                server_mux_client_reader_loop(
                    &mut client_records,
                    reader_codec,
                    downlink,
                    Vec::new(),
                    context,
                    reader_pool,
                    reader_activity,
                )
                .await
            });
            let (written_tx, mut written_rx) = mpsc::channel(4);
            let writer = tokio::spawn(async move {
                let mut writer = RecordingWriter(written_tx);
                server_mux_writer_loop(
                    &mut writer,
                    writer_codec,
                    scheduler,
                    context.cover,
                    1,
                    payload_pool,
                    idle,
                    activity,
                    TcpMuxRecordProfile::Off,
                )
                .await
            });
            let mut peer_seal = codec();
            tokio::task::yield_now().await;
            let rounds = if kind == MuxFrameKind::Cover { 1 } else { 5 };
            for _ in 0..rounds {
                tokio::time::advance(Duration::from_millis(60)).await;
                if upload_only {
                    let frame = MuxFrame {
                        stream_id: if kind == MuxFrameKind::Cover { 0 } else { 1 },
                        kind,
                        payload: if kind == MuxFrameKind::Cover {
                            Vec::new()
                        } else {
                            b"payload".to_vec()
                        },
                    };
                    let record = peer_seal
                        .seal(&frame.encode().unwrap(), &mut StdRng::seed_from_u64(7))
                        .unwrap();
                    peer_write.write_all(&record).await.unwrap();
                } else {
                    stream
                        .send(MuxFrameKind::Data, b"payload".to_vec())
                        .await
                        .unwrap();
                    let plaintext_len = MuxFrame::encoded_len(b"payload".len()).unwrap();
                    assert_eq!(
                        written_rx.recv().await.unwrap(),
                        TLS_HEADER_LEN + plaintext_len + 18,
                        "default mux padding"
                    );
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

    #[tokio::test]
    async fn mux_substream_idle_tracks_upload_and_download() {
        let traffic = TrafficConfig::default();
        let idle = Duration::from_secs(10);
        for upload_only in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (downlink, mut scheduler) = server_mux_downlink(1);
            let stream = downlink.register(1).await.unwrap();
            scheduler.drain_control();
            let (_, mut frames) = scheduler.queues.pop_front().unwrap();
            let (upload_tx, upload_rx) = mpsc::channel(4);
            let task = tokio::spawn(server_mux_upstream_task(
                1,
                WipeOnDrop::new(
                    ConnectRequest {
                        host: "example.com".to_owned(),
                        port: 443,
                        initial_payload: Vec::new(),
                    }
                    .encode()
                    .unwrap(),
                ),
                upload_rx,
                stream,
                ServerMuxStreamContext {
                    fixed_data_target: Some(listener.local_addr().unwrap().to_string()),
                    allowed_targets: vec![],
                    nat64_prefixes: vec![],
                    timing: TimingProfile::from_config(traffic),
                    chunk_size: max_plaintext_len(0),
                    cid: 1,
                    target_write_timeout: idle,
                    idle_timeout: idle,
                },
                MuxPayloadPool::with_capacity(1024),
            ));
            let (mut target, _) = listener.accept().await.unwrap();
            tokio::time::pause();
            tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER / 2 + Duration::from_millis(1)).await;
            let ack = frames.recv().await.unwrap();
            assert_eq!(ack.kind, MuxFrameKind::Data);
            assert!(ack.payload.is_empty());
            tokio::task::yield_now().await;
            for _ in 0..5 {
                tokio::time::advance(Duration::from_secs(6)).await;
                // Real socket I/O runs with time resumed, so virtual-time
                // auto-advance cannot outrun the OS readiness notification.
                tokio::time::resume();
                if upload_only {
                    upload_tx.send(queued_upload(b"payload")).await.unwrap();
                    let mut bytes = [0_u8; 7];
                    target.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"payload");
                } else {
                    target.write_all(b"payload").await.unwrap();
                    let frame = frames.recv().await.unwrap();
                    assert_eq!(frame.kind, MuxFrameKind::Data);
                    assert_eq!(frame.payload, b"payload");
                }
                assert!(!task.is_finished(), "one-way target traffic must stay live");
                tokio::time::pause();
            }
            tokio::time::advance(idle + Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
            assert!(
                task.is_finished(),
                "silent target must release both directions"
            );
            task.await.unwrap();
            assert!(
                upload_tx.is_closed(),
                "idle teardown releases the upload receiver"
            );
            assert_eq!(frames.recv().await.unwrap().kind, MuxFrameKind::Fin);
            tokio::time::resume();
        }
    }

    async fn mux_receipt_channel(
        capacity: usize,
    ) -> (ServerMuxStreamTx, mpsc::Receiver<Charged<MuxFrame>>) {
        let (mut downlink, mut scheduler) = server_mux_downlink(1);
        downlink.stream_queue_depth = capacity;
        let stream = downlink.register(1).await.unwrap();
        scheduler.drain_control();
        let (_, frames) = scheduler.queues.pop_front().unwrap();
        (stream, frames.rx)
    }

    fn queued_upload(payload: &[u8]) -> Charged<WipeOnDrop> {
        Charged::new(WipeOnDrop::new(payload.to_vec()), None)
    }

    /// A loopback UDP echo the PX1A egress policy is told to allow.
    async fn spawn_udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        allow_udp_test_target(addr);
        let task = tokio::spawn(async move {
            let mut buf = vec![0_u8; 65_536];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let _ = socket.send_to(&buf[..n], peer).await;
            }
        });
        (addr, task)
    }

    fn udp_request(target: SocketAddr) -> WipeOnDrop {
        WipeOnDrop::new(
            UdpAssociateRequest {
                host: target.ip().to_string(),
                port: target.port(),
            }
            .encode()
            .unwrap(),
        )
    }

    fn udp_ctx(max_datagram: usize, idle: Duration) -> ServerMuxUdpContext {
        ServerMuxUdpContext {
            fixed_data_target: false,
            allowed_targets: vec![AllowedTarget::any()],
            nat64_prefixes: Vec::new(),
            max_datagram,
            cid: 1,
            idle: UdpAssociationIdle {
                default: idle,
                dns: idle,
            },
        }
    }

    async fn next_frame(frames: &mut mpsc::Receiver<Charged<MuxFrame>>) -> MuxFrame {
        timeout(Duration::from_secs(5), frames.recv())
            .await
            .expect("the association produced no frame in time")
            .expect("the association's queue closed early")
            .into_inner()
    }

    #[tokio::test]
    #[ignore = "requires loopback UDP sockets"]
    async fn udp_association_relays_both_ways_and_answers_client_fin_with_fin() {
        let (echo, echo_task) = spawn_udp_echo().await;
        let (stream, mut frames) = mux_receipt_channel(16).await;
        let (upload_tx, upload_rx) = mpsc::channel(8);
        let task = tokio::spawn(server_mux_udp_task(
            1,
            udp_request(echo),
            upload_rx,
            stream,
            udp_ctx(16_370, Duration::from_secs(60)),
            MuxPayloadPool::with_capacity(16_370),
        ));
        let status = next_frame(&mut frames).await;
        assert_eq!(status.kind, MuxFrameKind::Data);
        assert_eq!(
            UdpAssociateStatus::decode(&status.payload),
            Ok(UdpAssociateStatus::Accepted)
        );
        for datagram in [&b"one"[..], &[0xAB; 1200][..], &b"three"[..]] {
            upload_tx.send(queued_upload(datagram)).await.unwrap();
            let echoed = next_frame(&mut frames).await;
            assert_eq!(echoed.kind, MuxFrameKind::Data);
            assert_eq!(echoed.payload, datagram, "one DATA frame per datagram");
        }
        drop(upload_tx);
        assert_eq!(next_frame(&mut frames).await.kind, MuxFrameKind::Fin);
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        echo_task.abort();
    }

    #[tokio::test]
    async fn udp_association_with_a_fixed_data_target_resets_without_a_status() {
        let (stream, mut frames) = mux_receipt_channel(4).await;
        let (_upload_tx, upload_rx) = mpsc::channel(1);
        let mut ctx = udp_ctx(16_370, Duration::from_secs(60));
        ctx.fixed_data_target = true;
        server_mux_udp_task(
            1,
            udp_request("192.0.2.1:53".parse().unwrap()),
            upload_rx,
            stream,
            ctx,
            MuxPayloadPool::with_capacity(16),
        )
        .await;
        let frame = next_frame(&mut frames).await;
        assert_eq!(frame.kind, MuxFrameKind::Reset);
        assert!(frame.payload.is_empty());
        assert!(frames.try_recv().is_err(), "no status, no raw forwarding");
    }

    #[tokio::test]
    async fn udp_association_refuses_a_private_target_with_a_status_then_reset() {
        let (stream, mut frames) = mux_receipt_channel(4).await;
        let (_upload_tx, upload_rx) = mpsc::channel(1);
        server_mux_udp_task(
            1,
            udp_request("10.0.0.1:53".parse().unwrap()),
            upload_rx,
            stream,
            udp_ctx(16_370, Duration::from_secs(60)),
            MuxPayloadPool::with_capacity(16),
        )
        .await;
        let status = next_frame(&mut frames).await;
        assert_eq!(
            UdpAssociateStatus::decode(&status.payload),
            Ok(UdpAssociateStatus::Refused)
        );
        assert_eq!(next_frame(&mut frames).await.kind, MuxFrameKind::Reset);
    }

    #[tokio::test]
    async fn udp_association_resets_a_malformed_request() {
        let (stream, mut frames) = mux_receipt_channel(4).await;
        let (_upload_tx, upload_rx) = mpsc::channel(1);
        server_mux_udp_task(
            1,
            WipeOnDrop::new(b"PX1A\x00\x00".to_vec()),
            upload_rx,
            stream,
            udp_ctx(16_370, Duration::from_secs(60)),
            MuxPayloadPool::with_capacity(16),
        )
        .await;
        assert_eq!(next_frame(&mut frames).await.kind, MuxFrameKind::Reset);
    }

    #[tokio::test]
    #[ignore = "requires loopback UDP sockets"]
    async fn udp_association_ends_after_its_idle_bound() {
        let (echo, echo_task) = spawn_udp_echo().await;
        let (stream, mut frames) = mux_receipt_channel(4).await;
        let (_upload_tx, upload_rx) = mpsc::channel(1);
        let started = Instant::now();
        let task = tokio::spawn(server_mux_udp_task(
            1,
            udp_request(echo),
            upload_rx,
            stream,
            udp_ctx(16_370, Duration::from_millis(200)),
            MuxPayloadPool::with_capacity(16),
        ));
        assert_eq!(
            UdpAssociateStatus::decode(&next_frame(&mut frames).await.payload),
            Ok(UdpAssociateStatus::Accepted)
        );
        assert_eq!(next_frame(&mut frames).await.kind, MuxFrameKind::Fin);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(3),
            "idle expiry after {elapsed:?}"
        );
        task.await.unwrap();
        echo_task.abort();
    }

    #[tokio::test]
    #[ignore = "requires loopback UDP sockets"]
    async fn udp_association_drops_a_reply_larger_than_one_frame() {
        let (echo, echo_task) = spawn_udp_echo().await;
        let (stream, mut frames) = mux_receipt_channel(8).await;
        let (upload_tx, upload_rx) = mpsc::channel(8);
        let task = tokio::spawn(server_mux_udp_task(
            1,
            udp_request(echo),
            upload_rx,
            stream,
            udp_ctx(8, Duration::from_secs(60)),
            MuxPayloadPool::with_capacity(8),
        ));
        assert_eq!(
            UdpAssociateStatus::decode(&next_frame(&mut frames).await.payload),
            Ok(UdpAssociateStatus::Accepted)
        );
        // The echo of a 20-byte datagram cannot fit an 8-byte frame: dropped.
        upload_tx.send(queued_upload(&[7; 20])).await.unwrap();
        upload_tx.send(queued_upload(b"tiny")).await.unwrap();
        let frame = next_frame(&mut frames).await;
        assert_eq!(frame.payload, b"tiny", "only the fitting datagram arrives");
        drop(upload_tx);
        assert_eq!(next_frame(&mut frames).await.kind, MuxFrameKind::Fin);
        task.await.unwrap();
        echo_task.abort();
    }

    /// A PX1A Open must never reach the CONNECT path: with a fixed data_target
    /// that path would forward the request bytes raw to the operator's target.
    #[test]
    fn udp_associate_payload_is_classified_before_connect_resolution() {
        let request = udp_request("192.0.2.1:53".parse().unwrap());
        assert!(UdpAssociateRequest::has_magic(&request));
        let mut raw = request.to_vec();
        let (target, source, payload) =
            resolve_connect_target(&mut raw, Some("127.0.0.1:9")).unwrap();
        // This is exactly the raw-forward hazard the PX1A branch preempts.
        assert_eq!(target, "127.0.0.1:9");
        assert_eq!(source, TargetSource::OperatorFixed);
        assert_eq!(payload, request.as_slice());
    }

    #[tokio::test(start_paused = true)]
    async fn mux_receipt_first_data_fin_reset_suppress_fallback_without_dropping_later_frames() {
        for kind in [MuxFrameKind::Data, MuxFrameKind::Fin, MuxFrameKind::Reset] {
            let (stream, mut frames) = mux_receipt_channel(8).await;
            let (done, wait) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                with_mux_open_receipt(&stream, async {
                    stream
                        .send(
                            kind,
                            if kind == MuxFrameKind::Data {
                                b"first".to_vec()
                            } else {
                                Vec::new()
                            },
                        )
                        .await
                        .unwrap();
                    let _ = wait.await;
                    if kind == MuxFrameKind::Data {
                        stream
                            .send(MuxFrameKind::Data, b"later".to_vec())
                            .await
                            .unwrap();
                    }
                })
                .await;
            });
            let frame = frames.recv().await.unwrap().into_inner();
            assert_eq!(
                (frame.kind, frame.payload),
                (
                    kind,
                    if kind == MuxFrameKind::Data {
                        b"first".to_vec()
                    } else {
                        Vec::new()
                    }
                )
            );
            tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER).await;
            tokio::task::yield_now().await;
            assert!(
                frames.try_recv().is_err(),
                "a response already acknowledges Open"
            );
            done.send(()).unwrap();
            if kind == MuxFrameKind::Data {
                let later = frames.recv().await.unwrap();
                assert_eq!(later.payload, b"later");
            }
            task.await.unwrap();
            assert!(frames.try_recv().is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn mux_receipt_silent_operation_gets_one_absolute_deadline_receipt_and_continues() {
        let (stream, mut frames) = mux_receipt_channel(4).await;
        let deadline = stream.receipt_deadline;
        let (done, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            // A pending complete operation also covers DNS/connect and a target
            // waiting on an empty/partial preface, not just a blocked first read.
            with_mux_open_receipt(&stream, async {
                let _ = wait.await;
            })
            .await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(deadline - Instant::now() - Duration::from_millis(1)).await;
        assert!(frames.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(1)).await;
        let receipt = frames.recv().await.unwrap().into_inner();
        assert_eq!(
            (receipt.kind, receipt.payload),
            (MuxFrameKind::Data, Vec::new())
        );
        assert!(!task.is_finished());
        tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER * 10).await;
        tokio::task::yield_now().await;
        assert!(frames.try_recv().is_err(), "no periodic receipts");
        done.send(()).unwrap();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn mux_receipt_full_queue_does_not_block_upstream_and_cancelled_reservation_never_claims()
    {
        let (stream, mut frames) = mux_receipt_channel(1).await;
        // Reserve all capacity without publishing a frame/receipt.
        let occupied = stream.frames.clone().reserve_owned().await.unwrap();
        let sender = stream.clone();
        let cancelled_send =
            tokio::spawn(async move { sender.send(MuxFrameKind::Data, vec![1]).await });
        tokio::task::yield_now().await;
        assert!(!stream.first_publication.load(Ordering::Acquire));
        cancelled_send.abort();
        assert!(cancelled_send.await.unwrap_err().is_cancelled());
        assert!(!stream.first_publication.load(Ordering::Acquire));
        let (progress, progressed) = tokio::sync::oneshot::channel();
        let made_progress = Arc::new(AtomicBool::new(false));
        let observed_progress = made_progress.clone();
        let (done, wait) = tokio::sync::oneshot::channel::<()>();
        let task_stream = stream.clone();
        let task = tokio::spawn(async move {
            with_mux_open_receipt(&task_stream, async {
                let _ = progressed.await;
                observed_progress.store(true, Ordering::Release);
                let _ = wait.await;
            })
            .await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER / 2).await;
        tokio::task::yield_now().await;
        assert!(!stream.first_publication.load(Ordering::Acquire));
        progress.send(()).unwrap();
        tokio::task::yield_now().await;
        assert!(
            made_progress.load(Ordering::Acquire),
            "a receipt waiting on capacity must keep polling upstream"
        );
        assert!(!task.is_finished());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!stream.first_publication.load(Ordering::Acquire));
        drop(done);
        drop(occupied);
        // The cancelled reservation left capacity and the one-bit claim intact.
        stream.send_receipt_if_unanswered().await.unwrap();
        assert!(frames.recv().await.unwrap().payload.is_empty());
        stream.send_receipt_if_unanswered().await.unwrap();
        assert!(frames.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn mux_receipt_registration_queue_time_counts_and_response_wins_a_ready_deadline() {
        let (downlink, mut scheduler) = server_mux_downlink(1);
        let expected = Instant::now() + MUX_CARRIER_SUSPECT_AFTER / 2;
        while downlink
            .control
            .try_send(QueuedDownlinkControl::Control(DownlinkControl::Purge(99)))
            .is_ok()
        {}
        let mut register = Box::pin(downlink.register(1));
        std::future::poll_fn(|cx| {
            assert!(register.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER).await;
        scheduler.drain_control();
        let stream = register.await.unwrap();
        assert_eq!(
            stream.receipt_deadline, expected,
            "queue wait cannot restart the deadline"
        );
        scheduler.drain_control();
        let (_, mut frames) = scheduler.queues.pop_front().unwrap();
        let now = Instant::now();
        let task = tokio::spawn(async move {
            with_mux_open_receipt(&stream, std::future::pending()).await;
        });
        assert!(frames.recv().await.unwrap().payload.is_empty());
        assert_eq!(Instant::now(), now);
        task.abort();
        let _ = task.await;

        let (stream, mut frames) = mux_receipt_channel(2).await;
        let deadline = stream.receipt_deadline;
        let (done, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            with_mux_open_receipt(&stream, async {
                sleep_until(deadline).await;
                stream
                    .send(MuxFrameKind::Data, b"same tick".to_vec())
                    .await
                    .unwrap();
                let _ = wait.await;
            })
            .await;
        });
        tokio::task::yield_now().await;
        tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER / 2).await;
        assert_eq!(frames.recv().await.unwrap().payload, b"same tick");
        assert!(frames.try_recv().is_err());
        done.send(()).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn mux_receipt_empty_server_first_and_partial_preface_keep_both_directions_running() {
        for server_first in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (stream, mut frames) = mux_receipt_channel(8).await;
            let traffic = TrafficConfig::default();
            let initial = if server_first {
                b"".as_slice()
            } else {
                b"partial".as_slice()
            };
            let request = ConnectRequest {
                host: "example.com".into(),
                port: 22,
                initial_payload: initial.to_vec(),
            }
            .encode()
            .unwrap();
            let (upload_tx, upload_rx) = mpsc::channel(4);
            let task = tokio::spawn(server_mux_upstream_task(
                1,
                WipeOnDrop::new(request),
                upload_rx,
                stream,
                ServerMuxStreamContext {
                    fixed_data_target: Some(listener.local_addr().unwrap().to_string()),
                    allowed_targets: vec![],
                    nat64_prefixes: vec![],
                    timing: TimingProfile::from_config(traffic),
                    chunk_size: max_plaintext_len(0),
                    cid: 1,
                    target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
                    idle_timeout: fallback_idle_timeout(),
                },
                MuxPayloadPool::with_capacity(1024),
            ));
            let (mut target, _) = listener.accept().await.unwrap();
            if !server_first {
                // A partial preface does not elicit a target response. The rest
                // must arrive through the upload drain before ANY receipt/data.
                upload_tx.send(queued_upload(b" remainder")).await.unwrap();
                let mut bytes = [0; 17];
                timeout(Duration::from_secs(1), target.read_exact(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&bytes, b"partial remainder");
                assert!(frames.try_recv().is_err());
            }
            target.write_all(b"SSH-banner").await.unwrap();
            target.shutdown().await.unwrap();
            let frame = timeout(Duration::from_secs(1), frames.recv())
                .await
                .unwrap()
                .unwrap()
                .into_inner();
            assert_eq!(
                (frame.kind, frame.payload),
                (MuxFrameKind::Data, b"SSH-banner".to_vec())
            );
            assert_eq!(frames.recv().await.unwrap().kind, MuxFrameKind::Fin);
            drop(upload_tx);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn mux_receipt_failed_connect_sends_reset_without_a_success_receipt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap().to_string();
        drop(listener);
        let (stream, mut frames) = mux_receipt_channel(4).await;
        let request = ConnectRequest {
            host: "example.com".into(),
            port: 443,
            initial_payload: Vec::new(),
        }
        .encode()
        .unwrap();
        let (_, upload_rx) = mpsc::channel(1);
        server_mux_upstream_task(
            1,
            WipeOnDrop::new(request),
            upload_rx,
            stream,
            ServerMuxStreamContext {
                fixed_data_target: Some(target),
                allowed_targets: vec![],
                nat64_prefixes: vec![],
                timing: TimingProfile::from_config(TrafficConfig::default()),
                chunk_size: max_plaintext_len(0),
                cid: 1,
                target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
                idle_timeout: fallback_idle_timeout(),
            },
            MuxPayloadPool::with_capacity(1024),
        )
        .await;
        assert_eq!(frames.recv().await.unwrap().kind, MuxFrameKind::Reset);
        assert!(frames.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn mux_receipt_capacity_recovery_and_both_same_tick_publication_orders() {
        for response_first in [false, true] {
            let (stream, mut frames) = mux_receipt_channel(4).await;
            tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER / 2).await;
            if response_first {
                stream
                    .send(MuxFrameKind::Data, b"data".to_vec())
                    .await
                    .unwrap();
                stream.send_receipt_if_unanswered().await.unwrap();
                assert_eq!(frames.recv().await.unwrap().payload, b"data");
                assert!(frames.try_recv().is_err());
            } else {
                stream.send_receipt_if_unanswered().await.unwrap();
                stream
                    .send(MuxFrameKind::Data, b"data".to_vec())
                    .await
                    .unwrap();
                assert!(frames.recv().await.unwrap().payload.is_empty());
                assert_eq!(frames.recv().await.unwrap().payload, b"data");
            }
        }
        let (stream, mut frames) = mux_receipt_channel(1).await;
        let occupied = stream.frames.clone().reserve_owned().await.unwrap();
        let tx = stream.clone();
        let pending = tokio::spawn(async move { tx.send_receipt_if_unanswered().await });
        tokio::task::yield_now().await;
        assert!(!stream.first_publication.load(Ordering::Acquire));
        drop(occupied);
        pending.await.unwrap().unwrap();
        assert!(frames.recv().await.unwrap().payload.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn mux_receipt_closed_carrier_and_reused_id_do_not_inherit_a_claim() {
        let (stream, frames) = mux_receipt_channel(1).await;
        drop(frames);
        assert!(stream.send_receipt_if_unanswered().await.is_err());
        assert!(!stream.first_publication.load(Ordering::Acquire));
        assert!(stream.send(MuxFrameKind::Data, vec![1]).await.is_err());
        assert!(!stream.first_publication.load(Ordering::Acquire));
        let dropped = Arc::new(AtomicBool::new(false));
        struct Cancelled(Arc<AtomicBool>);
        impl Drop for Cancelled {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let guard = Cancelled(dropped.clone());
        with_mux_open_receipt(&stream, async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        })
        .await;
        assert!(dropped.load(Ordering::Acquire));
        let (fresh, mut frames) = mux_receipt_channel(1).await;
        assert_eq!(fresh.stream_id, stream.stream_id);
        fresh.send_receipt_if_unanswered().await.unwrap();
        assert!(frames.recv().await.unwrap().payload.is_empty());
    }

    #[tokio::test]
    async fn mux_open_fast_target_data_is_the_receipt_without_a_separate_empty_record() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let traffic = TrafficConfig::default();
        let (downlink, mut scheduler) = server_mux_downlink(1);
        let stream = downlink.register(1).await.unwrap();
        scheduler.drain_control();
        let (_, mut frames) = scheduler.queues.pop_front().unwrap();
        let request = ConnectRequest {
            host: "example.com".into(),
            port: 443,
            initial_payload: b"partial request".to_vec(),
        }
        .encode()
        .unwrap();
        let (upload_tx, upload_rx) = mpsc::channel(4);
        let upstream = tokio::spawn(server_mux_upstream_task(
            1,
            WipeOnDrop::new(request),
            upload_rx,
            stream,
            ServerMuxStreamContext {
                fixed_data_target: Some(listener.local_addr().unwrap().to_string()),
                allowed_targets: vec![],
                nat64_prefixes: vec![],
                timing: TimingProfile::from_config(traffic),
                chunk_size: max_plaintext_len(traffic.max_padding),
                cid: 1,
                target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
                idle_timeout: fallback_idle_timeout(),
            },
            MuxPayloadPool::with_capacity(1024),
        ));
        let (mut target, _) = listener.accept().await.unwrap();
        let mut initial = [0; 15];
        target.read_exact(&mut initial).await.unwrap();
        assert_eq!(&initial, b"partial request");
        target.write_all(b"response").await.unwrap();
        target.shutdown().await.unwrap();
        timeout(Duration::from_secs(1), async {
            while frames.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // The frame is already queued: virtual time cannot turn a fast target
        // into a late response merely because loopback I/O has not been polled.
        tokio::time::pause();
        let first = frames.try_recv().unwrap();
        let wire = mux_record_test_codec((0, 0))
            .seal(&first.encode().unwrap(), &mut StdRng::seed_from_u64(1))
            .unwrap();
        let len = parse_header(&wire).unwrap().payload_len;
        assert_eq!(first.kind, MuxFrameKind::Data);
        assert_eq!(
            first.payload, b"response",
            "unexpected standalone receipt record: TLS payload={len}"
        );
        assert_eq!(frames.recv().await.unwrap().kind, MuxFrameKind::Fin);
        assert!(matches!(
            frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        drop(upload_tx);
        upstream.await.unwrap();
    }

    #[tokio::test]
    async fn mux_open_is_acknowledged_before_target_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap().to_string();
        let request = ConnectRequest {
            host: "example.com".to_owned(),
            port: 443,
            initial_payload: b"request".to_vec(),
        }
        .encode()
        .unwrap();
        let traffic = TrafficConfig::default();
        let (downlink, mut scheduler) = server_mux_downlink(1);
        let stream_downlink = downlink.register(1).await.unwrap();
        scheduler.drain_control();
        let (_, mut frames) = scheduler.queues.pop_front().unwrap();
        let (upload_tx, upload_rx) = mpsc::channel(4);
        let upstream = tokio::spawn(server_mux_upstream_task(
            1,
            WipeOnDrop::new(request),
            upload_rx,
            stream_downlink,
            ServerMuxStreamContext {
                fixed_data_target: Some(target_addr),
                allowed_targets: vec![],
                nat64_prefixes: vec![],
                timing: TimingProfile::from_config(traffic),
                chunk_size: max_plaintext_len(traffic.max_padding),
                cid: 1,
                target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
                idle_timeout: fallback_idle_timeout(),
            },
            MuxPayloadPool::with_capacity(1024),
        ));
        let (mut target, _) = listener.accept().await.unwrap();
        let mut request_bytes = [0_u8; 7];
        target.read_exact(&mut request_bytes).await.unwrap();
        assert_eq!(&request_bytes, b"request");
        tokio::time::pause();
        tokio::time::advance(MUX_CARRIER_SUSPECT_AFTER / 2 + Duration::from_millis(1)).await;
        let ack = frames
            .recv()
            .await
            .expect("silent target must receive the bounded receipt");
        assert_eq!(ack.stream_id, 1);
        assert_eq!(ack.kind, MuxFrameKind::Data);
        assert!(ack.payload.is_empty());
        assert_eq!(
            target.try_read(&mut [0_u8; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "the acknowledgement must not be written to the target"
        );

        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert!(matches!(
            frames.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(!upstream.is_finished());
        tokio::time::resume();
        target.write_all(b"delayed response").await.unwrap();
        target.shutdown().await.unwrap();
        let mut response = Vec::new();
        loop {
            let frame = timeout(Duration::from_secs(5), frames.recv())
                .await
                .unwrap()
                .unwrap();
            match frame.kind {
                MuxFrameKind::Data => response.extend_from_slice(&frame.payload),
                MuxFrameKind::Fin => break,
                kind => panic!("unexpected frame after Open acknowledgement: {kind:?}"),
            }
        }
        assert_eq!(response, b"delayed response");
        drop(upload_tx);
        timeout(Duration::from_secs(5), upstream)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn mux_open_beyond_stream_cap_is_reset_without_outbound() {
        let traffic = TrafficConfig::default();
        // max_streams = 0 exercises the cap branch on the very first Open, so no
        // live outbound target is needed to prove the refusal path.
        let context = ServerMuxContext {
            fixed_data_target: None,
            allowed_targets: &[],
            nat64_prefixes: &[],
            timing: TimingProfile::from_config(traffic),
            cover: CoverTrafficProfile::from_config(traffic),
            chunk_size: max_plaintext_len(traffic.max_padding),
            max_streams: 0,
            admission: None,
            cid: 1,
            target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
            idle_timeout: fallback_idle_timeout(),
        };
        let (downlink, mut scheduler) = server_mux_downlink(context.max_streams);
        let payload_pool =
            MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(context.chunk_size));
        let mut streams = ServerMuxStreams::new();

        process_server_mux_frame(
            MuxFrameRef {
                stream_id: 7,
                kind: MuxFrameKind::Open,
                payload: &[],
            },
            &mut streams,
            &downlink,
            context,
            &payload_pool,
        )
        .await
        .unwrap();

        // No supervisor task was spawned for the over-cap stream.
        assert!(streams.uploads.is_empty());
        assert!(streams.tasks.is_empty());
        // The client receives a Reset for that stream id.
        let frames = drain_downlink(&mut scheduler);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].stream_id, 7);
        assert_eq!(frames[0].kind, MuxFrameKind::Reset);
    }

    #[tokio::test]
    async fn udp_open_at_stream_cap_sends_refused_status_before_reset() {
        let traffic = TrafficConfig::default();
        let context = ServerMuxContext {
            fixed_data_target: None,
            allowed_targets: &[],
            nat64_prefixes: &[],
            timing: TimingProfile::from_config(traffic),
            cover: CoverTrafficProfile::from_config(traffic),
            chunk_size: max_plaintext_len(traffic.max_padding),
            max_streams: 0,
            admission: None,
            cid: 1,
            target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
            idle_timeout: fallback_idle_timeout(),
        };
        let (downlink, mut scheduler) = server_mux_downlink(0);
        let pool = MuxPayloadPool::with_capacity(1024);
        let mut streams = ServerMuxStreams::new();
        let request = udp_request("192.0.2.1:53".parse().unwrap());
        process_server_mux_frame(
            MuxFrameRef {
                stream_id: 1,
                kind: MuxFrameKind::Open,
                payload: &request,
            },
            &mut streams,
            &downlink,
            context,
            &pool,
        )
        .await
        .unwrap();

        assert!(streams.tasks.is_empty());
        let frames = drain_downlink(&mut scheduler);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].kind, MuxFrameKind::Data);
        assert_eq!(frames[0].stream_id, 1);
        assert_eq!(
            UdpAssociateStatus::decode(&frames[0].payload),
            Ok(UdpAssociateStatus::Refused)
        );
        assert_eq!(frames[1].kind, MuxFrameKind::Reset);
        assert_eq!(frames[1].stream_id, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn mux_open_at_the_cap_pauses_the_reader_only_for_an_ended_stream() {
        let mut streams = ServerMuxStreams::new();
        streams
            .tasks
            .insert(1, tokio::spawn(std::future::pending()));
        streams.uploads.insert(1, mpsc::channel(1).0);
        let started = Instant::now();

        // The client has ended nothing, so no slot is about to come free and the
        // other streams on this carrier must not wait for the refusal.
        streams.wait_for_ended_stream(1).await;
        assert_eq!(started.elapsed(), Duration::ZERO);

        streams.uploads.clear();
        streams.wait_for_ended_stream(1).await;
        assert!(started.elapsed() >= SERVER_MUX_ENDED_STREAM_GRACE);
        streams.teardown().await;
    }

    #[tokio::test]
    async fn mux_reset_keeps_slot_until_aborted_task_closes() {
        let traffic = TrafficConfig::default();
        let context = ServerMuxContext {
            fixed_data_target: None,
            allowed_targets: &[],
            nat64_prefixes: &[],
            timing: TimingProfile::from_config(traffic),
            cover: CoverTrafficProfile::from_config(traffic),
            chunk_size: max_plaintext_len(traffic.max_padding),
            max_streams: 1,
            admission: None,
            cid: 1,
            target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
            idle_timeout: fallback_idle_timeout(),
        };
        let (downlink, mut scheduler) = server_mux_downlink(1);
        let pool = MuxPayloadPool::with_capacity(1024);
        for shed in [false, true] {
            let mut streams = ServerMuxStreams::new();
            streams
                .tasks
                .insert(1, tokio::spawn(std::future::pending()));
            if shed {
                shed_server_mux_substream(&mut streams, &downlink, 1)
                    .await
                    .unwrap();
            } else {
                process_server_mux_frame(
                    MuxFrameRef {
                        stream_id: 1,
                        kind: MuxFrameKind::Reset,
                        payload: &[],
                    },
                    &mut streams,
                    &downlink,
                    context,
                    &pool,
                )
                .await
                .unwrap();
            }
            // No scheduler turn has run the aborted task's destructors yet. The
            // client already reuses the slot, so the Open waits for them.
            assert_eq!(streams.live_count(), 1);
            process_server_mux_frame(
                MuxFrameRef {
                    stream_id: 2,
                    kind: MuxFrameKind::Open,
                    payload: &[],
                },
                &mut streams,
                &downlink,
                context,
                &pool,
            )
            .await
            .unwrap();
            assert!(!streams.tasks.contains_key(&1));
            assert!(streams.tasks.contains_key(&2));
            streams.teardown().await;
            assert_eq!(streams.live_count(), 0);
            let _ = drain_downlink(&mut scheduler);
        }

        // A stream that ended its upload but still relays keeps its slot, and so
        // does one the client has not ended: neither may be displaced.
        for half_closed in [true, false] {
            let mut streams = ServerMuxStreams::new();
            streams
                .tasks
                .insert(1, tokio::spawn(std::future::pending()));
            if !half_closed {
                streams.uploads.insert(1, mpsc::channel(1).0);
            }
            process_server_mux_frame(
                MuxFrameRef {
                    stream_id: 2,
                    kind: MuxFrameKind::Open,
                    payload: &[],
                },
                &mut streams,
                &downlink,
                context,
                &pool,
            )
            .await
            .unwrap();
            assert!(streams.tasks.contains_key(&1));
            assert!(!streams.tasks.contains_key(&2));
            assert!(drain_downlink(&mut scheduler)
                .iter()
                .any(|frame| { frame.stream_id == 2 && frame.kind == MuxFrameKind::Reset }));
            streams.teardown().await;
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_default_targets_keep_carrier_admission_until_cancelled_tasks_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap().to_string();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let traffic = TrafficConfig::default();
        assert_eq!(traffic.max_concurrent_streams, 16);
        let max_streams = traffic.max_concurrent_streams as usize;
        let context = ServerMuxContext {
            fixed_data_target: Some(&target_addr),
            allowed_targets: &[],
            nat64_prefixes: &[],
            timing: TimingProfile::from_config(traffic),
            cover: CoverTrafficProfile::from_config(traffic),
            chunk_size: max_plaintext_len(traffic.max_padding),
            max_streams,
            admission: Some(&admission),
            cid: 1,
            target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
            idle_timeout: fallback_idle_timeout(),
        };
        let (downlink, mut scheduler) = server_mux_downlink(context.max_streams);
        let pool = MuxPayloadPool::with_capacity(1024);
        let mut streams = ServerMuxStreams::new();
        let mut targets = Vec::new();
        for stream_id in 1..=(max_streams as u32) {
            let payload = ConnectRequest {
                host: "example.com".into(),
                port: 443,
                initial_payload: vec![stream_id as u8],
            }
            .encode()
            .unwrap();
            process_server_mux_frame(
                MuxFrameRef {
                    stream_id,
                    kind: MuxFrameKind::Open,
                    payload: &payload,
                },
                &mut streams,
                &downlink,
                context,
                &pool,
            )
            .await
            .unwrap();
            let (mut target, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut initial = [0; 1];
            target.read_exact(&mut initial).await.unwrap();
            assert_eq!(initial, [stream_id as u8]);
            targets.push(target);
        }
        assert_eq!(streams.live_count(), max_streams);
        let excess_id = (max_streams as u32) + 1;
        process_server_mux_frame(
            MuxFrameRef {
                stream_id: excess_id,
                kind: MuxFrameKind::Open,
                payload: &[],
            },
            &mut streams,
            &downlink,
            context,
            &pool,
        )
        .await
        .unwrap();
        assert!(!streams.tasks.contains_key(&excess_id));
        assert!(drain_downlink(&mut scheduler)
            .iter()
            .any(|frame| { frame.stream_id == excess_id && frame.kind == MuxFrameKind::Reset }));

        // This is the reader's cancellation path: Drop aborts the children but
        // must not return the carrier's reserved fds before those children close.
        drop(streams);
        drop(admission);
        assert_eq!(admissions.available_permits(), 0);
        timeout(Duration::from_secs(5), async {
            for target in &mut targets {
                assert_eq!(target.read(&mut [0; 1]).await.unwrap(), 0);
            }
            while admissions.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(admissions.available_permits(), 1);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn predial_cleanup_keeps_admission_until_origin_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let mut peer = peer.unwrap();
        let (origin, _) = accepted.unwrap();
        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let cleanup = release_predialed_origin(PredialedOrigin::Ready(origin), Some(admission));
        assert_eq!(
            timeout(Duration::from_secs(5), peer.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            admissions.available_permits(),
            0,
            "origin is still draining"
        );
        drop(peer);
        timeout(Duration::from_secs(5), cleanup)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admissions.available_permits(), 1);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn cancelled_pending_predial_drops_origin_without_detaching() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let mut peer = peer.unwrap();
        let (origin, _) = accepted.unwrap();
        let pending = PredialedOrigin::Pending(Box::pin(async move {
            let _origin = origin;
            std::future::pending().await
        }));
        let mut dial = Box::pin(pending.into_stream());
        std::future::poll_fn(|cx| {
            assert!(dial.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(dial);
        assert_eq!(
            timeout(Duration::from_secs(5), peer.read(&mut [0; 1]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    /// Everything the download path would write right now, in write order.
    fn drain_downlink(scheduler: &mut ServerMuxScheduler) -> Vec<MuxFrame> {
        scheduler.drain_control();
        let mut frames = Vec::new();
        scheduler.fill(&mut frames, usize::MAX, usize::MAX);
        frames
    }

    async fn mux_tail_test_reader(
        capacity: usize,
        timing: TimingProfile,
    ) -> (
        TcpStream,
        mpsc::Receiver<Charged<MuxFrame>>,
        tokio::task::JoinHandle<Result<(), HandshakeServerError>>,
        RelayActivity,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, target) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let peer = peer.unwrap();
        peer.set_nodelay(true).unwrap();
        let (target, _) = target.unwrap();
        target.set_nodelay(true).unwrap();
        let (read, _) = target.into_split();
        let (frames, receiver) = mpsc::channel(16);
        let downlink = ServerMuxStreamTx {
            stream_id: 1,
            frames,
            wake: Arc::new(Notify::new()),
            first_publication: Arc::new(AtomicBool::new(false)),
            receipt_deadline: Instant::now() + MUX_CARRIER_SUSPECT_AFTER / 2,
            request_sent: Arc::new(AtomicBool::new(false)),
        };
        let activity = Arc::new(AtomicU64::new(u64::MAX));
        let task = tokio::spawn(server_mux_target_reader_loop(
            read,
            downlink,
            1,
            timing,
            MuxFrame::encoded_len(capacity).unwrap(),
            1,
            MuxPayloadPool::with_capacity(capacity),
            activity.clone(),
        ));
        (peer, receiver, task, activity)
    }

    async fn wait_for_mux_target_read(activity: &RelayActivity) {
        // Keep the paused runtime runnable while the OS reports loopback
        // readiness; only the test advances the coalescing clock.
        for _ in 0..100_000 {
            if activity.load(Ordering::Relaxed) != u64::MAX {
                tokio::task::yield_now().await;
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("loopback target read was not observed");
    }

    async fn send_mux_target_full_first_reply(
        peer: &mut TcpStream,
        frames: &mut mpsc::Receiver<Charged<MuxFrame>>,
        activity: &RelayActivity,
        capacity: usize,
    ) {
        let first = vec![0x7f; capacity];
        peer.write_all(&first).await.unwrap();
        assert_eq!(frames.recv().await.unwrap().payload, first);
        activity.store(u64::MAX, Ordering::Relaxed);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_first_short_reply_sends_without_waiting_for_deadline() {
        let (mut peer, mut frames, task, activity) =
            mux_tail_test_reader(16, TimingProfile::from_config(TrafficConfig::default())).await;
        tokio::time::pause();
        peer.write_all(b"greeting").await.unwrap();
        wait_for_mux_target_read(&activity).await;
        let frame = frames
            .try_recv()
            .expect("short first reply must be sent immediately");
        assert_eq!(frame.kind, MuxFrameKind::Data);
        assert_eq!(frame.payload, b"greeting");
        task.abort();
        let _ = task.await;
    }

    /// Sends `data` and resets the connection before the reader runs.
    async fn send_and_reset(mut peer: TcpStream, data: &[u8]) {
        peer.write_all(data).await.unwrap();
        socket2::SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    }

    #[tokio::test]
    async fn target_data_ahead_of_a_reset_reaches_a_mux_client() {
        let data: Vec<u8> = (0..300_u16).map(|byte| byte as u8).collect();
        let (peer, mut frames, task, _) =
            mux_tail_test_reader(128, TimingProfile::from_config(TrafficConfig::default())).await;
        send_and_reset(peer, &data).await;
        assert!(task.await.unwrap().is_err());
        let mut received = Vec::new();
        let mut kinds = Vec::new();
        while let Ok(frame) = frames.try_recv() {
            received.extend_from_slice(&frame.payload);
            kinds.push(frame.kind);
        }
        assert_eq!(received, data);
        assert_eq!(kinds.pop(), Some(MuxFrameKind::Reset));
        assert!(kinds.iter().all(|kind| *kind == MuxFrameKind::Data));
    }

    #[tokio::test]
    async fn target_data_ahead_of_a_reset_reaches_a_single_stream_client() {
        let max_payload = mux_record_test_codec((0, 0)).max_plaintext_len();
        // One short read, and a bulk read whose tiny tail is held back.
        for len in [1000, 2 * max_payload + 4] {
            let data: Vec<u8> = (0..len).map(|byte| byte as u8).collect();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (peer, target) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept(),
            );
            send_and_reset(peer.unwrap(), &data).await;
            let mut writer = MuxRecordTestWriter::default();
            let result = server_download_relay(
                target.unwrap().0.into_split().0,
                &mut writer,
                mux_record_test_codec((0, 0)),
                ZeroizePrefixBuf::new(relay_read_buffer_len(max_payload)),
                TimingProfile::from_config(TrafficConfig::default()),
                CoverTrafficProfile::from_config(TrafficConfig::default()),
                Arc::new(AtomicU64::new(0)),
                1,
            )
            .await;
            assert!(matches!(
                result,
                Err(HandshakeServerError::Io(err)) if err.kind() == io::ErrorKind::ConnectionReset
            ));
            let mut open = mux_record_test_codec((0, 0));
            let mut received = Vec::new();
            for records in &mut writer.writes {
                open.open_concat_records(records, &mut received).unwrap();
            }
            assert_eq!(received, data, "{len} bytes");
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_isolated_control_sized_reply_does_not_wait_after_bulk() {
        let (mut peer, mut frames, task, activity) =
            mux_tail_test_reader(128, TimingProfile::from_config(TrafficConfig::default())).await;
        send_mux_target_full_first_reply(&mut peer, &mut frames, &activity, 128).await;
        tokio::time::pause();
        let reply = [0x42; 48];
        peer.write_all(&reply).await.unwrap();
        wait_for_mux_target_read(&activity).await;
        let frame = frames.try_recv().expect("an isolated short reply is ready");
        assert_eq!(frame.kind, MuxFrameKind::Data);
        assert_eq!(frame.payload, reply);
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_reply_to_a_request_sends_at_once_and_later_reads_are_held() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, target) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept(),
        );
        let mut peer = peer.unwrap();
        peer.set_nodelay(true).unwrap();
        let (read, write) = target.unwrap().0.into_split();
        let (frames_tx, mut frames) = mpsc::channel(16);
        let downlink = ServerMuxStreamTx {
            stream_id: 1,
            frames: frames_tx,
            wake: Arc::new(Notify::new()),
            first_publication: Arc::new(AtomicBool::new(false)),
            receipt_deadline: Instant::now() + MUX_CARRIER_SUSPECT_AFTER / 2,
            request_sent: Arc::new(AtomicBool::new(false)),
        };
        let activity = Arc::new(AtomicU64::new(u64::MAX));
        let reader = tokio::spawn(server_mux_target_reader_loop(
            read,
            downlink.clone(),
            1,
            TimingProfile::from_config(TrafficConfig::default()),
            MuxFrame::encoded_len(128).unwrap(),
            1,
            MuxPayloadPool::with_capacity(128),
            activity.clone(),
        ));
        let (upload_tx, upload_rx) = mpsc::channel(4);
        let drain = tokio::spawn(async move {
            server_mux_upload_drain(
                upload_rx,
                write,
                1,
                1,
                MUX_TARGET_WRITE_TIMEOUT,
                &downlink,
                Arc::new(AtomicU64::new(0)),
            )
            .await
        });
        send_mux_target_full_first_reply(&mut peer, &mut frames, &activity, 128).await;

        for reply in [[0x41; 80], [0x42; 80]] {
            upload_tx.send(queued_upload(b"GET")).await.unwrap();
            let mut request = [0; 3];
            peer.read_exact(&mut request).await.unwrap();
            tokio::time::pause();
            activity.store(u64::MAX, Ordering::Relaxed);
            peer.write_all(&reply).await.unwrap();
            wait_for_mux_target_read(&activity).await;
            if reply[0] == 0x41 {
                // The first exchange after the opening reply keeps its hold.
                assert!(frames.try_recv().is_err());
                tokio::time::advance(Duration::from_millis(6)).await;
                tokio::task::yield_now().await;
            }
            let frame = frames
                .try_recv()
                .expect("a later reply to a request must not wait for the tail hold");
            assert_eq!(frame.payload, reply);
            // Without a new request the next read coalesces as before.
            activity.store(u64::MAX, Ordering::Relaxed);
            peer.write_all(&[0x43; 80]).await.unwrap();
            wait_for_mux_target_read(&activity).await;
            assert!(frames.try_recv().is_err());
            tokio::time::advance(Duration::from_millis(6)).await;
            tokio::task::yield_now().await;
            assert_eq!(frames.try_recv().unwrap().payload, [0x43; 80]);
            tokio::time::resume();
        }
        reader.abort();
        drain.abort();
    }

    #[test]
    fn mux_tail_append_plan_bounds_every_split() {
        for capacity in [1, 16, 16370] {
            for buffered in 0..capacity {
                for available in [0, 1, capacity - buffered, capacity, usize::MAX] {
                    let take = mux_tail_append_len(buffered, available, capacity);
                    assert!(take <= available);
                    assert!(buffered + take <= capacity);
                    assert!(available == 0 || take > 0);
                }
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_full_payload_sends_without_waiting_for_deadline() {
        let (mut peer, mut frames, task, activity) =
            mux_tail_test_reader(128, TimingProfile::from_config(TrafficConfig::default())).await;
        send_mux_target_full_first_reply(&mut peer, &mut frames, &activity, 128).await;
        tokio::time::pause();
        let first = [0x41; 80];
        let second = [0x42; 48];
        peer.write_all(&first).await.unwrap();
        wait_for_mux_target_read(&activity).await;
        assert!(frames.try_recv().is_err());
        tokio::time::advance(Duration::from_millis(2)).await;
        activity.store(u64::MAX, Ordering::Relaxed);
        peer.write_all(&second).await.unwrap();
        wait_for_mux_target_read(&activity).await;
        let frame = frames
            .try_recv()
            .expect("full payload must not await the timer");
        assert_eq!(frame.kind, MuxFrameKind::Data);
        assert_eq!(frame.payload, [first.as_slice(), &second].concat());
        assert!(frames.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_deadline_is_not_extended_by_another_read() {
        let (mut peer, mut frames, task, activity) =
            mux_tail_test_reader(128, TimingProfile::from_config(TrafficConfig::default())).await;
        send_mux_target_full_first_reply(&mut peer, &mut frames, &activity, 128).await;
        tokio::time::pause();
        let first = [0x41; 80];
        let second = [0x42; 8];
        peer.write_all(&first).await.unwrap();
        wait_for_mux_target_read(&activity).await;
        tokio::time::advance(Duration::from_millis(3)).await;
        activity.store(u64::MAX, Ordering::Relaxed);
        peer.write_all(&second).await.unwrap();
        wait_for_mux_target_read(&activity).await;
        assert!(frames.try_recv().is_err());
        // Tokio's timer wheel rounds a deadline up to the next millisecond.
        // Six milliseconds still precedes a wrongly restarted 3ms + 5ms timer.
        tokio::time::advance(Duration::from_millis(3)).await;
        tokio::task::yield_now().await;
        let frame = frames
            .try_recv()
            .expect("oldest byte's deadline must flush");
        assert_eq!(frame.payload, [first.as_slice(), &second].concat());
        assert_eq!(frame.kind, MuxFrameKind::Data);
        assert!(frames.try_recv().is_err());
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_eof_flushes_data_before_fin_without_waiting() {
        let (mut peer, mut frames, task, activity) =
            mux_tail_test_reader(128, TimingProfile::from_config(TrafficConfig::default())).await;
        send_mux_target_full_first_reply(&mut peer, &mut frames, &activity, 128).await;
        tokio::time::pause();
        let tail = [0x41; 80];
        peer.write_all(&tail).await.unwrap();
        wait_for_mux_target_read(&activity).await;
        assert!(frames.try_recv().is_err());
        let before_eof = Instant::now();
        peer.shutdown().await.unwrap();
        for _ in 0..100_000 {
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "EOF must complete without clock advancement"
        );
        let data = frames.try_recv().unwrap().into_inner();
        let fin = frames.try_recv().unwrap();
        assert_eq!(Instant::now(), before_eof, "EOF must bypass the tail timer");
        assert_eq!(
            (data.kind, data.payload),
            (MuxFrameKind::Data, tail.to_vec())
        );
        assert_eq!(fin.kind, MuxFrameKind::Fin);
        assert!(fin.payload.is_empty());
        task.await.unwrap().unwrap();
        assert!(frames.recv().await.is_none());
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_nonzero_timing_keeps_original_jitter_without_extra_tail_wait() {
        let traffic = TrafficConfig {
            min_delay_ms: 7,
            max_delay_ms: 7,
            ..TrafficConfig::default()
        };
        let (mut peer, mut frames, task, activity) =
            mux_tail_test_reader(16, TimingProfile::from_config(traffic)).await;
        tokio::time::pause();
        peer.write_all(b"jitter").await.unwrap();
        wait_for_mux_target_read(&activity).await;
        tokio::time::advance(Duration::from_millis(5)).await;
        assert!(frames.try_recv().is_err());
        // Allow the timer wheel's one-millisecond rounding, but no additional
        // five-millisecond tail hold after the configured seven-ms jitter.
        tokio::time::advance(Duration::from_millis(3)).await;
        tokio::task::yield_now().await;
        assert_eq!(frames.try_recv().unwrap().payload, b"jitter");
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_large_transfer_is_byte_exact_and_bounded() {
        let capacity = MuxFrame::max_payload_len(max_plaintext_len(0));
        let (mut peer, mut frames, task, _) = mux_tail_test_reader(
            capacity,
            TimingProfile::from_config(TrafficConfig::default()),
        )
        .await;
        let expected: Vec<u8> = (0..512 * 1024).map(|index| (index % 251) as u8).collect();
        let input = expected.clone();
        let producer = tokio::spawn(async move {
            for chunk in input.chunks(997) {
                peer.write_all(chunk).await.unwrap();
            }
            peer.shutdown().await.unwrap();
        });
        let mut actual = Vec::new();
        while let Some(frame) = frames.recv().await {
            match frame.kind {
                MuxFrameKind::Data => {
                    assert!(!frame.payload.is_empty() && frame.payload.len() <= capacity);
                    actual.extend_from_slice(&frame.payload);
                }
                MuxFrameKind::Fin => {
                    assert!(frame.payload.is_empty());
                    break;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        producer.await.unwrap();
        task.await.unwrap().unwrap();
        assert!(frames.recv().await.is_none());
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_blocked_stream_does_not_block_another_stream() {
        let timing = TimingProfile::from_config(TrafficConfig::default());
        let (mut slow, slow_frames, slow_task, _) = mux_tail_test_reader(16, timing).await;
        slow.write_all(&[0x51; 16 * 64]).await.unwrap();
        let (mut peer, mut frames, task, _) = mux_tail_test_reader(16, timing).await;
        peer.write_all(b"other stream").await.unwrap();
        peer.shutdown().await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), frames.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            b"other stream"
        );
        assert_eq!(frames.recv().await.unwrap().kind, MuxFrameKind::Fin);
        task.await.unwrap().unwrap();
        assert!(
            !slow_task.is_finished(),
            "the full per-stream queue remains blocked"
        );
        drop(slow_frames);
        slow_task.abort();
        let _ = slow_task.await;
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_tail_reset_is_an_error_after_preceding_complete_data() {
        let (mut peer, mut frames, task, _) =
            mux_tail_test_reader(16, TimingProfile::from_config(TrafficConfig::default())).await;
        peer.write_all(b"abcdefghijklmnoptail").await.unwrap();
        assert_eq!(frames.recv().await.unwrap().payload, b"abcdefghijklmnop");
        socket2::SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(peer);
        let mut terminal = frames.recv().await.unwrap();
        // The tail may have reached its timer while the OS reports the reset.
        // It can precede Reset, but a reset must never become a clean Fin.
        if terminal.kind == MuxFrameKind::Data {
            assert_eq!(terminal.payload, b"tail");
            terminal = frames.recv().await.unwrap();
        }
        assert_eq!(terminal.kind, MuxFrameKind::Reset);
        assert!(matches!(
            task.await.unwrap(),
            Err(HandshakeServerError::Io(_))
        ));
        assert!(frames.recv().await.is_none());
    }

    /// The download path must serve substreams round-robin: a small response
    /// that arrives while a bulk substream has a backlog goes out right behind
    /// ONE bulk frame, not behind the whole backlog. The old single FIFO wrote
    /// all ten bulk frames first — on a slow link, tens of seconds during which
    /// a page's HTML or a TLS ServerHello simply did not arrive.
    #[tokio::test]
    async fn mux_downlink_serves_substreams_round_robin() {
        let (downlink, mut scheduler) = server_mux_downlink(4);
        let bulk = downlink.register(1).await.unwrap();
        for _ in 0..10 {
            bulk.send(MuxFrameKind::Data, vec![0xB5; 1024])
                .await
                .unwrap();
        }
        let small = downlink.register(3).await.unwrap();
        small
            .send(MuxFrameKind::Data, b"small response".to_vec())
            .await
            .unwrap();
        small.send(MuxFrameKind::Fin, Vec::new()).await.unwrap();

        scheduler.drain_control();
        let mut batch = Vec::new();
        scheduler.fill(&mut batch, 4, usize::MAX);
        let order: Vec<(u32, MuxFrameKind)> = batch.iter().map(|f| (f.stream_id, f.kind)).collect();
        assert_eq!(
            order,
            [
                (1, MuxFrameKind::Data),
                (3, MuxFrameKind::Data),
                (1, MuxFrameKind::Data),
                (3, MuxFrameKind::Fin),
            ],
            "the small substream's data and Fin must interleave with the bulk backlog",
        );

        // A byte budget cuts the batch short; the next batch resumes the rotation.
        batch.clear();
        scheduler.fill(&mut batch, usize::MAX, 1);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].stream_id, 1);
    }

    #[tokio::test]
    async fn mux_control_flood_stays_bounded_and_services_live_and_dead_queues() {
        let (downlink, mut scheduler) = server_mux_downlink(4);
        let live = downlink.register(1).await.unwrap();
        live.send(MuxFrameKind::Data, b"live".to_vec())
            .await
            .unwrap();
        let dead = downlink.register(3).await.unwrap();
        drop(dead);
        for id in 1..=SERVER_MUX_CONTROL_CHANNEL / 2 {
            downlink
                .reset_unregistered((id * 2 + 1) as u32)
                .await
                .unwrap();
        }
        scheduler.drain_control();
        assert_eq!(scheduler.unqueued.len(), SERVER_MUX_FRAME_BATCH_LIMIT);
        assert!(
            !scheduler.control.is_empty(),
            "backpressure stays in the bounded channel"
        );
        for _ in 0..3 {
            scheduler.drain_control();
            assert_eq!(scheduler.unqueued.len(), SERVER_MUX_FRAME_BATCH_LIMIT);
        }
        let mut batch = Vec::new();
        scheduler.fill(&mut batch, 2, usize::MAX);
        assert_eq!(batch[0].kind, MuxFrameKind::Reset);
        assert_eq!(batch[1].payload, b"live");
        assert!(scheduler.queues.iter().all(|(id, _)| *id != 3));

        // A one-frame writer batch still alternates both classes across fills.
        live.send(MuxFrameKind::Data, b"next".to_vec())
            .await
            .unwrap();
        batch.clear();
        scheduler.fill(&mut batch, 1, usize::MAX);
        assert_eq!(batch[0].kind, MuxFrameKind::Reset);
        batch.clear();
        scheduler.fill(&mut batch, 1, usize::MAX);
        assert_eq!(batch[0].payload, b"next");
    }

    #[tokio::test]
    async fn mux_registration_backlog_stays_bounded_until_finished_queues_are_reaped() {
        let (downlink, mut scheduler) = server_mux_downlink(1);
        let mut producers = Vec::new();
        for id in 1..=SERVER_MUX_DOWNLINK_FRAMES {
            let (sender, queue) = mpsc::channel(1);
            producers.push(sender);
            scheduler.apply(DownlinkControl::Register(id as u32, queue));
        }
        let extra = downlink.register(u32::MAX).await.unwrap();
        scheduler.drain_control();
        assert_eq!(scheduler.queues.len(), SERVER_MUX_DOWNLINK_FRAMES);
        assert_eq!(scheduler.control.len(), 1);
        drop(producers);
        scheduler.fill(&mut Vec::new(), 1, usize::MAX);
        scheduler.drain_control();
        assert_eq!(scheduler.queues.len(), 1);
        drop(extra);
    }

    /// A client Reset (or a shed) must drop the substream's queued download
    /// frames instead of writing them: the client has already discarded the
    /// stream, so writing its backlog would only delay every other substream
    /// for backlog/link-rate seconds after the user cancelled a download.
    #[tokio::test]
    async fn mux_downlink_purge_drops_queued_frames_of_reset_substream() {
        let (downlink, mut scheduler) = server_mux_downlink(4);
        let bulk = downlink.register(1).await.unwrap();
        for _ in 0..8 {
            bulk.send(MuxFrameKind::Data, vec![0xB5; 1024])
                .await
                .unwrap();
        }
        let other = downlink.register(3).await.unwrap();
        other
            .send(MuxFrameKind::Data, b"still wanted".to_vec())
            .await
            .unwrap();

        // The shed sequence: purge, then the Reset that tells the client.
        downlink.purge(1).await.unwrap();
        downlink.reset_unregistered(1).await.unwrap();

        let frames = drain_downlink(&mut scheduler);
        let order: Vec<(u32, MuxFrameKind)> =
            frames.iter().map(|f| (f.stream_id, f.kind)).collect();
        assert_eq!(
            order,
            [(1, MuxFrameKind::Reset), (3, MuxFrameKind::Data)],
            "the purged backlog is never written; the Reset and other streams are",
        );
        // The purged substream's producer is cut off, so it stops promptly.
        assert!(bulk
            .send(MuxFrameKind::Data, vec![0xB5; 1024])
            .await
            .is_err());
    }

    /// The download path ends only once the reader and every substream are gone
    /// and everything they queued is written — and a substream that finishes
    /// without sending another frame still wakes the writer to notice.
    #[tokio::test]
    async fn mux_writer_flushes_and_exits_once_reader_and_substreams_are_done() {
        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{max_plaintext_len, DataRecordCodec};

        #[derive(Clone, Default)]
        struct RecordingWriter {
            bytes: Arc<AtomicUsize>,
            shut_down: Arc<std::sync::atomic::AtomicBool>,
        }
        impl LegWriter for RecordingWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                self.bytes.fetch_add(bytes.len(), Ordering::Relaxed);
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                self.shut_down.store(true, Ordering::Relaxed);
                Ok(())
            }
        }

        let padding = PaddingProfile::new(0, 0).unwrap();
        let codec = DataRecordCodec::new(
            AeadCodec::new([0x51_u8; KEY_LEN], [0x62_u8; NONCE_LEN]),
            padding,
            SERVER_TO_CLIENT_AAD,
        );
        let payload_pool =
            MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(max_plaintext_len(0)));
        let cover = CoverTrafficProfile::from_config(TrafficConfig::default());
        let sink = RecordingWriter::default();

        let (downlink, scheduler) = server_mux_downlink(4);
        let stream = downlink.register(1).await.unwrap();
        let mut sink_writer = sink.clone();
        let writer = tokio::spawn(async move {
            server_mux_writer_loop(
                &mut sink_writer,
                codec,
                scheduler,
                cover,
                7,
                payload_pool,
                Duration::from_secs(5),
                Arc::new(AtomicU64::new(relay_now_millis())),
                TcpMuxRecordProfile::Off,
            )
            .await
        });
        stream
            .send(MuxFrameKind::Data, b"payload".to_vec())
            .await
            .unwrap();
        stream.send(MuxFrameKind::Fin, Vec::new()).await.unwrap();
        drop(downlink);
        drop(stream);

        let result = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .expect("the writer must exit once the reader and every substream are gone")
            .unwrap();
        assert!(
            result.is_ok(),
            "clean end of the download path, got {result:?}"
        );
        assert!(
            sink.bytes.load(Ordering::Relaxed) > 0,
            "queued frames are flushed first"
        );
        assert!(
            sink.shut_down.load(Ordering::Relaxed),
            "the client write half is shut down"
        );
    }

    /// The shared mux reader must NEVER block on a single substream's target I/O.
    /// A wedged target (accepts but never reads) parks THAT substream's own task on
    /// the target write; routing an upload frame to it must still return from the
    /// reader PROMPTLY (a non-blocking `try_send`), and once the per-stream channel
    /// fills the stalled stream is shed with a Reset — the connection and every
    /// healthy substream stay alive. Before the fix the reader wrote client->target
    /// INLINE and parked for `target_write_timeout` per stalled stream: the China
    /// head-of-line-blocking bug this regression guards.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn mux_wedged_target_upload_does_not_block_reader() {
        let traffic = TrafficConfig::default();
        let context = ServerMuxContext {
            fixed_data_target: None,
            allowed_targets: &[],
            nat64_prefixes: &[],
            timing: TimingProfile::from_config(traffic),
            cover: CoverTrafficProfile::from_config(traffic),
            chunk_size: max_plaintext_len(traffic.max_padding),
            max_streams: 8,
            admission: None,
            cid: 1,
            // Large enough that the task's OWN write deadline never fires during the
            // test; the shed here is driven by the full-channel grace instead.
            target_write_timeout: Duration::from_secs(30),
            idle_timeout: fallback_idle_timeout(),
        };
        let (downlink, mut scheduler) = server_mux_downlink(context.max_streams);
        let payload_pool =
            MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(context.chunk_size));

        // A target that accepts but never reads: writes to it wedge once buffers fill.
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let acceptor = tokio::spawn(async move {
            let (s, _) = target_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(s);
        });

        let mut streams = ServerMuxStreams::new();

        // Open the substream toward the wedged target (empty initial payload). The
        // supervisor task connects OFF the reader and begins draining uploads.
        let open_payload = ConnectRequest {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
            initial_payload: Vec::new(),
        }
        .encode()
        .unwrap();
        process_server_mux_frame(
            MuxFrameRef {
                stream_id: 9,
                kind: MuxFrameKind::Open,
                payload: &open_payload,
            },
            &mut streams,
            &downlink,
            context,
            &payload_pool,
        )
        .await
        .unwrap();
        assert!(
            streams.tasks.contains_key(&9),
            "Open spawns the substream task"
        );
        // Let the task connect and park on its first (wedging) target write.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Oversized payload so the target's socket buffers fill and the task's write
        // stays parked. Routing it to the reader must NOT block ~target_write_timeout;
        // it `try_send`s into the per-stream channel and returns at once.
        let big = vec![0_u8; 4 * 1024 * 1024];
        tokio::time::timeout(
            Duration::from_millis(500),
            process_server_mux_frame(
                MuxFrameRef {
                    stream_id: 9,
                    kind: MuxFrameKind::Data,
                    payload: &big,
                },
                &mut streams,
                &downlink,
                context,
                &payload_pool,
            ),
        )
        .await
        .expect("reader must not block on a wedged target's write")
        .expect("routing an upload to a wedged stream must not error the connection");

        // Keep routing until the bounded channel fills; the reader then waits at most
        // the grace and sheds the stalled stream with a Reset, freeing its slot.
        for _ in 0..(SERVER_MUX_UPLOAD_CHANNEL as u32 + 8) {
            let _ = process_server_mux_frame(
                MuxFrameRef {
                    stream_id: 9,
                    kind: MuxFrameKind::Data,
                    payload: &big,
                },
                &mut streams,
                &downlink,
                context,
                &payload_pool,
            )
            .await;
        }

        // The client is told to tear down the wedged stream, and its slot is freed.
        let saw_reset = drain_downlink(&mut scheduler)
            .iter()
            .any(|frame| frame.stream_id == 9 && frame.kind == MuxFrameKind::Reset);
        assert!(saw_reset, "wedged stream is eventually shed with a Reset");
        if let Some(task) = streams.tasks.get_mut(&9) {
            let _ = timeout(Duration::from_secs(5), task)
                .await
                .expect("shed task must finish cancellation before releasing its slot");
        }
        streams.prune_finished();
        assert!(
            !streams.tasks.contains_key(&9),
            "shed stream's task is removed"
        );

        acceptor.abort();
    }

    /// #56: a client that keeps the mux-over-QUIC session transport-alive (the
    /// QUIC connection's idle timeout is refreshed by ANY packet, keep-alives
    /// included) while opening ZERO substreams and sending ZERO TCP bytes must
    /// not pin the session — connection, both TCP fds, and admission permit —
    /// forever. The accept loop's application-level idle backstop must return
    /// within the injected idle timeout and close the connection with the agreed
    /// idle code so the client reads the teardown as benign.
    #[tokio::test]
    #[ignore = "requires loopback UDP + TCP sockets"]
    async fn mux_quic_idle_backstop_reclaims_silent_session() {
        check_mux_quic_teardown(false).await;
    }

    #[tokio::test]
    #[ignore = "requires loopback UDP + TCP sockets"]
    async fn mux_quic_cancel_closes_target_before_releasing_admission() {
        check_mux_quic_teardown(true).await;
    }

    async fn check_mux_quic_teardown(cancel_with_target: bool) {
        use crate::crypto::session::derive_server_keys;
        use crate::protocol::data::is_relay_idle_close_reason;
        use crate::tls::quic::{AcceptAnyServerCert, ClientConfig as QuicClientConfig};
        use crate::transport::udp::h3::H3ControlStreams;
        use crate::transport::udp::quic::endpoint::{Endpoint, ServerConfig as QuicServerConfig};
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        // In-process QUIC pair over loopback UDP (mirrors the endpoint unit tests).
        let signing_key =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap()
                .as_ref()
                .to_vec();
        let quic_server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(QuicServerConfig {
                cert_chain: Arc::new(vec![vec![0x30, 0x03, 0x02, 0x01, 0x00]]),
                signing_key_pkcs8: signing_key,
                alpn_protocols: vec![b"h3".to_vec()],
                zero_rtt: None,
                origin_udp_addr: None,
                marker_key: None,
                marker_replay_guard: None,
                authorized_sni: vec!["example.com".to_owned()],
                max_udp_payload: 0,
            }),
        )
        .await
        .unwrap();
        let quic_addr = quic_server.local_addr().unwrap();
        let quic_client = Endpoint::client("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        quic_client.set_default_client_config(Arc::new(QuicClientConfig::new(
            Arc::new(AcceptAnyServerCert),
            vec![b"h3".to_vec()],
        )));
        let (client_conn, server_conn) = tokio::join!(
            quic_client.connect(quic_addr, "example.com"),
            quic_server.accept(),
        );
        let client_conn = client_conn.unwrap();
        let server_conn = server_conn.unwrap();

        // The probe bidi the production path quiesces on entry: the client opens
        // it and writes a byte so it materializes on the server.
        let (mut probe_send, probe_recv) = client_conn.open_bi();
        probe_send.write_all(b"p").await.unwrap();
        let (relay_send, relay_recv) = server_conn.accept_bi().await.unwrap();
        // The server-opened H3 control/QPACK-encoder unis the session parks.
        let h3_control = H3ControlStreams::new(server_conn.open_uni(), server_conn.open_uni());

        // The parked TCP control connection: the client half stays open and
        // SILENT for the whole test (no EOF, no stray byte), so the TCP watcher
        // never fires — exactly the DoS shape.
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let (client_tcp, accepted) =
            tokio::join!(TcpStream::connect(tcp_addr), tcp_listener.accept());
        let client_tcp = client_tcp.unwrap();
        let (server_tcp, _) = accepted.unwrap();
        let (server_tcp_read, server_tcp_write) = server_tcp.into_split();

        let client_x = X25519KeyPair::generate();
        let server_x = X25519KeyPair::generate();
        let session_keys =
            derive_server_keys(PSK, &server_x.private, &client_x.public, &[7_u8; 32]).unwrap();

        let admissions = Arc::new(Semaphore::new(1));
        let admission = Arc::new(admissions.clone().try_acquire_owned().unwrap());
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap().to_string();
        let business = if cancel_with_target {
            let (mut send, recv) = client_conn.open_bi();
            let (mut seal, _) = crate::transport::udp::quic::mux::client_substream_codecs(
                &session_keys,
                TrafficConfig::default(),
                send.id(),
            )
            .unwrap();
            crate::transport::udp::h3::write_business_request_headers(
                &mut send,
                "example.com",
                None,
            )
            .await
            .unwrap();
            let request = ConnectRequest {
                host: "example.com".into(),
                port: 443,
                initial_payload: b"live".to_vec(),
            }
            .encode()
            .unwrap();
            let record = seal.seal(&request, &mut StdRng::seed_from_u64(16)).unwrap();
            let mut writer = H3DataFrameLegWriter(send);
            writer.write_records(&record).await.unwrap();
            Some((writer, recv))
        } else {
            None
        };

        // The client opens ZERO substreams: the session must be reclaimed by the
        // idle backstop (the call RETURNS within the wall budget) rather than
        // pinned on `accept_bi` indefinitely.
        let mut session = Box::pin(run_authenticated_mux_quic_data_mode(
            BufferedTlsRecordReader::buffered(server_tcp_read),
            server_tcp_write,
            ServerProbedQuic {
                conn: server_conn,
                h3_control,
                relay_send,
                relay_recv,
            },
            ServerMuxQuicContext {
                session_keys: &session_keys,
                traffic: TrafficConfig::default(),
                fixed_data_target: Some(&target_addr),
                allowed_targets: &[],
                nat64_prefixes: &[],
                cid: 1,
                admission: Some(&admission),
            },
            Duration::from_millis(100),
        ));
        if cancel_with_target {
            let (mut target, _) = tokio::select! {
                result = &mut session => panic!("session ended with a live target: {result:?}"),
                accepted = timeout(Duration::from_secs(5), target_listener.accept()) => {
                    accepted.unwrap().unwrap()
                },
            };
            let mut initial = [0; 4];
            target.read_exact(&mut initial).await.unwrap();
            assert_eq!(&initial, b"live");
            drop(session);
            drop(admission);
            assert_eq!(admissions.available_permits(), 0);
            let target_closed = timeout(Duration::from_secs(5), target.read(&mut [0; 1]))
                .await
                .unwrap();
            assert!(
                matches!(target_closed, Ok(0))
                    || matches!(
                        &target_closed,
                        Err(err)
                            if matches!(
                                err.kind(),
                                io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::BrokenPipe
                            )
                    ),
                "cancelled session must close/reset target socket before releasing admission, got {target_closed:?}"
            );
            timeout(Duration::from_secs(5), async {
                while admissions.available_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(admissions.available_permits(), 1);
            drop(business);
            return;
        }
        tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("a zero-substream silent session must be reclaimed by the idle backstop")
            .expect("idle teardown is a clean session end, not an error");

        // The client observes the agreed idle close code (benign teardown), not a
        // generic error close.
        tokio::time::timeout(
            Duration::from_secs(5),
            crate::transport::udp::endpoint::conn_closed(&client_conn),
        )
        .await
        .expect("the idle close must reach the client");
        assert!(
            is_relay_idle_close_reason(client_conn.close_reason().as_ref()),
            "the backstop must close with RELAY_IDLE_CLOSE_CODE, got {:?}",
            client_conn.close_reason()
        );

        drop(client_tcp);
        drop((probe_send, probe_recv));
    }

    /// M-8: the speed-test DOWNLOAD phase must reclaim a zero-window stall as a
    /// Timeout (the upload phase already did). A client that connects and never
    /// reads drives the server's receive window to zero; once the send buffer
    /// fills, the write would block forever without the per-write idle backstop.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn speed_download_phase_idle_timeout_reclaims_zero_window_stall() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Client connects and NEVER reads.
        let client = tokio::spawn(async move {
            let stream = TcpStream::connect(addr).await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(stream);
        });

        let (server_stream, _) = listener.accept().await.unwrap();
        let (read_half, write_half) = server_stream.into_split();
        let mut client_records = TcpLegReader::buffered(read_half);
        let mut client_write = TcpLegWriter(write_half);
        let chunk = max_plaintext_len(0);
        let mut server_seal = DataRecordCodec::new(
            AeadCodec::new([0x11; 32], [0x22; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        let mut client_open = DataRecordCodec::new(
            AeadCodec::new([0x33; 32], [0x44; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            CLIENT_TO_SERVER_AAD,
        );
        let mut rng = StdRng::seed_from_u64(7);
        let mut scratch = RelaySealScratch::with_payload_capacity(chunk);
        let mut io = SpeedServerIo {
            client_records: &mut client_records,
            client_write: &mut client_write,
            client_open: &mut client_open,
            server_seal: &mut server_seal,
            rng: &mut rng,
            scratch: &mut scratch,
            cid: 1,
        };
        let payload = vec![0_u8; chunk];

        // Inject a short idle; a zero-window stall must surface as Timeout, not hang.
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            write_speed_download_phase(
                &mut io,
                &payload,
                64 * 1024 * 1024, // far exceeds the socket buffers
                SpeedTestAck::download_done(64 * 1024 * 1024),
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("download phase must return within the wall budget (idle backstop fired)");
        assert!(
            matches!(result, Err(HandshakeServerError::Timeout)),
            "a zero-window stall must surface as Timeout, got {result:?}",
        );

        client.abort();
    }

    /// A `LegReader` double for the upload-throughput-floor tests: on each read it
    /// advances the (paused) tokio clock by `advance_per_read`, then returns one
    /// freshly sealed record carrying `payload`, until `max_reads` is reached
    /// (after which it reports a clean EOF). Sealing with the client->server codec
    /// keeps the phase's `client_open` decoder in lockstep.
    struct TrickleLegReader {
        sealer: DataRecordCodec,
        rng: StdRng,
        payload: Vec<u8>,
        advance_per_read: Duration,
        remaining: u64,
    }

    impl LegReader for TrickleLegReader {
        async fn read_record_into(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
            if self.remaining == 0 {
                // Clean end-of-leg (treated as a graceful close by the phase).
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.remaining -= 1;
            tokio::time::advance(self.advance_per_read).await;
            let record = self
                .sealer
                .seal(&self.payload, &mut self.rng)
                .expect("seal a trickle record");
            buf.clear();
            buf.extend_from_slice(&record);
            Ok(())
        }

        async fn try_read_record_into(&mut self, _buf: &mut Vec<u8>) -> Option<io::Result<()>> {
            None
        }

        fn is_clean_close(&self, err: &io::Error) -> bool {
            err.kind() == io::ErrorKind::UnexpectedEof
        }
    }

    /// A no-op `LegWriter`: the floor-trip path errors mid-loop before any write,
    /// so the sink is never exercised.
    struct NullLegWriter;

    struct DelayedSpeedWriter(Duration);

    impl LegWriter for DelayedSpeedWriter {
        async fn write_records(&mut self, _bytes: &[u8]) -> io::Result<()> {
            if !self.0.is_zero() {
                sleep(self.0).await;
            }
            Ok(())
        }

        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn speed_phases_bound_trickle_download_and_blocked_upload_ack() {
        for (upload, delay, should_timeout) in [
            (false, Duration::from_secs(1), true),
            (true, Duration::from_secs(3600), true),
            (false, Duration::ZERO, false),
            (true, Duration::ZERO, false),
        ] {
            let (sealer, mut client_open) = upload_floor_io_codecs();
            let mut client_records = TrickleLegReader {
                sealer,
                rng: StdRng::seed_from_u64(71),
                payload: Vec::new(),
                advance_per_read: Duration::ZERO,
                remaining: 0,
            };
            let mut client_write = DelayedSpeedWriter(delay);
            let mut server_seal = DataRecordCodec::new(
                AeadCodec::new([0x11; 32], [0x22; 12]),
                PaddingProfile::new(0, 0).unwrap(),
                SERVER_TO_CLIENT_AAD,
            );
            let mut rng = StdRng::seed_from_u64(72);
            let mut scratch = RelaySealScratch::with_payload_capacity(max_plaintext_len(0));
            let mut io = SpeedServerIo {
                client_records: &mut client_records,
                client_write: &mut client_write,
                client_open: &mut client_open,
                server_seal: &mut server_seal,
                rng: &mut rng,
                scratch: &mut scratch,
                cid: 1,
            };
            let start = Instant::now();
            let result = if upload {
                read_speed_upload_phase(&mut io, 0, SpeedTestAck::upload_done(0)).await
            } else {
                write_speed_download_phase(
                    &mut io,
                    &[0],
                    64,
                    SpeedTestAck::download_done(64),
                    Duration::from_secs(600),
                )
                .await
            };
            if should_timeout {
                assert!(matches!(result, Err(HandshakeServerError::Timeout)));
                assert!(start.elapsed() <= Duration::from_secs(if upload { 660 } else { 16 }));
            } else {
                result.unwrap();
            }
        }
    }

    #[derive(Clone, Copy)]
    enum ServerDonePeer {
        WrongMarker,
        BadAead,
        Eof,
        PartialEof,
        GraceDone,
        GraceMissing,
        LiveMissing,
    }

    async fn server_done_exchange_case(case: ServerDonePeer) -> Result<(), HandshakeServerError> {
        use crate::crypto::session::AeadCodec;
        use crate::protocol::data::{CLIENT_TO_SERVER_AAD, SERVER_TO_CLIENT_AAD};
        use crate::traffic::PaddingProfile;
        use crate::transport::udp::test_support::loopback_pair;
        use rand::rngs::OsRng;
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
        let mut seal = codec(SERVER_TO_CLIENT_AAD);
        let mut open = codec(CLIENT_TO_SERVER_AAD);
        let mut peer_open = codec(SERVER_TO_CLIENT_AAD);
        let mut peer_seal = codec(CLIENT_TO_SERVER_AAD);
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
        let mut client_records = TlsRecordReader::buffered(client_read);
        let mut exchange = Box::pin(server_exchange_quic_done(
            &server_conn,
            &mut client_write,
            &mut client_records,
            &mut seal,
            &mut open,
            1,
        ));
        let mut peer_reader = TlsRecordReader::new(peer_read);
        timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = &mut exchange => panic!("server concluded before the peer DONE: {result:?}"),
                record = peer_reader.read_record() => {
                    assert_eq!(peer_open.open(&record.unwrap()).unwrap(), QUIC_RELAY_DONE_MARKER);
                }
            }
        }).await.expect("server must first send its correctly sequenced DONE");
        let payload = if matches!(case, ServerDonePeer::WrongMarker) {
            b"wrong marker".as_slice()
        } else {
            QUIC_RELAY_DONE_MARKER
        };
        let mut reply = peer_seal.seal(payload, &mut OsRng).unwrap();
        match case {
            ServerDonePeer::WrongMarker => peer_write.write_all(&reply).await.unwrap(),
            ServerDonePeer::BadAead => {
                *reply.last_mut().unwrap() ^= 1;
                peer_write.write_all(&reply).await.unwrap();
            }
            ServerDonePeer::Eof => peer_write.shutdown().await.unwrap(),
            ServerDonePeer::PartialEof => {
                peer_write.write_all(&reply[..3]).await.unwrap();
                peer_write.shutdown().await.unwrap();
            }
            ServerDonePeer::GraceDone | ServerDonePeer::GraceMissing => {
                peer_write.write_all(&reply[..3]).await.unwrap();
                tokio::select! {
                    result = &mut exchange => panic!("partial DONE was accepted: {result:?}"),
                    _ = sleep(Duration::from_millis(10)) => {}
                }
                client_conn.close(0u32.into(), b"done-test-peer-close");
                timeout(
                    Duration::from_secs(2),
                    crate::transport::udp::endpoint::conn_closed(&server_conn),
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
                if matches!(case, ServerDonePeer::GraceDone) {
                    peer_write.write_all(&reply[3..]).await.unwrap();
                }
            }
            ServerDonePeer::LiveMissing => {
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
    async fn server_quic_done_rejects_wrong_marker_bad_aead_and_tcp_eof() {
        for case in [
            ServerDonePeer::WrongMarker,
            ServerDonePeer::BadAead,
            ServerDonePeer::Eof,
            ServerDonePeer::PartialEof,
        ] {
            let error = server_done_exchange_case(case).await.unwrap_err();
            match case {
                ServerDonePeer::WrongMarker => assert!(
                    matches!(error, HandshakeServerError::Io(e) if e.kind() == io::ErrorKind::InvalidData)
                ),
                ServerDonePeer::BadAead => assert!(matches!(
                    error,
                    HandshakeServerError::DataRecord(DataRecordError::Aead(_))
                )),
                _ => assert!(
                    matches!(error, HandshakeServerError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof)
                ),
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets"]
    async fn server_quic_done_grace_completes_only_a_valid_inflight_record() {
        server_done_exchange_case(ServerDonePeer::GraceDone)
            .await
            .unwrap();
        let error = server_done_exchange_case(ServerDonePeer::GraceMissing)
            .await
            .unwrap_err();
        assert!(
            matches!(error, HandshakeServerError::Io(e) if e.kind() == io::ErrorKind::ConnectionAborted)
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP/UDP sockets and paused-clock liveness pumping"]
    async fn server_quic_done_missing_record_hits_backstop_while_quic_is_alive() {
        let error = server_done_exchange_case(ServerDonePeer::LiveMissing)
            .await
            .unwrap_err();
        assert!(
            matches!(error, HandshakeServerError::Io(e) if e.kind() == io::ErrorKind::TimedOut && e.to_string() == "QUIC fast-plane teardown DONE backstop elapsed")
        );
    }

    #[test]
    fn quic_done_control_records_are_band_shaped_and_preserve_sequence() {
        let mut seal = DataRecordCodec::new(
            AeadCodec::new([0x11; 32], [0x22; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        let mut open = DataRecordCodec::new(
            AeadCodec::new([0x11; 32], [0x22; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        let mut rng = StdRng::seed_from_u64(73);
        let preceding = seal.seal(b"relay tail", &mut rng).unwrap();
        assert_eq!(open.open(&preceding).unwrap(), b"relay tail");
        let mut sizes = std::collections::HashSet::new();
        for _ in 0..32 {
            let record =
                seal_control_frame_band_shaped(&mut seal, QUIC_RELAY_DONE_MARKER, &mut rng)
                    .unwrap();
            let wire_len = record.len() - crate::tls::record::TLS_HEADER_LEN;
            assert!(crate::protocol::command::connect_record_size_is_shaped(
                wire_len
            ));
            sizes.insert(wire_len);
            assert_eq!(open.open(&record).unwrap(), QUIC_RELAY_DONE_MARKER);
        }
        assert!(sizes.len() > 1);
    }

    impl LegWriter for NullLegWriter {
        async fn write_records(&mut self, _bytes: &[u8]) -> io::Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn upload_floor_io_codecs() -> (DataRecordCodec, DataRecordCodec) {
        // Sealer (client->server) and the phase's matching opener share key/nonce/aad.
        let sealer = DataRecordCodec::new(
            AeadCodec::new([0x33; 32], [0x44; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            CLIENT_TO_SERVER_AAD,
        );
        let opener = DataRecordCodec::new(
            AeadCodec::new([0x33; 32], [0x44; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            CLIENT_TO_SERVER_AAD,
        );
        (sealer, opener)
    }

    #[tokio::test(start_paused = true)]
    async fn upload_phase_rejects_a_sub_floor_trickle() {
        // A 1-byte-per-record dribble that advances the clock 60 s per record drives
        // the average rate far below MIN_UPLOAD_BYTES_PER_SEC; once past the grace,
        // the floor must tear the phase down rather than let it pin the slot.
        let (sealer, opener) = upload_floor_io_codecs();
        let mut client_records = TrickleLegReader {
            sealer,
            rng: StdRng::seed_from_u64(1),
            payload: vec![0x5a; 1],
            advance_per_read: Duration::from_secs(60),
            remaining: 10_000,
        };
        let mut client_write = NullLegWriter;
        let mut client_open = opener;
        let mut server_seal = DataRecordCodec::new(
            AeadCodec::new([0x11; 32], [0x22; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        let mut rng = StdRng::seed_from_u64(2);
        let mut scratch = RelaySealScratch::with_payload_capacity(max_plaintext_len(0));
        let mut io = SpeedServerIo {
            client_records: &mut client_records,
            client_write: &mut client_write,
            client_open: &mut client_open,
            server_seal: &mut server_seal,
            rng: &mut rng,
            scratch: &mut scratch,
            cid: 1,
        };

        let result =
            read_speed_upload_phase(&mut io, 1024 * 1024 * 1024, SpeedTestAck::upload_done(0))
                .await;
        let err = result.expect_err("a sub-floor trickle must be rejected");
        match err {
            HandshakeServerError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidData),
            other => panic!("expected InvalidData, got {other:?}"),
        }
        // It must reject promptly (a couple of grace-crossing records), NOT after
        // ~1e9 iterations — the whole point of the floor.
        assert!(
            io.client_records.remaining > 9_990,
            "floor must fire within a few records (remaining {})",
            io.client_records.remaining
        );
    }

    #[tokio::test(start_paused = true)]
    async fn upload_phase_accepts_a_healthy_fast_upload() {
        // A full-rate upload (large records, no clock advance) completes the
        // requested byte count and returns Ok — the floor never false-rejects.
        let (sealer, opener) = upload_floor_io_codecs();
        let chunk = max_plaintext_len(0);
        let total = (chunk as u64) * 4; // four full records
        let mut client_records = TrickleLegReader {
            sealer,
            rng: StdRng::seed_from_u64(3),
            payload: vec![0x42; chunk],
            advance_per_read: Duration::from_secs(0),
            remaining: 8,
        };
        let mut client_write = NullLegWriter;
        let mut client_open = opener;
        let mut server_seal = DataRecordCodec::new(
            AeadCodec::new([0x11; 32], [0x22; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        let mut rng = StdRng::seed_from_u64(4);
        let mut scratch = RelaySealScratch::with_payload_capacity(chunk);
        let mut io = SpeedServerIo {
            client_records: &mut client_records,
            client_write: &mut client_write,
            client_open: &mut client_open,
            server_seal: &mut server_seal,
            rng: &mut rng,
            scratch: &mut scratch,
            cid: 1,
        };

        read_speed_upload_phase(&mut io, total, SpeedTestAck::upload_done(total))
            .await
            .expect("a healthy fast upload must complete without tripping the floor");
    }

    #[tokio::test(start_paused = true)]
    async fn upload_phase_credits_the_current_record_before_the_floor() {
        // Boundary case: a client sends almost nothing during the grace window,
        // then a full record arrives just AFTER the grace boundary. Counting that
        // record's own bytes, it clears the (tiny, ~1 s of active time) floor — so
        // it must NOT be rejected on the stale pre-record total. Reaching the
        // requested byte count and returning Ok proves the credit-then-check order.
        let (sealer, opener) = upload_floor_io_codecs();
        let chunk = max_plaintext_len(0); // ~16 KiB, far above the ~4 KiB floor at 1 s active
        let total = chunk as u64; // exactly one record satisfies the request
        let mut client_records = TrickleLegReader {
            sealer,
            rng: StdRng::seed_from_u64(5),
            // The single read jumps just past the 15 s grace (active ~= 1 s, floor
            // ~= 4 KiB); the record's own ~16 KiB clears it once credited. With the
            // pre-fix stale-total order, uploaded would still be 0 here and reject.
            payload: vec![0x37; chunk],
            advance_per_read: Duration::from_secs(16),
            remaining: 4,
        };
        let mut client_write = NullLegWriter;
        let mut client_open = opener;
        let mut server_seal = DataRecordCodec::new(
            AeadCodec::new([0x11; 32], [0x22; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        let mut rng = StdRng::seed_from_u64(6);
        let mut scratch = RelaySealScratch::with_payload_capacity(chunk);
        let mut io = SpeedServerIo {
            client_records: &mut client_records,
            client_write: &mut client_write,
            client_open: &mut client_open,
            server_seal: &mut server_seal,
            rng: &mut rng,
            scratch: &mut scratch,
            cid: 1,
        };

        read_speed_upload_phase(&mut io, total, SpeedTestAck::upload_done(total))
            .await
            .expect("a full record crossing the grace boundary must be credited, not rejected");
    }

    #[tokio::test(start_paused = true)]
    async fn speed_tcp_done_bounds_an_empty_record_trickle_with_an_absolute_deadline() {
        // #54: padding-only records arriving well inside the per-read backstop
        // must not extend the DONE wait past the anchored phase deadline. Pre-fix,
        // every record reset the 120 s per-read clock, so the trickle ran until
        // the ~1024-record consecutive cap (~34 h of slot pin).
        let (sealer, opener) = upload_floor_io_codecs();
        let mut reader = TrickleLegReader {
            sealer,
            rng: StdRng::seed_from_u64(8),
            payload: Vec::new(), // padding-only: opens to an empty payload range
            advance_per_read: Duration::from_secs(30),
            remaining: 10_000,
        };
        let mut client_open = opener;

        let err = read_speed_tcp_done(&mut reader, &mut client_open, 1)
            .await
            .expect_err("an empty-record trickle must not satisfy the DONE read");
        match err {
            HandshakeServerError::Io(e) => assert_eq!(e.kind(), io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut, got {other:?}"),
        }
        // The deadline must fire after ~QUIC_RELAY_DONE_BACKSTOP of trickle (a
        // handful of 30 s records), NOT after the ~1024-record consecutive cap.
        assert!(
            reader.remaining > 9_900,
            "deadline must fire within a few records (remaining {})",
            reader.remaining
        );
    }

    // #197: a peer that sends its ClientHello promptly (every real client, and any
    // prober that actually speaks) must take exactly the pre-change path — the read
    // resolves inside phase 1, so NO speculative origin connection is opened. This
    // is the no-regression half of the pre-dial change: without it, the fix would
    // have doubled origin connections for ordinary traffic.
    #[tokio::test]
    async fn prompt_first_record_never_predials_the_origin() {
        // Deliberately unroutable: if the prompt path dialed at all, the attempt
        // would show up as a delay here rather than silently succeeding.
        let unreachable_origin = "127.0.0.1:1";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let record = client_hello_fixture_with_key_share("example.com", &[0x33; 32]);
        let sent = record.clone();
        tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&sent).await.unwrap();
            // Hold the connection open so the read cannot finish on EOF instead.
            sleep(Duration::from_secs(30)).await;
        });

        let (mut server_side, _) = listener.accept().await.unwrap();
        let outcome = read_first_client_record_predialing(&mut server_side, unreachable_origin)
            .await
            .expect("a complete first record must read cleanly");

        assert!(
            outcome.predialed_origin.is_none(),
            "a prompt client must not trigger a speculative origin dial"
        );
        assert_eq!(outcome.read, FirstClientRead::Record(record));
    }

    // #197: the fix itself. For a SILENT peer the camouflage origin must be dialed
    // on the pre-dial delay, not after the 8-15s give-up — the origin connection's
    // establishment time is what starts the origin's own idle clock and therefore
    // what sets the close time a keyless prober measures. Asserting the dial lands
    // far below FIRST_RECORD_WAIT_FLOOR is exactly the "no additive 8-15s offset"
    // acceptance criterion; the client-facing read budget is deliberately NOT
    // shortened, which the returned-read assertion below pins.
    #[tokio::test]
    #[ignore = "dynamic wall-clock timing; run serially in the --ignored lane"]
    async fn silent_probe_predials_origin_long_before_the_give_up() {
        use std::time::Instant;

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap().to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // The prober: connects, then says nothing at all. Held for the whole test.
        let _prober = TcpStream::connect(addr).await.unwrap();
        let (mut server_side, _) = listener.accept().await.unwrap();

        let started = Instant::now();
        let reader = tokio::spawn(async move {
            read_first_client_record_predialing(&mut server_side, &origin_addr).await
        });

        // The origin must be reached well inside the give-up floor. A generous
        // ceiling keeps this robust on a loaded CI box while still being an order
        // of magnitude below the 8s floor it is asserting against.
        let accepted = timeout(Duration::from_secs(2), origin_listener.accept())
            .await
            .expect("silent peer must trigger the origin dial before the give-up wait")
            .expect("origin accept must succeed");
        let dialed_after = started.elapsed();

        assert!(
            dialed_after < FIRST_RECORD_WAIT_FLOOR,
            "origin was dialed after {dialed_after:?}, which is not below the {FIRST_RECORD_WAIT_FLOOR:?} \
             give-up floor — the additive close-timing offset is back"
        );
        assert!(
            dialed_after >= FIRST_RECORD_PREDIAL_DELAY,
            "origin was dialed after {dialed_after:?}, before the {FIRST_RECORD_PREDIAL_DELAY:?} \
             silence delay — prompt clients would be paying for an origin connection"
        );

        // The client-facing budget must be untouched: the read is still outstanding
        // long past the pre-dial, i.e. a slow-but-legitimate client has not been
        // cut short by the speculative dial.
        assert!(
            !reader.is_finished(),
            "the first-record read must keep its full budget after a pre-dial"
        );
        drop(accepted);
        reader.abort();
    }

    #[tokio::test]
    async fn fallback_relay_forwards_client_records_after_origin_flight() {
        let first_client_record = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let second_client_record = crate::tls::record::wrap_application_data(b"client-finished")
            .expect("test client record fits");
        let first_origin_record = crate::tls::record::wrap_application_data(b"server-flight")
            .expect("test origin record fits");
        let second_origin_record = crate::tls::record::wrap_application_data(b"origin-reply")
            .expect("test origin reply fits");

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let expected_first = first_client_record.clone();
        let expected_second = second_client_record.clone();
        let origin_first = first_origin_record.clone();
        let origin_second = second_origin_record.clone();
        let origin_task = tokio::spawn(async move {
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            let relayed_first = read_record(&mut origin).await.unwrap();
            assert_eq!(relayed_first, expected_first);
            origin.write_all(&origin_first).await.unwrap();

            let relayed_second = read_record(&mut origin).await.unwrap();
            assert_eq!(relayed_second, expected_second);
            origin.write_all(&origin_second).await.unwrap();
        });

        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            relay_fallback(server_side, &origin_addr.to_string(), first_client_record)
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        let relayed_origin_first = read_record(&mut client).await.unwrap();
        assert_eq!(relayed_origin_first, first_origin_record);
        client.write_all(&second_client_record).await.unwrap();
        let relayed_origin_second = read_record(&mut client).await.unwrap();
        assert_eq!(relayed_origin_second, second_origin_record);
        drop(client);

        origin_task.await.unwrap();
        relay_task.await.unwrap();
    }

    /// H-1: a cap-rejected connection must still receive the origin ServerHello
    /// (relayed), NOT a bare ServerHello-less FIN, so an active prober cannot count
    /// the server's connection cap. Ignored + serial: it uses real sockets and
    /// mutates the process-global cap-shed budget.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets + mutates the process-global cap-shed budget"]
    async fn cap_shed_fallback_relays_serverhello_not_bare_fin() {
        #[cfg(target_os = "linux")]
        let kernel_paths_before = {
            crate::transport::tcp::server_relay_limits(false, 1, mux_session_heap(1)).unwrap();
            // Prove the kernel selector could admit us: staying in userspace
            // must not pass merely because the kernel-splice budget is full.
            let slot = crate::transport::tcp::try_enter_kernel_splice_relay()
                .expect("serial cap-shed test has an available kernel-splice slot");
            drop(slot);
            crate::transport::tcp::splice_path_stats()
        };
        let client_hello = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let server_hello = crate::tls::record::wrap_application_data(b"origin-server-hello")
            .expect("test ServerHello fits");

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let expected_client_hello = client_hello.clone();
        let origin_hello = server_hello.clone();
        let origin_task = tokio::spawn(async move {
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            let relayed = read_record(&mut origin).await.unwrap();
            assert_eq!(relayed, expected_client_hello);
            origin.write_all(&origin_hello).await.unwrap();
        });

        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let origin_addr_str = origin_addr.to_string();
        let relay_task = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            spawn_cap_shed_fallback(server_side, &origin_addr_str)
                .await
                .unwrap()
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        client.write_all(&client_hello).await.unwrap();
        let received = read_record(&mut client).await.unwrap();
        assert_eq!(
            received, server_hello,
            "cap-shed must relay the origin ServerHello, not emit a bare FIN",
        );
        #[cfg(target_os = "linux")]
        {
            let kernel_paths_after = crate::transport::tcp::splice_path_stats();
            assert_eq!(
                (kernel_paths_after.0, kernel_paths_after.1),
                (kernel_paths_before.0, kernel_paths_before.1),
                "cap-shed must bypass kernel splice, even when a slot is available",
            );
        }
        drop(client);
        origin_task.await.unwrap();
        relay_task.await.unwrap();
    }

    /// An older relay must give way before a connection goes without the origin's reply.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets + mutates the process-global cap-shed budget"]
    async fn full_cap_shed_pool_replaces_the_relay_idle_for_longest() {
        async fn echo(peer: &mut TcpStream, bytes: &[u8]) {
            let mut echoed = vec![0; bytes.len()];
            timeout(Duration::from_secs(1), async {
                peer.write_all(bytes).await.unwrap();
                peer.read_exact(&mut echoed).await.unwrap();
            })
            .await
            .expect("the origin must answer");
            assert_eq!(echoed, bytes);
        }

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (mut origin, _) = origin_listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut read, mut write) = origin.split();
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                });
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hello = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let connect = || async {
            let mut peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server_side, _) = listener.accept().await.unwrap();
            let relay = timeout(
                Duration::from_secs(1),
                spawn_cap_shed_fallback(server_side, &origin_addr),
            )
            .await
            .expect("a full fallback pool must not park accept");
            echo(&mut peer, &hello).await;
            (peer, relay)
        };

        let (mut active, _active_relay) = connect().await;
        let (mut idle, idle_relay) = connect().await;
        echo(&mut active, b"request").await;
        let _newer: Vec<_> = std::iter::from_fn(try_enter_cap_shed_fallback).collect();
        sleep(FALLBACK_MIN_AGE).await;

        let (mut newcomer, _newcomer_relay) = connect().await;
        let evicted = timeout(Duration::from_secs(1), idle_relay.unwrap());
        assert_eq!(evicted.await.expect("not the longest idle").unwrap(), None);
        assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
        echo(&mut active, b"request").await;
        echo(&mut newcomer, b"request").await;
        assert_eq!(active_cap_shed_fallbacks(), MIN_FALLBACK_POOL);
    }

    /// Another connection may ask for the slot that an eviction frees before the one
    /// that evicted runs on. Without that slot, the accept loop would stand still.
    #[tokio::test]
    #[ignore = "mutates the process-global cap-shed budget"]
    async fn evicted_cap_shed_slot_goes_to_the_connection_that_evicted() {
        /// A relay that leaves within its eviction, with another connection waiting.
        struct Leaving {
            slot: Mutex<Option<CapShedFallbackSlot>>,
            other: Mutex<Option<CapShedFallbackSlot>>,
        }
        impl std::task::Wake for Leaving {
            fn wake(self: Arc<Self>) {
                drop(self.slot.lock().unwrap().take());
                *self.other.lock().unwrap() = try_enter_cap_shed_fallback();
            }
        }

        let slot = try_enter_cap_shed_fallback().unwrap();
        let relay = Arc::clone(&slot.relay);
        let leaving = Arc::new(Leaving {
            slot: Mutex::new(Some(slot)),
            other: Mutex::new(None),
        });
        let waker = Arc::clone(&leaving).into();
        let evicted = relay.evicted.notified();
        tokio::pin!(evicted);
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(evicted.as_mut().poll(&mut cx).is_pending());
        sleep(FALLBACK_MIN_AGE).await;
        let _newer: Vec<_> = std::iter::from_fn(try_enter_cap_shed_fallback).collect();

        assert!(enter_cap_shed_fallback().await.is_some());
        assert!(leaving.slot.lock().unwrap().is_none());
        assert!(leaving.other.lock().unwrap().is_none());
    }

    /// Saturation must neither spawn an over-budget relay nor park accept.
    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets + mutates the process-global cap-shed budget"]
    async fn cap_shed_saturation_does_not_block_the_listener() {
        let slots: Vec<_> = (0..MIN_FALLBACK_POOL)
            .map(|_| try_enter_cap_shed_fallback().expect("free fallback slot"))
            .collect();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut rejected = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server_side, _) = listener.accept().await.unwrap();
        let close = timeout(
            Duration::from_millis(100),
            spawn_cap_shed_fallback(server_side, "127.0.0.1:9"),
        )
        .await
        .expect("a full fallback pool must not park accept");
        assert!(close.is_none(), "saturation must not spawn another task");
        let mut byte = [0];
        assert_eq!(rejected.read(&mut byte).await.unwrap(), 0);
        let next = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        timeout(Duration::from_millis(100), listener.accept())
            .await
            .expect("unrelated connections remain acceptable")
            .unwrap();
        drop(next);
        drop(slots);
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets + mutates the process-global cap-shed budget"]
    async fn cap_shed_failed_read_holds_slot_through_origin_cleanup() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server_side, _) = listener.accept().await.unwrap();
        let shed = spawn_cap_shed_fallback(
            server_side,
            &origin_listener.local_addr().unwrap().to_string(),
        )
        .await
        .unwrap();
        let (mut origin, _) = timeout(Duration::from_secs(2), origin_listener.accept())
            .await
            .unwrap()
            .unwrap();

        // EOF without a header fails the first read. The speculative origin has
        // already connected and must remain within the same slot while closing.
        peer.shutdown().await.unwrap();
        let mut one = [0_u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(1), origin.read(&mut one))
                .await
                .unwrap()
                .unwrap(),
            0,
        );
        tokio::task::yield_now().await;
        assert!(!shed.is_finished(), "origin has not sent its EOF yet");
        assert_eq!(active_cap_shed_fallbacks(), 1);

        origin.shutdown().await.unwrap();
        timeout(Duration::from_secs(1), shed)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active_cap_shed_fallbacks(), 0);
    }

    /// The cap-shed path must pre-dial the camouflage origin on the SAME schedule as
    /// a healthy splice. Reading with a plain reader deferred the dial until the
    /// 8-15s give-up, so a silent prober that tripped the connection cap started the
    /// ORIGIN's own idle clock 8-15s late and saw the close land that much later than
    /// against a bare origin — an additive, externally selectable close-timing tell
    /// (the cap is reachable pre-auth from the prober's own address). Ignored +
    /// serial: real sockets, wall-clock timing, and it holds a process-global
    /// cap-shed slot.
    #[tokio::test]
    #[ignore = "dynamic wall-clock timing + mutates the process-global cap-shed budget"]
    async fn cap_shed_silent_probe_predials_origin_before_the_give_up() {
        use std::time::Instant;

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap().to_string();

        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        // The prober: connects, then says nothing at all. Held for the whole test.
        let _prober = TcpStream::connect(parallax_addr).await.unwrap();
        let (server_side, _) = parallax_listener.accept().await.unwrap();

        let started = Instant::now();
        let shed = spawn_cap_shed_fallback(server_side, &origin_addr)
            .await
            .unwrap();

        let accepted = timeout(Duration::from_secs(2), origin_listener.accept())
            .await
            .expect("a cap-shed silent peer must dial the origin before the give-up wait")
            .expect("origin accept must succeed");
        let dialed_after = started.elapsed();
        drop(accepted);

        assert!(
            dialed_after < FIRST_RECORD_WAIT_FLOOR,
            "cap-shed dialed the origin after {dialed_after:?}, which is not below the \
             {FIRST_RECORD_WAIT_FLOOR:?} give-up floor — the additive cap-shed \
             close-timing offset is back"
        );

        shed.abort();
    }

    /// H-1 / M-4: a cap-shed close's IDLE-CLOSE TIME must not be separable from a
    /// healthy splice's. The prior design gave cap-shed relays a SEPARATE tight idle
    /// band ([10s, 90s]) that was disjoint from the healthy band ([600s, 660s]); a
    /// prober timing our server-originated FIN on a silent relay could separate the
    /// two populations in a few samples and read "this box is at its cap". This pins
    /// the fix: the cap-shed call site draws its idle from [`cap_shed_fallback_idle`],
    /// which must stay inside the healthy splice band. Sampling the actual call-site
    /// helper (not `fallback_idle_timeout` directly) means a future revert that points
    /// cap-shed at a separate tight band fails HERE. The anti-amplification bound is
    /// carried solely by the 64-concurrency ceiling. (A pre-existing handshake-START
    /// timing difference — cap-shed dials before reading the ClientHello — is out of
    /// scope here and unchanged by the fix.)
    #[test]
    fn cap_shed_fallback_idle_matches_healthy_band() {
        // Sample the cap-shed call site's own idle helper: every value it can produce
        // must be a value the healthy splice band ([floor, floor + jitter]) contains.
        for _ in 0..256 {
            let idle = cap_shed_fallback_idle();
            assert!(
                idle >= FALLBACK_IDLE_TIMEOUT_FLOOR
                    && idle <= FALLBACK_IDLE_TIMEOUT_FLOOR + FALLBACK_IDLE_TIMEOUT_JITTER,
                "cap-shed idle must sit inside the healthy splice band so the close \
                 time is not a separable 'box at cap' tell",
            );
        }
        // The anti-DoS-amplification backstop is the hard concurrency ceiling, not a
        // tightened idle; pin it so a future edit cannot quietly remove it.
        assert_eq!(MIN_FALLBACK_POOL, 64);
        assert_eq!(crate::transport::tcp::MAX_FALLBACK_POOL, 512);
    }

    #[tokio::test]
    async fn fallback_relay_idle_timeout_closes_empty_probe() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            let mut one = [0_u8; 1];
            origin.read(&mut one).await.unwrap()
        });

        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            let fallback = TcpStream::connect(origin_addr).await.unwrap();
            relay_fallback_with_idle_timeout(
                server_side,
                fallback,
                Duration::from_millis(30),
                try_enter_kernel_splice_relay(),
            )
            .await
            .unwrap();
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        let mut one = [0_u8; 1];
        let client_read = timeout(Duration::from_millis(500), client.read(&mut one))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(client_read, 0);
        assert_eq!(origin_task.await.unwrap(), 0);
        relay_task.await.unwrap();
    }

    /// #262: the userspace fallback relay's forward writes must be bounded by the
    /// SAME idle timeout as its reads. `write_all` is awaited inside the selected
    /// `select!` arm, where the pinned idle sleep is not polled, so a zero-window
    /// peer (accepts but never reads) would stall the write forever, pinning the
    /// connection permit — an unauthenticated DoS. The kernel splice path already
    /// polls the write fd against the idle bound; this pins the userspace loop's
    /// parity. Drives `relay_fallback_userspace_loop` directly because the
    /// production entry may route to the kernel splice path on Linux.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn fallback_userspace_relay_write_stall_hits_idle_timeout() {
        // client -> parallax pair: the probe writes an oversized payload.
        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(parallax_addr).await.unwrap();
            // Far exceeds the socket buffers; the task blocks mid-write and keeps
            // the socket open for the duration of the test.
            let big = vec![0_u8; 64 * 1024 * 1024];
            let _ = stream.write_all(&big).await;
            sleep(Duration::from_secs(30)).await;
            drop(stream);
        });
        let (client_side, _) = parallax_listener.accept().await.unwrap();

        // parallax -> origin pair: the origin accepts and NEVER reads, so its
        // receive window goes to zero once the buffers fill.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (s, _) = origin_listener.accept().await.unwrap();
            sleep(Duration::from_secs(30)).await;
            drop(s);
        });
        let fallback = TcpStream::connect(origin_addr).await.unwrap();

        let (mut client_read, mut client_write) = client_side.into_split();
        let (mut fallback_read, mut fallback_write) = fallback.into_split();

        let result = timeout(
            Duration::from_secs(5),
            relay_fallback_userspace_loop(
                &mut client_read,
                &mut client_write,
                &mut fallback_read,
                &mut fallback_write,
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("a zero-window stall on the forward write must hit the idle timeout, not hang");
        result.expect("write-side idle timeout is a clean relay exit");

        client.abort();
        origin.abort();
    }

    #[test]
    fn first_record_wait_and_idle_backstop_both_jitter_within_band() {
        // Helper-level test (does not assert the production call-site wiring; the
        // wiring is exercised by the relay/handshake integration tests).
        let mut first_record_values = std::collections::HashSet::new();
        let mut idle_values = std::collections::HashSet::new();
        for _ in 0..128 {
            let wait = first_record_wait_timeout();
            assert!(
                wait >= FIRST_RECORD_WAIT_FLOOR,
                "first-record wait must never drop below the floor"
            );
            assert!(
                wait <= FIRST_RECORD_WAIT_FLOOR + FIRST_RECORD_WAIT_JITTER,
                "first-record wait must stay within floor + jitter"
            );
            first_record_values.insert(wait.as_millis());

            // The idle backstop is now jittered (M-3) so the all-silent close is not
            // a fixed, round ~600s ParallaX signature: it stays within the band.
            let idle = fallback_idle_timeout();
            assert!(
                idle >= FALLBACK_IDLE_TIMEOUT_FLOOR,
                "idle backstop must never drop below the floor"
            );
            assert!(
                idle <= FALLBACK_IDLE_TIMEOUT_FLOOR + FALLBACK_IDLE_TIMEOUT_JITTER,
                "idle backstop must stay within floor + jitter"
            );
            idle_values.insert(idle.as_millis());
        }
        // Both give-ups must be randomized so a prober cannot read a fixed constant.
        assert!(
            first_record_values.len() > 1,
            "first-record wait must be randomized, not a fixed constant"
        );
        assert!(
            idle_values.len() > 1,
            "idle backstop must be randomized, not a fixed 600s tell"
        );
    }

    #[test]
    fn origin_facing_timeout_stays_fixed_and_first_record_floor_matches_legacy() {
        // Origin-facing operations must keep the fixed timeout (jittering them
        // would only add latency to legit clients), and the client-facing floor
        // must equal the pre-jitter fixed value so no client gets less time.
        assert_eq!(HANDSHAKE_TIMEOUT, Duration::from_secs(8));
        // Anchor the client-facing floor to the pre-jitter legacy value (8s)
        // directly, NOT to HANDSHAKE_TIMEOUT: the two are now deliberately
        // independent (origin-facing vs client-facing), so coupling them would
        // make an origin-side change spuriously break this client-side test.
        assert_eq!(FIRST_RECORD_WAIT_FLOOR, Duration::from_secs(8));
        assert!(FIRST_RECORD_WAIT_JITTER > Duration::from_secs(0));
        assert_eq!(FALLBACK_IDLE_TIMEOUT_JITTER, Duration::from_secs(60));
        // The constants are the defaults when no config override is installed,
        // and must match the config default_*_ms values (config.rs): 8000 / 7000
        // / 600000 / 60000. Pin the idle floor here so the two cannot drift apart.
        assert_eq!(FALLBACK_IDLE_TIMEOUT_FLOOR, Duration::from_secs(600));
        let defaults = TimeoutTuning::defaults();
        assert_eq!(defaults.first_record_floor, FIRST_RECORD_WAIT_FLOOR);
        assert_eq!(defaults.first_record_jitter, FIRST_RECORD_WAIT_JITTER);
        assert_eq!(defaults.fallback_idle_floor, FALLBACK_IDLE_TIMEOUT_FLOOR);
        assert_eq!(defaults.fallback_idle_jitter, FALLBACK_IDLE_TIMEOUT_JITTER);
    }

    #[tokio::test]
    async fn fallback_relay_connect_failure_closes_client_with_fin() {
        // Reserve a port and immediately release it so the camouflage-origin
        // dial is refused deterministically.
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            relay_fallback(
                server_side,
                &dead_addr.to_string(),
                b"probe-prefix".to_vec(),
            )
            .await
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        let mut buf = [0_u8; 16];
        // The client must observe a prompt, graceful close (EOF / FIN). A reset
        // would surface here as an Err, failing the inner expect.
        let n = timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("client should observe a prompt close, not hang")
            .expect("fallback connect failure must close the client with a FIN, not a RST");
        assert_eq!(
            n, 0,
            "client must see EOF (FIN) after an origin dial failure"
        );

        let relay_result = relay_task.await.unwrap();
        assert!(
            relay_result.is_err(),
            "relay_fallback must surface the origin dial failure"
        );
    }

    #[tokio::test]
    async fn prefix_ccs_is_forwarded_without_changing_server_hello_context() {
        for fragmented in [false, true] {
            let server_keys = X25519KeyPair::generate();
            let identity_keys = identity::keypair();
            let mut session = crate::tls::safari27::Safari27TlsCamouflage
                .start("example.com".to_owned(), PSK, &server_keys.public)
                .unwrap();
            let first_client_record = session.client_hello_bytes().to_vec();
            let client_hello = parse_client_hello(&first_client_record).unwrap();
            let mut hello = server_hello_fixture();
            let session_id = parse_server_hello(&hello).unwrap().session_id_range;
            hello[session_id].copy_from_slice(&first_client_record[client_hello.session_id_range]);
            let wire = if fragmented {
                crate::tls::server_hello::tests::fragment_handshake_record(&hello, &[2, 40])
            } else {
                hello
            };
            let expected_hello = wire.clone();
            let expected_first = first_client_record.clone();
            let fallback = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fallback_addr = fallback.local_addr().unwrap();
            let origin = tokio::spawn(async move {
                let (mut stream, _) = fallback.accept().await.unwrap();
                assert_eq!(read_record(&mut stream).await.unwrap(), expected_first);
                let prefix = crate::tls::record::change_cipher_spec().repeat(2);
                stream.write_all(&[prefix, wire].concat()).await.unwrap();
            });
            let replay = tempfile::tempdir().unwrap();
            let config = authenticated_server_config(
                fallback_addr,
                &server_keys,
                &identity_keys,
                replay.path().join("replay.cache"),
            );
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let expected_first = first_client_record.clone();
            let accepted = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                accept_authenticated(
                    stream,
                    &config,
                    PSK,
                    server_keys.public,
                    Zeroizing::new([0x42; 32]),
                    expected_first,
                    AuthenticatedHello {
                        sni: "example.com".to_owned(),
                        x25519_key_share: [0x22; 32],
                        timestamp: 1_700_000_001,
                        nonce: [7; 8],
                        transcript_fingerprint: [8; 32],
                    },
                )
                .await
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            // Observe one untouched prefix on the real socket; the real client
            // reader then drops the other prefix before returning SH-only bytes.
            assert_eq!(
                read_record(&mut client).await.unwrap(),
                crate::tls::record::change_cipher_spec()
            );
            let (received, events) = session
                .read_server_hello_record_for_test(&mut client)
                .await
                .unwrap();
            assert_eq!(received, expected_hello);
            assert_eq!(events.len(), if fragmented { 4 } else { 2 });
            assert_eq!(events[0].content_type, 0x14);
            assert_eq!(events[0].len, 1);
            let server = accepted.await.unwrap().unwrap();
            let client_keys = crate::handshake::client::derive_session_keys_from_shared(
                PSK,
                &[0x42; 32],
                &first_client_record,
                &received,
            )
            .unwrap();
            assert_eq!(
                server.session_keys.transcript_hash,
                client_keys.transcript_hash
            );
            assert_eq!(server.session_keys.client_key, client_keys.client_key);
            assert_eq!(server.session_keys.server_key, client_keys.server_key);
            origin.await.unwrap();
        }
    }

    #[tokio::test]
    async fn strict_tls13_rejection_relays_origin_server_hello_first() {
        for coalesced in [false, true] {
            assert_legacy_server_hello_forwarding(true, coalesced).await;
        }
    }

    #[tokio::test]
    async fn non_strict_tls13_accepts_coalesced_legacy_server_flight() {
        for coalesced in [false, true] {
            assert_legacy_server_hello_forwarding(false, coalesced).await;
        }
    }

    async fn assert_legacy_server_hello_forwarding(strict_tls13: bool, coalesced: bool) {
        let mut tls12_server_hello = server_hello_fixture_with_tls12_selected();
        if coalesced {
            let certificate = rcgen::generate_simple_self_signed(vec!["example.com".to_owned()])
                .unwrap()
                .cert
                .der()
                .to_vec();
            let cert_len = certificate.len() as u32;
            let mut message = vec![11]; // TLS 1.2 Certificate handshake message.
            message.extend_from_slice(&(cert_len + 6).to_be_bytes()[1..]);
            message.extend_from_slice(&(cert_len + 3).to_be_bytes()[1..]);
            message.extend_from_slice(&cert_len.to_be_bytes()[1..]);
            message.extend_from_slice(&certificate);
            tls12_server_hello.extend_from_slice(&message);
            let payload_len = (tls12_server_hello.len() - TLS_HEADER_LEN) as u16;
            tls12_server_hello[3..5].copy_from_slice(&payload_len.to_be_bytes());
        }
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let expected_first_client_record =
            client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let origin_record = tls12_server_hello.clone();
        let fallback_task = tokio::spawn(async move {
            let (mut origin, _) = fallback_listener.accept().await.unwrap();
            let relayed_first = read_record(&mut origin).await.unwrap();
            assert_eq!(relayed_first, expected_first_client_record);
            origin.write_all(&origin_record).await.unwrap();
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let replay_cache_dir = tempfile::tempdir().unwrap();
        let mut config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_dir.path().join("parallax-replay.cache"),
        );
        config.strict_tls13 = strict_tls13;
        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let first_client_record = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let expected_context = transcript_hash(&first_client_record, &tls12_server_hello);
        let accepted = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            accept_authenticated(
                server_side,
                &config,
                &[0x5a_u8; 32],
                server_keys.public,
                zeroize::Zeroizing::new([0x42_u8; 32]),
                first_client_record,
                AuthenticatedHello {
                    sni: String::from("example.com"),
                    x25519_key_share: [0x22; 32],
                    timestamp: 1_700_000_001,
                    nonce: [7; 8],
                    transcript_fingerprint: [8; 32],
                },
            )
            .await
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        let relayed = read_record(&mut client).await.unwrap();
        assert_eq!(relayed, tls12_server_hello);

        let result = accepted.await.unwrap();
        if strict_tls13 {
            assert!(matches!(result, Err(HandshakeServerError::Tls13Required)));
        } else {
            let handshake = result.unwrap();
            assert!(!handshake.server_hello.tls13_selected);
            assert_eq!(handshake.session_keys.transcript_hash, expected_context);
        }
        fallback_task.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn authenticated_connection_switches_to_data_mode() {
        let (fallback_addr, fallback_task) = spawn_server_hello_fallback().await;
        let (target_addr, target_task) = spawn_ping_pong_target().await;

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let client_keys = X25519KeyPair::generate();
        let _replay_cache_dir = tempfile::tempdir().unwrap();
        let replay_cache_path = _replay_cache_dir.path().join("parallax-replay.cache");
        let traffic = TrafficConfig::default();
        let mut config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_path,
        );
        config.data_target = Some(target_addr.to_string());
        let (parallax_addr, server_task) = spawn_authenticated_server(config, traffic).await;
        let (mut client, mut data_session, mut rng) = open_authenticated_data_session(
            parallax_addr,
            &server_keys,
            &server_identity_keys.public,
            &client_keys,
            traffic,
        )
        .await;

        send_ping_connect(&mut client, &mut data_session, &mut rng, target_addr).await;

        close_authenticated_data_session(client, data_session, &mut rng).await;
        server_task.await.unwrap();
        target_task.await.unwrap();
        fallback_task.await.unwrap();
    }

    /// A phone opens many mux sessions at once from one address; once a session
    /// proves its keys with a first data record it must stop counting against the
    /// per-source cap, which exists to bound unauthenticated slot pinning. A
    /// handshake that authenticates but never sends data keeps its slot.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn authenticated_session_releases_its_source_slot() {
        let (fallback_addr, fallback_task) = spawn_server_hello_fallback().await;
        let (target_addr, target_task) = spawn_ping_pong_target().await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let client_keys = X25519KeyPair::generate();
        let replay_dir = tempfile::tempdir().unwrap();
        let traffic = TrafficConfig::default();
        let mut config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        config.data_target = Some(target_addr.to_string());
        let limiter = SourceLimiter::new(1, 1, 64, 4);
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let slot = Arc::clone(&limiter).try_admit(loopback).unwrap();
        assert!(Arc::clone(&limiter).try_admit(loopback).is_none());
        let (parallax_addr, server_task) = spawn_admitted_server(config, traffic, slot).await;
        let (mut client, mut data_session, mut rng) = open_authenticated_data_session(
            parallax_addr,
            &server_keys,
            &server_identity_keys.public,
            &client_keys,
            traffic,
        )
        .await;

        assert!(
            Arc::clone(&limiter).try_admit(loopback).is_none(),
            "an authenticated handshake without a data record keeps its source slot"
        );
        send_ping_connect(&mut client, &mut data_session, &mut rng, target_addr).await;
        assert!(
            Arc::clone(&limiter).try_admit(loopback).is_some(),
            "a live data-mode session must not hold its source slot"
        );

        close_authenticated_data_session(client, data_session, &mut rng).await;
        server_task.await.unwrap();
        target_task.await.unwrap();
        fallback_task.await.unwrap();
    }

    /// Someone on the path holds a ClientHello back and delivers a copy of it first.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn a_copy_ahead_of_the_client_hello_does_not_cost_the_session() {
        let share = ADMITTED_FALLBACK_SLOTS.get_or_init(|| Semaphore::new(1));
        let free = share.available_permits();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let mut connections = Vec::new();
            loop {
                let (mut stream, _) = origin.accept().await.unwrap();
                read_record(&mut stream).await.unwrap();
                stream.write_all(&server_hello_fixture()).await.unwrap();
                connections.push(stream);
            }
        });
        let (target_addr, target_task) = spawn_ping_pong_target().await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let client_keys = X25519KeyPair::generate();
        let replay_dir = tempfile::tempdir().unwrap();
        let mut config = authenticated_server_config(
            origin_addr,
            &server_keys,
            &server_identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        config.data_target = Some(target_addr.to_string());
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let config = Arc::new(config);
            loop {
                let (stream, _) = server.accept().await.unwrap();
                let config = Arc::clone(&config);
                tokio::spawn(async move {
                    let traffic = TrafficConfig::default();
                    handle_connection(stream, &config, traffic, &UdpConfig::default(), PSK).await
                });
            }
        });
        let path = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let path_addr = path.local_addr().unwrap();
        let path_task = tokio::spawn(async move {
            let (mut client, _) = path.accept().await.unwrap();
            let hello = read_record(&mut client).await.unwrap();
            let mut copy = TcpStream::connect(server_addr).await.unwrap();
            copy.write_all(&hello).await.unwrap();
            assert_eq!(
                read_record(&mut copy).await.unwrap(),
                server_hello_fixture()
            );
            let mut original = TcpStream::connect(server_addr).await.unwrap();
            original.write_all(&hello).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut original).await;
        });

        let session = open_authenticated_data_session(
            path_addr,
            &server_keys,
            &server_identity_keys.public,
            &client_keys,
            TrafficConfig::default(),
        );
        let (mut client, mut data_session, mut rng) = timeout(Duration::from_secs(5), session)
            .await
            .expect("the copy must not take the place of the client");
        send_ping_connect(&mut client, &mut data_session, &mut rng, target_addr).await;
        assert_eq!(
            share.available_permits(),
            free,
            "a committed session is no copy any more"
        );
        close_authenticated_data_session(client, data_session, &mut rng).await;
        target_task.await.unwrap();
        path_task.await.unwrap();
        server_task.abort();
        origin_task.abort();
    }

    /// The other side of the exemption: a splice to the origin (a prober, or any
    /// ClientHello that fails authentication) keeps its source slot until it ends.
    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn fallback_connection_keeps_its_source_slot() {
        let (fallback_addr, fallback_task) = spawn_server_hello_fallback().await;
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let replay_dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_dir.path().join("parallax-replay.cache"),
        );
        let limiter = SourceLimiter::new(1, 1, 64, 4);
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let slot = Arc::clone(&limiter).try_admit(loopback).unwrap();
        let (parallax_addr, server_task) =
            spawn_admitted_server(config, TrafficConfig::default(), slot).await;
        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        client
            .write_all(&client_hello_fixture_with_key_share(
                "example.com",
                &[0x22; 32],
            ))
            .await
            .unwrap();
        assert_eq!(
            read_record(&mut client).await.unwrap(),
            server_hello_fixture()
        );

        assert!(
            Arc::clone(&limiter).try_admit(loopback).is_none(),
            "an unauthenticated splice must keep its source slot"
        );
        drop(client);
        server_task.await.unwrap();
        fallback_task.await.unwrap();
        assert!(Arc::clone(&limiter).try_admit(loopback).is_some());
    }

    async fn spawn_admitted_server(
        config: ServerConfig,
        traffic: TrafficConfig,
        slot: SourcePermit,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let secrets = ServerRuntimeSecrets::decode(&config).unwrap();
            let replay_cache = shared_replay_cache(&config, PSK).await.unwrap();
            handle_connection_inner(
                stream,
                &config,
                traffic,
                &UdpConfig::default(),
                PSK,
                Some(replay_cache),
                &secrets,
                1,
                None,
                Some(slot),
            )
            .await
            .unwrap();
        });
        (addr, task)
    }

    async fn spawn_server_hello_fallback() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _client_hello = read_record(&mut stream).await.unwrap();
            stream.write_all(&server_hello_fixture()).await.unwrap();

            let mut one = [0_u8; 1];
            let _ = timeout(Duration::from_millis(500), stream.read(&mut one)).await;
        });
        (addr, task)
    }

    async fn spawn_ping_pong_target() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut initial = [0_u8; 4];
            stream.read_exact(&mut initial).await.unwrap();
            assert_eq!(&initial, b"ping");
            stream.write_all(b"pong").await.unwrap();
        });
        (addr, task)
    }

    fn authenticated_server_config(
        fallback_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_keys: &identity::MlDsaKeyPair,
        replay_cache_path: std::path::PathBuf,
    ) -> ServerConfig {
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            fallback_addr: fallback_addr.to_string(),
            data_target: None,
            allowed_targets: vec![],
            nat64_prefixes: vec![],
            private_key: STANDARD.encode(server_keys.private).into(),
            identity_secret_key: STANDARD.encode(&server_identity_keys.secret).into(),
            pq_mode: PqMode::Legacy,
            data_aead: DataAeadPolicy::Auto,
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

    async fn spawn_authenticated_server(
        config: ServerConfig,
        traffic: TrafficConfig,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, &config, traffic, &UdpConfig::default(), PSK)
                .await
                .unwrap();
        });
        (addr, task)
    }

    async fn open_authenticated_data_session(
        parallax_addr: SocketAddr,
        server_keys: &X25519KeyPair,
        server_identity_public_key: &[u8],
        client_keys: &X25519KeyPair,
        traffic: TrafficConfig,
    ) -> (TcpStream, ClientDataSession, StdRng) {
        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        let auth_key =
            *derive_client_auth_key(PSK, &client_keys.private, &server_keys.public).unwrap();
        // `handle_connection` now commits this ClientHello into a real replay
        // cache before the PQ rekey. A frozen 2023 timestamp is Stale and the
        // server closes instead of answering PX1K.
        let client_hello = masked_authed_client_hello(
            &server_keys.private,
            &client_keys.public,
            &[0x44_u8; 32],
            "example.com",
            &auth_key,
            current_unix_timestamp().unwrap(),
        );
        let mut rng = StdRng::seed_from_u64(20);
        client.write_all(&client_hello).await.unwrap();

        let server_hello_record = read_record(&mut client).await.unwrap();
        let _server_hello = parse_server_hello(&server_hello_record).unwrap();
        let session_keys = crate::handshake::client::derive_session_keys(
            PSK,
            &client_keys.private,
            &server_keys.public,
            &client_hello,
            &server_hello_record,
        )
        .unwrap();
        let mut data_session = ClientDataSession::new(session_keys, traffic).unwrap();
        let (pq_record, pending_rekey) = data_session.build_pq_rekey_record(&mut rng).unwrap();
        client.write_all(&pq_record).await.unwrap();
        // Drive the real client receive path: skips residual camouflage and
        // reassembles the server's chunked PX1K (PAR-21), against the real server.
        crate::client::runtime::apply_server_key_exchange_after_residuals(
            &mut client,
            &mut data_session,
            &pending_rekey,
            PSK,
        )
        .await
        .unwrap();
        let mut identity_payload = Vec::new();
        loop {
            let identity_record = read_record(&mut client).await.unwrap();
            let chunk = data_session
                .open_server_identity_chunk(&identity_record)
                .unwrap();
            assert_eq!(chunk.offset as usize, identity_payload.len());
            identity_payload.extend_from_slice(&chunk.bytes);
            if identity_payload.len() == chunk.total_len as usize {
                break;
            }
        }
        data_session
            .verify_server_identity_payload(
                &identity_payload,
                server_identity_public_key,
                &server_keys.public,
            )
            .unwrap();

        (client, data_session, rng)
    }

    fn replace_tls13_supported_version_with_tls12(record: &mut [u8]) {
        let needle = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
        let offset = record
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("ClientHello fixture carries supported_versions TLS 1.3");
        record[offset + needle.len() - 1] = 0x03;
        assert!(!parse_client_hello(record).unwrap().tls13_supported);
    }

    fn server_hello_fixture_with_tls12_selected() -> Vec<u8> {
        let mut record = server_hello_fixture();
        let needle = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        let offset = record
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("ServerHello fixture carries supported_versions TLS 1.3");
        record[offset + needle.len() - 1] = 0x03;
        assert!(!parse_server_hello(&record).unwrap().tls13_selected);
        record
    }

    async fn send_ping_connect(
        client: &mut TcpStream,
        data_session: &mut ClientDataSession,
        rng: &mut StdRng,
        target_addr: SocketAddr,
    ) {
        let connect = ConnectRequest {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
            initial_payload: b"ping".to_vec(),
        };
        let connect_record = data_session
            .build_connect_record_with_auth_eof(connect, rng)
            .unwrap();
        client.write_all(&connect_record).await.unwrap();

        let response_record = read_record(client).await.unwrap();
        let response = data_session.open_server_record(&response_record).unwrap();
        assert_eq!(response, b"pong");
    }

    async fn close_authenticated_data_session(
        mut client: TcpStream,
        data_session: ClientDataSession,
        rng: &mut StdRng,
    ) {
        let (mut client_seal, mut server_open) = data_session.into_data_codecs();
        let mut eof_record = Vec::new();
        client_seal.seal_eof_into(rng, &mut eof_record).unwrap();
        client.write_all(&eof_record).await.unwrap();
        client.shutdown().await.unwrap();
        let mut server_eof = read_record(&mut client).await.unwrap();
        assert_eq!(
            server_open
                .open_in_place_payload_range_or_eof(&mut server_eof)
                .unwrap(),
            crate::protocol::data::OpenedRecord::Eof
        );
    }

    #[test]
    fn zero_rtt_replay_cache_path_is_a_sibling_with_0rtt_suffix() {
        // The 0-RTT cache path must be the auth cache path with ".0rtt" appended to
        // its file name (same directory). A `-> Default::default()` body replacement
        // would yield an empty path; pin the exact derivation.
        let auth = std::path::Path::new("/var/lib/parallax/replay.cache");
        let zero = zero_rtt_replay_cache_path(auth);
        assert_eq!(
            zero,
            std::path::PathBuf::from("/var/lib/parallax/replay.cache.0rtt")
        );
        // Same parent directory, distinct file name.
        assert_eq!(zero.parent(), auth.parent());
        assert_ne!(zero, auth.to_path_buf());

        // A path with no file name falls back to the default base name + suffix.
        let fallback = zero_rtt_replay_cache_path(std::path::Path::new("/"));
        assert!(fallback
            .to_string_lossy()
            .ends_with("parallax-replay.cache.0rtt"));
    }

    #[test]
    fn quic_ticket_key_rotates_with_the_guard_even_when_credentials_are_reused() {
        let state = tempfile::tempdir().unwrap();
        let server = authenticated_server_config(
            "127.0.0.1:443".parse().unwrap(),
            &X25519KeyPair::generate(),
            &identity::keypair(),
            state.path().join("replay.cache"),
        );
        let psk = [0x93; 32];
        let first = load_quic_zero_rtt_keys(&server, &psk).unwrap();
        let restarted = load_quic_zero_rtt_keys(&server, &psk).unwrap();
        assert!(first.stek.as_slice() != restarted.stek.as_slice());
    }

    #[test]
    fn marker_replay_cache_path_is_a_sibling_with_marker_suffix() {
        // Mirror of the 0-RTT path test for the origin-splice marker cache: the path
        // must be the auth cache path with ".marker" appended (same directory). Kills
        // the `-> Default::default()` body replacement.
        let auth = std::path::Path::new("/var/lib/parallax/replay.cache");
        let marker = marker_replay_cache_path(auth);
        assert_eq!(
            marker,
            std::path::PathBuf::from("/var/lib/parallax/replay.cache.marker")
        );
        assert_eq!(marker.parent(), auth.parent());
        assert_ne!(marker, auth.to_path_buf());

        let fallback = marker_replay_cache_path(std::path::Path::new("/"));
        assert!(fallback
            .to_string_lossy()
            .ends_with("parallax-replay.cache.marker"));
    }

    #[tokio::test]
    async fn stable_quic_carrier_requires_a_readable_marker_journal() {
        let server_keys = X25519KeyPair::generate();
        let identity_keys = identity::keypair();
        let dir = tempfile::tempdir().unwrap();
        let mut config = authenticated_server_config(
            "127.0.0.1:9".parse().unwrap(),
            &server_keys,
            &identity_keys,
            dir.path().join("parallax-replay.cache"),
        );
        config.listen = "127.0.0.1:0".parse().unwrap();

        assert!(build_quic_carrier_for_test(&config, PSK).await.is_ok());
        std::fs::create_dir(marker_replay_cache_path(&config.replay_cache_path)).unwrap();
        let Err(error) = build_quic_carrier_for_test(&config, PSK).await else {
            panic!("a directory cannot be used as the marker journal");
        };
        assert!(error.to_string().contains("marker replay journal"));

        #[cfg(unix)]
        {
            let journal = marker_replay_cache_path(&config.replay_cache_path);
            std::fs::remove_dir(&journal).unwrap();
            std::os::unix::fs::symlink(dir.path().join("missing.cache"), journal).unwrap();
            assert!(build_quic_carrier_for_test(&config, PSK).await.is_err());
        }
    }

    #[test]
    fn client_hello_fingerprint_is_sha256_of_the_record() {
        // The fingerprint feeds the replay cache key, so it must be the real SHA-256
        // of the first record, not a constant. A `-> [0;32]` / `-> [1;32]` body
        // replacement would collapse every distinct ClientHello to the same key
        // (breaking replay detection); pin it to the actual digest and require it to
        // vary across inputs.
        let record = b"\x16\x03\x01\x00\x05hello";
        let fp = client_hello_fingerprint(record);
        assert_eq!(fp, <[u8; 32]>::from(Sha256::digest(record)));
        assert_ne!(fp, [0_u8; 32]);
        assert_ne!(fp, [1_u8; 32]);
        // Distinct records must yield distinct fingerprints.
        assert_ne!(fp, client_hello_fingerprint(b"a different record"));
    }

    #[test]
    fn server_runtime_secrets_getters_return_the_decoded_keys() {
        // The private/public getters must return the decoded key material, not a
        // fixed [0;32]/[1;32]. Decode a config built from a known X25519 keypair and
        // assert the getters match (and that the public key is the X25519 image of
        // the private key, which is how decode() derives it).
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let replay_cache_dir = tempfile::tempdir().unwrap();
        let fallback_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_dir.path().join("parallax-replay.cache"),
        );

        let secrets = ServerRuntimeSecrets::decode(&config).unwrap();
        assert_eq!(secrets.private_key(), &server_keys.private);
        assert_eq!(secrets.server_public_key(), server_keys.public);
        // Cross-check the derivation: public == X25519(private).
        assert_eq!(
            secrets.server_public_key(),
            x25519_public_from_private(secrets.private_key())
        );
        // Sanity: the real keys are not the mutant's degenerate constants.
        assert_ne!(secrets.private_key(), &[0_u8; 32]);
        assert_ne!(secrets.private_key(), &[1_u8; 32]);
    }

    #[test]
    fn replay_freshness_window_outlasts_the_prepq_deadline() {
        // The replay freshness window must be the pre-PQ idle floor PLUS the default
        // replay window (clock-skew slack), so a slow-but-legitimate client whose
        // ClientHello timestamp is committed up to the floor later is not rejected as
        // Stale. A `-> 0` / `-> 1` body replacement would collapse the window and
        // re-introduce that rejection; pin it to the real sum (which far exceeds 1).
        let expected = timeout_tuning().fallback_idle_floor.as_secs() + DEFAULT_REPLAY_WINDOW_SECS;
        assert_eq!(replay_freshness_window_secs(), expected);
        assert!(
            replay_freshness_window_secs() >= DEFAULT_REPLAY_WINDOW_SECS,
            "the window must never be smaller than the skew slack"
        );
        assert!(replay_freshness_window_secs() > 1);
    }

    #[test]
    fn outbound_egress_filter_denies_every_special_range() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        // SSRF / egress policy: each address below is denied by EXACTLY one rule in
        // is_denied_outbound_ipv4 / is_denied_outbound_ip, so a mutation that breaks
        // that rule (|| -> &&, == -> !=, && -> ||) re-opens the corresponding range
        // and this assertion catches it. Security-critical: a hole here lets an
        // authenticated client reach loopback/RFC1918/cloud-metadata-adjacent space.
        let denied_v4: &[(Ipv4Addr, &str)] = &[
            (Ipv4Addr::new(127, 0, 0, 1), "loopback"),
            (Ipv4Addr::new(10, 0, 0, 1), "private 10/8"),
            (Ipv4Addr::new(172, 16, 0, 1), "private 172.16/12"),
            (Ipv4Addr::new(192, 168, 1, 1), "private 192.168/16"),
            (
                Ipv4Addr::new(169, 254, 0, 1),
                "link-local (incl. cloud metadata)",
            ),
            (Ipv4Addr::new(0, 0, 0, 0), "unspecified / octets[0]==0"),
            (Ipv4Addr::new(0, 1, 2, 3), "octets[0]==0 'this network'"),
            (Ipv4Addr::new(224, 0, 0, 1), "multicast"),
            (Ipv4Addr::new(255, 255, 255, 255), "broadcast"),
            (
                Ipv4Addr::new(240, 0, 0, 1),
                "octets[0]>=240 (reserved class E)",
            ),
            (Ipv4Addr::new(100, 64, 0, 1), "CGNAT 100.64/10 low"),
            (Ipv4Addr::new(100, 127, 255, 1), "CGNAT 100.64/10 high"),
            (
                Ipv4Addr::new(192, 0, 0, 1),
                "192.0.0/24 IETF protocol assignments",
            ),
            (Ipv4Addr::new(192, 0, 2, 1), "192.0.2/24 TEST-NET-1"),
            (Ipv4Addr::new(198, 18, 0, 1), "198.18/15 benchmark low"),
            (Ipv4Addr::new(198, 19, 0, 1), "198.18/15 benchmark high"),
            (Ipv4Addr::new(198, 51, 100, 1), "198.51.100/24 TEST-NET-2"),
            (Ipv4Addr::new(203, 0, 113, 1), "203.0.113/24 TEST-NET-3"),
        ];
        for (ip, why) in denied_v4 {
            assert!(is_denied_outbound_ipv4(*ip), "{ip} must be denied ({why})");
            assert!(
                is_denied_outbound_ip(IpAddr::V4(*ip)),
                "{ip} must be denied via is_denied_outbound_ip ({why})"
            );
        }

        // Normal, routable public IPv4 must be ALLOWED: this is what proves the
        // filter is not a blanket deny (a `|| -> &&` somewhere that made the whole
        // chain collapse to false would be missed without an allow case; conversely
        // a `&& -> ||` that broadened a special range would wrongly deny these).
        let allowed_v4 = [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(93, 184, 216, 34),  // example.com
            Ipv4Addr::new(100, 63, 255, 255), // just below CGNAT
            Ipv4Addr::new(100, 128, 0, 1),    // just above CGNAT
            Ipv4Addr::new(192, 0, 1, 1),      // adjacent to 192.0.0/24 and .2/24
            Ipv4Addr::new(198, 20, 0, 1),     // just above the benchmark range
            Ipv4Addr::new(203, 0, 114, 1),    // adjacent to TEST-NET-3
        ];
        for ip in allowed_v4 {
            assert!(
                !is_denied_outbound_ipv4(ip),
                "{ip} is a normal public address and must be allowed"
            );
            assert!(
                !is_denied_outbound_ip(IpAddr::V4(ip)),
                "{ip} must be allowed"
            );
        }

        // IPv6 special ranges, each denied by one rule.
        let denied_v6: &[(Ipv6Addr, &str)] = &[
            (Ipv6Addr::LOCALHOST, "::1 loopback"),
            (Ipv6Addr::UNSPECIFIED, ":: unspecified"),
            (Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1), "multicast"),
            (
                Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
                "unique local fc00::/7",
            ),
            (
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                "link-local fe80::/10",
            ),
            (
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                "documentation 2001:db8::/32",
            ),
            (
                Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1),
                "teredo 2001:0::/32",
            ),
            (
                Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 1),
                "NAT64 64:ff9b::/96",
            ),
            // v4-mapped private address must be screened by the IPv4 policy.
            (
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001),
                "::ffff:10.0.0.1 v4-mapped private",
            ),
        ];
        for (ip, why) in denied_v6 {
            assert!(
                is_denied_outbound_ip(IpAddr::V6(*ip)),
                "{ip} must be denied ({why})"
            );
        }

        // The targeted IPv6 classifiers, pinned positive/negative so the `&&` and
        // `==` inside them cannot be flipped without detection.
        assert!(is_ipv6_documentation(Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
        )));
        assert!(!is_ipv6_documentation(Ipv6Addr::new(
            0x2001, 0x0db9, 0, 0, 0, 0, 0, 1
        )));
        assert!(is_ipv6_teredo(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1)));
        assert!(!is_ipv6_teredo(Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 1)));
        assert!(is_ipv6_nat64(Ipv6Addr::new(
            0x0064, 0xff9b, 0, 0, 0, 0, 0, 1
        )));
        assert!(!is_ipv6_nat64(Ipv6Addr::new(
            0x0064, 0xff9c, 0, 0, 0, 0, 0, 1
        )));

        // A normal public IPv6 must be allowed.
        assert!(!is_denied_outbound_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111
        ))));
    }

    #[test]
    fn ipv6_6to4_range_is_classified_and_denied_outbound() {
        // 2002::/16 (6to4) embeds an IPv4 address in its payload and would
        // otherwise tunnel to an arbitrary v4 destination without passing the v4
        // egress policy. It is in the deny chain but — unlike its sibling
        // classifiers (documentation/teredo/nat64), pinned just above — had no test.
        assert!(is_ipv6_6to4(Ipv6Addr::new(
            0x2002, 0xc058, 0x6301, 0, 0, 0, 0, 1
        )));
        assert!(!is_ipv6_6to4(Ipv6Addr::new(
            0x2001, 0xc058, 0x6301, 0, 0, 0, 0, 1
        )));
        assert!(!is_ipv6_6to4(Ipv6Addr::new(0x2003, 0, 0, 0, 0, 0, 0, 1)));
        // The range must actually be denied at the egress gate, not just classified.
        assert!(is_denied_outbound_ip(IpAddr::V6(Ipv6Addr::new(
            0x2002, 0xc058, 0x6301, 0, 0, 0, 0, 1
        ))));
    }

    #[test]
    fn nat64_embedded_ipv4_is_rescreened_for_both_prefixes() {
        // NAT64 (RFC 6052 `64:ff9b::/96` and RFC 8215 `64:ff9b:1::/48`) embeds an
        // IPv4 destination at a prefix-length-dependent position (RFC 6052 §2.2).
        // The egress screen must extract that embedded v4 with the correct layout
        // and re-apply the IPv4 policy, so a NAT64 tunnel cannot be used to reach
        // a private/metadata host (SSRF) while a NAT64 tunnel to a genuine public
        // v4 stays usable (not wholesale-denied).
        //
        // helpers: build a NAT64 address embedding v4 octets `o` per RFC 6052 §2.2.
        // /96: v4 in bits 96..127 (the low 32 bits).
        let nat64_96 = |o: [u8; 4]| {
            IpAddr::V6(Ipv6Addr::new(
                0x0064,
                0xff9b,
                0,
                0,
                0,
                0,
                u16::from(o[0]) << 8 | u16::from(o[1]),
                u16::from(o[2]) << 8 | u16::from(o[3]),
            ))
        };
        // /48: v4 in bits 48..63 and 72..87, u octet (zero) at bits 64..71,
        // arbitrary suffix from bit 88.
        let nat64_48 = |o: [u8; 4], suffix: [u16; 3]| {
            IpAddr::V6(Ipv6Addr::new(
                0x0064,
                0xff9b,
                0x0001,
                u16::from(o[0]) << 8 | u16::from(o[1]),
                u16::from(o[2]),
                u16::from(o[3]) << 8 | (suffix[0] & 0xff),
                suffix[1],
                suffix[2],
            ))
        };

        let private_v4 = [
            ([10, 0, 0, 1], "RFC1918 10/8"),
            ([192, 168, 1, 1], "RFC1918 192.168/16"),
            ([127, 0, 0, 1], "loopback"),
            ([169, 254, 169, 254], "link-local cloud metadata"),
            ([0, 0, 0, 0], "unspecified / octets[0]==0"),
        ];
        let public_v4 = [[8, 8, 8, 8], [1, 1, 1, 1], [93, 184, 216, 34]];

        // Embedded PRIVATE / special v4 must be DENIED under BOTH prefixes. For
        // /48 the suffix carries a public-looking decoy (`8.8.8.8` in the low 32
        // bits): a low-32-bit extraction would read the decoy and let the
        // translator reach the private embedded target.
        for (o, why) in private_v4 {
            for addr in [nat64_96(o), nat64_48(o, [0, 0x0808, 0x0808])] {
                assert!(
                    is_denied_outbound_ip(addr),
                    "NAT64 {addr} embedding {o:?} ({why}) must be denied"
                );
                if let IpAddr::V6(v6) = addr {
                    assert!(
                        is_ipv6_nat64(v6),
                        "{addr} must classify as a denied NAT64 address"
                    );
                }
            }
        }

        // Embedded PUBLIC v4 must be ALLOWED under BOTH prefixes (not wholesale-
        // denied): this is the behaviour change from "deny the whole 64:ff9b:*
        // space" to "screen the embedded destination". The /48 case uses a ZERO
        // suffix: a low-32-bit extraction would read `0.0.0.0` and wrongly deny a
        // legitimate public NAT64 target (the RFC 8215 overblocking bug).
        for o in public_v4 {
            for addr in [nat64_96(o), nat64_48(o, [0, 0, 0])] {
                assert!(
                    !is_denied_outbound_ip(addr),
                    "NAT64 {addr} embedding public {o:?} must be allowed"
                );
                if let IpAddr::V6(v6) = addr {
                    assert!(
                        !is_ipv6_nat64(v6),
                        "{addr} embeds a public v4 and must not classify as denied NAT64"
                    );
                }
            }
        }

        // Segment-boundary pin for the /48 layout: 192.168.1.1 embeds as
        // 64:ff9b:1:c0a8:1:100:: (segments[3]=0xc0a8, u|o2=0x0001, o3|suffix=0x0100),
        // straddling three hextets. Any off-by-one-octet extraction misreads it.
        assert!(is_ipv6_nat64(Ipv6Addr::new(
            0x0064, 0xff9b, 0x0001, 0xc0a8, 0x0001, 0x0100, 0, 0
        )));

        // An address that merely shares the first hextet but is neither prefix
        // (e.g. `64:ff9c::` / `64:ff9b:2::`) must NOT be treated as NAT64.
        assert!(!is_ipv6_nat64(Ipv6Addr::new(
            0x0064, 0xff9c, 0, 0, 0, 0, 0x0a00, 0x0001
        )));
        assert!(!is_ipv6_nat64(Ipv6Addr::new(
            0x0064, 0xff9b, 0x0002, 0, 0, 0, 0x0a00, 0x0001
        )));
    }

    #[test]
    fn ipv4_6to4_relay_anycast_is_denied_outbound() {
        // 6to4 relay anycast 192.88.99.0/24 (RFC 7526, deprecated): must be denied
        // outbound both directly on the v4 policy and via the IpAddr entrypoint.
        for last in [0u8, 1, 128, 255] {
            let ip = Ipv4Addr::new(192, 88, 99, last);
            assert!(
                is_denied_outbound_ipv4(ip),
                "{ip} (6to4 relay anycast) must be denied"
            );
            assert!(
                is_denied_outbound_ip(IpAddr::V4(ip)),
                "{ip} must be denied via is_denied_outbound_ip"
            );
        }
        // Adjacent addresses outside the /24 remain allowed (guards `octets[2]==99`).
        assert!(!is_denied_outbound_ipv4(Ipv4Addr::new(192, 88, 98, 1)));
        assert!(!is_denied_outbound_ipv4(Ipv4Addr::new(192, 88, 100, 1)));
    }

    #[test]
    fn speed_test_dos_ceilings_match_their_documented_values() {
        // These are SECURITY ceilings that bound an authenticated client's speed-test
        // request (a malicious client could otherwise request terabytes of generated
        // download or a never-ending upload to pin bandwidth/CPU/a connection slot).
        // The wire format allows arbitrary u64/u16 values, so the only thing standing
        // between the server and that abuse is these constants. Freeze their exact
        // documented magnitudes so an arithmetic typo (e.g. `1024 * 1024 * 1024`
        // becoming `1024 + 1024 * 1024`) cannot silently shrink or balloon a ceiling.
        // Expected values written as plain decimal literals (no `*`) so the check is
        // independent of the constants' own arithmetic.
        assert_eq!(
            MAX_SPEED_TEST_BYTES_PER_PHASE,
            1_073_741_824, // 1 GiB
            "per-phase ceiling must be exactly 1 GiB"
        );
        assert_eq!(
            MAX_SPEED_TEST_TOTAL_BYTES,
            4_294_967_296, // 4 GiB
            "aggregate ceiling must be exactly 4 GiB"
        );
        assert_eq!(
            MAX_SPEED_TEST_SAMPLES, 32,
            "sample-count ceiling must be 32"
        );
        assert_eq!(
            MUX_OPEN_BATCH_BYTES,
            1_048_576, // 1 MiB
            "mux open batch must be exactly 1 MiB"
        );
    }

    #[test]
    fn validate_speed_request_accepts_the_maximal_single_phase_request() {
        // Each phase exactly at the per-phase cap with no samples: aggregate work
        // is 2*1 GiB = 2 GiB, under the 4 GiB ceiling. The caps use `>`, so a
        // request sitting exactly on the per-phase cap is still accepted — this
        // guards against a `>` silently becoming `>=`.
        let req = SpeedTestRequest {
            warmup_bytes: MAX_SPEED_TEST_BYTES_PER_PHASE,
            download_bytes: MAX_SPEED_TEST_BYTES_PER_PHASE,
            upload_bytes: MAX_SPEED_TEST_BYTES_PER_PHASE,
            sample_count: 0,
        };
        assert!(validate_speed_request(&req, 0).is_ok());
    }

    #[test]
    fn validate_speed_request_rejects_each_per_phase_overage() {
        // One field over its cap at a time (others zero) must fail closed, so no
        // single per-phase guard can be dropped without a test noticing.
        let over = MAX_SPEED_TEST_BYTES_PER_PHASE + 1;
        let cases = [
            SpeedTestRequest {
                warmup_bytes: over,
                download_bytes: 0,
                upload_bytes: 0,
                sample_count: 0,
            },
            SpeedTestRequest {
                warmup_bytes: 0,
                download_bytes: over,
                upload_bytes: 0,
                sample_count: 0,
            },
            SpeedTestRequest {
                warmup_bytes: 0,
                download_bytes: 0,
                upload_bytes: over,
                sample_count: 0,
            },
            SpeedTestRequest {
                warmup_bytes: 0,
                download_bytes: 0,
                upload_bytes: 0,
                sample_count: MAX_SPEED_TEST_SAMPLES + 1,
            },
        ];
        for req in &cases {
            assert!(
                validate_speed_request(req, 0).is_err(),
                "a per-phase overage must be rejected: {req:?}"
            );
        }
    }

    #[test]
    fn validate_speed_request_rejects_aggregate_over_ceiling_within_per_phase_caps() {
        // Every field is within its own per-phase cap, but the aggregate
        // 2*warmup + sample_count*(download+upload) = 2*1 GiB + 2*(1 GiB + 1 GiB)
        // = 6 GiB exceeds the 4 GiB total ceiling. This is the branch the
        // individual per-phase caps cannot catch.
        let req = SpeedTestRequest {
            warmup_bytes: MAX_SPEED_TEST_BYTES_PER_PHASE,
            download_bytes: MAX_SPEED_TEST_BYTES_PER_PHASE,
            upload_bytes: MAX_SPEED_TEST_BYTES_PER_PHASE,
            sample_count: 2,
        };
        assert!(validate_speed_request(&req, 0).is_err());
    }

    #[test]
    #[ignore = "mutates the process-global cap-shed budget"]
    fn cap_shed_fallback_admission_enforces_budget_and_releases_on_drop() {
        let baseline = active_cap_shed_fallbacks();
        assert_eq!(baseline, 0, "test fixture expects a quiescent counter");

        // Under budget: the first entry must succeed and bump the counter to 1.
        let slot = try_enter_cap_shed_fallback().expect("under budget -> Some");
        assert_eq!(active_cap_shed_fallbacks(), 1);

        // Dropping the slot must release the budget back to the baseline. A no-op
        // Drop would leave the counter at 1.
        drop(slot);
        assert_eq!(
            active_cap_shed_fallbacks(),
            baseline,
            "dropping a slot must release the budget"
        );

        // Saturate the budget: MIN_FALLBACK_POOL slots are grantable, the next is
        // refused (None), and the counter never exceeds the cap.
        let mut slots = Vec::new();
        for _ in 0..MIN_FALLBACK_POOL {
            slots.push(try_enter_cap_shed_fallback().expect("within budget -> Some"));
        }
        assert_eq!(active_cap_shed_fallbacks(), MIN_FALLBACK_POOL);
        assert!(
            try_enter_cap_shed_fallback().is_none(),
            "at the cap a further entry must be refused"
        );
        // A refused attempt must not consume a permit.
        assert_eq!(active_cap_shed_fallbacks(), MIN_FALLBACK_POOL);

        // Release everything; the counter returns to baseline.
        drop(slots);
        assert_eq!(active_cap_shed_fallbacks(), baseline);
    }

    /// Read-ahead pipelining regression: the bulk `server_download_loop` overlaps
    /// the next origin read with the in-flight client write, ping-ponging two read
    /// buffers and two seal scratches. This proves the pipeline relays every byte
    /// exactly once, in order, with NO loss, reordering, or duplication across the
    /// buffer swaps — including bursts large enough to trigger the parallel-AEAD
    /// path — and that a clean origin EOF is propagated as a FIN to the client side.
    #[tokio::test]
    async fn download_pipeline_relays_bytes_byte_exact_across_buffer_swaps() {
        use rand::{rngs::StdRng, RngCore, SeedableRng};
        use tokio::time::{timeout, Duration};

        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{max_plaintext_len, relay_read_buffer_len, DataRecordCodec};

        // Matched seal (loop) / open (verifier) codec pair: same key + nonce base,
        // server->client direction, zero padding so the opened plaintext is exactly
        // the origin bytes.
        fn codec() -> DataRecordCodec {
            let key = [0x55_u8; KEY_LEN];
            let nonce = [0x66_u8; NONCE_LEN];
            let padding = PaddingProfile::new(0, 0).unwrap();
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD)
        }

        // Several MiB of deterministic data so multiple 256 KiB relay reads (and
        // hence multiple buffer swaps + parallel seals) occur.
        let mut rng = StdRng::seed_from_u64(0xBEEF);
        let mut payload = vec![0_u8; 6 * 1024 * 1024 + 4321];
        rng.fill_bytes(&mut payload);

        // origin/target -> server download loop: a real TCP pair.
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let payload_for_origin = payload.clone();
        let origin = tokio::spawn(async move {
            let mut target = tokio::net::TcpStream::connect(origin_addr).await.unwrap();
            target.write_all(&payload_for_origin).await.unwrap();
            // Drop closes the write half -> the download loop reads EOF and FINs.
        });
        let (origin_for_loop, _) = origin_listener.accept().await.unwrap();
        let (target_read, _target_write_unused) = origin_for_loop.into_split();

        // server download loop -> client side: a second TCP pair carrying sealed
        // records, opened in order by the client end.
        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let collector = tokio::spawn(async move {
            let (client_side, _) = client_listener.accept().await.unwrap();
            let (client_read, _client_write_unused) = client_side.into_split();
            let mut reader = crate::transport::leg::TcpLegReader::buffered(client_read);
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
                "TCP download leg must end with an authenticated EOF record"
            );
            plaintext
        });
        let client_for_loop = tokio::net::TcpStream::connect(client_addr).await.unwrap();
        let (_client_read_unused, client_write) = client_for_loop.into_split();

        let target_buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let traffic = TrafficConfig::default();
        let download = server_download_loop(
            target_read,
            crate::transport::leg::TcpLegWriter(client_write),
            codec(),
            target_buf,
            TimingProfile::from_config(traffic),
            CoverTrafficProfile::from_config(traffic),
            activity,
            9,
        );

        let (loop_res, origin_res, collected) = timeout(Duration::from_secs(30), async {
            tokio::join!(download, origin, collector)
        })
        .await
        .expect("pipeline relay must complete promptly");
        loop_res.expect("download loop returns Ok on clean EOF");
        origin_res.expect("origin task");
        let collected = collected.expect("collector task");

        assert_eq!(
            collected.len(),
            payload.len(),
            "pipeline must relay exactly the origin byte count (no loss/duplication)"
        );
        assert!(
            collected == payload,
            "pipeline must relay every byte in order, byte-exact across buffer swaps"
        );
    }

    /// Covertness/serial-branch regression for the saturated-buffer gate: a payload
    /// SMALLER than the relay read buffer never saturates it, so it must take the
    /// pure-serial (no read-ahead, no spare allocation) branch and relay byte-exact.
    /// This pins the non-bulk path the gate routes short/interactive flows through,
    /// whose burst segmentation is identical to the pre-pipeline serial loop.
    ///
    /// Reads the process-global `DOWNLOAD_READ_AHEAD_ENGAGED` counter that other
    /// parallel relay tests can perturb, so it is `#[ignore]`d and run serially
    /// (CI runs `cargo test -- --ignored --test-threads=1`), matching the
    /// `REJECT_DH_OPS` counter-test convention. The counter-unchanged assertion is
    /// the part that distinguishes a correctly-gated serial relay from an
    /// unconditional read-ahead (which would also relay byte-exact).
    #[tokio::test]
    #[ignore = "reads the process-global DOWNLOAD_READ_AHEAD_ENGAGED counter; run serially"]
    async fn download_short_flow_takes_serial_branch_byte_exact() {
        use rand::{rngs::StdRng, RngCore, SeedableRng};
        use tokio::time::{timeout, Duration};

        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{max_plaintext_len, relay_read_buffer_len, DataRecordCodec};

        fn codec() -> DataRecordCodec {
            let key = [0x77_u8; KEY_LEN];
            let nonce = [0x88_u8; NONCE_LEN];
            let padding = PaddingProfile::new(0, 0).unwrap();
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD)
        }

        // A few KiB: far below the 256 KiB relay buffer, so the read never fills it
        // and the loop stays on the serial branch.
        let mut rng = StdRng::seed_from_u64(0x1234);
        let mut payload = vec![0_u8; 7777];
        rng.fill_bytes(&mut payload);

        // Snapshot the saturated-read-ahead engagement counter; for a sub-buffer
        // flow it must NOT advance (the whole point of the saturated gate). This is
        // what distinguishes a correctly-gated serial relay from an unconditional
        // read-ahead, which would also relay byte-exact and pass the byte check.
        let read_ahead_before = DOWNLOAD_READ_AHEAD_ENGAGED.load(Ordering::Relaxed);

        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let payload_for_origin = payload.clone();
        let origin = tokio::spawn(async move {
            let mut target = tokio::net::TcpStream::connect(origin_addr).await.unwrap();
            target.write_all(&payload_for_origin).await.unwrap();
        });
        let (origin_for_loop, _) = origin_listener.accept().await.unwrap();
        let (target_read, _target_write_unused) = origin_for_loop.into_split();

        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let collector = tokio::spawn(async move {
            let (client_side, _) = client_listener.accept().await.unwrap();
            let (client_read, _client_write_unused) = client_side.into_split();
            let mut reader = crate::transport::leg::TcpLegReader::buffered(client_read);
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
                "TCP download leg must end with an authenticated EOF record"
            );
            plaintext
        });
        let client_for_loop = tokio::net::TcpStream::connect(client_addr).await.unwrap();
        let (_client_read_unused, client_write) = client_for_loop.into_split();

        let target_buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let traffic = TrafficConfig::default();
        let download = server_download_loop(
            target_read,
            crate::transport::leg::TcpLegWriter(client_write),
            codec(),
            target_buf,
            TimingProfile::from_config(traffic),
            CoverTrafficProfile::from_config(traffic),
            activity,
            11,
        );

        let (loop_res, origin_res, collected) = timeout(Duration::from_secs(30), async {
            tokio::join!(download, origin, collector)
        })
        .await
        .expect("serial-branch relay must complete promptly");
        loop_res.expect("download loop returns Ok on clean EOF");
        origin_res.expect("origin task");
        let collected = collected.expect("collector task");

        assert_eq!(
            collected, payload,
            "short flow must relay byte-exact via the serial branch"
        );
        assert_eq!(
            DOWNLOAD_READ_AHEAD_ENGAGED.load(Ordering::Relaxed),
            read_ahead_before,
            "a sub-buffer flow must NOT engage the saturated read-ahead branch \
             (the saturated gate must keep short/interactive flows on the serial path)",
        );

        // Conversely, a multi-MiB saturating transfer MUST engage the read-ahead
        // branch — proving the gate is not vacuously always-serial. Run in the same
        // serial test so the counter delta is race-free.
        let bulk_before = DOWNLOAD_READ_AHEAD_ENGAGED.load(Ordering::Relaxed);
        let mut bulk = vec![0_u8; 4 * 1024 * 1024 + 99];
        rng.fill_bytes(&mut bulk);

        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let bulk_for_origin = bulk.clone();
        let origin = tokio::spawn(async move {
            let mut target = tokio::net::TcpStream::connect(origin_addr).await.unwrap();
            target.write_all(&bulk_for_origin).await.unwrap();
        });
        let (origin_for_loop, _) = origin_listener.accept().await.unwrap();
        let (target_read, _t) = origin_for_loop.into_split();

        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let collector = tokio::spawn(async move {
            let (client_side, _) = client_listener.accept().await.unwrap();
            let (client_read, _c) = client_side.into_split();
            let mut reader = crate::transport::leg::TcpLegReader::buffered(client_read);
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
                "TCP download leg must end with an authenticated EOF record"
            );
            plaintext
        });
        let client_for_loop = tokio::net::TcpStream::connect(client_addr).await.unwrap();
        let (_c, client_write) = client_for_loop.into_split();

        let target_buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let traffic = TrafficConfig::default();
        let download = server_download_loop(
            target_read,
            crate::transport::leg::TcpLegWriter(client_write),
            codec(),
            target_buf,
            TimingProfile::from_config(traffic),
            CoverTrafficProfile::from_config(traffic),
            activity,
            13,
        );
        let (loop_res, origin_res, collected) = timeout(Duration::from_secs(30), async {
            tokio::join!(download, origin, collector)
        })
        .await
        .expect("bulk relay must complete promptly");
        loop_res.expect("download loop returns Ok on clean EOF");
        origin_res.expect("origin task");
        let collected = collected.expect("collector task");
        assert_eq!(collected, bulk, "bulk flow must relay byte-exact");
        assert!(
            DOWNLOAD_READ_AHEAD_ENGAGED.load(Ordering::Relaxed) > bulk_before,
            "a multi-MiB saturating transfer must engage the read-ahead pipeline branch \
             (the saturated gate must not be vacuously always-serial)",
        );
    }

    /// Item #1 (deterministic teeth): on a mid-relay ERROR the download loop must
    /// FIN (call `shutdown` on) its client-facing write half — not bare-drop it.
    /// A mock `LegWriter` whose write always fails drives the loop into its error
    /// path and records whether `shutdown` was invoked. Transport-agnostic, so it
    /// distinguishes the fix from the pre-fix bare-drop (which never called
    /// `shutdown`), independent of tokio's TCP shutdown-on-drop.
    #[tokio::test]
    async fn download_loop_fins_client_write_on_relay_error() {
        use std::sync::atomic::AtomicBool;
        use tokio::time::{timeout, Duration};

        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{max_plaintext_len, relay_read_buffer_len, DataRecordCodec};

        struct FinRecordingWriter {
            shutdown_called: Arc<AtomicBool>,
        }
        impl LegWriter for FinRecordingWriter {
            async fn write_records(&mut self, _bytes: &[u8]) -> io::Result<()> {
                // Force the relay's error path on the very first client write.
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "client stopped reading",
                ))
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                self.shutdown_called.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let key = [0x33_u8; KEY_LEN];
        let nonce = [0x44_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let codec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);

        // Target -> loop: a real TCP pair; the peer sends a few bytes (a sub-buffer
        // burst, so the loop takes the serial branch and reaches the client write)
        // and stays open, so the loop's error is the failing WRITE, not an EOF.
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let mut target = tokio::net::TcpStream::connect(origin_addr).await.unwrap();
            target.write_all(b"some-origin-bytes").await.unwrap();
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let (origin_for_loop, _) = origin_listener.accept().await.unwrap();
        let (target_read, _target_write) = origin_for_loop.into_split();

        let shutdown_called = Arc::new(AtomicBool::new(false));
        let writer = FinRecordingWriter {
            shutdown_called: shutdown_called.clone(),
        };

        let target_buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let traffic = TrafficConfig::default();
        let result = timeout(
            Duration::from_secs(10),
            server_download_loop(
                target_read,
                writer,
                codec,
                target_buf,
                TimingProfile::from_config(traffic),
                CoverTrafficProfile::from_config(traffic),
                activity,
                21,
            ),
        )
        .await
        .expect("download loop must return promptly on a client write error");

        assert!(
            result.is_err(),
            "a failing client write must surface as a relay error"
        );
        assert!(
            shutdown_called.load(Ordering::SeqCst),
            "on a mid-relay error the download loop must FIN (shutdown) the client-facing \
             write half, not bare-drop it",
        );
        origin.abort();
    }

    /// Item #1 (observable, over real TCP): a mid-relay error (here: the TARGET
    /// resets) must leave the client-facing socket a clean FIN — the client peer's
    /// drain ends in `read == 0`, never `ECONNRESET`. This is the no-RST-on-teardown
    /// invariant the loop must uphold on the error path, not just the clean-EOF path.
    #[tokio::test]
    async fn download_loop_relay_error_fins_client_not_rst() {
        use tokio::io::AsyncReadExt;
        use tokio::time::{timeout, Duration};

        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{max_plaintext_len, relay_read_buffer_len, DataRecordCodec};

        let key = [0x35_u8; KEY_LEN];
        let nonce = [0x46_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let codec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);

        // Target side: the peer sets SO_LINGER(0) and drops after a short delay, so
        // the server's target read errors with a RST (ECONNRESET), driving the loop
        // into its error path (NOT a clean EOF).
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_peer = tokio::spawn(async move {
            let peer = tokio::net::TcpStream::connect(target_addr).await.unwrap();
            // Force an RST (not a FIN) on drop by setting SO_LINGER(0). Use socket2's
            // SockRef (as the rest of the tree does) since tokio's `set_linger` is
            // deprecated (it can block the thread on drop; here the socket is dropped
            // explicitly with no queued send data, so the linger-close is immediate).
            socket2::SockRef::from(&peer)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(peer); // linger 0 -> RST to the server's target read half
        });
        let (target_for_loop, _) = target_listener.accept().await.unwrap();
        let (target_read, _target_write) = target_for_loop.into_split();

        // Client side: the download loop's client-facing write half; the peer drains
        // and must observe a FIN, never a reset.
        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();
        let client_peer = tokio::spawn(async move {
            let (mut client_side, _) = client_listener.accept().await.unwrap();
            let mut scratch = [0_u8; 4096];
            loop {
                match client_side.read(&mut scratch).await {
                    Ok(0) => return Ok(()), // clean FIN
                    Ok(_) => continue,      // relayed record bytes, keep draining
                    Err(err) => return Err(err),
                }
            }
        });
        let client_for_loop = tokio::net::TcpStream::connect(client_addr).await.unwrap();
        let (_client_read, client_write) = client_for_loop.into_split();

        let target_buf = vec![0_u8; relay_read_buffer_len(max_plaintext_len(0))];
        let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));
        let traffic = TrafficConfig::default();
        let download = server_download_loop(
            target_read,
            crate::transport::leg::TcpLegWriter(client_write),
            codec,
            target_buf,
            TimingProfile::from_config(traffic),
            CoverTrafficProfile::from_config(traffic),
            activity,
            23,
        );

        let (loop_res, peer_res, _target_res) = timeout(Duration::from_secs(10), async {
            tokio::join!(download, client_peer, target_peer)
        })
        .await
        .expect("relay-error teardown must complete promptly");

        assert!(
            loop_res.is_err(),
            "the target RST must surface as a relay error"
        );
        let peer_drain = peer_res.expect("client peer task");
        assert!(
            peer_drain.is_ok(),
            "client must see a clean FIN on relay error, got {:?} (an RST/ECONNRESET is the \
             censor-observable teardown tell the loop must never produce)",
            peer_drain.err().map(|e| e.kind()),
        );
    }

    /// Item #3a: the `OfferRegistrationGuard` must unregister its `offer_id` on
    /// EVERY scope exit. Before this guard the only unregister lived on the
    /// probe-timeout arm, so an early `?` on the offer seal / offer-record write
    /// returned first and leaked the carrier's oneshot sender (an unbounded
    /// per-failed-negotiation registry leak). Here: register an offer, confirm the
    /// receiver is live (pending, not closed), drop the guard, then confirm the
    /// sender was removed — the receiver observes a CLOSED channel. A leak would
    /// keep the sender parked in the registry and the receiver open, so the
    /// closed-channel observation is exactly the tell the fix restores.
    #[tokio::test]
    async fn offer_registration_guard_unregisters_on_drop() {
        use tokio::sync::oneshot::error::TryRecvError;

        // A production carrier bound on loopback: no external network is needed —
        // the numeric fallback_addr resolves without DNS, the camouflage cert is
        // self-signed in-process, the replay cache is a temp file, and the endpoint
        // binds 127.0.0.1:0. This is the same build path production uses.
        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let replay_cache_dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            "127.0.0.1:443".parse().unwrap(),
            &server_keys,
            &server_identity_keys,
            replay_cache_dir.path().join("parallax-replay.cache"),
        );
        let carrier = build_quic_carrier_for_test(&config, PSK)
            .await
            .expect("bind loopback stable carrier");

        let offer_id = [0x5c_u8; 16];
        let mut rx = carrier.register(offer_id);
        assert!(
            matches!(rx.try_recv(), Err(TryRecvError::Empty)),
            "a freshly registered offer_id must have a live (pending) sender"
        );

        {
            // The guard is the ONLY thing that unregisters here; dropping it at the
            // end of this scope must remove the registry entry unconditionally.
            let _guard = OfferRegistrationGuard {
                carrier: carrier.clone(),
                offer_id,
            };
        }

        assert!(
            matches!(rx.try_recv(), Err(TryRecvError::Closed)),
            "dropping the guard must unregister the offer_id (drop its sender) so the \
             receiver observes a closed channel — not a leaked, still-open entry",
        );
    }

    /// Item #3b: a non-reading authenticated client must not wedge the mux writer
    /// forever. Once a client-facing write exceeds the idle backstop, the writer
    /// SHEDS (returns `Timeout`) so `try_join!` tears the session down and releases
    /// the frame channel + relayed target fds. A `LegWriter` whose `write_records`
    /// never completes models the wedged client; with a short injected idle the
    /// loop must return `Err(Timeout)` promptly instead of parking indefinitely.
    #[tokio::test]
    async fn mux_writer_sheds_when_client_write_stalls() {
        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{max_plaintext_len, DataRecordCodec};

        struct StalledWriter;
        impl LegWriter for StalledWriter {
            async fn write_records(&mut self, _bytes: &[u8]) -> io::Result<()> {
                // A wedged client: the client-facing write never drains.
                std::future::pending().await
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let key = [0x51_u8; KEY_LEN];
        let nonce = [0x62_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let codec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);

        let chunk_size = max_plaintext_len(0);
        let payload_pool = MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(chunk_size));
        let (downlink, scheduler) = server_mux_downlink(4);

        // One real frame so the loop takes the write path (where the mock parks).
        // Keep the reader and substream handles alive so the download path never
        // finishes — otherwise the loop would exit cleanly instead of exercising
        // the wedge-shed.
        let stream = downlink.register(1).await.unwrap();
        stream
            .send(MuxFrameKind::Data, b"payload".to_vec())
            .await
            .unwrap();

        // Cover is disabled by default (cover_max_interval_ms == 0), so the simpler
        // non-cover write branch runs. Inject a short idle so the shed is observable
        // without the production 600s wait.
        let cover = CoverTrafficProfile::from_config(TrafficConfig::default());
        assert!(
            !cover.is_enabled(),
            "test relies on the non-cover write branch"
        );
        let idle = Duration::from_millis(50);

        let mut stalled_writer = StalledWriter;
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            server_mux_writer_loop(
                &mut stalled_writer,
                codec,
                scheduler,
                cover,
                7,
                payload_pool,
                idle,
                Arc::new(AtomicU64::new(relay_now_millis())),
                TcpMuxRecordProfile::Off,
            ),
        )
        .await
        .expect("the mux writer must shed (return) well before the outer 5s budget");

        assert!(
            matches!(result, Err(HandshakeServerError::Timeout)),
            "a wedged client-facing write past the idle backstop must shed as Timeout, \
             got {result:?}",
        );
        drop((stream, downlink));
    }

    #[tokio::test]
    async fn mux_writer_caps_write_stall_below_600s_idle_across_all_write_paths() {
        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        use crate::protocol::data::{max_plaintext_len, DataRecordCodec};

        struct StalledWriter(Arc<Notify>);
        impl LegWriter for StalledWriter {
            async fn write_records(&mut self, _bytes: &[u8]) -> io::Result<()> {
                self.0.notify_one();
                std::future::pending().await
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum Path {
            Data,
            BulkFeedback,
            Cover,
        }

        for path in [Path::Data, Path::BulkFeedback, Path::Cover] {
            tokio::time::pause();
            let codec = DataRecordCodec::new(
                AeadCodec::new([0x52_u8; KEY_LEN], [0x63_u8; NONCE_LEN]),
                PaddingProfile::new(0, 0).unwrap(),
                SERVER_TO_CLIENT_AAD,
            );
            let chunk_size = max_plaintext_len(0);
            let payload_pool = MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(chunk_size));
            let (downlink, scheduler) =
                server_mux_downlink_with_feedback(4, matches!(path, Path::BulkFeedback));
            let _keep_stream = match path {
                Path::Data => {
                    let s = downlink.register(1).await.unwrap();
                    s.send(MuxFrameKind::Data, b"payload".to_vec())
                        .await
                        .unwrap();
                    Some(s)
                }
                Path::BulkFeedback => {
                    downlink.request_bulk_feedback();
                    None
                }
                Path::Cover => None,
            };
            let cover = match path {
                Path::Cover => CoverTrafficProfile::from_config(TrafficConfig {
                    cover_min_interval_ms: 10,
                    cover_max_interval_ms: 10,
                    ..TrafficConfig::default()
                }),
                _ => CoverTrafficProfile::from_config(TrafficConfig::default()),
            };
            let entered = Arc::new(Notify::new());
            let task = tokio::spawn({
                let entered = Arc::clone(&entered);
                async move {
                    let mut writer = StalledWriter(entered);
                    server_mux_writer_loop(
                        &mut writer,
                        codec,
                        scheduler,
                        cover,
                        9,
                        payload_pool,
                        Duration::from_secs(600),
                        Arc::new(AtomicU64::new(relay_now_millis())),
                        TcpMuxRecordProfile::Off,
                    )
                    .await
                }
            });

            // Wait until the write path has actually entered `write_records` (for
            // Cover, paused time auto-advances past the 10ms cover timer).
            entered.notified().await;
            tokio::time::advance(SERVER_MUX_WRITE_STALL_TIMEOUT - Duration::from_secs(1)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(
                !task.is_finished(),
                "{path:?} write must not shed before SERVER_MUX_WRITE_STALL_TIMEOUT"
            );
            tokio::time::advance(Duration::from_secs(2)).await;
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            assert!(
                task.is_finished(),
                "{path:?} write must shed at SERVER_MUX_WRITE_STALL_TIMEOUT (60s), not 600s"
            );
            tokio::time::resume();
            let res = task.await.unwrap();
            assert!(
                matches!(res, Err(HandshakeServerError::Timeout)),
                "{path:?} expected Timeout, got {res:?}"
            );
            drop((_keep_stream, downlink));
        }
    }

    fn hrr_fixture_echoing_session_id(session_id: &[u8]) -> Vec<u8> {
        let mut hrr = vec![
            0x16, 0x03, 0x03, 0x00, 0x58, 0x02, 0x00, 0x00, 0x54, 0x03, 0x03,
        ];
        hrr.extend_from_slice(&crate::tls::server_hello::HELLO_RETRY_REQUEST_RANDOM);
        hrr.push(session_id.len() as u8);
        hrr.extend_from_slice(session_id);
        hrr.extend_from_slice(&[
            0x13, 0x01, 0x00, 0x00, 0x0c, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00,
            0x02, 0x00, 0x17,
        ]);
        hrr
    }

    fn server_hello_echoing_session_id(session_id: &[u8]) -> Vec<u8> {
        let mut sh = server_hello_fixture();
        let range = parse_server_hello(&sh).unwrap().session_id_range;
        sh[range].copy_from_slice(session_id);
        sh
    }

    #[tokio::test]
    async fn accept_authenticated_completes_across_origin_hello_retry_request_and_derives_matching_keys(
    ) {
        let first_client_record = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let first_ch = parse_client_hello(&first_client_record).unwrap();
        let session_id = first_client_record[first_ch.session_id_range.clone()].to_vec();
        let hrr = hrr_fixture_echoing_session_id(&session_id);
        let final_sh = crate::tls::server_hello::tests::fragment_handshake_record(
            &server_hello_echoing_session_id(&session_id),
            &[2, 41],
        );
        let mut second_client_record =
            client_hello_fixture_with_key_share("example.com", &[0x33; 32]);
        let second_ch = parse_client_hello(&second_client_record).unwrap();
        // Preserve ClientHello1's random and session_id, matching Safari's HRR rewrite.
        second_client_record[TLS_HEADER_LEN + 6..TLS_HEADER_LEN + 38]
            .copy_from_slice(&first_ch.client_random);
        second_client_record[second_ch.session_id_range].copy_from_slice(&session_id);

        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let expected_ch1 = first_client_record.clone();
        let expected_ch2 = second_client_record.clone();
        let origin_hrr = hrr.clone();
        let origin_sh = final_sh.clone();
        let fallback_task = tokio::spawn(async move {
            let (mut origin, _) = fallback_listener.accept().await.unwrap();
            assert_eq!(read_record(&mut origin).await.unwrap(), expected_ch1);
            origin.write_all(&origin_hrr).await.unwrap();
            assert_eq!(
                read_record(&mut origin).await.unwrap(),
                change_cipher_spec()
            );
            assert_eq!(read_record(&mut origin).await.unwrap(), expected_ch2);
            origin.write_all(&change_cipher_spec()).await.unwrap();
            origin.write_all(&origin_sh).await.unwrap();
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let replay_cache_dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_dir.path().join("parallax-replay.cache"),
        );
        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let psk = [0x5a_u8; 32];
        let shared = [0x42_u8; 32];
        let server_ch1 = first_client_record.clone();
        let accepted = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            accept_authenticated(
                server_side,
                &config,
                &psk,
                server_keys.public,
                zeroize::Zeroizing::new(shared),
                server_ch1,
                AuthenticatedHello {
                    sni: String::from("example.com"),
                    x25519_key_share: [0x22; 32],
                    timestamp: 1_700_000_001,
                    nonce: [7; 8],
                    transcript_fingerprint: [8; 32],
                },
            )
            .await
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        assert_eq!(read_record(&mut client).await.unwrap(), hrr);
        client.write_all(&change_cipher_spec()).await.unwrap();
        client.write_all(&second_client_record).await.unwrap();
        assert_eq!(
            read_record(&mut client).await.unwrap(),
            change_cipher_spec()
        );
        let mut forwarded_sh = Vec::new();
        while forwarded_sh.len() < final_sh.len() {
            forwarded_sh.extend_from_slice(&read_record(&mut client).await.unwrap());
        }
        assert_eq!(forwarded_sh, final_sh);

        let handshake = accepted.await.unwrap().unwrap();
        fallback_task.await.unwrap();

        let client_keys = crate::handshake::client::derive_hrr_session_keys_from_shared(
            &psk,
            &shared,
            &first_client_record,
            &hrr,
            &second_client_record,
            &final_sh,
        )
        .unwrap();
        assert_eq!(
            handshake.session_keys.transcript_hash,
            client_keys.transcript_hash
        );
        assert_eq!(handshake.session_keys.client_key, client_keys.client_key);
        assert_eq!(handshake.session_keys.server_key, client_keys.server_key);
    }

    #[tokio::test]
    async fn accept_authenticated_rejects_second_origin_hello_retry_request_after_mirroring() {
        let first_client_record = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let first_ch = parse_client_hello(&first_client_record).unwrap();
        let session_id = first_client_record[first_ch.session_id_range.clone()].to_vec();
        let hrr = hrr_fixture_echoing_session_id(&session_id);

        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let origin_hrr = hrr.clone();
        let fallback_task = tokio::spawn(async move {
            let (mut origin, _) = fallback_listener.accept().await.unwrap();
            let _ = read_record(&mut origin).await.unwrap();
            origin.write_all(&origin_hrr).await.unwrap();
            let _ = read_record(&mut origin).await.unwrap();
            origin.write_all(&origin_hrr).await.unwrap();
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let replay_cache_dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_dir.path().join("parallax-replay.cache"),
        );
        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let server_ch1 = first_client_record.clone();
        let accepted = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            accept_authenticated(
                server_side,
                &config,
                &[0x5a_u8; 32],
                server_keys.public,
                zeroize::Zeroizing::new([0x42_u8; 32]),
                server_ch1,
                AuthenticatedHello {
                    sni: String::from("example.com"),
                    x25519_key_share: [0x22; 32],
                    timestamp: 1_700_000_001,
                    nonce: [7; 8],
                    transcript_fingerprint: [8; 32],
                },
            )
            .await
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        assert_eq!(read_record(&mut client).await.unwrap(), hrr);
        client.write_all(&first_client_record).await.unwrap();
        // Second HRR is still mirrored to the client before graceful FIN teardown.
        assert_eq!(read_record(&mut client).await.unwrap(), hrr);

        let err = accepted.await.unwrap().unwrap_err();
        assert!(matches!(
            err,
            HandshakeServerError::ServerHello(ServerHelloError::UnexpectedHelloRetryRequest)
        ));
        fallback_task.await.unwrap();
    }

    #[tokio::test]
    async fn accept_authenticated_rejects_sni_mutation_in_retry_client_hello() {
        let first_client_record = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let first_ch = parse_client_hello(&first_client_record).unwrap();
        let session_id = first_client_record[first_ch.session_id_range.clone()].to_vec();
        let hrr = hrr_fixture_echoing_session_id(&session_id);

        // Build a ClientHello2 that preserves random + session_id, but switches SNI!
        let mut mutated_sni_ch2 = client_hello_fixture_with_key_share("evil.example", &[0x33; 32]);
        let ch2_parsed = parse_client_hello(&mutated_sni_ch2).unwrap();
        mutated_sni_ch2[TLS_HEADER_LEN + 6..TLS_HEADER_LEN + 38]
            .copy_from_slice(&first_ch.client_random);
        mutated_sni_ch2[ch2_parsed.session_id_range].copy_from_slice(&session_id);

        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_listener.local_addr().unwrap();
        let origin_hrr = hrr.clone();
        let fallback_task = tokio::spawn(async move {
            let (mut origin, _) = fallback_listener.accept().await.unwrap();
            let _ = read_record(&mut origin).await.unwrap();
            origin.write_all(&origin_hrr).await.unwrap();
            // Origin MUST NOT receive the SNI-mutated ClientHello2; it must see clean EOF.
            let mut trailing = Vec::new();
            origin.read_to_end(&mut trailing).await.unwrap();
            assert!(
                trailing.is_empty(),
                "server must never forward an SNI-mutated ClientHello2 to the origin"
            );
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let replay_cache_dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            fallback_addr,
            &server_keys,
            &server_identity_keys,
            replay_cache_dir.path().join("parallax-replay.cache"),
        );
        let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let parallax_addr = parallax_listener.local_addr().unwrap();
        let server_ch1 = first_client_record.clone();
        let accepted = tokio::spawn(async move {
            let (server_side, _) = parallax_listener.accept().await.unwrap();
            accept_authenticated(
                server_side,
                &config,
                &[0x5a_u8; 32],
                server_keys.public,
                zeroize::Zeroizing::new([0x42_u8; 32]),
                server_ch1,
                AuthenticatedHello {
                    sni: String::from("example.com"),
                    x25519_key_share: [0x22; 32],
                    timestamp: 1_700_000_001,
                    nonce: [7; 8],
                    transcript_fingerprint: [8; 32],
                },
            )
            .await
        });

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        assert_eq!(read_record(&mut client).await.unwrap(), hrr);
        client.write_all(&change_cipher_spec()).await.unwrap();
        client.write_all(&mutated_sni_ch2).await.unwrap();
        let _ = client.shutdown().await;

        let err = accepted.await.unwrap().unwrap_err();
        assert!(matches!(
            err,
            HandshakeServerError::ServerHello(ServerHelloError::RetryClientHelloInvalid)
        ));
        fallback_task.await.unwrap();
    }

    #[tokio::test]
    async fn accept_authenticated_relays_only_canonical_fatal_alert_after_hrr() {
        let first_client_record = client_hello_fixture_with_key_share("example.com", &[0x22; 32]);
        let first_ch = parse_client_hello(&first_client_record).unwrap();
        let session_id = first_client_record[first_ch.session_id_range.clone()].to_vec();
        let hrr = hrr_fixture_echoing_session_id(&session_id);
        let canonical_illegal_parameter_alert =
            vec![TLS_CONTENT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 47];
        let oversized_fake_alert = vec![
            TLS_CONTENT_ALERT,
            0x03,
            0x03,
            0x00,
            0x06,
            b'S',
            b'M',
            b'U',
            b'G',
            b'G',
            b'L',
        ];

        for (alert_to_send, expected_at_origin) in [
            (
                canonical_illegal_parameter_alert.clone(),
                canonical_illegal_parameter_alert,
            ),
            (oversized_fake_alert, Vec::new()),
        ] {
            let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let fallback_addr = fallback_listener.local_addr().unwrap();
            let origin_hrr = hrr.clone();
            let fallback_task = tokio::spawn(async move {
                let (mut origin, _) = fallback_listener.accept().await.unwrap();
                let _ = read_record(&mut origin).await.unwrap();
                origin.write_all(&origin_hrr).await.unwrap();
                let mut observed = Vec::new();
                origin.read_to_end(&mut observed).await.unwrap();
                assert_eq!(observed, expected_at_origin);
            });

            let server_keys = X25519KeyPair::generate();
            let server_identity_keys = identity::keypair();
            let replay_cache_dir = tempfile::tempdir().unwrap();
            let config = authenticated_server_config(
                fallback_addr,
                &server_keys,
                &server_identity_keys,
                replay_cache_dir.path().join("parallax-replay.cache"),
            );
            let parallax_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let parallax_addr = parallax_listener.local_addr().unwrap();
            let server_ch1 = first_client_record.clone();
            let accepted = tokio::spawn(async move {
                let (server_side, _) = parallax_listener.accept().await.unwrap();
                accept_authenticated(
                    server_side,
                    &config,
                    &[0x5a_u8; 32],
                    server_keys.public,
                    zeroize::Zeroizing::new([0x42_u8; 32]),
                    server_ch1,
                    AuthenticatedHello {
                        sni: String::from("example.com"),
                        x25519_key_share: [0x22; 32],
                        timestamp: 1_700_000_001,
                        nonce: [7; 8],
                        transcript_fingerprint: [8; 32],
                    },
                )
                .await
            });

            let mut client = TcpStream::connect(parallax_addr).await.unwrap();
            assert_eq!(read_record(&mut client).await.unwrap(), hrr);
            client.write_all(&alert_to_send).await.unwrap();
            let _ = client.shutdown().await;

            let err = accepted.await.unwrap().unwrap_err();
            assert!(matches!(
                err,
                HandshakeServerError::ServerHello(ServerHelloError::RetryClientHelloInvalid)
            ));
            fallback_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn mux_completed_retained_queues_enforce_max_streams_and_avoid_tiny_reply_amplification()
    {
        // Regression test for F-011: finished stream supervisors must keep
        // counting against `max_streams` while their response queues remain
        // retained in pending registrations or the scheduler, and lazy server
        // payload pools must not allocate full-capacity buffers for tiny replies.
        let traffic = TrafficConfig::default();
        let context = ServerMuxContext {
            fixed_data_target: None,
            allowed_targets: &[],
            nat64_prefixes: &[],
            timing: TimingProfile::from_config(traffic),
            cover: CoverTrafficProfile::from_config(traffic),
            chunk_size: max_plaintext_len(traffic.max_padding),
            max_streams: 2,
            admission: None,
            cid: 11,
            target_write_timeout: MUX_TARGET_WRITE_TIMEOUT,
            idle_timeout: fallback_idle_timeout(),
        };
        let (downlink, mut scheduler) = server_mux_downlink(context.max_streams);
        let payload_pool =
            MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(context.chunk_size))
                .allocating_eagerly(false);
        let mut streams = ServerMuxStreams::new();

        // Malformed empty Open payloads cause the spawned supervisor tasks to
        // emit a Reset onto their registered download queues and exit immediately.
        for stream_id in 1..=2 {
            process_server_mux_frame(
                MuxFrameRef {
                    stream_id,
                    kind: MuxFrameKind::Open,
                    payload: &[],
                },
                &mut streams,
                &downlink,
                context,
                &payload_pool,
            )
            .await
            .unwrap();
        }
        // Wait for both supervisors to complete so `live_count()` drops to 0.
        for stream_id in 1..=2 {
            if let Some(handle) = streams.tasks.get_mut(&stream_id) {
                let _ = timeout(Duration::from_secs(5), handle)
                    .await
                    .expect("supervisor must finish promptly");
            }
        }
        assert_eq!(
            streams.live_count(),
            0,
            "finished supervisors are pruned from live tasks"
        );
        assert_eq!(
            downlink.retained_queues(),
            2,
            "completed streams remain accounted while queues sit in pending registrations"
        );

        // Moving registrations into the scheduler without draining their queued
        // frames must STILL keep them accounted.
        scheduler.drain_control();
        assert_eq!(scheduler.queues.len(), 2);
        assert_eq!(downlink.retained_queues(), 2);

        // A third Open must be refused even though `live_count() == 0`.
        process_server_mux_frame(
            MuxFrameRef {
                stream_id: 3,
                kind: MuxFrameKind::Open,
                payload: &[],
            },
            &mut streams,
            &downlink,
            context,
            &payload_pool,
        )
        .await
        .unwrap();
        assert!(
            !streams.tasks.contains_key(&3),
            "retained completed queues must block new stream admission above max_streams"
        );
        assert_eq!(downlink.retained_queues(), 2);

        // Draining the scheduler frees the completed queues and restores capacity.
        let drained = drain_downlink(&mut scheduler);
        assert!(
            drained
                .iter()
                .any(|f| f.stream_id == 3 && f.kind == MuxFrameKind::Reset),
            "refused Open must receive an unqueued Reset"
        );
        assert_eq!(
            downlink.retained_queues(),
            0,
            "draining closed queues releases their retained slots"
        );

        // Now stream 4 is admitted cleanly.
        process_server_mux_frame(
            MuxFrameRef {
                stream_id: 4,
                kind: MuxFrameKind::Open,
                payload: &[],
            },
            &mut streams,
            &downlink,
            context,
            &payload_pool,
        )
        .await
        .unwrap();
        assert_eq!(downlink.retained_queues(), 1);
        streams.teardown().await;
        let _ = drain_downlink(&mut scheduler);
        assert_eq!(downlink.retained_queues(), 0);

        // Tiny replies must not amplify heap capacity to full 16 KiB slots even
        // when the freelist holds recycled full-sized buffers.
        let full_cap = MuxFrame::max_payload_len(context.chunk_size);
        payload_pool.put(Vec::with_capacity(full_cap));
        let mut total_tiny_capacity = 0usize;
        for _ in 0..128 {
            let tiny = payload_pool.take_filled(b"x");
            total_tiny_capacity += tiny.capacity();
        }
        assert!(
            total_tiny_capacity < full_cap,
            "128 one-byte replies must not amplify to full payload buffers (got {total_tiny_capacity} bytes)"
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback TCP sockets"]
    async fn initial_target_payload_write_times_out_and_scrubs_plaintext_on_stalled_target() {
        // Regression test for F-026: sustained target backpressure during the
        // initial target payload write must fail with TimedOut instead of
        // pinning admission indefinitely, and must still zeroize the payload.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client_res, server_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res.unwrap();
        let (_unread_target, _) = server_res.unwrap();

        // Fill the loopback send+receive buffers until an async write actually
        // stalls (macOS dynamically grows loopback buffers after early EAGAIN).
        let filler = vec![0x5a_u8; 64 * 1024];
        loop {
            match timeout(Duration::from_millis(30), client.write_all(&filler)).await {
                Ok(Ok(())) => continue,
                Err(_) => break,
                Ok(Err(err)) => panic!("unexpected filler write error: {err}"),
            }
        }

        let mut initial_payload = vec![0x42_u8; 64 * 1024];
        let started = Instant::now();
        let err =
            write_initial_target_payload(client, &mut initial_payload, Duration::from_millis(80))
                .await
                .expect_err("stalled initial target write must time out");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout must trigger promptly"
        );
        match err {
            HandshakeServerError::Io(io_err) => {
                assert_eq!(io_err.kind(), io::ErrorKind::TimedOut);
            }
            other => panic!("expected TimedOut io error, got {other:?}"),
        }
        assert!(
            initial_payload.iter().all(|&b| b == 0),
            "initial payload plaintext must be zeroized even when the write times out"
        );
    }

    #[tokio::test]
    #[ignore = "requires loopback UDP + TCP sockets"]
    async fn mux_quic_response_headers_write_times_out_and_resets_when_send_budget_exhausted() {
        // Regression test for F-027: when aggregate QUIC send capacity is
        // exhausted by unacknowledged prior streams, `serve_mux_quic_substream`
        // must time out `write_business_response_headers`, reset the stream,
        // and release the target socket rather than pinning the admission slot.
        use crate::crypto::session::derive_server_keys;
        use crate::tls::quic::{AcceptAnyServerCert, ClientConfig as QuicClientConfig};
        use crate::transport::udp::quic::endpoint::{Endpoint, ServerConfig as QuicServerConfig};
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        let signing_key =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap()
                .as_ref()
                .to_vec();
        let quic_server = Endpoint::server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(QuicServerConfig {
                cert_chain: Arc::new(vec![vec![0x30, 0x03, 0x02, 0x01, 0x00]]),
                signing_key_pkcs8: signing_key,
                alpn_protocols: vec![b"h3".to_vec()],
                zero_rtt: None,
                origin_udp_addr: None,
                marker_key: None,
                marker_replay_guard: None,
                authorized_sni: vec!["example.com".to_owned()],
                max_udp_payload: 0,
            }),
        )
        .await
        .unwrap();
        let quic_addr = quic_server.local_addr().unwrap();
        let quic_client = Endpoint::client("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        quic_client.set_default_client_config(Arc::new(QuicClientConfig::new(
            Arc::new(AcceptAnyServerCert),
            vec![b"h3".to_vec()],
        )));
        let (client_conn, server_conn) = tokio::join!(
            quic_client.connect(quic_addr, "example.com"),
            quic_server.accept(),
        );
        let client_conn = client_conn.unwrap();
        let server_conn = server_conn.unwrap();

        let client_x = X25519KeyPair::generate();
        let server_x = X25519KeyPair::generate();
        let session_keys =
            derive_server_keys(PSK, &server_x.private, &client_x.public, &[9_u8; 32]).unwrap();
        let traffic = TrafficConfig::default();

        // Deterministically exhaust BOTH peer MAX_DATA (16 MiB across the 8
        // peer-granted uni streams, 2 MiB per stream) AND the local
        // CONN_SEND_BUFFER (16 MiB): each uni stream writes 4 MiB (2 MiB
        // transmitted & ACKed to exhaust peer flow control, plus 2 MiB held
        // in STREAM_SEND_BUFFER to exhaust CONN_SEND_BUFFER) so no ACK can
        // ever free send capacity while the client holds its uni streams unread.
        let filler = vec![0xab_u8; 256 * 1024];
        let mut sat_tasks = Vec::new();
        for _ in 0..8 {
            let mut uni = server_conn.open_uni();
            let chunk = filler.clone();
            sat_tasks.push(tokio::spawn(async move {
                for _ in 0..16 {
                    timeout(Duration::from_secs(15), uni.write_all(&chunk))
                        .await
                        .expect("uni saturation chunk must complete within 15s")
                        .expect("uni saturation write must succeed");
                }
                uni
            }));
        }
        // Wait until all 8 filler streams fill both peer MAX_DATA and CONN_SEND_BUFFER.
        let mut _sat_streams = Vec::new();
        for task in sat_tasks {
            _sat_streams.push(task.await.unwrap());
        }

        // Now the client opens the business bidi and sends HEADERS + ConnectRequest.
        let (mut client_send, mut client_recv) = client_conn.open_bi();
        let stream_id = client_send.id();
        let (mut client_seal, _) = crate::transport::udp::quic::mux::client_substream_codecs(
            &session_keys,
            traffic,
            stream_id,
        )
        .unwrap();
        crate::transport::udp::h3::write_business_request_headers(
            &mut client_send,
            "example.com",
            None,
        )
        .await
        .unwrap();
        let request = ConnectRequest {
            host: "example.com".into(),
            port: 443,
            initial_payload: b"prefix".to_vec(),
        }
        .encode()
        .unwrap();
        let record = client_seal
            .seal(&request, &mut StdRng::seed_from_u64(27))
            .unwrap();
        let mut client_writer = H3DataFrameLegWriter(client_send);
        client_writer.write_records(&record).await.unwrap();

        let (server_send, server_recv) = timeout(Duration::from_secs(5), server_conn.accept_bi())
            .await
            .unwrap()
            .unwrap();

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap().to_string();
        let accept_target = tokio::spawn(async move {
            let mut socket = target_listener.accept().await.unwrap().0;
            let mut prefix = [0; 6];
            socket.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"prefix");
            socket
        });

        let (client_open, server_seal) = crate::transport::udp::quic::mux::server_substream_codecs(
            &session_keys,
            traffic,
            stream_id,
        )
        .unwrap();

        let started = Instant::now();
        let err = timeout(
            Duration::from_secs(3),
            serve_mux_quic_substream_with_timeouts(
                server_conn.clone(),
                server_send,
                server_recv,
                client_open,
                server_seal,
                traffic,
                Some(&target_addr),
                &[],
                &[],
                27,
                stream_id,
                Duration::from_millis(100),
                Duration::from_millis(100),
            ),
        )
        .await
        .expect("handler must return promptly when HEADERS write times out")
        .expect_err("saturated QUIC send budget must time out response HEADERS write");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "response HEADERS timeout must trigger promptly (took {:?})",
            started.elapsed()
        );
        match err {
            HandshakeServerError::Io(io_err) => {
                assert_eq!(io_err.kind(), io::ErrorKind::TimedOut);
                assert!(
                    io_err.to_string().contains("response HEADERS"),
                    "expected HEADERS-specific timeout error, got: {io_err}"
                );
            }
            other => panic!("expected TimedOut io error, got {other:?}"),
        }

        // Verify the client sees the stream reset and the connected target
        // socket was closed promptly when the handler exited.
        let mut peer_buf = [0_u8; 16];
        let peer_read = timeout(Duration::from_secs(2), client_recv.read(&mut peer_buf))
            .await
            .expect("client must observe stream reset promptly");
        assert!(
            matches!(peer_read, Err(ref e) if e.kind() == io::ErrorKind::ConnectionReset),
            "expected ConnectionReset on client recv half, got {peer_read:?}"
        );
        drop(client_writer);
        drop(client_conn);
        drop(quic_client);

        let mut target_sock = timeout(Duration::from_secs(2), accept_target)
            .await
            .unwrap()
            .unwrap();
        let closed = timeout(Duration::from_secs(2), target_sock.read(&mut [0; 1]))
            .await
            .expect("target must close after response HEADERS timeout");
        assert_eq!(closed.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn single_stream_tcp_rejects_mixed_version_connect_before_target_dial() {
        // Mixed-version F-024 regression:
        // 1. Old client (plain PX1C without auth-EOF trailer) -> new server over TCP
        //    is rejected before opening a target (including with fixed_data_target).
        // 2. New client (PX1C + auth-EOF trailer) -> old server (`resolve_connect_target`)
        //    is rejected with InvalidPayloadLength before opening a target (even with
        //    fixed_data_target, never leaking raw PX1C bytes to the upstream).
        // 3. New client -> new server over TCP accepts and strips the 1-byte trailer
        //    without altering initial_payload.
        // 4. Plain PX1C over QUIC (`require_auth_eof == false`) continues working.
        let req = ConnectRequest {
            host: "example.com".into(),
            port: 443,
            initial_payload: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        };
        let mut legacy_wire = req.encode().unwrap();
        let mut auth_wire = req.encode_with_auth_eof().unwrap();

        assert!(matches!(
            resolve_single_stream_connect_target(&mut legacy_wire.clone(), None, true),
            Err(HandshakeServerError::ConnectRequest(
                ConnectRequestError::InvalidPayloadLength
            ))
        ));
        assert!(matches!(
            resolve_single_stream_connect_target(
                &mut legacy_wire.clone(),
                Some("127.0.0.1:8080"),
                true
            ),
            Err(HandshakeServerError::ConnectRequest(
                ConnectRequestError::InvalidPayloadLength
            ))
        ));
        // Old server rejects new client's auth-EOF trailer even when fixed_data_target is set.
        assert!(matches!(
            resolve_connect_target(&mut auth_wire.clone(), Some("127.0.0.1:8080")),
            Err(HandshakeServerError::ConnectRequest(
                ConnectRequestError::InvalidPayloadLength
            ))
        ));
        // New client -> new server TCP succeeds with exact initial_payload (trailer stripped).
        let (target, _, payload) =
            resolve_single_stream_connect_target(&mut auth_wire, None, true).unwrap();
        assert_eq!(target, "example.com:443");
        assert_eq!(payload, b"GET / HTTP/1.1\r\n\r\n");
        // QUIC single-stream still accepts plain PX1C.
        let (qtarget, _, qpayload) =
            resolve_single_stream_connect_target(&mut legacy_wire, None, false).unwrap();
        assert_eq!(qtarget, "example.com:443");
        assert_eq!(qpayload, b"GET / HTTP/1.1\r\n\r\n");
        // QUIC uses its own stream FIN and must reject the TCP-only tag.
        assert!(matches!(
            resolve_single_stream_connect_target(&mut auth_wire, None, false),
            Err(HandshakeServerError::ConnectRequest(
                ConnectRequestError::InvalidPayloadLength
            ))
        ));
    }

    #[tokio::test]
    async fn server_upload_aborts_target_socket_on_unauthenticated_tcp_fin_and_releases_terminal_mux_queue(
    ) {
        // 1. Unauthenticated TCP FIN on server_upload_loop must abort target_write
        //    (SO_LINGER(0) RST) instead of delivering a clean FIN to the target.
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let (target_conn_res, target_accept_res) =
            tokio::join!(TcpStream::connect(target_addr), target_listener.accept(),);
        let (target_read_unused, target_write) = target_conn_res.unwrap().into_split();
        let mut target_peer = target_accept_res.unwrap().0;

        let make_codec = || {
            DataRecordCodec::new(
                crate::crypto::session::AeadCodec::new([0x51u8; 32], [0x62u8; 12]),
                PaddingProfile::new(0, 0).unwrap(),
                crate::protocol::data::CLIENT_TO_SERVER_AAD,
            )
        };
        let mut seal = make_codec();
        let mut rng = StdRng::seed_from_u64(0xF024);
        let rec = seal.seal(b"partial-upload", &mut rng).unwrap();
        let (mut client_tx, client_rx) = tokio::io::duplex(4096);
        client_tx.write_all(&rec).await.unwrap();
        drop(client_tx); // bare TCP FIN without authenticated EOF record

        let mut client_reader = TcpLegReader::buffered(client_rx);
        let res = server_upload_loop(
            &mut client_reader,
            TargetWriteAbortGuard::new(target_write),
            make_codec(),
            Arc::new(AtomicU64::new(0)),
            1,
            Duration::from_secs(5),
        )
        .await;
        assert!(
            res.is_err(),
            "bare TCP FIN must error in server_upload_loop"
        );
        // Drop the paired read half so the socket closes with SO_LINGER(0) -> RST.
        drop(target_read_unused);

        let mut received = Vec::new();
        let read_res = timeout(
            Duration::from_secs(2),
            target_peer.read_to_end(&mut received),
        )
        .await
        .expect("target must observe connection reset promptly");
        assert!(
            read_res.is_err(),
            "target must see RST error (not clean EOF) on unauthenticated upload truncation; got {read_res:?} with {received:?}"
        );

        // 2. Cancelling/dropping server_upload_loop mid-upload (e.g. relay idle
        //    watchdog firing after a body prefix with no authenticated EOF) must
        //    ALSO abort target_write with TCP RST rather than clean TCP FIN.
        let cancel_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cancel_addr = cancel_listener.local_addr().unwrap();
        let (cancel_client, cancel_peer) =
            tokio::join!(TcpStream::connect(cancel_addr), cancel_listener.accept(),);
        let (cancel_read_unused, cancel_write) = cancel_client.unwrap().into_split();
        let mut cancel_peer = cancel_peer.unwrap().0;

        let mut seal2 = make_codec();
        let rec2 = seal2.seal(b"prefix-then-silent", &mut rng).unwrap();
        let (mut silent_tx, silent_rx) = tokio::io::duplex(4096);
        silent_tx.write_all(&rec2).await.unwrap();

        {
            let mut silent_reader = TcpLegReader::buffered(silent_rx);
            let upload_fut = server_upload_loop(
                &mut silent_reader,
                TargetWriteAbortGuard::new(cancel_write),
                make_codec(),
                Arc::new(AtomicU64::new(0)),
                2,
                Duration::from_secs(30),
            );
            tokio::pin!(upload_fut);
            let mut prefix = [0_u8; 18];
            tokio::select! {
                _ = &mut upload_fut => panic!("upload must remain open while client is silent"),
                read = cancel_peer.read_exact(&mut prefix) => {
                    read.unwrap();
                    assert_eq!(&prefix, b"prefix-then-silent");
                }
            }
            // Drop upload_fut here (simulating relay idle watchdog cancellation).
        }
        drop(cancel_read_unused);
        drop(silent_tx);
        let mut tail = Vec::new();
        let cancel_read_res = timeout(Duration::from_secs(2), cancel_peer.read_to_end(&mut tail))
            .await
            .expect("target must observe connection reset on upload cancellation");
        assert!(
            cancel_read_res.is_err(),
            "target must see RST error (not clean EOF) when upload is cancelled before EOF; got {cancel_read_res:?}"
        );

        // 3. Download Fin closes only the download direction (SPEC §6.6), so the
        //    queue remains open while stream_tx is alive to deliver a trailing
        //    Reset if upload fails; popping Reset (or closing stream_tx) releases
        //    retained_queues immediately.
        let (downlink, mut scheduler) = server_mux_downlink(4);
        let stream_tx = downlink.register(1).await.unwrap();
        assert_eq!(downlink.retained_queues(), 1);
        stream_tx.send(MuxFrameKind::Fin, Vec::new()).await.unwrap();
        scheduler.drain_control();
        let mut batch = Vec::new();
        scheduler.fill(&mut batch, 4, 4096);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].kind, MuxFrameKind::Fin);
        assert_eq!(
            downlink.retained_queues(),
            1,
            "Fin must keep queue open while stream_tx is alive for trailing Reset"
        );
        stream_tx.reset().await.unwrap();
        batch.clear();
        scheduler.fill(&mut batch, 4, 4096);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].kind, MuxFrameKind::Reset);
        assert_eq!(
            downlink.retained_queues(),
            0,
            "popping terminal Reset must release retained_queues immediately even while stream_tx is alive"
        );
        drop(stream_tx);
    }

    #[tokio::test]
    async fn mutated_captured_client_hello_origin_alert_and_tls12_splice_transparently() {
        // Case A: origin answers a mutated authenticated ClientHello with a TLS
        // Fatal Alert (e.g. handshake_failure). ParallaX must deliver the exact
        // alert bytes + FIN and release pending_replay (never swallow it).
        {
            let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_listener.local_addr().unwrap();
            let alert = [0x15_u8, 0x03, 0x03, 0x00, 0x02, 0x02, 40];
            let origin_task = tokio::spawn(async move {
                let (mut origin, _) = origin_listener.accept().await.unwrap();
                let _ch = read_record(&mut origin).await.unwrap();
                origin.write_all(&alert).await.unwrap();
                origin.shutdown().await.unwrap();
            });

            let server_keys = X25519KeyPair::generate();
            let server_identity_keys = identity::keypair();
            let client_keys = X25519KeyPair::generate();
            let dir = tempfile::tempdir().unwrap();
            let config = authenticated_server_config(
                origin_addr,
                &server_keys,
                &server_identity_keys,
                dir.path().join("alert-splice.cache"),
            );
            let (parallax_addr, server_task) =
                spawn_authenticated_server(config, TrafficConfig::default()).await;

            let mut client = TcpStream::connect(parallax_addr).await.unwrap();
            let auth_key =
                *derive_client_auth_key(PSK, &client_keys.private, &server_keys.public).unwrap();
            let ch = masked_authed_client_hello(
                &server_keys.private,
                &client_keys.public,
                &[0x44; 32],
                "example.com",
                &auth_key,
                current_unix_timestamp().unwrap(),
            );
            client.write_all(&ch).await.unwrap();
            let mut reply = Vec::new();
            timeout(Duration::from_secs(5), client.read_to_end(&mut reply))
                .await
                .expect("alert splice must finish promptly")
                .expect("alert splice must close cleanly with FIN");
            assert_eq!(reply, alert, "origin TLS alert must reach client verbatim");
            drop(client);
            origin_task.await.unwrap();
            server_task.await.unwrap();
        }

        // Case B: origin answers a mutated authenticated ClientHello with a TLS 1.2
        // ServerHello + Certificate + ServerHelloDone flight under strict_tls13=true.
        // Live handle_connection must splice the ENTIRE TLS 1.2 flight transparently.
        {
            let tls12_sh = server_hello_fixture_with_tls12_selected();
            let trailing_flight = vec![0x16_u8, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00];
            let mut expected = tls12_sh.clone();
            expected.extend_from_slice(&trailing_flight);

            let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_addr = origin_listener.local_addr().unwrap();
            let origin_expected = expected.clone();
            let origin_task = tokio::spawn(async move {
                let (mut origin, _) = origin_listener.accept().await.unwrap();
                let _ch = read_record(&mut origin).await.unwrap();
                origin.write_all(&origin_expected).await.unwrap();
                origin.shutdown().await.unwrap();
            });

            let server_keys = X25519KeyPair::generate();
            let server_identity_keys = identity::keypair();
            let client_keys = X25519KeyPair::generate();
            let dir = tempfile::tempdir().unwrap();
            let config = authenticated_server_config(
                origin_addr,
                &server_keys,
                &server_identity_keys,
                dir.path().join("tls12-splice.cache"),
            );
            assert!(config.strict_tls13);
            let (parallax_addr, server_task) =
                spawn_authenticated_server(config, TrafficConfig::default()).await;

            let mut client = TcpStream::connect(parallax_addr).await.unwrap();
            let auth_key =
                *derive_client_auth_key(PSK, &client_keys.private, &server_keys.public).unwrap();
            let ch = masked_authed_client_hello(
                &server_keys.private,
                &client_keys.public,
                &[0x45; 32],
                "example.com",
                &auth_key,
                current_unix_timestamp().unwrap(),
            );
            client.write_all(&ch).await.unwrap();
            let mut reply = Vec::new();
            timeout(Duration::from_secs(5), client.read_to_end(&mut reply))
                .await
                .expect("TLS 1.2 fallback splice must finish promptly")
                .expect("TLS 1.2 fallback splice must close cleanly with FIN");
            assert_eq!(
                reply, expected,
                "strict_tls13 live handle_connection must splice full TLS 1.2 origin flight"
            );
            drop(client);
            origin_task.await.unwrap();
            server_task.await.unwrap();
        }
    }

    /// Closing with an RST discards unsent data, and the client would miss what its
    /// origin had delivered before the RST.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn rst_waits_until_the_kernel_has_sent_what_came_before_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // A small window at the client keeps most of the data in the server's kernel.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(16 * 1024).unwrap();
        let mut peer = socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut client, _) = listener.accept().await.unwrap();
        let data = vec![7; 256 * 1024];
        client.write_all(&data).await.unwrap();

        {
            let closing = close_with_rst_once_sent(&client);
            tokio::pin!(closing);
            assert!(
                timeout(Duration::from_millis(50), &mut closing)
                    .await
                    .is_err(),
                "the client has not taken the data yet"
            );
            let mut received = vec![0; data.len()];
            let ((), read) = tokio::join!(closing, peer.read_exact(&mut received));
            read.unwrap();
            assert_eq!(received, data);
        }
        drop(client);
        let end = peer.read(&mut [0]).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn fallback_relay_propagates_origin_tcp_rst_on_non_tls_probe() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            let mut req = [0_u8; 26];
            origin.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET / HTTP/1.1\r\nHost: x\r\n\r");
            // Mirror OpenSSL closing non-TLS garbage with TCP RST.
            let _ = socket2::SockRef::from(&origin).set_linger(Some(Duration::ZERO));
            drop(origin);
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            origin_addr,
            &server_keys,
            &server_identity_keys,
            dir.path().join("rst-prop.cache"),
        );
        let (parallax_addr, server_task) =
            spawn_authenticated_server(config, TrafficConfig::default()).await;

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r")
            .await
            .unwrap();
        let mut buf = [0_u8; 64];
        let res = timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("origin RST must propagate promptly");
        assert!(
            matches!(res, Err(ref err) if err.kind() == io::ErrorKind::ConnectionReset),
            "fallback relay must propagate origin TCP RST (not convert to FIN); got {res:?}"
        );
        origin_task.await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn predialed_slowloris_origin_alert_is_not_discarded_on_origin_write_error() {
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let alert = [0x15_u8, 0x03, 0x03, 0x00, 0x02, 0x02, 50];
        let origin_task = tokio::spawn(async move {
            let (mut origin, _) = origin_listener.accept().await.unwrap();
            let mut partial = [0_u8; 7];
            origin.read_exact(&mut partial).await.unwrap();
            origin.write_all(&alert).await.unwrap();
            origin.shutdown().await.unwrap();
        });

        let server_keys = X25519KeyPair::generate();
        let server_identity_keys = identity::keypair();
        let dir = tempfile::tempdir().unwrap();
        let config = authenticated_server_config(
            origin_addr,
            &server_keys,
            &server_identity_keys,
            dir.path().join("slowloris-alert.cache"),
        );
        let (parallax_addr, server_task) =
            spawn_authenticated_server(config, TrafficConfig::default()).await;

        let mut client = TcpStream::connect(parallax_addr).await.unwrap();
        // Send a 7-byte partial TLS ClientHello claiming 200 bytes total so pre-dial starts.
        client
            .write_all(&[0x16, 0x03, 0x01, 0x00, 200, 0x01, 0x00])
            .await
            .unwrap();
        let mut got = [0_u8; 7];
        timeout(Duration::from_secs(5), client.read_exact(&mut got))
            .await
            .expect("origin alert must reach slowloris probe")
            .unwrap();
        assert_eq!(got, alert);
        drop(client);
        origin_task.await.unwrap();
        server_task.await.unwrap();
    }

    /// An authenticated connection waiting for PX1Q: the client's end, the origin's
    /// end and the server task between them. The ServerHello is already forwarded.
    async fn pre_pq_bridge() -> (
        TcpStream,
        TcpStream,
        tokio::task::JoinHandle<Result<(), HandshakeServerError>>,
    ) {
        pre_pq_bridge_after(OriginFlight::default()).await
    }

    async fn pre_pq_bridge_after(
        origin_flight: OriginFlight,
    ) -> (
        TcpStream,
        TcpStream,
        tokio::task::JoinHandle<Result<(), HandshakeServerError>>,
    ) {
        async fn pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (near, far) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept()
            );
            (near.unwrap(), far.unwrap().0)
        }
        let (peer, client) = pair().await;
        let (fallback, origin) = pair().await;
        let handshake = AuthenticatedHandshake {
            client,
            fallback,
            client_hello: AuthenticatedHello {
                sni: "example.com".into(),
                x25519_key_share: [2; 32],
                timestamp: current_unix_timestamp().unwrap(),
                nonce: [0x93; 8],
                transcript_fingerprint: [0x94; 32],
            },
            server_hello: ServerHello {
                record_len: 0,
                random: [0; 32],
                session_id_range: 0..0,
                tls13_selected: true,
            },
            session_keys: expand_epoch_keys([9; 32], 0, [10; 32], [11; 32]).unwrap(),
            server_public_key: [6; 32],
            origin_flight,
        };
        let server = tokio::spawn(async move {
            run_authenticated_data_mode(
                handshake,
                None,
                &[],
                &[],
                Arc::new(crate::process_hardening::MaskedSecret::new(&[1; 32])),
                PqMode::Legacy,
                DataAeadPolicy::Auto,
                PSK,
                TrafficConfig::default(),
                &UdpConfig::default(),
                None,
                78,
                None,
                None,
            )
            .await
        });
        (peer, origin, server)
    }

    /// `len` bytes of application-data records, as the origin's encrypted flight.
    fn opaque_records(len: usize) -> Vec<u8> {
        let mut record = vec![0x17, 3, 3];
        record.extend_from_slice(&u16::try_from(len - TLS_HEADER_LEN).unwrap().to_be_bytes());
        record.resize(len, 0xA5);
        record
    }

    /// Everything `peer` receives until the connection ends, and how it ends.
    async fn read_until_closed(peer: &mut TcpStream) -> (Vec<u8>, Result<(), io::ErrorKind>) {
        let mut received = Vec::new();
        let end = peer.read_to_end(&mut received).await;
        (received, end.map(drop).map_err(|err| err.kind()))
    }

    #[tokio::test]
    async fn pre_pq_origin_that_rejects_the_client_closes_it_at_once() {
        let flight = opaque_records(3000);
        let alert = opaque_records(24);
        // What the client sends, what the origin still answers, whether it resets.
        for (sent, answer, reset) in [
            (opaque_records(58), alert.as_slice(), false),
            (vec![0x15, 3, 3, 0, 2, 2, 40], &[], false),
            (opaque_records(58), alert.as_slice(), true),
            (Vec::new(), &[], false),
        ] {
            let (mut peer, mut origin, server) = pre_pq_bridge().await;
            origin.write_all(&flight).await.unwrap();
            let mut received = vec![0; flight.len()];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, flight);
            if !sent.is_empty() {
                peer.write_all(&sent).await.unwrap();
                let mut forwarded = vec![0; sent.len()];
                origin.read_exact(&mut forwarded).await.unwrap();
                assert_eq!(forwarded, sent);
            }
            origin.write_all(answer).await.unwrap();
            if reset {
                // Let the answer leave before the abort discards the send queue.
                sleep(Duration::from_millis(50)).await;
                socket2::SockRef::from(&origin)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
            }
            drop(origin);

            let (rest, end) = timeout(Duration::from_secs(1), read_until_closed(&mut peer))
                .await
                .expect("the client must see the origin's close when the origin does");
            assert_eq!(rest, answer);
            let expected = if reset {
                Err(io::ErrorKind::ConnectionReset)
            } else {
                Ok(())
            };
            assert_eq!(end, expected);
            drop(peer);
            timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn pre_pq_record_sent_before_the_origin_flight_earns_no_wait() {
        // A client cannot answer a flight it has not received. The flight that
        // follows such a record is no sign that the origin accepted it.
        let (mut peer, mut origin, server) = pre_pq_bridge().await;
        let early = opaque_records(58);
        peer.write_all(&early).await.unwrap();
        let mut forwarded = vec![0; early.len()];
        origin.read_exact(&mut forwarded).await.unwrap();
        let answer = [opaque_records(3000), opaque_records(24)].concat();
        origin.write_all(&answer).await.unwrap();
        drop(origin);

        let (received, end) = timeout(Duration::from_secs(1), read_until_closed(&mut peer))
            .await
            .expect("the origin's close must reach the client at once");
        assert_eq!((received, end), (answer, Ok(())));
        drop(peer);
        timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn pre_pq_origin_close_after_accepting_the_client_waits_briefly_for_px1q() {
        // The client may acknowledge the origin's SETTINGS before or after the close.
        // PX1Q follows its last record, so the wait starts there. The flight may have
        // come along with the ServerHello.
        async fn case(before_close: bool, after_close: bool, with_hello: bool) {
            let grace = PX1Q_AFTER_ORIGIN_CLOSE_GRACE;
            let acknowledgement = opaque_records(31);
            let flight = opaque_records(3000);
            let mut received = vec![0; flight.len()];
            let (mut peer, mut origin, server) = if with_hello {
                pre_pq_bridge_after(OriginFlight {
                    rest: flight,
                    sent_at: Some(Instant::now()),
                })
                .await
            } else {
                let mut bridge = pre_pq_bridge().await;
                bridge.1.write_all(&flight).await.unwrap();
                bridge.0.read_exact(&mut received).await.unwrap();
                bridge
            };
            let finished = opaque_records(58);
            peer.write_all(&finished).await.unwrap();
            let mut forwarded = vec![0; finished.len()];
            origin.read_exact(&mut forwarded).await.unwrap();
            // Session tickets, then a close: PX1Q may be on its way already.
            let tickets = opaque_records(400);
            origin.write_all(&tickets).await.unwrap();
            peer.read_exact(&mut received[..tickets.len()])
                .await
                .unwrap();
            if before_close {
                peer.write_all(&acknowledgement).await.unwrap();
                origin.read_exact(&mut forwarded[..31]).await.unwrap();
            }
            // The origin still reads, so what follows its FIN draws no RST from it.
            origin.shutdown().await.unwrap();
            if after_close {
                sleep(grace / 2).await;
                peer.write_all(&acknowledgement).await.unwrap();
                origin.read_exact(&mut forwarded[..31]).await.unwrap();
            }

            let started = Instant::now();
            let end = timeout(grace * 2, read_until_closed(&mut peer))
                .await
                .expect("without a PX1Q the origin's close must reach the client");
            assert_eq!(end, (Vec::new(), Ok(())));
            assert!(started.elapsed() >= grace * 3 / 4);
            drop((peer, origin));
            timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        tokio::join!(
            case(false, false, false),
            case(true, false, false),
            case(false, true, false),
            case(false, false, true)
        );
    }

    #[test]
    fn px1q_is_awaited_only_from_a_client_that_the_origin_accepted() {
        const CLIENT: usize = 0;
        let rtt = Duration::from_millis(80);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        // Client records and origin bytes with their times in ms, the last of them at
        // the origin's close, and until when PX1Q may still come.
        for (what, events, until) in [
            (
                "no reply to the Finished",
                &[(0, 3000), (80, CLIENT)][..],
                80,
            ),
            ("two alerts", &[(0, 3000), (80, CLIENT), (90, 48)], 90),
            ("tickets", &[(0, 3000), (80, CLIENT), (90, 400)], 80 + 2000),
            (
                "a reply on both sides of a client record",
                &[(0, 3000), (80, CLIENT), (81, 33), (82, CLIENT), (83, 34)],
                82 + 2000,
            ),
            ("a record before the flight", &[(0, CLIENT), (5, 3000)], 5),
            (
                "a record within the flight",
                &[(0, 1500), (5, CLIENT), (6, 1500), (7, 24)],
                7,
            ),
            (
                "SETTINGS right after the flight",
                &[(0, 3000), (30, 60), (80, CLIENT), (90, 400)],
                80 + 2000,
            ),
            (
                "a client record without a reply",
                &[(0, 3000), (80, CLIENT), (90, 400), (170, CLIENT), (171, 24)],
                170 + 2000,
            ),
        ] {
            let mut exchange = PrePqExchange::default();
            for &(ms, bytes) in events {
                match bytes {
                    CLIENT => exchange.client_record(at(ms), rtt),
                    bytes => exchange.origin_data(at(ms), bytes),
                }
            }
            let close = at(events.last().unwrap().0);
            assert_eq!(exchange.px1q_deadline(close), at(until), "{what}");
        }
    }

    #[tokio::test]
    async fn pre_pq_client_receives_what_the_origin_sent_before_its_reset() {
        let alert = opaque_records(24);
        // Either ends the bridge while the alert is still unread.
        for (next, half_close) in [(opaque_records(58), true), (vec![0x16, 3, 3, 0, 32], false)] {
            let (mut peer, mut origin, server) = pre_pq_bridge().await;
            origin.write_all(&opaque_records(3000)).await.unwrap();
            peer.read_exact(&mut [0; 3000]).await.unwrap();
            peer.write_all(&opaque_records(58)).await.unwrap();
            origin.read_exact(&mut [0; 58]).await.unwrap();
            // None of this waits, so the server finds all of it at once.
            origin.write_all(&alert).await.unwrap();
            socket2::SockRef::from(&origin)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(origin);
            peer.write_all(&next).await.unwrap();
            if half_close {
                peer.shutdown().await.unwrap();
            }

            let end = timeout(Duration::from_secs(1), read_until_closed(&mut peer))
                .await
                .expect("the origin's reset must reach the client at once");
            assert_eq!(end, (alert.clone(), Err(io::ErrorKind::ConnectionReset)));
            drop(peer);
            timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn pre_pq_foreign_record_header_reaches_the_origin_without_its_payload() {
        // An origin rejects a wrong version or type from the header alone.
        for header in [
            [0x17, 5, 5, 0, 32],
            [0x99, 3, 3, 0, 32],
            [0x16, 3, 3, 0, 32],
        ] {
            let (mut peer, mut origin, server) = pre_pq_bridge().await;
            for byte in header {
                peer.write_all(&[byte]).await.unwrap();
            }
            let mut forwarded = [0; 5];
            timeout(Duration::from_secs(1), origin.read_exact(&mut forwarded))
                .await
                .expect("the origin must see the header it would reject")
                .unwrap();
            assert_eq!(forwarded, header);
            let alert = opaque_records(24);
            origin.write_all(&alert).await.unwrap();
            drop(origin);
            let (received, end) = timeout(Duration::from_secs(1), read_until_closed(&mut peer))
                .await
                .expect("the origin's close must reach the client at once");
            assert_eq!((received, end), (alert, Ok(())));
            drop(peer);
            timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn pre_pq_client_half_close_still_receives_the_whole_origin_reply() {
        // At a record boundary, and in the middle of a record.
        for sent in [opaque_records(58), opaque_records(58)[..20].to_vec()] {
            let (mut peer, mut origin, server) = pre_pq_bridge().await;
            peer.write_all(&sent).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut forwarded = Vec::new();
            timeout(Duration::from_secs(1), origin.read_to_end(&mut forwarded))
                .await
                .expect("the origin must see the client's half-close")
                .unwrap();
            assert_eq!(forwarded, sent);
            // The origin answers after the half-close, in two parts.
            let reply = opaque_records(822);
            origin.write_all(&reply[..127]).await.unwrap();
            sleep(Duration::from_millis(50)).await;
            origin.write_all(&reply[127..]).await.unwrap();
            drop(origin);

            let (received, end) = timeout(Duration::from_secs(1), read_until_closed(&mut peer))
                .await
                .expect("the reply must end when the origin closes");
            assert_eq!((received, end), (reply, Ok(())));
            drop(peer);
            timeout(Duration::from_secs(5), server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn pre_pq_excess_camouflage_records_hands_off_to_fallback_splice() {
        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (peer, client) = tokio::join!(
            TcpStream::connect(client_listener.local_addr().unwrap()),
            client_listener.accept()
        );
        let mut peer = peer.unwrap();
        let client = client.unwrap().0;

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (fallback, origin) = tokio::join!(
            TcpStream::connect(origin_listener.local_addr().unwrap()),
            origin_listener.accept()
        );
        let fallback = fallback.unwrap();
        let mut origin = origin.unwrap().0;

        let cache = Arc::new(Mutex::new(ReplayCache::new(8)));
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [0x91; 8],
            transcript_fingerprint: [0x92; 32],
        };
        assert!(cache.lock().unwrap().reserve_pending(&entry, now, || false));
        let keys = expand_epoch_keys([9; 32], 0, [10; 32], [11; 32]).unwrap();
        let identity_keys = identity::keypair();
        let identity_secret = Arc::new(crate::process_hardening::MaskedSecret::new(
            &identity_keys.secret,
        ));
        let handshake = AuthenticatedHandshake {
            client,
            fallback,
            client_hello: AuthenticatedHello {
                sni: "example.com".into(),
                x25519_key_share: [2; 32],
                timestamp: entry.timestamp,
                nonce: entry.nonce,
                transcript_fingerprint: entry.transcript_fingerprint,
            },
            server_hello: ServerHello {
                record_len: 0,
                random: [0; 32],
                session_id_range: 0..0,
                tls13_selected: true,
            },
            session_keys: keys,
            server_public_key: [6; 32],
            origin_flight: OriginFlight::default(),
        };
        let pending = PendingReplayEntry {
            cache: Arc::clone(&cache),
            entry: entry.clone(),
            source: None,
            reserved: true,
            admission: None,
            _copy_slot: None,
        };
        let server_task = tokio::spawn(async move {
            run_authenticated_data_mode(
                handshake,
                None,
                &[],
                &[],
                identity_secret,
                PqMode::Legacy,
                DataAeadPolicy::Auto,
                PSK,
                TrafficConfig::default(),
                &UdpConfig::default(),
                Some(pending),
                77,
                None,
                None,
            )
            .await
        });

        let count = PRE_PQ_FALLBACK_FORWARD_RECORD_LIMIT + 2;
        let single_rec = [0x17_u8, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let all_recs = single_rec.repeat(count);
        let origin_echo = tokio::spawn(async move {
            let mut got = vec![0_u8; all_recs.len()];
            origin.read_exact(&mut got).await.unwrap();
            assert_eq!(got, all_recs);
            origin.write_all(b"origin-survived-cap").await.unwrap();
            origin.shutdown().await.unwrap();
        });

        peer.write_all(&single_rec.repeat(count)).await.unwrap();
        let mut reply = Vec::new();
        timeout(Duration::from_secs(5), peer.read_to_end(&mut reply))
            .await
            .expect("fallback handoff must forward origin reply after >64 camouflage records")
            .unwrap();
        assert_eq!(reply, b"origin-survived-cap");
        assert!(
            cache.lock().unwrap().reserve_pending(&entry, now, || false),
            "pending replay reservation must be released upon pre-PQ fallback handoff"
        );
        cache.lock().unwrap().release_pending(&entry);
        peer.shutdown().await.unwrap();
        origin_echo.await.unwrap();
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn post_handshake_mitm_bitflip_closes_with_fin_not_rst() {
        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        let make_codec = |aad: &'static [u8]| {
            DataRecordCodec::new(
                AeadCodec::new([0x33; KEY_LEN], [0x44; NONCE_LEN]),
                PaddingProfile::new(0, 0).unwrap(),
                aad,
            )
        };

        // 1. Single-stream DataRelay::run: send a corrupted record followed by queued
        //    unread bytes -> server MUST close with graceful FIN (Ok(0)), NOT TCP RST!
        {
            let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (peer, server_side) = tokio::join!(
                TcpStream::connect(client_listener.local_addr().unwrap()),
                client_listener.accept()
            );
            let mut peer = peer.unwrap();
            let (client_read, client_write) = server_side.unwrap().0.into_split();

            let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (target_conn, _target_peer) = tokio::join!(
                TcpStream::connect(target_listener.local_addr().unwrap()),
                target_listener.accept()
            );
            let (target_read, target_write) = target_conn.unwrap().into_split();

            let relay_task = tokio::spawn(async move {
                DataRelay {
                    client_records: BufferedTlsRecordReader::new(tokio::io::BufReader::new(
                        client_read,
                    )),
                    client_write,
                    target_read,
                    target_write: TargetWriteAbortGuard::new(target_write),
                    client_open: make_codec(CLIENT_TO_SERVER_AAD),
                    server_seal: make_codec(SERVER_TO_CLIENT_AAD),
                    timing: TimingProfile::from_config(TrafficConfig::default()),
                    cover: CoverTrafficProfile::from_config(TrafficConfig::default()),
                    chunk_size: max_plaintext_len(0),
                    retained_quic: None,
                    cid: 81,
                }
                .run()
                .await
            });

            let mut client_seal = make_codec(CLIENT_TO_SERVER_AAD);
            let mut rng = StdRng::seed_from_u64(0xB17F);
            let mut rec1 = client_seal.seal(b"hello-world", &mut rng).unwrap();
            let last = rec1.len() - 1;
            rec1[last] ^= 0x01; // MITM bit-flip
            let rec2 = client_seal.seal(b"trailing-queued-rx", &mut rng).unwrap();
            peer.write_all(&rec1).await.unwrap();
            peer.write_all(&rec2).await.unwrap();

            let mut buf = [0_u8; 64];
            let read_res = timeout(Duration::from_secs(5), peer.read(&mut buf))
                .await
                .expect("MITM bit-flip teardown must finish promptly");
            assert!(
                matches!(read_res, Ok(0)),
                "single-stream MITM bit-flip must close with clean FIN (Ok(0)), not RST; got {read_res:?}"
            );
            peer.shutdown().await.unwrap();
            assert!(relay_task.await.unwrap().is_err());
        }

        // 2. Mux run_authenticated_mux_data_mode: same MITM bit-flip + queued RX -> FIN!
        {
            let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (peer, server_side) = tokio::join!(
                TcpStream::connect(client_listener.local_addr().unwrap()),
                client_listener.accept()
            );
            let mut peer = peer.unwrap();
            let (client_read, client_write) = server_side.unwrap().0.into_split();

            let relay_task = tokio::spawn(async move {
                run_authenticated_mux_data_mode(
                    BufferedTlsRecordReader::new(tokio::io::BufReader::new(client_read)),
                    client_write,
                    make_codec(CLIENT_TO_SERVER_AAD),
                    make_codec(SERVER_TO_CLIENT_AAD),
                    Vec::new(),
                    ServerMuxContext {
                        fixed_data_target: None,
                        allowed_targets: &[],
                        nat64_prefixes: &[],
                        timing: TimingProfile::from_config(TrafficConfig::default()),
                        cover: CoverTrafficProfile::from_config(TrafficConfig::default()),
                        chunk_size: max_plaintext_len(0),
                        max_streams: 8,
                        admission: None,
                        cid: 82,
                        target_write_timeout: Duration::from_secs(2),
                        idle_timeout: Duration::from_secs(5),
                    },
                    TcpMuxRecordProfile::Off,
                )
                .await
            });

            let mut client_seal = make_codec(CLIENT_TO_SERVER_AAD);
            let mut rng = StdRng::seed_from_u64(0xB180);
            let mut rec1 = client_seal.seal(b"mux-frame-payload", &mut rng).unwrap();
            let last = rec1.len() - 1;
            rec1[last] ^= 0x80; // MITM bit-flip
            let rec2 = client_seal.seal(b"trailing-mux-rx", &mut rng).unwrap();
            peer.write_all(&rec1).await.unwrap();
            peer.write_all(&rec2).await.unwrap();

            let mut buf = [0_u8; 64];
            let read_res = timeout(Duration::from_secs(5), peer.read(&mut buf))
                .await
                .expect("mux MITM bit-flip teardown must finish promptly");
            assert!(
                matches!(read_res, Ok(0)),
                "mux MITM bit-flip must close with clean FIN (Ok(0)), not RST; got {read_res:?}"
            );
            peer.shutdown().await.unwrap();
            assert!(relay_task.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn single_stream_download_write_timeout_sheds_stalled_client() {
        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        struct ForeverStalledWriter;
        impl LegWriter for ForeverStalledWriter {
            async fn write_records(&mut self, _bytes: &[u8]) -> io::Result<()> {
                std::future::pending::<io::Result<()>>().await
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn requires_authenticated_eof(&self) -> bool {
                true
            }
        }

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (target_conn, origin) = tokio::join!(
            TcpStream::connect(target_listener.local_addr().unwrap()),
            target_listener.accept()
        );
        let (target_read, _unused_write) = target_conn.unwrap().into_split();
        let mut origin = origin.unwrap().0;
        origin.write_all(b"download-payload").await.unwrap();

        let codec = DataRecordCodec::new(
            AeadCodec::new([0x55; KEY_LEN], [0x66; NONCE_LEN]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        let mut writer = ForeverStalledWriter;
        let res = timeout(
            Duration::from_secs(2),
            server_download_loop_with_idle_timeout(
                target_read,
                &mut writer,
                codec,
                ZeroizePrefixBuf::new(max_plaintext_len(0)),
                TimingProfile::from_config(TrafficConfig::default()),
                CoverTrafficProfile::from_config(TrafficConfig::default()),
                Arc::new(AtomicU64::new(relay_now_millis())),
                83,
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("stalled single-stream download writer must be shed within idle_timeout");
        assert!(
            matches!(res, Err(HandshakeServerError::Io(ref err)) if err.kind() == io::ErrorKind::TimedOut),
            "expected TimedOut error from stalled client writer, got {:?}",
            res.err()
        );
    }

    #[tokio::test]
    async fn server_download_aligned_cap_and_bulk_tail_carry_eliminates_periodic_runts() {
        use crate::crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN};
        let make_codec = || {
            DataRecordCodec::new(
                AeadCodec::new([0x71; KEY_LEN], [0x82; NONCE_LEN]),
                PaddingProfile::new(0, 0).unwrap(),
                SERVER_TO_CLIENT_AAD,
            )
        };

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (target_conn, origin) = tokio::join!(
            TcpStream::connect(target_listener.local_addr().unwrap()),
            target_listener.accept()
        );
        let (target_read, _unused_write) = target_conn.unwrap().into_split();
        let mut origin = origin.unwrap().0;

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client_conn, client_peer) = tokio::join!(
            TcpStream::connect(client_listener.local_addr().unwrap()),
            client_listener.accept()
        );
        let (_unused_read, client_write) = client_conn.unwrap().into_split();
        let client_peer = client_peer.unwrap().0;

        // 10 * 65536 = 655360 = 40 * 16383 + 40 bytes (previously emitted periodic 22B/26B/34B runts).
        let payload: Vec<u8> = (0..(10 * 65_536))
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let payload_send = payload.clone();
        let origin_task = tokio::spawn(async move {
            for chunk in payload_send.chunks(65_536) {
                origin.write_all(chunk).await.unwrap();
            }
            origin.shutdown().await.unwrap();
        });

        let collector = tokio::spawn(async move {
            let mut reader = TcpLegReader::buffered(client_peer);
            let mut open = make_codec();
            let mut rec = Vec::new();
            let mut data_record_payload_lens = Vec::new();
            let mut assembled = Vec::new();
            loop {
                reader.read_record_into(&mut rec).await.unwrap();
                let wire_payload_len = rec.len() - TLS_HEADER_LEN;
                match open.open_in_place_payload_range_or_eof(&mut rec).unwrap() {
                    crate::protocol::data::OpenedRecord::Data(range) => {
                        data_record_payload_lens.push(wire_payload_len);
                        assembled.extend_from_slice(&rec[range]);
                    }
                    crate::protocol::data::OpenedRecord::Eof => break,
                }
            }
            (assembled, data_record_payload_lens)
        });

        let mut writer = TcpLegWriter(client_write);
        let dl = server_download_loop_with_idle_timeout(
            target_read,
            &mut writer,
            make_codec(),
            ZeroizePrefixBuf::new(256 * 1024),
            TimingProfile::from_config(TrafficConfig::default()),
            CoverTrafficProfile::from_config(TrafficConfig::default()),
            Arc::new(AtomicU64::new(relay_now_millis())),
            84,
            Duration::from_secs(10),
        );

        let (dl_res, origin_res, collected) = timeout(Duration::from_secs(10), async {
            tokio::join!(dl, origin_task, collector)
        })
        .await
        .unwrap();
        dl_res.unwrap();
        origin_res.unwrap();
        let (assembled, lens) = collected.unwrap();
        assert_eq!(assembled, payload, "bulk download must stay byte-exact");
        // Every non-final record must be an exact full 16401B record (no periodic 22B/26B/34B runts).
        assert!(lens.len() >= 40);
        let non_final_runts = lens[..lens.len() - 1]
            .iter()
            .filter(|&&len| len < 64)
            .count();
        assert_eq!(
            non_final_runts, 0,
            "aligned cap + bulk tail carry must not emit periodic sub-64B runts; lens={lens:?}"
        );
    }

    #[tokio::test]
    async fn server_mux_target_reader_coalesces_final_data_and_fin_into_one_record() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (target_conn, origin) = tokio::join!(
            TcpStream::connect(target_listener.local_addr().unwrap()),
            target_listener.accept()
        );
        let (target_read, _unused_write) = target_conn.unwrap().into_split();
        let mut origin = origin.unwrap().0;
        origin
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nhi")
            .await
            .unwrap();
        origin.shutdown().await.unwrap();

        let (client_side, server_side) = mux_record_test_carrier().await;
        let (_, server_write) = server_side.into_split();
        let (downlink, scheduler) = server_mux_downlink(4);
        let stream_tx = downlink.register(7).await.unwrap();
        let payload_pool =
            MuxPayloadPool::with_capacity(MuxFrame::max_payload_len(max_plaintext_len(0)));
        let activity = Arc::new(AtomicU64::new(relay_now_millis()));

        let reader_task = tokio::spawn(server_mux_target_reader_loop(
            target_read,
            stream_tx,
            7,
            TimingProfile::from_config(TrafficConfig::default()),
            max_plaintext_len(0),
            85,
            payload_pool.clone(),
            activity.clone(),
        ));
        drop(downlink);

        let writer_task = tokio::spawn(async move {
            let mut writer = TcpLegWriter(server_write);
            server_mux_writer_loop(
                &mut writer,
                mux_record_test_codec((0, 0)),
                scheduler,
                CoverTrafficProfile::from_config(TrafficConfig::default()),
                85,
                payload_pool,
                Duration::from_secs(5),
                activity,
                TcpMuxRecordProfile::Off,
            )
            .await
        });

        let mut client = client_side;
        let mut opener = mux_record_test_codec((0, 0));
        let mut records = Vec::new();
        while let Ok(wire) = read_record(&mut client).await {
            let pt = opener.open(&wire).unwrap();
            records.push(MuxFrame::decode_all(&pt).unwrap());
        }
        reader_task.await.unwrap().unwrap();
        writer_task.await.unwrap().unwrap();

        assert_eq!(
            records.len(),
            1,
            "final Data + Fin must coalesce into a single outer TLS record (no standalone 31B Fin); got {records:?}"
        );
        assert_eq!(
            records[0],
            vec![
                mux_data(7, b"HTTP/1.1 200 OK\r\n\r\nhi"),
                MuxFrame {
                    stream_id: 7,
                    kind: MuxFrameKind::Fin,
                    payload: Vec::new(),
                }
            ]
        );
    }

    #[test]
    fn outbound_ssrf_policy_denies_siit_and_special_non_global_ipv6() {
        for denied in [
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:10.0.0.1",
            "100::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "3fff::1",
            "5f00::1",
        ] {
            let ip: IpAddr = denied.parse().unwrap();
            assert!(
                is_denied_outbound_ip(ip),
                "expected non-global/SIIT IPv6 address {denied} to be denied"
            );
        }
        for allowed in ["2606:4700:4700::1111", "64:ff9b::8.8.8.8"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_denied_outbound_ip(ip),
                "expected public IPv6 address {allowed} to remain allowed"
            );
        }
    }

    #[tokio::test]
    async fn mux_open_after_finished_stream_reaps_closed_retained_queue_at_max_streams() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_task = tokio::spawn(async move {
            // Stream 1 echoes "one" and closes cleanly (Fin).
            let (mut s1, _) = target_listener.accept().await.unwrap();
            let mut req1 = [0_u8; 3];
            s1.read_exact(&mut req1).await.unwrap();
            assert_eq!(&req1, b"one");
            s1.write_all(b"111").await.unwrap();
            s1.shutdown().await.unwrap();
            // Stream 2 arrives right after client sends Fin(1)+Open(2) at max_streams=1!
            let (mut s2, _) = target_listener.accept().await.unwrap();
            let mut req2 = [0_u8; 4];
            s2.read_exact(&mut req2).await.unwrap();
            assert_eq!(&req2, b"ping");
            s2.write_all(b"pong").await.unwrap();
            s2.shutdown().await.unwrap();
        });

        let (mut client_side, server_side) = mux_record_test_carrier().await;
        let (server_read, server_write) = server_side.into_split();
        let target_str = target_addr.to_string();
        let server_task = tokio::spawn(async move {
            run_authenticated_mux_data_mode(
                BufferedTlsRecordReader::new(tokio::io::BufReader::new(server_read)),
                server_write,
                mux_record_test_codec((0, 0)),
                mux_record_test_codec((0, 0)),
                Vec::new(),
                ServerMuxContext {
                    fixed_data_target: Some(target_str.as_str()),
                    allowed_targets: &[],
                    nat64_prefixes: &[],
                    timing: TimingProfile::from_config(TrafficConfig::default()),
                    cover: CoverTrafficProfile::from_config(TrafficConfig::default()),
                    chunk_size: max_plaintext_len(0),
                    max_streams: 1,
                    admission: None,
                    cid: 86,
                    target_write_timeout: Duration::from_secs(2),
                    idle_timeout: Duration::from_secs(5),
                },
                TcpMuxRecordProfile::Off,
            )
            .await
        });

        let mut seal = mux_record_test_codec((0, 0));
        let mut open = mux_record_test_codec((0, 0));
        let mut rng = StdRng::seed_from_u64(0x9986);

        let req1 = ConnectRequest {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
            initial_payload: b"one".to_vec(),
        }
        .encode()
        .unwrap();
        let mut open1 = MuxFrame {
            stream_id: 1,
            kind: MuxFrameKind::Open,
            payload: req1,
        }
        .encode()
        .unwrap();
        open1.extend_from_slice(
            &MuxFrame {
                stream_id: 1,
                kind: MuxFrameKind::Fin,
                payload: Vec::new(),
            }
            .encode()
            .unwrap(),
        );
        client_side
            .write_all(&seal.seal(&open1, &mut rng).unwrap())
            .await
            .unwrap();

        // Wait until stream 1's response + Fin arrives (so stream 1 task finishes cleanly).
        let mut got1 = Vec::new();
        let mut fin1 = false;
        timeout(Duration::from_secs(5), async {
            while !fin1 {
                let wire = read_record(&mut client_side).await.unwrap();
                let pt = open.open(&wire).unwrap();
                for frame in MuxFrame::decode_all(&pt).unwrap() {
                    if frame.stream_id == 1 {
                        match frame.kind {
                            MuxFrameKind::Data => got1.extend_from_slice(&frame.payload),
                            MuxFrameKind::Fin => fin1 = true,
                            other => panic!("unexpected stream 1 frame {other:?}"),
                        }
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got1, b"111");

        // Immediately open stream 2 at max_streams = 1 without waiting!
        let req2 = ConnectRequest {
            host: target_addr.ip().to_string(),
            port: target_addr.port(),
            initial_payload: b"ping".to_vec(),
        }
        .encode()
        .unwrap();
        let open2 = MuxFrame {
            stream_id: 2,
            kind: MuxFrameKind::Open,
            payload: req2,
        }
        .encode()
        .unwrap();
        client_side
            .write_all(&seal.seal(&open2, &mut rng).unwrap())
            .await
            .unwrap();

        let mut got_pong = Vec::new();
        let mut got_fin = false;
        timeout(Duration::from_secs(5), async {
            while !got_fin {
                let wire = read_record(&mut client_side).await.unwrap();
                let pt = open.open(&wire).unwrap();
                for frame in MuxFrame::decode_all(&pt).unwrap() {
                    if frame.stream_id == 2 {
                        match frame.kind {
                            MuxFrameKind::Data => got_pong.extend_from_slice(&frame.payload),
                            MuxFrameKind::Fin => got_fin = true,
                            MuxFrameKind::Reset => {
                                panic!(
                                    "stream 2 must NOT be spuriously reset after finished stream 1"
                                )
                            }
                            _ => {}
                        }
                    }
                }
            }
        })
        .await
        .expect("stream 2 must succeed promptly after stream 1 finished");
        assert_eq!(got_pong, b"pong");
        client_side.shutdown().await.unwrap();
        target_task.await.unwrap();
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn server_mux_bulk_feedback_hits_safari_s2c_sizes_and_never_bumps_activity() {
        struct DuplexLegWriter(tokio::io::DuplexStream);
        impl LegWriter for DuplexLegWriter {
            async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
                self.0.write_all(bytes).await
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                self.0.shutdown().await
            }
        }

        let (s2c_server, mut s2c_client) = tokio::io::duplex(128 * 1024);
        let (downlink, scheduler) = server_mux_downlink_with_feedback(4, true);
        let activity: RelayActivity = Arc::new(AtomicU64::new(4321));
        let mut server_seal = DataRecordCodec::new(
            AeadCodec::new([0x33; 32], [0x44; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        server_seal.set_tls_in_tls_shaping(true);
        let mut client_open = DataRecordCodec::new(
            AeadCodec::new([0x33; 32], [0x44; 12]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );

        let writer = tokio::spawn({
            let activity = Arc::clone(&activity);
            async move {
                let mut leg = DuplexLegWriter(s2c_server);
                server_mux_writer_loop(
                    &mut leg,
                    server_seal,
                    scheduler,
                    CoverTrafficProfile::from_config(TrafficConfig::default()),
                    998,
                    MuxPayloadPool::new(16 * 1024, 4),
                    Duration::from_secs(5),
                    activity,
                    TcpMuxRecordProfile::Off,
                )
                .await
            }
        });

        // 1) Trigger S2C reverse feedback and verify exact Safari BigPost S2C
        //    size ({26, 30, 56, 108}), empty plaintext, and zero activity bump.
        downlink.request_bulk_feedback();
        let fb_rec = timeout(Duration::from_secs(2), read_record(&mut s2c_client))
            .await
            .unwrap()
            .unwrap();
        let fb_payload_len = fb_rec.len() - TLS_HEADER_LEN;
        assert!(
            [26, 30, 56, 108].contains(&fb_payload_len),
            "unexpected S2C feedback payload len {fb_payload_len}"
        );
        let fb_pt = client_open.open(&fb_rec).unwrap();
        assert!(
            fb_pt.is_empty(),
            "S2C feedback record must carry empty plaintext"
        );
        assert_eq!(
            activity.load(Ordering::SeqCst),
            4321,
            "S2C bulk feedback must never bump relay_activity"
        );

        // 2) Idle session emits zero additional records.
        assert!(
            timeout(Duration::from_millis(25), read_record(&mut s2c_client))
                .await
                .is_err(),
            "idle server mux must emit zero feedback records"
        );

        drop(downlink);
        writer.await.unwrap().unwrap();
    }

    #[test]
    fn zeroize_prefix_buf_tracks_high_water_written_prefix() {
        let mut zbuf = ZeroizePrefixBuf::new(64 * 1024);
        assert_eq!(zbuf.written, 0);
        zbuf.as_mut_slice()[..12].copy_from_slice(b"secret-bytes");
        zbuf.note_written(12);
        assert_eq!(zbuf.written, 12);
        // High-water mark never regresses on shorter subsequent reads and clamps to len.
        zbuf.note_written(4);
        assert_eq!(zbuf.written, 12);
        zbuf.note_written(usize::MAX);
        assert_eq!(zbuf.written, 64 * 1024);
        zbuf.written = 12;
        zbuf.buf[..zbuf.written].zeroize();
        assert!(zbuf.as_slice()[..12].iter().all(|&b| b == 0));
    }

    #[tokio::test]
    async fn write_all_vectored_chunks_roundtrips_multi_chunk_and_empty_entries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (_cr, mut writer) = client.unwrap().into_split();
        let mut reader = server.unwrap().0;

        let chunks: Vec<WipeOnDrop> = vec![
            WipeOnDrop::new(vec![0x11; 16_370]),
            WipeOnDrop::default(),
            WipeOnDrop::new(vec![0x22; 16_370]),
            WipeOnDrop::new(vec![0x33; 1_024]),
        ];
        let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
        let reader_task = tokio::spawn(async move {
            let mut got = Vec::new();
            reader.read_to_end(&mut got).await.unwrap();
            got
        });
        let chunks: Vec<_> = chunks
            .into_iter()
            .map(|chunk| Charged::new(chunk, None))
            .collect();
        write_all_vectored_chunks(&mut writer, &chunks)
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(reader_task.await.unwrap(), expected);
    }

    #[test]
    fn client_target_authorization_enforces_allowlist_split_dns_and_never_weakens_ssrf() {
        // Defense-in-depth: empty allowlist fails closed.
        assert!(matches!(
            authorize_client_target_pre_dns("example.com:443", &[]),
            Err(HandshakeServerError::OutboundTargetDenied)
        ));

        // Exact + subdomain + port-range rules reject disallowed hosts/ports pre-DNS.
        let rules: Vec<AllowedTarget> = vec![
            "example.com:443".parse().unwrap(),
            "*.cdn.example.com:8000-8443".parse().unwrap(),
        ];
        assert_eq!(
            authorize_client_target_pre_dns("EXAMPLE.COM:443", &rules).unwrap(),
            (443, true)
        );
        assert_eq!(
            authorize_client_target_pre_dns("edge.cdn.example.com:8443", &rules).unwrap(),
            (8443, true)
        );
        for denied in [
            "example.com:25",
            "example.com:80",
            "example.com:+443",
            "cdn.example.com:8443",
            "evil.example:443",
            "203.0.113.10:443",
            "[example.com]:443",
            "..cdn.example.com:8443",
            "foo bar.cdn.example.com:8443",
        ] {
            assert!(
                matches!(
                    authorize_client_target_pre_dns(denied, &rules),
                    Err(HandshakeServerError::OutboundTargetDenied)
                ),
                "target `{denied}` must be rejected pre-DNS"
            );
        }

        // CIDR rule: literal outside CIDR fails pre-DNS; malformed hosts fail
        // pre-DNS without invoking DNS; hostname defers to post-DNS and split-DNS
        // (any resolved IP outside CIDR) fails closed.
        let cidr_rules: Vec<AllowedTarget> = vec!["1.1.1.0/24:443".parse().unwrap()];
        for denied in [
            "8.8.8.8:443",
            "[203.0.113.10]:443",
            "[example.com]:443",
            "..example.com:443",
            "foo bar:443",
            "dns.example:+443",
        ] {
            assert!(
                matches!(
                    authorize_client_target_pre_dns(denied, &cidr_rules),
                    Err(HandshakeServerError::OutboundTargetDenied)
                ),
                "target `{denied}` must be rejected pre-DNS under CIDR policy"
            );
        }
        let (port, host_matched) =
            authorize_client_target_pre_dns("dns.example:443", &cidr_rules).unwrap();
        assert_eq!((port, host_matched), (443, false));
        let all_allowed = vec![
            "1.1.1.1:443".parse().unwrap(),
            "1.1.1.2:443".parse().unwrap(),
        ];
        authorize_client_target_addrs(port, host_matched, &all_allowed, &cidr_rules, &[]).unwrap();
        let split_dns = vec![
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        ];
        assert!(matches!(
            authorize_client_target_addrs(port, host_matched, &split_dns, &cidr_rules, &[]),
            Err(HandshakeServerError::OutboundTargetDenied)
        ));

        // IPv6-only CIDR policy must deny IPv4-mapped IPv6 literals and resolved IPs.
        let v6_only: Vec<AllowedTarget> = vec!["[::/0]:443".parse().unwrap()];
        assert!(matches!(
            authorize_client_target_pre_dns("[::ffff:1.1.1.1]:443", &v6_only),
            Err(HandshakeServerError::OutboundTargetDenied)
        ));
        let mapped_resolved: SocketAddr = "[::ffff:1.1.1.1]:443".parse().unwrap();
        assert!(matches!(
            authorize_client_target_addrs(443, false, &[mapped_resolved], &v6_only, &[]),
            Err(HandshakeServerError::OutboundTargetDenied)
        ));

        // Wildcard "*:*" NEVER weakens the mandatory SSRF denylist.
        let wildcard = vec![AllowedTarget::any()];
        for ssrf_addr in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "169.254.169.254:80",
            "[::1]:443",
            "[fc00::1]:443",
            "[64:ff9b::10.0.0.1]:443",
        ] {
            let parsed: SocketAddr = ssrf_addr.parse().unwrap();
            assert!(
                matches!(
                    authorize_client_target_addrs(parsed.port(), true, &[parsed], &wildcard, &[]),
                    Err(HandshakeServerError::OutboundTargetDenied)
                ),
                "wildcard must never allow SSRF target {ssrf_addr}"
            );
        }
    }

    #[tokio::test]
    async fn udp_association_enforces_allowed_targets_before_binding() {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = target.local_addr().unwrap();
        allow_udp_test_target(addr);

        // Policy permits only port 443; ephemeral UDP test port must be Refused + Reset.
        let (tx, mut frames) = mux_receipt_channel(16).await;
        let (_up_tx, up_rx) = mpsc::channel(4);
        let mut ctx = udp_ctx(1200, Duration::from_secs(2));
        ctx.allowed_targets = vec!["*:443".parse().unwrap()];
        let req = UdpAssociateRequest {
            host: addr.ip().to_string(),
            port: addr.port(),
        }
        .encode()
        .unwrap();
        server_mux_udp_task(
            9,
            WipeOnDrop::new(req.clone()),
            up_rx,
            tx,
            ctx,
            MuxPayloadPool::with_capacity(1200),
        )
        .await;
        let status = next_frame(&mut frames).await;
        assert_eq!(status.kind, MuxFrameKind::Data);
        assert_eq!(
            UdpAssociateStatus::decode(&status.payload).unwrap(),
            UdpAssociateStatus::Refused
        );
        let reset = next_frame(&mut frames).await;
        assert_eq!(reset.kind, MuxFrameKind::Reset);

        // Explicitly authorizing the exact address:port succeeds with Accepted.
        let (tx2, mut frames2) = mux_receipt_channel(16).await;
        let (up_tx2, up_rx2) = mpsc::channel(4);
        let mut ctx2 = udp_ctx(1200, Duration::from_secs(2));
        ctx2.allowed_targets = vec![addr.to_string().parse().unwrap()];
        drop(up_tx2);
        server_mux_udp_task(
            10,
            WipeOnDrop::new(req),
            up_rx2,
            tx2,
            ctx2,
            MuxPayloadPool::with_capacity(1200),
        )
        .await;
        let accepted = next_frame(&mut frames2).await;
        assert_eq!(accepted.kind, MuxFrameKind::Data);
        assert_eq!(
            UdpAssociateStatus::decode(&accepted.payload).unwrap(),
            UdpAssociateStatus::Accepted
        );
    }
}
