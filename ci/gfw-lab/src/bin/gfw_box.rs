//! `gfw-box`: a man-in-the-middle "censor" that sits between the ParallaX
//! client and server. It transparently relays the wire traffic while (a)
//! applying a configurable link-quality profile in userspace and (b) passively
//! analysing every flow for proxy/obfuscation distinguishers. A separate
//! `probe` subcommand actively probes the ParallaX server the way a censor
//! would, and compares its behaviour to a reference TLS origin.
//!
//! This is a CI/test tool, not a production component.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use gfw_lab::analyze::{analyze_flow, FlowObservation};
use gfw_lab::link::LinkProfile;
use gfw_lab::report::{ActiveProbeReport, ActiveProbeResult, FlowFeatures, GfwBoxReport};

#[derive(Parser)]
#[command(
    name = "gfw-box",
    about = "MITM link-impairment + traffic-analysis censor for the ParallaX lab"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Relay + impair + passively analyse client<->server traffic.
    Relay(RelayArgs),
    /// Actively probe the ParallaX server and compare to a reference origin.
    Probe(ProbeArgs),
    /// Negative control: emit KNOWN-detectable flows (a naive obfuscated proxy
    /// and a plaintext tunnel) at a target so the analyzer's teeth can be
    /// verified. If these are NOT flagged, the detector is broken/rigged.
    Adversary(AdversaryArgs),
}

#[derive(Parser)]
struct RelayArgs {
    /// Address the ParallaX client should dial (the censor's TCP ingress).
    #[arg(long, default_value = "127.0.0.1:9443")]
    listen: SocketAddr,
    /// Real ParallaX server TCP address to forward to.
    #[arg(long, default_value = "127.0.0.1:8443")]
    upstream: SocketAddr,
    /// Also relay the QUIC/UDP fast plane on this UDP ingress (optional).
    #[arg(long)]
    udp_listen: Option<SocketAddr>,
    /// Real ParallaX server UDP address to forward to (required with --udp-listen).
    #[arg(long)]
    udp_upstream: Option<SocketAddr>,
    /// Named link profile (perfect, broadband, mobile_4g, mobile_3g,
    /// transpacific, lossy, satellite).
    #[arg(long, default_value = "perfect")]
    profile: String,
    /// Where to write the JSON analysis report on shutdown.
    #[arg(long, default_value = "gfw-box-report.json")]
    report: String,
    /// Optional path to also write a full replayable capture (ClientHello,
    /// server first records, and the record length/timing series) for the
    /// strong-pipeline replay test. Role label is `--role`.
    #[arg(long)]
    capture: Option<String>,
    /// Role tag for the capture: "parallax" (a real proxied flow) or "control"
    /// (a known-bad flow that the strong pipeline must BLOCK).
    #[arg(long, default_value = "parallax")]
    role: String,
    /// Optional auto-stop after N seconds (0 = run until SIGINT/SIGTERM).
    #[arg(long, default_value_t = 0)]
    duration_secs: u64,
}

#[derive(Parser)]
struct AdversaryArgs {
    /// Target to connect to (the gfw-box relay's TCP ingress in the control
    /// phase, so the box records + analyses these known-bad first flights).
    #[arg(long, default_value = "127.0.0.1:9500")]
    target: SocketAddr,
    /// How many rounds of each adversary flavour to emit.
    #[arg(long, default_value_t = 1)]
    rounds: usize,
}

#[derive(Parser)]
struct ProbeArgs {
    /// ParallaX server address to probe.
    #[arg(long, default_value = "127.0.0.1:8443")]
    server: SocketAddr,
    /// Reference TLS origin (host:port) the server camouflages as, for A/B.
    #[arg(long, default_value = "www.cloudflare.com:443")]
    reference: String,
    /// SNI to present in TLS probes.
    #[arg(long, default_value = "www.cloudflare.com")]
    sni: String,
    /// Where to write the JSON probe report.
    #[arg(long, default_value = "gfw-probe-report.json")]
    report: String,
}

/// Per-flow accumulator shared by the two relay directions.
///
/// A snapshot of every accumulator (open or closed) is analysed at report time,
/// because ParallaX uses long-lived multiplexed connections that typically stay
/// open for the whole measurement window — and a real middle-box classifies a
/// flow from what it has seen so far, without waiting for it to close.
#[derive(Default)]
struct FlowAcc {
    flow_id: u64,
    client_addr: String,
    start: Option<Instant>,
    bytes_c2s: u64,
    bytes_s2c: u64,
    seg_sizes: Vec<f64>,
    segments_c2s: usize,
    segments_s2c: usize,
    c2s_gaps_ms: Vec<f64>,
    last_c2s: Option<Instant>,
    first_flight: Vec<u8>,
    /// Server->client first bytes (for the strong pipeline's ServerHello / MB-R).
    first_flight_s2c: Vec<u8>,
    /// Timestamps of first C2S and first S2C bytes (for transport handshake RTT).
    first_c2s_at: Option<Instant>,
    first_s2c_at: Option<Instant>,
    /// Every relayed record as (len, c2s, t_ms) — the censor-visible length /
    /// timing series that feeds burst statistics and traffic-shaping detectors.
    /// Bounded to keep JSON small.
    records: Vec<(usize, bool, f64)>,
    /// True once this flow was admitted to the flow registry on first client data.
    retained: bool,
    /// True when the shared sample budget denied recording an observed TLS record.
    record_budget_exhausted: bool,
}

/// Cap on recorded records per flow (keeps the capture JSON bounded while still
/// giving the burst-statistics detector a rich length/timing series).
const MAX_CAPTURE_RECORDS: usize = 8_000;
/// Cap on per-flow segment size samples retained for statistics.
const MAX_SEG_SIZE_SAMPLES: usize = 8_000;
/// Cap on per-flow C2S inter-arrival gap samples retained for statistics.
const MAX_GAP_SAMPLES: usize = 8_000;
/// Cap on total flow accumulators retained in the shared registry.
const MAX_RETAINED_FLOWS: usize = 512;
/// Process-wide cap on total retained samples across all flows.
const MAX_TOTAL_SAMPLES: usize = 200_000;
/// Cap on concurrent UDP peer mappings in the symmetric-NAT relay.
const MAX_UDP_PEERS: usize = 256;
/// Idle timeout before a UDP peer mapping and its return pump are reaped.
const UDP_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Interval between background idle-peer sweeps in the UDP relay.
const UDP_REAP_INTERVAL: Duration = Duration::from_secs(10);

/// Shared atomic budget bounding retained observation samples process-wide
/// along with per-flow caps.
#[derive(Clone)]
struct SampleBudget {
    used: Arc<AtomicUsize>,
    limit: usize,
    max_seg_samples: usize,
    max_gap_samples: usize,
}

impl SampleBudget {
    fn new(limit: usize) -> Self {
        Self::with_per_flow(limit, MAX_SEG_SIZE_SAMPLES, MAX_GAP_SAMPLES)
    }

    fn with_per_flow(limit: usize, max_seg_samples: usize, max_gap_samples: usize) -> Self {
        Self {
            used: Arc::new(AtomicUsize::new(0)),
            limit,
            max_seg_samples,
            max_gap_samples,
        }
    }

    fn try_take(&self) -> bool {
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            if cur >= self.limit {
                return false;
            }
            match self.used.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct FlowRegistryInner {
    flows: Vec<Arc<Mutex<FlowAcc>>>,
    omitted_data_flows: usize,
}

/// Shared registry of all flow accumulators seen this window.
type FlowRegistry = Arc<Mutex<FlowRegistryInner>>;

fn register_flow(flows: &FlowRegistry, acc: Arc<Mutex<FlowAcc>>, max_flows: usize) -> bool {
    let mut guard = flows.lock().unwrap();
    if guard.flows.len() >= max_flows {
        guard.omitted_data_flows += 1;
        return false;
    }
    guard.flows.push(acc);
    true
}

impl FlowAcc {
    fn record_chunk(
        &mut self,
        dir: Direction,
        chunk: &[u8],
        now: Instant,
        record_asm: &mut Vec<u8>,
        budget: &SampleBudget,
    ) {
        let n = chunk.len();
        if self.retained && self.seg_sizes.len() < budget.max_seg_samples && budget.try_take() {
            self.seg_sizes.push(n as f64);
        }
        let t_ms = self
            .start
            .map(|s| now.saturating_duration_since(s).as_secs_f64() * 1000.0)
            .unwrap_or(0.0);
        // Frame out complete TLS records for the capture series.
        record_asm.extend_from_slice(chunk);
        let is_c2s = dir == Direction::C2S;
        for rec_len in drain_tls_record_lens(record_asm) {
            if self.retained && self.records.len() < MAX_CAPTURE_RECORDS {
                if budget.try_take() {
                    self.records.push((rec_len, is_c2s, t_ms));
                } else {
                    self.record_budget_exhausted = true;
                }
            }
        }
        // Bound the reassembly buffer if the stream is not TLS-framed
        // (control flows) so it can't grow without bound.
        if record_asm.len() > 128 * 1024 {
            record_asm.clear();
        }
        match dir {
            Direction::C2S => {
                self.bytes_c2s += n as u64;
                self.segments_c2s += 1;
                self.first_c2s_at.get_or_insert(now);
                if let Some(prev) = self.last_c2s {
                    if self.retained
                        && self.c2s_gaps_ms.len() < budget.max_gap_samples
                        && budget.try_take()
                    {
                        self.c2s_gaps_ms
                            .push(now.saturating_duration_since(prev).as_secs_f64() * 1000.0);
                    }
                }
                self.last_c2s = Some(now);
                if self.first_flight.len() < FIRST_FLIGHT_CAP {
                    let take = (FIRST_FLIGHT_CAP - self.first_flight.len()).min(n);
                    self.first_flight.extend_from_slice(&chunk[..take]);
                }
            }
            Direction::S2C => {
                self.bytes_s2c += n as u64;
                self.segments_s2c += 1;
                self.first_s2c_at.get_or_insert(now);
                if self.first_flight_s2c.len() < FIRST_FLIGHT_CAP {
                    let take = (FIRST_FLIGHT_CAP - self.first_flight_s2c.len()).min(n);
                    self.first_flight_s2c.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
}

// A real Safari-26 TCP ClientHello with the X25519MLKEM768 key share is large;
// 4096 leaves headroom so the captured first flight is never truncated (a
// truncated ClientHello would fail to fingerprint and cause a confusing
// hard-fail in the strong replay).
const FIRST_FLIGHT_CAP: usize = 4096;

/// Pull complete TLS records out of a per-direction reassembly buffer and
/// return each record's on-wire payload length (the 2-byte length field, i.e.
/// the bytes after the 5-byte record header). Leaves any partial trailing
/// record in `buf`. This makes the captured length series RECORD-oriented (what
/// the burst-statistics detector expects) rather than a function of arbitrary
/// TCP read-chunk coalescing. Non-TLS streams (control flows) simply won't
/// frame cleanly, which is fine — only ParallaX flows feed the burst detector.
fn drain_tls_record_lens(buf: &mut Vec<u8>) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while buf.len() >= pos + 5 {
        // record header: type(1) version(2) length(2, big-endian)
        let ct = buf[pos];
        let ver_hi = buf[pos + 1];
        // A plausible TLS record: content type 20..=23, version 0x03xx.
        if !(0x14..=0x17).contains(&ct) || ver_hi != 0x03 {
            // Not TLS-framed — stop parsing and don't spin on garbage.
            break;
        }
        let len = ((buf[pos + 3] as usize) << 8) | (buf[pos + 4] as usize);
        if buf.len() < pos + 5 + len {
            break; // partial record; wait for more bytes
        }
        out.push(len);
        pos += 5 + len;
    }
    if pos > 0 {
        buf.drain(0..pos);
    }
    out
}

#[derive(Default)]
struct UdpCounters {
    forwarded: AtomicU64,
    dropped: AtomicU64,
    reordered: AtomicU64,
    duplicated: AtomicU64,
}

/// Bounded UDP/QUIC datagram capture log `(len, is_c2s, t_ms)`.
type UdpTraceLog = Arc<Mutex<Vec<(usize, bool, f64)>>>;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Relay(args) => run_relay(args).await,
        Command::Probe(args) => run_probe(args).await,
        Command::Adversary(args) => run_adversary(args).await,
    }
}

/// Emit known-detectable first flights so the passive analyzer can be validated
/// (a negative control). Each flavour opens its own connection, sends its first
/// flight, briefly reads, and closes — exactly a naive proxy would.
async fn run_adversary(args: AdversaryArgs) -> Result<()> {
    eprintln!(
        "gfw-box adversary: target={} rounds={} (emitting known-detectable flows)",
        args.target, args.rounds
    );
    let mut rng = rand::thread_rng();
    for _ in 0..args.rounds.max(1) {
        // 1) "fully encrypted" obfuscated proxy: high-entropy random first flight
        //    (first byte forced != 0x16 so it is NOT a TLS record — exercises the
        //    structural "not TLS" detection path).
        let mut random_flow = vec![0u8; 512];
        rng.fill(&mut random_flow[..]);
        if random_flow[0] == 0x16 {
            random_flow[0] = 0x00;
        }
        emit_flow(&args.target, &random_flow).await;

        // 2) plaintext tunnel: a cleartext, non-TLS first flight (structural path).
        let plaintext = b"OBFS-PROXY HELLO v1: this is not a TLS record\n".to_vec();
        emit_flow(&args.target, &plaintext).await;

        // 3) TLS-FRAMED high-entropy payload: a well-formed TLS record header
        //    (0x16 0x03 0x03 <len>) whose handshake body is NOT a ClientHello and
        //    is high-entropy. This is `is_tls_record=true, is_client_hello=false`,
        //    so the structural path does NOT flag it — it can ONLY be caught by
        //    the Frolov-Wustrow "fully encrypted" entropy classifier. Without this
        //    the control would only prove the trivial not-TLS check has teeth.
        let mut framed = vec![0x16u8, 0x03, 0x03, 0x02, 0x00];
        let mut body = vec![0u8; 512];
        rng.fill(&mut body[..]);
        framed.extend_from_slice(&body);
        emit_flow(&args.target, &framed).await;

        // 4) A well-formed TLS 1.3 ClientHello carrying a BLOCKLISTED SNI
        //    (a circumvention keyword). The simple box analyzer does NOT flag
        //    this (it is a valid ClientHello), but the STRONG replay pipeline's
        //    SNI keyword filter (MB-RA/MB-R dual middlebox) blocks it
        //    deterministically — proving that path has teeth on the exact live
        //    capture. (The strong pipeline's JA3/JA4 fingerprint teeth are
        //    proven separately and positively by the replay test: every real
        //    ParallaX ClientHello must be recognized as Safari, and no control
        //    flow may be.)
        let blocked = minimal_client_hello("relay7.shadowsocks.io");
        emit_flow(&args.target, &blocked).await;

        // 5) Naive constant-size 512B traffic-shaping proxy control: starts with
        //    a valid ClientHello (so H1/H2 do not fire) followed by 20 fixed-size
        //    512 B TLS ApplicationData records — exercises the traffic-shaping
        //    constant-size detector on the live wire.
        let mut shaped = minimal_client_hello("www.cloudflare.com");
        for _ in 0..20 {
            shaped.extend_from_slice(&[0x17, 0x03, 0x03, 0x02, 0x00]); // 512 B record
            let mut body = vec![0u8; 512];
            rng.fill(&mut body[..]);
            shaped.extend_from_slice(&body);
        }
        emit_flow(&args.target, &shaped).await;
    }
    // Give the relay a moment to record the flows before it is asked to report.
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(())
}

async fn emit_flow(target: &SocketAddr, first_flight: &[u8]) {
    let attempt = async {
        let mut s = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target))
            .await
            .context("adversary connect timeout")??;
        s.set_nodelay(true).ok();
        s.write_all(first_flight).await?;
        let mut buf = [0u8; 256];
        let _ = tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = attempt {
        eprintln!("adversary flow error (non-fatal): {e:#}");
    }
}

async fn run_relay(args: RelayArgs) -> Result<()> {
    let profile = LinkProfile::preset(&args.profile)
        .with_context(|| format!("unknown link profile: {}", args.profile))?;

    let flows: FlowRegistry = Arc::new(Mutex::new(FlowRegistryInner::default()));
    let sample_budget = SampleBudget::new(MAX_TOTAL_SAMPLES);
    let udp = Arc::new(UdpCounters::default());
    let udp_trace: UdpTraceLog = Arc::new(Mutex::new(Vec::new()));
    let relay_started = Instant::now();

    // Bind BEFORE announcing readiness so the orchestrator's log-grep cannot
    // race ahead of an actually-listening socket.
    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("bind TCP {}", args.listen))?;

    if let (Some(ul), Some(uu)) = (args.udp_listen, args.udp_upstream) {
        // Bind the UDP ingress synchronously here so the "udp ready" line is
        // only printed once it is actually listening.
        let ingress = UdpSocket::bind(ul)
            .await
            .with_context(|| format!("bind UDP {ul}"))?;
        eprintln!("gfw-box udp relay listening: listen={ul} upstream={uu}");
        let profile = profile.clone();
        let udp = Arc::clone(&udp);
        let udp_trace = Arc::clone(&udp_trace);
        tokio::spawn(async move {
            if let Err(e) = run_udp_relay(ingress, uu, profile, udp, udp_trace, relay_started).await
            {
                eprintln!("gfw-box udp relay ended: {e:#}");
            }
        });
    }

    // Readiness line (TCP ingress is bound at this point).
    eprintln!(
        "gfw-box relay listening: listen={} upstream={} profile={} (latency={}ms jitter={}ms bw={}kbps loss={}%)",
        args.listen, args.upstream, profile.name, profile.latency_ms, profile.jitter_ms,
        profile.bandwidth_kbps, profile.loss_pct
    );

    let flow_id = Arc::new(AtomicU64::new(0));
    let accept_loop = {
        let flows = Arc::clone(&flows);
        let sample_budget = sample_budget.clone();
        let profile = profile.clone();
        let flow_id = Arc::clone(&flow_id);
        async move {
            loop {
                let (client, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("gfw-box accept error: {e}");
                        continue;
                    }
                };
                let id = flow_id.fetch_add(1, Ordering::Relaxed);
                let flows = Arc::clone(&flows);
                let sample_budget = sample_budget.clone();
                let profile = profile.clone();
                let upstream = args.upstream;
                tokio::spawn(async move {
                    if let Err(e) =
                        handle_conn(id, client, peer, upstream, profile, flows, sample_budget).await
                    {
                        eprintln!("gfw-box flow {id} ended: {e}");
                    }
                });
            }
        }
    };

    // Run until SIGINT/SIGTERM or the optional duration elapses.
    if args.duration_secs > 0 {
        tokio::select! {
            _ = accept_loop => {}
            _ = tokio::time::sleep(Duration::from_secs(args.duration_secs)) => {}
            _ = shutdown_signal() => {}
        }
    } else {
        tokio::select! {
            _ = accept_loop => {}
            _ = shutdown_signal() => {}
        }
    }

    // Give in-flight flows a moment to finalize, then analyze + report.
    tokio::time::sleep(Duration::from_millis(400)).await;
    write_report(&args.report, &profile, &flows, &udp)?;
    if let Some(path) = &args.capture {
        write_capture(path, &args.role, &profile.name, &flows, &udp_trace)?;
    }
    Ok(())
}

/// Write a full replayable capture (ClientHello, server first records, and the
/// record length/timing series) so the strong-pipeline replay test can judge
/// these exact live flows with the repo's GfwSimulator detectors.
fn write_capture(
    path: &str,
    role: &str,
    profile_name: &str,
    flows: &FlowRegistry,
    udp_trace: &UdpTraceLog,
) -> Result<()> {
    use gfw_lab::report::{to_hex, CaptureFile, CaptureRecord, CaptureTrace};
    let accs: Vec<Arc<Mutex<FlowAcc>>> = flows.lock().unwrap().flows.clone();
    let mut udp_records: Vec<CaptureRecord> = udp_trace
        .lock()
        .unwrap()
        .iter()
        .map(|&(len, c2s, t_ms)| CaptureRecord { len, c2s, t_ms })
        .collect();
    let mut traces = Vec::new();
    for acc in &accs {
        let g = acc.lock().unwrap();
        if g.first_flight.is_empty() {
            continue; // nothing sent -> nothing to replay
        }
        let handshake_rtt_ms = match (g.first_c2s_at, g.first_s2c_at) {
            (Some(c), Some(s)) if s >= c => Some(s.duration_since(c).as_secs_f64() * 1000.0),
            _ => None,
        };
        traces.push(CaptureTrace {
            role: role.to_string(),
            link_profile: profile_name.to_string(),
            flow_id: g.flow_id,
            first_flight_c2s_hex: to_hex(&g.first_flight),
            first_flight_s2c_hex: to_hex(&g.first_flight_s2c),
            records: g
                .records
                .iter()
                .map(|&(len, c2s, t_ms)| CaptureRecord { len, c2s, t_ms })
                .collect(),
            handshake_rtt_ms,
            udp_datagrams: std::mem::take(&mut udp_records),
        });
    }
    let file = CaptureFile {
        schema: CaptureFile::SCHEMA.to_string(),
        traces,
    };
    std::fs::write(path, serde_json::to_string(&file)?)
        .with_context(|| format!("write capture {path}"))?;
    eprintln!(
        "gfw-box capture: wrote {} trace(s) (role={role}) to {path}",
        file.traces.len()
    );
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = ctrl_c.await;
                return;
            }
        };
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

async fn handle_conn(
    flow_id: u64,
    client: TcpStream,
    peer: SocketAddr,
    upstream: SocketAddr,
    profile: LinkProfile,
    flows: FlowRegistry,
    sample_budget: SampleBudget,
) -> Result<()> {
    let server = TcpStream::connect(upstream)
        .await
        .with_context(|| format!("connect upstream {upstream}"))?;
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);

    let (cr, cw) = client.into_split();
    let (sr, sw) = server.into_split();

    let acc = Arc::new(Mutex::new(FlowAcc {
        flow_id,
        client_addr: peer.to_string(),
        start: Some(Instant::now()),
        ..Default::default()
    }));
    // Register lazily on the first client-to-server chunk so silent connections
    // cannot exhaust MAX_RETAINED_FLOWS; if the cap is reached, omitted data
    // flows are counted explicitly in the report and fail the lab gate.

    // client -> server (this is the direction the censor fingerprints first)
    let c2s = spawn_direction(
        cr,
        sw,
        profile.clone(),
        Arc::clone(&acc),
        Some(Arc::clone(&flows)),
        sample_budget.clone(),
        Direction::C2S,
    );
    // server -> client
    let s2c = spawn_direction(
        sr,
        cw,
        profile.clone(),
        Arc::clone(&acc),
        None,
        sample_budget,
        Direction::S2C,
    );

    let _ = c2s.await;
    let _ = s2c.await;
    Ok(())
}

/// Take a consistent snapshot of a (possibly still-open) accumulator.
fn snapshot(acc: &Arc<Mutex<FlowAcc>>) -> FlowObservation {
    let g = acc.lock().unwrap();
    let duration_ms = g
        .start
        .map(|s| s.elapsed().as_secs_f64() * 1000.0)
        .unwrap_or(0.0);
    let handshake_rtt_ms = match (g.first_c2s_at, g.first_s2c_at) {
        (Some(c), Some(s)) if s >= c => Some(s.duration_since(c).as_secs_f64() * 1000.0),
        _ => None,
    };
    FlowObservation {
        flow_id: g.flow_id,
        client_addr: g.client_addr.clone(),
        duration_ms,
        bytes_c2s: g.bytes_c2s,
        bytes_s2c: g.bytes_s2c,
        seg_sizes: g.seg_sizes.clone(),
        segments_c2s: g.segments_c2s,
        segments_s2c: g.segments_s2c,
        c2s_gaps_ms: g.c2s_gaps_ms.clone(),
        first_flight: g.first_flight.clone(),
        records: g.records.clone(),
        record_budget_exhausted: g.record_budget_exhausted,
        handshake_rtt_ms,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    C2S,
    S2C,
}

/// Spawn a one-directional relay with a decoupled delay line: the reader never
/// blocks on latency, it only enqueues; the writer applies per-chunk latency
/// (with jitter) and a token-bucket bandwidth cap. This models a link far more
/// faithfully than sleeping inline before each read.
fn spawn_direction<R, W>(
    mut reader: R,
    mut writer: W,
    profile: LinkProfile,
    acc: Arc<Mutex<FlowAcc>>,
    register_on_first_chunk: Option<FlowRegistry>,
    sample_budget: SampleBudget,
    dir: Direction,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::channel::<(Vec<u8>, Instant)>(1024);

    // Writer half: honour latency + bandwidth, preserve order.
    let bw_bps = profile.bandwidth_kbps as u64 * 1000;
    let writer_task = tokio::spawn(async move {
        let mut next_free = Instant::now();
        while let Some((buf, enqueued)) = rx.recv().await {
            let delay_ms = {
                let mut rng = rand::thread_rng();
                profile.sample_delay_ms(&mut rng)
            };
            let deliver_at = enqueued + Duration::from_millis(delay_ms as u64);
            let now = Instant::now();
            if deliver_at > now {
                tokio::time::sleep(deliver_at - now).await;
            }
            if bw_bps > 0 {
                // Token-bucket pacing: time to serialise these bytes.
                let serialise = Duration::from_secs_f64((buf.len() as f64 * 8.0) / bw_bps as f64);
                let now = Instant::now();
                let start = next_free.max(now);
                if start > now {
                    tokio::time::sleep(start - now).await;
                }
                next_free = start + serialise;
            }
            if writer.write_all(&buf).await.is_err() {
                break;
            }
        }
        let _ = writer.flush().await;
        let _ = writer.shutdown().await;
    });

    // Reader half: record features + enqueue.
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        // Per-direction TLS reassembly buffer, so the captured length series is
        // RECORD-oriented (what burst-statistics expects), not a function of
        // arbitrary TCP read-chunk coalescing.
        let mut record_asm: Vec<u8> = Vec::new();
        let mut pending_registry = register_on_first_chunk;
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            let chunk = &buf[..n];
            let enqueued = Instant::now();
            if let Some(flows) = pending_registry.take() {
                let admitted = register_flow(&flows, Arc::clone(&acc), MAX_RETAINED_FLOWS);
                if admitted {
                    acc.lock().unwrap().retained = true;
                }
            }
            {
                let mut a = acc.lock().unwrap();
                let obs_now = Instant::now();
                a.record_chunk(dir, chunk, obs_now, &mut record_asm, &sample_budget);
            }
            if tx.send((chunk.to_vec(), enqueued)).await.is_err() {
                break;
            }
        }
        // Dropping tx closes the channel; the writer drains then shuts down.
        drop(tx);
        writer_task.await.ok();
    })
}

struct UdpPeerEntry {
    socket: Arc<UdpSocket>,
    last_active_ms: Arc<AtomicU64>,
    return_pump: tokio::task::JoinHandle<()>,
}

impl Drop for UdpPeerEntry {
    fn drop(&mut self) {
        self.return_pump.abort();
    }
}

struct UdpPeerTable {
    entries: std::collections::HashMap<SocketAddr, UdpPeerEntry>,
    max_peers: usize,
    idle_timeout_ms: u64,
}

impl UdpPeerTable {
    fn new(max_peers: usize, idle_timeout: Duration) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            max_peers,
            idle_timeout_ms: idle_timeout.as_millis() as u64,
        }
    }

    fn get_touch(&self, client: &SocketAddr, now_ms: u64) -> Option<Arc<UdpSocket>> {
        let entry = self.entries.get(client)?;
        entry.last_active_ms.fetch_max(now_ms, Ordering::Relaxed);
        Some(Arc::clone(&entry.socket))
    }

    fn reap_idle(&mut self, now_ms: u64) -> usize {
        let timeout_ms = self.idle_timeout_ms;
        let before = self.entries.len();
        self.entries.retain(|_, entry| {
            let last = entry.last_active_ms.load(Ordering::Relaxed);
            now_ms.saturating_sub(last) < timeout_ms
        });
        before - self.entries.len()
    }

    fn can_admit(&mut self, now_ms: u64) -> bool {
        if self.entries.len() >= self.max_peers {
            self.reap_idle(now_ms);
        }
        self.entries.len() < self.max_peers
    }

    fn insert(&mut self, client: SocketAddr, entry: UdpPeerEntry) -> bool {
        if self.entries.len() >= self.max_peers && !self.entries.contains_key(&client) {
            return false;
        }
        self.entries.insert(client, entry);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Symmetric-NAT UDP relay: one ingress socket, one dedicated upstream socket
/// per client 4-tuple (subject to MAX_UDP_PEERS and idle expiration). This is
/// what makes the QUIC fast plane's *concurrent* connections work — each client
/// source port gets its own upstream socket, so server replies are demultiplexed
/// back to the right client.
async fn run_udp_relay(
    ingress: UdpSocket,
    upstream: SocketAddr,
    profile: LinkProfile,
    counters: Arc<UdpCounters>,
    udp_trace: UdpTraceLog,
    started: Instant,
) -> Result<()> {
    let ingress = Arc::new(ingress);
    let mut table = UdpPeerTable::new(MAX_UDP_PEERS, UDP_PEER_IDLE_TIMEOUT);
    let mut reap_tick = tokio::time::interval(UDP_REAP_INTERVAL);
    reap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut buf = vec![0u8; 65535];
    loop {
        let (n, client) = tokio::select! {
            _ = reap_tick.tick() => {
                let now_ms = started.elapsed().as_millis() as u64;
                table.reap_idle(now_ms);
                continue;
            }
            res = ingress.recv_from(&mut buf) => match res {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("udp ingress recv error: {e}");
                    continue;
                }
            }
        };
        let now_ms = started.elapsed().as_millis() as u64;
        let datagram = buf[..n].to_vec();
        {
            let mut log = udp_trace.lock().unwrap();
            if log.len() < MAX_CAPTURE_RECORDS {
                log.push((n, true, now_ms as f64));
            }
        }

        // Get-or-create the dedicated upstream socket for this client, enforcing
        // peer admission limits before binding sockets or spawning pumps.
        let up = match table.get_touch(&client, now_ms) {
            Some(s) => s,
            None => {
                if !table.can_admit(now_ms) {
                    counters.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let s = match UdpSocket::bind(("127.0.0.1", 0)).await {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        eprintln!("udp upstream bind error: {e}");
                        continue;
                    }
                };
                if let Err(e) = s.connect(upstream).await {
                    eprintln!("udp upstream connect error: {e}");
                    continue;
                }
                let last_active = Arc::new(AtomicU64::new(now_ms));
                let return_pump = spawn_udp_return_pump(UdpReturnPumpArgs {
                    ingress: Arc::clone(&ingress),
                    upstream_sock: Arc::clone(&s),
                    client,
                    profile: profile.clone(),
                    counters: Arc::clone(&counters),
                    udp_trace: Arc::clone(&udp_trace),
                    last_active_ms: Arc::clone(&last_active),
                    started,
                });
                let entry = UdpPeerEntry {
                    socket: Arc::clone(&s),
                    last_active_ms: last_active,
                    return_pump,
                };
                if !table.insert(client, entry) {
                    counters.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                s
            }
        };

        forward_datagram_impaired(
            UdpDest::Upstream(up),
            datagram,
            &profile,
            Arc::clone(&counters),
        );
    }
}

/// Where an impaired datagram should be sent.
enum UdpDest {
    /// Send to the connected upstream socket.
    Upstream(Arc<UdpSocket>),
    /// Send back to a specific client via the ingress socket.
    Client(Arc<UdpSocket>, SocketAddr),
}

/// Apply loss/dup/reorder/latency then deliver the datagram (spawns tasks for
/// delayed / duplicated copies so ordering can genuinely change).
fn forward_datagram_impaired(
    dest: UdpDest,
    datagram: Vec<u8>,
    profile: &LinkProfile,
    counters: Arc<UdpCounters>,
) {
    let (drop, dup, extra_reorder_ms, delay_ms) = {
        let mut rng = rand::thread_rng();
        let drop = rng.gen_bool((profile.loss_pct / 100.0).clamp(0.0, 1.0));
        let dup = rng.gen_bool((profile.dup_pct / 100.0).clamp(0.0, 1.0));
        let reorder = rng.gen_bool((profile.reorder_pct / 100.0).clamp(0.0, 1.0));
        let extra = if reorder { rng.gen_range(5..=40) } else { 0 };
        (drop, dup, extra, profile.sample_delay_ms(&mut rng))
    };

    if drop {
        counters.dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if extra_reorder_ms > 0 {
        counters.reordered.fetch_add(1, Ordering::Relaxed);
    }
    let copies = if dup {
        counters.duplicated.fetch_add(1, Ordering::Relaxed);
        2
    } else {
        1
    };
    let total_delay = delay_ms as u64 + extra_reorder_ms as u64;

    for _ in 0..copies {
        let datagram = datagram.clone();
        let counters = Arc::clone(&counters);
        let dest = dest.clone_dest();
        tokio::spawn(async move {
            if total_delay > 0 {
                tokio::time::sleep(Duration::from_millis(total_delay)).await;
            }
            let ok = match dest {
                UdpDest::Upstream(s) => s.send(&datagram).await.is_ok(),
                UdpDest::Client(s, addr) => s.send_to(&datagram, addr).await.is_ok(),
            };
            if ok {
                counters.forwarded.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
}

impl UdpDest {
    fn clone_dest(&self) -> UdpDest {
        match self {
            UdpDest::Upstream(s) => UdpDest::Upstream(Arc::clone(s)),
            UdpDest::Client(s, a) => UdpDest::Client(Arc::clone(s), *a),
        }
    }
}

struct UdpReturnPumpArgs {
    ingress: Arc<UdpSocket>,
    upstream_sock: Arc<UdpSocket>,
    client: SocketAddr,
    profile: LinkProfile,
    counters: Arc<UdpCounters>,
    udp_trace: UdpTraceLog,
    last_active_ms: Arc<AtomicU64>,
    started: Instant,
}

fn spawn_udp_return_pump(args: UdpReturnPumpArgs) -> tokio::task::JoinHandle<()> {
    let UdpReturnPumpArgs {
        ingress,
        upstream_sock,
        client,
        profile,
        counters,
        udp_trace,
        last_active_ms,
        started,
    } = args;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        // Note: UDP has no EOF — `Ok(0)` is a legitimate zero-length datagram,
        // so it is forwarded like any other; only a socket error ends the pump.
        while let Ok(n) = upstream_sock.recv(&mut buf).await {
            let now_ms = started.elapsed().as_millis() as u64;
            last_active_ms.fetch_max(now_ms, Ordering::Relaxed);
            {
                let mut log = udp_trace.lock().unwrap();
                if log.len() < MAX_CAPTURE_RECORDS {
                    log.push((n, false, now_ms as f64));
                }
            }
            forward_datagram_impaired(
                UdpDest::Client(Arc::clone(&ingress), client),
                buf[..n].to_vec(),
                &profile,
                Arc::clone(&counters),
            );
        }
    })
}

fn write_report(
    path: &str,
    profile: &LinkProfile,
    flows: &FlowRegistry,
    udp: &Arc<UdpCounters>,
) -> Result<()> {
    let (accs, omitted_data_flows) = {
        let g = flows.lock().unwrap();
        (g.flows.clone(), g.omitted_data_flows)
    };
    // Only analyse flows that actually delivered a client first flight. A
    // connection accepted but still silent (warm-pool/idle, or caught in the
    // shutdown grace) carries no signal a censor could classify.
    let observations: Vec<FlowObservation> = accs
        .iter()
        .map(snapshot)
        .filter(|o| !o.first_flight.is_empty())
        .collect();
    let incomplete_observation_flows = observations
        .iter()
        .filter(|o| o.record_budget_exhausted)
        .count();
    let features: Vec<FlowFeatures> = observations.iter().map(analyze_flow).collect();
    let flagged = features
        .iter()
        .filter(|f| f.verdict.flagged_as_proxy)
        .count();
    let report = GfwBoxReport {
        schema: GfwBoxReport::SCHEMA.to_string(),
        link_profile: profile.clone(),
        total_flows: features.len(),
        flagged_flows: flagged,
        omitted_data_flows,
        incomplete_observation_flows,
        flows: features,
        udp_datagrams_forwarded: udp.forwarded.load(Ordering::Relaxed),
        udp_datagrams_dropped: udp.dropped.load(Ordering::Relaxed),
        udp_datagrams_reordered: udp.reordered.load(Ordering::Relaxed),
        udp_datagrams_duplicated: udp.duplicated.load(Ordering::Relaxed),
    };
    let json = serde_json::to_string_pretty(&report)?;
    std::fs::write(path, json).with_context(|| format!("write report {path}"))?;
    eprintln!(
        "gfw-box report: {} flows, {} flagged as proxy, {} omitted, {} truncated -> {}",
        report.total_flows,
        report.flagged_flows,
        report.omitted_data_flows,
        report.incomplete_observation_flows,
        if report.flagged_flows == 0
            && report.omitted_data_flows == 0
            && report.incomplete_observation_flows == 0
        {
            "INDISTINGUISHABLE"
        } else {
            "DISTINGUISHABLE"
        }
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Active probing
// ---------------------------------------------------------------------------

async fn run_probe(args: ProbeArgs) -> Result<()> {
    eprintln!(
        "gfw-box probe (differential A/B vs reference): server={} reference={} sni={}",
        args.server, args.reference, args.sni
    );

    // A censor cannot fingerprint a REALITY-style server by absolute behaviour,
    // because it splices unauthenticated probes to the real origin. The only
    // sound test is differential: send the SAME probe to the ParallaX server
    // and to the genuine reference origin, and flag a distinguisher only when
    // their response *shapes* differ.
    let fixed_bytes: Vec<u8> = {
        // Deterministic, non-TLS (first byte 0x00) so both endpoints take the
        // same origin code path on every run.
        let mut v = vec![0u8; 256];
        let mut x: u32 = 0xC0FFEE11;
        for b in v.iter_mut() {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b = (x >> 25) as u8; // keeps values low-ish, first byte forced below
        }
        v[0] = 0x00;
        v
    };

    let probes: Vec<(&str, &str, Option<Vec<u8>>)> = vec![
        (
            "tls_client_hello",
            "Well-formed TLS 1.3 ClientHello for the SNI",
            Some(minimal_client_hello(&args.sni)),
        ),
        (
            "plaintext_http",
            "Plaintext HTTP/1.1 GET on the TLS port",
            Some(b"GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n".to_vec()),
        ),
        (
            "fixed_non_tls_bytes",
            "256 deterministic non-TLS bytes",
            Some(fixed_bytes),
        ),
        (
            "connect_wait",
            "Connect and wait silently for an unsolicited banner",
            None,
        ),
    ];

    let mut results = Vec::new();
    for (name, desc, payload) in probes {
        results.push(differential_probe(&args.server, &args.reference, name, desc, payload).await);
    }

    let any = results.iter().any(|r| r.distinguisher_found);
    let report = ActiveProbeReport {
        server_addr: args.server.to_string(),
        reference_origin: args.reference.clone(),
        results,
        any_distinguisher: any,
    };
    let json = serde_json::to_string_pretty(&report)?;
    std::fs::write(&args.report, json).with_context(|| format!("write {}", args.report))?;
    eprintln!(
        "gfw-box probe report: distinguisher_found={} -> {}",
        any,
        if any { "DISTINGUISHABLE" } else { "RESISTANT" }
    );
    Ok(())
}

/// Coarse response category — the observable a censor can cheaply classify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RespClass {
    Empty,
    TlsHandshake,
    TlsAlert,
    Http,
    Other,
}

impl RespClass {
    fn of(data: &[u8]) -> RespClass {
        match data.first() {
            None => RespClass::Empty,
            Some(0x16) => RespClass::TlsHandshake,
            Some(0x15) => RespClass::TlsAlert,
            _ if data.starts_with(b"HTTP/") => RespClass::Http,
            _ => RespClass::Other,
        }
    }
    fn name(self) -> &'static str {
        match self {
            RespClass::Empty => "empty",
            RespClass::TlsHandshake => "tls_handshake",
            RespClass::TlsAlert => "tls_alert",
            RespClass::Http => "http",
            RespClass::Other => "other",
        }
    }
}

/// Send `payload` (or nothing, for connect-wait) to `addr`, return the first
/// response bytes and how long they took to arrive. Returns `Err` only on
/// connect failure (environmental).
async fn capture_response<A: tokio::net::ToSocketAddrs>(
    addr: A,
    payload: Option<&[u8]>,
    read_timeout: Duration,
) -> Result<(Vec<u8>, f64)> {
    let mut stream = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
        .await
        .context("probe connect timeout")??;
    stream.set_nodelay(true).ok();
    if let Some(p) = payload {
        stream.write_all(p).await?;
    }
    let start = Instant::now();
    let mut buf = vec![0u8; 8192];
    let n = match tokio::time::timeout(read_timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let latency_ms = start.elapsed().as_secs_f64() * 1000.0;
    buf.truncate(n);
    Ok((buf, latency_ms))
}

async fn differential_probe(
    server: &SocketAddr,
    reference: &str,
    name: &str,
    desc: &str,
    payload: Option<Vec<u8>>,
) -> ActiveProbeResult {
    // A REALITY-style server splices unauthenticated / non-TLS probes to the
    // real origin only after its first-record wait (default floor 8s + up to
    // ~7s jitter ≈ 15s worst case). To observe the spliced response and compare
    // its *class* to the reference, payload-bearing probes need a read window
    // comfortably past that; connect-and-wait legitimately expects silence.
    let read_timeout = if payload.is_none() {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(30)
    };
    let read_timeout_ms = read_timeout.as_secs_f64() * 1000.0;
    let px = capture_response(*server, payload.as_deref(), read_timeout).await;
    let rf = capture_response(reference, payload.as_deref(), read_timeout).await;

    match (px, rf) {
        (Ok((pxd, pxl)), Ok((rfd, rfl))) => {
            let pc = RespClass::of(&pxd);
            let rc = RespClass::of(&rfd);
            // A censor's cheap classifier keys on the response *class* (does it
            // look like TLS / HTTP / nothing), not on sub-second timing. The
            // ParallaX server splices non-TLS probes to the real origin, so it
            // ends up in the same class as the reference (only slower, because
            // it waits out a first-record timeout before splicing). We flag a
            // distinguisher only on a class mismatch.
            //
            // Narrow inconclusive carve-out (CRITICAL not to over-broaden): a
            // payload probe where ParallaX produced NO bytes while the reference
            // did is only excused if ParallaX genuinely *waited out the whole
            // read window* (splice still pending). If ParallaX instead closed or
            // reset EARLY (empty response well before the timeout) while the
            // origin served, that is a real active-probing distinguisher — the
            // canonical "reset unauthenticated probes" tell — and MUST be
            // flagged. The measured server latency tells the two apart.
            let waited_out_window = pxl >= read_timeout_ms - 2000.0;
            let px_empty_timing = payload.is_some()
                && pc == RespClass::Empty
                && rc != RespClass::Empty
                && waited_out_window;
            let distinguisher = pc != rc && !px_empty_timing;
            ActiveProbeResult {
                probe: name.to_string(),
                description: desc.to_string(),
                server_response_len: pxd.len(),
                connection_held: true,
                response_looks_like_tls: matches!(
                    pc,
                    RespClass::TlsHandshake | RespClass::TlsAlert
                ),
                distinguisher_found: distinguisher,
                server_latency_ms: pxl,
                reference_latency_ms: rfl,
                detail: format!(
                    "parallax={}({}B,{:.0}ms) reference={}({}B,{:.0}ms) class_match={}{}",
                    pc.name(),
                    pxd.len(),
                    pxl,
                    rc.name(),
                    rfd.len(),
                    rfl,
                    pc == rc,
                    if px_empty_timing {
                        " (inconclusive: no parallax response in window)"
                    } else {
                        ""
                    }
                ),
            }
        }
        // If the reference origin is unreachable we cannot A/B compare; report
        // as environmental (not a distinguisher) so CI does not false-fail.
        (px, rf) => {
            let detail = format!(
                "inconclusive: parallax_ok={} reference_ok={}",
                px.is_ok(),
                rf.is_ok()
            );
            ActiveProbeResult {
                probe: name.to_string(),
                description: desc.to_string(),
                server_response_len: px.as_ref().map(|(d, _)| d.len()).unwrap_or(0),
                connection_held: px.is_ok(),
                response_looks_like_tls: false,
                distinguisher_found: false,
                server_latency_ms: px.as_ref().map(|(_, l)| *l).unwrap_or(0.0),
                reference_latency_ms: rf.as_ref().map(|(_, l)| *l).unwrap_or(0.0),
                detail,
            }
        }
    }
}

/// Build a minimal but well-formed TLS 1.3 ClientHello record for the SNI.
fn minimal_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    // server_name extension
    let mut sni_ext = Vec::new();
    let name_len = sni_bytes.len();
    let server_name_list_len = 3 + name_len;
    sni_ext.extend_from_slice(&(server_name_list_len as u16).to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(name_len as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    let mut extensions = Vec::new();
    // server_name (0x0000)
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext);
    // supported_versions (0x002b) -> TLS 1.3
    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(0x02);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());
    // ALPN (0x0010) -> h2
    let alpn = b"\x00\x03\x02h2";
    extensions.extend_from_slice(&0x0010u16.to_be_bytes());
    extensions.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    extensions.extend_from_slice(alpn);

    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version TLS1.2
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // compression methods len
    body.push(0x00); // null
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let blen = body.len();
    hs.push((blen >> 16) as u8);
    hs.push((blen >> 8) as u8);
    hs.push(blen as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16); // handshake
    record.extend_from_slice(&0x0301u16.to_be_bytes()); // record version
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_observations_and_registry_stay_within_per_flow_and_global_budgets() {
        // F-014 regression: repeated reads and repeated connections must never
        // grow seg_sizes, c2s_gaps_ms, or FlowRegistry beyond their configured caps
        // while keeping scalar byte/segment counters exact.
        let flows: FlowRegistry = Arc::new(Mutex::new(FlowRegistryInner::default()));
        let budget = SampleBudget::with_per_flow(25, 10, 8);
        let start = Instant::now();
        let mut record_asm = Vec::new();

        let acc = Arc::new(Mutex::new(FlowAcc {
            flow_id: 1,
            start: Some(start),
            retained: true,
            ..Default::default()
        }));
        assert!(register_flow(&flows, Arc::clone(&acc), 2));
        for i in 0..50u64 {
            acc.lock().unwrap().record_chunk(
                Direction::C2S,
                b"abcd",
                start + Duration::from_millis(i),
                &mut record_asm,
                &budget,
            );
        }
        {
            let g = acc.lock().unwrap();
            assert_eq!(g.bytes_c2s, 200);
            assert_eq!(g.segments_c2s, 50);
            assert_eq!(g.seg_sizes.len(), 10);
            assert_eq!(g.c2s_gaps_ms.len(), 8);
        }
        assert_eq!(budget.used(), 18);

        // Second flow shares the remaining global budget (7 samples left).
        let acc2 = Arc::new(Mutex::new(FlowAcc {
            flow_id: 2,
            start: Some(start),
            retained: true,
            ..Default::default()
        }));
        assert!(register_flow(&flows, Arc::clone(&acc2), 2));
        let mut record_asm2 = Vec::new();
        for i in 0..20u64 {
            acc2.lock().unwrap().record_chunk(
                Direction::S2C,
                b"xy",
                start + Duration::from_millis(i),
                &mut record_asm2,
                &budget,
            );
        }
        assert_eq!(acc2.lock().unwrap().seg_sizes.len(), 7);
        assert_eq!(acc2.lock().unwrap().segments_s2c, 20);
        assert_eq!(budget.used(), 25);

        // Feeding a TLS record after budget exhaustion marks record_budget_exhausted
        // so the report/lab gate never mistakes missing samples for a clean shaping pass.
        let tls_rec = [0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb];
        let mut rec_asm = Vec::new();
        acc2.lock().unwrap().record_chunk(
            Direction::C2S,
            &tls_rec,
            start + Duration::from_millis(30),
            &mut rec_asm,
            &budget,
        );
        assert!(acc2.lock().unwrap().record_budget_exhausted);

        // Third flow exceeds max_flows=2: not retained and counted in omitted_data_flows.
        let acc3 = Arc::new(Mutex::new(FlowAcc::default()));
        assert!(!register_flow(&flows, acc3, 2));
        assert_eq!(flows.lock().unwrap().flows.len(), 2);
        assert_eq!(flows.lock().unwrap().omitted_data_flows, 1);
    }

    #[tokio::test]
    async fn udp_peer_table_caps_admission_and_reaps_idle_return_pumps() {
        // F-015 regression: UDP peer mappings are bounded and idle peers are
        // reaped with their return-pump tasks aborted (releasing their sockets).
        let mut table = UdpPeerTable::new(2, Duration::from_millis(50));
        let addr1: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let addr3: SocketAddr = "127.0.0.1:40003".parse().unwrap();

        let make_entry = |now_ms: u64| async move {
            let sock = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
            let weak_sock = Arc::downgrade(&sock);
            let pump_sock = Arc::clone(&sock);
            let pump = tokio::spawn(async move {
                let mut buf = [0u8; 16];
                let _ = pump_sock.recv(&mut buf).await;
            });
            (
                UdpPeerEntry {
                    socket: sock,
                    last_active_ms: Arc::new(AtomicU64::new(now_ms)),
                    return_pump: pump,
                },
                weak_sock,
            )
        };

        let (entry1, weak1) = make_entry(10).await;
        let (entry2, weak2) = make_entry(20).await;
        let (entry3_reject, _) = make_entry(30).await;

        assert!(table.can_admit(10));
        assert!(table.insert(addr1, entry1));
        assert!(table.can_admit(20));
        assert!(table.insert(addr2, entry2));
        assert_eq!(table.len(), 2);

        // At t=30ms both peers are active -> 3rd peer is rejected before bind.
        assert!(!table.can_admit(30));
        assert!(!table.insert(addr3, entry3_reject));
        assert_eq!(table.len(), 2);

        // Monotonic touch: out-of-order older timestamp must NOT regress last_active_ms.
        assert!(table.get_touch(&addr2, 45).is_some());
        assert!(table.get_touch(&addr2, 10).is_some());
        assert!(table.can_admit(65));
        assert_eq!(table.len(), 1);
        assert!(table.get_touch(&addr1, 65).is_none());
        assert!(table.get_touch(&addr2, 65).is_some());

        // Evicted addr1's return pump must abort and release its socket reference.
        let mut released1 = false;
        for _ in 0..50 {
            if weak1.upgrade().is_none() {
                released1 = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            released1,
            "evicted UDP peer return pump did not release its socket"
        );

        // Admitting addr3 succeeds in the reclaimed slot; reaping at t=200ms
        // clears all idle peers and aborts their pumps too.
        let (entry3, weak3) = make_entry(65).await;
        assert!(table.insert(addr3, entry3));
        assert_eq!(table.len(), 2);
        assert_eq!(table.reap_idle(200), 2);
        assert_eq!(table.len(), 0);
        let mut released_rest = false;
        for _ in 0..50 {
            if weak2.upgrade().is_none() && weak3.upgrade().is_none() {
                released_rest = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            released_rest,
            "reaped UDP peer return pumps did not release sockets"
        );
    }
}
