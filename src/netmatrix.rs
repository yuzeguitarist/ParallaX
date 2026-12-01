//! `plx netmatrix` — a reproducible controlled-network regression harness.
//!
//! It measures the REAL end-to-end data path (`speed::run`) across a fixed
//! matrix of network impairments, so a perf change can be checked against a
//! deterministic RTT × bandwidth sweep instead of only a raw-CPU benchmark.
//!
//! How it works without a second machine: between the speed-test client and the
//! configured server it interposes a loopback **shaper** — a transparent TCP
//! relay that adds one-way latency (a delay line, so throughput is not capped by
//! the delay) and an optional token-bucket bandwidth cap. The client's
//! `server_addr` is pointed at the shaper; the shaper forwards to the real
//! server, so the camouflage handshake, auth, PQ rekey and AEAD relay are all
//! exercised unchanged. The same configured server `plx speed` uses is required
//! (a real VPS, or a local `plx serve` against a reachable fallback origin).
//!
//! Honest limitation: a userspace TCP-stream shaper cannot emulate packet LOSS
//! or reordering (dropping stream bytes would corrupt TLS). Loss/reorder cells
//! need the Linux netns + `tc qdisc netem` arm, which is a separate slice; this
//! `--emulated` shaper covers latency and bandwidth, which are reproducible on
//! any one machine including macOS dev.
//!
//! A second caveat is directional. The shaper paces BOTH directions correctly
//! (the read side admits at the cap; see `shaper_caps_upload_direction_throughput`),
//! and the **download** figure is trustworthy because `plx speed` measures it as
//! the client's *read* rate, which the shaper gates directly. The **upload**
//! figure, however, is the client's *write-completion* time, which over-reads
//! when the OS TCP send buffer absorbs the (small) upload sample before the
//! paced shaper backpressures it — so a capped cell can report well above the
//! cap. Treat emulated upload as a loose upper bound; an exact upload rate needs
//! server-receive-time accounting in `speed`, tracked separately.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};

use crate::config::{Config, Mode};
use crate::crypto::pq::PqMode;
use crate::speed::{self, SpeedReport, TransportRun};

/// One network-impairment profile applied symmetrically to both directions.
#[derive(Debug, Clone, Copy)]
struct Impairment {
    label: &'static str,
    /// Emulated round-trip time. Half is added one-way in each direction.
    rtt_ms: u64,
    /// Per-direction bandwidth cap in megabits/s, or `None` for unbounded.
    bandwidth_mbit: Option<u64>,
}

/// Fixed, reproducible matrix. Kept small so a full run stays minutes, not
/// hours: a clean-link RTT ladder, two bandwidth-constrained high-RTT rows, and
/// one named "real" China<->Germany-shaped profile.
const MATRIX: &[Impairment] = &[
    Impairment {
        label: "clean-0ms",
        rtt_ms: 0,
        bandwidth_mbit: None,
    },
    Impairment {
        label: "rtt-20ms",
        rtt_ms: 20,
        bandwidth_mbit: None,
    },
    Impairment {
        label: "rtt-80ms",
        rtt_ms: 80,
        bandwidth_mbit: None,
    },
    Impairment {
        label: "rtt-160ms",
        rtt_ms: 160,
        bandwidth_mbit: None,
    },
    Impairment {
        label: "rtt-160ms-bw-50",
        rtt_ms: 160,
        bandwidth_mbit: Some(50),
    },
    Impairment {
        label: "rtt-160ms-bw-20",
        rtt_ms: 160,
        bandwidth_mbit: Some(20),
    },
    Impairment {
        label: "rtt-320ms-bw-20",
        rtt_ms: 320,
        bandwidth_mbit: Some(20),
    },
    Impairment {
        label: "real-180ms-bw-60",
        rtt_ms: 180,
        bandwidth_mbit: Some(60),
    },
];

/// Token bucket pacing one direction to `bytes_per_sec`. `None` == unbounded.
struct TokenBucket {
    bytes_per_sec: Option<f64>,
    next: Instant,
}

impl TokenBucket {
    fn new(bandwidth_mbit: Option<u64>) -> Self {
        Self {
            // 1 Mbit/s = 1_000_000 bits/s = 125_000 bytes/s. A `Some(0)` cap is
            // treated as unbounded: a 0.0 rate would make `consume` compute
            // `n / 0.0 = inf` and panic in `Duration::from_secs_f64`. The const
            // MATRIX never carries `Some(0)` today; this is a defensive guard.
            bytes_per_sec: bandwidth_mbit
                .filter(|&m| m > 0)
                .map(|m| m as f64 * 125_000.0),
            next: Instant::now(),
        }
    }

    /// Blocks until `n` bytes may be sent without exceeding the rate.
    async fn consume(&mut self, n: usize) {
        let Some(bps) = self.bytes_per_sec else {
            return;
        };
        let now = Instant::now();
        if self.next > now {
            sleep_until(self.next).await;
        }
        let base = self.next.max(now);
        self.next = base + Duration::from_secs_f64(n as f64 / bps);
    }
}

/// Relay one direction with an added-latency delay line + bandwidth cap. The
/// delay line (a bounded channel carrying per-chunk deliver-at timestamps)
/// decouples latency from throughput: reads keep flowing while chunks wait out
/// their delay, so a high RTT does not throttle goodput the way an inline
/// per-chunk `sleep` would.
async fn shape_direction<R, W>(mut reader: R, mut writer: W, imp: Impairment)
where
    R: AsyncReadExt + Unpin + Send + 'static,
    W: AsyncWriteExt + Unpin + Send + 'static,
{
    // Half the RTT, computed in microseconds so an odd `rtt_ms` is not truncated
    // by integer division (e.g. 5 ms -> 2 ms instead of 2.5 ms). The MATRIX values
    // are all even today, so this only future-proofs odd entries.
    let half_rtt = Duration::from_micros(imp.rtt_ms * 500);
    let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(1024);

    let read_task = tokio::spawn(async move {
        // Pace ADMISSION to the link (ingress) rather than the egress write.
        // Egress pacing lets the reader drain the source into the channel
        // unthrottled, so an UPLOAD's client-side write completes at buffer
        // speed and the measured rate ignores the bandwidth cap. Pacing the
        // ingress backpressures the source symmetrically, so both directions
        // measure the configured cap. The delay line below still decouples
        // latency from throughput (a paced-in chunk is held half_rtt, but
        // reads keep admitting at the cap rate).
        let mut bucket = TokenBucket::new(imp.bandwidth_mbit);
        let mut buf = vec![0_u8; 32 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    bucket.consume(n).await;
                    let deliver_at = Instant::now() + half_rtt;
                    if tx.send((deliver_at, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    while let Some((deliver_at, chunk)) = rx.recv().await {
        sleep_until(deliver_at).await;
        if writer.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = writer.flush().await;
    let _ = writer.shutdown().await;
    read_task.abort();
}

/// Binds a loopback shaper that forwards to `upstream`, applying `imp` to both
/// directions. Returns its local address and the accept-loop handle. Aborting it
/// stops accepting NEW connections; in-flight per-connection relay tasks are
/// detached and self-drain when their connection closes (each cell awaits
/// `speed::run`, which drops its socket). `upstream` is the real server address.
async fn spawn_shaper(
    upstream: String,
    imp: Impairment,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((downstream, _)) = listener.accept().await else {
                return;
            };
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let Ok(up) = TcpStream::connect(&upstream).await else {
                    return;
                };
                let _ = downstream.set_nodelay(true);
                let _ = up.set_nodelay(true);
                let (dr, dw) = downstream.into_split();
                let (ur, uw) = up.into_split();
                // client -> server and server -> client, each shaped.
                let to_server = tokio::spawn(shape_direction(dr, uw, imp));
                let to_client = tokio::spawn(shape_direction(ur, dw, imp));
                let _ = to_server.await;
                let _ = to_client.await;
            });
        }
    });
    Ok((addr, handle))
}

/// One matrix cell's result.
struct NetCell {
    imp: Impairment,
    outcome: Result<SpeedReport, String>,
}

/// Runs the full matrix against the configured server and prints a report.
pub async fn run(config: Config, json: bool) -> anyhow::Result<()> {
    if config.mode != Mode::Client {
        anyhow::bail!("netmatrix requires a client-mode config");
    }
    let client = config
        .client
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("netmatrix requires a [client] section"))?;
    if client.pq_mode == PqMode::High {
        drop(config.effective_psk()?);
    }
    let upstream = client.server_addr.clone();

    let mut cells = Vec::with_capacity(MATRIX.len());
    for imp in MATRIX {
        let (shaper_addr, shaper) = spawn_shaper(upstream.clone(), *imp).await?;

        // Point the speed client at the shaper; everything else (keys, sni,
        // traffic, udp) is unchanged so the measured path is identical to prod.
        let mut cell_config = config.clone();
        if let Some(client) = cell_config.client.as_mut() {
            client.server_addr = shaper_addr.to_string();
        }

        let outcome = speed::run(cell_config).await.map_err(|e| e.to_string());
        shaper.abort();
        cells.push(NetCell { imp: *imp, outcome });
    }

    let rendered = if json {
        render_json(&upstream, &cells)
    } else {
        render_text(&upstream, &cells)
    };
    print!("{rendered}");
    Ok(())
}

fn render_text(upstream: &str, cells: &[NetCell]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "ParallaX netmatrix report (emulated shaper)");
    let _ = writeln!(out, "upstream server: {upstream}");
    let _ = writeln!(
        out,
        "{:<18} {:>9} {:>12} {:>14} {:>14}",
        "profile", "rtt_ms", "bw_mbit", "down_mbps", "up_mbps"
    );
    for cell in cells {
        let bw = cell
            .imp
            .bandwidth_mbit
            .map(|m| m.to_string())
            .unwrap_or_else(|| "inf".to_string());
        // `speed::run` always measures TCP, so `primary_run()` is `Some` for any
        // report it produced; the `None` arm only guards an externally-built
        // report with empty `runs` (the fields are public) so the renderer
        // degrades to an ERROR row instead of panicking.
        match &cell.outcome {
            Ok(report) => match report.primary_run() {
                Some(run) => {
                    let _ = writeln!(
                        out,
                        "{:<18} {:>9} {:>12} {:>14.2} {:>14.2}",
                        cell.imp.label,
                        cell.imp.rtt_ms,
                        bw,
                        run.download.summary.median_mbps,
                        run.upload.summary.median_mbps,
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "{:<18} {:>9} {:>12}  ERROR: speed report has no transport runs",
                        cell.imp.label, cell.imp.rtt_ms, bw
                    );
                }
            },
            Err(err) => {
                let _ = writeln!(
                    out,
                    "{:<18} {:>9} {:>12}  ERROR: {}",
                    cell.imp.label, cell.imp.rtt_ms, bw, err
                );
            }
        }
    }
    out
}

fn render_json(upstream: &str, cells: &[NetCell]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema\": \"parallax.netmatrix.v1\",");
    let _ = writeln!(out, "  \"upstream\": \"{}\",", json_escape(upstream));
    let _ = writeln!(out, "  \"cells\": [");
    for (i, cell) in cells.iter().enumerate() {
        let comma = if i + 1 < cells.len() { "," } else { "" };
        let bw = cell
            .imp
            .bandwidth_mbit
            .map(|m| m.to_string())
            .unwrap_or_else(|| "null".to_string());
        // Flatten "speed failed" and "report has no transport runs" into one
        // error arm so the emitted cell shape stays consistent. `speed::run`
        // always measures TCP, so the empty-runs case only guards an
        // externally-built report (the fields are public).
        let outcome: Result<(&SpeedReport, &TransportRun), &str> = match &cell.outcome {
            Ok(report) => report
                .primary_run()
                .map(|run| (report, run))
                .ok_or("speed report has no transport runs"),
            Err(err) => Err(err.as_str()),
        };
        match outcome {
            Ok((report, run)) => {
                let _ = writeln!(out, "    {{");
                // The MATRIX labels are static and escape-free today; routing
                // them through json_escape keeps the emitter consistent with
                // `upstream`/`error` and future-proofs new profile names.
                let _ = writeln!(
                    out,
                    "      \"profile\": \"{}\",",
                    json_escape(cell.imp.label)
                );
                let _ = writeln!(out, "      \"rtt_ms\": {},", cell.imp.rtt_ms);
                let _ = writeln!(out, "      \"bandwidth_mbit\": {bw},");
                let _ = writeln!(
                    out,
                    "      \"handshake_ms\": {},",
                    json_f64(report.handshake.elapsed.as_secs_f64() * 1000.0, 3)
                );
                let _ = writeln!(
                    out,
                    "      \"download_median_mbps\": {},",
                    json_f64(run.download.summary.median_mbps, 4)
                );
                let _ = writeln!(
                    out,
                    "      \"upload_median_mbps\": {}",
                    json_f64(run.upload.summary.median_mbps, 4)
                );
                let _ = writeln!(out, "    }}{comma}");
            }
            Err(err) => {
                let _ = writeln!(out, "    {{");
                let _ = writeln!(
                    out,
                    "      \"profile\": \"{}\",",
                    json_escape(cell.imp.label)
                );
                let _ = writeln!(out, "      \"rtt_ms\": {},", cell.imp.rtt_ms);
                let _ = writeln!(out, "      \"bandwidth_mbit\": {bw},");
                let _ = writeln!(out, "      \"error\": \"{}\"", json_escape(err));
                let _ = writeln!(out, "    }}{comma}");
            }
        }
    }
    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

/// Format an `f64` for JSON at the given precision. A non-finite value would
/// render as `NaN`/`inf`, which is not valid JSON and is rejected by strict
/// parsers; upstream guards keep values finite today, but emit `null`
/// defensively so the document stays parseable regardless.
fn json_f64(value: f64, precision: usize) -> String {
    if value.is_finite() {
        format!("{value:.precision$}")
    } else {
        "null".to_string()
    }
}

fn json_escape(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // JSON requires every U+0000..=U+001F control character to be escaped;
            // emit the remaining ones as \u00XX so the output is always valid JSON.
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn absolute_netmatrix_requires_the_offline_key_before_running() {
        let config = toml::from_str(
            r#"mode = "client"
[crypto]
psk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
[client]
pq_mode = "absolute"
listen = "127.0.0.1:1080"
server_addr = "example.invalid:443"
sni = "example.invalid"
server_public_key = ""
server_identity_public_key = ""
"#,
        )
        .unwrap();
        let err = run(config, false).await.unwrap_err();
        assert!(matches!(
            err.downcast_ref::<crate::config::ConfigError>(),
            Some(crate::config::ConfigError::MissingAbsoluteKey)
        ));
    }

    /// An echo upstream lets us measure what the shaper does to a transfer.
    async fn spawn_echo() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 64 * 1024];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn shaper_forwards_bytes_intact() {
        let (echo_addr, _echo) = spawn_echo().await;
        let imp = Impairment {
            label: "t",
            rtt_ms: 0,
            bandwidth_mbit: None,
        };
        let (shaper_addr, shaper) = spawn_shaper(echo_addr.to_string(), imp).await.unwrap();

        let mut c = TcpStream::connect(shaper_addr).await.unwrap();
        let payload = vec![0xab_u8; 48 * 1024];
        c.write_all(&payload).await.unwrap();
        let mut got = vec![0_u8; payload.len()];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload, "shaper must forward bytes byte-for-byte");
        shaper.abort();
    }

    #[tokio::test]
    async fn shaper_adds_round_trip_latency() {
        let (echo_addr, _echo) = spawn_echo().await;
        let imp = Impairment {
            label: "t",
            rtt_ms: 200,
            bandwidth_mbit: None,
        };
        let (shaper_addr, shaper) = spawn_shaper(echo_addr.to_string(), imp).await.unwrap();

        let mut c = TcpStream::connect(shaper_addr).await.unwrap();
        let start = std::time::Instant::now();
        c.write_all(b"ping").await.unwrap();
        let mut got = [0_u8; 4];
        c.read_exact(&mut got).await.unwrap();
        let elapsed = start.elapsed();
        // 200ms RTT split as 100ms each way -> ~200ms round trip through echo.
        assert!(
            elapsed >= Duration::from_millis(150),
            "expected ~200ms added RTT, saw {elapsed:?}"
        );
        shaper.abort();
    }

    #[tokio::test]
    async fn token_bucket_treats_zero_bandwidth_as_unbounded() {
        // `Some(0)` must not panic (`n / 0.0 = inf` would abort in
        // `Duration::from_secs_f64`); it degrades to unbounded, like `None`.
        let mut bucket = TokenBucket::new(Some(0));
        assert!(bucket.bytes_per_sec.is_none());
        let start = std::time::Instant::now();
        bucket.consume(1_000_000).await;
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "zero-bandwidth bucket must not pace"
        );
    }

    #[tokio::test]
    async fn token_bucket_paces_throughput() {
        // 10 Mbit/s = 1_250_000 bytes/s, so a 125_000-byte chunk is 0.1s of
        // budget. The bucket lets the first chunk through free and paces the
        // rest, so 6 chunks incur ~5 x 0.1s = ~0.5s of real pacing (a transfer
        // of hundreds of chunks converges to the target rate).
        let mut bucket = TokenBucket::new(Some(10));
        let start = std::time::Instant::now();
        for _ in 0..6 {
            bucket.consume(125_000).await;
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(400) && elapsed <= Duration::from_millis(900),
            "10 Mbit/s should pace 6x125KB to ~0.5s, saw {elapsed:?}"
        );
    }

    /// A minimal SpeedReport for exercising the render paths. Only the fields the
    /// renderers read (handshake.elapsed, the two median_mbps) carry meaningful
    /// values; the rest are filler. Built from public fields so speed.rs is
    /// untouched.
    fn sample_report() -> SpeedReport {
        use crate::speed::{
            DirectionReport, DirectionSummary, PhaseMeasurement, SpeedPlan, TrafficEvidence,
            Transport, TransportRun,
        };
        let summary = |median: f64| DirectionSummary {
            sample_count: 1,
            total_bytes: 1,
            median_mbps: median,
            mean_mbps: median,
            min_mbps: median,
            max_mbps: median,
            stddev_mbps: 0.0,
        };
        let dir = |median: f64| DirectionReport {
            samples: Vec::new(),
            summary: summary(median),
        };
        let zero = PhaseMeasurement {
            bytes: 0,
            elapsed: Duration::ZERO,
        };
        SpeedReport {
            schema: "x",
            generated_unix_ms: 0,
            protocol_name: "x",
            protocol_version: 0,
            binary_version: "x",
            config_fingerprint: String::new(),
            server_addr: String::new(),
            sni: String::new(),
            traffic: TrafficEvidence {
                min_padding: 0,
                max_padding: 0,
                min_delay_ms: 0,
                max_delay_ms: 0,
                cover_min_interval_ms: 0,
                cover_max_interval_ms: 0,
                max_concurrent_streams: 1,
            },
            max_payload_chunk_len: 0,
            plan: SpeedPlan::default(),
            handshake: PhaseMeasurement {
                bytes: 0,
                elapsed: Duration::from_millis(42),
            },
            runs: vec![TransportRun {
                transport: Transport::Tcp,
                warmup_download: zero,
                warmup_upload: zero,
                download: dir(123.5),
                upload: dir(67.25),
            }],
        }
    }

    #[test]
    fn render_text_reports_ok_and_err_cells() {
        let cells = vec![
            NetCell {
                imp: MATRIX[4], // rtt-160ms-bw-50: Some(50) bandwidth
                outcome: Ok(sample_report()),
            },
            NetCell {
                imp: MATRIX[0], // clean-0ms: None bandwidth -> "inf"
                outcome: Err("boom".to_string()),
            },
        ];
        let text = render_text("vps.example:443", &cells);
        assert!(text.contains("upstream server: vps.example:443"));
        // Locate the Ok cell's row and assert its exact column layout, so a
        // regression in the bandwidth column can't pass on an incidental "50"
        // substring elsewhere (e.g. inside the 123.50 median).
        let ok_row = text
            .lines()
            .find(|l| l.starts_with("rtt-160ms-bw-50"))
            .expect("Ok cell row must be present");
        // Format mirrors render_text: "{:<18} {:>9} {:>12} {:>14.2} {:>14.2}".
        assert_eq!(
            ok_row,
            format!(
                "{:<18} {:>9} {:>12} {:>14.2} {:>14.2}",
                "rtt-160ms-bw-50", 160, "50", 123.5, 67.25
            )
        );
        // None bandwidth renders as the literal "inf", and the Err branch renders
        // its message inline. Pin the Err row exactly too (label + rtt + inf + msg).
        let err_row = text
            .lines()
            .find(|l| l.starts_with("clean-0ms"))
            .expect("Err cell row must be present");
        assert_eq!(
            err_row,
            format!(
                "{:<18} {:>9} {:>12}  ERROR: {}",
                "clean-0ms", 0, "inf", "boom"
            )
        );
    }

    #[test]
    fn render_json_reports_ok_and_err_cells() {
        let cells = vec![
            NetCell {
                imp: MATRIX[4], // Some(50)
                outcome: Ok(sample_report()),
            },
            NetCell {
                imp: MATRIX[0], // None -> null
                outcome: Err("he said \"hi\"\n".to_string()),
            },
        ];
        let json = render_json("a\\b", &cells);
        assert!(json.contains("\"schema\": \"parallax.netmatrix.v1\""));
        assert!(json.contains("\"upstream\": \"a\\\\b\"")); // backslash escaped
        assert!(json.contains("\"bandwidth_mbit\": 50,"));
        assert!(json.contains("\"bandwidth_mbit\": null,")); // None -> null
        assert!(json.contains("\"handshake_ms\": 42.000,"));
        assert!(json.contains("\"download_median_mbps\": 123.5000,"));
        assert!(json.contains("\"upload_median_mbps\": 67.2500"));
        // Err branch: the quote and newline in the message must be JSON-escaped.
        assert!(json.contains(r#""error": "he said \"hi\"\n""#));
        // The Ok cell (not last) is comma-terminated; the Err cell (last) is NOT.
        assert!(
            json.contains("    },\n"),
            "Ok cell must be comma-terminated"
        );
        // The last cell's closing brace must be immediately followed by the array
        // close, with NO comma — guards against a trailing-comma regression that
        // would produce invalid JSON.
        assert!(
            json.contains("    }\n  ]"),
            "last cell must close without a trailing comma"
        );
        assert!(
            !json.contains("    },\n  ]"),
            "last cell must not be comma-terminated"
        );
        assert!(json.trim_end().ends_with('}')); // document closes cleanly
    }

    #[test]
    fn render_json_escapes_profile_label() {
        // MATRIX labels are static and escape-free today, but the emitter must
        // escape them like `upstream`/`error` so a future label with specials
        // cannot break the JSON document.
        let imp = Impairment {
            label: "weird\"label",
            rtt_ms: 0,
            bandwidth_mbit: None,
        };
        let cells = vec![
            NetCell {
                imp,
                outcome: Ok(sample_report()),
            },
            NetCell {
                imp,
                outcome: Err("boom".to_string()),
            },
        ];
        let json = render_json("vps.example:443", &cells);
        assert!(!json.contains("\"profile\": \"weird\"label\""));
        assert_eq!(json.matches(r#""profile": "weird\"label","#).count(), 2);
        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("escaped label must keep the JSON valid");
        assert_eq!(parsed["cells"][0]["profile"], "weird\"label");
        assert_eq!(parsed["cells"][1]["profile"], "weird\"label");
    }

    #[test]
    fn renderers_degrade_to_error_for_empty_runs_report() {
        // An externally-built SpeedReport with empty `runs` (public fields)
        // must render as an error cell in both formats, not panic.
        let mut report = sample_report();
        report.runs.clear();
        let cells = vec![NetCell {
            imp: MATRIX[0],
            outcome: Ok(report),
        }];

        let text = render_text("vps.example:443", &cells);
        assert!(text.contains("ERROR: speed report has no transport runs"));

        let json = render_json("vps.example:443", &cells);
        assert!(json.contains("\"error\": \"speed report has no transport runs\""));
        assert!(!json.contains("download_median_mbps"));
    }

    #[test]
    fn json_f64_emits_null_for_non_finite() {
        assert_eq!(json_f64(1.5, 4), "1.5000");
        assert_eq!(json_f64(42.0, 3), "42.000");
        assert_eq!(json_f64(f64::NAN, 4), "null");
        assert_eq!(json_f64(f64::INFINITY, 4), "null");
        assert_eq!(json_f64(f64::NEG_INFINITY, 3), "null");
    }

    #[test]
    fn render_json_stays_parseable_with_non_finite_medians() {
        // SpeedReport has public fields, so a non-finite median can reach the
        // renderer. It must emit `null` instead of `NaN`/`inf` so the document
        // stays valid JSON for strict parsers.
        let mut report = sample_report();
        report.runs[0].download.summary.median_mbps = f64::NAN;
        report.runs[0].upload.summary.median_mbps = f64::INFINITY;
        let cells = vec![NetCell {
            imp: MATRIX[0],
            outcome: Ok(report),
        }];
        let json = render_json("vps.example:443", &cells);
        assert!(json.contains("\"download_median_mbps\": null,"));
        assert!(json.contains("\"upload_median_mbps\": null"));
        let parsed: serde_json::Value = serde_json::from_str(&json)
            .expect("netmatrix JSON with non-finite medians must still parse");
        assert_eq!(
            parsed["cells"][0]["download_median_mbps"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn json_escape_covers_all_specials() {
        assert_eq!(json_escape("\"\\\n\r\t plain"), "\\\"\\\\\\n\\r\\t plain");
        assert_eq!(json_escape(""), "");
        assert_eq!(json_escape("none"), "none");
    }

    #[tokio::test]
    async fn shaper_caps_upload_direction_throughput() {
        // Guards the 96288aec ingress-pacing fix by timing the CLIENT's write of
        // an upload through the shaper to a draining sink. See the assertion below
        // for why write_all time (not sink-receive time) is the discriminating
        // signal.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut total = 0usize;
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            let _ = done_tx.send(total);
        });

        let imp = Impairment {
            label: "t",
            rtt_ms: 0,
            bandwidth_mbit: Some(100), // 12.5 MB/s
        };
        let (shaper_addr, shaper) = spawn_shaper(addr.to_string(), imp).await.unwrap();

        let mut c = TcpStream::connect(shaper_addr).await.unwrap();
        // Payload must exceed the OS loopback socket buffers (macOS caps a socket
        // buffer at kern.ipc.maxsockbuf, ~8 MiB) so the ingress-paced reader
        // actually backpressures the client write. A 2 MiB payload fit entirely in
        // the send buffer on some runs and returned in ~2 ms, flaking the test.
        let payload = vec![0x5a_u8; 16 * 1024 * 1024]; // 16 MiB
        let start = std::time::Instant::now();
        c.write_all(&payload).await.unwrap();
        let write_elapsed = start.elapsed();
        c.shutdown().await.unwrap();
        let total = done_rx.await.unwrap();
        assert_eq!(total, payload.len(), "sink must receive every byte");
        // Time write_all, NOT the sink receive: the sink is delivered at the cap
        // in both the old (egress-paced) and new (ingress-paced) shaper, so
        // sink-timing would pass either way. Only the client write differs —
        // egress let the reader drain the socket unthrottled into the 32 MB
        // channel (write_all returned at buffer speed, <100 ms); ingress paces the
        // reader to 12.5 MB/s, so writing 16 MiB backpressures for ~0.8 s+. The
        // 200 ms floor sits far above the pre-fix path and well below the post-fix
        // time, so it fails loudly if the ingress pacing (96288aec) is reverted.
        assert!(
            write_elapsed >= Duration::from_millis(200),
            "ingress pacing must backpressure the client write; write_all took {write_elapsed:?}"
        );
        shaper.abort();
    }

    #[test]
    fn json_escape_encodes_other_control_chars_as_u00xx() {
        // The `" \ \n \r \t` specials are covered by `json_escape_covers_all_specials`;
        // every OTHER U+0000..=U+001F control char must fall through to the `\u00XX`
        // arm (previously uncovered), keeping the emitted diagnostics valid JSON.
        // Note `\b`/`\f` are NOT special-cased here, so they take the general arm too.
        assert_eq!(json_escape("\u{0}"), "\\u0000"); // NUL
        assert_eq!(json_escape("\u{8}"), "\\u0008"); // backspace
        assert_eq!(json_escape("\u{b}"), "\\u000b"); // vertical tab
        assert_eq!(json_escape("\u{c}"), "\\u000c"); // form feed
        assert_eq!(json_escape("\u{1f}"), "\\u001f"); // unit separator
                                                      // Mixed: plain, a general control char, a special, plain — emitted in order.
        assert_eq!(json_escape("a\u{1}\tb"), "a\\u0001\\tb");
    }
}
