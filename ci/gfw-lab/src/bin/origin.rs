//! `origin`: a minimal hand-rolled HTTP/1.1 origin server used as the
//! data-plane target behind a ParallaX proxy in end-to-end tests.
//!
//! Routes:
//! - `GET /download?bytes=N&rate_kbps=R` — N bytes of `0x5A`, optionally paced
//!   to approximately R kilobits/sec (simulates video-stream downlink pacing).
//! - `POST /upload` — reads and discards the Content-Length body, replies
//!   `{"received":N}`.
//! - `POST /echo` — echoes the request body back (VoIP round-trip timing).
//! - `GET /ping` — replies `pong`.
//!
//! This is a CI/test tool, not a production component.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const CHUNK_SIZE: usize = 16 * 1024;
const MAX_HEADERS: usize = 256;
const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_REQUEST_HEAD_BYTES: usize = 64 * 1024;
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_DOWNLOAD_BYTES: u64 = 1_048_576;

#[derive(Parser)]
#[command(
    name = "origin",
    about = "Minimal HTTP/1.1 test origin for the ParallaX lab"
)]
struct Cli {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let listener = TcpListener::bind(cli.listen)
        .await
        .with_context(|| format!("failed to bind {}", cli.listen))?;
    let addr = listener.local_addr().context("local_addr")?;
    eprintln!("origin listening on {addr}");

    loop {
        let (stream, _) = listener.accept().await.context("accept")?;
        tokio::spawn(async move {
            // Parse failures and broken pipes just end this connection.
            let _ = handle_conn(stream).await;
        });
    }
}

/// The parts of a request we care about.
struct Request {
    method: String,
    path: String,
    content_length: Option<u64>,
    connection: Option<String>,
    http_1_0: bool,
}

async fn handle_conn(stream: TcpStream) -> Result<()> {
    let mut stream = BufReader::new(stream);
    let mut first_request = true;
    loop {
        let req = match read_next_request(&mut stream, first_request).await {
            Ok(Some(req)) => {
                first_request = false;
                req
            }
            Ok(None) => return Ok(()), // clean close or idle keep-alive close between requests
            Err(err) => {
                send_bad_request(&mut stream).await?;
                return Err(err);
            }
        };

        let keep_alive = match req.connection.as_deref() {
            Some("close") => false,
            Some(v) if v.contains("keep-alive") => true,
            _ => !req.http_1_0,
        };

        let (route, query) = req.path.split_once('?').unwrap_or((req.path.as_str(), ""));

        match (req.method.as_str(), route) {
            ("GET", "/download") => match download_params(query) {
                Ok((bytes, rate_kbps)) => {
                    send_download(&mut stream, bytes, rate_kbps, keep_alive).await?;
                }
                Err(err) => {
                    send_bad_request(&mut stream).await?;
                    return Err(err);
                }
            },
            ("POST", "/upload") => match req.content_length {
                Some(len) => {
                    discard_body(&mut stream, len).await?;
                    let body = format!("{{\"received\":{len}}}");
                    send_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        body.as_bytes(),
                        keep_alive,
                    )
                    .await?;
                }
                None => {
                    send_bad_request(&mut stream).await?;
                    bail!("POST /upload without Content-Length");
                }
            },
            ("POST", "/echo") => match req.content_length {
                Some(len) => send_echo(&mut stream, len, keep_alive).await?,
                None => {
                    send_bad_request(&mut stream).await?;
                    bail!("POST /echo without Content-Length");
                }
            },
            ("GET", "/ping") => {
                send_response(&mut stream, "200 OK", "text/plain", b"pong", keep_alive).await?;
            }
            _ => {
                // Drain any body so the connection stays usable for keep-alive.
                if let Some(len) = req.content_length {
                    discard_body(&mut stream, len).await?;
                }
                send_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    b"not found\n",
                    keep_alive,
                )
                .await?;
            }
        }

        if !keep_alive {
            return Ok(());
        }
    }
}

/// Read a single LF-terminated line while bounding memory growth during stream
/// consumption. Returns `Ok(None)` only on clean EOF at byte 0.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    stream: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut raw = Vec::new();
    loop {
        let available = stream.fill_buf().await.context("read line")?;
        if available.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            bail!("eof before newline");
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if raw.len() + take > max_bytes {
                bail!("line exceeds maximum length of {max_bytes} bytes");
            }
            raw.extend_from_slice(&available[..take]);
            stream.consume(take);
            let line = String::from_utf8(raw).context("non-utf8 request head line")?;
            return Ok(Some(line));
        }
        if raw.len() + available.len() > max_bytes {
            bail!("line exceeds maximum length of {max_bytes} bytes");
        }
        let len = available.len();
        raw.extend_from_slice(available);
        stream.consume(len);
    }
}

/// Idle timeout between consecutive requests on a keep-alive connection.
/// Larger than trafficgen's 15-second `api-poll` cadence and slow lossy-link
/// response drains (e.g. `download-ramp`) so legitimate keep-alive requests do
/// not time out with 400 Bad Request while idle sockets still close cleanly.
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Read one request head (request line + headers). Returns `Ok(None)` on a
/// clean EOF before any bytes of the next request (or idle timeout between
/// keep-alive requests); `Err` on malformed, oversized, or stalled input.
async fn read_next_request<R: AsyncBufRead + Unpin>(
    stream: &mut R,
    first_request: bool,
) -> Result<Option<Request>> {
    read_next_request_with_timeouts(
        stream,
        first_request,
        KEEPALIVE_IDLE_TIMEOUT,
        REQUEST_HEAD_TIMEOUT,
    )
    .await
}

async fn read_next_request_with_timeouts<R: AsyncBufRead + Unpin>(
    stream: &mut R,
    first_request: bool,
    keepalive_idle_timeout: Duration,
    head_timeout: Duration,
) -> Result<Option<Request>> {
    if !first_request {
        match timeout(keepalive_idle_timeout, stream.fill_buf()).await {
            Ok(Ok(&[])) | Err(_) => return Ok(None),
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(err).context("read keep-alive request start"),
        }
    }
    read_request_with_timeout(stream, head_timeout).await
}

#[cfg(test)]
async fn read_request<R: AsyncBufRead + Unpin>(stream: &mut R) -> Result<Option<Request>> {
    read_request_with_timeout(stream, REQUEST_HEAD_TIMEOUT).await
}

async fn read_request_with_timeout<R: AsyncBufRead + Unpin>(
    stream: &mut R,
    head_timeout: Duration,
) -> Result<Option<Request>> {
    timeout(head_timeout, read_request_inner(stream))
        .await
        .context("request head timeout")?
}

async fn read_request_inner<R: AsyncBufRead + Unpin>(stream: &mut R) -> Result<Option<Request>> {
    let Some(line) = read_bounded_line(stream, MAX_REQUEST_LINE_BYTES)
        .await
        .context("read request line")?
    else {
        return Ok(None);
    };
    let mut total_head_bytes = line.len();
    if total_head_bytes > MAX_REQUEST_HEAD_BYTES {
        bail!("request head exceeds {MAX_REQUEST_HEAD_BYTES} bytes");
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let (method, path) = match (parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(p), Some(v)) if v.starts_with("HTTP/") => (m.to_string(), p.to_string()),
        _ => bail!("malformed request line: {trimmed:?}"),
    };
    let http_1_0 = trimmed.ends_with("HTTP/1.0");

    let mut content_length = None;
    let mut connection = None;
    for _ in 0..MAX_HEADERS {
        let remaining = MAX_REQUEST_HEAD_BYTES.saturating_sub(total_head_bytes);
        let limit = MAX_HEADER_LINE_BYTES.min(remaining);
        if limit == 0 {
            bail!("request head exceeds {MAX_REQUEST_HEAD_BYTES} bytes");
        }
        let Some(hline) = read_bounded_line(stream, limit)
            .await
            .context("read header")?
        else {
            bail!("eof in headers");
        };
        total_head_bytes += hline.len();
        let header = hline.trim_end_matches(['\r', '\n']);
        if header.is_empty() {
            return Ok(Some(Request {
                method,
                path,
                content_length,
                connection,
                http_1_0,
            }));
        }
        let (name, value) = header
            .split_once(':')
            .with_context(|| format!("malformed header: {header:?}"))?;
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                content_length = Some(value.parse::<u64>().context("bad Content-Length")?);
            }
            "connection" => connection = Some(value.to_ascii_lowercase()),
            _ => {}
        }
    }
    bail!("too many headers");
}

/// Parse `bytes` and `rate_kbps` from a `/download` query string.
fn download_params(query: &str) -> Result<(u64, u64)> {
    let mut bytes = DEFAULT_DOWNLOAD_BYTES;
    let mut rate_kbps = 0u64;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "bytes" => bytes = value.parse().context("bad bytes param")?,
            "rate_kbps" => rate_kbps = value.parse().context("bad rate_kbps param")?,
            _ => {}
        }
    }
    Ok((bytes, rate_kbps))
}

async fn send_download(
    stream: &mut BufReader<TcpStream>,
    bytes: u64,
    rate_kbps: u64,
    keep_alive: bool,
) -> Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {bytes}\r\nConnection: {}\r\n\r\n",
        connection_value(keep_alive)
    );
    stream.write_all(head.as_bytes()).await?;

    let chunk = [0x5Au8; CHUNK_SIZE];
    // 1 kbit/s = 125 bytes/s.
    let bytes_per_sec = rate_kbps * 125;
    let mut remaining = bytes;
    while remaining > 0 {
        let n = remaining.min(CHUNK_SIZE as u64) as usize;
        stream.write_all(&chunk[..n]).await?;
        remaining -= n as u64;
        if bytes_per_sec > 0 && remaining > 0 {
            sleep(Duration::from_secs_f64(n as f64 / bytes_per_sec as f64)).await;
        }
    }
    stream.flush().await?;
    Ok(())
}

/// Stream `len` request-body bytes straight back to the client.
async fn send_echo(stream: &mut BufReader<TcpStream>, len: u64, keep_alive: bool) -> Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nConnection: {}\r\n\r\n",
        connection_value(keep_alive)
    );
    stream.write_all(head.as_bytes()).await?;

    let mut buf = [0u8; CHUNK_SIZE];
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(CHUNK_SIZE as u64) as usize;
        let n = stream.read(&mut buf[..want]).await.context("read body")?;
        if n == 0 {
            bail!("eof in request body");
        }
        stream.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    stream.flush().await?;
    Ok(())
}

/// Read and discard exactly `len` request-body bytes.
async fn discard_body(stream: &mut BufReader<TcpStream>, len: u64) -> Result<()> {
    let mut buf = [0u8; CHUNK_SIZE];
    let mut remaining = len;
    while remaining > 0 {
        let want = remaining.min(CHUNK_SIZE as u64) as usize;
        let n = stream.read(&mut buf[..want]).await.context("read body")?;
        if n == 0 {
            bail!("eof in request body");
        }
        remaining -= n as u64;
    }
    Ok(())
}

async fn send_response(
    stream: &mut BufReader<TcpStream>,
    status: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
) -> Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        body.len(),
        connection_value(keep_alive)
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn send_bad_request(stream: &mut BufReader<TcpStream>) -> Result<()> {
    send_response(
        stream,
        "400 Bad Request",
        "text/plain",
        b"bad request\n",
        false,
    )
    .await
}

fn connection_value(keep_alive: bool) -> &'static str {
    if keep_alive {
        "keep-alive"
    } else {
        "close"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_request_enforces_line_head_and_timeout_bounds() {
        // F-016 regression: unbounded newline-less lines, oversized headers,
        // oversized cumulative request heads, and stalled heads must all be
        // rejected without buffering past the limit.
        let valid = b"POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n";
        let mut reader = BufReader::new(&valid[..]);
        let req = read_request(&mut reader).await.unwrap().unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/upload");
        assert_eq!(req.content_length, Some(4));

        // 1. Oversized request line without newline fails immediately.
        let huge_line = vec![b'A'; MAX_REQUEST_LINE_BYTES + 128];
        let mut reader = BufReader::new(&huge_line[..]);
        let err = read_request(&mut reader).await.err().unwrap();
        assert!(format!("{err:#}").contains("exceeds maximum length"));

        // 2. Oversized header line without newline fails immediately.
        let mut huge_header = b"GET /ping HTTP/1.1\r\nX-Pad: ".to_vec();
        huge_header.extend(std::iter::repeat_n(b'B', MAX_HEADER_LINE_BYTES + 64));
        let mut reader = BufReader::new(&huge_header[..]);
        let err = read_request(&mut reader).await.err().unwrap();
        assert!(format!("{err:#}").contains("exceeds maximum length"));

        // 3. Cumulative request head exceeding MAX_REQUEST_HEAD_BYTES fails even
        //    when each individual header fits under MAX_HEADER_LINE_BYTES.
        let mut huge_head = b"GET /ping HTTP/1.1\r\n".to_vec();
        let one_hdr = format!("X-Fill: {}\r\n", "C".repeat(4000));
        for _ in 0..20 {
            huge_head.extend_from_slice(one_hdr.as_bytes());
        }
        huge_head.extend_from_slice(b"\r\n");
        let mut reader = BufReader::new(&huge_head[..]);
        assert!(read_request(&mut reader).await.is_err());

        // 4. Stalled incomplete request head hits deadline instead of hanging.
        let (mut client, server) = tokio::io::duplex(256);
        client
            .write_all(b"GET /ping HTTP/1.1\r\nHost: stall")
            .await
            .unwrap();
        let mut reader = BufReader::new(server);
        let err = read_request_with_timeout(&mut reader, Duration::from_millis(50))
            .await
            .err()
            .unwrap();
        assert!(format!("{err:#}").contains("request head timeout"));

        // 5. Keep-alive idle gap longer than head_timeout succeeds cleanly once
        //    the next request arrives within keepalive_idle_timeout, and idle
        //    keep-alive expiry returns Ok(None) (not 400 Bad Request).
        let (mut client, server) = tokio::io::duplex(256);
        let mut reader = BufReader::new(server);
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            client
                .write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            client
        });
        let req = read_next_request_with_timeouts(
            &mut reader,
            false,
            Duration::from_millis(500),
            Duration::from_millis(40),
        )
        .await
        .unwrap()
        .expect("keep-alive request after idle gap should succeed");
        assert_eq!(req.path, "/ping");
        let _keep_open = writer.await.unwrap();
        assert!(
            read_next_request_with_timeouts(
                &mut reader,
                false,
                Duration::from_millis(40),
                Duration::from_millis(40),
            )
            .await
            .unwrap()
            .is_none(),
            "idle keep-alive timeout must close cleanly without 400"
        );
    }
}
