//! Transport-agnostic record legs. A `Leg` carries TLS-record-framed AEAD
//! records; the relay/mux loops read and write records through these traits and
//! never see whether the underlying transport is TCP or (later) a UDP/QUIC leg.

use std::{
    fmt,
    future::Future,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use tokio::{io::AsyncWriteExt, net::tcp::OwnedWriteHalf, sync::Notify};

use super::window::{RecordWindow, WindowLegReader, WindowSource};
use crate::tls::record::{parse_header, BufferedTlsRecordReader, TlsRecordReader};

/// Why a mux session over record legs ended in good order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MuxSessionEnd {
    /// No stream moved data for the idle backstop.
    Idle,
    /// The peer closed the connection at a record boundary.
    PeerClosed,
    /// Nothing holds the session any more, so no stream is left to send for.
    Released,
    /// The network the session was opened on is gone.
    NetworkChanged,
}

/// The one log line a mux session leaves when it ends: `info` in good order,
/// `warn` when it broke under its streams.
pub(crate) fn log_mux_session_end<E: fmt::Display>(
    cid: u64,
    lifetime: Duration,
    outcome: &Result<MuxSessionEnd, E>,
) {
    let lifetime_ms = lifetime.as_millis() as u64;
    match outcome {
        Ok(cause) => tracing::info!(cid, lifetime_ms, ?cause, "session closed"),
        Err(error) => tracing::warn!(cid, lifetime_ms, %error, "session broken"),
    }
}

/// A source of in-order AEAD records. Each read yields exactly one record.
pub(crate) trait LegReader: Send {
    /// Reads exactly one record, REPLACING the contents of `buf`: the
    /// implementation clears `buf` and then fills it with the record's bytes, so
    /// callers may reuse the same buffer across reads without clearing it
    /// themselves (the mux batch-drain loops rely on this — they reuse one
    /// scratch buffer per read). Semantics MUST match
    /// `BufferedTlsRecordReader::read_record_into` (clear + swap). A future
    /// non-TCP `LegReader` MUST also replace, not append, or the batch-drain
    /// loops would accumulate stale bytes and desync the record stream.
    fn read_record_into(
        &mut self,
        buf: &mut Vec<u8>,
    ) -> impl Future<Output = io::Result<()>> + Send;

    /// Reads the next complete record using only data that is already available
    /// (buffered or immediately readable), without waiting. On success it
    /// REPLACES `buf` exactly like [`Self::read_record_into`]. Returns `None`
    /// when a full record is not yet available; any partial reader state is
    /// preserved so a subsequent read resumes exactly where this left off.
    /// Semantics MUST match `BufferedTlsRecordReader::try_read_record_into`.
    ///
    /// The mux reader loops use this to opportunistically drain an
    /// already-arrived burst so the batch can be opened across the crypto pool.
    fn try_read_record_into(
        &mut self,
        buf: &mut Vec<u8>,
    ) -> impl Future<Output = Option<io::Result<()>>> + Send;

    /// Whether a read error marks a clean end-of-leg. A stream finish is clean
    /// only at a record boundary. A TCP RST or QUIC RESET_STREAM is an error.
    fn is_clean_close(&self, err: &io::Error) -> bool;

    /// Returns `true` when zero unfinished front-record bytes are buffered
    /// (either no unread bytes are held or a complete front record is ready).
    fn at_record_boundary(&self) -> bool {
        true
    }

    /// Returns `true` when any unread byte (partial or complete record) is
    /// already buffered in the leg.
    fn has_buffered_bytes(&self) -> bool {
        false
    }

    /// Waits until [`Self::has_buffered_bytes`] is true, without timing out idle
    /// waits at a record boundary. Cancel-safe.
    fn wait_record_start(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Ok(()))
    }

    /// Whether single-stream relays over this leg require an AEAD-authenticated
    /// EOF record before treating stream close as a clean application EOF.
    /// Defaults to `true` (fail-closed for plain TCP legs where TCP FIN is
    /// unauthenticated); QUIC/H3 legs override to `false` because QUIC stream
    /// FIN is already 1-RTT AEAD-authenticated.
    fn requires_authenticated_eof(&self) -> bool {
        true
    }

    /// The buffer this leg receives into, for a leg that lends records out in
    /// place. The default, `None`, means callers bring their own record buffers.
    fn window(&mut self) -> Option<&mut RecordWindow> {
        None
    }

    /// Waits until [`Self::window`] holds a whole record. Cancel-safe. Only
    /// called on legs that have a window.
    fn fill_window(&mut self) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Err(io::Error::other("this leg has no record window")))
    }
}

/// A sink for sealed record bytes (one or more concatenated TLS records in one
/// call). The TCP leg writes them to the byte stream; a future UDP leg frames
/// them into datagrams.
pub(crate) trait LegWriter: Send {
    fn write_records(&mut self, bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    fn shutdown(&mut self) -> impl Future<Output = io::Result<()>> + Send;

    /// Whether single-stream relays over this leg must emit an AEAD-authenticated
    /// EOF record before shutting down the underlying transport stream.
    /// Defaults to `true` (fail-closed); QUIC/H3 legs override to `false`.
    fn requires_authenticated_eof(&self) -> bool {
        true
    }
}

/// Flush a sealed record batch while reading the next source burst concurrently
/// (read-ahead pipelining). The current batch's write ALWAYS runs to completion
/// before this returns — preserving the serial loop's invariant that a sealed
/// batch is fully flushed before the next read is acted on — while a write error
/// is surfaced ahead of any read result. The race only ever cancels a read, never
/// a write:
///
/// - Write completes first (Ok): await the read to completion and return its byte
///   count. The read is not dropped, so no bytes are lost on the happy path.
/// - Write completes first (Err): return the error WITHOUT awaiting the read.
///   Dropping the pending `read` future is safe (tokio's `AsyncReadExt::read`
///   consumes no bytes unless it returns `Ok(n)`), and the relay is being torn
///   down anyway. This is what stops a blocked read from masking a write failure.
/// - Read completes first (Ok or Err): AWAIT THE WRITE first, then surface its
///   result if it errored, otherwise return the read's result. A read error must
///   NOT cancel the in-flight write: the serial path always finishes the current
///   batch's write before the next read, and cancelling a partially-flushed batch
///   would drop already-sealed records and desync the record stream.
///
/// `read` is the caller's `source.read(&mut spare_buf)` future; on success this
/// returns the number of bytes it read into that buffer.
pub(crate) async fn write_batch_with_read_ahead<W, Fut>(
    writer: &mut W,
    sealed: &[u8],
    read: Fut,
) -> io::Result<usize>
where
    W: LegWriter,
    Fut: Future<Output = io::Result<usize>>,
{
    let write = writer.write_records(sealed);
    tokio::pin!(write);
    tokio::pin!(read);

    tokio::select! {
        // Bias the write so an already-ready write result (including an error)
        // wins over a simultaneously-ready read, matching the serial ordering.
        biased;
        write_res = &mut write => {
            // Write finished first. Surface an error immediately, cancelling the
            // still-pending read by dropping it as we return.
            write_res?;
            // Write succeeded: now await the read to completion (no bytes lost).
            read.await
        }
        read_res = &mut read => {
            // Read finished first. Finish the in-flight write BEFORE surfacing the
            // read outcome — even when the read errored — so the current sealed
            // batch is never cancelled mid-flush (the serial loop's write-before-
            // next-read invariant). A write error takes priority over the read's
            // result; otherwise the read's own result (Ok or Err) is returned.
            write.await?;
            read_res
        }
    }
}

/// TCP record-reader leg: delegates 1:1 to the existing buffered TLS record
/// reader over the connection's owned read half.
pub(crate) struct TcpLegReader<R>(pub BufferedTlsRecordReader<R>);

impl<R> LegReader for TcpLegReader<R>
where
    R: tokio::io::AsyncRead + Unpin + Send,
{
    async fn read_record_into(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        self.0.read_record_into(buf).await
    }

    async fn try_read_record_into(&mut self, buf: &mut Vec<u8>) -> Option<io::Result<()>> {
        self.0.try_read_record_into(buf).await
    }

    fn is_clean_close(&self, err: &io::Error) -> bool {
        self.0.at_record_boundary()
            && self.0.get_ref().buffer().is_empty()
            && matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
            )
    }

    fn at_record_boundary(&self) -> bool {
        if !self.0.at_record_boundary() {
            return false;
        }
        let buf = self.0.get_ref().buffer();
        buf.is_empty() || parse_header(buf).is_ok_and(|header| buf.len() >= header.total_len)
    }

    fn has_buffered_bytes(&self) -> bool {
        !self.0.at_record_boundary() || !self.0.get_ref().buffer().is_empty()
    }

    async fn wait_record_start(&mut self) -> io::Result<()> {
        use tokio::io::AsyncBufReadExt;
        if self.has_buffered_bytes() {
            return Ok(());
        }
        if self.0.get_mut().fill_buf().await?.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS record header ended early",
            ));
        }
        Ok(())
    }

    fn requires_authenticated_eof(&self) -> bool {
        true
    }
}

impl<R> TcpLegReader<R>
where
    R: tokio::io::AsyncRead + Unpin,
{
    /// Wraps a raw read half in a buffered record reader, mirroring the
    /// `TlsRecordReader::buffered` wrap the loops used to perform internally.
    pub(crate) fn buffered(reader: R) -> Self {
        Self(TlsRecordReader::buffered(reader))
    }
}

/// Tracks when an unfinished incoming TLS record began arriving on a carrier
/// leg so the client mux watchdog can bound mid-record stalls without probing
/// idle connections or firing false positives at clean record boundaries.
pub(crate) struct PartialRecordWatch {
    now_ms: fn() -> u64,
    /// `0` when at a record boundary / complete record ready; otherwise
    /// `started_ms.saturating_add(1)` so `t = 0` is representable.
    since_ms: AtomicU64,
    wake: Notify,
}

impl PartialRecordWatch {
    pub(crate) fn new(now_ms: fn() -> u64) -> Self {
        Self {
            now_ms,
            since_ms: AtomicU64::new(0),
            wake: Notify::new(),
        }
    }

    fn encode_now(&self) -> u64 {
        (self.now_ms)().saturating_add(1).max(1)
    }

    /// Marks the start of a partial record and wakes any parked watchdog check
    /// on the `0 -> armed` transition. Never resets an already-armed timestamp.
    pub(crate) fn arm(&self) {
        if self
            .since_ms
            .compare_exchange(0, self.encode_now(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.wake.notify_one();
        }
    }

    /// Arms without notifying (used before computing the next `select!` timer).
    pub(crate) fn arm_if_unset(&self) {
        let _ = self.since_ms.compare_exchange(
            0,
            self.encode_now(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(crate) fn clear(&self) {
        self.since_ms.store(0, Ordering::Release);
    }

    pub(crate) fn since(&self) -> Option<u64> {
        self.since_ms.load(Ordering::Acquire).checked_sub(1)
    }

    /// Waits until a partial record is armed. Uses check-after-register so an
    /// `arm()` issued earlier in the same poll or concurrently cannot be lost.
    pub(crate) async fn wait_armed(&self) {
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.since_ms.load(Ordering::Acquire) != 0 {
                return;
            }
            notified.await;
        }
    }
}

/// Wraps any [`LegReader`] to arm [`PartialRecordWatch`] whenever incoming
/// bytes start an incomplete TLS record, and clear it once a complete record
/// finishes. Preserves cancel-safety and zero-copy `RecordWindow` access.
pub(crate) struct TrackedLegReader<R> {
    inner: R,
    partial: Arc<PartialRecordWatch>,
}

impl<R> TrackedLegReader<R> {
    pub(crate) fn new(inner: R, partial: Arc<PartialRecordWatch>) -> Self {
        Self { inner, partial }
    }
}

impl<R: LegReader> LegReader for TrackedLegReader<R> {
    async fn read_record_into(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        if !self.inner.has_buffered_bytes() {
            self.inner.wait_record_start().await?;
        }
        if !self.inner.at_record_boundary() {
            self.partial.arm();
        }
        let res = self.inner.read_record_into(buf).await;
        if res.is_ok() {
            self.partial.clear();
        }
        res
    }

    async fn try_read_record_into(&mut self, buf: &mut Vec<u8>) -> Option<io::Result<()>> {
        self.inner.try_read_record_into(buf).await
    }

    fn is_clean_close(&self, err: &io::Error) -> bool {
        self.inner.is_clean_close(err)
    }

    fn at_record_boundary(&self) -> bool {
        self.inner.at_record_boundary()
    }

    fn has_buffered_bytes(&self) -> bool {
        self.inner.has_buffered_bytes()
    }

    async fn wait_record_start(&mut self) -> io::Result<()> {
        self.inner.wait_record_start().await
    }

    fn requires_authenticated_eof(&self) -> bool {
        self.inner.requires_authenticated_eof()
    }

    fn window(&mut self) -> Option<&mut RecordWindow> {
        self.inner.window()
    }

    async fn fill_window(&mut self) -> io::Result<()> {
        if !self.inner.has_buffered_bytes() {
            self.inner.wait_record_start().await?;
        }
        if !self.inner.at_record_boundary() {
            self.partial.arm();
        }
        let res = self.inner.fill_window().await;
        if res.is_ok() {
            self.partial.clear();
        }
        res
    }
}

/// A client mux session's record reader: either the buffered one, whose records
/// are copied out so batches can go to the crypto pool, or a receive window whose
/// records are opened in place.
pub(crate) enum SessionLegReader<R> {
    Buffered(TcpLegReader<R>),
    Window(WindowLegReader<R>),
}

impl<R> SessionLegReader<R>
where
    R: tokio::io::AsyncRead + Unpin,
{
    /// `window_records` is the window's size in full records, or `None` for the
    /// buffered reader.
    pub(crate) fn new(reader: R, window_records: Option<usize>) -> Self {
        match window_records {
            Some(records) => Self::Window(WindowLegReader::new(reader, records)),
            None => Self::Buffered(TcpLegReader::buffered(reader)),
        }
    }
}

impl<R> LegReader for SessionLegReader<R>
where
    R: WindowSource,
{
    async fn read_record_into(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Buffered(leg) => leg.read_record_into(buf).await,
            Self::Window(leg) => leg.read_record_into(buf).await,
        }
    }

    async fn try_read_record_into(&mut self, buf: &mut Vec<u8>) -> Option<io::Result<()>> {
        match self {
            Self::Buffered(leg) => leg.try_read_record_into(buf).await,
            Self::Window(leg) => leg.try_read_record_into(buf).await,
        }
    }

    fn is_clean_close(&self, err: &io::Error) -> bool {
        match self {
            Self::Buffered(leg) => leg.is_clean_close(err),
            Self::Window(leg) => leg.is_clean_close(err),
        }
    }

    fn at_record_boundary(&self) -> bool {
        match self {
            Self::Buffered(leg) => leg.at_record_boundary(),
            Self::Window(leg) => leg.at_record_boundary(),
        }
    }

    fn has_buffered_bytes(&self) -> bool {
        match self {
            Self::Buffered(leg) => leg.has_buffered_bytes(),
            Self::Window(leg) => leg.has_buffered_bytes(),
        }
    }

    async fn wait_record_start(&mut self) -> io::Result<()> {
        match self {
            Self::Buffered(leg) => leg.wait_record_start().await,
            Self::Window(leg) => leg.wait_record_start().await,
        }
    }

    fn requires_authenticated_eof(&self) -> bool {
        match self {
            Self::Buffered(leg) => leg.requires_authenticated_eof(),
            Self::Window(leg) => leg.requires_authenticated_eof(),
        }
    }

    fn window(&mut self) -> Option<&mut RecordWindow> {
        match self {
            Self::Buffered(leg) => leg.window(),
            Self::Window(leg) => leg.window(),
        }
    }

    async fn fill_window(&mut self) -> io::Result<()> {
        match self {
            Self::Buffered(leg) => leg.fill_window().await,
            Self::Window(leg) => leg.fill_window().await,
        }
    }
}

/// TCP record-writer leg: writes sealed record bytes straight to the
/// connection's owned write half (`write_all` folds in any flush for TCP).
pub(crate) struct TcpLegWriter(pub OwnedWriteHalf);

impl LegWriter for TcpLegWriter {
    async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes).await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.0.shutdown().await
    }

    fn requires_authenticated_eof(&self) -> bool {
        true
    }
}

/// Test-only counter of record bytes written through the QUIC relay leg
/// ([`H3DataFrameLegWriter`]). Lets the relay e2e tests prove application data
/// actually traversed the QUIC stream (rather than silently falling back to TCP).
/// Not compiled in release.
#[cfg(test)]
pub(crate) static QUIC_LEG_BYTES_WRITTEN: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

// ---------------------------------------------------------------------------
// HTTP/3 DATA-frame relay legs.
//
// On the H3 request bidi the relay record byte-stream is carried inside HTTP/3
// DATA frames (RFC 9114 §7.2.1): the writer wraps each `write_records` batch in
// bounded `DATA = varint(0x00) varint(len) bytes` frames, and the reader strips DATA
// frame headers to recover the original record byte-stream before the TLS-record
// splitter runs on it. Records may span DATA frames and a DATA frame may contain
// partial records — exactly the H3 body model — because the de-framer presents a
// continuous byte stream regardless of frame boundaries. The REPLACE read
// semantics and the RESET-as-truncation close semantics are preserved: the
// de-framer propagates the inner stream's `io::Error` kind unchanged (a peer
// `RESET_STREAM` stays `ConnectionReset`, a clean finish stays `UnexpectedEof`),
// so the record leg's clean-close check still distinguishes them.
// ---------------------------------------------------------------------------

use std::{
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, ReadBuf};

use crate::fingerprint::http3::{read_stream_type, FRAME_TYPE_DATA, MAX_PAYLOAD_LEN};

/// Maximum byte length of an HTTP/3 frame header (`type` + `length` QUIC varints,
/// each at most 8 bytes per RFC 9000 §16).
const MAX_H3_FRAME_HEADER_LEN: usize = 16;

/// Small-write threshold under which [`H3DataFrameLegWriter`] coalesces the
/// header and payload into a single stack buffer so interactive frames pay only
/// one stream-lock acquisition and driver wake while bulk writes skip any copy.
const H3_SMALL_FRAME_STACK_LIMIT: usize = 2048;

/// Encode a single QUIC varint (RFC 9000 §16) into `dst`, returning bytes written.
#[inline]
fn encode_quic_varint(dst: &mut [u8], v: u64) -> usize {
    if v < 0x40 {
        dst[0] = v as u8;
        1
    } else if v < 0x4000 {
        dst[..2].copy_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        2
    } else if v < 0x4000_0000 {
        dst[..4].copy_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        4
    } else {
        dst[..8].copy_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
        8
    }
}

/// Encode an HTTP/3 DATA frame header (`varint(FRAME_TYPE_DATA) || varint(len)`)
/// onto the stack without heap allocation.
#[inline]
fn encode_h3_data_frame_header(payload_len: usize) -> ([u8; MAX_H3_FRAME_HEADER_LEN], usize) {
    let mut header = [0_u8; MAX_H3_FRAME_HEADER_LEN];
    let n1 = encode_quic_varint(&mut header, FRAME_TYPE_DATA);
    let n2 = encode_quic_varint(&mut header[n1..], payload_len as u64);
    (header, n1 + n2)
}

/// Exact number of additional header bytes guaranteed to belong to the current
/// HTTP/3 frame header (`type` + `length` varints), never reading into the
/// payload or a subsequent frame.
#[inline]
fn h3_header_bytes_needed(header: &[u8]) -> usize {
    if header.is_empty() {
        // Every valid H3 frame header is at least 2 bytes (1B type + 1B length).
        return 2;
    }
    let type_len = 1_usize << (header[0] >> 6);
    if header.len() <= type_len {
        // Finish the `type` varint and read the leading byte of `length`.
        return (type_len + 1) - header.len();
    }
    let len_len = 1_usize << (header[type_len] >> 6);
    (type_len + len_len).saturating_sub(header.len())
}

/// An `AsyncRead` that de-frames HTTP/3 DATA frames from an inner reader, yielding
/// only the concatenated DATA-frame payload bytes. Frame headers (`DATA` type +
/// length varints) are consumed and discarded; a non-DATA frame on this stream is
/// a protocol error (the relay bidi carries only DATA after the probe HEADERS).
pub(crate) struct H3DataFrameReader<R> {
    inner: R,
    /// Bytes left in the current DATA frame's payload; 0 means "read a header next".
    remaining: u64,
    /// Partial frame-header bytes accumulated while parsing `type` + `length`.
    header: [u8; MAX_H3_FRAME_HEADER_LEN],
    header_len: usize,
}

impl<R> H3DataFrameReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            remaining: 0,
            header: [0_u8; MAX_H3_FRAME_HEADER_LEN],
            header_len: 0,
        }
    }
}

impl<R> AsyncRead for H3DataFrameReader<R>
where
    R: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Parse frame headers (one DATA frame at a time) until we are positioned
        // inside a payload, then copy payload bytes into `buf`.
        while this.remaining == 0 {
            // Try to parse `type` + `length` from the bytes accumulated so far.
            let header = &this.header[..this.header_len];
            if let Some((frame_type, type_len)) = read_stream_type(header) {
                if let Some((len, _len_len)) = read_stream_type(&header[type_len..]) {
                    if frame_type != FRAME_TYPE_DATA {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("non-DATA H3 frame on relay bidi (type {frame_type:#x})"),
                        )));
                    }
                    if len > MAX_PAYLOAD_LEN as u64 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("H3 DATA frame length {len} exceeds bound"),
                        )));
                    }
                    this.header_len = 0;
                    this.remaining = len;
                    // A zero-length DATA frame carries no payload; loop to read the
                    // next header rather than returning Ok with 0 bytes (which a
                    // reader would misread as EOF).
                    //
                    // A hostile peer streaming endless 2-byte zero-length DATA
                    // frames spins this loop without yielding payload, but it is
                    // bounded: each iteration consumes 2 inner bytes, so progress is
                    // capped by QUIC stream flow control (the peer cannot send
                    // unbounded bytes without our reads granting credit), and a
                    // payload-starved relay is torn down by the relay idle watchdog.
                    // So this is a no-payload-progress, not an unbounded-memory or
                    // unbounded-CPU, condition; left as-is to keep the de-framer
                    // behaviour byte-faithful.
                    if this.remaining == 0 {
                        continue;
                    }
                    break;
                }
            }
            // Read only the exact remaining header bytes known to belong to
            // `type` + `length` so we never over-read into payload bytes while
            // amortizing header reads down to 1–2 `poll_read` calls.
            let need = h3_header_bytes_needed(&this.header[..this.header_len])
                .min(MAX_H3_FRAME_HEADER_LEN - this.header_len);
            let mut slice = ReadBuf::new(&mut this.header[this.header_len..this.header_len + need]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut slice) {
                Poll::Ready(Ok(())) => {
                    let got = slice.filled().len();
                    if got == 0 {
                        return Poll::Ready(if this.header_len == 0 {
                            Ok(())
                        } else {
                            // InvalidData keeps truncated H3 framing distinct from
                            // the record reader's clean frame-boundary EOF.
                            Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated H3 DATA frame header",
                            ))
                        });
                    }
                    this.header_len += got;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }

        // Inside a DATA payload: copy up to min(buf capacity, remaining).
        let want = std::cmp::min(buf.remaining() as u64, this.remaining);
        if want == 0 {
            return Poll::Ready(Ok(()));
        }
        // Limit the inner read to `want` so we never read past this frame's payload,
        // following tokio's `io::Take` pattern to propagate the fill to `buf`.
        let mut limited = buf.take(want as usize);
        match Pin::new(&mut this.inner).poll_read(cx, &mut limited) {
            Poll::Ready(Ok(())) => {
                let n = limited.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated H3 DATA frame payload",
                    )));
                }
                // SAFETY: the inner reader initialized and filled `n` bytes in
                // `limited`, which aliases `buf`'s spare capacity (tokio Take pattern).
                unsafe {
                    buf.assume_init(n);
                }
                buf.advance(n);
                this.remaining -= n as u64;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// QUIC-stream record-reader leg that de-frames HTTP/3 DATA frames before the
/// TLS-record split. A NEWTYPE over `TcpLegReader<H3DataFrameReader<..>>`: it
/// keeps the exact `BufferedTlsRecordReader` record semantics but the underlying
/// byte source is an [`H3DataFrameReader`] over the bidi `quinn::RecvStream`, and
/// it shares the inner reader's record-boundary close check.
pub(crate) struct H3DataFrameLegReader(
    TcpLegReader<H3DataFrameReader<crate::transport::udp::quic::endpoint::RecvStream>>,
);

impl H3DataFrameLegReader {
    /// Wrap a relay-bidi QUIC `RecvStream` in a DATA-frame de-framer + buffered
    /// record reader.
    pub(crate) fn buffered(reader: crate::transport::udp::quic::endpoint::RecvStream) -> Self {
        Self(TcpLegReader::buffered(H3DataFrameReader::new(reader)))
    }
}

impl LegReader for H3DataFrameLegReader {
    async fn read_record_into(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        self.0.read_record_into(buf).await
    }

    async fn try_read_record_into(&mut self, buf: &mut Vec<u8>) -> Option<io::Result<()>> {
        self.0.try_read_record_into(buf).await
    }

    fn is_clean_close(&self, err: &io::Error) -> bool {
        self.0.is_clean_close(err)
    }

    fn at_record_boundary(&self) -> bool {
        self.0.at_record_boundary()
    }

    fn has_buffered_bytes(&self) -> bool {
        self.0.has_buffered_bytes()
    }

    async fn wait_record_start(&mut self) -> io::Result<()> {
        self.0.wait_record_start().await
    }

    fn requires_authenticated_eof(&self) -> bool {
        false
    }
}

/// QUIC-stream record-writer leg that frames each record batch as bounded HTTP/3
/// DATA frames (RFC 9114 §7.2.1) before writing to the reliable bidi QUIC
/// `SendStream`. Record bytes remain continuous across frame boundaries.
/// `shutdown` finishes the stream (no trailing frame).
pub(crate) struct H3DataFrameLegWriter(pub crate::transport::udp::quic::endpoint::SendStream);

impl LegWriter for H3DataFrameLegWriter {
    async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut remaining = bytes;
        loop {
            // Stage at most one bounded frame, preserving a single empty DATA
            // frame for an empty write as well.
            let (chunk, rest) = remaining.split_at(remaining.len().min(MAX_PAYLOAD_LEN));
            let (header, header_len) = encode_h3_data_frame_header(chunk.len());
            if chunk.is_empty() {
                AsyncWriteExt::write_all(&mut self.0, &header[..header_len]).await?;
            } else if chunk.len() <= H3_SMALL_FRAME_STACK_LIMIT {
                let mut stack = [0_u8; MAX_H3_FRAME_HEADER_LEN + H3_SMALL_FRAME_STACK_LIMIT];
                stack[..header_len].copy_from_slice(&header[..header_len]);
                stack[header_len..header_len + chunk.len()].copy_from_slice(chunk);
                AsyncWriteExt::write_all(&mut self.0, &stack[..header_len + chunk.len()]).await?;
            } else {
                AsyncWriteExt::write_all(&mut self.0, &header[..header_len]).await?;
                AsyncWriteExt::write_all(&mut self.0, chunk).await?;
            }
            if rest.is_empty() {
                break;
            }
            remaining = rest;
        }
        #[cfg(test)]
        QUIC_LEG_BYTES_WRITTEN.fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        AsyncWriteExt::shutdown(&mut self.0).await
    }

    fn requires_authenticated_eof(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use rand::{rngs::StdRng, SeedableRng};
    use tokio::io::AsyncReadExt;

    use crate::{
        crypto::session::{AeadCodec, KEY_LEN, NONCE_LEN},
        protocol::data::{DataRecordCodec, CLIENT_TO_SERVER_AAD},
        traffic::PaddingProfile,
        transport::udp::test_support::loopback_pair,
    };

    use super::*;

    #[test]
    fn tcp_leg_preserves_reset_as_an_error_and_fin_as_clean_close() {
        let reader = TcpLegReader::buffered(tokio::io::duplex(64).0);
        assert!(!reader.is_clean_close(&io::Error::from(io::ErrorKind::ConnectionReset)));
        assert!(reader.is_clean_close(&io::Error::from(io::ErrorKind::UnexpectedEof)));
    }

    #[tokio::test]
    async fn framed_leg_clean_close_requires_complete_records() {
        let record = b"\x17\x03\x03\0\x03abc";
        for tail_len in [0, 3, 5, 6] {
            let mut wire = record.to_vec();
            wire.extend_from_slice(&record[..tail_len]);
            let mut reader = TcpLegReader::buffered(wire.as_slice());
            let mut received = Vec::new();
            reader.read_record_into(&mut received).await.unwrap();
            assert_eq!(received, record);
            let err = reader
                .try_read_record_into(&mut received)
                .await
                .expect("reader reached EOF")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(reader.is_clean_close(&err), tail_len == 0);
        }
    }

    #[tokio::test]
    async fn tcp_leg_wait_record_start_distinguishes_boundary_partial_and_eof() {
        let record = b"\x17\x03\x03\0\x06abcdef";
        let (mut tx, rx) = tokio::io::duplex(64);
        let mut reader = TcpLegReader::buffered(rx);
        let mut received = Vec::new();
        assert!(reader.at_record_boundary());
        assert!(!reader.has_buffered_bytes());

        // Cancelling wait_record_start when nothing has arrived keeps clean boundary.
        assert!(
            tokio::time::timeout(Duration::from_millis(5), reader.wait_record_start())
                .await
                .is_err()
        );
        assert!(reader.at_record_boundary());
        assert!(!reader.has_buffered_bytes());

        // Partial header (1..4 bytes): right after wait_record_start — WITHOUT
        // calling try_read_record_into — at_record_boundary() MUST be false.
        tx.write_all(&record[..3]).await.unwrap();
        reader.wait_record_start().await.unwrap();
        assert!(reader.has_buffered_bytes());
        assert!(!reader.at_record_boundary());

        // Partial payload: still off boundary without needing try_read_record_into.
        tx.write_all(&record[3..7]).await.unwrap();
        assert!(reader.try_read_record_into(&mut received).await.is_none());
        assert!(reader.has_buffered_bytes());
        assert!(!reader.at_record_boundary());

        // Completing the record returns cleanly to the record boundary.
        tx.write_all(&record[7..]).await.unwrap();
        reader.read_record_into(&mut received).await.unwrap();
        assert_eq!(received, record);
        assert!(reader.at_record_boundary());
        assert!(!reader.has_buffered_bytes());

        // Complete record buffered via wait_record_start reports at_record_boundary() == true
        // and calling wait_record_start() again returns immediately without blocking.
        tx.write_all(record).await.unwrap();
        reader.wait_record_start().await.unwrap();
        assert!(reader.has_buffered_bytes());
        assert!(reader.at_record_boundary());
        reader.wait_record_start().await.unwrap();
        reader.read_record_into(&mut received).await.unwrap();
        assert_eq!(received, record);
        assert!(reader.at_record_boundary());

        // Complete record followed by a partial next record: boundary flips false
        // as soon as the complete front record is read out.
        let mut one_and_half = record.to_vec();
        one_and_half.extend_from_slice(&record[..4]);
        tx.write_all(&one_and_half).await.unwrap();
        reader.read_record_into(&mut received).await.unwrap();
        assert_eq!(received, record);
        assert!(reader.has_buffered_bytes());
        assert!(!reader.at_record_boundary());
        tx.write_all(&record[4..]).await.unwrap();
        reader.read_record_into(&mut received).await.unwrap();
        assert_eq!(received, record);
        assert!(reader.at_record_boundary());

        // Clean EOF at record boundary.
        drop(tx);
        let err = reader.wait_record_start().await.unwrap_err();
        assert!(reader.is_clean_close(&err));
    }

    #[tokio::test]
    async fn h3_stream_reader_rejects_invalid_frames_and_partial_fin() {
        for wire in [
            vec![1, 0],                // HEADERS after the business HEADERS boundary
            vec![0, 0x80, 0x10, 0, 1], // DATA length 1 MiB + 1
            vec![0x40],                // incomplete type varint
            vec![0, 0x40],             // incomplete length varint
            vec![0, 3, b'a'],          // incomplete payload
        ] {
            let mut reader = H3DataFrameReader::new(wire.as_slice());
            let mut received = Vec::new();
            let error = reader
                .read_to_end(&mut received)
                .await
                .expect_err("malformed H3 framing must not become a normal FIN");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "wire={wire:?}");
        }
        // Each byte cut through two nonminimal 8-byte varints and a DATA body
        // must fail; the empty stream and complete frame remain valid finishes.
        let wire = [
            0xc0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 3, b'a', b'b', b'c',
        ];
        for end in 1..wire.len() {
            let mut reader = H3DataFrameReader::new(&wire[..end]);
            assert_eq!(
                reader
                    .read_to_end(&mut Vec::new())
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        for (input, expected) in [
            (&wire[..0], b"".as_slice()),
            (&wire[..], b"abc"),
            (&[0, 0][..], b""),
        ] {
            let mut reader = H3DataFrameReader::new(input);
            let mut received = Vec::new();
            reader.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
        }
    }

    #[tokio::test]
    async fn h3_stream_truncated_tail_preserves_prior_records_but_is_not_clean_close() {
        for tail in [vec![0x40], vec![0, 0x40], vec![0, 3, b'x']] {
            let record = b"\x17\x03\x03\0\x03abc";
            let mut wire = vec![0, record.len() as u8];
            wire.extend_from_slice(record);
            wire.extend_from_slice(&tail);
            let mut reader = TcpLegReader::buffered(H3DataFrameReader::new(wire.as_slice()));
            let mut received = Vec::new();
            reader.read_record_into(&mut received).await.unwrap();
            assert_eq!(received, record);
            let error = reader.read_record_into(&mut received).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!reader.is_clean_close(&error));
        }
    }

    #[tokio::test]
    async fn h3_stream_real_quic_fin_rejects_truncated_framing_after_a_valid_record() {
        use tokio::io::AsyncWriteExt;

        let (_server_endpoint, _client_endpoint, client, server) = loopback_pair().await;
        for tail in [
            vec![],
            vec![0, 0],
            vec![0x40],
            vec![0, 0x40],
            vec![0, 3, b'x'],
        ] {
            let record = b"\x17\x03\x03\0\x03abc";
            let mut wire = vec![0, record.len() as u8];
            wire.extend_from_slice(record);
            wire.extend_from_slice(&tail);
            let (mut send, _recv) = client.open_bi();
            send.write_all(&wire).await.unwrap();
            send.finish();
            let (_send, recv) = server.accept_bi().await.unwrap();
            let mut reader = H3DataFrameLegReader::buffered(recv);
            let mut received = Vec::new();
            reader.read_record_into(&mut received).await.unwrap();
            assert_eq!(received, record);
            let error = tokio::time::timeout(
                Duration::from_secs(5),
                reader.read_record_into(&mut received),
            )
            .await
            .expect("QUIC FIN must resolve the pending frame")
            .unwrap_err();
            if tail.is_empty() || tail == [0, 0] {
                assert!(reader.is_clean_close(&error));
            } else {
                assert_eq!(error.kind(), io::ErrorKind::InvalidData, "tail={tail:?}");
                assert!(!reader.is_clean_close(&error));
            }
        }
    }

    // These functional cases transfer several MiB through the real QUIC stack.
    // Bound both halves together while allowing fully instrumented std/native
    // code to run. Report actual progress so a slow transfer and a stall remain
    // distinguishable; production transport deadlines are unchanged.
    const H3_LARGE_TRANSFER_WATCHDOG: Duration = Duration::from_secs(120);
    const H3_WRITER_CANCEL_WATCHDOG: Duration = Duration::from_secs(5);
    const H3_PRIOR_RECEIVE_BUDGET: Duration = Duration::from_secs(15);

    #[derive(Debug, Default)]
    struct H3TransferProgress {
        // Count only write_records calls that returned; an in-flight partial
        // write may already have delivered more bytes to the receiver.
        write_calls_completed: AtomicUsize,
        write_bytes_completed: AtomicUsize,
        received_bytes: AtomicUsize,
        records_received: AtomicUsize,
        bytes_completed_by_15s: AtomicUsize,
        records_completed_by_15s: AtomicUsize,
        last_read_event_ms: AtomicUsize,
        max_read_event_gap_ms: AtomicUsize,
        first_read_event_after_15s_ms: AtomicUsize,
        writer_completed_ms: AtomicUsize,
        reader_completed_ms: AtomicUsize,
        write_shutdown_completed: AtomicBool,
        eof_observed: AtomicBool,
    }

    impl H3TransferProgress {
        fn completed_write(&self, bytes: usize) {
            self.write_bytes_completed
                .fetch_add(bytes, Ordering::Relaxed);
            self.write_calls_completed.fetch_add(1, Ordering::Relaxed);
        }

        fn read_event(&self, bytes: usize, records: usize, elapsed: Duration) {
            let now = elapsed.as_millis() as usize;
            let previous = self.last_read_event_ms.swap(now, Ordering::Relaxed);
            self.max_read_event_gap_ms
                .fetch_max(now.saturating_sub(previous), Ordering::Relaxed);
            self.received_bytes.fetch_add(bytes, Ordering::Relaxed);
            self.records_received.fetch_add(records, Ordering::Relaxed);
            if elapsed <= H3_PRIOR_RECEIVE_BUDGET {
                self.bytes_completed_by_15s
                    .fetch_add(bytes, Ordering::Relaxed);
                self.records_completed_by_15s
                    .fetch_add(records, Ordering::Relaxed);
            } else {
                // Zero means no successful read/EOF after the old budget.
                let _ = self.first_read_event_after_15s_ms.compare_exchange(
                    0,
                    now,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
            }
        }

        fn observed_eof(&self, elapsed: Duration) {
            self.read_event(0, 0, elapsed);
            self.reader_completed_ms
                .store(elapsed.as_millis() as usize, Ordering::Relaxed);
            self.eof_observed.store(true, Ordering::Relaxed);
        }

        fn report(
            &self,
            fixture: &str,
            elapsed: Duration,
            expected_write_bytes: usize,
            received_unit: &str,
            outcomes: (&str, &str, bool),
        ) {
            use std::io::Write;

            let (writer_status, reader_status, timed_out) = outcomes;
            let read_idle_ms = (elapsed.as_millis() as usize)
                .saturating_sub(self.last_read_event_ms.load(Ordering::Relaxed));
            // A direct, bounded line remains visible in successful libtest
            // logs without enabling --nocapture for the entire sanitizer suite.
            writeln!(
                std::io::stderr().lock(),
                "H3 transfer {fixture}: elapsed_ms={} watchdog_ms={} timed_out={timed_out} \
                 writer_status={writer_status} reader_status={reader_status} \
                 expected_write_bytes={expected_write_bytes} received_unit={received_unit} \
                 read_idle_ms={read_idle_ms} {self:?}",
                elapsed.as_millis(),
                H3_LARGE_TRANSFER_WATCHDOG.as_millis(),
            )
            .expect("write H3 transfer diagnostics");
        }
    }

    fn h3_writer_status<T>(
        result: Option<&Result<io::Result<T>, tokio::task::JoinError>>,
    ) -> &'static str {
        match result {
            None => "result-unavailable",
            Some(Err(_)) => "task-error",
            Some(Ok(Err(_))) => "io-error",
            Some(Ok(Ok(_))) => "complete",
        }
    }

    fn h3_reader_status<T>(result: Option<&io::Result<T>>) -> &'static str {
        match result {
            None => "result-unavailable",
            Some(Err(_)) => "io-error",
            Some(Ok(_)) => "complete",
        }
    }

    // Preserve read_to_end's buffers, polling and waker. Observe only successful
    // reads; diagnostics must not add wakeups that could conceal a transport stall.
    struct H3ObservedReader<R> {
        inner: R,
        progress: Arc<H3TransferProgress>,
        started: Instant,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for H3ObservedReader<R> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let before = buf.filled().len();
            let result = Pin::new(&mut this.inner).poll_read(cx, buf);
            if matches!(&result, Poll::Ready(Ok(()))) {
                let n = buf.filled().len() - before;
                if n != 0 {
                    this.progress.read_event(n, 0, this.started.elapsed());
                }
            }
            result
        }
    }

    fn data_codec() -> DataRecordCodec {
        // Matched key+nonce_base on both seal and open sides; zero padding keeps
        // the wire bytes deterministic. CLIENT_TO_SERVER_AAD because we test the
        // opener (client) -> acceptor (server) direction.
        let padding = PaddingProfile::new(0, 0).unwrap();
        data_codec_with_padding(padding)
    }

    fn data_codec_with_padding(padding: PaddingProfile) -> DataRecordCodec {
        let key = [0x11_u8; KEY_LEN];
        let nonce = [0x22_u8; NONCE_LEN];
        DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD)
    }

    #[tokio::test]
    async fn h3_data_frame_writer_bounds_frames_and_preserves_empty_writes() {
        use crate::fingerprint::http3::{decode_frame, MAX_PAYLOAD_LEN};

        let (_server_endpoint, _client_endpoint, client_conn, server_conn) = loopback_pair().await;
        let lengths = [
            0,
            MAX_PAYLOAD_LEN - 1,
            MAX_PAYLOAD_LEN,
            MAX_PAYLOAD_LEN + 1,
            2 * MAX_PAYLOAD_LEN + 37,
        ];
        let expected_write_bytes = lengths.iter().sum();
        let progress = Arc::new(H3TransferProgress::default());
        let write_progress = progress.clone();
        let started = Instant::now();
        // Keep the writer's independent task/waker. The owned JoinSet aborts
        // it on panic, and the timeout path below explicitly aborts and joins.
        let mut opener = tokio::task::JoinSet::new();
        opener.spawn(async move {
            let (send, _recv) = client_conn.open_bi();
            let mut writer = H3DataFrameLegWriter(send);
            for len in lengths {
                let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                writer.write_records(&bytes).await?;
                write_progress.completed_write(bytes.len());
            }
            writer.shutdown().await?;
            write_progress
                .writer_completed_ms
                .store(started.elapsed().as_millis() as usize, Ordering::Relaxed);
            write_progress
                .write_shutdown_completed
                .store(true, Ordering::Relaxed);
            Ok::<_, io::Error>(client_conn)
        });
        let receive = async {
            let (_send, recv) = server_conn.accept_bi().await.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before DATA stream",
                )
            })?;
            let mut recv = H3ObservedReader {
                inner: recv,
                progress: progress.clone(),
                started,
            };
            let mut wire = Vec::new();
            recv.read_to_end(&mut wire).await?;
            progress.observed_eof(started.elapsed());
            Ok::<_, io::Error>(wire)
        };
        let transfer = tokio::time::timeout(H3_LARGE_TRANSFER_WATCHDOG, async {
            // join! retains the completed writer's Connection until the reader
            // finishes, preserving the original stream/connection lifetime.
            tokio::join!(opener.join_next(), receive)
        })
        .await;
        progress.report(
            "bounded-DATA-frames",
            started.elapsed(),
            expected_write_bytes,
            "H3-wire-bytes",
            (
                h3_writer_status(transfer.as_ref().ok().and_then(|(write, _)| write.as_ref())),
                h3_reader_status(transfer.as_ref().ok().map(|(_, read)| read)),
                transfer.is_err(),
            ),
        );
        if transfer.is_err() {
            opener.abort_all();
            tokio::time::timeout(H3_WRITER_CANCEL_WATCHDOG, async {
                while opener.join_next().await.is_some() {}
            })
            .await
            .expect("timed-out DATA writer must terminate");
        }
        let (write_result, wire) = transfer.expect("bounded DATA frames must arrive");
        let _client_conn = write_result
            .expect("writer task must remain owned")
            .unwrap()
            .expect("all batch sizes must be writable");
        let wire = wire.expect("DATA frame bytes must be readable");
        let mut remaining = wire.as_slice();
        for len in lengths {
            let mut offset = 0;
            loop {
                let (header, payload, consumed) = decode_frame(remaining).unwrap();
                let want = (len - offset).min(MAX_PAYLOAD_LEN);
                assert_eq!(header.frame_type, FRAME_TYPE_DATA);
                assert_eq!(header.len, want);
                assert!(payload
                    .iter()
                    .enumerate()
                    .all(|(i, &b)| b == ((offset + i) % 251) as u8));
                remaining = &remaining[consumed..];
                offset += want;
                if offset == len {
                    break;
                }
            }
        }
        assert!(
            remaining.is_empty(),
            "no extra DATA frame at an exact boundary"
        );
    }

    #[tokio::test]
    async fn h3_data_frame_leg_round_trips_heavily_padded_relay_batch() {
        use crate::{
            config::TrafficConfig, fingerprint::http3::MAX_PAYLOAD_LEN,
            protocol::data::RELAY_READ_BUFFER_TARGET,
        };

        let traffic = TrafficConfig {
            min_padding: 15359,
            max_padding: 15359,
            ..TrafficConfig::default()
        };
        traffic.validate().unwrap();
        let padding = PaddingProfile::from_config(traffic).unwrap();
        let mut seal = data_codec_with_padding(padding);
        let mut open = data_codec_with_padding(padding);
        let plaintext: Vec<u8> = (0..RELAY_READ_BUFFER_TARGET)
            .map(|i| (i % 251) as u8)
            .collect();
        let mut sealed = Vec::new();
        let records = seal
            .seal_chunks_into(&plaintext, &mut StdRng::seed_from_u64(12), &mut sealed)
            .unwrap();
        assert!(sealed.len() > 4 * MAX_PAYLOAD_LEN);
        // A frame boundary falls inside a record, so recovery must preserve the
        // continuous record byte stream across the writer's split.
        assert!(records.iter().any(|record| {
            record.range.start < MAX_PAYLOAD_LEN && record.range.end > MAX_PAYLOAD_LEN
        }));

        let (_server_endpoint, _client_endpoint, client_conn, server_conn) = loopback_pair().await;
        let expected_write_bytes = sealed.len();
        let progress = Arc::new(H3TransferProgress::default());
        let write_progress = progress.clone();
        let started = Instant::now();
        let mut opener = tokio::task::JoinSet::new();
        opener.spawn(async move {
            let (send, _recv) = client_conn.open_bi();
            let mut writer = H3DataFrameLegWriter(send);
            writer.write_records(&[]).await?;
            write_progress.completed_write(0);
            writer.write_records(&sealed).await?;
            write_progress.completed_write(sealed.len());
            writer.write_records(&[]).await?;
            write_progress.completed_write(0);
            writer.shutdown().await?;
            write_progress
                .writer_completed_ms
                .store(started.elapsed().as_millis() as usize, Ordering::Relaxed);
            write_progress
                .write_shutdown_completed
                .store(true, Ordering::Relaxed);
            Ok::<_, io::Error>(client_conn)
        });
        let receive = async {
            let (_send, recv) = server_conn.accept_bi().await.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before DATA stream",
                )
            })?;
            let mut reader = H3DataFrameLegReader::buffered(recv);
            let mut record = Vec::new();
            let mut recovered = Vec::new();
            for _ in records {
                reader.read_record_into(&mut record).await?;
                progress.read_event(record.len(), 1, started.elapsed());
                recovered.extend_from_slice(&open.open(&record).unwrap());
            }
            assert_eq!(recovered, plaintext);
            let err = reader.read_record_into(&mut record).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert!(reader.is_clean_close(&err));
            progress.observed_eof(started.elapsed());
            Ok::<_, io::Error>(())
        };
        let transfer = tokio::time::timeout(H3_LARGE_TRANSFER_WATCHDOG, async {
            tokio::join!(opener.join_next(), receive)
        })
        .await;
        progress.report(
            "heavily-padded-records",
            started.elapsed(),
            expected_write_bytes,
            "completed-TLS-record-bytes",
            (
                h3_writer_status(transfer.as_ref().ok().and_then(|(write, _)| write.as_ref())),
                h3_reader_status(transfer.as_ref().ok().map(|(_, read)| read)),
                transfer.is_err(),
            ),
        );
        if transfer.is_err() {
            opener.abort_all();
            tokio::time::timeout(H3_WRITER_CANCEL_WATCHDOG, async {
                while opener.join_next().await.is_some() {}
            })
            .await
            .expect("timed-out padded-record writer must terminate");
        }
        let (write_result, read_result) =
            transfer.expect("padded records must round-trip across DATA boundaries");
        let _client_conn = write_result
            .expect("writer task must remain owned")
            .unwrap()
            .expect("legal padding must not fail H3 framing");
        read_result.expect("padded records must round-trip across DATA boundaries");
    }

    /// Proves the H3 DATA-frame relay leg is a drop-in record carrier for the
    /// Leg seam: real sealed `DataRecordCodec` records round-trip byte-exact
    /// through `H3DataFrameLegWriter` -> `H3DataFrameLegReader`, and the mux
    /// batch-drain contract (`try_read_record_into`) holds over a DATA-framed
    /// `quinn::RecvStream` — it yields complete records in order when buffered
    /// and `None` (not a partial/garbage record) when nothing is yet available.
    #[tokio::test]
    async fn h3_leg_round_trips_sealed_records_and_batch_drains() {
        let (_server_endpoint, _client_endpoint, client_conn, server_conn) = loopback_pair().await;

        // The reader signals the opener once it has fully drained the stream, so
        // the opener holds `client_conn` alive across the read. NOTE: this
        // hand-rolled QUIC stack puts NO `Drop` on `Connection`/`SendStream`/
        // `RecvStream`, so dropping the last app-side handle is SILENT -- it does
        // NOT emit an application close or a RESET_STREAM. A dropped connection
        // instead lingers until the endpoint driver reaps it at the idle timeout;
        // explicit teardown is only via `Connection::close` or stream
        // `finish`/`reset`. Keeping the handle live simply keeps the connection
        // unambiguously present for the whole clean-finish read.
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        // quinn opens a bidi stream lazily: the acceptor only observes it once
        // the opener writes, so open + first write + accept must run together.
        let opener = tokio::spawn(async move {
            let (send, _recv) = client_conn.open_bi();
            let mut writer = H3DataFrameLegWriter(send);

            let mut seal = data_codec();
            let mut rng = StdRng::seed_from_u64(0x5EA1);

            // Phase 1: several multi-KB records, sealed and concatenated, then
            // written in one call (mirrors how the mux flushes a batch -> one DATA
            // frame holding multiple records).
            let payloads_phase1: Vec<Vec<u8>> = vec![
                vec![0xA1_u8; 1500],
                vec![0xB2_u8; 4096],
                b"short-control-frame".to_vec(),
                vec![0xC3_u8; 3000],
            ];
            let mut batch = Vec::new();
            for payload in &payloads_phase1 {
                batch.extend_from_slice(&seal.seal(payload, &mut rng).unwrap());
            }
            writer.write_records(&batch).await.unwrap();

            // Hand control back so the reader can fully drain phase 1 and then
            // observe a genuine would-block (empty stream) before phase 2.
            tokio::time::sleep(Duration::from_millis(150)).await;

            // Phase 2: a back-to-back burst written in one go, for the
            // try_read_record_into drain assertion on the reader side.
            let payloads_phase2: Vec<Vec<u8>> = vec![
                b"burst-0".to_vec(),
                vec![0xD4_u8; 200],
                b"burst-2".to_vec(),
                vec![0xE5_u8; 512],
                b"burst-4".to_vec(),
            ];
            let mut burst = Vec::new();
            for payload in &payloads_phase2 {
                burst.extend_from_slice(&seal.seal(payload, &mut rng).unwrap());
            }
            writer.write_records(&burst).await.unwrap();
            // Finish the stream so the reader sees a clean end after the burst.
            writer.shutdown().await.unwrap();

            // Keep `client_conn` (and the stream) alive until the reader is done.
            let _ = done_rx.await;
            (payloads_phase1, payloads_phase2)
        });

        let (server_send, server_recv) = server_conn.accept_bi().await.expect("accept_bi");
        // Keep the acceptor's send half alive for the stream's lifetime.
        let _server_send = server_send;
        let mut reader = H3DataFrameLegReader::buffered(server_recv);
        let mut open = data_codec();
        let mut buf = Vec::new();

        // Phase 1: blocking reads recover each record byte-exact (REPLACE
        // semantics: we reuse `buf` without clearing it ourselves).
        let payloads_phase1 = vec![
            vec![0xA1_u8; 1500],
            vec![0xB2_u8; 4096],
            b"short-control-frame".to_vec(),
            vec![0xC3_u8; 3000],
        ];
        for expected in &payloads_phase1 {
            reader.read_record_into(&mut buf).await.unwrap();
            let plaintext = open.open(&buf).unwrap();
            assert_eq!(&plaintext, expected, "phase-1 record must round-trip");
        }

        // Phase 1 is fully drained. With nothing buffered and nothing yet on the
        // wire, try_read_record_into MUST report would-block (None) — not block,
        // not a partial/garbage record.
        assert!(
            reader.try_read_record_into(&mut buf).await.is_none(),
            "try_read_record_into over a DATA-framed RecvStream must return None when no record is ready",
        );

        // Wait for the phase-2 burst to arrive, then opportunistically drain it
        // with the non-blocking path. The mux uses exactly this loop to batch an
        // already-arrived burst across the crypto pool.
        let phase2_expected: Vec<Vec<u8>> = vec![
            b"burst-0".to_vec(),
            vec![0xD4_u8; 200],
            b"burst-2".to_vec(),
            vec![0xE5_u8; 512],
            b"burst-4".to_vec(),
        ];
        let mut drained: Vec<Vec<u8>> = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while drained.len() < phase2_expected.len() {
            match reader.try_read_record_into(&mut buf).await {
                Some(result) => {
                    result.expect("try_read_record_into record");
                    drained.push(open.open(&buf).unwrap());
                }
                None => {
                    // Nothing buffered yet (the burst is still in flight): yield
                    // briefly and retry. A correct None must never desync the
                    // reader — the next try resumes cleanly.
                    if tokio::time::Instant::now() >= deadline {
                        panic!("phase-2 burst did not arrive within deadline");
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
        assert_eq!(
            drained, phase2_expected,
            "try_read_record_into must yield complete phase-2 records in order",
        );

        // After the burst is drained and the writer has finished the stream, the
        // try-path eventually surfaces the clean EOF (Some(Err(UnexpectedEof)))
        // rather than a partial record or a hang.
        let eof = loop {
            match reader.try_read_record_into(&mut buf).await {
                Some(result) => break result,
                None => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        };
        let err = eof.expect_err("clean stream finish must surface as an error, not a record");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        // Reader is done; release the opener so it may drop `client_conn`.
        let _ = done_tx.send(());
        let (writer_phase1, writer_phase2) = opener.await.expect("opener task");
        assert_eq!(writer_phase1, payloads_phase1);
        assert_eq!(writer_phase2, phase2_expected);
    }

    /// H3 DATA-frame relay leg: real sealed `DataRecordCodec` records must
    /// round-trip BYTE-EXACT through `H3DataFrameLegWriter` -> `H3DataFrameLegReader`
    /// when each writer batch is wrapped in its own DATA frame. Exercises the
    /// record/frame misalignment the design requires the de-framer to absorb:
    /// several records concatenated into ONE DATA frame, and records split across
    /// SEPARATE DATA frames, all recovered in order.
    #[tokio::test]
    async fn h3_data_frame_leg_round_trips_records_across_frame_boundaries() {
        let (_server_endpoint, _client_endpoint, client_conn, server_conn) = loopback_pair().await;
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let opener = tokio::spawn(async move {
            let (send, _recv) = client_conn.open_bi();
            let mut writer = H3DataFrameLegWriter(send);
            let mut seal = data_codec();
            let mut rng = StdRng::seed_from_u64(0xD474);

            let payloads: Vec<Vec<u8>> = vec![
                vec![0xA1; 1500],
                vec![0xB2; 4096],
                b"short-control-frame".to_vec(),
                vec![0xC3; 9000],
                b"tail".to_vec(),
            ];

            // Batch 1: three records concatenated into ONE DATA frame.
            let mut batch = Vec::new();
            for p in &payloads[..3] {
                batch.extend_from_slice(&seal.seal(p, &mut rng).unwrap());
            }
            writer.write_records(&batch).await.unwrap();

            // Batch 2 + 3: one record each, in their own DATA frames.
            for p in &payloads[3..] {
                let one = seal.seal(p, &mut rng).unwrap();
                writer.write_records(&one).await.unwrap();
            }
            writer.shutdown().await.unwrap();
            let _ = done_rx.await;
            payloads
        });

        let (server_send, server_recv) = server_conn.accept_bi().await.expect("accept_bi");
        let _server_send = server_send;
        let mut reader = H3DataFrameLegReader::buffered(server_recv);
        let mut open = data_codec();
        let mut buf = Vec::new();

        let expected: Vec<Vec<u8>> = vec![
            vec![0xA1; 1500],
            vec![0xB2; 4096],
            b"short-control-frame".to_vec(),
            vec![0xC3; 9000],
            b"tail".to_vec(),
        ];
        for want in &expected {
            reader.read_record_into(&mut buf).await.unwrap();
            assert_eq!(&open.open(&buf).unwrap(), want, "record must round-trip");
        }
        // After all records, the clean stream finish must surface as UnexpectedEof
        // (a clean close), NOT a partial record.
        let err = reader
            .read_record_into(&mut buf)
            .await
            .expect_err("clean finish surfaces as an error, not a record");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(reader.is_clean_close(&err));

        let _ = done_tx.send(());
        let payloads = opener.await.expect("opener task");
        assert_eq!(payloads, expected);
    }

    /// A `RESET_STREAM` mid-transfer must surface through the DATA-frame de-framer
    /// as `ConnectionReset` (a truncation), and `H3DataFrameLegReader::is_clean_close`
    /// must reject it — the DATA framing does not mask the truncation semantics.
    #[tokio::test]
    async fn h3_data_frame_leg_reset_is_truncation_not_clean_close() {
        let (_server_endpoint, _client_endpoint, client_conn, server_conn) = loopback_pair().await;
        let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel::<()>();

        let opener = tokio::spawn(async move {
            let (send, _recv) = client_conn.open_bi();
            let mut writer = H3DataFrameLegWriter(send);
            let mut seal = data_codec();
            let mut rng = StdRng::seed_from_u64(0x4E5E7);
            let good = seal.seal(b"first-and-only-record", &mut rng).unwrap();
            writer.write_records(&good).await.unwrap();
            let _ = proceed_rx.await;
            writer
                .0
                .reset(crate::transport::udp::quic::endpoint::VarInt::from_u32(0));
            tokio::time::sleep(Duration::from_millis(200)).await;
            client_conn
        });

        let (server_send, server_recv) = server_conn.accept_bi().await.expect("accept_bi");
        let _server_send = server_send;
        let mut reader = H3DataFrameLegReader::buffered(server_recv);
        let mut open = data_codec();
        let mut buf = Vec::new();

        reader
            .read_record_into(&mut buf)
            .await
            .expect("first record");
        assert_eq!(open.open(&buf).unwrap(), b"first-and-only-record");

        let _ = proceed_tx.send(());
        let err = reader
            .read_record_into(&mut buf)
            .await
            .expect_err("RESET_STREAM must surface as an error");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(
            !reader.is_clean_close(&err),
            "the H3 DATA-frame leg must NOT treat a RESET_STREAM as a clean close",
        );
        // No over-correction: a genuine clean finish stays clean on the H3 leg.
        assert!(reader.is_clean_close(&io::Error::from(io::ErrorKind::UnexpectedEof)));

        // TCP RST and QUIC RESET_STREAM both indicate truncated data.
        let tcp = TcpLegReader::buffered(tokio::io::duplex(64).0);
        assert!(
            !tcp.is_clean_close(&io::Error::from(io::ErrorKind::ConnectionReset)),
            "TCP resets must not become successful EOF",
        );

        let _ = opener.await;
    }

    /// A `LegWriter` whose `write_records` resolves to a caller-chosen result
    /// without touching any socket — lets the read-ahead helper tests drive the
    /// write/read race deterministically. An optional `gate` makes the write stay
    /// Pending until the gate is notified, so a test can force the READ arm to win
    /// the biased `select!` (the write is biased first, so it must pend to lose).
    struct MockWriter {
        write_result: io::Result<()>,
        written: Vec<u8>,
        gate: Option<std::sync::Arc<tokio::sync::Notify>>,
    }

    impl MockWriter {
        fn immediate(write_result: io::Result<()>) -> Self {
            Self {
                write_result,
                written: Vec::new(),
                gate: None,
            }
        }
        fn gated(write_result: io::Result<()>, gate: std::sync::Arc<tokio::sync::Notify>) -> Self {
            Self {
                write_result,
                written: Vec::new(),
                gate: Some(gate),
            }
        }
    }

    impl LegWriter for MockWriter {
        async fn write_records(&mut self, bytes: &[u8]) -> io::Result<()> {
            if let Some(gate) = self.gate.clone() {
                // Pend until released, so the read arm of the biased select wins.
                gate.notified().await;
            }
            self.written.extend_from_slice(bytes);
            // Clone the stored result (io::Error is not Clone, so map by kind).
            match &self.write_result {
                Ok(()) => Ok(()),
                Err(err) => Err(io::Error::new(err.kind(), err.to_string())),
            }
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The read-ahead helper MUST surface a write error immediately, even when the
    /// concurrent read never resolves — proving a failed peer write is not masked
    /// behind a blocked source read (the read future is cancelled on the error).
    #[tokio::test]
    async fn write_batch_read_ahead_surfaces_write_error_despite_blocked_read() {
        let mut writer =
            MockWriter::immediate(Err(io::Error::new(io::ErrorKind::BrokenPipe, "peer reset")));
        // A read that never completes: if the helper waited on it, this test would
        // hang and the timeout would fire.
        let never_read = std::future::pending::<io::Result<usize>>();

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            write_batch_with_read_ahead(&mut writer, b"sealed-records", never_read),
        )
        .await
        .expect("write error must return promptly, not wait on the blocked read");

        let err = result.expect_err("a write error must propagate");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    /// Happy path: the batch is written and the helper returns the read-ahead's
    /// byte count.
    #[tokio::test]
    async fn write_batch_read_ahead_returns_read_count_on_success() {
        let mut writer = MockWriter::immediate(Ok(()));
        let read = async { Ok::<usize, io::Error>(4096) };
        let n = write_batch_with_read_ahead(&mut writer, b"payload", read)
            .await
            .expect("happy path must succeed");
        assert_eq!(n, 4096, "must return the read-ahead byte count");
        assert_eq!(writer.written, b"payload", "the batch must be written");
    }

    /// Read-completes-first path (genuinely exercised): the write is GATED so it is
    /// Pending when the biased select first polls it, forcing the READ arm to win.
    /// The read fires the gate so the in-flight write can then complete with an
    /// error — which must still propagate ahead of the read's success.
    #[tokio::test]
    async fn write_batch_read_ahead_read_first_then_write_error_propagates() {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let mut writer = MockWriter::gated(
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
            gate.clone(),
        );
        // The read is ready, but it releases the write gate first, so the helper's
        // `write.await` in the read arm completes with the write error.
        let read = async move {
            gate.notify_one();
            Ok::<usize, io::Error>(10)
        };
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            write_batch_with_read_ahead(&mut writer, b"x", read),
        )
        .await
        .expect("must not hang")
        .expect_err("a write error must propagate even when the read won the race");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    /// Read-ERROR-first path: a read error must NOT cancel the in-flight write. The
    /// write is gated (so the read arm wins) and, once released, succeeds; the
    /// helper must finish that write (the batch is fully flushed) and only then
    /// surface the read error — preserving the serial loop's write-before-next-read
    /// invariant so a partially-flushed batch is never dropped.
    #[tokio::test]
    async fn write_batch_read_ahead_read_error_does_not_cancel_inflight_write() {
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        let mut writer = MockWriter::gated(Ok(()), gate.clone());
        // The read errors, but first releases the write gate so the write can run
        // to completion before the read error is surfaced.
        let read = async move {
            gate.notify_one();
            Err::<usize, io::Error>(io::Error::new(io::ErrorKind::ConnectionReset, "read reset"))
        };
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            write_batch_with_read_ahead(&mut writer, b"batch-bytes", read),
        )
        .await
        .expect("must not hang")
        .expect_err("the read error must surface after the write completes");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        // The crux: the batch was fully written before the read error returned —
        // proving the in-flight write was NOT cancelled by the read error.
        assert_eq!(
            writer.written, b"batch-bytes",
            "the in-flight write must complete (no dropped/partial batch) before a read error",
        );
    }

    #[tokio::test]
    async fn authenticated_eof_requirement_matches_tcp_vs_quic_legs() {
        let (_a, b) = tokio::io::duplex(64);
        let tcp_reader = TcpLegReader::buffered(b);
        assert!(tcp_reader.requires_authenticated_eof());

        let (_a2, b2) = tokio::io::duplex(64);
        let session_buffered = SessionLegReader::new(b2, None);
        assert!(session_buffered.requires_authenticated_eof());

        let (_a3, b3) = tokio::io::duplex(64);
        let session_window = SessionLegReader::new(b3, Some(2));
        assert!(session_window.requires_authenticated_eof());

        // Real TCP OwnedWriteHalf also requires authenticated EOF.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client_res, _server_res) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (_read_half, write_half) = client_res.unwrap().into_split();
        let tcp_writer = TcpLegWriter(write_half);
        assert!(tcp_writer.requires_authenticated_eof());

        // QUIC/H3 legs carry AEAD-authenticated stream FINs and override to false.
        let (_se, _ce, client, _server) = loopback_pair().await;
        let (send, recv) = client.open_bi();
        let h3_reader = H3DataFrameLegReader::buffered(recv);
        let h3_writer = H3DataFrameLegWriter(send);
        assert!(!h3_reader.requires_authenticated_eof());
        assert!(!h3_writer.requires_authenticated_eof());
    }

    #[test]
    fn h3_data_frame_header_matches_encode_frame_across_varint_boundaries() {
        for len in [
            0,
            1,
            63,
            64,
            2048,
            2049,
            16_383,
            16_384,
            262_128,
            MAX_PAYLOAD_LEN,
        ] {
            let (header, header_len) = encode_h3_data_frame_header(len);
            let payload = vec![0xab_u8; len.min(64)];
            let expected = crate::fingerprint::http3::encode_frame(FRAME_TYPE_DATA, &payload)
                .expect("encode_frame succeeds within MAX_PAYLOAD_LEN");
            if len <= 64 {
                assert_eq!(&header[..header_len], &expected[..expected.len() - len]);
            } else {
                let (frame_type, type_len) = read_stream_type(&header[..header_len]).unwrap();
                let (decoded_len, len_len) =
                    read_stream_type(&header[type_len..header_len]).unwrap();
                assert_eq!(frame_type, FRAME_TYPE_DATA);
                assert_eq!(decoded_len, len as u64);
                assert_eq!(type_len + len_len, header_len);
            }
        }
    }

    #[tokio::test]
    async fn h3_stream_reader_reads_exact_header_width_without_overread() {
        struct CountingReader<'a> {
            bytes: &'a [u8],
            pos: usize,
            polls: usize,
        }

        impl AsyncRead for CountingReader<'_> {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let this = self.get_mut();
                this.polls += 1;
                let take = (this.bytes.len() - this.pos).min(buf.remaining());
                buf.put_slice(&this.bytes[this.pos..this.pos + take]);
                this.pos += take;
                Poll::Ready(Ok(()))
            }
        }

        // Frame 1: 2-byte header (type=0, len=5), Frame 2: 3-byte header (type=0, len=64).
        let mut wire = crate::fingerprint::http3::encode_frame(FRAME_TYPE_DATA, b"hello").unwrap();
        let body2 = vec![0x5a_u8; 64];
        wire.extend_from_slice(
            &crate::fingerprint::http3::encode_frame(FRAME_TYPE_DATA, &body2).unwrap(),
        );

        let mut reader = H3DataFrameReader::new(CountingReader {
            bytes: &wire,
            pos: 0,
            polls: 0,
        });
        let mut out = [0_u8; 5];
        reader.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello");
        // 1 poll for the 2-byte header + 1 poll for the 5-byte payload (never touched frame 2).
        assert_eq!(reader.inner.polls, 2);
        assert_eq!(reader.inner.pos, 7);

        let mut out2 = vec![0_u8; 64];
        reader.read_exact(&mut out2).await.unwrap();
        assert_eq!(out2, body2);
        // Frame 2: 2 polls for the 3-byte header (2B + 1B) + 1 poll for payload.
        assert_eq!(reader.inner.polls, 5);
        assert_eq!(reader.inner.pos, wire.len());
    }
}
