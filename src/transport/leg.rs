//! Record legs. A `Leg` carries TLS-record-framed AEAD records; the relay/mux
//! loops read and write records through these traits and never see how the bytes
//! are buffered. A leg's close is not authenticated: a single-stream relay ends with
//! an AEAD-authenticated EOF record, and a mux stream with its Fin frame.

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
    /// only at a record boundary. A TCP RST is an error.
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
/// call).
pub(crate) trait LegWriter: Send {
    fn write_records(&mut self, bytes: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    fn shutdown(&mut self) -> impl Future<Output = io::Result<()>> + Send;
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
}

#[cfg(test)]
mod tests {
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
}
