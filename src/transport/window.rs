//! One receive buffer that lends out whole TLS records in place.
//!
//! The copying record reader moves every record from a read buffer into a record
//! buffer, and a batch of records through two more. A window receives straight
//! into the buffer its records are later opened in, so a record's bytes are
//! copied only by the kernel. The embedded client's constrained profile uses it:
//! that profile opens records on the reading task, which is also why a window
//! never hands records to the crypto pool.

use std::io;

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::tcp::OwnedReadHalf,
};

use super::leg::LegReader;
use crate::protocol::data::OUTER_TLS_RECORD_LIMIT;
use crate::tls::record::{parse_header, MAX_TLS_RECORD_PAYLOAD, TLS_HEADER_LEN};
use crate::util::wipe::WipeOnDrop;

/// Largest record [`parse_header`] accepts; a window always has room for one.
const MAX_RECORD_LEN: usize = TLS_HEADER_LEN + MAX_TLS_RECORD_PAYLOAD + 256;
/// Wire length of a full data record, the size bulk traffic arrives in.
const BULK_RECORD_LEN: usize = TLS_HEADER_LEN + OUTER_TLS_RECORD_LIMIT;
/// About one network segment, the least a link delivers at once.
const SEGMENT_LEN: usize = 1400;

/// Received bytes, split into whole records on demand.
///
/// A complete record never moves. The unfinished record at the end moves to the
/// front when the next read starts, which is also when the space of the records
/// already lent out is reused.
pub(crate) struct RecordWindow {
    buf: WipeOnDrop,
    start: usize,
    end: usize,
}

impl RecordWindow {
    /// A window that receives up to `bulk_records` full records in one read.
    pub(crate) fn new(bulk_records: usize) -> Self {
        Self {
            buf: WipeOnDrop::new(vec![0; Self::byte_len(bulk_records)]),
            start: 0,
            end: 0,
        }
    }

    /// Size of the buffer behind [`Self::new`].
    pub(crate) fn byte_len(bulk_records: usize) -> usize {
        (bulk_records * BULK_RECORD_LEN).max(MAX_RECORD_LEN)
    }

    /// Length of the record at the front, once its header has arrived.
    fn front_len(&self) -> io::Result<Option<usize>> {
        let held = &self.buf[self.start..self.end];
        if held.len() < TLS_HEADER_LEN {
            return Ok(None);
        }
        parse_header(held)
            .map(|header| Some(header.total_len))
            .map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid TLS record header: {err}"),
                )
            })
    }

    pub(crate) fn holds_record(&self) -> io::Result<bool> {
        Ok(self
            .front_len()?
            .is_some_and(|len| self.end - self.start >= len))
    }

    /// Lends out the next whole record, or `None` when the rest is unfinished.
    pub(crate) fn next_record(&mut self) -> io::Result<Option<&mut [u8]>> {
        match self.front_len()? {
            Some(len) if self.end - self.start >= len => {
                let at = self.start;
                self.start += len;
                Ok(Some(&mut self.buf[at..at + len]))
            }
            _ => Ok(None),
        }
    }

    /// Whether no byte of an unfinished record is held.
    pub(crate) fn at_record_boundary(&self) -> bool {
        self.start == self.end
    }

    /// How many more bytes make the next read worth a wakeup: those that complete
    /// the unfinished record at the front, or any byte when one more network
    /// segment could complete it.
    fn wanted(&self) -> io::Result<usize> {
        let missing = self
            .front_len()?
            .map_or(0, |len| len - (self.end - self.start));
        Ok(if missing > SEGMENT_LEN { missing } else { 1 })
    }

    /// Moves the unfinished record to the front and returns where the next read
    /// should land. The space ends on a record boundary if full records follow,
    /// so a bulk stream leaves no unfinished record to move.
    fn spare(&mut self) -> io::Result<&mut [u8]> {
        self.buf.copy_within(self.start..self.end, 0);
        self.end -= self.start;
        self.start = 0;
        let rest = self.front_len()?.map_or(0, |len| len - self.end);
        let room = self.buf.len() - self.end;
        let whole = (room - rest) / BULK_RECORD_LEN * BULK_RECORD_LEN;
        let end = if rest + whole == 0 {
            self.buf.len()
        } else {
            self.end + rest + whole
        };
        Ok(&mut self.buf[self.end..end])
    }
}

/// Where a window receives from.
pub(crate) trait WindowSource: AsyncRead + Unpin + Send {
    /// Asks the source to become readable only once `bytes` are waiting, or the
    /// stream has ended. A mobile link delivers a full record in several bursts,
    /// and no byte of it can be used before the last one: without this the reader
    /// wakes for every burst. A source that cannot wait may ignore it; one that
    /// fails to change its threshold must say so, since a shorter record could
    /// then wait under the old one forever.
    fn wait_for(&self, _bytes: usize) -> io::Result<()> {
        Ok(())
    }
}

impl WindowSource for OwnedReadHalf {
    fn wait_for(&self, bytes: usize) -> io::Result<()> {
        super::tcp::set_read_threshold(self.as_ref(), bytes)
    }
}

/// A record leg that receives into a [`RecordWindow`].
pub(crate) struct WindowLegReader<R> {
    reader: R,
    window: RecordWindow,
    /// What the source was last asked to wait for.
    waiting_for: usize,
}

impl<R> WindowLegReader<R> {
    pub(crate) fn new(reader: R, bulk_records: usize) -> Self {
        Self {
            reader,
            window: RecordWindow::new(bulk_records),
            waiting_for: 1,
        }
    }
}

impl<R> WindowLegReader<R>
where
    R: WindowSource,
{
    fn copy_out(&mut self, buf: &mut Vec<u8>) -> io::Result<bool> {
        let Some(record) = self.window.next_record()? else {
            return Ok(false);
        };
        buf.clear();
        buf.extend_from_slice(record);
        Ok(true)
    }
}

impl<R> LegReader for WindowLegReader<R>
where
    R: WindowSource,
{
    async fn read_record_into(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        self.fill_window().await?;
        self.copy_out(buf).map(|_| ())
    }

    async fn try_read_record_into(&mut self, buf: &mut Vec<u8>) -> Option<io::Result<()>> {
        match self.copy_out(buf) {
            Ok(true) => Some(Ok(())),
            Ok(false) => None,
            Err(err) => Some(Err(err)),
        }
    }

    fn is_clean_close(&self, err: &io::Error) -> bool {
        self.window.at_record_boundary()
            && matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::BrokenPipe
            )
    }

    fn at_record_boundary(&self) -> bool {
        self.window.at_record_boundary() || self.window.holds_record().unwrap_or(false)
    }

    fn has_buffered_bytes(&self) -> bool {
        !self.window.at_record_boundary()
    }

    async fn wait_record_start(&mut self) -> io::Result<()> {
        if self.has_buffered_bytes() {
            return Ok(());
        }
        if self.waiting_for != 1 {
            self.reader.wait_for(1)?;
            self.waiting_for = 1;
        }
        let n = self.reader.read(self.window.spare()?).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS record stream ended",
            ));
        }
        self.window.end += n;
        Ok(())
    }

    fn window(&mut self) -> Option<&mut RecordWindow> {
        Some(&mut self.window)
    }

    // Cancel-safe: received bytes are counted in `end` as soon as a read returns
    // them, and nothing else changes across an await.
    async fn fill_window(&mut self) -> io::Result<()> {
        while !self.window.holds_record()? {
            // Must also shrink back to one byte between records: the next record
            // may be shorter than what the last one waited for.
            let wanted = self.window.wanted()?;
            if wanted != self.waiting_for {
                self.reader.wait_for(wanted)?;
                self.waiting_for = wanted;
            }
            let n = self.reader.read(self.window.spare()?).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS record stream ended",
                ));
            }
            self.window.end += n;
        }
        Ok(())
    }
}

#[cfg(test)]
impl WindowSource for tokio::io::DuplexStream {}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    fn record(len: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0x17, 3, 3];
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend((0..len).map(|i| seed ^ (i % 251) as u8));
        out
    }

    async fn collect(mut leg: WindowLegReader<tokio::io::DuplexStream>) -> (Vec<Vec<u8>>, bool) {
        let mut seen = Vec::new();
        loop {
            match leg.fill_window().await {
                Ok(()) => {
                    while let Some(record) = leg.window().unwrap().next_record().unwrap() {
                        seen.push(record.to_vec());
                        // An opened record is overwritten in place; its
                        // neighbours must not notice.
                        record.fill(0xee);
                    }
                }
                Err(err) => return (seen, leg.is_clean_close(&err)),
            }
        }
    }

    #[tokio::test]
    async fn records_survive_every_split_of_the_stream() {
        let records = [
            record(1, 1),
            record(OUTER_TLS_RECORD_LIMIT, 2),
            record(0, 3),
            record(MAX_TLS_RECORD_PAYLOAD + 256, 4),
            record(700, 5),
            record(OUTER_TLS_RECORD_LIMIT, 6),
            record(OUTER_TLS_RECORD_LIMIT, 7),
        ];
        let wire = records.concat();
        for bulk_records in [1, 2, 4] {
            for step in [1, 4, 5, 6, 997, 16_406, 40_000, wire.len()] {
                let (mut tx, rx) = tokio::io::duplex(wire.len());
                let reader = tokio::spawn(collect(WindowLegReader::new(rx, bulk_records)));
                for part in wire.chunks(step) {
                    tx.write_all(part).await.unwrap();
                    tokio::task::yield_now().await;
                }
                drop(tx);
                let (seen, clean) = reader.await.unwrap();
                assert_eq!(seen, records, "window of {bulk_records}, step {step}");
                assert!(clean);
            }
        }
    }

    #[tokio::test]
    async fn a_cut_record_is_not_a_clean_close() {
        let wire = record(300, 9);
        for cut in [1, TLS_HEADER_LEN, 200] {
            let (mut tx, rx) = tokio::io::duplex(1024);
            tx.write_all(&wire[..cut]).await.unwrap();
            drop(tx);
            let (seen, clean) = collect(WindowLegReader::new(rx, 1)).await;
            assert!(seen.is_empty());
            assert!(!clean, "cut after {cut} bytes");
        }
    }

    #[tokio::test]
    async fn a_cancelled_wait_keeps_received_bytes() {
        let wire = record(5000, 11);
        let (mut tx, rx) = tokio::io::duplex(16 * 1024);
        let mut leg = WindowLegReader::new(rx, 1);
        tx.write_all(&wire[..1234]).await.unwrap();
        let cancelled =
            tokio::time::timeout(std::time::Duration::from_millis(5), leg.fill_window()).await;
        assert!(cancelled.is_err());
        tx.write_all(&wire[1234..]).await.unwrap();
        leg.fill_window().await.unwrap();
        assert_eq!(leg.window().unwrap().next_record().unwrap().unwrap(), wire);
    }

    #[tokio::test]
    async fn an_oversized_header_is_rejected_before_it_needs_room() {
        let (mut tx, rx) = tokio::io::duplex(64);
        tx.write_all(&[0x17, 3, 3, 0xff, 0xff]).await.unwrap();
        let err = WindowLegReader::new(rx, 1).fill_window().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_bulk_stream_is_read_to_record_boundaries() {
        let wire = [
            record(OUTER_TLS_RECORD_LIMIT, 1),
            record(OUTER_TLS_RECORD_LIMIT, 2),
        ]
        .concat();
        let (mut tx, rx) = tokio::io::duplex(2 * wire.len());
        tx.write_all(&wire.repeat(2)).await.unwrap();
        let mut leg = WindowLegReader::new(rx, 2);
        leg.fill_window().await.unwrap();
        assert_eq!(leg.window.end, wire.len());
    }

    #[tokio::test]
    async fn window_leg_tracks_record_boundary_across_partial_reads() {
        let wire = record(300, 17);
        let (mut tx, rx) = tokio::io::duplex(2048);
        let mut leg = WindowLegReader::new(rx, 2);
        assert!(leg.at_record_boundary());
        assert!(!leg.has_buffered_bytes());

        // Cancelling wait_record_start before any byte arrives keeps clean boundary.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), leg.wait_record_start())
                .await
                .is_err()
        );
        assert!(leg.at_record_boundary());
        assert!(!leg.has_buffered_bytes());

        // Partial TLS header (1..4 bytes): off boundary right after wait_record_start.
        tx.write_all(&wire[..3]).await.unwrap();
        leg.wait_record_start().await.unwrap();
        assert!(leg.has_buffered_bytes());
        assert!(!leg.at_record_boundary());

        // Partial payload: still off boundary.
        tx.write_all(&wire[3..32]).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(5), leg.fill_window())
                .await
                .is_err()
        );
        assert!(leg.has_buffered_bytes());
        assert!(!leg.at_record_boundary());
        assert!(!leg.window().unwrap().holds_record().unwrap());

        tx.write_all(&wire[32..]).await.unwrap();
        leg.fill_window().await.unwrap();
        assert!(leg.at_record_boundary());
        assert_eq!(leg.window().unwrap().next_record().unwrap().unwrap(), wire);
        assert!(leg.at_record_boundary());
        assert!(!leg.has_buffered_bytes());

        // Complete record arriving inside wait_record_start reports at_record_boundary() == true
        // and a repeated wait_record_start() must return Ok(()) without panicking or blocking.
        tx.write_all(&wire).await.unwrap();
        leg.wait_record_start().await.unwrap();
        assert!(leg.has_buffered_bytes());
        assert!(leg.at_record_boundary());
        leg.wait_record_start().await.unwrap();
        assert_eq!(leg.window().unwrap().next_record().unwrap().unwrap(), wire);
        assert!(leg.at_record_boundary());

        // Complete record + partial next record in one fill: after consuming the
        // first record, at_record_boundary() must flip false for the trailing tail.
        let mut one_and_half = wire.clone();
        one_and_half.extend_from_slice(&wire[..40]);
        tx.write_all(&one_and_half).await.unwrap();
        leg.fill_window().await.unwrap();
        assert_eq!(leg.window().unwrap().next_record().unwrap().unwrap(), wire);
        assert!(leg.has_buffered_bytes());
        assert!(!leg.at_record_boundary());
        tx.write_all(&wire[40..]).await.unwrap();
        leg.fill_window().await.unwrap();
        assert_eq!(leg.window().unwrap().next_record().unwrap().unwrap(), wire);
        assert!(leg.at_record_boundary());

        drop(tx);
        let err = leg.wait_record_start().await.unwrap_err();
        assert!(leg.is_clean_close(&err));
    }

    /// A record that arrives in many bursts wakes the reader about once, and a
    /// short record or the end of the stream still gets through right after it.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn a_record_in_many_bursts_wakes_the_reader_once() {
        use std::{
            pin::Pin,
            sync::{
                atomic::{AtomicUsize, Ordering},
                Arc,
            },
            task::{Context, Poll},
            time::Duration,
        };
        use tokio::{
            io::ReadBuf,
            net::{TcpListener, TcpStream},
            time::{sleep, timeout},
        };

        struct Counted(OwnedReadHalf, Arc<AtomicUsize>);
        impl AsyncRead for Counted {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.1.fetch_add(1, Ordering::Relaxed);
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        impl WindowSource for Counted {
            fn wait_for(&self, bytes: usize) -> io::Result<()> {
                self.0.wait_for(bytes)
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (mut tx, polls) = (tx.unwrap(), Arc::new(AtomicUsize::new(0)));
        tx.set_nodelay(true).unwrap();
        let (read, _write) = rx.unwrap().0.into_split();
        let mut leg = WindowLegReader::new(Counted(read, Arc::clone(&polls)), 4);

        let bulk = record(OUTER_TLS_RECORD_LIMIT, 1);
        let reader = tokio::spawn(async move {
            let mut lens = Vec::new();
            while timeout(Duration::from_secs(10), leg.fill_window())
                .await
                .expect("a waiting record must wake the reader")
                .is_ok()
            {
                while let Some(record) = leg.window().unwrap().next_record().unwrap() {
                    lens.push(record.len());
                }
            }
            lens
        });
        for burst in bulk.chunks(1000) {
            tx.write_all(burst).await.unwrap();
            sleep(Duration::from_millis(2)).await;
        }
        let polls = polls.load(Ordering::Relaxed);
        assert!(polls <= 8, "{polls} polls for 17 bursts of one record");
        let short = record(40, 2);
        tx.write_all(&short).await.unwrap();
        sleep(Duration::from_millis(20)).await;
        // A record cut short by the end of the stream must not wait for its rest.
        tx.write_all(&bulk[..3000]).await.unwrap();
        tx.shutdown().await.unwrap();
        assert_eq!(reader.await.unwrap(), [bulk.len(), short.len()]);
    }

    /// A short record can arrive while the reader still waits under the threshold
    /// it set for a longer one. Lowering the threshold must wake it by itself.
    #[cfg(target_vendor = "apple")]
    #[tokio::test]
    async fn lowering_the_threshold_wakes_a_reader_whose_bytes_are_waiting() {
        use std::time::Duration;
        use tokio::{
            io::AsyncReadExt,
            net::{TcpListener, TcpStream},
            time::{sleep, timeout},
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let mut tx = tx.unwrap();
        tx.set_nodelay(true).unwrap();
        let (mut read, _write) = rx.unwrap().0.into_split();
        let mut buf = [0; 4096];
        read.wait_for(4096).unwrap();
        tx.write_all(&[7; 500]).await.unwrap();
        sleep(Duration::from_millis(20)).await;
        assert!(
            timeout(Duration::from_millis(50), read.read(&mut buf))
                .await
                .is_err(),
            "500 bytes stay under a 4096-byte threshold"
        );
        read.wait_for(1).unwrap();
        let n = timeout(Duration::from_secs(1), read.read(&mut buf))
            .await
            .expect("lowering the threshold must wake the reader")
            .unwrap();
        assert_eq!(n, 500);
    }
}
