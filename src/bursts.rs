//! How a browser and its server cut what they send into TLS records.
//!
//! An observer of a TLS connection sees the length of every record. A tunnel that puts
//! each write into one record shows the lengths of the TLS connections inside it, and
//! padding them to other lengths only trades one oddity for another. So a write is cut
//! the way Safari, or the server it talked to, cut a burst of about the same length: the
//! sizes come from a recorded burst picked at random. `ops/traffic-lab/bursts` made the
//! recordings, which hold record lengths and nothing else.

use std::sync::OnceLock;

use rand::Rng;

use crate::protocol::data::DATA_RECORD_OVERHEAD;

/// What a sender may have on its way before the first acknowledgement (RFC 6928), so a
/// write padded up to here still arrives in one trip.
///
/// The lengths of a TLS handshake inside the tunnel would show in the total of what goes
/// back and forth, however it is cut. So each direction of a stream may spend this much on
/// padding when it opens: its first writes become as long as any burst that Safari sends
/// within one window. After that a write keeps its length.
pub(crate) const INITIAL_WINDOW: usize = 10 * 1460;

/// Recorded bursts, shortest first.
pub(crate) struct Bursts {
    /// Plaintext each record holds, burst after burst.
    sizes: Vec<u16>,
    /// Where each burst ends in `sizes`.
    ends: Vec<u32>,
    /// What each burst holds.
    totals: Vec<u32>,
}

impl Bursts {
    /// A write picks among the bursts in reach of its length, or among this many on
    /// either side where the recordings are sparse.
    const NEIGHBOURS: usize = 8;

    /// What Safari sends.
    pub(crate) fn client() -> &'static Self {
        static TABLE: OnceLock<Bursts> = OnceLock::new();
        TABLE.get_or_init(|| Self::parse(include_str!("bursts/client.txt")))
    }

    /// What the servers it talked to send.
    pub(crate) fn server() -> &'static Self {
        static TABLE: OnceLock<Bursts> = OnceLock::new();
        TABLE.get_or_init(|| Self::parse(include_str!("bursts/server.txt")))
    }

    fn parse(text: &str) -> Self {
        let mut table = Self {
            sizes: Vec::new(),
            ends: Vec::new(),
            totals: Vec::new(),
        };
        for line in text.lines() {
            let start = table.sizes.len();
            for run in line.split(' ') {
                let (length, count) = run.split_once('*').unwrap_or((run, "1"));
                let length: usize = length.parse().expect("a recorded record length");
                let count: usize = count.parse().expect("a recorded run length");
                let size = (length - DATA_RECORD_OVERHEAD) as u16;
                table.sizes.extend(std::iter::repeat_n(size, count));
            }
            let total = table.sizes[start..]
                .iter()
                .map(|&size| u32::from(size))
                .sum();
            table.ends.push(table.sizes.len() as u32);
            table.totals.push(total);
        }
        table
    }

    /// Padding a write of `len` bytes may cost. `opening` is what is left of its stream's
    /// [`INITIAL_WINDOW`].
    fn padding_budget(len: usize, opening: usize) -> usize {
        (32 + len / 32).max(opening.saturating_sub(len))
    }

    /// Fills `out` with the plaintext sizes of the records that carry a write of `len`
    /// bytes, none above `max`. A record that starts inside a frame repeats that frame's
    /// header of `header` bytes, and one that holds no more than a header is all padding.
    ///
    /// Leaves `out` empty for a write longer than any recorded burst. That is a bulk
    /// transfer, which fills its records.
    pub(crate) fn cut<R: Rng + ?Sized>(
        &self,
        len: usize,
        header: usize,
        max: usize,
        opening: usize,
        rng: &mut R,
        out: &mut Vec<usize>,
    ) {
        out.clear();
        let bursts = self.totals.len();
        if self
            .totals
            .last()
            .is_none_or(|&longest| len > longest as usize)
        {
            return;
        }
        let budget = Self::padding_budget(len, opening);
        let at = self.totals.partition_point(|&total| (total as usize) < len);
        let to = self
            .totals
            .partition_point(|&total| total as usize <= len + budget);
        let reach = if to - at >= Self::NEIGHBOURS {
            at..to
        } else {
            at.saturating_sub(Self::NEIGHBOURS)..(at + Self::NEIGHBOURS).min(bursts)
        };
        let pick = rng.gen_range(reach);
        let start = pick.checked_sub(1).map_or(0, |before| self.ends[before]);
        let burst = &self.sizes[start as usize..self.ends[pick] as usize];
        out.extend(burst.iter().map(|&size| usize::from(size).min(max)));

        // The recorded burst was about as long, not exactly. Its longest record is the
        // body of a request or response, whose length says nothing, so that one takes the
        // difference.
        loop {
            let (mut holds, mut body) = (header, 0);
            for (index, &size) in out.iter().enumerate() {
                if size > header {
                    holds += size - header;
                }
                if size > out[body] {
                    body = index;
                }
            }
            if holds >= len && holds - len <= budget {
                return;
            }
            let mut rest = (out[body].max(header) + len).saturating_sub(holds);
            if rest <= header && out.len() > 1 {
                out.remove(body);
                continue;
            }
            let mut records = Vec::new();
            while rest > max {
                records.push(max);
                rest = rest - max + header;
            }
            records.push(rest);
            out.splice(body..=body, records);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;
    use crate::protocol::{command::MuxFrame, data::max_plaintext_len};

    fn holds(sizes: &[usize], header: usize) -> usize {
        let inside = sizes.iter().map(|size| size.saturating_sub(header));
        header + inside.sum::<usize>()
    }

    #[test]
    fn every_write_fits_its_records_and_padding_stays_in_budget() {
        let mut rng = StdRng::seed_from_u64(1);
        let mut sizes = Vec::new();
        let frame = MuxFrame::encoded_len(0).unwrap();
        for table in [Bursts::client(), Bursts::server()] {
            assert!(table.totals.is_sorted());
            for header in [0, frame] {
                for max in [max_plaintext_len(0), max_plaintext_len(1500)] {
                    for _ in 0..20_000 {
                        let longest = *table.totals.last().unwrap() as usize;
                        let longest = longest >> rng.gen_range(0..12);
                        let len = rng.gen_range(header + 1..=longest);
                        let opening = [0, rng.gen_range(0..=INITIAL_WINDOW)][rng.gen_range(0..2)];
                        table.cut(len, header, max, opening, &mut rng, &mut sizes);
                        assert!(sizes.iter().all(|&size| size <= max), "{len}: {sizes:?}");
                        let spare = holds(&sizes, header).checked_sub(len);
                        let budget = Bursts::padding_budget(len, opening);
                        assert!(
                            spare.is_some_and(|spare| spare <= budget),
                            "{len} with headers of {header}: {sizes:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_write_longer_than_any_recording_keeps_full_records() {
        let mut rng = StdRng::seed_from_u64(2);
        let mut sizes = vec![1];
        let max = max_plaintext_len(0);
        Bursts::server().cut(1 << 20, 13, max, INITIAL_WINDOW, &mut rng, &mut sizes);
        assert!(sizes.is_empty());
    }

    /// The point of the table: a tunnelled ClientHello leaves as several requests, not as
    /// the one long record that no browser sends.
    #[test]
    fn a_client_hello_leaves_as_request_sized_records() {
        let mut rng = StdRng::seed_from_u64(3);
        let mut sizes = Vec::new();
        let writes = 2_000;
        let alone = (0..writes)
            .filter(|_| {
                let max = max_plaintext_len(0);
                Bursts::client().cut(1_700, 13, max, 0, &mut rng, &mut sizes);
                sizes.len() == 1
            })
            .count();
        let recorded = Bursts::client();
        let near = |total: u32| (1_700..=1_785).contains(&total);
        let reached = recorded.totals.iter().filter(|&&total| near(total)).count();
        let single = (0..recorded.totals.len())
            .filter(|&at| near(recorded.totals[at]))
            .filter(|&at| recorded.ends[at] - recorded.ends[at - 1] == 1)
            .count();
        let (alone, single) = (alone as f64 / writes as f64, single as f64 / reached as f64);
        assert!(
            (alone - single).abs() < 0.05,
            "{alone} of ours, {single} of Safari's"
        );
    }
}
