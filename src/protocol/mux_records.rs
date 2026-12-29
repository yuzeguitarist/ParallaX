//! Fills records with mux frames. A frame never spans two records, so a record that ends
//! inside a Data frame ends that frame too and the next record starts another one.

use rand::Rng;

use super::{
    command::{MuxFrame, MuxFrameError, MuxFrameKind},
    data::DataRecordCodec,
};

/// How far a batch of frames has been written.
#[derive(Clone, Copy, Default)]
pub(crate) struct MuxFrameCursor {
    pub(crate) frame: usize,
    pub(crate) offset: usize,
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

/// A generic capacity rule: split an at-most-half-full final tail evenly over
/// the final two pieces. No producer/packet length or handshake bucket is used.
pub(crate) fn even_piece(remaining: usize, capacity: usize) -> usize {
    if remaining <= capacity {
        remaining
    } else if remaining - capacity <= capacity / 2 {
        remaining.div_ceil(2)
    } else {
        capacity
    }
}

/// Cuts a batch into `burst`, the sizes [`next_size`] takes from the back. `openings` is
/// what each stream has left of its [`crate::bursts::INITIAL_WINDOW`]; the streams in the
/// batch pay for the write.
pub(crate) fn cut_batch<'a, R: Rng + ?Sized>(
    codec: &DataRecordCodec,
    frames: &[MuxFrame],
    openings: impl Iterator<Item = (u32, &'a mut usize)>,
    rng: &mut R,
    burst: &mut Vec<usize>,
) -> Result<(), MuxFrameError> {
    let len = frames_len(frames, MuxFrameCursor::default())?;
    let young: Vec<&mut usize> = openings
        .filter(|(id, left)| **left > 0 && frames.iter().any(|frame| frame.stream_id == *id))
        .map(|(_, left)| left)
        .collect();
    let opening = young.iter().map(|left| **left).max().unwrap_or(0);
    codec.cut_burst(len, MuxFrame::encoded_len(0)?, opening, rng, burst);
    burst.reverse();
    let written = burst.iter().sum::<usize>().max(len);
    for left in young {
        *left = left.saturating_sub(written);
    }
    Ok(())
}

/// Takes the next record's size from the back of `burst`, the sizes a write was cut
/// into. The last record that can hold a frame holds all that is left, which the cut
/// could only estimate. The ones after it are too short for that and stay as recorded.
pub(crate) fn next_size(
    burst: &mut Vec<usize>,
    frames: &[MuxFrame],
    cursor: MuxFrameCursor,
    max: usize,
) -> Result<Option<usize>, MuxFrameError> {
    let Some(size) = burst.pop() else {
        return Ok(None);
    };
    let header_len = MuxFrame::encoded_len(0)?;
    if burst.iter().all(|&later| later <= header_len) {
        return Ok(Some(size.max(frames_len(frames, cursor)?).min(max)));
    }
    Ok(Some(size))
}

/// The encoded length of the frames after `cursor`.
pub(crate) fn frames_len(
    frames: &[MuxFrame],
    cursor: MuxFrameCursor,
) -> Result<usize, MuxFrameError> {
    let mut len = 0;
    for frame in &frames[cursor.frame..] {
        len += MuxFrame::encoded_len(frame.payload.len())?;
    }
    Ok(len - cursor.offset)
}

/// The Data bytes in front of `cursor`.
pub(crate) fn data_before(frames: &[MuxFrame], cursor: MuxFrameCursor) -> usize {
    let data = |frame: &&MuxFrame| frame.kind == MuxFrameKind::Data;
    let whole = frames[..cursor.frame].iter().filter(data);
    whole.map(|frame| frame.payload.len()).sum::<usize>() + cursor.offset
}

/// Appends frames to `out` until they take `size` bytes or run out, and returns how many
/// bytes they took. `piece` says how much of a run of Data goes in front of the record's
/// end. A frame other than Data cannot be cut: one that is longer than the whole record
/// makes the record longer, up to `max`.
pub(crate) fn fill_record(
    out: &mut Vec<u8>,
    frames: &[MuxFrame],
    cursor: &mut MuxFrameCursor,
    size: usize,
    max: usize,
    piece: impl Fn(usize, usize) -> usize,
) -> Result<usize, MuxFrameError> {
    let header_len = MuxFrame::encoded_len(0)?;
    let start = out.len();
    while let Some(frame) = frames.get(cursor.frame) {
        let used = out.len() - start;
        let room = size.saturating_sub(used);
        if frame.kind == MuxFrameKind::Data {
            let (run_end, run_bytes) = ready_mux_data_run(frames, *cursor)?;
            if run_bytes > 0 {
                if room <= header_len {
                    break;
                }
                let take = piece(run_bytes, room - header_len);
                encode_mux_data_piece(out, frames, cursor, take)?;
                if take < run_bytes {
                    break;
                }
                // Empty Data ACKs adjacent to real data share that Data frame.
                *cursor = MuxFrameCursor {
                    frame: run_end,
                    offset: 0,
                };
                continue;
            }
        }
        let frame_len = MuxFrame::encoded_len(frame.payload.len())?;
        if frame_len > room && (used > 0 || frame_len > max || size < header_len) {
            break;
        }
        frame.encode_into(out)?;
        cursor.frame += 1;
    }
    Ok(out.len() - start)
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, Rng, SeedableRng};

    use super::*;
    use crate::{
        bursts::{Bursts, INITIAL_WINDOW},
        protocol::data::max_plaintext_len,
    };

    /// Whatever the cut, every stream gets its bytes in order, a frame never spans two
    /// records, and no record exceeds the size it was given.
    #[test]
    fn a_cut_batch_carries_the_same_streams_in_whole_frames() {
        let mut rng = StdRng::seed_from_u64(7);
        let max = max_plaintext_len(0);
        let header = MuxFrame::encoded_len(0).unwrap();
        let kinds = [
            MuxFrameKind::Data,
            MuxFrameKind::Fin,
            MuxFrameKind::Open,
            MuxFrameKind::Datagram,
        ];
        const ASSOCIATION: u32 = 9;
        for _ in 0..4_000 {
            let frames: Vec<MuxFrame> = (0..rng.gen_range(1..9))
                .map(|_| {
                    let kind = kinds[rng.gen_range(0..6_usize).saturating_sub(2)];
                    let len = match kind {
                        MuxFrameKind::Data => {
                            rng.gen_range(0..max - header) >> rng.gen_range(0..12)
                        }
                        MuxFrameKind::Open => rng.gen_range(20..200),
                        MuxFrameKind::Datagram => rng.gen_range(1..1_400),
                        _ => 0,
                    };
                    MuxFrame {
                        stream_id: match kind {
                            MuxFrameKind::Datagram => ASSOCIATION,
                            _ => rng.gen_range(1..4),
                        },
                        kind,
                        payload: (0..len).map(|_| rng.gen()).collect(),
                    }
                })
                .collect();
            let mut cursor = MuxFrameCursor::default();
            let mut burst = Vec::new();
            let len = frames_len(&frames, cursor).unwrap();
            let opening = [0, INITIAL_WINDOW][rng.gen_range(0..2)];
            Bursts::client().cut(len, header, max, opening, &mut rng, &mut burst);
            burst.reverse();

            let mut received: Vec<(u32, MuxFrameKind, Vec<u8>)> = Vec::new();
            while cursor.frame < frames.len() || !burst.is_empty() {
                let size = next_size(&mut burst, &frames, cursor, max).unwrap();
                let mut record = Vec::new();
                let limit = size.unwrap_or(max);
                let len = fill_record(&mut record, &frames, &mut cursor, limit, max, usize::min);
                assert_eq!(len.unwrap(), record.len());
                let mut left = record.as_slice();
                while !left.is_empty() {
                    let (frame, used) = MuxFrame::decode_ref_prefix(left).unwrap();
                    left = &left[used..];
                    received.push((frame.stream_id, frame.kind, frame.payload.to_vec()));
                }
                assert!(
                    record.len() <= limit
                        || received.last().unwrap().1 == MuxFrameKind::Open
                        || received.last().unwrap().0 == ASSOCIATION,
                    "a record of {} for a size of {limit}",
                    record.len()
                );
            }

            // Data may be cut and joined; everything else arrives as it was.
            let joined = |sent: &mut dyn Iterator<Item = (u32, MuxFrameKind, Vec<u8>)>| {
                let mut out: Vec<(u32, MuxFrameKind, Vec<u8>)> = Vec::new();
                for (id, kind, payload) in sent {
                    match out.last_mut() {
                        Some(last)
                            if kind == MuxFrameKind::Data
                                && id != ASSOCIATION
                                && last.0 == id
                                && last.1 == kind =>
                        {
                            last.2.extend(payload)
                        }
                        _ => out.push((id, kind, payload)),
                    }
                }
                out
            };
            let sent = frames.iter().map(|f| match f.kind {
                MuxFrameKind::Datagram => (f.stream_id, MuxFrameKind::Data, f.payload.clone()),
                kind => (f.stream_id, kind, f.payload.clone()),
            });
            assert!(joined(&mut received.into_iter()) == joined(&mut sent.into_iter()));
        }
    }

    /// A stream grows its first writes, and all its padding together costs one window.
    #[test]
    fn a_stream_spends_one_window_of_padding_when_it_opens() {
        let mut codec = DataRecordCodec::new(
            crate::crypto::session::AeadCodec::new([1; 32], [2; 12]),
            crate::traffic::PaddingProfile::new(0, 0).unwrap(),
            crate::protocol::data::SERVER_TO_CLIENT_AAD,
        );
        codec.set_tls_in_tls_shaping(true);
        let mut rng = StdRng::seed_from_u64(11);
        let mut burst = Vec::new();
        let mut opened = 0;
        for _ in 0..200 {
            let mut left = [(1, INITIAL_WINDOW), (3, INITIAL_WINDOW)];
            let mut grown = 0;
            for write in 0..100 {
                let payload = vec![0; rng.gen_range(1..3_000)];
                let len = MuxFrame::encoded_len(payload.len()).unwrap();
                let frames = [MuxFrame {
                    stream_id: 1,
                    kind: MuxFrameKind::Data,
                    payload,
                }];
                let openings = left.iter_mut().map(|(id, left)| (*id, left));
                cut_batch(&codec, &frames, openings, &mut rng, &mut burst).unwrap();
                let padding = burst.iter().sum::<usize>() - len;
                if write == 0 {
                    opened += padding;
                }
                if padding > 32 + len / 32 + MuxFrame::encoded_len(0).unwrap() * burst.len() {
                    grown += padding;
                }
            }
            assert!(grown <= INITIAL_WINDOW, "{grown}");
            assert_eq!(left[0].1, 0, "a long stream uses its window up");
            assert_eq!(left[1].1, INITIAL_WINDOW, "an idle stream keeps its own");
        }
        assert!(opened / 200 > 1_000, "the first write grows");
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // Actual production arithmetic/state transitions. These do not model Tokio,
    // AEAD, OS writes or the complete encoder; wire-order tests cover encoding.
    #[kani::proof]
    fn data_piece_is_bounded_positive_and_balances_the_final_pair() {
        let remaining: usize = kani::any();
        let capacity: usize = kani::any();
        kani::assume(remaining > 0 && capacity > 0);
        let take = even_piece(remaining, capacity);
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
}
