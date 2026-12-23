//! QUIC frame codec (RFC 9000 §19), clean-room, pruned to the frames the relay
//! actually sends or receives.
//!
//! Decoded frames borrow their variable-length payloads (CRYPTO/STREAM data,
//! tokens, reason phrases, connection ids) from the input buffer — the caller
//! copies into reassembly/flow state only what it keeps. [`Iter`] walks a packet
//! payload lazily; each [`Frame`] also encodes itself.
//!
//! Out of scope (never on ParallaX's wire): DATAGRAM (0x30/0x31, datagrams are
//! disabled), ACK_FREQUENCY / IMMEDIATE_ACK. An unknown frame type is a decode
//! error rather than being skipped.
//!
//! SECURITY INVARIANT — this parser only ever sees frames from a TERMINATED
//! ParallaX<->ParallaX tunnel (a [`super::conn::Connection`]), NEVER frames from a
//! real camouflage origin. The endpoint splices every unauthenticated / origin
//! flow verbatim as a [`super::splice::SpliceFlow`] and never constructs a
//! `Connection` for it, so origin frames are forwarded byte-for-byte and are never
//! decoded here. Several behaviors that would be RFC-noncompliant against a real
//! peer are SOUND ONLY because of this invariant: unknown / GREASE / DATAGRAM frame
//! types are a hard decode error (a real H3 origin may use negotiated extensions).
//! Native 1-RTT key updates are handled by `conn.rs` before frame decoding; they
//! do not extend this codec's supported frame set.
//!
//! If a future change ever points this parser at real-origin frames (e.g. lets a
//! ParallaX QUIC client terminate a genuine H3 connection), these become hard
//! fingerprints / interop breaks and MUST be addressed first. The invariant is
//! enforced by construction (type separation: `SpliceFlow` carries origin bytes,
//! `Connection` carries ParallaX frames), and re-stated at the sole receive-path
//! call site in `Connection::process_packet`.

use super::varint;

// Frame type codepoints (RFC 9000 §19). STREAM occupies the 0x08..=0x0f block,
// the low 3 bits being OFF/LEN/FIN flags.
const FT_PADDING: u64 = 0x00;
const FT_PING: u64 = 0x01;
const FT_ACK: u64 = 0x02;
const FT_ACK_ECN: u64 = 0x03;
const FT_RESET_STREAM: u64 = 0x04;
const FT_STOP_SENDING: u64 = 0x05;
const FT_CRYPTO: u64 = 0x06;
const FT_NEW_TOKEN: u64 = 0x07;
const FT_STREAM_BASE: u64 = 0x08;
const FT_STREAM_MAX: u64 = 0x0f;
const STREAM_FIN: u64 = 0x01;
const STREAM_LEN: u64 = 0x02;
const STREAM_OFF: u64 = 0x04;
const FT_MAX_DATA: u64 = 0x10;
const FT_MAX_STREAM_DATA: u64 = 0x11;
const FT_MAX_STREAMS_BIDI: u64 = 0x12;
const FT_MAX_STREAMS_UNI: u64 = 0x13;
const FT_DATA_BLOCKED: u64 = 0x14;
const FT_STREAM_DATA_BLOCKED: u64 = 0x15;
const FT_STREAMS_BLOCKED_BIDI: u64 = 0x16;
const FT_STREAMS_BLOCKED_UNI: u64 = 0x17;
const FT_NEW_CONNECTION_ID: u64 = 0x18;
const FT_RETIRE_CONNECTION_ID: u64 = 0x19;
const FT_PATH_CHALLENGE: u64 = 0x1a;
const FT_PATH_RESPONSE: u64 = 0x1b;
const FT_CONNECTION_CLOSE: u64 = 0x1c;
const FT_APPLICATION_CLOSE: u64 = 0x1d;
const FT_HANDSHAKE_DONE: u64 = 0x1e;

const RESET_TOKEN_LEN: usize = 16;
/// RFC 9000 §19.15: a NEW_CONNECTION_ID connection-id length is valid only in
/// `1..=20`; any other value is a FRAME_ENCODING_ERROR.
const MAX_CONNECTION_ID_LEN: usize = 20;

/// Error decoding a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// Ran off the end of the payload.
    Truncated,
    /// A frame type the relay does not implement (anything outside the pruned set).
    UnknownFrame(u64),
    /// A field violated the frame's structure (e.g. an ACK range underflowed).
    Malformed,
}

/// Stream direction selector for MAX_STREAMS / STREAMS_BLOCKED (RFC 9000 §19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Bidi,
    Uni,
}

/// ECN counts on an ACK_ECN frame (RFC 9000 §19.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcnCounts {
    pub ect0: u64,
    pub ect1: u64,
    pub ce: u64,
}

/// A decoded ACK frame (RFC 9000 §19.3). `ranges` are inclusive `[low, high]`
/// acknowledged packet-number ranges in DESCENDING order — `ranges[0]` covers
/// `largest`, each later range strictly below the previous with ≥1 unacked PN
/// between them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ack {
    pub largest: u64,
    pub delay: u64,
    pub ranges: Vec<(u64, u64)>,
    pub ecn: Option<EcnCounts>,
}

/// CONNECTION_CLOSE (transport, 0x1c) or APPLICATION_CLOSE (application, 0x1d).
///
/// The relay's idle-teardown sentinel matches an APPLICATION_CLOSE with
/// `error_code == 1`, so the `error_code` varint MUST round-trip byte-exactly.
/// `frame_type` is meaningful only for the transport variant (0 otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Close<'a> {
    pub application: bool,
    pub error_code: u64,
    pub frame_type: u64,
    pub reason: &'a [u8],
}

/// A single decoded (or to-be-encoded) QUIC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    /// A run of `n` consecutive PADDING (0x00) bytes, coalesced.
    Padding(usize),
    Ping,
    Ack(Ack),
    ResetStream {
        id: u64,
        error_code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        error_code: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    NewToken {
        token: &'a [u8],
    },
    Stream {
        id: u64,
        offset: u64,
        fin: bool,
        data: &'a [u8],
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreams {
        dir: Dir,
        max: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    StreamsBlocked {
        dir: Dir,
        limit: u64,
    },
    NewConnectionId {
        seq: u64,
        retire_prior_to: u64,
        cid: &'a [u8],
        reset_token: &'a [u8],
    },
    RetireConnectionId(u64),
    PathChallenge(u64),
    PathResponse(u64),
    Close(Close<'a>),
    HandshakeDone,
}

impl Frame<'_> {
    /// Exact wire length in bytes of this frame, or `None` if any field violates
    /// the QUIC varint range / ACK invariants (so callers can fall back to the
    /// validating encoder path without altering panic behavior).
    pub fn encoded_len(&self) -> Option<usize> {
        #[inline]
        fn vsz(v: u64) -> Option<usize> {
            (v <= varint::MAX).then(|| varint::size(v))
        }
        match self {
            Frame::Padding(n) => Some(*n),
            Frame::Ping | Frame::HandshakeDone => Some(1),
            Frame::Ack(ack) => ack_encoded_len(ack),
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => 1usize
                .checked_add(vsz(*id)?)?
                .checked_add(vsz(*error_code)?)?
                .checked_add(vsz(*final_size)?),
            Frame::StopSending { id, error_code } => 1usize
                .checked_add(vsz(*id)?)?
                .checked_add(vsz(*error_code)?),
            Frame::Crypto { offset, data } => 1usize
                .checked_add(vsz(*offset)?)?
                .checked_add(vsz(data.len() as u64)?)?
                .checked_add(data.len()),
            Frame::NewToken { token } => 1usize
                .checked_add(vsz(token.len() as u64)?)?
                .checked_add(token.len()),
            Frame::Stream {
                id, offset, data, ..
            } => {
                let mut len = 1usize.checked_add(vsz(*id)?)?;
                if *offset != 0 {
                    len = len.checked_add(vsz(*offset)?)?;
                }
                len.checked_add(vsz(data.len() as u64)?)?
                    .checked_add(data.len())
            }
            Frame::MaxData(v) | Frame::DataBlocked(v) | Frame::RetireConnectionId(v) => {
                1usize.checked_add(vsz(*v)?)
            }
            Frame::MaxStreamData { id, max } => {
                1usize.checked_add(vsz(*id)?)?.checked_add(vsz(*max)?)
            }
            Frame::MaxStreams { max, .. } => 1usize.checked_add(vsz(*max)?),
            Frame::StreamDataBlocked { id, limit } => {
                1usize.checked_add(vsz(*id)?)?.checked_add(vsz(*limit)?)
            }
            Frame::StreamsBlocked { limit, .. } => 1usize.checked_add(vsz(*limit)?),
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => 1usize
                .checked_add(vsz(*seq)?)?
                .checked_add(vsz(*retire_prior_to)?)?
                .checked_add(1)?
                .checked_add(cid.len())?
                .checked_add(reset_token.len()),
            Frame::PathChallenge(_) | Frame::PathResponse(_) => Some(9),
            Frame::Close(c) => {
                let mut len = 1usize.checked_add(vsz(c.error_code)?)?;
                if !c.application {
                    len = len.checked_add(vsz(c.frame_type)?)?;
                }
                len.checked_add(vsz(c.reason.len() as u64)?)?
                    .checked_add(c.reason.len())
            }
        }
    }

    /// Append this frame's wire encoding to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Frame::Padding(n) => out.resize(out.len() + *n, 0),
            Frame::Ping => varint::encode(FT_PING, out),
            Frame::Ack(ack) => encode_ack(ack, out),
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                varint::encode(FT_RESET_STREAM, out);
                varint::encode(*id, out);
                varint::encode(*error_code, out);
                varint::encode(*final_size, out);
            }
            Frame::StopSending { id, error_code } => {
                varint::encode(FT_STOP_SENDING, out);
                varint::encode(*id, out);
                varint::encode(*error_code, out);
            }
            Frame::Crypto { offset, data } => {
                varint::encode(FT_CRYPTO, out);
                varint::encode(*offset, out);
                varint::encode(data.len() as u64, out);
                out.extend_from_slice(data);
            }
            Frame::NewToken { token } => {
                varint::encode(FT_NEW_TOKEN, out);
                varint::encode(token.len() as u64, out);
                out.extend_from_slice(token);
            }
            Frame::Stream {
                id,
                offset,
                fin,
                data,
            } => {
                // Always emit the explicit LEN form (self-delimiting); include OFF
                // only for a non-zero offset, matching the minimal Safari shape.
                let mut ty = FT_STREAM_BASE | STREAM_LEN;
                if *offset != 0 {
                    ty |= STREAM_OFF;
                }
                if *fin {
                    ty |= STREAM_FIN;
                }
                varint::encode(ty, out);
                varint::encode(*id, out);
                if *offset != 0 {
                    varint::encode(*offset, out);
                }
                varint::encode(data.len() as u64, out);
                out.extend_from_slice(data);
            }
            Frame::MaxData(v) => {
                varint::encode(FT_MAX_DATA, out);
                varint::encode(*v, out);
            }
            Frame::MaxStreamData { id, max } => {
                varint::encode(FT_MAX_STREAM_DATA, out);
                varint::encode(*id, out);
                varint::encode(*max, out);
            }
            Frame::MaxStreams { dir, max } => {
                varint::encode(
                    match dir {
                        Dir::Bidi => FT_MAX_STREAMS_BIDI,
                        Dir::Uni => FT_MAX_STREAMS_UNI,
                    },
                    out,
                );
                varint::encode(*max, out);
            }
            Frame::DataBlocked(v) => {
                varint::encode(FT_DATA_BLOCKED, out);
                varint::encode(*v, out);
            }
            Frame::StreamDataBlocked { id, limit } => {
                varint::encode(FT_STREAM_DATA_BLOCKED, out);
                varint::encode(*id, out);
                varint::encode(*limit, out);
            }
            Frame::StreamsBlocked { dir, limit } => {
                varint::encode(
                    match dir {
                        Dir::Bidi => FT_STREAMS_BLOCKED_BIDI,
                        Dir::Uni => FT_STREAMS_BLOCKED_UNI,
                    },
                    out,
                );
                varint::encode(*limit, out);
            }
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                varint::encode(FT_NEW_CONNECTION_ID, out);
                varint::encode(*seq, out);
                varint::encode(*retire_prior_to, out);
                out.push(cid.len() as u8);
                out.extend_from_slice(cid);
                out.extend_from_slice(reset_token);
            }
            Frame::RetireConnectionId(seq) => {
                varint::encode(FT_RETIRE_CONNECTION_ID, out);
                varint::encode(*seq, out);
            }
            Frame::PathChallenge(d) => {
                varint::encode(FT_PATH_CHALLENGE, out);
                out.extend_from_slice(&d.to_be_bytes());
            }
            Frame::PathResponse(d) => {
                varint::encode(FT_PATH_RESPONSE, out);
                out.extend_from_slice(&d.to_be_bytes());
            }
            Frame::Close(c) => {
                varint::encode(
                    if c.application {
                        FT_APPLICATION_CLOSE
                    } else {
                        FT_CONNECTION_CLOSE
                    },
                    out,
                );
                varint::encode(c.error_code, out);
                if !c.application {
                    varint::encode(c.frame_type, out);
                }
                varint::encode(c.reason.len() as u64, out);
                out.extend_from_slice(c.reason);
            }
            Frame::HandshakeDone => varint::encode(FT_HANDSHAKE_DONE, out),
        }
    }
}

impl Ack {
    /// Exact wire length in bytes of this ACK frame, or `None` if any field is
    /// outside the QUIC varint range or violates ACK range ordering.
    pub fn encoded_len(&self) -> Option<usize> {
        ack_encoded_len(self)
    }
}

fn ack_encoded_len(ack: &Ack) -> Option<usize> {
    #[inline]
    fn vsz(v: u64) -> Option<usize> {
        (v <= varint::MAX).then(|| varint::size(v))
    }
    let &(first_low, first_high) = ack.ranges.first()?;
    let first_range = first_high.checked_sub(first_low)?;
    let mut len = 1usize
        .checked_add(vsz(first_high)?)?
        .checked_add(vsz(ack.delay)?)?
        .checked_add(vsz((ack.ranges.len() - 1) as u64)?)?
        .checked_add(vsz(first_range)?)?;
    let mut prev_smallest = first_low;
    for &(low, high) in &ack.ranges[1..] {
        let gap = prev_smallest.checked_sub(high)?.checked_sub(2)?;
        let range = high.checked_sub(low)?;
        len = len.checked_add(vsz(gap)?)?.checked_add(vsz(range)?)?;
        prev_smallest = low;
    }
    if let Some(e) = ack.ecn {
        len = len
            .checked_add(vsz(e.ect0)?)?
            .checked_add(vsz(e.ect1)?)?
            .checked_add(vsz(e.ce)?)?;
    }
    Some(len)
}

fn encode_ack(ack: &Ack, out: &mut Vec<u8>) {
    // An ACK frame always has at least the first (largest) range. The public field
    // makes an empty-ranges Ack constructible; guard the indexing below so a misuse
    // is a clear assertion in debug rather than a raw panic.
    debug_assert!(
        !ack.ranges.is_empty(),
        "encode_ack requires at least one range"
    );
    if ack.ranges.is_empty() {
        return;
    }
    varint::encode(
        if ack.ecn.is_some() {
            FT_ACK_ECN
        } else {
            FT_ACK
        },
        out,
    );
    let (first_low, first_high) = ack.ranges[0];
    varint::encode(first_high, out); // largest
    varint::encode(ack.delay, out);
    varint::encode((ack.ranges.len() - 1) as u64, out); // ack range count
    varint::encode(first_high - first_low, out); // first ack range
    let mut prev_smallest = first_low;
    for &(low, high) in &ack.ranges[1..] {
        varint::encode(prev_smallest - high - 2, out); // gap
        varint::encode(high - low, out); // ack range length
        prev_smallest = low;
    }
    if let Some(e) = ack.ecn {
        varint::encode(e.ect0, out);
        varint::encode(e.ect1, out);
        varint::encode(e.ce, out);
    }
}

/// Lazy decoder over a packet payload's frame sequence.
pub struct Iter<'a> {
    buf: &'a [u8],
    pos: usize,
    last_frame_type: u64,
}

impl<'a> Iter<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            last_frame_type: 0,
        }
    }

    /// Original wire type of the last decoded frame, including STREAM flags.
    pub(crate) fn last_frame_type(&self) -> u64 {
        self.last_frame_type
    }

    fn varint(&mut self) -> Result<u64, FrameError> {
        // Fail closed rather than index `&self.buf[self.pos..]` directly: a prior
        // read that overran the buffer would otherwise panic here.
        let rest = self.buf.get(self.pos..).ok_or(FrameError::Truncated)?;
        let (v, n) = varint::decode(rest).ok_or(FrameError::Truncated)?;
        self.pos += n;
        Ok(v)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        // `n` is an attacker-controlled length varint (CRYPTO/STREAM/NEW_TOKEN/
        // CONNECTION_CLOSE reason). `self.pos + n` must be checked: an unchecked
        // add can wrap so `get` returns a wrapped range or `self.pos` advances
        // past the buffer, panicking the next `varint()` slice.
        let end = self.pos.checked_add(n).ok_or(FrameError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(FrameError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    /// Decode a varint that is a *length* prefix, as a `usize`.
    ///
    /// `usize::try_from`, not `as usize`: a length varint can be up to 2^62-1
    /// (RFC 9000 §16), and this parses attacker-controlled frame payloads, so a
    /// value that does not fit `usize` must fail closed (`Truncated`) rather than
    /// silently truncate on a 32-bit target — matching the QUIC long-header parser
    /// in `packet.rs`. On 64-bit this is behaviourally identical (`take`'s bounds
    /// check already rejects the over-long slice).
    fn varint_len(&mut self) -> Result<usize, FrameError> {
        usize::try_from(self.varint()?).map_err(|_| FrameError::Truncated)
    }

    fn u64_be(&mut self) -> Result<u64, FrameError> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes(s.try_into().unwrap()))
    }

    fn parse_one(&mut self) -> Result<Frame<'a>, FrameError> {
        self.last_frame_type = 0;
        let ty = self.varint()?;
        self.last_frame_type = ty;
        match ty {
            FT_PADDING => {
                // Coalesce the whole run of zero bytes.
                let mut n = 1;
                while self.buf.get(self.pos) == Some(&0) {
                    self.pos += 1;
                    n += 1;
                }
                Ok(Frame::Padding(n))
            }
            FT_PING => Ok(Frame::Ping),
            FT_ACK | FT_ACK_ECN => self.parse_ack(ty == FT_ACK_ECN),
            FT_RESET_STREAM => Ok(Frame::ResetStream {
                id: self.varint()?,
                error_code: self.varint()?,
                final_size: self.varint()?,
            }),
            FT_STOP_SENDING => Ok(Frame::StopSending {
                id: self.varint()?,
                error_code: self.varint()?,
            }),
            FT_CRYPTO => {
                let offset = self.varint()?;
                let len = self.varint_len()?;
                Ok(Frame::Crypto {
                    offset,
                    data: self.take(len)?,
                })
            }
            FT_NEW_TOKEN => {
                let len = self.varint_len()?;
                Ok(Frame::NewToken {
                    token: self.take(len)?,
                })
            }
            FT_STREAM_BASE..=FT_STREAM_MAX => {
                let id = self.varint()?;
                let offset = if ty & STREAM_OFF != 0 {
                    self.varint()?
                } else {
                    0
                };
                let data = if ty & STREAM_LEN != 0 {
                    let len = self.varint_len()?;
                    self.take(len)?
                } else {
                    // No length: the stream data runs to the end of the packet.
                    let rest = &self.buf[self.pos..];
                    self.pos = self.buf.len();
                    rest
                };
                Ok(Frame::Stream {
                    id,
                    offset,
                    fin: ty & STREAM_FIN != 0,
                    data,
                })
            }
            FT_MAX_DATA => Ok(Frame::MaxData(self.varint()?)),
            FT_MAX_STREAM_DATA => Ok(Frame::MaxStreamData {
                id: self.varint()?,
                max: self.varint()?,
            }),
            FT_MAX_STREAMS_BIDI => Ok(Frame::MaxStreams {
                dir: Dir::Bidi,
                max: self.varint()?,
            }),
            FT_MAX_STREAMS_UNI => Ok(Frame::MaxStreams {
                dir: Dir::Uni,
                max: self.varint()?,
            }),
            FT_DATA_BLOCKED => Ok(Frame::DataBlocked(self.varint()?)),
            FT_STREAM_DATA_BLOCKED => Ok(Frame::StreamDataBlocked {
                id: self.varint()?,
                limit: self.varint()?,
            }),
            FT_STREAMS_BLOCKED_BIDI => Ok(Frame::StreamsBlocked {
                dir: Dir::Bidi,
                limit: self.varint()?,
            }),
            FT_STREAMS_BLOCKED_UNI => Ok(Frame::StreamsBlocked {
                dir: Dir::Uni,
                limit: self.varint()?,
            }),
            FT_NEW_CONNECTION_ID => {
                let seq = self.varint()?;
                let retire_prior_to = self.varint()?;
                let cid_len = *self.buf.get(self.pos).ok_or(FrameError::Truncated)? as usize;
                // RFC 9000 §19.15: a length outside 1..=20 is a FRAME_ENCODING_ERROR.
                if !(1..=MAX_CONNECTION_ID_LEN).contains(&cid_len) {
                    return Err(FrameError::Malformed);
                }
                self.pos += 1;
                let cid = self.take(cid_len)?;
                let reset_token = self.take(RESET_TOKEN_LEN)?;
                Ok(Frame::NewConnectionId {
                    seq,
                    retire_prior_to,
                    cid,
                    reset_token,
                })
            }
            FT_RETIRE_CONNECTION_ID => Ok(Frame::RetireConnectionId(self.varint()?)),
            FT_PATH_CHALLENGE => Ok(Frame::PathChallenge(self.u64_be()?)),
            FT_PATH_RESPONSE => Ok(Frame::PathResponse(self.u64_be()?)),
            FT_CONNECTION_CLOSE | FT_APPLICATION_CLOSE => {
                let application = ty == FT_APPLICATION_CLOSE;
                let error_code = self.varint()?;
                let frame_type = if application { 0 } else { self.varint()? };
                let len = self.varint_len()?;
                Ok(Frame::Close(Close {
                    application,
                    error_code,
                    frame_type,
                    reason: self.take(len)?,
                }))
            }
            FT_HANDSHAKE_DONE => Ok(Frame::HandshakeDone),
            other => Err(FrameError::UnknownFrame(other)),
        }
    }

    fn parse_ack(&mut self, ecn: bool) -> Result<Frame<'a>, FrameError> {
        let largest = self.varint()?;
        let delay = self.varint()?;
        let range_count = self.varint()?;
        let first_range = self.varint()?;
        // `range_count` is attacker-controlled (RFC 9000 §16 permits up to 2^62-1)
        // and unrelated to the bytes actually present, so it MUST NOT size the
        // allocation directly: a tiny ACK frame could otherwise force a huge
        // `Vec::with_capacity` (capacity-overflow panic / OOM abort) before the
        // loop runs. Each additional range costs >=2 wire bytes (gap+len varints),
        // so the real range count cannot exceed the remaining bytes; clamp the
        // hint to that. The loop below still validates every range.
        let cap = (range_count as usize).min(self.buf.len().saturating_sub(self.pos) / 2);
        let mut ranges = Vec::with_capacity(cap + 1);
        let first_low = largest
            .checked_sub(first_range)
            .ok_or(FrameError::Malformed)?;
        ranges.push((first_low, largest));
        let mut smallest = first_low;
        for _ in 0..range_count {
            let gap = self.varint()?;
            let len = self.varint()?;
            // next high = smallest - gap - 2 (RFC 9000 §19.3.1).
            let high = smallest.checked_sub(gap + 2).ok_or(FrameError::Malformed)?;
            let low = high.checked_sub(len).ok_or(FrameError::Malformed)?;
            ranges.push((low, high));
            smallest = low;
        }
        let ecn = if ecn {
            Some(EcnCounts {
                ect0: self.varint()?,
                ect1: self.varint()?,
                ce: self.varint()?,
            })
        } else {
            None
        };
        Ok(Frame::Ack(Ack {
            largest,
            delay,
            ranges,
            ecn,
        }))
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() {
            return None;
        }
        let result = self.parse_one();
        if result.is_err() {
            // Stop iterating after the first error.
            self.pos = self.buf.len();
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a frame, decode it back, and assert it round-trips identically.
    fn round_trip(frame: Frame) {
        let mut out = Vec::new();
        frame.encode(&mut out);
        let mut iter = Iter::new(&out);
        let decoded = iter.next().expect("a frame").expect("decodes");
        assert_eq!(decoded, frame);
        assert!(iter.next().is_none(), "exactly one frame");
    }

    #[test]
    fn simple_frames_round_trip() {
        round_trip(Frame::Ping);
        round_trip(Frame::HandshakeDone);
        round_trip(Frame::MaxData(1 << 24));
        round_trip(Frame::MaxStreamData {
            id: 4,
            max: 1 << 21,
        });
        round_trip(Frame::MaxStreams {
            dir: Dir::Uni,
            max: 8,
        });
        round_trip(Frame::DataBlocked(99));
        round_trip(Frame::StreamDataBlocked { id: 0, limit: 5 });
        round_trip(Frame::StreamsBlocked {
            dir: Dir::Bidi,
            limit: 1,
        });
        round_trip(Frame::ResetStream {
            id: 4,
            error_code: 7,
            final_size: 1234,
        });
        round_trip(Frame::StopSending {
            id: 8,
            error_code: 2,
        });
        round_trip(Frame::RetireConnectionId(3));
        round_trip(Frame::PathChallenge(0x0123_4567_89ab_cdef));
        round_trip(Frame::PathResponse(0xfedc_ba98_7654_3210));
    }

    #[test]
    fn crypto_and_stream_carry_borrowed_data() {
        round_trip(Frame::Crypto {
            offset: 16,
            data: b"clienthello-bytes",
        });
        round_trip(Frame::Stream {
            id: 0,
            offset: 0,
            fin: false,
            data: b"relay-payload",
        });
        round_trip(Frame::Stream {
            id: 4,
            offset: 4096,
            fin: true,
            data: b"tail",
        });
    }

    #[test]
    fn new_connection_id_round_trips() {
        round_trip(Frame::NewConnectionId {
            seq: 1,
            retire_prior_to: 0,
            cid: &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11],
            reset_token: &[0x42; RESET_TOKEN_LEN],
        });
    }

    #[test]
    fn ack_with_multiple_ranges_round_trips() {
        let ack = Ack {
            largest: 1000,
            delay: 25,
            ranges: vec![(1000, 1000), (990, 995), (980, 985)],
            ecn: None,
        };
        round_trip(Frame::Ack(ack));
    }

    #[test]
    fn ack_ecn_round_trips() {
        let ack = Ack {
            largest: 42,
            delay: 3,
            ranges: vec![(40, 42)],
            ecn: Some(EcnCounts {
                ect0: 10,
                ect1: 0,
                ce: 1,
            }),
        };
        round_trip(Frame::Ack(ack));
    }

    #[test]
    fn ack_range_reconstruction_is_exact() {
        // Hand-built wire: largest 100, delay 0, 1 range, first_range 0 ⇒ (100,100);
        // gap 3, len 5 ⇒ high = 100 - 3 - 2 = 95, low = 90 ⇒ (90,95).
        let mut out = Vec::new();
        for v in [FT_ACK, 100, 0, 1, 0, 3, 5] {
            varint::encode(v, &mut out);
        }
        let frame = Iter::new(&out).next().unwrap().unwrap();
        assert_eq!(
            frame,
            Frame::Ack(Ack {
                largest: 100,
                delay: 0,
                ranges: vec![(100, 100), (90, 95)],
                ecn: None,
            })
        );
    }

    #[test]
    fn application_close_error_code_round_trips_exactly() {
        // The idle-teardown sentinel matches APPLICATION_CLOSE error_code == 1.
        round_trip(Frame::Close(Close {
            application: true,
            error_code: 1,
            frame_type: 0,
            reason: b"relay idle",
        }));
    }

    #[test]
    fn connection_close_carries_frame_type() {
        round_trip(Frame::Close(Close {
            application: false,
            error_code: 0x0a, // PROTOCOL_VIOLATION
            frame_type: FT_STREAM_BASE,
            reason: b"bad stream",
        }));
    }

    #[test]
    fn padding_run_is_coalesced() {
        let buf = [0u8; 5];
        let mut iter = Iter::new(&buf);
        assert_eq!(iter.next(), Some(Ok(Frame::Padding(5))));
        assert!(iter.next().is_none());
    }

    #[test]
    fn multi_frame_packet_decodes_in_order() {
        let mut out = Vec::new();
        Frame::Padding(2).encode(&mut out);
        Frame::Ping.encode(&mut out);
        Frame::Crypto {
            offset: 0,
            data: b"hi",
        }
        .encode(&mut out);
        Frame::Ack(Ack {
            largest: 5,
            delay: 0,
            ranges: vec![(0, 5)],
            ecn: None,
        })
        .encode(&mut out);

        let frames: Result<Vec<_>, _> = Iter::new(&out).collect();
        let frames = frames.unwrap();
        assert_eq!(frames.len(), 4);
        assert_eq!(frames[0], Frame::Padding(2));
        assert_eq!(frames[1], Frame::Ping);
        assert!(matches!(frames[2], Frame::Crypto { offset: 0, data } if data == b"hi"));
        assert!(matches!(&frames[3], Frame::Ack(a) if a.largest == 5));
    }

    #[test]
    fn unknown_frame_type_errors() {
        // 0x30 = DATAGRAM, which the relay never accepts.
        let buf = [0x30u8];
        assert_eq!(
            Iter::new(&buf).next(),
            Some(Err(FrameError::UnknownFrame(0x30)))
        );
    }

    #[test]
    fn truncated_crypto_errors() {
        // CRYPTO, offset 0, len 8, but only 2 data bytes present.
        let mut out = Vec::new();
        for v in [FT_CRYPTO, 0, 8] {
            varint::encode(v, &mut out);
        }
        out.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(Iter::new(&out).next(), Some(Err(FrameError::Truncated)));
    }

    #[test]
    fn frame_length_far_past_buffer_fails_closed_without_overflow() {
        // A length-prefixed frame whose declared length is the maximum 62-bit
        // varint (RFC 9000 §16) but carries no body must fail closed as Truncated —
        // never panic in `take` via a `pos + n` overflow, and never wrap. Covers the
        // CRYPTO/NEW_TOKEN/STREAM/CONNECTION_CLOSE length reads, all of which flow
        // through `varint_len` + `take`.
        let max_varint = (1u64 << 62) - 1;

        let mut crypto = Vec::new();
        for v in [FT_CRYPTO, 0, max_varint] {
            varint::encode(v, &mut crypto);
        }
        assert_eq!(Iter::new(&crypto).next(), Some(Err(FrameError::Truncated)));

        let mut new_token = Vec::new();
        for v in [FT_NEW_TOKEN, max_varint] {
            varint::encode(v, &mut new_token);
        }
        assert_eq!(
            Iter::new(&new_token).next(),
            Some(Err(FrameError::Truncated))
        );

        // STREAM with OFF+LEN bits set, id 0, offset 0, huge len, no data.
        let mut stream = Vec::new();
        varint::encode(FT_STREAM_BASE | STREAM_OFF | STREAM_LEN, &mut stream);
        for v in [0u64, 0, max_varint] {
            varint::encode(v, &mut stream);
        }
        assert_eq!(Iter::new(&stream).next(), Some(Err(FrameError::Truncated)));

        // CONNECTION_CLOSE: error_code, frame_type, huge reason len, no reason.
        let mut close = Vec::new();
        for v in [FT_CONNECTION_CLOSE, 0, 0, max_varint] {
            varint::encode(v, &mut close);
        }
        assert_eq!(Iter::new(&close).next(), Some(Err(FrameError::Truncated)));
    }

    #[test]
    fn ack_with_huge_range_count_does_not_over_allocate() {
        // A tiny ACK frame announcing an enormous range_count but carrying no
        // range bytes must fail with Truncated, NOT attempt a giant allocation.
        let mut out = Vec::new();
        for v in [FT_ACK, 0, 0, 1u64 << 40, 0] {
            varint::encode(v, &mut out);
        }
        assert_eq!(Iter::new(&out).next(), Some(Err(FrameError::Truncated)));
    }

    #[test]
    fn length_prefixed_frames_reject_overflowing_length() {
        // Each of these frames carries an attacker-controlled length varint that
        // feeds `Iter::take`. A near-`u64::MAX` length must fail closed with
        // Truncated: an unchecked `self.pos + n` would wrap `usize`, either
        // mis-slicing or leaving `self.pos` past the buffer to panic the next
        // `varint()`. Use the maximum 8-byte varint value (2^62-1).
        let huge = (1u64 << 62) - 1;

        // CRYPTO: type, offset, length, (no data bytes present).
        let mut crypto = Vec::new();
        varint::encode(FT_CRYPTO, &mut crypto);
        varint::encode(0, &mut crypto); // offset
        varint::encode(huge, &mut crypto); // length
        assert_eq!(Iter::new(&crypto).next(), Some(Err(FrameError::Truncated)));

        // NEW_TOKEN: type, length, (no token bytes).
        let mut new_token = Vec::new();
        varint::encode(FT_NEW_TOKEN, &mut new_token);
        varint::encode(huge, &mut new_token);
        assert_eq!(
            Iter::new(&new_token).next(),
            Some(Err(FrameError::Truncated))
        );

        // STREAM with the LEN bit set: type, id, length, (no data).
        let mut stream = Vec::new();
        varint::encode(FT_STREAM_BASE | STREAM_LEN, &mut stream);
        varint::encode(0, &mut stream); // id
        varint::encode(huge, &mut stream); // length
        assert_eq!(Iter::new(&stream).next(), Some(Err(FrameError::Truncated)));

        // CONNECTION_CLOSE reason phrase length.
        let mut close = Vec::new();
        varint::encode(FT_CONNECTION_CLOSE, &mut close);
        varint::encode(0, &mut close); // error_code
        varint::encode(0, &mut close); // frame_type
        varint::encode(huge, &mut close); // reason length
        assert_eq!(Iter::new(&close).next(), Some(Err(FrameError::Truncated)));
    }

    #[test]
    fn new_connection_id_rejects_out_of_range_length() {
        // cid_len = 0 (RFC 9000 §19.15 requires 1..=20).
        let mut zero = Vec::new();
        varint::encode(FT_NEW_CONNECTION_ID, &mut zero);
        varint::encode(1, &mut zero); // seq
        varint::encode(0, &mut zero); // retire_prior_to
        zero.push(0); // cid_len = 0 -> invalid
        zero.extend_from_slice(&[0u8; RESET_TOKEN_LEN]);
        assert_eq!(Iter::new(&zero).next(), Some(Err(FrameError::Malformed)));

        // cid_len = 21 (> 20) -> invalid.
        let mut big = Vec::new();
        varint::encode(FT_NEW_CONNECTION_ID, &mut big);
        varint::encode(1, &mut big);
        varint::encode(0, &mut big);
        big.push(21);
        big.extend_from_slice(&[0u8; 21]);
        big.extend_from_slice(&[0u8; RESET_TOKEN_LEN]);
        assert_eq!(Iter::new(&big).next(), Some(Err(FrameError::Malformed)));
    }

    #[test]
    fn stream_without_len_bit_reads_to_end_of_packet() {
        // encode() always sets STREAM_LEN, so hand-build the no-LEN form: type
        // 0x08 (no OFF/LEN/FIN), id 0, then data runs to the end (RFC 9000 §19.8).
        let buf = [FT_STREAM_BASE as u8, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let frame = Iter::new(&buf).next().unwrap().unwrap();
        assert_eq!(
            frame,
            Frame::Stream {
                id: 0,
                offset: 0,
                fin: false,
                data: &[0xde, 0xad, 0xbe, 0xef],
            }
        );
    }

    /// One encoded representative of every `Frame` variant, for structural sweeps.
    /// Kept in sync with the `Frame` enum: adding a variant without extending this
    /// list leaves the new variant out of the truncation/roundtrip coverage below.
    fn every_variant() -> Vec<Frame<'static>> {
        vec![
            Frame::Padding(3),
            Frame::Ping,
            Frame::Ack(Ack {
                largest: 1000,
                delay: 25,
                ranges: vec![(1000, 1000), (990, 995)],
                ecn: None,
            }),
            Frame::Ack(Ack {
                largest: 42,
                delay: 3,
                ranges: vec![(40, 42)],
                ecn: Some(EcnCounts {
                    ect0: 10,
                    ect1: 0,
                    ce: 1,
                }),
            }),
            Frame::ResetStream {
                id: 4,
                error_code: 7,
                final_size: 1234,
            },
            Frame::StopSending {
                id: 8,
                error_code: 2,
            },
            Frame::Crypto {
                offset: 16,
                data: b"clienthello-bytes",
            },
            Frame::NewToken {
                token: b"resumption-token",
            },
            Frame::Stream {
                id: 0,
                offset: 0,
                fin: false,
                data: b"relay-payload",
            },
            Frame::Stream {
                id: 4,
                offset: 4096,
                fin: true,
                data: b"tail",
            },
            Frame::MaxData(1 << 24),
            Frame::MaxStreamData {
                id: 4,
                max: 1 << 21,
            },
            Frame::MaxStreams {
                dir: Dir::Bidi,
                max: 8,
            },
            Frame::MaxStreams {
                dir: Dir::Uni,
                max: 8,
            },
            Frame::DataBlocked(99),
            Frame::StreamDataBlocked { id: 0, limit: 5 },
            Frame::StreamsBlocked {
                dir: Dir::Bidi,
                limit: 1,
            },
            Frame::StreamsBlocked {
                dir: Dir::Uni,
                limit: 1,
            },
            Frame::NewConnectionId {
                seq: 1,
                retire_prior_to: 0,
                cid: &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11],
                reset_token: &[0x42; RESET_TOKEN_LEN],
            },
            Frame::RetireConnectionId(3),
            Frame::PathChallenge(0x0123_4567_89ab_cdef),
            Frame::PathResponse(0xfedc_ba98_7654_3210),
            Frame::Close(Close {
                application: false,
                error_code: 0x0a,
                frame_type: FT_STREAM_BASE,
                reason: b"bad stream",
            }),
            Frame::Close(Close {
                application: true,
                error_code: 1,
                frame_type: 0,
                reason: b"relay idle",
            }),
            Frame::HandshakeDone,
        ]
    }

    #[test]
    fn every_variant_round_trips() {
        // A single-place guarantee that the whole enum, not just the hand-picked
        // frames above, survives encode -> decode identically.
        for frame in every_variant() {
            round_trip(frame);
        }
    }

    #[test]
    fn every_variant_prefix_truncation_fails_closed() {
        // For every variant, feed the decoder EVERY strict prefix of its encoding.
        // A short read must fail cleanly (Truncated / Malformed) or decode a
        // partial coalesced PADDING run — it must NEVER panic, read out of bounds,
        // or over-allocate. This is the adversarial "cut the packet anywhere"
        // property a network-facing parser must hold, and it exercises every
        // `take`/`varint`/`u64_be` boundary in `parse_one`.
        for frame in every_variant() {
            let mut full = Vec::new();
            frame.encode(&mut full);
            for cut in 0..full.len() {
                let prefix = &full[..cut];
                // Drive the whole iterator; the property is total (no panic).
                // Collect forces every frame to parse. Beyond panic-safety, assert
                // the stronger fail-closed guarantee: a strict prefix of ONE encoded
                // frame must only ever yield a coalesced PADDING run or a clean
                // Truncated/Malformed error — never a silently-accepted partial
                // non-PADDING frame.
                let parsed: Vec<_> = Iter::new(prefix).collect();
                assert!(
                    parsed.iter().all(|r| matches!(
                        r,
                        Ok(Frame::Padding(_)) | Err(FrameError::Truncated | FrameError::Malformed)
                    )),
                    "strict prefix of {frame:?} cut at {cut} must fail closed or \
                     decode as coalesced PADDING, got {parsed:?}"
                );
            }
        }
    }

    #[test]
    fn iterator_stops_after_first_error() {
        // A valid PING, then an unknown frame type, then another valid PING.
        // The iterator must yield Ping, then the error, then STOP (never reach the
        // trailing PING) — matching `Iterator::next`'s fail-fast contract.
        let mut buf = Vec::new();
        Frame::Ping.encode(&mut buf);
        varint::encode(0x30, &mut buf); // DATAGRAM: unknown to this pruned parser
        Frame::Ping.encode(&mut buf);

        let mut iter = Iter::new(&buf);
        assert_eq!(iter.next(), Some(Ok(Frame::Ping)));
        assert_eq!(iter.next(), Some(Err(FrameError::UnknownFrame(0x30))));
        assert_eq!(iter.next(), None, "iteration must halt at the first error");
    }

    #[test]
    fn parse_ack_rejects_underflowing_ranges() {
        // first_range > largest underflows the first range's low edge.
        let mut a = Vec::new();
        for v in [FT_ACK, 5, 0, 0, 10] {
            varint::encode(v, &mut a);
        }
        assert_eq!(Iter::new(&a).next(), Some(Err(FrameError::Malformed)));

        // A gap larger than the current smallest underflows the next range.
        let mut b = Vec::new();
        for v in [FT_ACK, 10, 0, 1, 0, 20, 0] {
            varint::encode(v, &mut b);
        }
        assert_eq!(Iter::new(&b).next(), Some(Err(FrameError::Malformed)));
    }

    #[test]
    fn parse_ack_rejects_range_length_underflowing_low_edge() {
        // The gap subtraction succeeds (high stays >= 0) but the range LENGTH then
        // underflows the range's low edge: largest=100, first_range=0 -> smallest
        // 100; gap=0 -> high = 100 - 2 = 98; len=200 -> low = 98 - 200 underflows.
        // The `a`/`b` cases above both fail at the earlier gap subtraction, so this
        // is the only case that exercises the `low = high - len` guard.
        let mut f = Vec::new();
        for v in [FT_ACK, 100, 0, 1, 0, 0, 200] {
            varint::encode(v, &mut f);
        }
        assert_eq!(Iter::new(&f).next(), Some(Err(FrameError::Malformed)));
    }
}

#[cfg(test)]
mod generated_properties {
    use super::super::property;
    use super::*;

    #[test]
    fn generated_frame_families_preserve_fields_and_concatenation() {
        property::check("quic-frames", |case| {
            let id = case.a & varint::MAX;
            let value = case.b & varint::MAX;
            let data = case.payload(256);
            let cid = case.array::<20>(0);
            let token = case.array::<16>(20);
            let ack = Ack {
                largest: 100 + case.a % 1000,
                delay: value,
                ranges: vec![(100 + case.a % 1000 - 7, 100 + case.a % 1000), (1, 5)],
                ecn: Some(EcnCounts {
                    ect0: id,
                    ect1: value,
                    ce: case.c & varint::MAX,
                }),
            };
            let frames = vec![
                Frame::Padding(1 + case.c as usize % 32),
                Frame::Ping,
                Frame::Ack(ack.clone()),
                Frame::Ack(Ack { ecn: None, ..ack }),
                Frame::ResetStream {
                    id,
                    error_code: value,
                    final_size: id,
                },
                Frame::StopSending {
                    id,
                    error_code: value,
                },
                Frame::Crypto { offset: id, data },
                Frame::NewToken { token: data },
                Frame::Stream {
                    id,
                    offset: value,
                    fin: case.c & 1 != 0,
                    data,
                },
                Frame::MaxData(value),
                Frame::MaxStreamData { id, max: value },
                Frame::MaxStreams {
                    dir: Dir::Bidi,
                    max: value,
                },
                Frame::MaxStreams {
                    dir: Dir::Uni,
                    max: value,
                },
                Frame::DataBlocked(value),
                Frame::StreamDataBlocked { id, limit: value },
                Frame::StreamsBlocked {
                    dir: Dir::Bidi,
                    limit: value,
                },
                Frame::StreamsBlocked {
                    dir: Dir::Uni,
                    limit: value,
                },
                Frame::NewConnectionId {
                    seq: id,
                    retire_prior_to: id,
                    cid: &cid[..1 + case.c as usize % 20],
                    reset_token: &token,
                },
                Frame::RetireConnectionId(id),
                Frame::PathChallenge(case.a),
                Frame::PathResponse(case.b),
                Frame::Close(Close {
                    application: false,
                    error_code: id,
                    frame_type: value,
                    reason: data,
                }),
                Frame::Close(Close {
                    application: true,
                    error_code: id,
                    frame_type: 0,
                    reason: data,
                }),
                Frame::HandshakeDone,
            ];
            let mut wire = Vec::new();
            for frame in &frames {
                frame.encode(&mut wire);
            }
            prop_assert_eq!(
                Iter::new(&wire).collect::<Result<Vec<_>, _>>().unwrap(),
                frames
            );
            // Unknown frame types stop the iterator instead of resynchronizing
            // into arbitrary attacker-controlled bytes as another frame.
            let mut bad = Vec::new();
            varint::encode(0x20 + case.a % 1000, &mut bad);
            bad.extend_from_slice(data);
            let mut iter = Iter::new(&bad);
            prop_assert!(matches!(
                iter.next(),
                Some(Err(FrameError::UnknownFrame(_)))
            ));
            prop_assert!(iter.next().is_none());
            Ok(())
        });
    }

    #[test]
    fn generated_length_frames_reject_truncation_and_ack_underflow() {
        property::check("quic-frame-negative", |case| {
            for ty in [FT_CRYPTO, FT_NEW_TOKEN, FT_STREAM_BASE | STREAM_LEN] {
                let mut wire = Vec::new();
                varint::encode(ty, &mut wire);
                if ty != FT_NEW_TOKEN {
                    varint::encode(case.a & varint::MAX, &mut wire);
                }
                let data = case.payload(256);
                varint::encode(data.len() as u64 + 1, &mut wire);
                wire.extend_from_slice(data);
                prop_assert_eq!(Iter::new(&wire).next(), Some(Err(FrameError::Truncated)));
            }
            let largest = case.a % (varint::MAX - 1);
            let mut wire = Vec::new();
            for value in [FT_ACK, largest, 0, 0, largest + 1] {
                varint::encode(value, &mut wire);
            }
            prop_assert_eq!(Iter::new(&wire).next(), Some(Err(FrameError::Malformed)));
            Ok(())
        });
    }
}

/// Fuzz-only driver for the QUIC frame decoder ([`Iter`]). Compiled ONLY under
/// `--cfg fuzzing` (which cargo-fuzz sets); absent from normal `cargo build` /
/// `cargo test` and CI, so it adds no production API surface. This is what lets
/// the `quic_frame_decode` fuzz target reach the otherwise `pub(crate)` codec.
///
/// `frame.rs` decodes attacker-controlled QUIC packet payloads off the wire (the
/// receive path in `super::conn::Connection::process_packet`), so it is exactly
/// the kind of byte parser a fuzzer should hammer: every other frame parser in
/// the tree (mux, HTTP/2, HTTP/3) already has one.
#[cfg(fuzzing)]
pub mod fuzz {
    use super::{Frame, Iter};

    /// Decode every frame in `data`, and for each frame that decodes, assert the
    /// encode→decode→encode roundtrip is byte-stable (the invariant the
    /// `mux_frame` / `h3_frame_decode` targets also assert). Returns the number of
    /// frames successfully decoded before the first error (if any).
    pub fn decode_all_roundtrip(data: &[u8]) -> usize {
        let mut count = 0usize;
        for result in Iter::new(data) {
            match result {
                Ok(frame) => {
                    roundtrip_is_stable(&frame);
                    count += 1;
                }
                // A decode error is expected on arbitrary input; the iterator
                // stops after it. The point is that it must not panic.
                Err(_) => break,
            }
        }
        count
    }

    /// Encode a decoded frame, re-decode the bytes, and assert an identical frame
    /// re-encodes to identical bytes. Our own encoder emits self-delimiting,
    /// canonical framing, so this must be exact.
    fn roundtrip_is_stable(frame: &Frame) {
        let mut b1 = Vec::new();
        frame.encode(&mut b1);

        // Padding coalesces on decode, so a re-decode of a lone PADDING run yields
        // one Padding(n) frame that re-encodes identically; every other variant is
        // one frame per encoding. Decode exactly one frame back.
        let decoded = match Iter::new(&b1).next() {
            Some(Ok(f)) => f,
            other => panic!("our own frame encoding must decode: {other:?}"),
        };

        let mut b2 = Vec::new();
        decoded.encode(&mut b2);
        assert_eq!(b1, b2, "QUIC frame encode/decode is not byte-stable");
    }
}
