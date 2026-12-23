use std::time::Duration;

use rand::{Rng, RngCore};
use thiserror::Error;

use crate::config::TrafficConfig;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TrafficError {
    #[error("padding range is invalid")]
    InvalidPaddingRange,
    #[error("padded frame is too short")]
    PaddedFrameTooShort,
    #[error("padding length exceeds frame length")]
    PaddingLengthOutOfRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingProfile {
    min: u16,
    max: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimingProfile {
    min: Duration,
    max: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverTrafficProfile {
    min_interval: Duration,
    max_interval: Duration,
}

const OBSERVED_PACKET_TARGETS: [u16; 18] = [
    64, 83, 91, 132, 144, 191, 286, 339, 469, 519, 569, 713, 735, 1353, 1440, 1459, 1500, 1500,
];

const OBSERVED_DELAY_MS: [u16; 12] = [0, 3, 7, 12, 25, 25, 41, 218, 410, 747, 790, 804];

impl PaddingProfile {
    pub fn new(min: u16, max: u16) -> Result<Self, TrafficError> {
        if max < min {
            return Err(TrafficError::InvalidPaddingRange);
        }
        Ok(Self { min, max })
    }

    pub fn from_config(config: TrafficConfig) -> Result<Self, TrafficError> {
        Self::new(config.min_padding, config.max_padding)
    }

    pub fn min_len(&self) -> u16 {
        self.min
    }

    pub fn max_len(&self) -> u16 {
        self.max
    }

    pub fn apply<R>(&self, payload: &[u8], rng: &mut R) -> Vec<u8>
    where
        R: Rng + RngCore + ?Sized,
    {
        let pad_len = self.sample_padding_len(payload.len(), rng) as usize;
        let mut out = Vec::with_capacity(payload.len() + pad_len + 2);
        out.extend_from_slice(payload);
        self.write_padding_suffix(pad_len, rng, &mut out);
        out
    }

    pub fn apply_into<R>(&self, payload: &[u8], rng: &mut R, out: &mut Vec<u8>)
    where
        R: Rng + RngCore + ?Sized,
    {
        let pad_len = self.sample_padding_len(payload.len(), rng) as usize;
        out.reserve(payload.len() + pad_len + 2);
        out.extend_from_slice(payload);
        self.write_padding_suffix(pad_len, rng, out);
    }

    /// Appends the padding suffix (pad bytes + length field) for a payload of
    /// `payload_len` bytes that the caller already wrote into `out`.
    pub fn apply_suffix_into<R>(&self, payload_len: usize, rng: &mut R, out: &mut Vec<u8>)
    where
        R: Rng + RngCore + ?Sized,
    {
        let pad_len = self.sample_padding_len(payload_len, rng) as usize;
        self.write_padding_suffix(pad_len, rng, out);
    }

    /// Append a padding suffix whose length is this profile's normal sampled padding
    /// for `payload_len` PLUS `extra_pad` bytes, written as one suffix (random pad
    /// bytes + the 2-byte length trailer). Used by the PQ handshake flight's aggregate
    /// decorrelation padding (PAR-35): the per-session `extra_pad` rides ON TOP of
    /// whatever this codec's configured profile would add, so a deployment that enables
    /// padding still gets profile padding on this record AND the aggregate pad — and a
    /// default (0/0) profile yields exactly `extra_pad`. The receiver strips the whole
    /// suffix via the same self-describing trailer, so no decode change is needed.
    pub fn write_extra_padded_suffix_into<R>(
        &self,
        payload_len: usize,
        extra_pad: usize,
        rng: &mut R,
        out: &mut Vec<u8>,
    ) where
        R: Rng + RngCore + ?Sized,
    {
        let profile_pad = self.sample_padding_len(payload_len, rng) as usize;
        // Clamp the combined length to the u16 trailer's range so it can never disagree
        // with the byte count it pads. NOTE: this clamp is ONLY for trailer
        // self-consistency — it does NOT bound the record to OUTER_TLS_RECORD_LIMIT.
        // Keeping the whole record within that limit is the caller's responsibility
        // (the seal returns PayloadTooLarge otherwise); the PQ flight ensures it by
        // capping the chunk size via `pq_flight_max_chunk_size`.
        let pad_len = profile_pad.saturating_add(extra_pad).min(u16::MAX as usize);
        self.write_padding_suffix(pad_len, rng, out);
    }

    /// Append a padding suffix of EXACTLY `pad_len` random bytes plus the 2-byte
    /// length trailer, ignoring this profile's `[min,max]` sampling. The CONNECT
    /// shaping (C3) uses this to hit a precise size band; sampling here would push
    /// the record off its band under a non-default `TrafficConfig`. `pad_len` is
    /// clamped to the u16 trailer's range so it can never disagree with the byte
    /// count it pads.
    pub fn write_exact_padding_suffix<R>(&self, pad_len: usize, rng: &mut R, out: &mut Vec<u8>)
    where
        R: Rng + RngCore + ?Sized,
    {
        self.write_padding_suffix(pad_len.min(u16::MAX as usize), rng, out);
    }

    fn write_padding_suffix<R>(&self, pad_len: usize, rng: &mut R, out: &mut Vec<u8>)
    where
        R: Rng + RngCore + ?Sized,
    {
        let trailer = (pad_len as u16).to_be_bytes();
        if pad_len != 0 {
            let start = out.len();
            out.resize(start + pad_len + 2, 0);
            rng.fill_bytes(&mut out[start..start + pad_len]);
            out[start + pad_len] = trailer[0];
            out[start + pad_len + 1] = trailer[1];
        } else {
            out.extend_from_slice(&trailer);
        }
    }

    fn sample_padding_len<R>(&self, payload_len: usize, rng: &mut R) -> u16
    where
        R: Rng + ?Sized,
    {
        if self.min == self.max {
            return self.min;
        }

        // Single 64-bit draw split into four independent 16-bit uniforms via
        // multiply-high range reduction, avoiding up to 4 separate rejection-
        // sampling RNG calls per record.
        let r = rng.next_u64();
        let r0 = r as u16;
        let r1 = (r >> 16) as u16;
        let r2 = (r >> 32) as u16;
        let r3 = (r >> 48) as u16;

        // Max observed packet target is 1500; larger payloads always yield
        // `needed == 0`, which cannot fall in `min + 1..=max`.
        const MAX_OBSERVED_TARGET: usize = 1500;
        if payload_len.saturating_add(2) < MAX_OBSERVED_TARGET && ((u32::from(r0) * 100) >> 16) < 55
        {
            let idx = ((u32::from(r1) * OBSERVED_PACKET_TARGETS.len() as u32) >> 16) as usize;
            let target = OBSERVED_PACKET_TARGETS[idx];
            let needed = usize::from(target).saturating_sub(payload_len.saturating_add(2));
            // Unreachable targets fall through to the random draw. Clamping
            // them would concentrate record sizes at a configured bound.
            if (usize::from(self.min) + 1..=usize::from(self.max)).contains(&needed) {
                return needed as u16;
            }
        }

        let span = self.max - self.min;
        let bucket = (u32::from(r2) * 100) >> 16;
        let capped_span = if bucket < 70 {
            span.min(64)
        } else if bucket < 92 {
            span.min(256)
        } else {
            span
        };
        let offset = ((u32::from(r3) * (u32::from(capped_span) + 1)) >> 16) as u16;
        self.min + offset
    }

    pub fn remove(padded: &[u8]) -> Result<Vec<u8>, TrafficError> {
        let plaintext_len = Self::unpadded_len(padded)?;
        Ok(padded[..plaintext_len].to_vec())
    }

    pub fn remove_in_place(padded: &mut Vec<u8>) -> Result<(), TrafficError> {
        let plaintext_len = Self::unpadded_len(padded)?;
        padded.truncate(plaintext_len);
        Ok(())
    }

    pub(crate) const EOF_SENTINEL_TRAILER: u16 = u16::MAX;

    pub(crate) fn is_eof_trailer(padded: &[u8]) -> bool {
        padded.len() >= 2
            && u16::from_be_bytes([padded[padded.len() - 2], padded[padded.len() - 1]])
                == Self::EOF_SENTINEL_TRAILER
    }

    /// Sample padding for an AEAD-authenticated single-stream EOF record.
    /// Always emits at least 1 pad byte so the sealed outer TLS record carries
    /// at least `1 + 2 (trailer) + 16 (tag) = 19` payload bytes (`24` wire
    /// bytes) — matching a real TLS 1.3 `close_notify` alert (`2` alert bytes
    /// `+ 1` inner content type `+ 16` tag = `19`) rather than an impossible
    /// `18`-byte record under the default `0/0` profile.
    pub(crate) fn sample_eof_pad_len<R>(&self, rng: &mut R) -> usize
    where
        R: Rng + ?Sized,
    {
        (self.sample_padding_len(0, rng) as usize).max(1)
    }

    pub(crate) fn unpadded_len(padded: &[u8]) -> Result<usize, TrafficError> {
        if padded.len() < 2 {
            return Err(TrafficError::PaddedFrameTooShort);
        }

        let pad_len =
            u16::from_be_bytes([padded[padded.len() - 2], padded[padded.len() - 1]]) as usize;
        if pad_len + 2 > padded.len() {
            return Err(TrafficError::PaddingLengthOutOfRange);
        }

        Ok(padded.len() - pad_len - 2)
    }
}

impl TimingProfile {
    pub fn from_config(config: TrafficConfig) -> Self {
        Self {
            min: Duration::from_millis(config.min_delay_ms as u64),
            max: Duration::from_millis(config.max_delay_ms as u64),
        }
    }

    pub fn is_enabled(&self) -> bool {
        !self.max.is_zero()
    }

    pub fn sample_delay<R>(&self, rng: &mut R) -> Duration
    where
        R: Rng + ?Sized,
    {
        if self.min >= self.max {
            return self.min;
        }
        if rng.gen_range(0..100) < 60 {
            let sampled = OBSERVED_DELAY_MS[rng.gen_range(0..OBSERVED_DELAY_MS.len())] as u64;
            let clamped = sampled.clamp(self.min.as_millis() as u64, self.max.as_millis() as u64);
            return Duration::from_millis(clamped);
        }
        let min = self.min.as_millis() as u64;
        let max = self.max.as_millis() as u64;
        Duration::from_millis(rng.gen_range(min..=max))
    }
}

impl CoverTrafficProfile {
    pub fn from_config(config: TrafficConfig) -> Self {
        Self {
            min_interval: Duration::from_millis(config.cover_min_interval_ms as u64),
            max_interval: Duration::from_millis(config.cover_max_interval_ms as u64),
        }
    }

    pub fn is_enabled(&self) -> bool {
        !self.max_interval.is_zero()
    }

    pub fn sample_interval<R>(&self, rng: &mut R) -> Duration
    where
        R: Rng + ?Sized,
    {
        if !self.is_enabled() || self.min_interval >= self.max_interval {
            return self.min_interval;
        }

        let min = self.min_interval.as_millis() as u64;
        let max = self.max_interval.as_millis() as u64;
        Duration::from_millis(rng.gen_range(min..=max))
    }
}

/// Handshake-only anti-TLS-in-TLS and mux-control shaper (mitigates USENIX
/// Security 2024 encapsulated-TLS 3-turn flight fingerprinting and standalone
/// mux control tells without touching steady-state bulk or non-TLS user data).
///
/// Unlike global random padding — which destroys Safari's native `16401`-byte
/// full TLS record regime and creates an easily learnable ML/DL signature — this
/// shaper acts ONLY on:
/// - **Inner TLS handshake turns** (2–3 records per inner TLS session):
///   - **ClientHello (C2S)**: right-skewed browser-magnitude range (`[2500, 5600]`
///     bytes, above all classical and PQ inner ClientHello bands).
///   - **ServerHello + Certificate + Finished (S2C)**: right-skewed response
///     range (`[8600, 14200]` bytes — above all inner ServerHello/Cert bands
///     while fitting comfortably inside TCP IW10 = 14,480 B to avoid WAN TTFB
///     stalls).
///   - **ClientFinished / CCS (C2S)**: right-skewed range (`[1100, 3600]` bytes,
///     overlapping the ClientHello range to avoid a rigid `FIN < CH` staircase).
/// - **ParallaX mux protocol control frames** (NEVER any record carrying
///   non-empty user `Data`):
///   - **Non-TLS `MuxFrame::Open`-only records**: snapped onto C3
///     `CONNECT_RECORD_SIZE_BANDS` (+ jitter) so mux `Open` and `PX1A` UDP
///     associate never leak `host.len()`.
///   - **Standalone zero-payload control-only mux records** (`Fin`, `Reset`,
///     `Cover`, empty `Data` ACK): sampled onto directional Safari 27 HTTP/2
///     small-control record lengths observed in `safari27_tcp*_records.tsv`,
///     eliminating the constant `31`-byte (`0` occurrences in Safari 27) tell.
///
/// Every post-handshake data record and every non-TLS user data record receives
/// **zero** extra padding and **zero** artificial delay, preserving native
/// `16401`-byte bulk records and full parallel-AEAD throughput. Padding rides on
/// the existing self-describing 2-byte record trailer, so wire compatibility with
/// older peers is preserved unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct MuxStreamTlsState {
    stream_id: u32,
    /// Remaining bytes of a fragmented inner TLS ClientHello record still
    /// expected on this stream before the one-shot ClientFinished pad may fire.
    ch_remaining: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsInTlsShaper {
    client_to_server: bool,
    /// Single-stream (non-mux) flag: set when an inner ClientHello was shaped,
    /// consumed on the very next small C2S record once `single_ch_remaining`
    /// reaches zero.
    single_pending_finished: bool,
    single_ch_remaining: u16,
    /// Bounded ring of active mux stream IDs awaiting their one-shot C2S
    /// ClientFinished pad (`stream_id == 0` = empty slot; mux stream IDs >= 1).
    mux_pending_finished: [MuxStreamTlsState; Self::MUX_SLOTS],
    mux_cursor: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnerTlsTurn {
    ClientHello,
    ServerHello,
    ClientFinished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShapingAction {
    InnerTls(InnerTlsTurn),
    MuxNonTlsOpen,
    MuxControlOnly,
}

impl TlsInTlsShaper {
    /// 32 concurrent stream slots (~256 B inline, zero heap allocation) prevents
    /// ring eviction during parallel browser page loads while staying negligible
    /// under `MemoryProfile::Constrained`.
    const MUX_SLOTS: usize = 32;
    const MUX_MAGIC: &'static [u8; 4] = b"PX1M";
    const CONNECT_MAGIC: &'static [u8; 4] = b"PX1C";
    const MUX_HEADER_LEN: usize = 13;
    const MUX_KIND_OPEN: u8 = 1;
    const MUX_KIND_DATA: u8 = 2;
    const MUX_KIND_FIN: u8 = 3;
    const MUX_KIND_RESET: u8 = 4;
    const DATA_RECORD_WIRE_OVERHEAD: usize = 2 + 16;

    // Target plaintext ranges chosen to sit cleanly above USENIX'24 TLS-in-TLS
    // 3-turn windows (CH <= 2400, SH+Cert <= 8500, Finished <= 700), keep S2C
    // inside TCP IW10 (14,480 B wire), overlap CH/FIN to prevent a rigid size
    // staircase, and use right-skewed sampling (no flat uniform box and no
    // mod-64 or power-of-two quantization).
    const CH_TARGET_MIN: usize = 2_500;
    const CH_TARGET_SPLIT: usize = 4_100;
    const CH_TARGET_MAX: usize = 5_600;
    const SH_TARGET_MIN: usize = 8_600;
    const SH_TARGET_SPLIT: usize = 11_600;
    const SH_TARGET_MAX: usize = 14_200;
    const FIN_TARGET_MIN: usize = 1_100;
    const FIN_TARGET_SPLIT: usize = 2_400;
    const FIN_TARGET_MAX: usize = 3_600;
    const FIN_MAX_PAYLOAD: usize = 2_048;

    // Directional Safari 27 HTTP/2 small-control TLS 1.3 record payload lengths
    // (>= 44 B for C2S, >= 32 B for S2C) directly observed in
    // `tests/fixtures/safari27_tcp_records.tsv` and
    // `tests/fixtures/safari27_tcp_bigpost_records.tsv`. Every single length is
    // present in that direction's real Safari capture (31 B occurs 0 times in
    // 6,062 Safari records). Duplicated entries reflect empirical prevalence.
    const SAFARI_C2S_MUX_CONTROL_TARGETS: [usize; 10] = [44, 44, 44, 44, 47, 53, 55, 98, 98, 102];
    const SAFARI_S2C_MUX_CONTROL_TARGETS: [usize; 14] =
        [32, 32, 32, 43, 53, 55, 56, 56, 56, 69, 82, 108, 108, 151];

    pub const fn new(client_to_server: bool) -> Self {
        Self {
            client_to_server,
            single_pending_finished: false,
            single_ch_remaining: 0,
            mux_pending_finished: [MuxStreamTlsState {
                stream_id: 0,
                ch_remaining: 0,
            }; Self::MUX_SLOTS],
            mux_cursor: 0,
        }
    }

    /// Record that a single-stream CONNECT's 0-RTT `initial_payload` already
    /// carried an inner TLS ClientHello, so the first small C2S record in the
    /// steady-state relay (inner ClientFinished) is still shaped.
    pub fn note_initial_client_hello(&mut self) {
        if self.client_to_server {
            self.single_pending_finished = true;
            self.single_ch_remaining = 0;
        }
    }

    /// Compute extra padding for a single-stream `CONNECT` record whose 0-RTT
    /// `initial_payload` carries an inner TLS ClientHello (classical or PQ
    /// X25519MLKEM768 > 1500 B). Keeps the outer `CONNECT` record cleanly above
    /// USENIX'24's ClientHello bands instead of falling through `CONNECT_RECORD_SIZE_BANDS`
    /// unshaped.
    pub fn client_hello_shaping_pad<R>(
        payload_len: usize,
        max_extra_pad: usize,
        rng: &mut R,
    ) -> usize
    where
        R: Rng + ?Sized,
    {
        if max_extra_pad == 0 {
            return 0;
        }
        Self::sample_turn_extra_pad(InnerTlsTurn::ClientHello, payload_len, max_extra_pad, rng)
    }

    /// Returns whether `bytes` begins with a plausible TLS 1.0–1.3 ClientHello
    /// record (`0x16 0x03 0x01..=0x03 <len> 0x01`).
    pub fn looks_like_tls_client_hello(bytes: &[u8]) -> bool {
        Self::tls_handshake_record_len(bytes, 0x01).is_some()
    }

    /// Returns whether `bytes` begins with a plausible TLS 1.0–1.3 ServerHello
    /// record (`0x16 0x03 0x01..=0x03 <len> 0x02`).
    pub fn looks_like_tls_server_hello(bytes: &[u8]) -> bool {
        Self::tls_handshake_record_len(bytes, 0x02).is_some()
    }

    fn tls_handshake_record_len(bytes: &[u8], hs_type: u8) -> Option<usize> {
        if bytes.len() < 6 {
            return None;
        }
        if bytes[0] != 0x16 || bytes[1] != 0x03 || !(0x01..=0x03).contains(&bytes[2]) {
            return None;
        }
        let rec_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
        ((32..=16_384).contains(&rec_len) && bytes[5] == hs_type).then_some(rec_len)
    }

    /// If `bytes` starts a TLS ClientHello record, return how many trailing
    /// bytes of that ClientHello record have not yet arrived in `bytes` (`0`
    /// when the full record is already contained in `bytes`).
    fn client_hello_remaining(bytes: &[u8]) -> Option<u16> {
        let rec_len = Self::tls_handshake_record_len(bytes, 0x01)?;
        let total_rec_len = 5usize.saturating_add(rec_len);
        let remaining = total_rec_len.saturating_sub(bytes.len());
        Some(remaining.min(u16::MAX as usize) as u16)
    }

    /// Compute the extra padding suffix length (in `[0, max_extra_pad]`) for
    /// `payload`, updating internal one-shot ClientFinished state. Returns `0`
    /// for all non-TLS user data and all post-handshake steady-state records.
    pub fn extra_pad_for_record<R>(
        &mut self,
        payload: &[u8],
        max_extra_pad: usize,
        rng: &mut R,
    ) -> usize
    where
        R: Rng + ?Sized,
    {
        if max_extra_pad == 0 || payload.is_empty() {
            return 0;
        }
        let action = if payload.len() >= Self::MUX_HEADER_LEN && &payload[..4] == Self::MUX_MAGIC {
            self.classify_mux_batch(payload)
        } else {
            self.classify_raw_stream(payload)
        };
        let Some(action) = action else {
            return 0;
        };

        match action {
            ShapingAction::InnerTls(turn) => {
                Self::sample_turn_extra_pad(turn, payload.len(), max_extra_pad, rng)
            }
            ShapingAction::MuxNonTlsOpen => crate::protocol::command::control_frame_shaping_pad(
                payload.len(),
                max_extra_pad,
                rng,
            ),
            ShapingAction::MuxControlOnly => {
                self.sample_mux_control_pad(payload.len(), max_extra_pad, rng)
            }
        }
    }

    fn sample_skewed_range<R: Rng + ?Sized>(lo: usize, hi: usize, rng: &mut R) -> usize {
        if hi <= lo {
            return lo;
        }
        let a = rng.gen_range(lo..=hi);
        let b = rng.gen_range(lo..=hi);
        a.min(b)
    }

    fn sample_two_stage_skewed<R: Rng + ?Sized>(
        min: usize,
        split: usize,
        max: usize,
        rng: &mut R,
    ) -> usize {
        if rng.gen_range(0..100) < 65 {
            Self::sample_skewed_range(min, split, rng)
        } else {
            Self::sample_skewed_range(split + 1, max, rng)
        }
    }

    fn sample_turn_extra_pad<R: Rng + ?Sized>(
        turn: InnerTlsTurn,
        payload_len: usize,
        max_extra_pad: usize,
        rng: &mut R,
    ) -> usize {
        let (target, max_band, overflow_min, overflow_max) = match turn {
            InnerTlsTurn::ClientHello => (
                Self::sample_two_stage_skewed(
                    Self::CH_TARGET_MIN,
                    Self::CH_TARGET_SPLIT,
                    Self::CH_TARGET_MAX,
                    rng,
                ),
                Self::CH_TARGET_MAX,
                257,
                1_189,
            ),
            InnerTlsTurn::ServerHello => (
                Self::sample_two_stage_skewed(
                    Self::SH_TARGET_MIN,
                    Self::SH_TARGET_SPLIT,
                    Self::SH_TARGET_MAX,
                    rng,
                ),
                Self::SH_TARGET_MAX,
                419,
                1_913,
            ),
            InnerTlsTurn::ClientFinished => (
                Self::sample_two_stage_skewed(
                    Self::FIN_TARGET_MIN,
                    Self::FIN_TARGET_SPLIT,
                    Self::FIN_TARGET_MAX,
                    rng,
                ),
                Self::FIN_TARGET_MAX,
                193,
                743,
            ),
        };
        // If a handshake frame was already coalesced with bulk/application data
        // beyond the target ceiling, it is already outside every handshake
        // window — do not tack extra padding onto a large record.
        if payload_len >= max_band {
            return 0;
        }
        let desired = if payload_len < target {
            target - payload_len
        } else {
            let cap = (max_band - payload_len).max(overflow_min).min(overflow_max);
            Self::sample_skewed_range(overflow_min.min(cap), cap, rng)
        };
        desired.min(max_extra_pad)
    }

    fn sample_mux_control_pad<R: Rng + ?Sized>(
        &self,
        payload_len: usize,
        max_extra_pad: usize,
        rng: &mut R,
    ) -> usize {
        let raw_wire = payload_len.saturating_add(Self::DATA_RECORD_WIRE_OVERHEAD);
        let targets: &[usize] = if self.client_to_server {
            &Self::SAFARI_C2S_MUX_CONTROL_TARGETS
        } else {
            &Self::SAFARI_S2C_MUX_CONTROL_TARGETS
        };
        let mut candidates = [0usize; 14];
        let mut count = 0usize;
        for &target in targets {
            if target >= raw_wire && target - raw_wire <= max_extra_pad {
                candidates[count] = target - raw_wire;
                count += 1;
            }
        }
        if count == 0 {
            return 0;
        }
        candidates[rng.gen_range(0..count)]
    }

    fn classify_raw_stream(&mut self, payload: &[u8]) -> Option<ShapingAction> {
        if self.client_to_server {
            if let Some(ch_rem) = Self::client_hello_remaining(payload) {
                self.single_pending_finished = true;
                self.single_ch_remaining = ch_rem;
                return Some(ShapingAction::InnerTls(InnerTlsTurn::ClientHello));
            }
            if self.single_pending_finished {
                if self.single_ch_remaining > 0 {
                    let consumed = payload.len().min(u16::MAX as usize) as u16;
                    self.single_ch_remaining = self.single_ch_remaining.saturating_sub(consumed);
                    return None;
                }
                self.single_pending_finished = false;
                if payload.len() <= Self::FIN_MAX_PAYLOAD {
                    return Some(ShapingAction::InnerTls(InnerTlsTurn::ClientFinished));
                }
            }
            None
        } else if Self::looks_like_tls_server_hello(payload) {
            Some(ShapingAction::InnerTls(InnerTlsTurn::ServerHello))
        } else {
            None
        }
    }

    fn classify_mux_batch(&mut self, payload: &[u8]) -> Option<ShapingAction> {
        let mut pos = 0usize;
        let mut detected_tls: Option<InnerTlsTurn> = None;
        let mut saw_any_frame = false;
        let mut saw_non_empty_data = false;
        let mut saw_open = false;
        let mut parsed_cleanly = true;

        while pos + Self::MUX_HEADER_LEN <= payload.len() {
            if &payload[pos..pos + 4] != Self::MUX_MAGIC {
                parsed_cleanly = false;
                break;
            }
            let stream_id = u32::from_be_bytes([
                payload[pos + 4],
                payload[pos + 5],
                payload[pos + 6],
                payload[pos + 7],
            ]);
            let kind = payload[pos + 8];
            let frame_len = u32::from_be_bytes([
                payload[pos + 9],
                payload[pos + 10],
                payload[pos + 11],
                payload[pos + 12],
            ]) as usize;
            let body_start = pos + Self::MUX_HEADER_LEN;
            let Some(body_end) = body_start.checked_add(frame_len) else {
                parsed_cleanly = false;
                break;
            };
            if body_end > payload.len() {
                parsed_cleanly = false;
                break;
            }
            let body = &payload[body_start..body_end];
            pos = body_end;
            saw_any_frame = true;

            if kind == Self::MUX_KIND_OPEN {
                saw_open = true;
            } else if kind == Self::MUX_KIND_DATA {
                if !body.is_empty() {
                    saw_non_empty_data = true;
                }
            } else if !body.is_empty() {
                // Defensive: standard Fin/Reset/Cover have empty bodies; never
                // classify a non-empty unknown frame as control-only.
                saw_non_empty_data = true;
            }

            if stream_id == 0 {
                continue;
            }

            if self.client_to_server {
                if kind == Self::MUX_KIND_OPEN {
                    if let Some(init) = Self::extract_connect_initial_payload(body) {
                        if let Some(ch_rem) = Self::client_hello_remaining(init) {
                            self.record_mux_pending(stream_id, ch_rem);
                            detected_tls = Some(InnerTlsTurn::ClientHello);
                        }
                    }
                } else if kind == Self::MUX_KIND_DATA {
                    if let Some(ch_rem) = Self::client_hello_remaining(body) {
                        self.record_mux_pending(stream_id, ch_rem);
                        detected_tls = Some(InnerTlsTurn::ClientHello);
                    } else if !body.is_empty()
                        && self.consume_mux_pending_after_ch(stream_id, body.len())
                        && payload.len() <= Self::FIN_MAX_PAYLOAD
                        && detected_tls.is_none()
                    {
                        detected_tls = Some(InnerTlsTurn::ClientFinished);
                    }
                } else if kind == Self::MUX_KIND_FIN || kind == Self::MUX_KIND_RESET {
                    self.clear_mux_pending(stream_id);
                }
            } else if kind == Self::MUX_KIND_DATA && Self::looks_like_tls_server_hello(body) {
                detected_tls = Some(InnerTlsTurn::ServerHello);
            }
        }

        if let Some(turn) = detected_tls {
            return Some(ShapingAction::InnerTls(turn));
        }
        if saw_non_empty_data {
            return None;
        }
        if parsed_cleanly && pos == payload.len() && saw_any_frame {
            if saw_open && self.client_to_server {
                return Some(ShapingAction::MuxNonTlsOpen);
            }
            return Some(ShapingAction::MuxControlOnly);
        }
        None
    }

    fn extract_connect_initial_payload(open_body: &[u8]) -> Option<&[u8]> {
        // ConnectRequest layout: b"PX1C" (4) | host_len (2) | host | port (2) | payload_len (4) | initial_payload
        if open_body.len() < 12 || &open_body[..4] != Self::CONNECT_MAGIC {
            return None;
        }
        let host_len = u16::from_be_bytes([open_body[4], open_body[5]]) as usize;
        let len_off = 6usize.checked_add(host_len)?.checked_add(2)?;
        let payload_start = len_off.checked_add(4)?;
        if payload_start > open_body.len() {
            return None;
        }
        let init_len = u32::from_be_bytes([
            open_body[len_off],
            open_body[len_off + 1],
            open_body[len_off + 2],
            open_body[len_off + 3],
        ]) as usize;
        let payload_end = payload_start.checked_add(init_len)?;
        if payload_end > open_body.len() {
            return None;
        }
        Some(&open_body[payload_start..payload_end])
    }

    fn record_mux_pending(&mut self, stream_id: u32, ch_remaining: u16) {
        for slot in &mut self.mux_pending_finished {
            if slot.stream_id == stream_id {
                slot.ch_remaining = ch_remaining;
                return;
            }
        }
        for slot in &mut self.mux_pending_finished {
            if slot.stream_id == 0 {
                slot.stream_id = stream_id;
                slot.ch_remaining = ch_remaining;
                return;
            }
        }
        self.mux_pending_finished[self.mux_cursor] = MuxStreamTlsState {
            stream_id,
            ch_remaining,
        };
        self.mux_cursor = (self.mux_cursor + 1) % Self::MUX_SLOTS;
    }

    fn consume_mux_pending_after_ch(&mut self, stream_id: u32, body_len: usize) -> bool {
        for slot in &mut self.mux_pending_finished {
            if slot.stream_id == stream_id {
                if slot.ch_remaining > 0 {
                    let consumed = body_len.min(u16::MAX as usize) as u16;
                    slot.ch_remaining = slot.ch_remaining.saturating_sub(consumed);
                    return false;
                }
                slot.stream_id = 0;
                slot.ch_remaining = 0;
                return true;
            }
        }
        false
    }

    fn clear_mux_pending(&mut self, stream_id: u32) {
        for slot in &mut self.mux_pending_finished {
            if slot.stream_id == stream_id {
                slot.stream_id = 0;
                slot.ch_remaining = 0;
                return;
            }
        }
    }
}

/// Byte-triggered reverse-channel cadence for TCP mux bulk transfers.
///
/// Real Safari HTTP/2 bulk transfers interleave tiny reverse-direction
/// `WINDOW_UPDATE` / control records (`26..=108B`) on the idle opposite leg
/// while receiving data, preventing 300+ consecutive unidirectional records.
/// Counting ONLY post-AEAD-open, non-empty `MuxFrameKind::Data` payload bytes
/// guarantees zero idle traffic, zero unauthenticated trigger, and zero
/// ping-pong amplification; CSPRNG-jittered byte thresholds avoid any fixed
/// period.
#[derive(Debug, Clone)]
pub struct BulkFeedbackCadence {
    received_bytes: usize,
    next_threshold: usize,
}

impl BulkFeedbackCadence {
    const MIN_THRESHOLD_BYTES: usize = 64 * 1024;
    const MAX_THRESHOLD_BYTES: usize = 256 * 1024;
    const DATA_RECORD_WIRE_OVERHEAD: usize = 18; // 2B pad-len trailer + 16B AEAD tag

    /// Observed Safari 27 C2S H2 small control record payload lengths during
    /// bulk downloads (`safari27_tcp_records.tsv`: 44B = 51.7%, 30B = 47.9%,
    /// combined 99.6% of small C2S AppData records).
    const SAFARI_C2S_FEEDBACK_TARGETS: [usize; 10] = [44, 44, 44, 44, 44, 30, 30, 30, 30, 30];

    /// Observed Safari 27 S2C H2 `WINDOW_UPDATE` / control record payload
    /// lengths during bulk uploads (`safari27_tcp_bigpost_records.tsv`:
    /// 26B = 45.7%, 30B = 28.2%, 56B = 18.1%, 108B = 6.0%; combined 98.0%).
    const SAFARI_S2C_FEEDBACK_TARGETS: [usize; 16] = [
        26, 26, 26, 26, 26, 26, 26, 30, 30, 30, 30, 30, 56, 56, 56, 108,
    ];

    pub fn new<R: Rng + ?Sized>(rng: &mut R) -> Self {
        Self {
            received_bytes: 0,
            next_threshold: Self::sample_threshold(rng),
        }
    }

    fn sample_threshold<R: Rng + ?Sized>(rng: &mut R) -> usize {
        rng.gen_range(Self::MIN_THRESHOLD_BYTES..=Self::MAX_THRESHOLD_BYTES)
    }

    /// Observe `payload_bytes` of authenticated non-empty `MuxFrameKind::Data`
    /// payload. Returns `true` when the jittered byte threshold is crossed and
    /// resets the accumulator with a fresh threshold.
    pub fn observe_payload_bytes<R: Rng + ?Sized>(
        &mut self,
        payload_bytes: usize,
        rng: &mut R,
    ) -> bool {
        if payload_bytes == 0 {
            return false;
        }
        self.received_bytes = self.received_bytes.saturating_add(payload_bytes);
        if self.received_bytes >= self.next_threshold {
            self.received_bytes = 0;
            self.next_threshold = Self::sample_threshold(rng);
            true
        } else {
            false
        }
    }

    /// Sample exact pad bytes for a decode-transparent empty-plaintext (`&[]`)
    /// outer TLS record so its encrypted payload length (`18 + pad`) lands
    /// directly on an observed Safari H2 reverse-control size.
    pub fn sample_empty_record_pad<R: Rng + ?Sized>(client_to_server: bool, rng: &mut R) -> usize {
        let targets: &[usize] = if client_to_server {
            &Self::SAFARI_C2S_FEEDBACK_TARGETS
        } else {
            &Self::SAFARI_S2C_FEEDBACK_TARGETS
        };
        let target = targets[rng.gen_range(0..targets.len())];
        target.saturating_sub(Self::DATA_RECORD_WIRE_OVERHEAD)
    }
}

/// Formal proofs (Kani) over the padding parser. Compiled ONLY under `cargo
/// kani` (which sets `cfg(kani)`); absent from a normal build/test.
#[cfg(kani)]
mod kani_proofs {
    use super::PaddingProfile;

    /// The 2-byte padding-length trailer is attacker-controlled. `unpadded_len`
    /// must NEVER panic (no integer underflow, no OOB index) for ANY input.
    /// Proven here over all byte contents for every length up to a bound that
    /// spans the guard boundary (len < 2, the 2-byte trailer, and pad_len vs
    /// len), complementing the randomized + Miri property test with an exhaustive
    /// check of the dangerous arithmetic.
    #[kani::proof]
    fn unpadded_len_never_panics() {
        const N: usize = 8;
        let len: usize = kani::any();
        kani::assume(len <= N);
        let mut buf = [0_u8; N];
        for b in buf.iter_mut() {
            *b = kani::any();
        }
        let _ = PaddingProfile::unpadded_len(&buf[..len]);
    }
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;

    #[test]
    fn padding_round_trip() {
        let profile = PaddingProfile::new(8, 8).unwrap();
        let mut rng = StdRng::seed_from_u64(9);

        let padded = profile.apply(b"hello", &mut rng);
        assert_eq!(padded.len(), 5 + 8 + 2);
        assert_eq!(PaddingProfile::remove(&padded).unwrap(), b"hello");

        let mut in_place = padded.clone();
        PaddingProfile::remove_in_place(&mut in_place).unwrap();
        assert_eq!(in_place, b"hello");
    }

    #[test]
    fn unpadded_len_never_panics_on_arbitrary_bytes() {
        // The 2-byte padding-length trailer is attacker-controlled untrusted
        // input. `remove` must reject malformed framing with an error and NEVER
        // panic (no integer underflow, no OOB slice) for ANY byte string and any
        // claimed pad_len. With the Miri lane over `traffic::`, this fuzzes the
        // parser for UB across diverse inputs and boundary pad_len values.
        let mut rng = StdRng::seed_from_u64(0x0BAD_F00D);
        // Full input coverage under normal `cargo test`; a smaller sweep under
        // the (much slower) Miri interpreter, which only needs a handful of
        // diverse inputs to surface any UB.
        let iters = if cfg!(miri) { 200 } else { 5000 };
        for _ in 0..iters {
            let len = rng.gen_range(0_usize..2048);
            let mut bytes: Vec<u8> = (0..len).map(|_| rng.gen::<u8>()).collect();
            // Half the time force the trailer to a uniformly-random u16 claimed
            // pad_len so the `pad_len + 2 > len` guard sees both far-over-length
            // values (the common case) and, occasionally, near-boundary ones.
            if len >= 2 && rng.gen_bool(0.5) {
                let [hi, lo] = rng.gen::<u16>().to_be_bytes();
                let n = bytes.len();
                bytes[n - 2] = hi;
                bytes[n - 1] = lo;
            }
            if let Ok(inner) = PaddingProfile::remove(&bytes) {
                // When accepted, framing is self-consistent: `inner` is the
                // leading prefix and inner + pad_len + 2 reconstructs the input.
                let pad_len =
                    u16::from_be_bytes([bytes[bytes.len() - 2], bytes[bytes.len() - 1]]) as usize;
                assert_eq!(inner.len() + pad_len + 2, bytes.len());
                assert_eq!(&inner[..], &bytes[..inner.len()]);
            }
        }
    }

    #[test]
    fn padding_round_trips_for_random_payloads_and_profiles() {
        // remove(apply(x)) == x across random (min,max) profiles and payloads,
        // and the padded length always lands in [payload+min+2, payload+max+2]
        // (the observed-target branch only selects padding within that range).
        let mut rng = StdRng::seed_from_u64(0x5EED_CAFE);
        let iters = if cfg!(miri) { 100 } else { 2000 };
        for _ in 0..iters {
            let a = rng.gen_range(0..=300_u16);
            let b = rng.gen_range(0..=300_u16);
            let (min, max) = (a.min(b), a.max(b));
            let profile = PaddingProfile::new(min, max).unwrap();
            let payload_len = rng.gen_range(0_usize..512);
            let payload: Vec<u8> = (0..payload_len).map(|_| rng.gen::<u8>()).collect();

            let padded = profile.apply(&payload, &mut rng);
            assert!(padded.len() >= payload.len() + min as usize + 2);
            assert!(padded.len() <= payload.len() + max as usize + 2);

            assert_eq!(
                PaddingProfile::remove(&padded).unwrap(),
                payload,
                "remove(apply(x)) must equal x"
            );
            let mut in_place = padded.clone();
            PaddingProfile::remove_in_place(&mut in_place).unwrap();
            assert_eq!(in_place, payload);
        }
    }

    #[test]
    fn rejects_invalid_padding() {
        assert!(matches!(
            PaddingProfile::remove(&[0, 10]),
            Err(TrafficError::PaddingLengthOutOfRange)
        ));
    }

    #[test]
    fn sampled_padding_stays_in_range() {
        let profile = PaddingProfile::new(3, 777).unwrap();
        let mut rng = StdRng::seed_from_u64(10);

        for _ in 0..1000 {
            let padded = profile.apply(b"x", &mut rng);
            let pad_len = u16::from_be_bytes([padded[padded.len() - 2], padded[padded.len() - 1]]);
            assert!((3..=777).contains(&pad_len));
        }
    }

    #[test]
    fn unreachable_observed_targets_do_not_concentrate_padding_at_the_maximum() {
        let profile = PaddingProfile::new(0, 32).unwrap();
        let mut rng = StdRng::seed_from_u64(17);

        // Even the smallest observed target needs 49 bytes of padding here.
        let maximum_count = (0..1024)
            .filter(|_| profile.sample_padding_len(13, &mut rng) == 32)
            .count();
        assert!(
            maximum_count < 100,
            "maximum selected {maximum_count} times"
        );
    }

    #[test]
    fn observed_profile_can_pad_toward_large_packets() {
        let profile = PaddingProfile::new(0, 1500).unwrap();
        let mut rng = StdRng::seed_from_u64(44);
        let mut saw_large = false;

        for _ in 0..200 {
            let padded = profile.apply(&[0_u8; 32], &mut rng);
            if padded.len() > 1000 {
                saw_large = true;
                break;
            }
        }

        assert!(saw_large);
    }

    #[test]
    fn cover_profile_can_be_disabled_or_jittered() {
        let disabled = CoverTrafficProfile::from_config(TrafficConfig {
            cover_min_interval_ms: 0,
            cover_max_interval_ms: 0,
            ..TrafficConfig::default()
        });
        assert!(!disabled.is_enabled());

        let cover = CoverTrafficProfile::from_config(TrafficConfig {
            cover_min_interval_ms: 10,
            cover_max_interval_ms: 20,
            ..TrafficConfig::default()
        });
        let mut rng = StdRng::seed_from_u64(55);
        for _ in 0..64 {
            let sampled = cover.sample_interval(&mut rng);
            assert!(sampled >= Duration::from_millis(10));
            assert!(sampled <= Duration::from_millis(20));
        }
    }

    #[test]
    fn timing_profile_can_be_disabled_or_enabled() {
        let disabled = TimingProfile::from_config(TrafficConfig::default());
        assert!(!disabled.is_enabled());

        let enabled = TimingProfile::from_config(TrafficConfig {
            min_delay_ms: 0,
            max_delay_ms: 1,
            ..TrafficConfig::default()
        });
        assert!(enabled.is_enabled());
    }

    #[test]
    fn padding_profile_rejects_inverted_range() {
        assert!(matches!(
            PaddingProfile::new(20, 10),
            Err(TrafficError::InvalidPaddingRange)
        ));
        assert!(matches!(
            PaddingProfile::from_config(TrafficConfig {
                min_padding: 10,
                max_padding: 5,
                ..TrafficConfig::default()
            }),
            Err(TrafficError::InvalidPaddingRange)
        ));
    }

    #[test]
    fn padding_profile_exposes_max_len() {
        let profile = PaddingProfile::new(0, 42).unwrap();
        assert_eq!(profile.max_len(), 42);
    }

    #[test]
    fn padding_remove_rejects_short_buffer() {
        assert!(matches!(
            PaddingProfile::remove(&[]),
            Err(TrafficError::PaddedFrameTooShort)
        ));
        assert!(matches!(
            PaddingProfile::remove(&[0x55]),
            Err(TrafficError::PaddedFrameTooShort)
        ));

        let mut buf = vec![0_u8];
        assert!(matches!(
            PaddingProfile::remove_in_place(&mut buf),
            Err(TrafficError::PaddedFrameTooShort)
        ));
        assert_eq!(buf, vec![0_u8]);
    }

    #[test]
    fn padding_remove_in_place_rejects_oversized_pad_length() {
        let mut buf = vec![0xAA_u8, 0x00, 0x10];
        assert!(matches!(
            PaddingProfile::remove_in_place(&mut buf),
            Err(TrafficError::PaddingLengthOutOfRange)
        ));
    }

    #[test]
    fn padding_remove_in_place_trims_to_unpadded_len() {
        let profile = PaddingProfile::new(4, 4).unwrap();
        let mut rng = StdRng::seed_from_u64(0);
        let padded = profile.apply(b"abcd", &mut rng);
        let mut buf = padded.clone();
        PaddingProfile::remove_in_place(&mut buf).unwrap();
        assert_eq!(buf, b"abcd");
    }

    #[test]
    fn timing_profile_returns_min_when_range_is_inverted_or_collapsed() {
        let profile = TimingProfile::from_config(TrafficConfig {
            min_delay_ms: 5,
            max_delay_ms: 5,
            ..TrafficConfig::default()
        });
        let mut rng = StdRng::seed_from_u64(0);
        for _ in 0..32 {
            assert_eq!(profile.sample_delay(&mut rng), Duration::from_millis(5));
        }
    }

    #[test]
    fn timing_profile_samples_within_range() {
        let profile = TimingProfile::from_config(TrafficConfig {
            min_delay_ms: 1,
            max_delay_ms: 7,
            ..TrafficConfig::default()
        });
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..256 {
            let sample = profile.sample_delay(&mut rng);
            assert!(sample >= Duration::from_millis(1));
            assert!(sample <= Duration::from_millis(7));
        }
    }

    #[test]
    fn cover_profile_returns_min_when_disabled_or_inverted() {
        let disabled = CoverTrafficProfile::from_config(TrafficConfig::default());
        let mut rng = StdRng::seed_from_u64(2);
        assert_eq!(disabled.sample_interval(&mut rng), Duration::ZERO);

        let inverted = CoverTrafficProfile::from_config(TrafficConfig {
            cover_min_interval_ms: 50,
            cover_max_interval_ms: 25,
            ..TrafficConfig::default()
        });
        // sample_interval first checks is_enabled(); since cover_max_interval_ms
        // is non-zero the profile is enabled, but min >= max collapses to min.
        assert_eq!(
            inverted.sample_interval(&mut rng),
            Duration::from_millis(50)
        );
    }

    fn synthetic_tls_hs(hs_type: u8, total_len: usize) -> Vec<u8> {
        let mut out = vec![0xAA; total_len.max(64)];
        let rec_len = (out.len() - 5) as u16;
        out[0] = 0x16;
        out[1] = 0x03;
        out[2] = 0x03;
        out[3..5].copy_from_slice(&rec_len.to_be_bytes());
        out[5] = hs_type;
        out
    }

    fn encode_mux_frame(stream_id: u32, kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(13 + body.len());
        out.extend_from_slice(b"PX1M");
        out.extend_from_slice(&stream_id.to_be_bytes());
        out.push(kind);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn tls_in_tls_shaper_leaves_plaintext_and_post_handshake_bulk_untouched() {
        let mut c2s = TlsInTlsShaper::new(true);
        let mut s2c = TlsInTlsShaper::new(false);
        let mut rng = StdRng::seed_from_u64(101);

        // Plaintext HTTP & bulk buffers never trigger padding.
        assert_eq!(
            c2s.extra_pad_for_record(
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
                12_000,
                &mut rng
            ),
            0
        );
        assert_eq!(
            s2c.extra_pad_for_record(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest",
                12_000,
                &mut rng
            ),
            0
        );
        let bulk = vec![0x5A; 16_000];
        assert_eq!(c2s.extra_pad_for_record(&bulk, 383, &mut rng), 0);
        assert_eq!(s2c.extra_pad_for_record(&bulk, 383, &mut rng), 0);
    }

    #[test]
    fn tls_in_tls_shaper_shapes_single_stream_3_turn_handshake_then_stops() {
        let mut c2s = TlsInTlsShaper::new(true);
        let mut s2c = TlsInTlsShaper::new(false);
        let mut rng = StdRng::seed_from_u64(202);

        // Turn 0: ClientHello (517 B) -> padded into [2500, 5600].
        let ch = synthetic_tls_hs(0x01, 517);
        let pad0 = c2s.extra_pad_for_record(&ch, 15_000, &mut rng);
        assert!((2_500..=5_600).contains(&(ch.len() + pad0)));

        // Turn 1: ServerHello + Cert (4100 B) -> padded into [8600, 14200] (within IW10).
        let sh = synthetic_tls_hs(0x02, 4_100);
        let pad1 = s2c.extra_pad_for_record(&sh, 12_000, &mut rng);
        assert!((8_600..=14_200).contains(&(sh.len() + pad1)));

        // Turn 2: ClientFinished (120 B) -> padded into [1100, 3600].
        let fin = vec![0x17, 0x03, 0x03, 0x00, 0x73];
        let pad2 = c2s.extra_pad_for_record(&fin, 15_000, &mut rng);
        assert!((1_100..=3_600).contains(&(fin.len() + pad2)));

        // Turn 3+: steady-state HTTPS records get ZERO extra padding.
        let app_req = vec![0x17, 0x03, 0x03, 0x01, 0x20, 0x99];
        assert_eq!(c2s.extra_pad_for_record(&app_req, 15_000, &mut rng), 0);
        let app_resp = vec![0x17, 0x03, 0x03, 0x40, 0x00, 0x88];
        assert_eq!(s2c.extra_pad_for_record(&app_resp, 15_000, &mut rng), 0);
    }

    #[test]
    fn tls_in_tls_shaper_tracks_multiplexed_and_piggybacked_open_streams() {
        let mut c2s = TlsInTlsShaper::new(true);
        let mut s2c = TlsInTlsShaper::new(false);
        let mut rng = StdRng::seed_from_u64(303);

        // Stream 1: ClientHello piggybacked inside Mux Open (PX1C ConnectRequest).
        let ch1 = synthetic_tls_hs(0x01, 480);
        let mut connect = Vec::new();
        connect.extend_from_slice(b"PX1C");
        connect.extend_from_slice(&(11u16).to_be_bytes());
        connect.extend_from_slice(b"example.com");
        connect.extend_from_slice(&(443u16).to_be_bytes());
        connect.extend_from_slice(&(ch1.len() as u32).to_be_bytes());
        connect.extend_from_slice(&ch1);
        let open1 = encode_mux_frame(1, 1, &connect);
        let pad_open1 = c2s.extra_pad_for_record(&open1, 15_000, &mut rng);
        assert!((2_500..=5_600).contains(&(open1.len() + pad_open1)));

        // Stream 2: Data frame carrying ClientHello coalesced after an empty Open.
        let ch2 = synthetic_tls_hs(0x01, 512);
        let mut batch2 = encode_mux_frame(2, 1, b"PX1C\x00\x01a\x01\xbb\x00\x00\x00\x00");
        batch2.extend_from_slice(&encode_mux_frame(2, 2, &ch2));
        let pad_batch2 = c2s.extra_pad_for_record(&batch2, 15_000, &mut rng);
        assert!((2_500..=5_600).contains(&(batch2.len() + pad_batch2)));

        // ServerHello on stream 1 -> padded into [8600, 14200] (within IW10).
        let sh1 = encode_mux_frame(1, 2, &synthetic_tls_hs(0x02, 3_200));
        let pad_sh1 = s2c.extra_pad_for_record(&sh1, 13_000, &mut rng);
        assert!((8_600..=14_200).contains(&(sh1.len() + pad_sh1)));

        // ClientFinished on stream 1 and stream 2 both shaped once, then zero.
        let fin1 = encode_mux_frame(1, 2, &[0x17, 0x03, 0x03, 0x00, 0x40, 0x11]);
        let pad_fin1 = c2s.extra_pad_for_record(&fin1, 15_000, &mut rng);
        assert!((1_100..=3_600).contains(&(fin1.len() + pad_fin1)));
        assert_eq!(c2s.extra_pad_for_record(&fin1, 15_000, &mut rng), 0);

        let fin2 = encode_mux_frame(2, 2, &[0x17, 0x03, 0x03, 0x00, 0x40, 0x22]);
        let pad_fin2 = c2s.extra_pad_for_record(&fin2, 15_000, &mut rng);
        assert!((1_100..=3_600).contains(&(fin2.len() + pad_fin2)));
        assert_eq!(c2s.extra_pad_for_record(&fin2, 15_000, &mut rng), 0);
    }

    #[test]
    fn tls_in_tls_shaper_handles_fragmented_pq_client_hello_and_hrr() {
        let mut c2s = TlsInTlsShaper::new(true);
        let mut rng = StdRng::seed_from_u64(505);

        // 1544 B PQ X25519MLKEM768 ClientHello split across MSS (1448 B + 96 B).
        let pq_ch = synthetic_tls_hs(0x01, 1_544);
        let (part1, part2) = pq_ch.split_at(1_448);

        // Single-stream: part1 shapes as ClientHello; part2 (CH tail) does NOT
        // consume pending ClientFinished; real ClientFinished is shaped.
        let pad1 = c2s.extra_pad_for_record(part1, 14_000, &mut rng);
        assert!((2_500..=5_600).contains(&(part1.len() + pad1)));
        assert_eq!(
            c2s.extra_pad_for_record(part2, 14_000, &mut rng),
            0,
            "trailing fragment of ClientHello must not consume ClientFinished"
        );
        let fin = vec![
            0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x35,
        ];
        let pad_fin = c2s.extra_pad_for_record(&fin, 14_000, &mut rng);
        assert!((1_100..=3_600).contains(&(fin.len() + pad_fin)));
        assert_eq!(c2s.extra_pad_for_record(&fin, 14_000, &mut rng), 0);

        // Mux stream 7: fragmented PQ ClientHello followed by empty ACK, CH tail,
        // HRR ClientHello2, and finally ClientFinished.
        let f1 = encode_mux_frame(7, 2, part1);
        let f_empty_ack = encode_mux_frame(7, 2, &[]);
        let f2 = encode_mux_frame(7, 2, part2);
        let f_ch2 = encode_mux_frame(7, 2, &synthetic_tls_hs(0x01, 1_560));
        let f_fin = encode_mux_frame(7, 2, &fin);

        assert!(
            (2_500..=5_600).contains(&(f1.len() + c2s.extra_pad_for_record(&f1, 14_000, &mut rng)))
        );
        // Empty Data ACK is control-only (shaped onto C2S Safari control, never consumes pending).
        let ack_wire =
            f_empty_ack.len() + 18 + c2s.extra_pad_for_record(&f_empty_ack, 14_000, &mut rng);
        assert!(TlsInTlsShaper::SAFARI_C2S_MUX_CONTROL_TARGETS.contains(&ack_wire));
        // CH tail gets 0 pad and preserves pending state.
        assert_eq!(c2s.extra_pad_for_record(&f2, 14_000, &mut rng), 0);
        // HRR ClientHello2 re-arms pending state and shapes as CH.
        assert!((2_500..=5_600)
            .contains(&(f_ch2.len() + c2s.extra_pad_for_record(&f_ch2, 14_000, &mut rng))));
        // Real ClientFinished fires once, then stops.
        assert!((1_100..=3_600)
            .contains(&(f_fin.len() + c2s.extra_pad_for_record(&f_fin, 14_000, &mut rng))));
        assert_eq!(c2s.extra_pad_for_record(&f_fin, 14_000, &mut rng), 0);
    }

    #[test]
    fn tls_in_tls_shaper_tracks_32_concurrent_mux_streams() {
        let mut c2s = TlsInTlsShaper::new(true);
        let mut rng = StdRng::seed_from_u64(606);
        let ch = synthetic_tls_hs(0x01, 512);
        let fin = [0x17, 0x03, 0x03, 0x00, 0x35, 0xaa];

        for i in 0..32u32 {
            let sid = i * 2 + 1;
            let frame = encode_mux_frame(sid, 2, &ch);
            assert!(c2s.extra_pad_for_record(&frame, 15_000, &mut rng) > 0);
        }
        // Every one of the 32 streams must still have its ClientFinished shaped.
        for i in 0..32u32 {
            let sid = i * 2 + 1;
            let frame = encode_mux_frame(sid, 2, &fin);
            let pad = c2s.extra_pad_for_record(&frame, 15_000, &mut rng);
            assert!(
                (1_100..=3_600).contains(&(frame.len() + pad)),
                "stream {sid} ClientFinished evicted early"
            );
        }
    }

    #[test]
    fn tls_in_tls_shaper_shapes_standalone_mux_controls_and_non_tls_open_but_never_user_data() {
        use std::collections::BTreeSet;

        let mut c2s = TlsInTlsShaper::new(true);
        let mut s2c = TlsInTlsShaper::new(false);
        let mut rng = StdRng::seed_from_u64(707);

        // Standalone Fin/Reset/Cover never emit 31B and spread across real
        // directional Safari 27 H2 control sizes (never a single constant).
        let mut c2s_wires = BTreeSet::new();
        let mut s2c_wires = BTreeSet::new();
        for kind in [3u8, 4u8, 5u8] {
            let sid = if kind == 5 { 0 } else { 1 };
            let frame = encode_mux_frame(sid, kind, &[]);
            for _ in 0..64 {
                let cp = c2s.extra_pad_for_record(&frame, 15_000, &mut rng);
                let cw = frame.len() + 18 + cp;
                assert_ne!(cw, 31);
                assert!(TlsInTlsShaper::SAFARI_C2S_MUX_CONTROL_TARGETS.contains(&cw));
                c2s_wires.insert(cw);

                let sp = s2c.extra_pad_for_record(&frame, 15_000, &mut rng);
                let sw = frame.len() + 18 + sp;
                assert_ne!(sw, 31);
                assert!(TlsInTlsShaper::SAFARI_S2C_MUX_CONTROL_TARGETS.contains(&sw));
                s2c_wires.insert(sw);
            }
        }
        assert!(
            c2s_wires.len() >= 4,
            "C2S mux controls collapsed: {c2s_wires:?}"
        );
        assert!(
            s2c_wires.len() >= 5,
            "S2C mux controls collapsed: {s2c_wires:?}"
        );

        // Non-TLS MuxFrame::Open (both PX1C and PX1A) is shaped onto C3 bands.
        let open_px1c = encode_mux_frame(1, 1, b"PX1C\x00\x0bexample.com\x01\xbb\x00\x00\x00\x00");
        let open_px1a = encode_mux_frame(3, 1, b"PX1A\x00\x071.1.1.1\x00\x35");
        for frame in [&open_px1c, &open_px1a] {
            let pad = c2s.extra_pad_for_record(frame, 15_000, &mut rng);
            let wire = frame.len() + 18 + pad;
            assert!(
                crate::protocol::command::connect_record_size_is_shaped(wire),
                "non-TLS mux Open wire {wire} not on C3 band"
            );
        }

        // ANY non-empty non-TLS MuxFrame::Data (even coalesced with Fin!) gets
        // ZERO extra padding — never touches user data or bulk transfers.
        let small_data = encode_mux_frame(1, 2, b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(c2s.extra_pad_for_record(&small_data, 15_000, &mut rng), 0);
        assert_eq!(s2c.extra_pad_for_record(&small_data, 15_000, &mut rng), 0);
        let mut data_plus_fin = small_data.clone();
        data_plus_fin.extend_from_slice(&encode_mux_frame(1, 3, &[]));
        assert_eq!(
            c2s.extra_pad_for_record(&data_plus_fin, 15_000, &mut rng),
            0
        );
        assert_eq!(
            s2c.extra_pad_for_record(&data_plus_fin, 15_000, &mut rng),
            0
        );
        let bulk_data = encode_mux_frame(1, 2, &vec![0x5A; 16_370]);
        assert_eq!(c2s.extra_pad_for_record(&bulk_data, 0, &mut rng), 0);
        assert_eq!(s2c.extra_pad_for_record(&bulk_data, 0, &mut rng), 0);
    }

    #[test]
    fn eof_pad_len_is_at_least_one_byte_matching_tls13_close_notify() {
        let profile = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(808);
        assert_eq!(profile.sample_eof_pad_len(&mut rng), 1);
    }

    #[test]
    fn bulk_feedback_cadence_ignores_zero_and_hits_safari_h2_control_sizes() {
        let mut rng = StdRng::seed_from_u64(0xB01C);
        let mut cadence = BulkFeedbackCadence::new(&mut rng);
        for _ in 0..1_000 {
            assert!(!cadence.observe_payload_bytes(0, &mut rng));
        }
        let mut intervals = Vec::new();
        let mut since_last = 0usize;
        for _ in 0..2_000 {
            let step = 16_370;
            since_last += step;
            if cadence.observe_payload_bytes(step, &mut rng) {
                assert!(
                    (64 * 1024..=256 * 1024 + step).contains(&since_last),
                    "trigger interval {since_last} out of jittered range"
                );
                intervals.push(since_last);
                since_last = 0;
            }
        }
        assert!(intervals.len() >= 100);
        let unique: std::collections::BTreeSet<usize> = intervals.iter().copied().collect();
        assert!(
            unique.len() >= 5,
            "byte cadence must be jittered, not fixed-period: {unique:?}"
        );

        let c2s_expected = [30usize, 44];
        let s2c_expected = [26usize, 30, 56, 108];
        let mut c2s_seen = std::collections::BTreeSet::new();
        let mut s2c_seen = std::collections::BTreeSet::new();
        for _ in 0..256 {
            let c2s_pad = BulkFeedbackCadence::sample_empty_record_pad(true, &mut rng);
            let s2c_pad = BulkFeedbackCadence::sample_empty_record_pad(false, &mut rng);
            let c2s_wire = 18 + c2s_pad;
            let s2c_wire = 18 + s2c_pad;
            assert!(
                c2s_expected.contains(&c2s_wire),
                "unexpected C2S {c2s_wire}"
            );
            assert!(
                s2c_expected.contains(&s2c_wire),
                "unexpected S2C {s2c_wire}"
            );
            assert!(c2s_pad < usize::from(PaddingProfile::EOF_SENTINEL_TRAILER));
            assert!(s2c_pad < usize::from(PaddingProfile::EOF_SENTINEL_TRAILER));
            c2s_seen.insert(c2s_wire);
            s2c_seen.insert(s2c_wire);
        }
        assert_eq!(c2s_seen.len(), c2s_expected.len());
        assert_eq!(s2c_seen.len(), s2c_expected.len());
    }

    #[test]
    fn tls_in_tls_shaper_never_exceeds_max_extra_pad() {
        let mut rng = StdRng::seed_from_u64(404);
        let iters = if cfg!(miri) { 64 } else { 1000 };
        for i in 0..iters {
            let mut shaper = TlsInTlsShaper::new(i % 2 == 0);
            let len = rng.gen_range(0_usize..=64);
            let mut buf: Vec<u8> = (0..len).map(|_| rng.gen::<u8>()).collect();
            if len >= 6 && rng.gen_bool(0.5) {
                buf[0] = 0x16;
                buf[1] = 0x03;
                buf[2] = rng.gen_range(0x01..=0x03);
                buf[5] = if i % 2 == 0 { 0x01 } else { 0x02 };
            }
            let max_extra = rng.gen_range(0_usize..=16_383);
            let pad = shaper.extra_pad_for_record(&buf, max_extra, &mut rng);
            assert!(pad <= max_extra);
        }
    }
}
