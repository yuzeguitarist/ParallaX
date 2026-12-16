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

    pub(crate) fn sample_eof_pad_len<R>(&self, rng: &mut R) -> usize
    where
        R: Rng + ?Sized,
    {
        self.sample_padding_len(0, rng) as usize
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

/// Handshake-only anti-TLS-in-TLS shaper (mitigates USENIX Security 2024
/// encapsulated-TLS 3-turn flight fingerprinting without touching steady-state
/// bulk transfers).
///
/// Unlike global random padding — which destroys Safari's native `16401`-byte
/// full TLS record regime and creates an easily learnable ML/DL signature — this
/// shaper acts ONLY on the 2–3 outer records that carry an inner TLS handshake:
/// - **ClientHello (C2S)**: expands into a smooth browser-magnitude HTTP/2
///   request range (`[2500, 5400]` bytes, above all inner ClientHello bands).
/// - **ServerHello + Certificate + Finished (S2C)**: expands into a realistic
///   browser HTML/JS response range (`[8600, 14800]` bytes, above all inner
///   ServerHello/Cert bands).
/// - **ClientFinished / CCS (C2S)**: expands into `[1100, 2900]` bytes (above
///   all inner ClientFinished bands).
///
/// Every subsequent record on the stream (and every non-TLS stream) receives
/// **zero** extra padding and **zero** artificial delay, preserving native
/// `16401`-byte bulk records and full parallel-AEAD throughput. Padding rides on
/// the existing self-describing 2-byte record trailer, so wire compatibility with
/// older peers is preserved unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsInTlsShaper {
    client_to_server: bool,
    /// Single-stream (non-mux) flag: set when an inner ClientHello was shaped,
    /// consumed on the very next small C2S record (inner ClientFinished).
    single_pending_finished: bool,
    /// Bounded ring of active mux stream IDs awaiting their one-shot C2S
    /// ClientFinished pad (`0` = empty slot; mux stream IDs are always >= 1).
    mux_pending_finished: [u32; Self::MUX_SLOTS],
    mux_cursor: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InnerTlsTurn {
    ClientHello,
    ServerHello,
    ClientFinished,
}

impl TlsInTlsShaper {
    const MUX_SLOTS: usize = 8;
    const MUX_MAGIC: &'static [u8; 4] = b"PX1M";
    const CONNECT_MAGIC: &'static [u8; 4] = b"PX1C";
    const MUX_HEADER_LEN: usize = 13;
    const MUX_KIND_OPEN: u8 = 1;
    const MUX_KIND_DATA: u8 = 2;

    // Target plaintext ranges chosen to sit cleanly above USENIX'24 TLS-in-TLS
    // 3-turn windows (CH <= 2200, SH+Cert <= 7000, Finished <= 680) while
    // landing inside normal Safari 26 HTTP/2 request/response record buckets
    // with no mod-64 or power-of-two quantization.
    const CH_TARGET_MIN: usize = 2_500;
    const CH_TARGET_MAX: usize = 5_400;
    const SH_TARGET_MIN: usize = 8_600;
    const SH_TARGET_MAX: usize = 14_800;
    const FIN_TARGET_MIN: usize = 1_100;
    const FIN_TARGET_MAX: usize = 2_900;
    const FIN_MAX_PAYLOAD: usize = 2_048;

    pub const fn new(client_to_server: bool) -> Self {
        Self {
            client_to_server,
            single_pending_finished: false,
            mux_pending_finished: [0; Self::MUX_SLOTS],
            mux_cursor: 0,
        }
    }

    /// Record that a single-stream CONNECT's 0-RTT `initial_payload` already
    /// carried an inner TLS ClientHello, so the first small C2S record in the
    /// steady-state relay (inner ClientFinished) is still shaped.
    pub fn note_initial_client_hello(&mut self) {
        if self.client_to_server {
            self.single_pending_finished = true;
        }
    }

    /// Returns whether `bytes` begins with a plausible TLS 1.0–1.3 ClientHello
    /// record (`0x16 0x03 0x01..=0x03 <len> 0x01`).
    pub fn looks_like_tls_client_hello(bytes: &[u8]) -> bool {
        Self::looks_like_tls_handshake(bytes, 0x01)
    }

    /// Returns whether `bytes` begins with a plausible TLS 1.0–1.3 ServerHello
    /// record (`0x16 0x03 0x01..=0x03 <len> 0x02`).
    pub fn looks_like_tls_server_hello(bytes: &[u8]) -> bool {
        Self::looks_like_tls_handshake(bytes, 0x02)
    }

    fn looks_like_tls_handshake(bytes: &[u8], hs_type: u8) -> bool {
        if bytes.len() < 6 {
            return false;
        }
        if bytes[0] != 0x16 || bytes[1] != 0x03 || !(0x01..=0x03).contains(&bytes[2]) {
            return false;
        }
        let rec_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
        (32..=16_384).contains(&rec_len) && bytes[5] == hs_type
    }

    /// Compute the extra padding suffix length (in `[0, max_extra_pad]`) for
    /// `payload`, updating internal one-shot ClientFinished state. Returns `0`
    /// for all non-TLS traffic and all post-handshake steady-state records.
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
        let turn = if payload.len() >= Self::MUX_HEADER_LEN && &payload[..4] == Self::MUX_MAGIC {
            self.classify_mux_batch(payload)
        } else {
            self.classify_raw_stream(payload)
        };
        let Some(turn) = turn else {
            return 0;
        };

        let (target_min, target_max, overflow_min, overflow_max) = match turn {
            InnerTlsTurn::ClientHello => (Self::CH_TARGET_MIN, Self::CH_TARGET_MAX, 317, 1_189),
            InnerTlsTurn::ServerHello => (Self::SH_TARGET_MIN, Self::SH_TARGET_MAX, 613, 2_411),
            InnerTlsTurn::ClientFinished => (Self::FIN_TARGET_MIN, Self::FIN_TARGET_MAX, 193, 743),
        };
        let target = rng.gen_range(target_min..=target_max);
        let desired = if payload.len() < target {
            target - payload.len()
        } else {
            rng.gen_range(overflow_min..=overflow_max)
        };
        desired.min(max_extra_pad)
    }

    fn classify_raw_stream(&mut self, payload: &[u8]) -> Option<InnerTlsTurn> {
        if self.client_to_server {
            if Self::looks_like_tls_client_hello(payload) {
                self.single_pending_finished = true;
                return Some(InnerTlsTurn::ClientHello);
            }
            if self.single_pending_finished {
                self.single_pending_finished = false;
                if payload.len() <= Self::FIN_MAX_PAYLOAD {
                    return Some(InnerTlsTurn::ClientFinished);
                }
            }
            None
        } else if Self::looks_like_tls_server_hello(payload) {
            Some(InnerTlsTurn::ServerHello)
        } else {
            None
        }
    }

    fn classify_mux_batch(&mut self, payload: &[u8]) -> Option<InnerTlsTurn> {
        let mut pos = 0usize;
        let mut detected: Option<InnerTlsTurn> = None;

        while pos + Self::MUX_HEADER_LEN <= payload.len() {
            if &payload[pos..pos + 4] != Self::MUX_MAGIC {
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
                break;
            };
            if body_end > payload.len() {
                break;
            }
            let body = &payload[body_start..body_end];
            pos = body_end;

            if stream_id == 0 {
                continue;
            }

            if self.client_to_server {
                if kind == Self::MUX_KIND_OPEN {
                    if let Some(init) = Self::extract_connect_initial_payload(body) {
                        if Self::looks_like_tls_client_hello(init) {
                            self.record_mux_pending(stream_id);
                            detected = Some(InnerTlsTurn::ClientHello);
                        }
                    }
                } else if kind == Self::MUX_KIND_DATA {
                    if Self::looks_like_tls_client_hello(body) {
                        self.record_mux_pending(stream_id);
                        detected = Some(InnerTlsTurn::ClientHello);
                    } else if self.take_mux_pending(stream_id)
                        && payload.len() <= Self::FIN_MAX_PAYLOAD
                        && detected.is_none()
                    {
                        detected = Some(InnerTlsTurn::ClientFinished);
                    }
                }
            } else if kind == Self::MUX_KIND_DATA && Self::looks_like_tls_server_hello(body) {
                detected = Some(InnerTlsTurn::ServerHello);
            }
        }

        detected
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

    fn record_mux_pending(&mut self, stream_id: u32) {
        if self.mux_pending_finished.contains(&stream_id) {
            return;
        }
        for slot in &mut self.mux_pending_finished {
            if *slot == 0 {
                *slot = stream_id;
                return;
            }
        }
        self.mux_pending_finished[self.mux_cursor] = stream_id;
        self.mux_cursor = (self.mux_cursor + 1) % Self::MUX_SLOTS;
    }

    fn take_mux_pending(&mut self, stream_id: u32) -> bool {
        for slot in &mut self.mux_pending_finished {
            if *slot == stream_id {
                *slot = 0;
                return true;
            }
        }
        false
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

        // Turn 0: ClientHello (517 B) -> padded into [2500, 5400].
        let ch = synthetic_tls_hs(0x01, 517);
        let pad0 = c2s.extra_pad_for_record(&ch, 15_000, &mut rng);
        assert!((2_500..=5_400).contains(&(ch.len() + pad0)));

        // Turn 1: ServerHello + Cert (4100 B) -> padded into [8600, 14800].
        let sh = synthetic_tls_hs(0x02, 4_100);
        let pad1 = s2c.extra_pad_for_record(&sh, 12_000, &mut rng);
        assert!((8_600..=14_800).contains(&(sh.len() + pad1)));

        // Turn 2: ClientFinished (120 B) -> padded into [1100, 2900].
        let fin = vec![0x17, 0x03, 0x03, 0x00, 0x73];
        let pad2 = c2s.extra_pad_for_record(&fin, 15_000, &mut rng);
        assert!((1_100..=2_900).contains(&(fin.len() + pad2)));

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
        assert!((2_500..=5_400).contains(&(open1.len() + pad_open1)));

        // Stream 2: Data frame carrying ClientHello coalesced after an empty Open.
        let ch2 = synthetic_tls_hs(0x01, 512);
        let mut batch2 = encode_mux_frame(2, 1, b"PX1C\x00\x01a\x01\xbb\x00\x00\x00\x00");
        batch2.extend_from_slice(&encode_mux_frame(2, 2, &ch2));
        let pad_batch2 = c2s.extra_pad_for_record(&batch2, 15_000, &mut rng);
        assert!((2_500..=5_400).contains(&(batch2.len() + pad_batch2)));

        // ServerHello on stream 1 -> padded into [8600, 14800].
        let sh1 = encode_mux_frame(1, 2, &synthetic_tls_hs(0x02, 3_200));
        let pad_sh1 = s2c.extra_pad_for_record(&sh1, 13_000, &mut rng);
        assert!((8_600..=14_800).contains(&(sh1.len() + pad_sh1)));

        // ClientFinished on stream 1 and stream 2 both shaped once, then zero.
        let fin1 = encode_mux_frame(1, 2, &[0x17, 0x03, 0x03, 0x00, 0x40, 0x11]);
        let pad_fin1 = c2s.extra_pad_for_record(&fin1, 15_000, &mut rng);
        assert!((1_100..=2_900).contains(&(fin1.len() + pad_fin1)));
        assert_eq!(c2s.extra_pad_for_record(&fin1, 15_000, &mut rng), 0);

        let fin2 = encode_mux_frame(2, 2, &[0x17, 0x03, 0x03, 0x00, 0x40, 0x22]);
        let pad_fin2 = c2s.extra_pad_for_record(&fin2, 15_000, &mut rng);
        assert!((1_100..=2_900).contains(&(fin2.len() + pad_fin2)));
        assert_eq!(c2s.extra_pad_for_record(&fin2, 15_000, &mut rng), 0);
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
