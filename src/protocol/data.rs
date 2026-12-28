use std::ops::Range;

use aws_lc_rs::aead::LessSafeKey;
use rand::{rngs::StdRng, Rng, SeedableRng};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    crypto::{
        parallel::{self, CryptoPool},
        session::{
            self, AeadCodec, CipherSuite, SessionError, SharedCipher, AEAD_TAG_LEN, KEY_LEN,
            NONCE_LEN,
        },
    },
    tls::record::{self, TLS_CONTENT_APPLICATION_DATA, TLS_LEGACY_VERSION},
    traffic::{PaddingProfile, TlsInTlsShaper, TrafficError},
};

/// Maximum on-wire TLS record payload (the record `length` field: encrypted
/// content + AEAD tag) the data plane emits. Real Safari 27 over TLS 1.3 emits
/// full application-data records of exactly **16401** bytes — `16384` plaintext
/// `+ 1` TLS 1.3 inner content-type `+ 16` AEAD tag — measured across a bulk
/// download (`~/Desktop/safari-tcp/big.pcap`, sole full-record bucket). The
/// camouflage handshake/H2 path already emits 16401 (see
/// `Tls13Keys::encrypt_record`). The data plane must match so a length
/// classifier sees ONE record-size regime across the whole connection rather
/// than the camouflage→data `16401`→`16384` switch that was uniquely ParallaX
/// (A1). This caps the wire `length` field; with ParallaX's 2-byte self-pad
/// trailer a full record carries 16383 plaintext (16383 + 2 + 16 = 16401) — the
/// 1-byte-less-than-Safari plaintext split is invisible on the wire, only the
/// 16401 `length` field is observable. Deliberately NOT aliased to
/// `record::MAX_TLS_RECORD_PAYLOAD` (16384), which is the camouflage path's
/// *plaintext* chunk size and must stay 16384.
pub const OUTER_TLS_RECORD_LIMIT: usize = record::MAX_TLS_RECORD_PAYLOAD + 17;
/// Target size of a single relay read (`drain_ready_tcp_read` coalesces all
/// immediately-ready bytes up to this bound before sealing). Larger reads gather
/// more plaintext per cycle, so the bulk seal/open fans out across more crypto
/// pool workers in one dispatch (16 full records here vs 4 at 64 KiB), better
/// amortizing the pool's per-batch lock/dispatch cost on multi-core machines.
///
/// This is a read-coalescing/CPU-batching knob: records are still capped at
/// `max_plaintext_len` each, so the on-wire record sizes, count-per-byte, and
/// padding are unchanged — only how many records are sealed/written per relay
/// cycle changes (and TCP already coalesces segments regardless). With the
/// default config (timing jitter off, `max_delay_ms = 0`) the externally
/// observable behavior is identical. CAVEAT: when an operator enables timing
/// jitter, the server download loop samples one `TimingProfile::sample_delay`
/// per read burst, so a larger burst spaces the same per-burst pause over more
/// bytes — the inter-burst delay cadence under that opt-in knob does shift. That
/// shaping mechanism is an explicitly-deferred area; this knob does not aim to
/// change it and leaves the default (off) untouched. The worst-case up-front
/// `out.reserve` for one read stays bounded: with the `MIN_USABLE_PLAINTEXT_LEN`
/// floor a 256 KiB read is at most ~256 records, a few MiB of reserve even under
/// near-record-sized padding.
///
/// Aligned to `16 * max_plaintext_len(0)` (`16 * 16_383 = 262_128 <= 256 KiB`)
/// rather than `256 * 1024 = 262_144`: a `262_144`-byte saturated read leaves a
/// 16-byte remainder after 16 full records (`262_144 = 16 * 16_383 + 16`),
/// emitting a clockwork 34-byte runt record every 17th bulk record on the wire.
pub const RELAY_READ_BUFFER_TARGET: usize =
    16 * (OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN - PADDING_LEN_FIELD);

const PADDING_LEN_FIELD: usize = 2;

// Conservative AES-GCM retirement policy for these bounded records.
// RFC 9001 Appendix B gives q <= 2^35 / l, where l is plaintext + AAD blocks.
// Limit l to 2^12 and q to 2^23; check AAD too because the constructor is public.
const AES_GCM_RECORD_LIMIT: u64 = 1 << 23;
const AES_GCM_MAX_AUTH_BLOCKS: usize = 1 << 12;

#[derive(Debug, Error)]
pub enum DataRecordError {
    #[error("TLS record error: {0}")]
    TlsRecord(#[from] record::TlsRecordError),
    #[error("record is not TLS ApplicationData")]
    NotApplicationData,
    #[error("AEAD error: {0}")]
    Aead(#[from] SessionError),
    #[error("traffic shaping error: {0}")]
    Traffic(#[from] TrafficError),
    #[error("record_lens do not sum to plaintext length")]
    InvalidRecordLens,
    #[error("exact-padding count or aggregate wire length is invalid")]
    InvalidExactPadding,
    #[error("AES-GCM record key usage budget exceeded; establish a fresh session")]
    KeyUsageLimit,
}

pub struct DataRecordCodec {
    aead: AeadCodec,
    padding: PaddingProfile,
    aad: &'static [u8],
    tls_in_tls_shaper: Option<TlsInTlsShaper>,
    connect_tls_in_tls_shaping: bool,
}

#[cfg(test)]
thread_local! {
    static PARALLEL_SEAL_PANIC_GROUP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRecord {
    pub range: Range<usize>,
    pub plaintext_len: usize,
}

/// Outcome of opening a single-stream record that may carry an AEAD-authenticated
/// end-of-stream marker (`PaddingProfile::EOF_SENTINEL_TRAILER`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedRecord {
    Data(Range<usize>),
    Eof,
}

/// Token returned by [`DataRecordCodec::begin_record`]; consumed by
/// [`DataRecordCodec::finish_record`].
#[derive(Debug)]
#[must_use = "an unfinished record leaves a dangling TLS header in the output buffer"]
pub struct RecordBuilder {
    record_start: usize,
}

/// Parse and validate the prologue of one sealed application-data record at
/// `buf[offset..]`: it must parse as a TLS record header, be application-data,
/// have its full body present within `buf`, and carry at least an AEAD tag.
/// AES-GCM also requires the inner record size limit used in its key budget.
/// TLS authenticates the header (RFC 8446 5.2). This AEAD does not cover it, so a
/// changed version must fail here, as a changed type and length do.
fn validate_record_header(
    buf: &[u8],
    offset: usize,
    suite: CipherSuite,
) -> Result<record::TlsRecordHeader, DataRecordError> {
    let header = record::parse_header(&buf[offset..])?;
    if header.content_type != TLS_CONTENT_APPLICATION_DATA {
        return Err(DataRecordError::NotApplicationData);
    }
    if suite == CipherSuite::Aes256Gcm && header.payload_len > OUTER_TLS_RECORD_LIMIT {
        return Err(record::TlsRecordError::PayloadTooLarge(header.payload_len).into());
    }
    if buf.len() < offset + header.total_len {
        return Err(record::TlsRecordError::IncompletePayload.into());
    }
    if header.payload_len < AEAD_TAG_LEN || header.legacy_version != TLS_LEGACY_VERSION {
        return Err(SessionError::Aead.into());
    }
    Ok(header)
}

/// Enforce the record-partition contract shared by the serial and parallel
/// seal paths: `record_lens` must sum (without overflow) to exactly
/// `plaintext_len`. A violation would otherwise OOB-panic on the per-record
/// slice in release (where the previous debug_assert was compiled out) or
/// silently under-seal the tail; this turns it into a clean error.
fn validate_record_lens(
    record_lens: &[usize],
    plaintext_len: usize,
) -> Result<(), DataRecordError> {
    let sum = record_lens
        .iter()
        .try_fold(0usize, |acc, &len| acc.checked_add(len))
        .ok_or(DataRecordError::InvalidRecordLens)?;
    if sum != plaintext_len {
        return Err(DataRecordError::InvalidRecordLens);
    }
    Ok(())
}

fn exact_padded_record_capacity(
    payload_len: usize,
    total_pad: usize,
) -> Result<usize, DataRecordError> {
    if total_pad > u16::MAX as usize {
        return Err(record::TlsRecordError::PayloadTooLarge(total_pad).into());
    }
    let tls_len = payload_len
        .checked_add(total_pad)
        .and_then(|len| len.checked_add(PADDING_LEN_FIELD + AEAD_TAG_LEN))
        .ok_or(record::TlsRecordError::PayloadTooLarge(usize::MAX))?;
    if tls_len > OUTER_TLS_RECORD_LIMIT {
        return Err(record::TlsRecordError::PayloadTooLarge(tls_len).into());
    }
    tls_len
        .checked_add(record::TLS_HEADER_LEN)
        .ok_or(DataRecordError::InvalidExactPadding)
}

/// Validate the entire window before output allocation, RNG use or AEAD. In
/// particular, a bad LAST pad cannot consume a nonce for an earlier record.
fn validate_exact_padded_record_lens(
    record_lens: &[usize],
    pad_lens: &[usize],
    plaintext_len: usize,
) -> Result<usize, DataRecordError> {
    validate_record_lens(record_lens, plaintext_len)?;
    if record_lens.len() != pad_lens.len() {
        return Err(DataRecordError::InvalidExactPadding);
    }
    record_lens
        .iter()
        .zip(pad_lens)
        .try_fold(0usize, |total, (&len, &pad)| {
            total
                .checked_add(exact_padded_record_capacity(len, pad)?)
                .ok_or(DataRecordError::InvalidExactPadding)
        })
}

/// Key usage policy for the bounded record layer, shared with its Kani proofs.
fn checked_seal_end(
    usable: Result<(), SessionError>,
    suite: CipherSuite,
    sequence: u64,
    record_count: u64,
    aad_len: usize,
) -> Result<u64, DataRecordError> {
    usable?;
    if record_count == 0 {
        return Ok(sequence);
    }
    let end = sequence
        .checked_add(record_count)
        .ok_or(SessionError::NonceExhausted)?;
    if suite == CipherSuite::Aes256Gcm {
        let auth_blocks = (OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN)
            .div_ceil(16)
            .checked_add(aad_len.div_ceil(16));
        if end > AES_GCM_RECORD_LIMIT
            || auth_blocks.is_none_or(|blocks| blocks > AES_GCM_MAX_AUTH_BLOCKS)
        {
            return Err(DataRecordError::KeyUsageLimit);
        }
    }
    Ok(end)
}

fn check_padded_len(len: usize) -> Result<(), DataRecordError> {
    if len > OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN {
        return Err(
            record::TlsRecordError::PayloadTooLarge(len.saturating_add(AEAD_TAG_LEN)).into(),
        );
    }
    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn exact_padding_capacity_rejects_overflow_and_bounds_the_complete_record() {
        let payload_len: usize = kani::any();
        let pad: usize = kani::any();
        let result = exact_padded_record_capacity(payload_len, pad);
        let mathematical_tls_len = payload_len as u128 + pad as u128 + 18;
        let permitted =
            pad <= u16::MAX as usize && mathematical_tls_len <= OUTER_TLS_RECORD_LIMIT as u128;
        assert_eq!(result.is_ok(), permitted);
        if let Ok(wire_len) = result {
            assert_eq!(
                wire_len as u128,
                mathematical_tls_len + record::TLS_HEADER_LEN as u128
            );
            assert!(wire_len <= OUTER_TLS_RECORD_LIMIT + record::TLS_HEADER_LEN);
        }
    }

    #[kani::proof]
    fn padded_length_guard_enforces_the_budgeted_record_bound() {
        let len: usize = kani::any();
        let permitted = check_padded_len(len).is_ok();
        assert_eq!(permitted, len <= OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN);
        if permitted {
            assert!(len.checked_add(AEAD_TAG_LEN).unwrap() <= OUTER_TLS_RECORD_LIMIT);
        }
    }

    #[kani::proof]
    fn outbound_budget_acceptance_implies_bounded_unique_sequence_range() {
        let sequence: u64 = kani::any();
        let count: u64 = kani::any();
        let aad_len: usize = kani::any();
        let suite = if kani::any() {
            CipherSuite::Aes256Gcm
        } else {
            CipherSuite::ChaCha20Poly1305
        };
        if let Ok(end) = checked_seal_end(Ok(()), suite, sequence, count, aad_len) {
            assert_eq!(sequence.checked_add(count), Some(end));
            if count != 0 {
                if suite == CipherSuite::Aes256Gcm {
                    assert!(end <= AES_GCM_RECORD_LIMIT);
                    let blocks =
                        (OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN).div_ceil(16) + aad_len.div_ceil(16);
                    assert!(blocks <= AES_GCM_MAX_AUTH_BLOCKS);
                    // Independent security target: do not derive this bound
                    // from the configurable implementation limit constants.
                    assert!((end as u128) * (blocks as u128) <= (1u128 << 35));
                }
                let index: u64 = kani::any();
                if index < count {
                    let used = sequence.checked_add(index).unwrap();
                    assert!(used < end);
                    assert!(used < u64::MAX);
                }
            }
        }
    }

    #[kani::proof]
    fn outbound_budget_rejects_overflow_and_excess_usage() {
        let sequence: u64 = kani::any();
        let count: u64 = kani::any();
        let aad_len: usize = kani::any();
        let result = checked_seal_end(Ok(()), CipherSuite::Aes256Gcm, sequence, count, aad_len);
        if count == 0 {
            assert_eq!(result.unwrap(), sequence);
        } else {
            let end = sequence.checked_add(count);
            let blocks = (OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN)
                .div_ceil(16)
                .checked_add(aad_len.div_ceil(16));
            let permitted = end.map_or(false, |end| end <= AES_GCM_RECORD_LIMIT)
                && blocks.map_or(false, |blocks| blocks <= AES_GCM_MAX_AUTH_BLOCKS);
            assert_eq!(result.is_ok(), permitted);
        }
    }

    #[kani::proof]
    fn outbound_budget_rejects_poisoned_state_even_for_empty_batches() {
        let poisoned: bool = kani::any();
        let sequence: u64 = kani::any();
        let count: u64 = kani::any();
        let aad_len: usize = kani::any();
        let suite = if kani::any() {
            CipherSuite::Aes256Gcm
        } else {
            CipherSuite::ChaCha20Poly1305
        };
        let usable = if poisoned {
            Err(SessionError::Aead)
        } else {
            Ok(())
        };
        let result = checked_seal_end(usable, suite, sequence, count, aad_len);
        if poisoned {
            assert!(matches!(
                result,
                Err(DataRecordError::Aead(SessionError::Aead))
            ));
        } else if count == 0 {
            assert_eq!(result.unwrap(), sequence);
        }
    }
}

impl DataRecordCodec {
    pub fn new(aead: AeadCodec, padding: PaddingProfile, aad: &'static [u8]) -> Self {
        Self {
            aead,
            padding,
            aad,
            tls_in_tls_shaper: None,
            connect_tls_in_tls_shaping: false,
        }
    }

    /// Record whether `TrafficConfig::tls_in_tls_shaping` is enabled for
    /// single-stream 0-RTT `CONNECT` records carrying an inner TLS ClientHello,
    /// without activating the steady-state relay shaper prematurely.
    pub(crate) fn set_connect_tls_in_tls_shaping(&mut self, enabled: bool) {
        self.connect_tls_in_tls_shaping = enabled;
    }

    pub(crate) fn connect_tls_in_tls_shaping(&self) -> bool {
        self.connect_tls_in_tls_shaping
    }

    /// Enable or disable handshake-only anti-TLS-in-TLS shaping on steady-state
    /// data records emitted by this codec. Disabled by default so handshake,
    /// CONNECT, and unit-test codecs remain unchanged until the relay activates
    /// it.
    pub fn set_tls_in_tls_shaping(&mut self, enabled: bool) {
        self.tls_in_tls_shaper = if enabled {
            Some(TlsInTlsShaper::new(self.aad == CLIENT_TO_SERVER_AAD))
        } else {
            None
        };
    }

    pub fn tls_in_tls_shaping_enabled(&self) -> bool {
        self.tls_in_tls_shaper.is_some()
    }

    /// Inform an active client-side shaper that a single-stream CONNECT's 0-RTT
    /// `initial_payload` already carried an inner TLS ClientHello.
    pub fn note_initial_inner_tls_client_hello(&mut self) {
        if let Some(shaper) = self.tls_in_tls_shaper.as_mut() {
            shaper.note_initial_client_hello();
        }
    }

    pub fn protect_secret_memory(&self) {
        self.aead.protect_secret_memory();
    }

    /// Whether a seal batch of `record_count` records totalling `total_bytes` of
    /// payload is large enough to beat inline sealing for this codec's cipher
    /// suite. Hardware-accelerated AES-256-GCM seals 64–256 KiB batches faster
    /// inline than through the worker pool; ChaCha20-Poly1305 benefits at the
    /// lower [`should_parallelize_aead`] threshold.
    pub fn should_parallelize_seal(&self, record_count: usize, total_bytes: usize) -> bool {
        match self.aead.suite() {
            CipherSuite::ChaCha20Poly1305 => should_parallelize_aead(record_count, total_bytes),
            CipherSuite::Aes256Gcm => {
                record_count >= PARALLEL_AES_GCM_SEAL_MIN_RECORDS
                    && total_bytes >= PARALLEL_AES_GCM_SEAL_MIN_BYTES
            }
        }
    }

    /// Whether an open batch of `record_count` records totalling `total_bytes`
    /// beats inline in-place opening for this codec's cipher suite. Inline
    /// `open_concat_records` decrypts in place inside the caller's reused
    /// buffer without per-group allocations or drop-time zeroize scrubs,
    /// outperforming `open_concat_records_parallel` across all relay batch
    /// sizes on both suites.
    pub fn should_parallelize_open(&self, _record_count: usize, _total_bytes: usize) -> bool {
        false
    }

    fn ensure_seal_budget(&self, record_count: usize) -> Result<(), DataRecordError> {
        checked_seal_end(
            self.aead.ensure_usable(),
            self.aead.suite(),
            self.aead.sequence(),
            record_count as u64,
            self.aad.len(),
        )
        .map(|_| ())
    }

    fn ensure_open_budget(&self, record_count: usize) -> Result<(), DataRecordError> {
        // Enforce the sender's per-key record and AAD bounds against the peer.
        self.ensure_seal_budget(record_count)
    }

    fn seal_padded_payload(
        &mut self,
        plaintext: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], DataRecordError> {
        self.ensure_seal_budget(1)?;
        check_padded_len(plaintext.len())?;
        self.aead
            .seal_in_place_detached(plaintext, self.aad)
            .map_err(Into::into)
    }

    pub fn seal<R>(&mut self, payload: &[u8], rng: &mut R) -> Result<Vec<u8>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let mut out = Vec::with_capacity(record_capacity(payload.len(), self.padding.max_len()));
        self.seal_into(payload, rng, &mut out)?;
        Ok(out)
    }

    pub fn seal_into<R>(
        &mut self,
        payload: &[u8],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<std::ops::Range<usize>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        self.seal_into_reserved(payload, rng, out, true)
    }

    fn seal_into_reserved<R>(
        &mut self,
        payload: &[u8],
        rng: &mut R,
        out: &mut Vec<u8>,
        reserve_capacity: bool,
    ) -> Result<std::ops::Range<usize>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        if self.padding.max_len() == 0 && self.tls_in_tls_shaper.is_none() {
            let padded_len = payload
                .len()
                .checked_add(PADDING_LEN_FIELD)
                .ok_or(record::TlsRecordError::PayloadTooLarge(usize::MAX))?;
            let tls_payload_len = padded_len
                .checked_add(AEAD_TAG_LEN)
                .ok_or(record::TlsRecordError::PayloadTooLarge(usize::MAX))?;
            if tls_payload_len > OUTER_TLS_RECORD_LIMIT {
                return Err(record::TlsRecordError::PayloadTooLarge(tls_payload_len).into());
            }
            if reserve_capacity {
                out.reserve(record::TLS_HEADER_LEN + tls_payload_len);
            }
            let record_start = out.len();
            let len_bytes = (tls_payload_len as u16).to_be_bytes();
            out.extend_from_slice(&[
                TLS_CONTENT_APPLICATION_DATA,
                TLS_LEGACY_VERSION[0],
                TLS_LEGACY_VERSION[1],
                len_bytes[0],
                len_bytes[1],
            ]);
            out.extend_from_slice(payload);
            out.extend_from_slice(&[0_u8; PADDING_LEN_FIELD]);
            let ciphertext_start = record_start + record::TLS_HEADER_LEN;
            crate::process_hardening::exclude_transient_from_core_dump(
                "data_record.seal_plaintext",
                &out[ciphertext_start..],
            );
            let tag = match self.seal_padded_payload(&mut out[ciphertext_start..]) {
                Ok(tag) => tag,
                Err(err) => {
                    out[ciphertext_start..].zeroize();
                    out.truncate(record_start);
                    return Err(err);
                }
            };
            out.extend_from_slice(&tag);
            return Ok(record_start..out.len());
        }
        if reserve_capacity {
            out.reserve(record_capacity(payload.len(), self.padding.max_len()));
        }
        let builder = self.begin_record(out);
        out.extend_from_slice(payload);
        self.finish_record(builder, rng, out)
    }

    /// Starts a record in `out` and returns a builder token. The caller
    /// appends plaintext directly to `out` and then seals it with
    /// [`Self::finish_record`], avoiding an intermediate plaintext buffer.
    pub fn begin_record(&self, out: &mut Vec<u8>) -> RecordBuilder {
        let record_start = out.len();
        out.extend_from_slice(&[
            TLS_CONTENT_APPLICATION_DATA,
            TLS_LEGACY_VERSION[0],
            TLS_LEGACY_VERSION[1],
            0,
            0,
        ]);
        RecordBuilder { record_start }
    }

    /// Pads, encrypts, and frames the plaintext appended to `out` since the
    /// matching [`Self::begin_record`] call. On error the record bytes are
    /// removed from `out` and any written plaintext is zeroized.
    pub fn finish_record<R>(
        &mut self,
        builder: RecordBuilder,
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<std::ops::Range<usize>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let record_start = builder.record_start;
        let ciphertext_start = record_start + record::TLS_HEADER_LEN;
        if let Err(err) = self.ensure_seal_budget(1) {
            out[ciphertext_start..].zeroize();
            out.truncate(record_start);
            return Err(err);
        }
        let payload_len = out.len() - ciphertext_start;
        let max_extra_pad =
            OUTER_TLS_RECORD_LIMIT.saturating_sub(AEAD_TAG_LEN + PADDING_LEN_FIELD + payload_len);
        let extra_pad = match self.tls_in_tls_shaper.as_mut() {
            Some(shaper) => {
                shaper.extra_pad_for_record(&out[ciphertext_start..], max_extra_pad, rng)
            }
            None => 0,
        };
        if extra_pad > 0 {
            let total_pad = extra_pad
                .max(usize::from(self.padding.min_len()))
                .min(max_extra_pad);
            self.padding.write_exact_padding_suffix(total_pad, rng, out);
        } else {
            self.padding.apply_suffix_into(payload_len, rng, out);
        }
        let padded_len = out.len() - ciphertext_start;
        if padded_len + AEAD_TAG_LEN > OUTER_TLS_RECORD_LIMIT {
            out[ciphertext_start..].zeroize();
            out.truncate(record_start);
            return Err(record::TlsRecordError::PayloadTooLarge(padded_len + AEAD_TAG_LEN).into());
        }

        crate::process_hardening::exclude_transient_from_core_dump(
            "data_record.seal_plaintext",
            &out[ciphertext_start..],
        );
        let tag = match self.seal_padded_payload(&mut out[ciphertext_start..]) {
            Ok(tag) => tag,
            Err(err) => {
                out[ciphertext_start..].zeroize();
                out.truncate(record_start);
                return Err(err);
            }
        };
        out.extend_from_slice(&tag);

        let tls_payload_len = out.len() - ciphertext_start;
        let len = (tls_payload_len as u16).to_be_bytes();
        out[record_start + 3] = len[0];
        out[record_start + 4] = len[1];

        Ok(record_start..out.len())
    }

    /// Shared single-record seal core: writes the TLS header, appends `payload`,
    /// lets `write_suffix` append the padding suffix (pad bytes + 2-byte trailer),
    /// enforces the outer record limit, seals in place, and back-patches the
    /// length field. The ONLY thing that varies between the public seal-with-pad
    /// variants is how the suffix is chosen, so that is the sole injected step —
    /// keeping the security-sensitive framing/overflow/AEAD path in exactly one
    /// place. `reserve_wire_len` is an already-bounded upper bound on the wire
    /// record length used only to pre-size `out`.
    fn seal_record_with_suffix<R, F>(
        &mut self,
        payload: &[u8],
        reserve_wire_len: usize,
        rng: &mut R,
        out: &mut Vec<u8>,
        write_suffix: F,
    ) -> Result<std::ops::Range<usize>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
        F: FnOnce(&PaddingProfile, usize, &mut R, &mut Vec<u8>),
    {
        self.ensure_seal_budget(1)?;
        let capped_reserve = reserve_wire_len.min(record::TLS_HEADER_LEN + OUTER_TLS_RECORD_LIMIT);
        out.try_reserve(capped_reserve)
            .map_err(|_| record::TlsRecordError::PayloadTooLarge(capped_reserve))?;
        let record_start = out.len();
        out.extend_from_slice(&[
            TLS_CONTENT_APPLICATION_DATA,
            TLS_LEGACY_VERSION[0],
            TLS_LEGACY_VERSION[1],
            0,
            0,
        ]);
        out.extend_from_slice(payload);
        let ciphertext_start = record_start + record::TLS_HEADER_LEN;
        write_suffix(&self.padding, payload.len(), rng, out);
        let padded_len = out.len() - ciphertext_start;
        if padded_len + AEAD_TAG_LEN > OUTER_TLS_RECORD_LIMIT {
            out[ciphertext_start..].zeroize();
            out.truncate(record_start);
            return Err(record::TlsRecordError::PayloadTooLarge(padded_len + AEAD_TAG_LEN).into());
        }
        crate::process_hardening::exclude_transient_from_core_dump(
            "data_record.seal_plaintext",
            &out[ciphertext_start..],
        );
        let tag = match self.seal_padded_payload(&mut out[ciphertext_start..]) {
            Ok(tag) => tag,
            Err(err) => {
                out[ciphertext_start..].zeroize();
                out.truncate(record_start);
                return Err(err);
            }
        };
        out.extend_from_slice(&tag);
        let tls_payload_len = out.len() - ciphertext_start;
        let len = (tls_payload_len as u16).to_be_bytes();
        out[record_start + 3] = len[0];
        out[record_start + 4] = len[1];
        Ok(record_start..out.len())
    }

    /// Seal one record carrying `payload` plus exactly `extra_pad` extra
    /// padding-suffix bytes, on TOP of whatever this codec's [`PaddingProfile`] would
    /// add. Used by the PQ handshake flight (PAR-35) to apply per-session aggregate
    /// decorrelation padding to a single record without enabling padding on the shared
    /// relay codec (whose profile stays 0/0, so the steady-state hot path is
    /// untouched). The receiver strips it transparently via the self-describing 2-byte
    /// pad-length trailer — no wire-format or decode change.
    ///
    /// Like a normal seal, a record whose padded length would exceed
    /// [`OUTER_TLS_RECORD_LIMIT`] is REJECTED with `PayloadTooLarge` (never truncated)
    /// — the suffix here is `payload`, profile pad, and aggregate pad combined, and the
    /// PQ caller caps the chunk size (via `pq_flight_max_chunk_size`) so that combined
    /// total always fits even under a heavy `max_padding` profile. The u16 clamp inside
    /// [`PaddingProfile::write_extra_padded_suffix_into`] only keeps the 2-byte
    /// pad-length trailer self-consistent; it does NOT bound the record to the TLS
    /// limit — that is the seal guard's job.
    pub fn seal_into_extra_padded<R>(
        &mut self,
        payload: &[u8],
        extra_pad: usize,
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<std::ops::Range<usize>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        // Reject impossible extra_pad + minimum profile padding BEFORE any
        // output reservation so caller-supplied counts cannot trigger OOM abort.
        let min_pad = extra_pad
            .checked_add(self.padding.min_len() as usize)
            .ok_or(record::TlsRecordError::PayloadTooLarge(usize::MAX))?;
        checked_padded_record_wire_len(payload.len(), min_pad)?;
        let reserve_wire_len = payload
            .len()
            .saturating_add(extra_pad)
            .saturating_add(self.padding.max_len() as usize)
            .saturating_add(PADDING_LEN_FIELD + AEAD_TAG_LEN)
            .min(OUTER_TLS_RECORD_LIMIT)
            + record::TLS_HEADER_LEN;
        self.seal_record_with_suffix(
            payload,
            reserve_wire_len,
            rng,
            out,
            |padding, payload_len, rng, out| {
                padding.write_extra_padded_suffix_into(payload_len, extra_pad, rng, out);
            },
        )
    }

    /// Seal one record carrying `payload` with EXACTLY `total_pad` padding-suffix
    /// bytes, ignoring this codec's [`PaddingProfile`] sampling entirely. Unlike
    /// [`Self::seal_into_extra_padded`] (which adds the profile's sampled padding
    /// ON TOP), this writes a deterministic, caller-controlled pad so the on-wire
    /// record length is exactly `TLS_HEADER_LEN + payload.len() + total_pad +
    /// PADDING_LEN_FIELD + AEAD_TAG_LEN`. Used by the CONNECT shaping (C3), which
    /// must land the record on a precise size band regardless of any configured
    /// `TrafficConfig` padding — letting the profile also sample here would push
    /// the record off its band. The receiver strips the whole suffix via the same
    /// self-describing 2-byte trailer, so no decode change is needed.
    pub fn seal_into_exact_padded<R>(
        &mut self,
        payload: &[u8],
        total_pad: usize,
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<std::ops::Range<usize>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let reserve_wire_len = checked_padded_record_wire_len(payload.len(), total_pad)?;
        self.seal_record_with_suffix(
            payload,
            reserve_wire_len,
            rng,
            out,
            |padding, _payload_len, rng, out| {
                // Exactly `total_pad` random pad bytes + the 2-byte length trailer
                // — no profile sampling, so the wire size is caller-determined.
                padding.write_exact_padding_suffix(total_pad, rng, out);
            },
        )
    }

    /// Seal a browser-shaped PQ handshake flight (PAR-35): each `FramedChunk` record
    /// in `chunks` is sealed in order into `out`, and a single per-session aggregate
    /// decorrelation pad (`crate::protocol::command::FramedChunk::aggregate_pad_len`)
    /// is applied to ONE record so the flight's total on-wire size varies across
    /// sessions. All records are written into one buffer => one write => one flight
    /// (no added round trip). The pad is decode-transparent (stripped by the receiver's
    /// per-record trailer) and never touches the steady-state relay codec.
    ///
    /// The padded record is the LAST one: padding the tail keeps every earlier record
    /// at its shaped browser-modeled size, and a tail record that runs a little larger
    /// matches a real H2 response whose final DATA frame need not be full.
    pub fn seal_pq_flight<R>(
        &mut self,
        chunks: &[Vec<u8>],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        self.ensure_seal_budget(chunks.len())?;
        let aggregate_pad = crate::protocol::command::FramedChunk::aggregate_pad_len(rng);
        let last = chunks.len().saturating_sub(1);
        for (idx, chunk) in chunks.iter().enumerate() {
            if idx == last {
                self.seal_into_extra_padded(chunk, aggregate_pad, rng, out)?;
            } else {
                self.seal_into(chunk, rng, out)?;
            }
        }
        Ok(())
    }

    pub fn seal_chunks_into<R>(
        &mut self,
        payload: &[u8],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<Vec<SealedRecord>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let mut records = Vec::new();
        self.seal_chunks_into_reusing(payload, rng, out, &mut records)?;
        Ok(records)
    }

    pub fn seal_chunks_into_reusing<R>(
        &mut self,
        payload: &[u8],
        rng: &mut R,
        out: &mut Vec<u8>,
        records: &mut Vec<SealedRecord>,
    ) -> Result<(), DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let max_chunk_len = self.max_plaintext_len();
        if max_chunk_len == 0 {
            return Err(record::TlsRecordError::PayloadTooLarge(payload.len()).into());
        }
        self.ensure_seal_budget(chunk_count(payload.len(), max_chunk_len))?;
        records.clear();
        let max_padding = self.padding.max_len();
        if payload.len() <= max_chunk_len {
            out.reserve(record_capacity(payload.len(), max_padding));
            let range = self.seal_into_reserved(payload, rng, out, false)?;
            records.push(SealedRecord {
                range,
                plaintext_len: payload.len(),
            });
            return Ok(());
        }
        let chunk_count = chunk_count(payload.len(), max_chunk_len);
        records.reserve(chunk_count);
        out.reserve(chunked_records_capacity(
            payload.len(),
            chunk_count,
            max_padding,
        ));

        for chunk in payload.chunks(max_chunk_len) {
            let range = self.seal_into_reserved(chunk, rng, out, false)?;
            records.push(SealedRecord {
                range,
                plaintext_len: chunk.len(),
            });
        }
        Ok(())
    }

    pub fn seal_chunks_into_untracked<R>(
        &mut self,
        payload: &[u8],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let max_chunk_len = self.max_plaintext_len();
        if max_chunk_len == 0 {
            return Err(record::TlsRecordError::PayloadTooLarge(payload.len()).into());
        }
        self.ensure_seal_budget(chunk_count(payload.len(), max_chunk_len))?;
        let max_padding = self.padding.max_len();
        if payload.len() <= max_chunk_len {
            out.reserve(record_capacity(payload.len(), max_padding));
            self.seal_into_reserved(payload, rng, out, false)?;
            return Ok(());
        }
        let chunk_count = chunk_count(payload.len(), max_chunk_len);
        out.reserve(chunked_records_capacity(
            payload.len(),
            chunk_count,
            max_padding,
        ));

        for chunk in payload.chunks(max_chunk_len) {
            self.seal_into_reserved(chunk, rng, out, false)?;
        }
        Ok(())
    }

    pub fn seal_chunks<R>(
        &mut self,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<Vec<Vec<u8>>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let max_chunk_len = self.max_plaintext_len();
        if max_chunk_len == 0 {
            return Err(record::TlsRecordError::PayloadTooLarge(payload.len()).into());
        }
        self.ensure_seal_budget(chunk_count(payload.len(), max_chunk_len))?;
        if payload.is_empty() {
            return Ok(vec![self.seal(payload, rng)?]);
        }

        let mut records = Vec::with_capacity(payload.len().div_ceil(max_chunk_len));
        for chunk in payload.chunks(max_chunk_len) {
            records.push(self.seal(chunk, rng)?);
        }
        Ok(records)
    }

    pub fn open(&mut self, record: &[u8]) -> Result<Vec<u8>, DataRecordError> {
        let header = validate_record_header(record, 0, self.aead.suite())?;
        self.ensure_open_budget(1)?;

        let payload = &record[record::TLS_HEADER_LEN..header.total_len];
        let mut padded = payload.to_vec();
        crate::process_hardening::exclude_transient_from_core_dump(
            "data_record.open_plaintext",
            &padded,
        );
        match self.aead.open_in_place_split(&mut padded, self.aad) {
            Ok(plaintext_len) => padded.truncate(plaintext_len),
            Err(err) => {
                padded.zeroize();
                return Err(err.into());
            }
        }
        if let Err(err) = PaddingProfile::remove_in_place(&mut padded) {
            padded.zeroize();
            return Err(err.into());
        }
        Ok(padded)
    }

    pub fn open_owned(&mut self, mut record: Vec<u8>) -> Result<Vec<u8>, DataRecordError> {
        self.open_in_place(&mut record)?;
        Ok(record)
    }

    pub fn open_in_place(&mut self, record: &mut Vec<u8>) -> Result<(), DataRecordError> {
        let plaintext = self.open_in_place_payload_range(record)?;
        record.copy_within(plaintext.clone(), 0);
        record.truncate(plaintext.len());
        Ok(())
    }

    pub fn open_in_place_payload_range(
        &mut self,
        record: &mut Vec<u8>,
    ) -> Result<std::ops::Range<usize>, DataRecordError> {
        let plaintext = self.open_slice_in_place(record)?;
        record.truncate(plaintext.end);
        Ok(plaintext)
    }

    /// Opens the record at the front of `record` where it lies and returns the
    /// range of its unpadded payload. Bytes after the record are not touched.
    pub(crate) fn open_slice_in_place(
        &mut self,
        record: &mut [u8],
    ) -> Result<std::ops::Range<usize>, DataRecordError> {
        let header = validate_record_header(record, 0, self.aead.suite())?;
        self.ensure_open_budget(1)?;

        let ciphertext_start = record::TLS_HEADER_LEN;
        let plaintext_len = {
            let payload = &mut record[ciphertext_start..header.total_len];
            crate::process_hardening::exclude_transient_from_core_dump(
                "data_record.open_in_place_plaintext",
                payload,
            );
            let padded_len = match self.aead.open_in_place_split(payload, self.aad) {
                Ok(len) => len,
                Err(err) => {
                    payload.zeroize();
                    return Err(err.into());
                }
            };
            match PaddingProfile::unpadded_len(&payload[..padded_len]) {
                Ok(len) => len,
                Err(err) => {
                    payload.zeroize();
                    return Err(err.into());
                }
            }
        };
        Ok(ciphertext_start..ciphertext_start + plaintext_len)
    }

    pub fn rekey(&mut self, key: [u8; KEY_LEN], nonce_base: [u8; NONCE_LEN]) {
        self.aead.rekey(key, nonce_base);
    }

    /// Rekeys and switches the data-plane cipher suite (used by the PQ rekey to
    /// adopt the server-negotiated suite). On-wire record sizes are unchanged.
    pub fn rekey_with_suite(
        &mut self,
        suite: CipherSuite,
        key: [u8; KEY_LEN],
        nonce_base: [u8; NONCE_LEN],
    ) {
        self.aead.rekey_with_suite(suite, key, nonce_base);
    }

    pub fn max_plaintext_len(&self) -> usize {
        max_plaintext_len(self.padding.max_len())
    }

    pub(crate) fn max_sealed_len(&self, payload_len: usize) -> usize {
        record_capacity(payload_len, self.padding.max_len())
    }

    /// Serial seal for a pre-framed plaintext partitioned into `record_lens`
    /// (which must sum to `plaintext.len()`). Byte-identical to sealing each
    /// record slice with [`Self::seal_into`] in order; this is the low-latency
    /// path for small batches and the reference the parallel path matches.
    pub fn seal_records_into<R>(
        &mut self,
        plaintext: &[u8],
        record_lens: &[usize],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError>
    where
        R: Rng + rand::RngCore + ?Sized,
    {
        // Contract: record_lens must sum to plaintext.len(). Internal callers always
        // satisfy this; the guard turns a contract violation into a clean error.
        validate_record_lens(record_lens, plaintext.len())?;
        self.ensure_seal_budget(record_lens.len())?;
        out.reserve(chunked_records_capacity(
            plaintext.len(),
            record_lens.len(),
            self.padding.max_len(),
        ));
        let mut offset = 0;
        for &len in record_lens {
            self.seal_into_reserved(&plaintext[offset..offset + len], rng, out, false)?;
            offset += len;
        }
        Ok(())
    }

    /// Experimental mux-only serial batch. Exact padding replaces profile
    /// sampling, and the complete window is checked before any output or nonce
    /// changes. The existing serial/parallel APIs retain their usual behavior.
    pub(crate) fn seal_records_into_exact_padded<R>(
        &mut self,
        plaintext: &[u8],
        record_lens: &[usize],
        pad_lens: &[usize],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError>
    where
        R: Rng + rand::RngCore + ?Sized,
    {
        let reserve = validate_exact_padded_record_lens(record_lens, pad_lens, plaintext.len())?;
        self.ensure_seal_budget(record_lens.len())?;
        out.len()
            .checked_add(reserve)
            .ok_or(DataRecordError::InvalidExactPadding)?;
        out.reserve(reserve);
        let start = out.len();
        let mut offset = 0;
        for (&len, &pad) in record_lens.iter().zip(pad_lens) {
            if let Err(err) =
                self.seal_into_exact_padded(&plaintext[offset..offset + len], pad, rng, out)
            {
                self.aead.poison();
                out[start..].zeroize();
                out.truncate(start);
                return Err(err);
            }
            offset += len;
        }
        Ok(())
    }

    /// Like [`Self::seal_records_into`] but each record's plaintext is written
    /// directly into `out` by `fill(i, out)` between begin/finish, so the caller
    /// need not stage the plaintext in a separate buffer first. Byte-identical to
    /// `seal_records_into` when `fill` appends the same per-record slices; this is
    /// an alternative in-place seal path intended for a future relay/mux writer
    /// wiring (Track A2). It is not currently on the hot path — the live writers
    /// use `seal_records_into_parallel`/`seal_records_into` — but it is retained
    /// and kept byte-for-byte equivalence-tested against `seal_records_into`.
    /// `record_lens` gives the per-record plaintext lengths used to size the
    /// up-front reserve (and, in debug, to assert `fill` appends exactly that
    /// many bytes).
    pub fn seal_records_into_inplace<R, F>(
        &mut self,
        record_lens: &[usize],
        rng: &mut R,
        out: &mut Vec<u8>,
        mut fill: F,
    ) -> Result<(), DataRecordError>
    where
        R: Rng + rand::RngCore + ?Sized,
        F: FnMut(usize, &mut Vec<u8>),
    {
        self.ensure_seal_budget(record_lens.len())?;
        let max_plaintext = self.max_plaintext_len();
        let mut total = 0usize;
        for &len in record_lens {
            if len > max_plaintext {
                return Err(record::TlsRecordError::PayloadTooLarge(len).into());
            }
            total = total
                .checked_add(len)
                .ok_or(record::TlsRecordError::PayloadTooLarge(usize::MAX))?;
        }
        let reserve_len =
            checked_chunked_records_capacity(total, record_lens.len(), self.padding.max_len())
                .ok_or(record::TlsRecordError::PayloadTooLarge(usize::MAX))?;
        out.try_reserve(reserve_len)
            .map_err(|_| record::TlsRecordError::PayloadTooLarge(reserve_len))?;
        for (i, &len) in record_lens.iter().enumerate() {
            let builder = self.begin_record(out);
            let before = out.len();
            fill(i, out);
            debug_assert_eq!(
                out.len() - before,
                len,
                "fill must append exactly record_lens[i] plaintext bytes"
            );
            self.finish_record(builder, rng, out)?;
        }
        Ok(())
    }

    /// Parallel counterpart of [`Self::seal_chunks_into_untracked`]: splits
    /// `payload` into `max_plaintext_len`-sized records and seals them across
    /// `pool`'s worker threads, appending the records to `out` in order. The
    /// wire output is byte-identical to the serial path for a given padding
    /// stream, and the per-direction sequence counter advances by the same
    /// number of records, so the two paths are interchangeable mid-stream.
    pub fn seal_chunks_into_parallel<R>(
        &mut self,
        pool: &CryptoPool,
        payload: &[u8],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError>
    where
        R: Rng + rand::RngCore + ?Sized,
    {
        let max_chunk_len = self.max_plaintext_len();
        if max_chunk_len == 0 {
            return Err(record::TlsRecordError::PayloadTooLarge(payload.len()).into());
        }
        let mut record_lens = Vec::with_capacity(chunk_count(payload.len(), max_chunk_len));
        if payload.is_empty() {
            record_lens.push(0);
        } else {
            let mut remaining = payload.len();
            while remaining > 0 {
                let len = remaining.min(max_chunk_len);
                record_lens.push(len);
                remaining -= len;
            }
        }
        self.seal_records_into_parallel(pool, payload, &record_lens, rng, out)
    }

    /// Parallel seal for a pre-framed plaintext partitioned into records of the
    /// given lengths (`record_lens` must sum to `plaintext.len()`). The mux
    /// writers use this to keep each record frame-aligned — identical record
    /// boundaries to the serial path — while still spreading the AEAD work
    /// across `pool`. Records map to sequence numbers `base..base+n` in order.
    /// Worker errors and unwinding poison the codec; panics still propagate.
    pub fn seal_records_into_parallel<R>(
        &mut self,
        pool: &CryptoPool,
        plaintext: &[u8],
        record_lens: &[usize],
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError>
    where
        R: Rng + rand::RngCore + ?Sized,
    {
        // Contract: record_lens must sum to plaintext.len(). Checked first — before the
        // empty-batch early-return and `ensure_usable` — so an empty `record_lens` with a
        // non-empty plaintext is rejected consistently with the serial `seal_records_into`
        // instead of being silently sealed as nothing.
        validate_record_lens(record_lens, plaintext.len())?;
        let record_count = record_lens.len();
        self.ensure_seal_budget(record_count)?;
        if record_count == 0 {
            return Ok(());
        }
        // Reserve before dispatch: a failed sibling must never make a nonce
        // already used by another worker available for a later seal.
        let base_sequence = self.aead.reserve_sequence(record_count as u64)?;
        struct PoisonOnUnwind<'a>(&'a mut AeadCodec);
        impl Drop for PoisonOnUnwind<'_> {
            fn drop(&mut self) {
                if std::thread::panicking() {
                    self.0.poison();
                }
            }
        }
        let unwind_guard = PoisonOnUnwind(&mut self.aead);
        let group_count = pool.width().max(1).min(record_count);

        let cipher = unwind_guard.0.cipher();
        let nonce_base = unwind_guard.0.nonce_base();
        let aad = self.aad;
        let padding = self.padding;
        // Compute handshake-only anti-TLS-in-TLS padding sequentially before
        // parallel dispatch so per-stream state transitions (e.g. ClientHello ->
        // pending ClientFinished) match `seal_records_into`. Lazily allocates
        // only when a record in this batch actually needs extra padding.
        let extra_pads = self.tls_in_tls_shaper.as_mut().and_then(|shaper| {
            let mut pads: Option<Vec<usize>> = None;
            let mut off = 0;
            for (idx, &len) in record_lens.iter().enumerate() {
                let max_extra =
                    OUTER_TLS_RECORD_LIMIT.saturating_sub(AEAD_TAG_LEN + PADDING_LEN_FIELD + len);
                let pad = shaper.extra_pad_for_record(&plaintext[off..off + len], max_extra, rng);
                if pad > 0 {
                    pads.get_or_insert_with(|| vec![0; record_count])[idx] = pad;
                }
                off += len;
            }
            pads
        });
        #[cfg(test)]
        let panic_group = PARALLEL_SEAL_PANIC_GROUP.with(|group| group.take());

        let mut jobs = Vec::with_capacity(group_count);
        let mut next_record = 0;
        let mut byte_offset = 0;
        for group in 0..group_count {
            let records_here = (record_count - next_record).div_ceil(group_count - group);
            let record_end = next_record + records_here;
            let lens = record_lens[next_record..record_end].to_vec();
            let group_extra_pads = extra_pads.as_ref().and_then(|pads| {
                let slice = &pads[next_record..record_end];
                slice.iter().any(|&p| p > 0).then(|| slice.to_vec())
            });
            let span: usize = lens.iter().sum();
            let prepared = padding.max_len() == 0 && group_extra_pads.is_none();
            let group_plaintext = if prepared {
                prepare_unpadded_records(&plaintext[byte_offset..byte_offset + span], &lens)
            } else {
                Zeroizing::new(plaintext[byte_offset..byte_offset + span].to_vec())
            };
            let group_base_sequence = base_sequence + next_record as u64;
            let seed = rng.gen::<u64>();
            let cipher = SharedCipher::clone(&cipher);
            jobs.push(move || {
                #[cfg(test)]
                if panic_group == Some(group) {
                    panic!("parallel seal worker panic");
                }
                seal_records_segment(
                    &cipher,
                    &nonce_base,
                    aad,
                    &padding,
                    group_base_sequence,
                    group_plaintext,
                    &lens,
                    group_extra_pads.as_deref(),
                    seed,
                    prepared,
                )
            });
            next_record = record_end;
            byte_offset += span;
        }

        let segments = parallel::dispatch_blocking(|| pool.run_ordered(jobs));
        let mut sealed = Vec::with_capacity(segments.len());
        for segment in segments {
            match segment {
                Ok(segment) => sealed.push(segment),
                Err(err) => {
                    drop(unwind_guard);
                    self.aead.poison();
                    return Err(err);
                }
            }
        }
        out.reserve(sealed.iter().map(Vec::len).sum());
        for segment in &sealed {
            out.extend_from_slice(segment);
        }
        drop(unwind_guard);
        Ok(())
    }

    /// Serial counterpart of [`Self::open_concat_records_parallel`]: opens a
    /// buffer of consecutive sealed TLS records in place, appending the
    /// concatenated plaintext to `out`. Identical validation and AEAD checks
    /// to the per-record `open*` methods; any failure must fail-close the
    /// session, as the sequence counter has already advanced past the records
    /// opened before the failure. On error, `out` retains only its pre-call
    /// contents and the in-place input is zeroized: it may already contain
    /// decrypted records, so callers must not reuse it after a failed batch.
    pub fn open_concat_records(
        &mut self,
        records: &mut [u8],
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError> {
        let output_start = out.len();
        let result = self.open_concat_records_inner(records, out);
        if result.is_err() {
            out[output_start..].zeroize();
            out.truncate(output_start);
            records.zeroize();
            self.aead.poison();
        }
        result
    }

    fn open_concat_records_inner(
        &mut self,
        records: &mut [u8],
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError> {
        self.aead.ensure_usable()?;
        // Reserve before decrypting: later growth could otherwise free an old
        // allocation containing this batch's plaintext before rollback can wipe
        // it. Ciphertext length bounds the total plaintext appended below.
        out.reserve(records.len());
        let mut offset = 0;
        while offset < records.len() {
            let header = validate_record_header(records, offset, self.aead.suite())?;
            self.ensure_open_budget(1)?;
            let ciphertext =
                &mut records[offset + record::TLS_HEADER_LEN..offset + header.total_len];
            crate::process_hardening::exclude_transient_from_core_dump(
                "data_record.open_concat_plaintext",
                ciphertext,
            );
            let padded_len = match self.aead.open_in_place_split(ciphertext, self.aad) {
                Ok(len) => len,
                Err(err) => {
                    ciphertext.zeroize();
                    return Err(err.into());
                }
            };
            let unpadded_len = match PaddingProfile::unpadded_len(&ciphertext[..padded_len]) {
                Ok(len) => len,
                Err(err) => {
                    ciphertext.zeroize();
                    return Err(err.into());
                }
            };
            out.extend_from_slice(&ciphertext[..unpadded_len]);
            offset += header.total_len;
        }
        Ok(())
    }

    /// Opens a buffer of consecutive sealed TLS records in parallel across
    /// `pool`, appending the concatenated plaintext to `out`. The records must
    /// be exactly those produced for this direction in order; the sequence
    /// counter advances by the number of records opened. On any failure `out`
    /// is unchanged, temporary plaintext is zeroized, and the codec is poisoned.
    /// The caller's immutable ciphertext input is never modified.
    pub fn open_concat_records_parallel(
        &mut self,
        pool: &CryptoPool,
        records: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError> {
        self.aead.ensure_usable()?;
        let result = self.open_concat_records_parallel_inner(pool, records, out);
        if result.is_err() {
            self.aead.poison();
        }
        result
    }

    fn open_concat_records_parallel_inner(
        &mut self,
        pool: &CryptoPool,
        records: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError> {
        let mut bounds: Vec<(usize, usize)> = Vec::new();
        let mut offset = 0;
        while offset < records.len() {
            let header = validate_record_header(records, offset, self.aead.suite())?;
            bounds.push((offset, header.total_len));
            offset += header.total_len;
        }

        let record_count = bounds.len();
        if record_count == 0 {
            return Ok(());
        }
        self.ensure_open_budget(record_count)?;
        let group_count = pool.width().max(1).min(record_count);

        let cipher = self.aead.cipher();
        let nonce_base = self.aead.nonce_base();
        let base_sequence = self.aead.sequence();
        let aad = self.aad;

        let mut jobs = Vec::with_capacity(group_count);
        let mut next_record = 0;
        for group in 0..group_count {
            let records_here = (record_count - next_record).div_ceil(group_count - group);
            let record_end = next_record + records_here;
            let byte_start = bounds[next_record].0;
            let (last_start, last_len) = bounds[record_end - 1];
            let byte_end = last_start + last_len;
            let group_bytes = records[byte_start..byte_end].to_vec();
            let group_bounds: Vec<(usize, usize)> = bounds[next_record..record_end]
                .iter()
                .map(|(record_offset, total_len)| (record_offset - byte_start, *total_len))
                .collect();
            let group_base_sequence = base_sequence + next_record as u64;
            let cipher = SharedCipher::clone(&cipher);
            jobs.push(move || {
                open_record_group(
                    &cipher,
                    &nonce_base,
                    aad,
                    group_base_sequence,
                    group_bytes,
                    &group_bounds,
                )
            });
            next_record = record_end;
        }

        let segments = parallel::dispatch_blocking(|| pool.run_ordered(jobs));
        let mut plaintexts = Vec::with_capacity(segments.len());
        for segment in segments {
            plaintexts.push(segment?);
        }
        out.reserve(plaintexts.iter().map(|bytes| bytes.len()).sum());
        for plaintext in &plaintexts {
            out.extend_from_slice(plaintext);
        }
        self.aead.advance_sequence(record_count as u64);
        Ok(())
    }

    /// Seal an AEAD-authenticated end-of-stream marker record on this direction's
    /// sequence stream. Uses the same TLS ApplicationData outer header and AEAD
    /// key/AAD as data records, distinguished inside the encrypted payload by the
    /// reserved `u16::MAX` pad-length trailer (unreachable by any valid data or
    /// cover record because `OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN < u16::MAX`).
    pub fn seal_eof_into<R>(
        &mut self,
        rng: &mut R,
        out: &mut Vec<u8>,
    ) -> Result<std::ops::Range<usize>, DataRecordError>
    where
        R: rand::Rng + rand::RngCore + ?Sized,
    {
        let max_pad = OUTER_TLS_RECORD_LIMIT.saturating_sub(AEAD_TAG_LEN + PADDING_LEN_FIELD);
        let pad_len = self.padding.sample_eof_pad_len(rng).min(max_pad);
        let reserve_wire_len = checked_padded_record_wire_len(0, pad_len)?;
        self.seal_record_with_suffix(&[], reserve_wire_len, rng, out, |_padding, _, rng, out| {
            if pad_len != 0 {
                let start = out.len();
                out.resize(start + pad_len, 0);
                rng.fill_bytes(&mut out[start..]);
            }
            out.extend_from_slice(&PaddingProfile::EOF_SENTINEL_TRAILER.to_be_bytes());
        })
    }

    /// Open a single sealed record in place, recognizing an AEAD-authenticated
    /// EOF marker record sealed by [`Self::seal_eof_into`].
    pub fn open_in_place_payload_range_or_eof(
        &mut self,
        record: &mut [u8],
    ) -> Result<OpenedRecord, DataRecordError> {
        let header = validate_record_header(record, 0, self.aead.suite())?;
        self.ensure_open_budget(1)?;
        let ciphertext_start = record::TLS_HEADER_LEN;
        let ciphertext = &mut record[ciphertext_start..header.total_len];
        crate::process_hardening::exclude_transient_from_core_dump(
            "data_record.open_plaintext",
            ciphertext,
        );
        let padded_len = match self.aead.open_in_place_split(ciphertext, self.aad) {
            Ok(len) => len,
            Err(err) => {
                ciphertext.zeroize();
                return Err(err.into());
            }
        };
        if PaddingProfile::is_eof_trailer(&ciphertext[..padded_len]) {
            ciphertext.zeroize();
            return Ok(OpenedRecord::Eof);
        }
        let unpadded_len = match PaddingProfile::unpadded_len(&ciphertext[..padded_len]) {
            Ok(len) => len,
            Err(err) => {
                ciphertext.zeroize();
                return Err(err.into());
            }
        };
        Ok(OpenedRecord::Data(
            ciphertext_start..ciphertext_start + unpadded_len,
        ))
    }

    /// Open a concatenated batch of single-stream records in place, returning
    /// `Ok(true)` if the final record in the batch was an AEAD-authenticated EOF
    /// marker. Rejects any trailing record after an EOF marker.
    pub fn open_concat_records_or_eof(
        &mut self,
        records: &mut [u8],
        out: &mut Vec<u8>,
    ) -> Result<bool, DataRecordError> {
        let output_start = out.len();
        let result = self.open_concat_records_or_eof_inner(records, out);
        if result.is_err() {
            out[output_start..].zeroize();
            out.truncate(output_start);
            records.zeroize();
            self.aead.poison();
        }
        result
    }

    fn open_concat_records_or_eof_inner(
        &mut self,
        records: &mut [u8],
        out: &mut Vec<u8>,
    ) -> Result<bool, DataRecordError> {
        self.aead.ensure_usable()?;
        out.reserve(records.len());
        let mut offset = 0;
        while offset < records.len() {
            let header = validate_record_header(records, offset, self.aead.suite())?;
            self.ensure_open_budget(1)?;
            let ciphertext =
                &mut records[offset + record::TLS_HEADER_LEN..offset + header.total_len];
            crate::process_hardening::exclude_transient_from_core_dump(
                "data_record.open_concat_plaintext",
                ciphertext,
            );
            let padded_len = match self.aead.open_in_place_split(ciphertext, self.aad) {
                Ok(len) => len,
                Err(err) => {
                    ciphertext.zeroize();
                    return Err(err.into());
                }
            };
            offset += header.total_len;
            if PaddingProfile::is_eof_trailer(&ciphertext[..padded_len]) {
                ciphertext.zeroize();
                if offset != records.len() {
                    return Err(TrafficError::PaddingLengthOutOfRange.into());
                }
                return Ok(true);
            }
            let unpadded_len = match PaddingProfile::unpadded_len(&ciphertext[..padded_len]) {
                Ok(len) => len,
                Err(err) => {
                    ciphertext.zeroize();
                    return Err(err.into());
                }
            };
            out.extend_from_slice(&ciphertext[..unpadded_len]);
        }
        Ok(false)
    }

    /// Parallel counterpart of [`Self::open_concat_records_or_eof`].
    pub fn open_concat_records_parallel_or_eof(
        &mut self,
        pool: &CryptoPool,
        records: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<bool, DataRecordError> {
        self.aead.ensure_usable()?;
        let result = self.open_concat_records_parallel_or_eof_inner(pool, records, out);
        if result.is_err() {
            self.aead.poison();
        }
        result
    }

    fn open_concat_records_parallel_or_eof_inner(
        &mut self,
        pool: &CryptoPool,
        records: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<bool, DataRecordError> {
        let mut bounds: Vec<(usize, usize)> = Vec::new();
        let mut offset = 0;
        while offset < records.len() {
            let header = validate_record_header(records, offset, self.aead.suite())?;
            bounds.push((offset, header.total_len));
            offset += header.total_len;
        }
        let record_count = bounds.len();
        if record_count == 0 {
            return Ok(false);
        }
        self.ensure_open_budget(record_count)?;
        let group_count = pool.width().max(1).min(record_count);
        let cipher = self.aead.cipher();
        let nonce_base = self.aead.nonce_base();
        let base_sequence = self.aead.sequence();
        let aad = self.aad;

        let mut jobs = Vec::with_capacity(group_count);
        let mut next_record = 0;
        for group in 0..group_count {
            let records_here = (record_count - next_record).div_ceil(group_count - group);
            let record_end = next_record + records_here;
            let byte_start = bounds[next_record].0;
            let (last_start, last_len) = bounds[record_end - 1];
            let byte_end = last_start + last_len;
            let group_bytes = records[byte_start..byte_end].to_vec();
            let group_bounds: Vec<(usize, usize)> = bounds[next_record..record_end]
                .iter()
                .map(|(record_offset, total_len)| (record_offset - byte_start, *total_len))
                .collect();
            let group_base_sequence = base_sequence + next_record as u64;
            let cipher = SharedCipher::clone(&cipher);
            jobs.push(move || {
                open_record_group_or_eof(
                    &cipher,
                    &nonce_base,
                    aad,
                    group_base_sequence,
                    group_bytes,
                    &group_bounds,
                )
            });
            next_record = record_end;
        }

        let segments = parallel::dispatch_blocking(|| pool.run_ordered(jobs));
        let mut plaintexts = Vec::with_capacity(segments.len());
        let mut saw_eof = false;
        for segment in segments {
            let (plaintext, group_eof) = segment?;
            if saw_eof {
                // No records may follow an authenticated EOF record.
                return Err(TrafficError::PaddingLengthOutOfRange.into());
            }
            saw_eof = group_eof;
            plaintexts.push(plaintext);
        }
        out.reserve(plaintexts.iter().map(|bytes| bytes.len()).sum());
        for plaintext in &plaintexts {
            out.extend_from_slice(plaintext);
        }
        self.aead.advance_sequence(record_count as u64);
        Ok(saw_eof)
    }
}

/// One record's plaintext source, either borrowed or already staged in `out`.
enum WorkerRecord<'a> {
    Plaintext { bytes: &'a [u8], extra_pad: usize },
    Prepared { start: usize, len: usize },
}

/// Stage zero-padding records directly in the buffer the worker will encrypt,
/// avoiding a separate owned plaintext allocation and its second payload copy.
fn prepare_unpadded_records(plaintext: &[u8], record_lens: &[usize]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(chunked_records_capacity(
        plaintext.len(),
        record_lens.len(),
        0,
    )));
    let mut offset = 0;
    for &len in record_lens {
        out.extend_from_slice(&[
            TLS_CONTENT_APPLICATION_DATA,
            TLS_LEGACY_VERSION[0],
            TLS_LEGACY_VERSION[1],
            0,
            0,
        ]);
        out.extend_from_slice(&plaintext[offset..offset + len]);
        out.extend_from_slice(&[0; PADDING_LEN_FIELD + AEAD_TAG_LEN]);
        offset += len;
    }
    out
}

/// Seals one record into `out`: stages borrowed plaintext when necessary,
/// encrypts in place with the explicit `sequence`, and fixes up the length
/// field. Stateless mirror of
/// [`DataRecordCodec::begin_record`]/[`DataRecordCodec::finish_record`] used by
/// the parallel crypto workers.
#[allow(clippy::too_many_arguments)]
fn seal_one_record_into<R>(
    cipher: &LessSafeKey,
    nonce_base: &[u8; NONCE_LEN],
    sequence: u64,
    padding: &PaddingProfile,
    aad: &[u8],
    record: WorkerRecord<'_>,
    rng: &mut R,
    out: &mut Vec<u8>,
) -> Result<(), DataRecordError>
where
    R: Rng + rand::RngCore + ?Sized,
{
    let prepared = matches!(record, WorkerRecord::Prepared { .. });
    let (record_start, ciphertext_end) = match record {
        WorkerRecord::Plaintext {
            bytes: plaintext,
            extra_pad,
        } => {
            let start = out.len();
            out.extend_from_slice(&[
                TLS_CONTENT_APPLICATION_DATA,
                TLS_LEGACY_VERSION[0],
                TLS_LEGACY_VERSION[1],
                0,
                0,
            ]);
            out.extend_from_slice(plaintext);
            if extra_pad > 0 {
                let max_extra_pad = OUTER_TLS_RECORD_LIMIT
                    .saturating_sub(AEAD_TAG_LEN + PADDING_LEN_FIELD + plaintext.len());
                let total_pad = extra_pad
                    .max(usize::from(padding.min_len()))
                    .min(max_extra_pad);
                padding.write_exact_padding_suffix(total_pad, rng, out);
            } else {
                padding.apply_suffix_into(plaintext.len(), rng, out);
            }
            (start, out.len())
        }
        WorkerRecord::Prepared { start, len } => (
            start,
            start + record::TLS_HEADER_LEN + len + PADDING_LEN_FIELD,
        ),
    };
    let ciphertext_start = record_start + record::TLS_HEADER_LEN;
    let padded_len = ciphertext_end - ciphertext_start;
    if padded_len + AEAD_TAG_LEN > OUTER_TLS_RECORD_LIMIT {
        out[ciphertext_start..].zeroize();
        out.truncate(record_start);
        return Err(record::TlsRecordError::PayloadTooLarge(padded_len + AEAD_TAG_LEN).into());
    }
    crate::process_hardening::exclude_transient_from_core_dump(
        "data_record.seal_plaintext",
        &out[ciphertext_start..ciphertext_end],
    );
    let tag = match seal_worker_payload(
        cipher,
        nonce_base,
        sequence,
        &mut out[ciphertext_start..ciphertext_end],
        aad,
    ) {
        Ok(tag) => tag,
        Err(err) => {
            out[ciphertext_start..].zeroize();
            out.truncate(record_start);
            return Err(err);
        }
    };
    if prepared {
        out[ciphertext_end..ciphertext_end + AEAD_TAG_LEN].copy_from_slice(&tag);
    } else {
        out.extend_from_slice(&tag);
    }
    let tls_payload_len = padded_len + AEAD_TAG_LEN;
    let len = (tls_payload_len as u16).to_be_bytes();
    out[record_start + 3] = len[0];
    out[record_start + 4] = len[1];
    Ok(())
}

fn seal_worker_payload(
    cipher: &LessSafeKey,
    nonce_base: &[u8; NONCE_LEN],
    sequence: u64,
    plaintext: &mut [u8],
    aad: &[u8],
) -> Result<[u8; AEAD_TAG_LEN], DataRecordError> {
    check_padded_len(plaintext.len())?;
    session::seal_in_place_detached_with(cipher, nonce_base, sequence, plaintext, aad)
        .map_err(Into::into)
}

/// Seals a contiguous run of records (one worker's share), reusing prepared
/// zero-padding records or slicing plaintext by the supplied per-record lengths.
#[allow(clippy::too_many_arguments)]
fn seal_records_segment(
    cipher: &LessSafeKey,
    nonce_base: &[u8; NONCE_LEN],
    aad: &'static [u8],
    padding: &PaddingProfile,
    base_sequence: u64,
    mut plaintext: Zeroizing<Vec<u8>>,
    record_lens: &[usize],
    extra_pads: Option<&[usize]>,
    seed: u64,
    prepared: bool,
) -> Result<Vec<u8>, DataRecordError> {
    let mut rng = StdRng::seed_from_u64(seed);
    let extra_pad_bytes: usize = extra_pads.map_or(0, |pads| pads.iter().sum());
    let mut out = Zeroizing::new(if prepared {
        std::mem::take(&mut *plaintext)
    } else {
        Vec::with_capacity(
            plaintext.len() + record_lens.len() * record_overhead(padding) + extra_pad_bytes,
        )
    });
    let mut offset = 0;
    for (index, &len) in record_lens.iter().enumerate() {
        let extra_pad = extra_pads
            .and_then(|pads| pads.get(index).copied())
            .unwrap_or(0);
        let record = if prepared {
            WorkerRecord::Prepared { start: offset, len }
        } else {
            WorkerRecord::Plaintext {
                bytes: &plaintext[offset..offset + len],
                extra_pad,
            }
        };
        seal_one_record_into(
            cipher,
            nonce_base,
            base_sequence + index as u64,
            padding,
            aad,
            record,
            &mut rng,
            &mut out,
        )?;
        offset += if prepared {
            record::TLS_HEADER_LEN + len + PADDING_LEN_FIELD + AEAD_TAG_LEN
        } else {
            len
        };
    }
    Ok(std::mem::take(&mut *out))
}

/// Opens a contiguous run of records (one worker's share) in place, returning
/// the concatenated, unpadded plaintext. Owned inputs and results remain
/// zeroizing through aggregation, including results discarded after a sibling
/// worker fails or panics.
fn open_record_group_or_eof(
    cipher: &LessSafeKey,
    nonce_base: &[u8; NONCE_LEN],
    aad: &'static [u8],
    base_sequence: u64,
    bytes: Vec<u8>,
    bounds: &[(usize, usize)],
) -> Result<(Zeroizing<Vec<u8>>, bool), DataRecordError> {
    let mut bytes = Zeroizing::new(bytes);
    crate::process_hardening::exclude_transient_from_core_dump(
        "data_record.open_concat_plaintext",
        bytes.as_slice(),
    );
    let mut output_len = 0;
    for (index, &(record_offset, total_len)) in bounds.iter().enumerate() {
        let sequence = base_sequence + index as u64;
        let ciphertext_start = record_offset + record::TLS_HEADER_LEN;
        let ciphertext_end = record_offset + total_len;
        let padded_len = session::open_in_place_split_with(
            cipher,
            nonce_base,
            sequence,
            &mut bytes[ciphertext_start..ciphertext_end],
            aad,
        )?;
        let padded = &bytes[ciphertext_start..ciphertext_start + padded_len];
        if PaddingProfile::is_eof_trailer(padded) {
            if index + 1 != bounds.len() {
                return Err(TrafficError::PaddingLengthOutOfRange.into());
            }
            bytes.truncate(output_len);
            return Ok((bytes, true));
        }
        let plaintext_len = PaddingProfile::unpadded_len(padded)?;
        if ciphertext_start != output_len {
            bytes.copy_within(
                ciphertext_start..ciphertext_start + plaintext_len,
                output_len,
            );
        }
        output_len += plaintext_len;
    }
    bytes.truncate(output_len);
    Ok((bytes, false))
}

fn open_record_group(
    cipher: &LessSafeKey,
    nonce_base: &[u8; NONCE_LEN],
    aad: &'static [u8],
    base_sequence: u64,
    bytes: Vec<u8>,
    bounds: &[(usize, usize)],
) -> Result<Zeroizing<Vec<u8>>, DataRecordError> {
    let mut bytes = Zeroizing::new(bytes);
    // Protect both the in-place decryption ranges and the compacted prefix.
    crate::process_hardening::exclude_transient_from_core_dump(
        "data_record.open_concat_plaintext",
        bytes.as_slice(),
    );
    let mut output_len = 0;
    for (index, &(record_offset, total_len)) in bounds.iter().enumerate() {
        let sequence = base_sequence + index as u64;
        let ciphertext_start = record_offset + record::TLS_HEADER_LEN;
        let ciphertext_end = record_offset + total_len;
        let plaintext_len = match session::open_in_place_split_with(
            cipher,
            nonce_base,
            sequence,
            &mut bytes[ciphertext_start..ciphertext_end],
            aad,
        ) {
            Ok(len) => len,
            Err(err) => {
                bytes[ciphertext_start..ciphertext_end].zeroize();
                return Err(err.into());
            }
        };
        let padded = &bytes[ciphertext_start..ciphertext_start + plaintext_len];
        let unpadded_len = match PaddingProfile::unpadded_len(padded) {
            Ok(len) => len,
            Err(err) => {
                bytes[ciphertext_start..ciphertext_end].zeroize();
                return Err(err.into());
            }
        };
        // Compact into the owned input: the destination ends before the next
        // record, so unread ciphertext stays intact even when the ranges overlap.
        bytes.copy_within(
            ciphertext_start..ciphertext_start + unpadded_len,
            output_len,
        );
        output_len += unpadded_len;
    }
    // Compaction leaves duplicate plaintext in the suffix. Wipe it while it is
    // still live so truncation cannot hide it from Zeroizing's drop scrub.
    bytes[output_len..].zeroize();
    bytes.truncate(output_len);
    Ok(bytes)
}

fn record_overhead(padding: &PaddingProfile) -> usize {
    record::TLS_HEADER_LEN + padding.max_len() as usize + PADDING_LEN_FIELD + AEAD_TAG_LEN
}

/// A batch must clear both thresholds before the AEAD work is fanned out across
/// the crypto pool. Smaller batches (interactive traffic, control frames) seal
/// and open inline so they never pay the cross-thread dispatch latency; only
/// bulk transfers — where a single core's AEAD throughput is the ceiling — go
/// parallel. Tuned against the loopback throughput/latency benchmark.
pub const PARALLEL_AEAD_MIN_RECORDS: usize = 6;
pub const PARALLEL_AEAD_MIN_BYTES: usize = 96 * 1024;
pub const PARALLEL_AES_GCM_SEAL_MIN_RECORDS: usize = 24;
pub const PARALLEL_AES_GCM_SEAL_MIN_BYTES: usize = 384 * 1024;

/// Whether a batch of `record_count` records totalling `total_bytes` of payload
/// is large enough to seal/open across the crypto pool rather than inline.
pub fn should_parallelize_aead(record_count: usize, total_bytes: usize) -> bool {
    record_count >= PARALLEL_AEAD_MIN_RECORDS && total_bytes >= PARALLEL_AEAD_MIN_BYTES
}

pub const CLIENT_TO_SERVER_AAD: &[u8] = b"ParallaX v1 client appdata";
pub const SERVER_TO_CLIENT_AAD: &[u8] = b"ParallaX v1 server appdata";

/// Fixed plaintext payload of the QUIC fast-plane teardown DONE marker. After a
/// side has fully drained both relay directions (its `try_join` is Ok), it seals
/// exactly one record carrying this marker on its send-direction codec and
/// writes it over the reliable TCP control stream; the peer opens one record on
/// the matching receive-direction codec and verifies this payload. It is a
/// normal sealed ApplicationData record on the wire (camouflage-consistent), and
/// it consumes exactly the next per-direction sequence number — the codec
/// continues monotonically (Connect rode TCP, the relay rode the QUIC stream,
/// this DONE is the next record on each direction over TCP). The payload is a
/// fixed, non-empty marker so it can never be confused with the empty
/// cover/rendezvous records (whose plaintext is `&[]` and which the relay loops
/// skip). Follows the PX1* command convention used elsewhere on the wire.
pub const QUIC_RELAY_DONE_MARKER: &[u8] = b"PX1Z-quic-relay-done";

/// Fixed plaintext of the `parallax speed` QUIC-run teardown DONE marker. After the
/// QUIC speed run completes, the client sends this over the reliable TCP control
/// connection; the server reads it before closing the QUIC connection, so the close
/// cannot truncate a buffered final ack (a race-free teardown). Same wire shape and
/// monotonic-sequence discipline as [`QUIC_RELAY_DONE_MARKER`].
pub const SPEED_QUIC_DONE_MARKER: &[u8] = b"PX1Z-speed-quic-done";

/// QUIC application close code for a graceful, mutually-recognized idle teardown
/// of the fast-plane relay. Code 0 stays the generic/abrupt close; when one side's
/// idle watchdog fires it closes the connection with this code so the peer can
/// distinguish a benign idle teardown (return Ok) from a real relay error — making
/// the outcome symmetric regardless of which side's watchdog fires first.
pub const RELAY_IDLE_CLOSE_CODE: u32 = 1;

/// True iff a QUIC connection's close reason is the agreed relay idle teardown
/// (`ApplicationClosed` carrying exactly [`RELAY_IDLE_CLOSE_CODE`]). A pure
/// classifier so the client and server idle-close recognizers share one tested
/// implementation; it must match ONLY the agreed code — never a generic code-0
/// application close, a transport close, or the QUIC idle-timeout abort — so a
/// real relay error is never mistaken for a benign idle teardown.
pub(crate) fn is_relay_idle_close_reason(
    reason: Option<&crate::transport::udp::quic::endpoint::ConnectionError>,
) -> bool {
    use crate::transport::udp::quic::endpoint::{ApplicationClose, ConnectionError, VarInt};
    matches!(
        reason,
        Some(ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. }))
            if *error_code == VarInt::from_u32(RELAY_IDLE_CLOSE_CODE)
    )
}

pub fn max_plaintext_len(max_padding: u16) -> usize {
    OUTER_TLS_RECORD_LIMIT.saturating_sub(max_padding as usize + AEAD_TAG_LEN + PADDING_LEN_FIELD)
}

/// Minimum plaintext bytes that must remain per record after padding overhead.
/// Configs whose `max_padding` drives `max_plaintext_len` below this are rejected
/// at validation: a near-record-sized padding (e.g. leaving 1 plaintext byte)
/// makes a single `RELAY_READ_BUFFER_TARGET`-sized relay read split into tens of
/// thousands of records, and the up-front `out.reserve(...)` for that would
/// attempt a multi-GiB allocation (an availability footgun). 1 KiB still permits
/// very heavy padding (>90% of the record) while bounding worst-case buffering to
/// a few MiB per relay read.
pub const MIN_USABLE_PLAINTEXT_LEN: usize = 1024;

pub fn relay_read_buffer_len(max_payload_chunk_len: usize) -> usize {
    if max_payload_chunk_len == 0 {
        0
    } else if max_payload_chunk_len >= RELAY_READ_BUFFER_TARGET {
        max_payload_chunk_len
    } else {
        // Align down to an exact multiple of `max_payload_chunk_len` so a
        // saturated read seals whole records with zero trailing runt record.
        (RELAY_READ_BUFFER_TARGET / max_payload_chunk_len) * max_payload_chunk_len
    }
}

fn record_capacity(payload_len: usize, max_padding: u16) -> usize {
    record::TLS_HEADER_LEN + payload_len + max_padding as usize + PADDING_LEN_FIELD + AEAD_TAG_LEN
}

fn chunk_count(payload_len: usize, max_chunk_len: usize) -> usize {
    if payload_len == 0 {
        1
    } else {
        payload_len.div_ceil(max_chunk_len)
    }
}

fn checked_padded_record_wire_len(
    payload_len: usize,
    pad_len: usize,
) -> Result<usize, DataRecordError> {
    let tls_payload_len = payload_len
        .checked_add(pad_len)
        .and_then(|n| n.checked_add(PADDING_LEN_FIELD + AEAD_TAG_LEN));
    match tls_payload_len {
        Some(len) if len <= OUTER_TLS_RECORD_LIMIT => Ok(record::TLS_HEADER_LEN + len),
        Some(len) => Err(record::TlsRecordError::PayloadTooLarge(len).into()),
        None => Err(record::TlsRecordError::PayloadTooLarge(usize::MAX).into()),
    }
}

fn checked_chunked_records_capacity(
    payload_len: usize,
    record_count: usize,
    max_padding: u16,
) -> Option<usize> {
    let per_record = record::TLS_HEADER_LEN
        .checked_add(max_padding as usize)?
        .checked_add(PADDING_LEN_FIELD)?
        .checked_add(AEAD_TAG_LEN)?;
    let overhead = record_count.checked_mul(per_record)?;
    payload_len.checked_add(overhead)
}

fn chunked_records_capacity(payload_len: usize, record_count: usize, max_padding: u16) -> usize {
    payload_len
        + record_count
            * (record::TLS_HEADER_LEN + max_padding as usize + PADDING_LEN_FIELD + AEAD_TAG_LEN)
}

#[cfg(test)]
mod tests {
    use rand::{rngs::StdRng, SeedableRng};

    use super::*;

    #[test]
    fn aes_receive_size_uses_the_inner_record_limit() {
        let mut frame = vec![0; record::TLS_HEADER_LEN + OUTER_TLS_RECORD_LIMIT + 1];
        frame[0] = TLS_CONTENT_APPLICATION_DATA;
        frame[1..3].copy_from_slice(&TLS_LEGACY_VERSION);
        frame[3..5].copy_from_slice(&(OUTER_TLS_RECORD_LIMIT as u16).to_be_bytes());
        let exact_frame = &frame[..frame.len() - 1];
        assert_eq!(
            validate_record_header(exact_frame, 0, CipherSuite::Aes256Gcm)
                .unwrap()
                .payload_len,
            OUTER_TLS_RECORD_LIMIT
        );

        let over_limit = OUTER_TLS_RECORD_LIMIT + 1;
        frame[3..5].copy_from_slice(&(over_limit as u16).to_be_bytes());
        assert!(matches!(
            validate_record_header(&frame, 0, CipherSuite::Aes256Gcm),
            Err(DataRecordError::TlsRecord(record::TlsRecordError::PayloadTooLarge(size)))
                if size == over_limit
        ));
        // Epoch zero classifies residual camouflage with the generic TLS limit.
        assert_eq!(
            validate_record_header(&frame, 0, CipherSuite::ChaCha20Poly1305)
                .unwrap()
                .payload_len,
            over_limit
        );
    }

    #[test]
    fn a_changed_record_version_does_not_open() {
        let codec = || {
            DataRecordCodec::new(
                AeadCodec::new([0x31; KEY_LEN], [0x42; NONCE_LEN]),
                PaddingProfile::new(0, 0).unwrap(),
                b"version",
            )
        };
        let mut rng = StdRng::seed_from_u64(7);
        let record = codec().seal(b"payload", &mut rng).unwrap();
        assert_eq!(codec().open(&record).unwrap(), b"payload");
        for changed in [1, 2] {
            let mut record = record.clone();
            record[changed] ^= 1;
            let aead = |err| matches!(err, DataRecordError::Aead(_));
            assert!(aead(codec().open(&record).unwrap_err()));
            assert!(aead(
                codec()
                    .open_in_place_payload_range_or_eof(&mut record.clone())
                    .unwrap_err()
            ));
            assert!(aead(
                codec()
                    .open_concat_records(&mut record, &mut Vec::new())
                    .unwrap_err()
            ));
        }
    }

    #[test]
    fn lean_records_correspondence_aes_preflight() {
        let mut checked = 0;
        for line in include_str!("../../formal/lean/records.tsv").lines() {
            let Some(row) = line.strip_prefix("aes\t") else {
                continue;
            };
            let fields: Vec<_> = row.split('\t').collect();
            let [sequence, count, aad, poisoned, expected] = fields.as_slice() else {
                panic!("invalid Lean AES preflight row: {line}");
            };
            let usable = if poisoned.parse::<bool>().unwrap() {
                Err(SessionError::Aead)
            } else {
                Ok(())
            };
            let actual = checked_seal_end(
                usable,
                CipherSuite::Aes256Gcm,
                sequence.parse().unwrap(),
                count.parse().unwrap(),
                aad.parse().unwrap(),
            );
            if *expected == "-" {
                assert!(actual.is_err(), "Lean AES preflight row: {line}");
            } else {
                assert_eq!(
                    actual.unwrap(),
                    expected.parse::<u64>().unwrap(),
                    "Lean AES preflight row: {line}"
                );
            }
            checked += 1;
        }
        assert_eq!(checked, 13);
    }

    #[test]
    fn exact_padded_batch_has_exact_wire_lengths_and_one_nonce_per_record() {
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let mut enc = DataRecordCodec::new(
                AeadCodec::new_with_suite(suite, [1; KEY_LEN], [2; NONCE_LEN]),
                PaddingProfile::new(7, 32).unwrap(),
                SERVER_TO_CLIENT_AAD,
            );
            let mut dec = DataRecordCodec::new(
                AeadCodec::new_with_suite(suite, [1; KEY_LEN], [2; NONCE_LEN]),
                PaddingProfile::new(7, 32).unwrap(),
                SERVER_TO_CLIENT_AAD,
            );
            let lens = [3, 5, 1];
            let targets = [1386, 4246, 16401];
            let pads = [
                targets[0] - lens[0] - 18,
                targets[1] - lens[1] - 18,
                targets[2] - lens[2] - 18,
            ];
            let mut rng = StdRng::seed_from_u64(131);
            let mut out = b"prefix".to_vec();
            enc.seal_records_into_exact_padded(b"abcdefghi", &lens, &pads, &mut rng, &mut out)
                .unwrap();
            assert_eq!(&out[..6], b"prefix");
            let mut at = 6;
            let mut plaintext = Vec::new();
            for target in targets {
                let header = record::parse_header(&out[at..]).unwrap();
                assert_eq!(header.payload_len, target);
                plaintext.extend(dec.open(&out[at..at + header.total_len]).unwrap());
                at += header.total_len;
            }
            assert_eq!(at, out.len());
            assert_eq!(plaintext, b"abcdefghi");
            assert_eq!(enc.aead.sequence(), 3);
            let next = enc.seal(b"next nonce", &mut rng).unwrap();
            assert_eq!(dec.open(&next).unwrap(), b"next nonce");
        }
    }

    #[test]
    fn exact_padded_batch_rejects_bad_last_pad_or_lens_before_output_nonce_and_rng() {
        for (lens, pads) in [
            (vec![1, 1], vec![0, 16401]),
            (vec![1, 1], vec![0, u16::MAX as usize + 1]),
            (vec![1, 1], vec![0, usize::MAX]),
            (vec![1, 1], vec![0]),
            (vec![1, 1], vec![0, 0, 0]),
            (vec![1, 2], vec![0, 0]),
            (vec![usize::MAX, 3], vec![0, 0]),
        ] {
            let mut enc = DataRecordCodec::new(
                AeadCodec::new([1; KEY_LEN], [2; NONCE_LEN]),
                PaddingProfile::new(0, 0).unwrap(),
                SERVER_TO_CLIENT_AAD,
            );
            let mut rng = StdRng::seed_from_u64(132);
            let mut untouched_rng = rng.clone();
            let mut out = b"prefix".to_vec();
            let capacity = out.capacity();
            assert!(enc
                .seal_records_into_exact_padded(b"ab", &lens, &pads, &mut rng, &mut out)
                .is_err());
            assert_eq!(out, b"prefix");
            assert_eq!(out.capacity(), capacity);
            assert_eq!(enc.aead.sequence(), 0);
            assert_eq!(
                rand::RngCore::next_u64(&mut rng),
                rand::RngCore::next_u64(&mut untouched_rng)
            );
            enc.seal(b"still unused", &mut rng).unwrap();
            assert_eq!(enc.aead.sequence(), 1);
        }
    }

    #[test]
    fn exact_padded_batch_checks_whole_aes_budget_before_the_first_record() {
        let mut enc = DataRecordCodec::new(
            AeadCodec::new_with_suite(CipherSuite::Aes256Gcm, [1; KEY_LEN], [2; NONCE_LEN]),
            PaddingProfile::new(0, 0).unwrap(),
            SERVER_TO_CLIENT_AAD,
        );
        enc.aead.advance_sequence(AES_GCM_RECORD_LIMIT - 1);
        let mut rng = StdRng::seed_from_u64(133);
        let mut untouched_rng = rng.clone();
        let mut out = b"prefix".to_vec();
        assert!(matches!(
            enc.seal_records_into_exact_padded(b"ab", &[1, 1], &[1367, 1367], &mut rng, &mut out),
            Err(DataRecordError::KeyUsageLimit)
        ));
        assert_eq!(out, b"prefix");
        assert_eq!(enc.aead.sequence(), AES_GCM_RECORD_LIMIT - 1);
        assert_eq!(
            rand::RngCore::next_u64(&mut rng),
            rand::RngCore::next_u64(&mut untouched_rng)
        );
        enc.seal_records_into_exact_padded(b"a", &[1], &[1367], &mut rng, &mut out)
            .unwrap();
        assert_eq!(enc.aead.sequence(), AES_GCM_RECORD_LIMIT);
    }

    #[test]
    fn aes_receive_budget_covers_single_and_batched_open_paths() {
        let codec = |sequence| {
            let mut codec = DataRecordCodec::new(
                AeadCodec::new_with_suite(CipherSuite::Aes256Gcm, [1; KEY_LEN], [2; NONCE_LEN]),
                PaddingProfile::new(0, 0).unwrap(),
                SERVER_TO_CLIENT_AAD,
            );
            codec.aead.advance_sequence(sequence);
            codec
        };
        let mut rng = StdRng::seed_from_u64(134);
        let last = codec(AES_GCM_RECORD_LIMIT - 1)
            .seal(b"last", &mut rng)
            .unwrap();
        let mut single = codec(AES_GCM_RECORD_LIMIT - 1);
        assert_eq!(single.open(&last).unwrap(), b"last");
        assert!(matches!(
            single.open(&last),
            Err(DataRecordError::KeyUsageLimit)
        ));
        let mut in_place = last.clone();
        assert!(matches!(
            single.open_in_place(&mut in_place),
            Err(DataRecordError::KeyUsageLimit)
        ));
        assert_eq!(in_place, last);
        assert_eq!(single.aead.sequence(), AES_GCM_RECORD_LIMIT);

        let mut batch = [last.as_slice(), last.as_slice()].concat();
        let mut out = b"prefix".to_vec();
        let mut serial = codec(AES_GCM_RECORD_LIMIT - 1);
        assert!(matches!(
            serial.open_concat_records(&mut batch, &mut out),
            Err(DataRecordError::KeyUsageLimit)
        ));
        assert_eq!(out, b"prefix");
        assert!(batch.iter().all(|byte| *byte == 0));
        assert!(serial.aead.ensure_usable().is_err());

        let pool = CryptoPool::new(2);
        let batch = [last.as_slice(), last.as_slice()].concat();
        let mut parallel = codec(AES_GCM_RECORD_LIMIT - 1);
        assert!(matches!(
            parallel.open_concat_records_parallel(&pool, &batch, &mut out),
            Err(DataRecordError::KeyUsageLimit)
        ));
        assert_eq!(out, b"prefix");
        assert_eq!(parallel.aead.sequence(), AES_GCM_RECORD_LIMIT - 1);
        assert!(parallel.aead.ensure_usable().is_err());
    }

    #[test]
    fn data_record_round_trip() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(4, 4).unwrap();
        let mut rng = StdRng::seed_from_u64(11);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);

        let record = enc.seal(b"hello", &mut rng).unwrap();
        assert_eq!(dec.open(&record).unwrap(), b"hello");
    }

    #[test]
    fn open_accepts_exact_length_empty_payload_record() {
        // open() / open_in_place_payload_range() reject an incomplete record with
        // `record.len() < header.total_len`. An empty-payload record has
        // record.len() EXACTLY equal to total_len (no trailing bytes), so it sits on
        // that boundary and must open to empty. Kills `< -> >` (which would reject
        // the exact-length record). Both the copying and in-place payload-range paths
        // are exercised.
        let key = [4_u8; KEY_LEN];
        let nonce = [5_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap(); // no padding -> minimal record
        let mut rng = StdRng::seed_from_u64(7);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let record = enc.seal(b"", &mut rng).unwrap();
        let header = record::parse_header(&record).unwrap();
        assert_eq!(
            record.len(),
            header.total_len,
            "an empty-payload record has no trailing bytes -> sits on the < total_len boundary"
        );

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        assert_eq!(dec.open(&record).unwrap(), b"");

        // And the in-place payload-range path opens the same boundary record.
        let mut dec2 =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut owned = record.clone();
        let range = dec2.open_in_place_payload_range(&mut owned).unwrap();
        assert!(range.is_empty(), "empty payload -> empty plaintext range");
    }

    #[test]
    fn max_sealed_len_equals_record_capacity() {
        // max_sealed_len must be record_capacity(payload, max_padding); a `-> 0` /
        // `-> 1` body replacement would mis-size the seal buffer. Pin it against the
        // helper for a non-trivial payload and padding profile.
        let key = [6_u8; KEY_LEN];
        let nonce = [8_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 64).unwrap();
        let codec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        assert_eq!(
            codec.max_sealed_len(200),
            record_capacity(200, padding.max_len())
        );
        assert!(codec.max_sealed_len(200) > 1);
    }

    #[test]
    fn record_overhead_is_header_plus_maxpad_plus_trailer_plus_tag() {
        // record_overhead governs the up-front out.reserve() for a sealed record, so
        // it must equal TLS_HEADER_LEN + max_padding + PADDING_LEN_FIELD + AEAD_TAG_LEN
        // exactly (=5 + max + 2 + 16). Pin it for two distinct padding profiles so any
        // arithmetic mutation of the sum (or a `-> 0` / `-> 1` body) is caught.
        let fixed = record::TLS_HEADER_LEN + PADDING_LEN_FIELD + AEAD_TAG_LEN; // 23
        let p0 = PaddingProfile::new(0, 0).unwrap();
        assert_eq!(record_overhead(&p0), fixed);
        let p128 = PaddingProfile::new(0, 128).unwrap();
        assert_eq!(record_overhead(&p128), fixed + 128);
    }

    #[test]
    fn record_capacity_adds_payload_and_overhead() {
        // record_capacity must be TLS_HEADER_LEN + payload + max_padding +
        // PADDING_LEN_FIELD + AEAD_TAG_LEN. Pin exact values across payload/padding so
        // the `+` chain and the `-> 0` / `-> 1` mutations are all caught.
        let fixed = record::TLS_HEADER_LEN + PADDING_LEN_FIELD + AEAD_TAG_LEN; // 23
        assert_eq!(record_capacity(0, 0), fixed);
        assert_eq!(record_capacity(100, 0), fixed + 100);
        assert_eq!(record_capacity(100, 64), fixed + 100 + 64);
    }

    #[test]
    fn chunk_count_is_div_ceil_with_empty_special_case() {
        // An empty payload still produces ONE record; otherwise it is ceil(payload /
        // max_chunk). Pins the `payload_len == 0` guard (kills `== -> !=`, which would
        // make the empty case fall through to div_ceil(0)=0) and the `-> 0` / `-> 1`
        // body replacements.
        assert_eq!(
            chunk_count(0, 100),
            1,
            "empty payload -> exactly one record"
        );
        assert_eq!(chunk_count(1, 100), 1);
        assert_eq!(chunk_count(100, 100), 1, "exact multiple -> no extra chunk");
        assert_eq!(chunk_count(101, 100), 2, "one byte over -> a second chunk");
        assert_eq!(chunk_count(250, 100), 3);
    }

    #[test]
    fn chunked_records_capacity_is_payload_plus_per_record_overhead() {
        // chunked_records_capacity = payload + record_count * (TLS_HEADER_LEN +
        // max_padding + PADDING_LEN_FIELD + AEAD_TAG_LEN). Pin exact values so the
        // outer `+`, the inner `*`, the inner `+` chain, and the `-> 0`/`-> 1` bodies
        // are all caught.
        let per_record = record::TLS_HEADER_LEN + PADDING_LEN_FIELD + AEAD_TAG_LEN; // 23
        assert_eq!(chunked_records_capacity(0, 0, 0), 0);
        assert_eq!(chunked_records_capacity(500, 1, 0), 500 + per_record);
        assert_eq!(chunked_records_capacity(500, 3, 0), 500 + 3 * per_record);
        assert_eq!(
            chunked_records_capacity(500, 3, 64),
            500 + 3 * (per_record + 64)
        );
    }

    #[test]
    fn seal_into_extra_padded_is_decode_transparent_on_a_zero_profile_codec() {
        // PAR-35: the aggregate decorrelation pad is applied via seal_into_extra_padded
        // on a codec whose PaddingProfile is 0/0 (the relay codec's setting). The
        // receiver must recover the EXACT original payload regardless of the extra pad,
        // and the on-wire record must be larger by exactly (extra_pad + 2-byte trailer).
        let key = [9_u8; KEY_LEN];
        let nonce = [3_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap(); // relay/PQ codec setting
        let mut rng = StdRng::seed_from_u64(0xC0FFEE);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);

        let payload = vec![0x42_u8; 700];
        // Baseline: same payload with no extra pad.
        let mut base = Vec::new();
        enc.seal_into_extra_padded(&payload, 0, &mut rng, &mut base)
            .unwrap();
        // Reset the AEAD sequence by rebuilding enc so the two records use the same
        // nonce position (we only compare lengths, not the decrypt of `base`).
        let mut enc2 =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut padded = Vec::new();
        let extra = 257_usize;
        enc2.seal_into_extra_padded(&payload, extra, &mut rng, &mut padded)
            .unwrap();
        assert_eq!(
            padded.len(),
            base.len() + extra,
            "extra pad must grow the record by exactly `extra` bytes (the 2-byte trailer is present in both)"
        );
        // The receiver recovers the exact payload, pad stripped.
        assert_eq!(dec.open(&padded).unwrap(), payload);
    }

    #[test]
    fn seal_pq_flight_round_trips_every_chunk_with_one_aggregate_pad() {
        // The whole PQ flight seals into one buffer; each FramedChunk record opens back
        // to its exact bytes (the aggregate pad on the last record is stripped). Proves
        // the seal-side shaping does not corrupt any chunk.
        use crate::protocol::command::{FramedChunk, FramedReassembler, MAX_PQ_HANDSHAKE_FRAME};
        let key = [5_u8; KEY_LEN];
        let nonce = [6_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(0xBEEF);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);

        let payload: Vec<u8> = (0..1609_u32).map(|i| (i % 251) as u8).collect();
        let max_chunk = crate::protocol::command::pq_flight_max_chunk_size(enc.max_plaintext_len());
        let chunks = FramedChunk::encode_all_browser_shaped(&payload, max_chunk, &mut rng).unwrap();
        let mut sealed = Vec::new();
        enc.seal_pq_flight(&chunks, &mut rng, &mut sealed).unwrap();

        // Open each record off the wire and reassemble the original payload.
        let mut reassembler = FramedReassembler::default();
        let mut assembled = None;
        let mut offset = 0usize;
        while offset < sealed.len() {
            let header = record::parse_header(&sealed[offset..]).unwrap();
            let end = offset + header.total_len;
            let chunk = dec.open(&sealed[offset..end]).unwrap();
            if let Some(done) = reassembler
                .push(&chunk, MAX_PQ_HANDSHAKE_FRAME * 2)
                .unwrap()
            {
                assembled = Some(done);
            }
            offset = end;
        }
        assert_eq!(assembled.unwrap(), payload);
    }

    /// Largest `max_padding` the config validator (`TrafficConfig::validate`) accepts:
    /// the value just before `max_plaintext_len` drops below `MIN_USABLE_PLAINTEXT_LEN`.
    /// Derived so the tests track the real bound rather than a hard-coded number.
    fn max_valid_padding() -> u16 {
        (0_u16..=u16::MAX)
            .rev()
            .find(|&p| max_plaintext_len(p) >= MIN_USABLE_PLAINTEXT_LEN)
            .expect("some padding leaves room for the usable-plaintext floor")
    }

    #[test]
    fn seal_pq_flight_fits_the_record_limit_under_worst_case_padding() {
        // Regression: the browser-shaped PQ records (targets up to 1353 B) are sealed
        // with the operator's configured PaddingProfile, NOT 0/0. Before the fix, a
        // large-but-valid `max_padding` could push a shaped record (its profile pad,
        // plus up to PQ_FLIGHT_AGGREGATE_PAD_MAX on the last record) past
        // OUTER_TLS_RECORD_LIMIT, failing the seal and so the whole handshake. The
        // chunk-size cap (`pq_flight_max_chunk_size`) must keep EVERY record sealable
        // at the heaviest padding the config layer accepts.
        //
        // This drives the WORST case DETERMINISTICALLY rather than hoping a seed hits it
        // (an earlier 200-seed random sweep was a false-green: the heavy-tail pad draw
        // first overflows the uncapped path only around seed 540): a degenerate
        // `min == max == max_valid_padding` profile makes `sample_padding_len` return the
        // max on EVERY record (traffic.rs short-circuits min==max), and the largest
        // possible aggregate pad (PQ_FLIGHT_AGGREGATE_PAD_MAX) is forced onto the last
        // record. The "teeth" sub-test below proves this configuration WOULD overflow if
        // the cap were removed, so a silent revert of the cap is caught.
        use crate::protocol::command::{
            pq_flight_max_chunk_size, FramedChunk, FramedReassembler, MAX_PQ_HANDSHAKE_FRAME,
        };
        let pad = max_valid_padding();
        // min == max: every record's profile pad is exactly `pad` (the worst case),
        // deterministically — no reliance on a lucky heavy-tail RNG draw.
        let padding = PaddingProfile::new(pad, pad).unwrap();

        // ML-KEM-1024 key-exchange (~1.6 KB) and the ML-DSA-87 identity proof (~4.6 KB),
        // both well above a single shaped record so the flight always fragments.
        for payload_len in [1609_usize, 4635] {
            let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            // A few seeds only vary the shaped record boundaries; the worst-case pad is
            // already forced by the degenerate profile, so coverage no longer hinges on
            // the seed range.
            for seed in 0..16_u64 {
                let key = [0x11_u8; KEY_LEN];
                let nonce = [0x22_u8; NONCE_LEN];
                let mut enc =
                    DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
                let mut dec =
                    DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
                let mut rng = StdRng::seed_from_u64(seed);
                let max_chunk = pq_flight_max_chunk_size(enc.max_plaintext_len());
                let chunks =
                    FramedChunk::encode_all_browser_shaped(&payload, max_chunk, &mut rng).unwrap();
                let mut sealed = Vec::new();
                // The seal must SUCCEED — the pre-fix bug surfaced here as PayloadTooLarge.
                enc.seal_pq_flight(&chunks, &mut rng, &mut sealed)
                    .unwrap_or_else(|e| panic!("seal overflow at max padding (seed={seed}): {e}"));

                // And every on-wire record must be within the TLS record limit, and the
                // flight must reassemble to the exact payload (pad stripped).
                let mut reassembler = FramedReassembler::default();
                let mut assembled = None;
                let mut offset = 0usize;
                while offset < sealed.len() {
                    let header = record::parse_header(&sealed[offset..]).unwrap();
                    assert!(
                        header.payload_len <= OUTER_TLS_RECORD_LIMIT,
                        "record over the TLS limit ({}) at max padding, seed={seed}",
                        header.payload_len
                    );
                    let end = offset + header.total_len;
                    let chunk = dec.open(&sealed[offset..end]).unwrap();
                    if let Some(done) = reassembler
                        .push(&chunk, MAX_PQ_HANDSHAKE_FRAME * 2)
                        .unwrap()
                    {
                        assembled = Some(done);
                    }
                    offset = end;
                }
                assert_eq!(assembled.unwrap(), payload, "seed={seed}");
            }
        }

        // Teeth: prove the cap is load-bearing — WITHOUT it (the pre-fix behavior,
        // modeled by passing usize::MAX so `browser_shaped_sizes` is uncapped) the SAME
        // worst-case profile MUST overflow, so a silent revert/weakening of the cap would
        // make the assertions above fail. Under min==max==max_valid_padding the shaper's
        // largest target (1353) yields a ~1369-plaintext record that, with the profile
        // pad, blows past the TLS limit on the FIRST seed — deterministic, no seed
        // lottery (the original 200-seed random sweep relied on luck and was false-green).
        for payload_len in [1609_usize, 4635] {
            let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            let mut overflowed = false;
            for seed in 0..16_u64 {
                let mut enc = DataRecordCodec::new(
                    AeadCodec::new([0x11_u8; KEY_LEN], [0x22_u8; NONCE_LEN]),
                    padding,
                    SERVER_TO_CLIENT_AAD,
                );
                let mut rng = StdRng::seed_from_u64(seed);
                // usize::MAX => uncapped shaping (the pre-fix path).
                let chunks =
                    FramedChunk::encode_all_browser_shaped(&payload, usize::MAX, &mut rng).unwrap();
                let mut sealed = Vec::new();
                if let Err(err) = enc.seal_pq_flight(&chunks, &mut rng, &mut sealed) {
                    assert!(
                        matches!(
                            err,
                            DataRecordError::TlsRecord(record::TlsRecordError::PayloadTooLarge(_))
                        ),
                        "uncapped overflow must be PayloadTooLarge, got {err:?}"
                    );
                    overflowed = true;
                    break;
                }
            }
            assert!(
                overflowed,
                "the uncapped (pre-fix) shaper MUST overflow under worst-case padding for \
                 payload_len={payload_len} — if it does not, this test has no teeth"
            );
        }
    }

    #[test]
    fn seal_records_into_rejects_mismatched_record_lens() {
        // Internal contract: record_lens must sum to plaintext.len(). A violation must
        // return a clean Err in EVERY build, not OOB-panic on the per-record slice in
        // release (the prior debug_assert was compiled out there). Not attacker-
        // reachable today, but the release path must never panic on a caller bug.
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(4, 4).unwrap();
        let mut rng = StdRng::seed_from_u64(7);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);

        // sum (5) > plaintext.len() (4): would OOB-slice without the guard.
        let mut out = Vec::new();
        assert!(matches!(
            enc.seal_records_into(b"abcd", &[2, 3], &mut rng, &mut out),
            Err(DataRecordError::InvalidRecordLens)
        ));
        // sum (2) < plaintext.len() (4): would silently under-seal without the guard.
        let mut out2 = Vec::new();
        assert!(matches!(
            enc.seal_records_into(b"abcd", &[1, 1], &mut rng, &mut out2),
            Err(DataRecordError::InvalidRecordLens)
        ));
        // The matching partition still seals fine.
        let mut out3 = Vec::new();
        assert!(enc
            .seal_records_into(b"abcd", &[1, 3], &mut rng, &mut out3)
            .is_ok());
    }

    #[test]
    fn seal_chunks_splits_large_payload_into_tls_sized_records() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 128).unwrap();
        let mut rng = StdRng::seed_from_u64(13);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let payload = (0..64 * 1024)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();

        let records = enc.seal_chunks(&payload, &mut rng).unwrap();

        assert!(records.len() > 1);
        let mut opened = Vec::with_capacity(payload.len());
        for record in records {
            let header = record::parse_header(&record).unwrap();
            assert_eq!(header.content_type, TLS_CONTENT_APPLICATION_DATA);
            assert!(header.payload_len <= OUTER_TLS_RECORD_LIMIT);
            opened.extend_from_slice(&dec.open(&record).unwrap());
        }
        assert_eq!(opened, payload);
    }

    #[test]
    fn seal_into_appends_record_without_clearing_existing_buffer() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(15);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut out = b"prefix".to_vec();

        let range = enc.seal_into(b"hello", &mut rng, &mut out).unwrap();

        assert_eq!(&out[..6], b"prefix");
        assert_eq!(range.start, 6);
        assert_eq!(dec.open(&out[range]).unwrap(), b"hello");
    }

    #[test]
    fn seal_chunks_into_batches_records_in_one_buffer() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(16);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let payload = (0..64 * 1024)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();
        let mut out = Vec::new();

        let records = enc.seal_chunks_into(&payload, &mut rng, &mut out).unwrap();

        assert!(records.len() > 1);
        let mut opened = Vec::with_capacity(payload.len());
        for record in records {
            assert!(record.range.end <= out.len());
            opened.extend_from_slice(&dec.open(&out[record.range]).unwrap());
        }
        assert_eq!(opened, payload);
    }

    #[test]
    fn open_owned_round_trips_without_changing_wire_format() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(4, 4).unwrap();
        let mut rng = StdRng::seed_from_u64(18);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);

        let record = enc.seal(b"hello", &mut rng).unwrap();
        let plaintext = dec.open_owned(record).unwrap();

        assert_eq!(plaintext, b"hello");
    }

    #[test]
    fn open_in_place_reuses_record_buffer_for_plaintext() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(4, 4).unwrap();
        let mut rng = StdRng::seed_from_u64(19);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);

        let mut record = enc.seal(b"hello", &mut rng).unwrap();
        let capacity = record.capacity();
        dec.open_in_place(&mut record).unwrap();

        assert_eq!(record, b"hello");
        assert_eq!(record.capacity(), capacity);
    }

    #[test]
    fn open_in_place_payload_range_avoids_plaintext_front_copy() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(4, 4).unwrap();
        let mut rng = StdRng::seed_from_u64(21);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);

        let mut record = enc.seal(b"hello", &mut rng).unwrap();
        let plaintext = dec.open_in_place_payload_range(&mut record).unwrap();

        assert_eq!(
            plaintext,
            record::TLS_HEADER_LEN..record::TLS_HEADER_LEN + 5
        );
        assert_eq!(&record[plaintext], b"hello");
    }

    #[test]
    fn seal_chunks_into_reusing_reuses_record_metadata() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(17);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut out = Vec::new();
        let mut records = vec![SealedRecord {
            range: 0..0,
            plaintext_len: usize::MAX,
        }];

        enc.seal_chunks_into_reusing(b"hello", &mut rng, &mut out, &mut records)
            .unwrap();

        assert_eq!(records.len(), 1);
        assert_eq!(records[0].plaintext_len, 5);
        assert_eq!(dec.open(&out[records[0].range.clone()]).unwrap(), b"hello");
    }

    #[test]
    fn seal_chunks_into_untracked_batches_without_metadata() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(22);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let payload = (0..64 * 1024)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();
        let mut out = Vec::new();

        enc.seal_chunks_into_untracked(&payload, &mut rng, &mut out)
            .unwrap();

        let mut offset = 0;
        let mut opened = Vec::with_capacity(payload.len());
        while offset < out.len() {
            let header = record::parse_header(&out[offset..]).unwrap();
            let end = offset + header.total_len;
            opened.extend_from_slice(&dec.open(&out[offset..end]).unwrap());
            offset = end;
        }
        assert_eq!(opened, payload);
    }

    #[test]
    fn record_builder_matches_seal_into_byte_for_byte() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(3, 900).unwrap();
        let payload = b"builder parity payload";

        let mut seal_rng = StdRng::seed_from_u64(77);
        let mut enc_seal =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut sealed = Vec::new();
        enc_seal
            .seal_into(payload, &mut seal_rng, &mut sealed)
            .unwrap();

        let mut builder_rng = StdRng::seed_from_u64(77);
        let mut enc_builder =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut built = Vec::new();
        let builder = enc_builder.begin_record(&mut built);
        built.extend_from_slice(payload);
        let range = enc_builder
            .finish_record(builder, &mut builder_rng, &mut built)
            .unwrap();

        assert_eq!(range, 0..built.len());
        assert_eq!(sealed, built);

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        assert_eq!(dec.open(&built).unwrap(), payload);
    }

    #[test]
    fn record_builder_rejects_oversized_plaintext_and_resets_buffer() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(5);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);

        let mut out = vec![0xAA_u8; 7];
        let builder = enc.begin_record(&mut out);
        out.resize(7 + OUTER_TLS_RECORD_LIMIT + 1, 0x42);
        let err = enc.finish_record(builder, &mut rng, &mut out).unwrap_err();
        assert!(matches!(
            err,
            DataRecordError::TlsRecord(record::TlsRecordError::PayloadTooLarge(_))
        ));
        assert_eq!(out.len(), 7);
        assert!(out.iter().all(|&b| b == 0xAA));

        let builder = enc.begin_record(&mut out);
        out.extend_from_slice(b"recovers");
        let range = enc.finish_record(builder, &mut rng, &mut out).unwrap();
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        assert_eq!(dec.open(&out[range]).unwrap(), b"recovers");
    }

    #[test]
    fn seal_chunks_into_untracked_single_record_keeps_wire_format() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(23);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut out = Vec::new();

        enc.seal_chunks_into_untracked(b"hello", &mut rng, &mut out)
            .unwrap();

        let header = record::parse_header(&out).unwrap();
        assert_eq!(header.total_len, out.len());
        assert_eq!(dec.open(&out).unwrap(), b"hello");
    }

    #[test]
    fn full_data_record_wire_length_matches_safari_16401() {
        // A1: a full data record's on-wire TLS `length` field must equal 16401 —
        // identical to real Safari 27 (16384 plaintext + 1 inner-type + 16 tag)
        // and to ParallaX's own camouflage path — so no camouflage→data record-size
        // switch is observable. With the default (0,0) padding profile a full
        // record carries `max_plaintext_len()` = 16383 plaintext, then +2 self-pad
        // trailer +16 tag = 16401 on the wire.
        let key = [5_u8; KEY_LEN];
        let nonce = [6_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        assert_eq!(enc.max_plaintext_len(), 16383);

        // Two full records' worth of payload, so the first record is full-size.
        let payload = vec![0xab_u8; enc.max_plaintext_len() * 2];
        let mut rng = StdRng::seed_from_u64(99);
        let records = enc.seal_chunks(&payload, &mut rng).unwrap();

        let header = record::parse_header(&records[0]).unwrap();
        assert_eq!(
            header.payload_len, 16401,
            "full data record wire length must be 16401 (Safari-matched)"
        );

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut opened = Vec::new();
        for record in &records {
            opened.extend_from_slice(&dec.open(record).unwrap());
        }
        assert_eq!(opened, payload);
    }

    #[test]
    fn seal_chunks_round_trips_5mb_in_both_directions() {
        let payload = (0..5 * 1024 * 1024)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();

        for (aad, key, nonce) in [
            (CLIENT_TO_SERVER_AAD, [1_u8; KEY_LEN], [2_u8; NONCE_LEN]),
            (SERVER_TO_CLIENT_AAD, [3_u8; KEY_LEN], [4_u8; NONCE_LEN]),
        ] {
            let padding = PaddingProfile::new(0, 128).unwrap();
            let mut rng = StdRng::seed_from_u64(14);
            let mut enc = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, aad);
            let mut dec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, aad);

            let records = enc.seal_chunks(&payload, &mut rng).unwrap();

            assert!(records.len() > 300);
            let mut opened = Vec::with_capacity(payload.len());
            for record in records {
                let header = record::parse_header(&record).unwrap();
                assert_eq!(header.content_type, TLS_CONTENT_APPLICATION_DATA);
                assert!(header.payload_len <= OUTER_TLS_RECORD_LIMIT);
                assert_eq!(record.len(), record::TLS_HEADER_LEN + header.payload_len);
                opened.extend_from_slice(&dec.open(&record).unwrap());
            }
            assert_eq!(opened, payload);
        }
    }

    #[test]
    fn failed_open_does_not_advance_nonce() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(12);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let bad = record::wrap_application_data(b"not-valid-ciphertext").unwrap();

        assert!(matches!(dec.open(&bad), Err(DataRecordError::Aead(_))));
        let good = enc.seal(b"hello", &mut rng).unwrap();
        assert_eq!(dec.open(&good).unwrap(), b"hello");
    }

    #[test]
    fn failed_open_in_place_does_not_advance_nonce() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(21);
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut bad = record::wrap_application_data(b"not-valid-ciphertext").unwrap();

        assert!(matches!(
            dec.open_in_place(&mut bad),
            Err(DataRecordError::Aead(_))
        ));
        let mut good = enc.seal(b"hello", &mut rng).unwrap();
        dec.open_in_place(&mut good).unwrap();
        assert_eq!(good, b"hello");
    }

    fn test_pool() -> CryptoPool {
        CryptoPool::new(4)
    }

    #[test]
    fn parallel_seal_matches_serial_byte_for_byte_without_padding() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let payload = (0..200 * 1024)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();

        let mut serial =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut serial_rng = StdRng::seed_from_u64(101);
        let mut serial_out = Vec::new();
        serial
            .seal_chunks_into_untracked(&payload, &mut serial_rng, &mut serial_out)
            .unwrap();

        let mut parallel =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut parallel_rng = StdRng::seed_from_u64(202);
        let mut parallel_out = Vec::new();
        parallel
            .seal_chunks_into_parallel(&test_pool(), &payload, &mut parallel_rng, &mut parallel_out)
            .unwrap();

        // With zero padding no rng is consumed, so output is fully deterministic
        // and the parallel path must match the serial wire bytes exactly.
        assert_eq!(parallel_out, serial_out);
    }

    #[test]
    fn parallel_seal_round_trips_through_serial_open_with_padding() {
        let key = [3_u8; KEY_LEN];
        let nonce = [4_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 256).unwrap();
        let payload = (0..300 * 1024)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();

        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        let mut rng = StdRng::seed_from_u64(7);
        let mut sealed = Vec::new();
        enc.seal_chunks_into_parallel(&test_pool(), &payload, &mut rng, &mut sealed)
            .unwrap();

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        let mut offset = 0;
        let mut opened = Vec::with_capacity(payload.len());
        while offset < sealed.len() {
            let header = record::parse_header(&sealed[offset..]).unwrap();
            let end = offset + header.total_len;
            opened.extend_from_slice(&dec.open(&sealed[offset..end]).unwrap());
            offset = end;
        }
        assert_eq!(opened, payload);
    }

    /// Property test (seeded, no extra deps): random payloads spanning one to
    /// several records, with random padding profiles and both AADs, must
    /// round-trip byte-for-byte through the real chunked seal -> concat open
    /// path. Locks the core AEAD record contract the relay/seal optimizations
    /// build on (padding RNG draw, chunk boundaries, in-place open).
    #[test]
    fn random_payloads_round_trip_through_seal_and_open() {
        use rand::{rngs::StdRng, Rng, SeedableRng};

        for seed in 0..120u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let key = [seed as u8; KEY_LEN];
            let nonce = [seed.wrapping_mul(7) as u8; NONCE_LEN];
            let max_pad = rng.gen_range(0..=512u16);
            let min_pad = rng.gen_range(0..=max_pad);
            let padding = PaddingProfile::new(min_pad, max_pad).unwrap();
            let len = rng.gen_range(1..=80 * 1024usize);
            let payload: Vec<u8> = (0..len).map(|_| rng.gen()).collect();
            let aad = if seed % 2 == 0 {
                CLIENT_TO_SERVER_AAD
            } else {
                SERVER_TO_CLIENT_AAD
            };

            let mut enc = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, aad);
            let mut seal_rng = StdRng::seed_from_u64(seed ^ 0x5050);
            let mut sealed = Vec::new();
            enc.seal_chunks_into_untracked(&payload, &mut seal_rng, &mut sealed)
                .unwrap();

            let mut dec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, aad);
            let mut opened = Vec::new();
            dec.open_concat_records(&mut sealed, &mut opened).unwrap();
            assert_eq!(
                opened, payload,
                "seed {seed}: round-trip must reconstruct payload"
            );
        }
    }

    #[test]
    fn parallel_open_matches_serial_open_across_many_records() {
        let key = [5_u8; KEY_LEN];
        let nonce = [6_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 200).unwrap();
        let payload = (0..400 * 1024)
            .map(|idx| (idx % 251) as u8)
            .collect::<Vec<_>>();

        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut rng = StdRng::seed_from_u64(31);
        let mut sealed = Vec::new();
        enc.seal_chunks_into_untracked(&payload, &mut rng, &mut sealed)
            .unwrap();

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut opened = Vec::new();
        dec.open_concat_records_parallel(&test_pool(), &sealed, &mut opened)
            .unwrap();
        assert_eq!(opened, payload);
    }

    #[test]
    fn parallel_seal_then_parallel_open_round_trips_both_directions() {
        let pool = test_pool();
        for (aad, key, nonce) in [
            (CLIENT_TO_SERVER_AAD, [1_u8; KEY_LEN], [2_u8; NONCE_LEN]),
            (SERVER_TO_CLIENT_AAD, [9_u8; KEY_LEN], [8_u8; NONCE_LEN]),
        ] {
            let padding = PaddingProfile::new(0, 128).unwrap();
            let payload = (0..(1024 * 1024 + 7))
                .map(|idx| (idx % 251) as u8)
                .collect::<Vec<_>>();
            let mut enc = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, aad);
            let mut dec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, aad);
            let mut rng = StdRng::seed_from_u64(55);

            let mut sealed = Vec::new();
            enc.seal_chunks_into_parallel(&pool, &payload, &mut rng, &mut sealed)
                .unwrap();
            let mut opened = Vec::new();
            dec.open_concat_records_parallel(&pool, &sealed, &mut opened)
                .unwrap();
            assert_eq!(opened, payload);
        }
    }

    #[test]
    fn parallel_seal_advances_sequence_like_serial() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let payload = vec![0x33_u8; 70 * 1024];

        // After sealing the same payload, a follow-up single record must use the
        // same nonce in both paths, so the serial decoder accepts both streams.
        let mut serial =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut serial_rng = StdRng::seed_from_u64(1);
        let mut serial_out = Vec::new();
        serial
            .seal_chunks_into_untracked(&payload, &mut serial_rng, &mut serial_out)
            .unwrap();
        let serial_tail = serial.seal(b"tail", &mut serial_rng).unwrap();

        let mut parallel =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut parallel_rng = StdRng::seed_from_u64(2);
        let mut parallel_out = Vec::new();
        parallel
            .seal_chunks_into_parallel(&test_pool(), &payload, &mut parallel_rng, &mut parallel_out)
            .unwrap();
        let parallel_tail = parallel.seal(b"tail", &mut parallel_rng).unwrap();

        assert_eq!(serial_tail, parallel_tail);
    }

    #[test]
    fn parallel_open_rejects_tampered_record() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let payload = vec![0x44_u8; 80 * 1024];

        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut rng = StdRng::seed_from_u64(9);
        let mut sealed = Vec::new();
        enc.seal_chunks_into_untracked(&payload, &mut rng, &mut sealed)
            .unwrap();
        let flip = sealed.len() / 2;
        sealed[flip] ^= 0x01;

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut opened = Vec::new();
        assert!(matches!(
            dec.open_concat_records_parallel(&test_pool(), &sealed, &mut opened),
            Err(DataRecordError::Aead(_))
        ));
    }

    /// Frame-aligned style record partition: mixed sizes, including one
    /// maximum-length record, mirroring what the mux writers produce.
    fn variable_record_lens(max_len: usize) -> Vec<usize> {
        vec![5, max_len, 1, 700, max_len / 2, 13, 4096]
    }

    fn patterned_payload(len: usize) -> Vec<u8> {
        (0..len).map(|idx| (idx % 251) as u8).collect()
    }

    #[test]
    fn seal_records_into_matches_per_record_seal_into() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut reference =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let lens = variable_record_lens(reference.max_plaintext_len());
        let payload = patterned_payload(lens.iter().sum());

        let mut reference_rng = StdRng::seed_from_u64(41);
        let mut reference_out = Vec::new();
        let mut offset = 0;
        for &len in &lens {
            reference
                .seal_into(
                    &payload[offset..offset + len],
                    &mut reference_rng,
                    &mut reference_out,
                )
                .unwrap();
            offset += len;
        }

        let mut batched =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut batched_rng = StdRng::seed_from_u64(42);
        let mut batched_out = Vec::new();
        batched
            .seal_records_into(&payload, &lens, &mut batched_rng, &mut batched_out)
            .unwrap();

        // Zero padding consumes no rng, so the wire bytes are deterministic.
        assert_eq!(batched_out, reference_out);
    }

    #[test]
    fn seal_records_into_inplace_matches_seal_records_into_byte_for_byte() {
        let key = [5_u8; KEY_LEN];
        let nonce = [6_u8; NONCE_LEN];
        let padding = PaddingProfile::new(3, 900).unwrap();
        let lens = variable_record_lens(
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD)
                .max_plaintext_len(),
        );
        let payload = patterned_payload(lens.iter().sum());

        // Reference: the staging-buffer path (seal_records_into copies each slice).
        let mut reference =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut reference_rng = StdRng::seed_from_u64(61);
        let mut reference_out = Vec::new();
        reference
            .seal_records_into(&payload, &lens, &mut reference_rng, &mut reference_out)
            .unwrap();

        // In-place: each record's plaintext is written straight into `out`. SAME
        // seed as the reference so the per-record padding draws line up.
        let mut inplace =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut inplace_rng = StdRng::seed_from_u64(61);
        let mut inplace_out = Vec::new();
        let mut off = 0usize;
        inplace
            .seal_records_into_inplace(&lens, &mut inplace_rng, &mut inplace_out, |i, out| {
                let len = lens[i];
                out.extend_from_slice(&payload[off..off + len]);
                off += len;
            })
            .unwrap();

        // NON-zero padding (3..=900) is drawn per record from the SAME seeded RNG
        // on both paths, so byte-for-byte equality here also proves the padding
        // draw ORDER and COUNT match — the exact divergence a zero-padding test
        // (which draws no rng) could not catch. inplace therefore round-trips too,
        // since the reference output is proven to round-trip elsewhere.
        assert_eq!(inplace_out, reference_out);
    }

    #[test]
    fn record_lens_parallel_seal_matches_serial_and_advances_sequence() {
        let key = [3_u8; KEY_LEN];
        let nonce = [4_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut serial =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        let lens = variable_record_lens(serial.max_plaintext_len());
        let payload = patterned_payload(lens.iter().sum());

        let mut serial_rng = StdRng::seed_from_u64(51);
        let mut serial_out = Vec::new();
        serial
            .seal_records_into(&payload, &lens, &mut serial_rng, &mut serial_out)
            .unwrap();
        let serial_tail = serial.seal(b"tail", &mut serial_rng).unwrap();

        let mut parallel =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        let mut parallel_rng = StdRng::seed_from_u64(52);
        let mut parallel_out = Vec::new();
        parallel
            .seal_records_into_parallel(
                &test_pool(),
                &payload,
                &lens,
                &mut parallel_rng,
                &mut parallel_out,
            )
            .unwrap();
        let parallel_tail = parallel.seal(b"tail", &mut parallel_rng).unwrap();

        assert_eq!(parallel_out, serial_out);
        // Identical follow-up record proves both paths advanced the sequence
        // counter by the same number of records.
        assert_eq!(parallel_tail, serial_tail);
    }

    /// The original parallel algorithm: copy plaintext per group, then let each
    /// worker frame it. Keep the same partition, seeds and reserved nonce range.
    fn legacy_parallel_seal(
        codec: &mut DataRecordCodec,
        width: usize,
        plaintext: &[u8],
        record_lens: &[usize],
        rng: &mut StdRng,
        out: &mut Vec<u8>,
    ) -> Result<(), DataRecordError> {
        validate_record_lens(record_lens, plaintext.len())?;
        codec.ensure_seal_budget(record_lens.len())?;
        if record_lens.is_empty() {
            return Ok(());
        }
        let base = codec.aead.reserve_sequence(record_lens.len() as u64)?;
        let groups = width.max(1).min(record_lens.len());
        let seeds: Vec<u64> = (0..groups).map(|_| rng.gen()).collect();
        let mut segments = Vec::new();
        let mut next_record = 0;
        let mut offset = 0;
        for (group, seed) in seeds.into_iter().enumerate() {
            let count = (record_lens.len() - next_record).div_ceil(groups - group);
            let lens = &record_lens[next_record..next_record + count];
            let span: usize = lens.iter().sum();
            segments.push(seal_records_segment(
                &codec.aead.cipher(),
                &codec.aead.nonce_base(),
                codec.aad,
                &codec.padding,
                base + next_record as u64,
                Zeroizing::new(plaintext[offset..offset + span].to_vec()),
                lens,
                None,
                seed,
                false,
            ));
            next_record += count;
            offset += span;
        }
        let mut sealed = Vec::new();
        for segment in segments {
            match segment {
                Ok(segment) => sealed.push(segment),
                Err(err) => {
                    codec.aead.poison();
                    return Err(err);
                }
            }
        }
        for segment in sealed {
            out.extend_from_slice(&segment);
        }
        Ok(())
    }

    #[test]
    fn parallel_seal_matches_legacy_framing_rng_and_failure_semantics() {
        for width in [1, 2, 4, 8] {
            let pool = CryptoPool::new(width);
            for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
                for padding in [
                    PaddingProfile::new(0, 0).unwrap(),
                    PaddingProfile::new(0, 128).unwrap(),
                ] {
                    let max_len = max_plaintext_len(padding.max_len());
                    for lens in [
                        vec![],
                        vec![0],
                        vec![0, 1, max_len, 0, 700, max_len / 2, 13, 0],
                        vec![OUTER_TLS_RECORD_LIMIT, 1, 1],
                        vec![1, 1, 0, OUTER_TLS_RECORD_LIMIT],
                    ] {
                        let payload = patterned_payload(lens.iter().sum());
                        let new_codec = || {
                            DataRecordCodec::new(
                                AeadCodec::new_with_suite(suite, [3; KEY_LEN], [4; NONCE_LEN]),
                                padding,
                                SERVER_TO_CLIENT_AAD,
                            )
                        };
                        let mut actual = new_codec();
                        let mut reference = new_codec();
                        let mut actual_rng = StdRng::seed_from_u64(51);
                        let mut reference_rng = actual_rng.clone();
                        let mut actual_out = b"prefix".to_vec();
                        let mut reference_out = actual_out.clone();
                        let actual_result = actual.seal_records_into_parallel(
                            &pool,
                            &payload,
                            &lens,
                            &mut actual_rng,
                            &mut actual_out,
                        );
                        let reference_result = legacy_parallel_seal(
                            &mut reference,
                            width,
                            &payload,
                            &lens,
                            &mut reference_rng,
                            &mut reference_out,
                        );
                        assert_eq!(
                            format!("{actual_result:?}"),
                            format!("{reference_result:?}")
                        );
                        assert_eq!(actual_out, reference_out);
                        assert_eq!(actual_rng.gen::<u64>(), reference_rng.gen::<u64>());
                        assert_eq!(actual.aead.sequence(), reference.aead.sequence());
                        if actual_result.is_ok() {
                            assert_eq!(
                                actual.seal(b"tail", &mut actual_rng).unwrap(),
                                reference.seal(b"tail", &mut reference_rng).unwrap()
                            );
                        } else {
                            assert_eq!(actual_out, b"prefix");
                            assert!(actual.seal(b"tail", &mut actual_rng).is_err());
                            assert!(reference.seal(b"tail", &mut reference_rng).is_err());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn open_concat_records_serial_matches_parallel_round_trip() {
        let key = [5_u8; KEY_LEN];
        let nonce = [6_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 128).unwrap();
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let lens = variable_record_lens(enc.max_plaintext_len());
        let payload = patterned_payload(lens.iter().sum());
        let mut rng = StdRng::seed_from_u64(61);
        let mut sealed = Vec::new();
        enc.seal_records_into(&payload, &lens, &mut rng, &mut sealed)
            .unwrap();
        let tail = enc.seal(b"tail", &mut rng).unwrap();

        let mut serial_dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut serial_sealed = sealed.clone();
        let mut serial_opened = Vec::new();
        serial_dec
            .open_concat_records(&mut serial_sealed, &mut serial_opened)
            .unwrap();
        assert_eq!(serial_opened, payload);
        // The serial concat open advanced the sequence once per record.
        assert_eq!(serial_dec.open(&tail).unwrap(), b"tail");

        let mut parallel_dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut parallel_opened = Vec::new();
        parallel_dec
            .open_concat_records_parallel(&test_pool(), &sealed, &mut parallel_opened)
            .unwrap();
        assert_eq!(parallel_opened, payload);
        assert_eq!(parallel_dec.open(&tail).unwrap(), b"tail");
    }

    #[test]
    fn open_record_group_reuses_input_allocation_with_empty_and_overlapping_records() {
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            for padding in [
                PaddingProfile::new(0, 0).unwrap(),
                PaddingProfile::new(3, 128).unwrap(),
            ] {
                let key = [5; KEY_LEN];
                let nonce = [6; NONCE_LEN];
                let mut enc = DataRecordCodec::new(
                    AeadCodec::new_with_suite(suite, key, nonce),
                    padding,
                    CLIENT_TO_SERVER_AAD,
                );
                let mut lens = variable_record_lens(enc.max_plaintext_len());
                lens.insert(0, 0);
                lens.insert(3, 0);
                lens.push(0);
                let payload = patterned_payload(lens.iter().sum());
                let mut rng = StdRng::seed_from_u64(61);
                let mut sealed = Vec::new();
                enc.seal_records_into(&payload, &lens, &mut rng, &mut sealed)
                    .unwrap();
                let mut bounds = Vec::new();
                let mut offset = 0;
                while offset < sealed.len() {
                    let header = record::parse_header(&sealed[offset..]).unwrap();
                    bounds.push((offset, header.total_len));
                    offset += header.total_len;
                }
                let input_ptr = sealed.as_ptr();
                let input_capacity = sealed.capacity();
                let opened = open_record_group(
                    &enc.aead.cipher(),
                    &nonce,
                    CLIENT_TO_SERVER_AAD,
                    0,
                    sealed,
                    &bounds,
                )
                .unwrap();
                assert_eq!(opened.as_slice(), payload);
                assert_eq!(opened.as_ptr(), input_ptr);
                assert_eq!(opened.capacity(), input_capacity);
            }
        }
    }

    /// Release-only timing evidence for the production parallel-seal path.
    /// Run with `cargo test --release --locked --lib parallel_seal_benchmark
    /// -- --ignored --nocapture --test-threads=1`.
    #[test]
    #[ignore = "parallel-seal timing benchmark; run in release with --ignored --nocapture"]
    fn parallel_seal_benchmark() {
        use std::{hint::black_box, time::Instant};

        const BATCH_BYTES: usize = 256 * 1024;
        const BATCHES: usize = if cfg!(debug_assertions) { 16 } else { 256 };
        const SAMPLES: usize = 7;
        let pool = CryptoPool::new(4);
        let payload = patterned_payload(BATCH_BYTES);

        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            for padding in [
                PaddingProfile::new(0, 0).unwrap(),
                PaddingProfile::new(0, 1500).unwrap(),
            ] {
                let mut enc = DataRecordCodec::new(
                    AeadCodec::new_with_suite(suite, [5; KEY_LEN], [6; NONCE_LEN]),
                    padding,
                    CLIENT_TO_SERVER_AAD,
                );
                let mut rng = StdRng::seed_from_u64(61);
                let mut sealed = Vec::with_capacity(BATCH_BYTES * 2);
                let mut samples = Vec::with_capacity(SAMPLES);
                // Keep codec/RNG state continuous; discard the first warmup pass.
                for sample in 0..=SAMPLES {
                    let start = Instant::now();
                    for _ in 0..BATCHES {
                        sealed.clear();
                        enc.seal_chunks_into_parallel(&pool, &payload, &mut rng, &mut sealed)
                            .unwrap();
                        black_box(&sealed);
                    }
                    let elapsed = start.elapsed();
                    if sample != 0 {
                        samples.push(elapsed.as_secs_f64() * 1e9 / BATCHES as f64);
                    }
                }
                samples.sort_by(f64::total_cmp);
                eprintln!(
                    "parallel-seal {suite:?}, max_padding={}: 256 KiB, 4 workers, ns/batch samples={samples:?}, median={:.0}, MiB/s={:.1}",
                    padding.max_len(),
                    samples[SAMPLES / 2],
                    BATCH_BYTES as f64 / (1024.0 * 1024.0)
                        / (samples[SAMPLES / 2] / 1e9),
                );
            }
        }
    }

    /// Release-only timing evidence for the production parallel-open path.
    /// Run with `cargo test --release --locked --lib parallel_open_benchmark
    /// -- --ignored --nocapture --test-threads=1`.
    #[test]
    #[ignore = "parallel-open timing benchmark; run in release with --ignored --nocapture"]
    fn parallel_open_benchmark() {
        use std::{hint::black_box, time::Instant};

        const BATCH_BYTES: usize = 256 * 1024;
        // The ignored CI lane is a smoke check; release measurements stay fixed.
        const BATCHES: usize = if cfg!(debug_assertions) { 16 } else { 256 };
        const SAMPLES: usize = 7;
        let pool = CryptoPool::new(4);
        let payload = patterned_payload(BATCH_BYTES);
        let padding = PaddingProfile::new(0, 1500).unwrap();

        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let mut enc = DataRecordCodec::new(
                AeadCodec::new_with_suite(suite, [5; KEY_LEN], [6; NONCE_LEN]),
                padding,
                CLIENT_TO_SERVER_AAD,
            );
            let mut rng = StdRng::seed_from_u64(61);
            let fixtures: Vec<Vec<u8>> = (0..BATCHES)
                .map(|_| {
                    let mut sealed = Vec::new();
                    enc.seal_chunks_into_untracked(&payload, &mut rng, &mut sealed)
                        .unwrap();
                    sealed
                })
                .collect();
            let mut opened = Vec::with_capacity(BATCH_BYTES);
            let mut samples = Vec::with_capacity(SAMPLES);
            // Discard the first pass to warm the worker pool and buffers.
            for sample in 0..=SAMPLES {
                let mut dec = DataRecordCodec::new(
                    AeadCodec::new_with_suite(suite, [5; KEY_LEN], [6; NONCE_LEN]),
                    padding,
                    CLIENT_TO_SERVER_AAD,
                );
                let start = Instant::now();
                for sealed in &fixtures {
                    opened.clear();
                    dec.open_concat_records_parallel(&pool, sealed, &mut opened)
                        .unwrap();
                    black_box(&opened);
                }
                let elapsed = start.elapsed();
                assert_eq!(opened, payload);
                if sample != 0 {
                    samples.push(elapsed.as_secs_f64() * 1e9 / BATCHES as f64);
                }
            }
            samples.sort_by(f64::total_cmp);
            eprintln!(
                "parallel-open {suite:?}: 256 KiB, 4 workers, ns/batch samples={samples:?}, median={:.0}, MiB/s={:.1}",
                samples[SAMPLES / 2],
                BATCH_BYTES as f64 / (1024.0 * 1024.0)
                    / (samples[SAMPLES / 2] / 1e9),
            );
        }
    }

    #[test]
    fn open_concat_records_rejects_tampered_record() {
        let key = [7_u8; KEY_LEN];
        let nonce = [8_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut rng = StdRng::seed_from_u64(71);
        let mut sealed = Vec::new();
        enc.seal_chunks_into_untracked(&vec![0x55_u8; 80 * 1024], &mut rng, &mut sealed)
            .unwrap();
        let flip = sealed.len() / 2;
        sealed[flip] ^= 0x01;

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut opened = Vec::new();
        assert!(matches!(
            dec.open_concat_records(&mut sealed, &mut opened),
            Err(DataRecordError::Aead(_))
        ));
    }

    #[test]
    fn batch_open_failure_poisons_codec() {
        let key = [9_u8; KEY_LEN];
        let nonce = [10_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut rng = StdRng::seed_from_u64(81);
        // Record sealed at sequence 0; keep a pristine copy.
        let good = enc.seal(b"first", &mut rng).unwrap();

        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut tampered = good.clone();
        let flip = tampered.len() - 1;
        tampered[flip] ^= 0x01;
        let mut opened = Vec::new();
        // Batch open of the tampered (first) record fails without advancing the
        // sequence counter, so the failure is only detectable as a poison.
        assert!(matches!(
            dec.open_concat_records(&mut tampered, &mut opened),
            Err(DataRecordError::Aead(_))
        ));
        // The pristine record still matches sequence 0, so without poisoning the
        // codec this open would succeed. Poisoning makes every later op fail-close.
        assert!(matches!(dec.open(&good), Err(DataRecordError::Aead(_))));
    }

    #[test]
    fn empty_seal_batches_reject_poisoned_codecs_without_side_effects() {
        let pool = test_pool();
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut violations = Vec::new();
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            for state in 0..3 {
                for mode in 0..5 {
                    let mut enc = DataRecordCodec::new(
                        AeadCodec::new_with_suite(suite, [11; KEY_LEN], [12; NONCE_LEN]),
                        padding,
                        CLIENT_TO_SERVER_AAD,
                    );
                    if state != 0 {
                        enc.aead.poison();
                    }
                    if state == 2 {
                        enc.rekey([13; KEY_LEN], [14; NONCE_LEN]);
                    }
                    let mut rng = StdRng::seed_from_u64(90);
                    let mut untouched_rng = rng.clone();
                    let mut out = b"prefix".to_vec();
                    let result = match mode {
                        0 => enc.seal_records_into(&[], &[], &mut rng, &mut out),
                        1 => enc.seal_records_into_exact_padded(&[], &[], &[], &mut rng, &mut out),
                        2 => enc.seal_records_into_inplace(&[], &mut rng, &mut out, |_, _| {
                            panic!("empty batch must not call fill")
                        }),
                        3 => enc.seal_records_into_parallel(&pool, &[], &[], &mut rng, &mut out),
                        _ => enc.seal_pq_flight(&[], &mut rng, &mut out),
                    };
                    let rejected_poison =
                        matches!(result, Err(DataRecordError::Aead(SessionError::Aead)));
                    let unchanged_rng = rand::RngCore::next_u64(&mut rng)
                        == rand::RngCore::next_u64(&mut untouched_rng);
                    // A healthy empty PQ flight still samples its existing
                    // aggregate pad. Rejected work must never sample it.
                    if (state == 0 && result.is_err())
                        || (state != 0 && !rejected_poison)
                        || out != b"prefix"
                        || enc.aead.sequence() != 0
                        || ((state != 0 || mode != 4) && !unchanged_rng)
                    {
                        violations.push((suite, state, mode));
                    }
                }
            }
        }
        assert!(
            violations.is_empty(),
            "failed empty-batch cases: {violations:?}"
        );
    }

    #[test]
    fn parallel_seal_rejects_sequence_overflow() {
        let key = [11_u8; KEY_LEN];
        let nonce = [12_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        // Drive the per-direction sequence counter to the edge so a 2-record
        // batch would wrap past u64::MAX.
        enc.aead.advance_sequence(u64::MAX - 1);
        let payload = vec![0_u8; 8];
        let lens = vec![4_usize, 4_usize];
        let mut rng = StdRng::seed_from_u64(91);
        let mut out = Vec::new();
        assert!(matches!(
            enc.seal_records_into_parallel(&test_pool(), &payload, &lens, &mut rng, &mut out),
            Err(DataRecordError::Aead(SessionError::NonceExhausted))
        ));
    }

    #[test]
    fn aes_budget_is_shared_by_serial_and_parallel_seals_and_fresh_rekey() {
        let padding = PaddingProfile::new(0, 0).unwrap();
        let pool = test_pool();
        let mut rng = StdRng::seed_from_u64(92);
        for suite in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let mut enc = DataRecordCodec::new(
                AeadCodec::new_with_suite(suite, [1; KEY_LEN], [2; NONCE_LEN]),
                padding,
                CLIENT_TO_SERVER_AAD,
            );
            let mut dec = DataRecordCodec::new(
                AeadCodec::new_with_suite(suite, [1; KEY_LEN], [2; NONCE_LEN]),
                padding,
                CLIENT_TO_SERVER_AAD,
            );
            enc.aead.advance_sequence(AES_GCM_RECORD_LIMIT - 3);
            dec.aead.advance_sequence(AES_GCM_RECORD_LIMIT - 3);
            let first = enc.seal(b"first", &mut rng).unwrap();
            assert_eq!(dec.open(&first).unwrap(), b"first");
            let mut batch = Vec::new();
            enc.seal_records_into_parallel(&pool, b"ab", &[1, 1], &mut rng, &mut batch)
                .unwrap();
            let mut opened = Vec::new();
            dec.open_concat_records_parallel(&pool, &batch, &mut opened)
                .unwrap();
            assert_eq!(opened, b"ab");
            assert_eq!(enc.aead.sequence(), AES_GCM_RECORD_LIMIT);
            let mut out = b"prefix".to_vec();
            let result = enc.seal_into(b"next", &mut rng, &mut out);
            if suite == CipherSuite::Aes256Gcm {
                assert!(matches!(result, Err(DataRecordError::KeyUsageLimit)));
                assert_eq!(out, b"prefix");
                assert_eq!(enc.aead.sequence(), AES_GCM_RECORD_LIMIT);
            } else {
                let range = result.unwrap();
                assert_eq!(dec.open(&out[range]).unwrap(), b"next");
            }
            enc.rekey([3; KEY_LEN], [4; NONCE_LEN]);
            dec.rekey([3; KEY_LEN], [4; NONCE_LEN]);
            assert_eq!(enc.aead.sequence(), 0);
            let fresh = enc.seal(b"fresh key", &mut rng).unwrap();
            assert_eq!(dec.open(&fresh).unwrap(), b"fresh key");
        }
    }

    #[test]
    fn aes_batches_reject_crossing_budget_before_output_or_callbacks() {
        let padding = PaddingProfile::new(0, 0).unwrap();
        let pool = test_pool();
        for mode in 0..7 {
            let mut enc = DataRecordCodec::new(
                AeadCodec::new_with_suite(CipherSuite::Aes256Gcm, [5; KEY_LEN], [6; NONCE_LEN]),
                padding,
                CLIENT_TO_SERVER_AAD,
            );
            enc.aead.advance_sequence(AES_GCM_RECORD_LIMIT - 1);
            let max_len = enc.max_plaintext_len();
            let payload = vec![7; max_len + 1];
            let mut rng = StdRng::seed_from_u64(93);
            let mut out = b"prefix".to_vec();
            let result = match mode {
                0 => enc
                    .seal_chunks_into(&payload, &mut rng, &mut out)
                    .map(|_| ()),
                1 => enc.seal_chunks_into_untracked(&payload, &mut rng, &mut out),
                2 => enc.seal_chunks(&payload, &mut rng).map(|_| ()),
                3 => enc.seal_records_into(&payload, &[max_len, 1], &mut rng, &mut out),
                4 => enc.seal_records_into_inplace(&[max_len, 1], &mut rng, &mut out, |_, _| {
                    panic!("over-budget batch must not call fill")
                }),
                5 => enc.seal_records_into_parallel(
                    &pool,
                    &payload,
                    &[max_len, 1],
                    &mut rng,
                    &mut out,
                ),
                _ => enc.seal_pq_flight(&[vec![1], vec![2]], &mut rng, &mut out),
            };
            assert!(
                matches!(result, Err(DataRecordError::KeyUsageLimit)),
                "mode {mode}"
            );
            assert_eq!(out, b"prefix", "mode {mode}");
            assert_eq!(enc.aead.sequence(), AES_GCM_RECORD_LIMIT - 1);
        }
    }

    #[test]
    fn aes_budget_bounds_aad_and_cleans_unfinished_records() {
        const MAX_AAD_LEN: usize =
            (AES_GCM_MAX_AUTH_BLOCKS - (OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN).div_ceil(16)) * 16;
        static MAX_AAD: [u8; MAX_AAD_LEN] = [0; MAX_AAD_LEN];
        static OVER_AAD: [u8; MAX_AAD_LEN + 1] = [0; MAX_AAD_LEN + 1];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut rng = StdRng::seed_from_u64(94);
        for aad in [&MAX_AAD[..], &OVER_AAD[..]] {
            let mut enc = DataRecordCodec::new(
                AeadCodec::new_with_suite(CipherSuite::Aes256Gcm, [7; KEY_LEN], [8; NONCE_LEN]),
                padding,
                aad,
            );
            let mut out = b"prefix".to_vec();
            let builder = enc.begin_record(&mut out);
            out.extend_from_slice(b"private plaintext");
            let result = enc.finish_record(builder, &mut rng, &mut out);
            if aad.len() == MAX_AAD_LEN {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(DataRecordError::KeyUsageLimit)));
                assert_eq!(out, b"prefix");
                assert_eq!(enc.aead.sequence(), 0);
            }
        }
    }

    #[test]
    fn parallel_seal_failure_reserves_nonces_and_poisons_even_after_rekey() {
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut enc = DataRecordCodec::new(
            AeadCodec::new([9; KEY_LEN], [10; NONCE_LEN]),
            padding,
            CLIENT_TO_SERVER_AAD,
        );
        let payload = vec![0; OUTER_TLS_RECORD_LIMIT + 1];
        let mut rng = StdRng::seed_from_u64(95);
        let mut out = b"prefix".to_vec();
        assert!(enc
            .seal_records_into_parallel(
                &test_pool(),
                &payload,
                &[1, OUTER_TLS_RECORD_LIMIT],
                &mut rng,
                &mut out,
            )
            .is_err());
        assert_eq!(out, b"prefix");
        assert_eq!(enc.aead.sequence(), 2);
        assert!(matches!(
            enc.seal(b"retry", &mut rng),
            Err(DataRecordError::Aead(SessionError::Aead))
        ));
        enc.rekey([11; KEY_LEN], [12; NONCE_LEN]);
        assert!(matches!(
            enc.seal(b"retry after rekey", &mut rng),
            Err(DataRecordError::Aead(SessionError::Aead))
        ));
    }

    #[test]
    fn parallel_seal_worker_panic_reserves_nonces_and_poisons_even_after_rekey() {
        use std::panic::{catch_unwind, AssertUnwindSafe};

        for width in [1, 2] {
            let pool = CryptoPool::new(width);
            let mut enc = DataRecordCodec::new(
                AeadCodec::new([13; KEY_LEN], [14; NONCE_LEN]),
                PaddingProfile::new(0, 0).unwrap(),
                CLIENT_TO_SERVER_AAD,
            );
            let mut rng = StdRng::seed_from_u64(96);
            let mut out = b"prefix".to_vec();
            // Width one panics inline; width two panics on the sibling worker.
            PARALLEL_SEAL_PANIC_GROUP.with(|group| group.set(Some(width - 1)));
            let panic = catch_unwind(AssertUnwindSafe(|| {
                enc.seal_records_into_parallel(&pool, b"ab", &[1, 1], &mut rng, &mut out)
            }))
            .expect_err("the original worker panic must propagate");
            assert_eq!(
                panic.downcast_ref::<&str>(),
                Some(&"parallel seal worker panic")
            );
            assert_eq!(out, b"prefix");
            assert_eq!(enc.aead.sequence(), 2);
            assert!(matches!(
                enc.seal(b"retry", &mut rng),
                Err(DataRecordError::Aead(SessionError::Aead))
            ));
            enc.rekey([15; KEY_LEN], [16; NONCE_LEN]);
            assert!(matches!(
                enc.seal(b"retry after rekey", &mut rng),
                Err(DataRecordError::Aead(SessionError::Aead))
            ));
        }
    }

    #[test]
    fn successful_parallel_seal_keeps_codec_usable() {
        for width in [1, 2] {
            let pool = CryptoPool::new(width);
            let padding = PaddingProfile::new(0, 0).unwrap();
            let mut enc = DataRecordCodec::new(
                AeadCodec::new([17; KEY_LEN], [18; NONCE_LEN]),
                padding,
                CLIENT_TO_SERVER_AAD,
            );
            let mut dec = DataRecordCodec::new(
                AeadCodec::new([17; KEY_LEN], [18; NONCE_LEN]),
                padding,
                CLIENT_TO_SERVER_AAD,
            );
            let mut rng = StdRng::seed_from_u64(97);
            let mut out = b"prefix".to_vec();
            enc.seal_records_into_parallel(&pool, b"ab", &[1, 1], &mut rng, &mut out)
                .unwrap();
            assert_eq!(&out[..6], b"prefix");
            let mut opened = Vec::new();
            dec.open_concat_records_parallel(&pool, &out[6..], &mut opened)
                .unwrap();
            assert_eq!(opened, b"ab");
            assert_eq!(enc.aead.sequence(), 2);
            let tail = enc.seal(b"tail", &mut rng).unwrap();
            assert_eq!(dec.open(&tail).unwrap(), b"tail");
        }
    }

    #[test]
    fn should_parallelize_aead_requires_both_thresholds() {
        assert!(should_parallelize_aead(
            PARALLEL_AEAD_MIN_RECORDS,
            PARALLEL_AEAD_MIN_BYTES
        ));
        assert!(!should_parallelize_aead(
            PARALLEL_AEAD_MIN_RECORDS - 1,
            PARALLEL_AEAD_MIN_BYTES
        ));
        assert!(!should_parallelize_aead(
            PARALLEL_AEAD_MIN_RECORDS,
            PARALLEL_AEAD_MIN_BYTES - 1
        ));
        // One full-size record alone must stay inline regardless of bytes.
        assert!(!should_parallelize_aead(1, 1024 * 1024));
    }

    #[test]
    fn codec_parallel_thresholds_are_cipher_and_direction_aware() {
        let padding = PaddingProfile::new(0, 0).unwrap();
        let chacha = DataRecordCodec::new(
            AeadCodec::new_with_suite(
                CipherSuite::ChaCha20Poly1305,
                [1_u8; KEY_LEN],
                [2_u8; NONCE_LEN],
            ),
            padding,
            CLIENT_TO_SERVER_AAD,
        );
        let aes = DataRecordCodec::new(
            AeadCodec::new_with_suite(CipherSuite::Aes256Gcm, [1_u8; KEY_LEN], [2_u8; NONCE_LEN]),
            padding,
            CLIENT_TO_SERVER_AAD,
        );

        assert!(chacha.should_parallelize_seal(PARALLEL_AEAD_MIN_RECORDS, PARALLEL_AEAD_MIN_BYTES));
        assert!(
            !chacha.should_parallelize_seal(PARALLEL_AEAD_MIN_RECORDS - 1, PARALLEL_AEAD_MIN_BYTES)
        );
        assert!(!aes.should_parallelize_seal(16, RELAY_READ_BUFFER_TARGET));
        assert!(!aes.should_parallelize_seal(
            PARALLEL_AES_GCM_SEAL_MIN_RECORDS - 1,
            PARALLEL_AES_GCM_SEAL_MIN_BYTES
        ));
        assert!(!aes.should_parallelize_seal(
            PARALLEL_AES_GCM_SEAL_MIN_RECORDS,
            PARALLEL_AES_GCM_SEAL_MIN_BYTES - 1
        ));
        assert!(aes.should_parallelize_seal(
            PARALLEL_AES_GCM_SEAL_MIN_RECORDS,
            PARALLEL_AES_GCM_SEAL_MIN_BYTES
        ));

        assert!(!chacha.should_parallelize_open(64, 1024 * 1024));
        assert!(!aes.should_parallelize_open(64, 1024 * 1024));
    }

    #[test]
    fn parallel_seal_handles_empty_and_tiny_payloads() {
        let key = [1_u8; KEY_LEN];
        let nonce = [2_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let pool = test_pool();

        for payload in [Vec::new(), b"x".to_vec(), b"short payload".to_vec()] {
            let mut enc =
                DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
            let mut rng = StdRng::seed_from_u64(3);
            let mut sealed = Vec::new();
            enc.seal_chunks_into_parallel(&pool, &payload, &mut rng, &mut sealed)
                .unwrap();

            let mut dec =
                DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
            let mut opened = Vec::new();
            dec.open_concat_records_parallel(&pool, &sealed, &mut opened)
                .unwrap();
            assert_eq!(opened, payload);
        }
    }

    #[test]
    fn max_plaintext_len_saturates_when_padding_exceeds_record_capacity() {
        assert_eq!(max_plaintext_len(u16::MAX), 0);
        assert_eq!(
            max_plaintext_len((OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN - PADDING_LEN_FIELD) as u16),
            0
        );
        assert_eq!(
            max_plaintext_len(
                (OUTER_TLS_RECORD_LIMIT - AEAD_TAG_LEN - PADDING_LEN_FIELD - 1) as u16
            ),
            1
        );
    }

    #[test]
    fn relay_read_buffer_is_large_enough_to_batch_records() {
        assert_eq!(relay_read_buffer_len(0), 0);
        assert_eq!(relay_read_buffer_len(1), RELAY_READ_BUFFER_TARGET);
        assert_eq!(
            relay_read_buffer_len(RELAY_READ_BUFFER_TARGET + 1),
            RELAY_READ_BUFFER_TARGET + 1
        );
        // Full saturated reads must divide evenly into full records (no trailing
        // clockwork runt record) under default, mux, and padded chunk sizes.
        let default_chunk = max_plaintext_len(0);
        assert_eq!(
            relay_read_buffer_len(default_chunk),
            RELAY_READ_BUFFER_TARGET
        );
        assert_eq!(relay_read_buffer_len(default_chunk) % default_chunk, 0);
        assert!(relay_read_buffer_len(default_chunk) <= 256 * 1024);
        for chunk in [16_370_usize, 16_127, 4_096, 1_024] {
            let len = relay_read_buffer_len(chunk);
            assert_eq!(len % chunk, 0, "chunk={chunk} len={len}");
            assert!(len <= RELAY_READ_BUFFER_TARGET);
            assert!(len >= chunk);
        }
    }

    #[test]
    fn relay_idle_close_reason_matches_only_the_agreed_code() {
        use crate::transport::udp::quic::endpoint::{ApplicationClose, ConnectionError, VarInt};

        let idle = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(RELAY_IDLE_CLOSE_CODE),
            reason: Vec::new(),
        });
        assert!(is_relay_idle_close_reason(Some(&idle)));

        // A generic code-0 application close, a transport close, and "no reason
        // yet" (live connection) must NOT be mistaken for the idle teardown.
        let generic = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(0),
            reason: Vec::new(),
        });
        assert!(!is_relay_idle_close_reason(Some(&generic)));
        assert!(!is_relay_idle_close_reason(Some(
            &ConnectionError::TimedOut
        )));
        assert!(!is_relay_idle_close_reason(None));
    }

    #[test]
    fn band_shaped_control_frames_round_trip_and_land_on_a_band() {
        // C4/C6: every fixed-length in-band control frame, when sealed via the
        // CONNECT (C3) band-shaping primitive (`control_frame_shaping_pad` +
        // `seal_into_exact_padded`), must (a) land its on-wire TLS payload length
        // on one of the CONNECT shaping bands — never its tiny fixed size — and
        // (b) decode back to the EXACT original frame (the pad is stripped by the
        // self-describing trailer, so the wire frame layout is unchanged).
        use crate::protocol::command::{
            connect_record_size_is_shaped, control_frame_shaping_pad, SpeedTestAck,
            SpeedTestRequest, UdpDecline, UdpOffer, UdpProbeAck, UdpProbeStatus, UdpRequest,
            UDP_CC_BBR, UDP_DECLINE_DISABLED, UDP_FEC_ADAPTIVE, UDP_NEGOTIATION_VERSION,
        };

        // One sample of each C4/C6 control frame's encoded bytes.
        let frames: Vec<(&str, Vec<u8>)> = vec![
            (
                "PX1G",
                UdpRequest {
                    version: UDP_NEGOTIATION_VERSION,
                }
                .encode(),
            ),
            (
                "PX1O",
                UdpOffer {
                    offer_id: [7_u8; 16],
                    udp_port: 4433,
                    port_hop_seed: 0,
                    cc: UDP_CC_BBR,
                    fec_profile: UDP_FEC_ADAPTIVE,
                    ignore_client_bandwidth: false,
                }
                .encode()
                .unwrap(),
            ),
            (
                "PX1P",
                UdpProbeAck {
                    offer_id: [7_u8; 16],
                    status: UdpProbeStatus::Verified,
                    rtt_micros: 12_345,
                }
                .encode(),
            ),
            (
                "PX1N",
                UdpDecline {
                    reason: UDP_DECLINE_DISABLED,
                }
                .encode(),
            ),
            (
                "PX1T",
                SpeedTestRequest {
                    warmup_bytes: 1 << 20,
                    download_bytes: 1 << 22,
                    upload_bytes: 1 << 22,
                    sample_count: 3,
                }
                .encode()
                .unwrap(),
            ),
            ("PX1D", SpeedTestAck::download_done(1 << 22).encode()),
            ("PX1U", SpeedTestAck::upload_done(1 << 22).encode()),
        ];

        // Exercise both the default (0/0) profile and a non-default one: the C3
        // primitive must land the record on its band regardless of the codec's
        // padding profile (seal_into_exact_padded bypasses profile sampling).
        for (min_pad, max_pad) in [(0_u16, 0_u16), (16, 200)] {
            let padding = PaddingProfile::new(min_pad, max_pad).unwrap();
            let mut bands_seen = std::collections::BTreeSet::new();
            for (name, frame) in &frames {
                // Across seeds the random band choice must vary and every choice
                // must be a real band, with a decode-transparent round trip.
                for seed in 0..32_u64 {
                    let key = [0x33_u8; KEY_LEN];
                    let nonce = [0x44_u8; NONCE_LEN];
                    let mut enc = DataRecordCodec::new(
                        AeadCodec::new(key, nonce),
                        padding,
                        CLIENT_TO_SERVER_AAD,
                    );
                    let mut dec = DataRecordCodec::new(
                        AeadCodec::new(key, nonce),
                        padding,
                        CLIENT_TO_SERVER_AAD,
                    );
                    let mut rng = StdRng::seed_from_u64(seed);

                    let max_extra_pad = enc.max_plaintext_len().saturating_sub(frame.len());
                    let pad = control_frame_shaping_pad(frame.len(), max_extra_pad, &mut rng);
                    let mut sealed = Vec::new();
                    enc.seal_into_exact_padded(frame, pad, &mut rng, &mut sealed)
                        .unwrap();

                    let header = record::parse_header(&sealed).unwrap();
                    assert!(
                        connect_record_size_is_shaped(header.payload_len),
                        "{name} (profile {min_pad}/{max_pad}, seed {seed}): wire payload \
                         {} is not a shaping band",
                        header.payload_len
                    );
                    bands_seen.insert(header.payload_len);

                    // Decode-transparent: the receiver recovers the exact frame.
                    let opened = dec.open(&sealed).unwrap();
                    assert_eq!(
                        &opened, frame,
                        "{name}: band-shaped frame must decode unchanged"
                    );
                }
            }
            // The random choice must actually spread across multiple bands (no
            // collapse to a single fixed size — the very tell C4/C6 removes).
            assert!(
                bands_seen.len() >= 3,
                "band shaping must spread control frames across bands; saw {}",
                bands_seen.len()
            );
        }
    }

    #[test]
    fn tls_in_tls_shaping_is_decode_transparent_and_preserves_16401_bulk() {
        let key = [0x51_u8; KEY_LEN];
        let nonce = [0x62_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut c_enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut c_dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        c_enc.set_tls_in_tls_shaping(true);

        let mut s_enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        let mut s_dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        s_enc.set_tls_in_tls_shaping(true);

        let mut rng = StdRng::seed_from_u64(0x715_1715);

        // Turn 0: Inner ClientHello (512 B) -> expanded to [2500, 5400] + 18 overhead.
        let mut inner_ch = vec![0xAA; 512];
        inner_ch[0] = 0x16;
        inner_ch[1] = 0x03;
        inner_ch[2] = 0x01;
        inner_ch[3..5].copy_from_slice(&507u16.to_be_bytes());
        inner_ch[5] = 0x01;
        let rec_ch = c_enc.seal(&inner_ch, &mut rng).unwrap();
        let hdr_ch = record::parse_header(&rec_ch).unwrap();
        assert!(hdr_ch.payload_len >= 2_500 && hdr_ch.payload_len <= OUTER_TLS_RECORD_LIMIT);
        assert_eq!(c_dec.open(&rec_ch).unwrap(), inner_ch);

        // Turn 1: Inner ServerHello + Cert (4100 B) -> expanded to [8600, 14800] + 18.
        let mut inner_sh = vec![0xBB; 4_100];
        inner_sh[0] = 0x16;
        inner_sh[1] = 0x03;
        inner_sh[2] = 0x03;
        inner_sh[3..5].copy_from_slice(&120u16.to_be_bytes());
        inner_sh[5] = 0x02;
        let rec_sh = s_enc.seal(&inner_sh, &mut rng).unwrap();
        let hdr_sh = record::parse_header(&rec_sh).unwrap();
        assert!(hdr_sh.payload_len >= 8_600 && hdr_sh.payload_len <= OUTER_TLS_RECORD_LIMIT);
        assert_eq!(s_dec.open(&rec_sh).unwrap(), inner_sh);

        // Turn 2: Inner ClientFinished (120 B) -> expanded to [1100, 2900] + 18.
        let inner_fin = vec![0x17; 120];
        let rec_fin = c_enc.seal(&inner_fin, &mut rng).unwrap();
        let hdr_fin = record::parse_header(&rec_fin).unwrap();
        assert!(hdr_fin.payload_len >= 1_100 && hdr_fin.payload_len <= OUTER_TLS_RECORD_LIMIT);
        assert_eq!(c_dec.open(&rec_fin).unwrap(), inner_fin);

        // Post-handshake bulk download stays at exact native 16401 full records!
        let bulk = vec![0x42; 64 * 1024];
        let bulk_recs = s_enc.seal_chunks(&bulk, &mut rng).unwrap();
        assert!(bulk_recs.len() >= 4);
        for rec in &bulk_recs[..bulk_recs.len() - 1] {
            let hdr = record::parse_header(rec).unwrap();
            assert_eq!(
                hdr.payload_len, OUTER_TLS_RECORD_LIMIT,
                "post-handshake bulk records must preserve exact 16401 full framing"
            );
        }
        let mut recovered = Vec::new();
        for rec in &bulk_recs {
            recovered.extend_from_slice(&s_dec.open(rec).unwrap());
        }
        assert_eq!(recovered, bulk);
    }

    #[test]
    fn seal_records_into_parallel_shapes_mixed_handshake_and_bulk_batch() {
        let key = [0x73_u8; KEY_LEN];
        let nonce = [0x84_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let pool = test_pool();

        let encode_mux_data = |stream_id: u32, body: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(13 + body.len());
            out.extend_from_slice(b"PX1M");
            out.extend_from_slice(&stream_id.to_be_bytes());
            out.push(2); // MuxFrameKind::Data
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            out
        };

        // 1) Client-side mixed batch: 3 bulk records on stream 1 + inner ClientHello on stream 2
        //    + inner ClientFinished on stream 2 (all sealed together via parallel path).
        let bulk_body = vec![0x33; 16_000];
        let bulk_rec = encode_mux_data(1, &bulk_body);
        let mut inner_ch = vec![0xAA; 512];
        inner_ch[0] = 0x16;
        inner_ch[1] = 0x03;
        inner_ch[2] = 0x01;
        inner_ch[3..5].copy_from_slice(&507u16.to_be_bytes());
        inner_ch[5] = 0x01;
        let ch_rec = encode_mux_data(2, &inner_ch);
        let fin_rec = encode_mux_data(2, &[0x17; 120]);
        let post_fin_rec = encode_mux_data(2, &[0x17; 180]);

        let mut plaintext = Vec::new();
        let mut lens = Vec::new();
        for rec in [&bulk_rec, &bulk_rec, &ch_rec, &bulk_rec, &fin_rec] {
            plaintext.extend_from_slice(rec);
            lens.push(rec.len());
        }

        let mut c_par =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut c_ser =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut c_dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        c_par.set_tls_in_tls_shaping(true);
        c_ser.set_tls_in_tls_shaping(true);

        let mut par_out = Vec::new();
        let mut ser_out = Vec::new();
        c_par
            .seal_records_into_parallel(
                &pool,
                &plaintext,
                &lens,
                &mut StdRng::seed_from_u64(0xCAFE),
                &mut par_out,
            )
            .unwrap();
        c_ser
            .seal_records_into(
                &plaintext,
                &lens,
                &mut StdRng::seed_from_u64(0xCAFE),
                &mut ser_out,
            )
            .unwrap();

        let parse_payload_lens = |wire: &[u8]| -> Vec<usize> {
            let mut res = Vec::new();
            let mut off = 0;
            while off < wire.len() {
                let hdr = record::parse_header(&wire[off..]).unwrap();
                res.push(hdr.payload_len);
                off += record::TLS_HEADER_LEN + hdr.payload_len;
            }
            res
        };
        let par_lens = parse_payload_lens(&par_out);
        let ser_lens = parse_payload_lens(&ser_out);
        assert_eq!(par_lens.len(), 5);
        assert_eq!(ser_lens.len(), 5);
        // Bulk records stay unpadded (plaintext + 18 overhead).
        let expected_bulk = bulk_rec.len() + PADDING_LEN_FIELD + AEAD_TAG_LEN;
        assert_eq!(par_lens[0], expected_bulk);
        assert_eq!(par_lens[1], expected_bulk);
        assert_eq!(par_lens[3], expected_bulk);
        // ClientHello (idx 2) and ClientFinished (idx 4) are both shaped in parallel path!
        assert!(
            (2_500..=OUTER_TLS_RECORD_LIMIT).contains(&par_lens[2]),
            "parallel path must shape ClientHello: got {}",
            par_lens[2]
        );
        assert!(
            (1_100..=3_700).contains(&par_lens[4]),
            "parallel path must update/consume pending ClientFinished state: got {}",
            par_lens[4]
        );
        // Decode-transparency across the entire mixed parallel batch.
        let mut recovered = Vec::new();
        c_dec
            .open_concat_records(&mut par_out, &mut recovered)
            .unwrap();
        assert_eq!(recovered, plaintext);

        // Next record on stream 2 must NOT be shaped again (pending-Finished was consumed).
        let mut after = Vec::new();
        c_par
            .seal_into(
                &post_fin_rec,
                &mut StdRng::seed_from_u64(0xBEEF),
                &mut after,
            )
            .unwrap();
        assert_eq!(
            record::parse_header(&after).unwrap().payload_len,
            post_fin_rec.len() + PADDING_LEN_FIELD + AEAD_TAG_LEN
        );

        // 2) Server-side mixed batch: 3 bulk records + inner ServerHello on stream 2.
        let mut inner_sh = vec![0xBB; 3_200];
        inner_sh[0] = 0x16;
        inner_sh[1] = 0x03;
        inner_sh[2] = 0x03;
        inner_sh[3..5].copy_from_slice(&120u16.to_be_bytes());
        inner_sh[5] = 0x02;
        let sh_rec = encode_mux_data(2, &inner_sh);

        let mut s_plain = Vec::new();
        let mut s_lens = Vec::new();
        for rec in [&bulk_rec, &sh_rec, &bulk_rec, &bulk_rec] {
            s_plain.extend_from_slice(rec);
            s_lens.push(rec.len());
        }
        let mut s_par =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        let mut s_dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, SERVER_TO_CLIENT_AAD);
        s_par.set_tls_in_tls_shaping(true);
        let mut s_out = Vec::new();
        s_par
            .seal_records_into_parallel(
                &pool,
                &s_plain,
                &s_lens,
                &mut StdRng::seed_from_u64(0x5EED),
                &mut s_out,
            )
            .unwrap();
        let s_wire_lens = parse_payload_lens(&s_out);
        assert_eq!(s_wire_lens[0], expected_bulk);
        assert!(
            (8_600..=OUTER_TLS_RECORD_LIMIT).contains(&s_wire_lens[1]),
            "parallel path must shape ServerHello: got {}",
            s_wire_lens[1]
        );
        assert_eq!(s_wire_lens[2], expected_bulk);
        assert_eq!(s_wire_lens[3], expected_bulk);
        let mut s_recovered = Vec::new();
        s_dec
            .open_concat_records(&mut s_out, &mut s_recovered)
            .unwrap();
        assert_eq!(s_recovered, s_plain);
    }

    #[test]
    fn padded_seal_rejects_impossible_pad_before_reserving_memory() {
        // F-012 regression: extreme total_pad / extra_pad inputs must return
        // PayloadTooLarge cleanly without overflowing or aborting in Vec::reserve.
        let key = [0x42u8; KEY_LEN];
        let nonce = [0x24u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 64).unwrap();
        let mut codec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, b"aad");
        let mut rng = StdRng::seed_from_u64(0xF012);

        for bad_pad in [
            OUTER_TLS_RECORD_LIMIT + 1,
            usize::MAX / 2,
            usize::MAX - 1,
            usize::MAX,
        ] {
            let mut out = Vec::new();
            let err_exact = codec
                .seal_into_exact_padded(b"hi", bad_pad, &mut rng, &mut out)
                .unwrap_err();
            assert!(matches!(
                err_exact,
                DataRecordError::TlsRecord(record::TlsRecordError::PayloadTooLarge(_))
            ));
            assert!(out.is_empty());
            assert_eq!(out.capacity(), 0);

            let err_extra = codec
                .seal_into_extra_padded(b"hi", bad_pad, &mut rng, &mut out)
                .unwrap_err();
            assert!(matches!(
                err_extra,
                DataRecordError::TlsRecord(record::TlsRecordError::PayloadTooLarge(_))
            ));
            assert!(out.is_empty());
            assert_eq!(out.capacity(), 0);
        }

        // Codec sequence remains usable for normal sealing after rejected inputs.
        let mut ok_out = Vec::new();
        codec
            .seal_into_exact_padded(b"ok", 16, &mut rng, &mut ok_out)
            .unwrap();
        assert!(!ok_out.is_empty());
    }

    #[test]
    fn seal_records_into_inplace_rejects_oversized_or_overflowing_record_lens_before_reserve() {
        // F-013 regression: invalid or overflowing declared record_lens must
        // fail before reserving output capacity or invoking the fill callback.
        let key = [0x55u8; KEY_LEN];
        let nonce = [0x66u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 64).unwrap();
        let mut codec = DataRecordCodec::new(AeadCodec::new(key, nonce), padding, b"aad");
        let max_plain = codec.max_plaintext_len();
        let mut rng = StdRng::seed_from_u64(0xF013);

        let bad_batches: [&[usize]; 4] = [
            &[max_plain + 1],
            &[16, max_plain + 1],
            &[usize::MAX],
            &[usize::MAX / 2, usize::MAX / 2],
        ];
        for batch in bad_batches {
            let mut out = Vec::new();
            let mut fill_called = false;
            let err = codec
                .seal_records_into_inplace(batch, &mut rng, &mut out, |_, _| {
                    fill_called = true;
                })
                .unwrap_err();
            assert!(matches!(
                err,
                DataRecordError::TlsRecord(record::TlsRecordError::PayloadTooLarge(_))
            ));
            assert!(!fill_called, "fill must not run for invalid record_lens");
            assert_eq!(out.capacity(), 0);
        }
    }

    #[test]
    fn seal_eof_into_matches_tls13_close_notify_record_len_under_zero_padding() {
        let key = [0x91_u8; KEY_LEN];
        let nonce = [0x92_u8; NONCE_LEN];
        let padding = PaddingProfile::new(0, 0).unwrap();
        let mut enc =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut dec =
            DataRecordCodec::new(AeadCodec::new(key, nonce), padding, CLIENT_TO_SERVER_AAD);
        let mut rng = StdRng::seed_from_u64(0xE0F0);
        let mut wire = Vec::new();
        enc.seal_eof_into(&mut rng, &mut wire).unwrap();

        let header = record::parse_header(&wire).unwrap();
        // RFC 8446 TLS 1.3 close_notify: 2B alert + 1B inner content type + 16B tag = 19B payload (24B wire).
        assert_eq!(header.payload_len, 19);
        assert_eq!(wire.len(), 24);
        assert_eq!(
            dec.open_in_place_payload_range_or_eof(&mut wire).unwrap(),
            OpenedRecord::Eof
        );
    }
}
