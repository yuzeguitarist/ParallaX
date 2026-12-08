//! QUIC Initial packet decryption + SNI extraction.
//!
//! Real-world deployments of the GFW (and the leaked Geedge TSG appliance) ship
//! a QUIC Initial decryption path: long-header Initial packets are sniffed at
//! the border, the per-packet Initial keys are derived from the destination
//! connection ID per RFC 9001 §5.2, the header is unprotected, the payload is
//! decrypted with AES-128-GCM, the Crypto frames are reassembled into a TLS
//! ClientHello, and the SNI is extracted exactly like in TCP/443 traffic. On
//! match the (client IP, server IP, server port) 3-tuple is dropped for ~180 s
//! - long enough to make further QUIC handshake retries fail.
//!
//! This module implements the same path. Test vectors taken from RFC 9001
//! Appendix A.2 are used to verify byte-level conformance.
//!
//! ### References
//! - RFC 9000 - QUIC Transport
//! - RFC 9001 - Using TLS to Secure QUIC (Initial key derivation §5.2, AEAD
//!   §5.3, Header Protection §5.4, test vectors Appendix A)
//! - gfw.report/blog/quic_sni/ - QUIC SNI blocking measurement

use std::time::{Duration, Instant};

use aes::Aes128;
use aes_gcm::{
    aead::{Aead, KeyInit as GcmKeyInit, Payload},
    Aes128Gcm, Nonce,
};
use cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit as _};
use hkdf::Hkdf;
use sha2::Sha256;

use super::sni_filter::parse_client_hello;

/// QUIC v1 Initial salt (RFC 9001 §5.2). 20 bytes.
pub const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// draft-29..32 Initial salt.
pub const INITIAL_SALT_DRAFT_29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];

/// draft-22 and earlier Initial salt.
pub const INITIAL_SALT_DRAFT_22: [u8; 20] = [
    0x7f, 0xbc, 0xdb, 0x0e, 0x7c, 0x66, 0xbb, 0xe9, 0x19, 0x3a, 0x96, 0xcd, 0x21, 0x51, 0x9e, 0xbd,
    0x7a, 0x02, 0x64, 0x4a,
];

/// draft-23..28 Initial salt.
pub const INITIAL_SALT_DRAFT_23: [u8; 20] = [
    0xc3, 0xee, 0xf7, 0x12, 0xc7, 0x2e, 0xbb, 0x5a, 0x11, 0xa7, 0xd2, 0x43, 0x2b, 0xb4, 0x63, 0x65,
    0xbe, 0xf9, 0xf5, 0x02,
];

/// gQUIC Q050 Initial salt.
pub const INITIAL_SALT_GQUIC_Q050: [u8; 20] = [
    0x50, 0x45, 0x74, 0xef, 0xd0, 0x66, 0xfe, 0x2f, 0x9d, 0x94, 0x5c, 0xfc, 0xdb, 0xd3, 0xa7, 0xf0,
    0xd3, 0xb5, 0x6b, 0x45,
];

/// gQUIC T050 Initial salt.
pub const INITIAL_SALT_GQUIC_T050: [u8; 20] = [
    0x7f, 0xf5, 0x79, 0xe5, 0xac, 0xd0, 0x72, 0x91, 0x55, 0x80, 0x30, 0x4c, 0x43, 0xa2, 0x36, 0x7c,
    0x60, 0x48, 0x83, 0x10,
];

/// gQUIC T051 Initial salt.
pub const INITIAL_SALT_GQUIC_T051: [u8; 20] = [
    0x7a, 0x4e, 0xde, 0xf4, 0xe7, 0xcc, 0xee, 0x5f, 0xa4, 0x50, 0x6c, 0x19, 0x12, 0x4f, 0xc8, 0xcc,
    0xda, 0x6e, 0x03, 0x3d,
];

pub const QUIC_VERSION_V1: u32 = 0x0000_0001;
/// QUIC v2 (RFC 9369). A border inspector that only carries the v1/draft/gQUIC
/// salt table cannot derive v2 Initial keys, so v2 Initials decrypt to garbage
/// and the SNI is never recovered. The simulator models this as an unsupported
/// version rather than silently succeeding.
pub const QUIC_VERSION_V2: u32 = 0x6b33_43cf;
pub const QUIC_VERSION_GQUIC_Q050: u32 = 0x5130_3530;
pub const QUIC_VERSION_GQUIC_T050: u32 = 0x5430_3530;
pub const QUIC_VERSION_GQUIC_T051: u32 = 0x5430_3531;

/// Datagrams carrying an Initial packet are required to be at least 1200 bytes
/// (RFC 9000 §14.1). A border inspector rejects anything smaller before
/// attempting decryption.
pub const QUIC_MIN_INITIAL_SIZE: usize = 1200;

/// Upper bound on the reassembled CRYPTO stream when reconstructing a
/// ClientHello that spans multiple Initial packets.
pub const MAX_CLIENT_HELLO_CHUNK_SIZE: usize = 4096;

/// Maximum number of Initial packets inspected per connection while hunting for
/// a complete ClientHello. A ClientHello fragmented beyond this budget escapes.
pub const MAX_PARSE_PKT_NUM: usize = 3;

/// Infer the QUIC draft number for a long-header version, or `None` for a
/// non-draft version. `0xff0000xx` encodes draft `xx`; the version-negotiation
/// "forcing" pattern `0x?a?a?a?a` is treated as draft-29.
pub fn draft_version(version: u32) -> Option<u8> {
    if version & 0xffff_ff00 == 0xff00_0000 {
        return Some((version & 0xff) as u8);
    }
    if version & 0x0f0f_0f0f == 0x0a0a_0a0a {
        return Some(29);
    }
    None
}

/// Select the Initial salt for a QUIC version. Returns `None` for versions the
/// inspector cannot key (notably QUIC v2), which therefore cannot be decrypted.
pub fn salt_for_version(version: u32) -> Option<&'static [u8; 20]> {
    match version {
        QUIC_VERSION_V1 => return Some(&INITIAL_SALT_V1),
        QUIC_VERSION_V2 => return None,
        QUIC_VERSION_GQUIC_Q050 => return Some(&INITIAL_SALT_GQUIC_Q050),
        QUIC_VERSION_GQUIC_T050 => return Some(&INITIAL_SALT_GQUIC_T050),
        QUIC_VERSION_GQUIC_T051 => return Some(&INITIAL_SALT_GQUIC_T051),
        _ => {}
    }
    match draft_version(version) {
        Some(d) if d <= 22 => Some(&INITIAL_SALT_DRAFT_22),
        Some(d) if (23..=28).contains(&d) => Some(&INITIAL_SALT_DRAFT_23),
        Some(d) if (29..=32).contains(&d) => Some(&INITIAL_SALT_DRAFT_29),
        // draft-33 and later share the v1 salt.
        Some(_) => Some(&INITIAL_SALT_V1),
        None => None,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum QuicInitialError {
    #[error("packet too short for QUIC long header")]
    Truncated,
    #[error("Initial datagram below the 1200-byte minimum")]
    TooSmall,
    #[error("not a long-header packet")]
    NotLongHeader,
    #[error("not an Initial packet")]
    NotInitial,
    #[error("unsupported QUIC version {0:#010x}")]
    UnsupportedVersion(u32),
    #[error("reserved header bits were set (protocol violation)")]
    ReservedBitsSet,
    #[error("Initial packet decrypted to an empty payload")]
    EmptyPayload,
    #[error("malformed length field")]
    BadLength,
    #[error("HKDF expand failed")]
    Hkdf,
    #[error("AEAD authentication failed")]
    Aead,
    #[error("crypto frame contained malformed data")]
    BadCryptoFrame,
    #[error("could not reassemble a complete ClientHello from crypto frames")]
    IncompleteClientHello,
    #[error("ClientHello inside Initial parse failed: {0}")]
    ClientHello(#[from] super::sni_filter::ClientHelloParseError),
}

/// Layout of a parsed long-header QUIC Initial packet, with sub-slice offsets
/// preserved so the AAD bytes match exactly during AEAD verification.
#[derive(Debug, Clone)]
pub struct InitialHeader {
    pub first_byte: u8,
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub token: Vec<u8>,
    pub length_field: u64,
    pub packet_number_offset: usize,
    /// Total header length once the packet number is unprotected (header bytes
    /// included in AAD).
    pub header_len_after_unprotection: usize,
    pub packet_number_full: u64,
    pub packet_number_length: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// Derived Initial keys (client side; the GFW only decrypts client → server).
#[derive(Debug, Clone)]
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn hkdf_expand_label(
    hk: &Hkdf<Sha256>,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), QuicInitialError> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    let full_label_len = 6 + label.len();
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hk.expand(&info, out).map_err(|_| QuicInitialError::Hkdf)
}

/// Derive the client Initial keys using the v1 salt. Kept for callers and tests
/// that work exclusively with QUIC v1; new code should prefer
/// [`derive_client_initial_keys_for_version`].
pub fn derive_client_initial_keys_v2(dcid: &[u8]) -> Result<InitialKeys, QuicInitialError> {
    derive_client_initial_keys_for_version(dcid, QUIC_VERSION_V1)
}

/// Derive the client Initial keys for a specific QUIC version, selecting the
/// matching Initial salt. Returns [`QuicInitialError::UnsupportedVersion`] if
/// the version has no salt the inspector can key (e.g. QUIC v2).
pub fn derive_client_initial_keys_for_version(
    dcid: &[u8],
    version: u32,
) -> Result<InitialKeys, QuicInitialError> {
    use hkdf::hmac::{Hmac, Mac};

    let salt = salt_for_version(version).ok_or(QuicInitialError::UnsupportedVersion(version))?;
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(salt).map_err(|_| QuicInitialError::Hkdf)?;
    mac.update(dcid);
    let initial_secret_prk = mac.finalize().into_bytes();
    let initial_hk =
        Hkdf::<Sha256>::from_prk(&initial_secret_prk).map_err(|_| QuicInitialError::Hkdf)?;
    let mut client_secret = [0_u8; 32];
    hkdf_expand_label(&initial_hk, b"client in", b"", &mut client_secret)?;
    let client_hk = Hkdf::<Sha256>::from_prk(&client_secret).map_err(|_| QuicInitialError::Hkdf)?;
    let mut key = [0_u8; 16];
    let mut iv = [0_u8; 12];
    let mut hp = [0_u8; 16];
    hkdf_expand_label(&client_hk, b"quic key", b"", &mut key)?;
    hkdf_expand_label(&client_hk, b"quic iv", b"", &mut iv)?;
    hkdf_expand_label(&client_hk, b"quic hp", b"", &mut hp)?;
    Ok(InitialKeys { key, iv, hp })
}

// ---------------------- packet parsing ----------------------

/// Parse the protected long header through the Length field, returning the
/// offset of the packet number (still protected at this point).
pub fn parse_protected_long_header(bytes: &[u8]) -> Result<InitialHeader, QuicInitialError> {
    if bytes.len() < 7 {
        return Err(QuicInitialError::Truncated);
    }
    let first = bytes[0];
    if first & 0x80 == 0 {
        return Err(QuicInitialError::NotLongHeader);
    }
    if first & 0x40 == 0 {
        // Fixed bit must be 1 in RFC 9000.
        return Err(QuicInitialError::NotLongHeader);
    }
    let packet_type = (first >> 4) & 0x03;
    if packet_type != 0x00 {
        return Err(QuicInitialError::NotInitial);
    }
    let version = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    // Accept any version the inspector holds an Initial salt for. Versions
    // without a salt (QUIC v2 among them) cannot be keyed and are rejected.
    if salt_for_version(version).is_none() {
        return Err(QuicInitialError::UnsupportedVersion(version));
    }
    let mut cur = 5;
    let dcid_len = bytes.get(cur).copied().ok_or(QuicInitialError::Truncated)? as usize;
    cur += 1;
    if cur + dcid_len > bytes.len() {
        return Err(QuicInitialError::Truncated);
    }
    let dcid = bytes[cur..cur + dcid_len].to_vec();
    cur += dcid_len;
    let scid_len = bytes.get(cur).copied().ok_or(QuicInitialError::Truncated)? as usize;
    cur += 1;
    if cur + scid_len > bytes.len() {
        return Err(QuicInitialError::Truncated);
    }
    let scid = bytes[cur..cur + scid_len].to_vec();
    cur += scid_len;
    let (token_len, token_len_size) = read_varint(&bytes[cur..])?;
    cur += token_len_size;
    let token_len = token_len as usize;
    if cur + token_len > bytes.len() {
        return Err(QuicInitialError::Truncated);
    }
    let token = bytes[cur..cur + token_len].to_vec();
    cur += token_len;
    let (length_field, length_size) = read_varint(&bytes[cur..])?;
    cur += length_size;
    let packet_number_offset = cur;
    let payload_end = packet_number_offset + length_field as usize;
    if payload_end > bytes.len() {
        return Err(QuicInitialError::BadLength);
    }
    Ok(InitialHeader {
        first_byte: first,
        version,
        dcid,
        scid,
        token,
        length_field,
        packet_number_offset,
        header_len_after_unprotection: packet_number_offset, // will be patched after HP unmask
        packet_number_full: 0,
        packet_number_length: 0,
        payload_offset: 0,
        payload_len: 0,
    })
}

fn read_varint(bytes: &[u8]) -> Result<(u64, usize), QuicInitialError> {
    if bytes.is_empty() {
        return Err(QuicInitialError::Truncated);
    }
    let prefix = bytes[0] >> 6;
    let length = 1_usize << prefix;
    if bytes.len() < length {
        return Err(QuicInitialError::Truncated);
    }
    let mut value = u64::from(bytes[0] & 0x3f);
    for byte in &bytes[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Ok((value, length))
}

/// Encode a QUIC variable-length integer. Only used by the test-only Initial
/// constructor below.
fn encode_varint(value: u64) -> Vec<u8> {
    if value < (1 << 6) {
        vec![value as u8]
    } else if value < (1 << 14) {
        let v = (value as u16) | 0x4000;
        v.to_be_bytes().to_vec()
    } else if value < (1 << 30) {
        let v = (value as u32) | 0x8000_0000;
        v.to_be_bytes().to_vec()
    } else {
        let v = value | 0xc000_0000_0000_0000;
        v.to_be_bytes().to_vec()
    }
}

/// Apply header protection to recover the original first byte and packet number.
pub fn unprotect_header(
    packet: &mut [u8],
    header: &mut InitialHeader,
    keys: &InitialKeys,
) -> Result<(), QuicInitialError> {
    let sample_start = header.packet_number_offset + 4;
    let sample_end = sample_start + 16;
    if sample_end > packet.len() {
        return Err(QuicInitialError::Truncated);
    }
    let mut sample = [0_u8; 16];
    sample.copy_from_slice(&packet[sample_start..sample_end]);
    let mask = hp_mask(&keys.hp, &sample);

    // Unprotect first byte (low 4 bits for long headers).
    packet[0] ^= mask[0] & 0x0f;
    // After header protection is removed, the two reserved bits (0x0c) of a
    // long header must be zero; a non-zero value is a protocol violation.
    if packet[0] & 0x0c != 0 {
        return Err(QuicInitialError::ReservedBitsSet);
    }
    let pn_length = ((packet[0] & 0x03) as usize) + 1;
    // Unprotect packet number bytes.
    for i in 0..pn_length {
        packet[header.packet_number_offset + i] ^= mask[1 + i];
    }

    let mut pn_full: u64 = 0;
    for i in 0..pn_length {
        pn_full = (pn_full << 8) | u64::from(packet[header.packet_number_offset + i]);
    }
    header.first_byte = packet[0];
    header.packet_number_full = pn_full;
    header.packet_number_length = pn_length;
    header.payload_offset = header.packet_number_offset + pn_length;
    // The Length field covers the packet number plus payload, so it must be at
    // least `pn_length`. A smaller declared length underflows this subtraction
    // (debug panic / huge usize in release); reject it as a malformed length.
    header.payload_len = (header.length_field as usize)
        .checked_sub(pn_length)
        .ok_or(QuicInitialError::BadLength)?;
    header.header_len_after_unprotection = header.payload_offset;
    Ok(())
}

fn hp_mask(hp_key: &[u8; 16], sample: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(hp_key));
    let mut block = *GenericArray::from_slice(sample);
    cipher.encrypt_block(&mut block);
    let mut out = [0_u8; 16];
    out.copy_from_slice(block.as_slice());
    out
}

/// AEAD-decrypt the Initial packet payload, returning the plaintext frame bytes.
///
/// The AEAD nonce is constructed per RFC 9001 §5.3: right-pad `iv` to 12 bytes
/// then XOR the packet number (in BE, right-aligned with leading zeros).
pub fn decrypt_payload(
    packet: &[u8],
    header: &InitialHeader,
    keys: &InitialKeys,
) -> Result<Vec<u8>, QuicInitialError> {
    let mut nonce_bytes = keys.iv;
    let pn_be = header.packet_number_full.to_be_bytes();
    let pn_offset = nonce_bytes.len() - pn_be.len();
    for (i, b) in pn_be.iter().enumerate() {
        nonce_bytes[pn_offset + i] ^= b;
    }
    let cipher = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| QuicInitialError::Aead)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = &packet[..header.payload_offset];
    let ct = &packet[header.payload_offset..header.payload_offset + header.payload_len];
    let plaintext = cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| QuicInitialError::Aead)?;
    if plaintext.is_empty() {
        return Err(QuicInitialError::EmptyPayload);
    }
    Ok(plaintext)
}

// ---------------------- frame parsing ----------------------

#[derive(Debug, Clone, PartialEq)]
pub enum InitialFrame {
    Padding(usize),
    Ping,
    Ack {
        largest: u64,
        delay: u64,
        ranges: Vec<(u64, u64)>,
    },
    Crypto {
        offset: u64,
        data: Vec<u8>,
    },
    ConnectionClose {
        error_code: u64,
        reason: Vec<u8>,
    },
}

pub fn parse_initial_frames(payload: &[u8]) -> Result<Vec<InitialFrame>, QuicInitialError> {
    let mut frames = Vec::new();
    let mut cur = 0_usize;
    while cur < payload.len() {
        let frame_type = payload[cur];
        cur += 1;
        match frame_type {
            0x00 => {
                // PADDING - read all consecutive zeros.
                let mut count = 1;
                while cur < payload.len() && payload[cur] == 0x00 {
                    cur += 1;
                    count += 1;
                }
                frames.push(InitialFrame::Padding(count));
            }
            0x01 => frames.push(InitialFrame::Ping),
            0x02 | 0x03 => {
                let (largest, n) = read_varint(&payload[cur..])?;
                cur += n;
                let (delay, n) = read_varint(&payload[cur..])?;
                cur += n;
                let (range_count, n) = read_varint(&payload[cur..])?;
                cur += n;
                let (first_range, n) = read_varint(&payload[cur..])?;
                cur += n;
                let mut ranges = Vec::with_capacity(range_count as usize + 1);
                let mut current_smallest = largest.saturating_sub(first_range);
                ranges.push((current_smallest, largest));
                let mut last_smallest = current_smallest;
                for _ in 0..range_count {
                    let (gap, n) = read_varint(&payload[cur..])?;
                    cur += n;
                    let (rl, n) = read_varint(&payload[cur..])?;
                    cur += n;
                    let largest_in_range = last_smallest.saturating_sub(gap + 2);
                    current_smallest = largest_in_range.saturating_sub(rl);
                    ranges.push((current_smallest, largest_in_range));
                    last_smallest = current_smallest;
                }
                if frame_type == 0x03 {
                    // ACK with ECN counts - skip them.
                    for _ in 0..3 {
                        let (_, n) = read_varint(&payload[cur..])?;
                        cur += n;
                    }
                }
                frames.push(InitialFrame::Ack {
                    largest,
                    delay,
                    ranges,
                });
            }
            0x06 => {
                let (offset, n) = read_varint(&payload[cur..])?;
                cur += n;
                let (length, n) = read_varint(&payload[cur..])?;
                cur += n;
                let length = length as usize;
                if cur + length > payload.len() {
                    return Err(QuicInitialError::BadCryptoFrame);
                }
                let data = payload[cur..cur + length].to_vec();
                cur += length;
                frames.push(InitialFrame::Crypto { offset, data });
            }
            0x1c | 0x1d => {
                let (error_code, n) = read_varint(&payload[cur..])?;
                cur += n;
                if frame_type == 0x1c {
                    // skip frame_type (varint) for transport close
                    let (_, n) = read_varint(&payload[cur..])?;
                    cur += n;
                }
                let (reason_len, n) = read_varint(&payload[cur..])?;
                cur += n;
                let reason_len = reason_len as usize;
                if cur + reason_len > payload.len() {
                    return Err(QuicInitialError::BadCryptoFrame);
                }
                let reason = payload[cur..cur + reason_len].to_vec();
                cur += reason_len;
                frames.push(InitialFrame::ConnectionClose { error_code, reason });
            }
            other => {
                // Anchor the unknown type into the error for easier debugging
                // in CI logs - just log and propagate.
                tracing_log_unknown(other);
                return Err(QuicInitialError::BadCryptoFrame);
            }
        }
    }
    Ok(frames)
}

fn tracing_log_unknown(frame_type: u8) {
    // No-op; kept as a hook so tests can compile without an actual tracing
    // dependency in the simulator. Real GFW logs the unknown frame type into
    // its DPI counters.
    let _ = frame_type;
}

/// Reassemble Crypto-frame payloads into a single contiguous byte stream.
pub fn reassemble_crypto_stream(frames: &[InitialFrame]) -> Vec<u8> {
    let mut chunks: Vec<(u64, &[u8])> = frames
        .iter()
        .filter_map(|f| match f {
            InitialFrame::Crypto { offset, data } => Some((*offset, data.as_slice())),
            _ => None,
        })
        .collect();
    chunks.sort_by_key(|(offset, _)| *offset);
    let mut out = Vec::new();
    let mut cur = 0_u64;
    for (offset, data) in chunks {
        if offset > cur {
            // Gap: pad with zeros - real GFW would buffer and retry; in this
            // simulator we surface the partial reassembly so callers can decide
            // whether to retry.
            let pad = (offset - cur) as usize;
            out.extend(std::iter::repeat_n(0, pad));
            cur = offset;
        }
        let end = offset + data.len() as u64;
        if end <= cur {
            // Old retransmit segment - drop.
            continue;
        }
        let drop_prefix = (cur - offset) as usize;
        out.extend_from_slice(&data[drop_prefix..]);
        cur = end;
    }
    out
}

// ---------------------- end-to-end ----------------------

/// Final verdict from the QUIC Initial detector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicInitialVerdict {
    /// Initial decrypted, ClientHello reassembled, SNI extracted, no rule fired.
    AllowSni { sni: String, dcid: Vec<u8> },
    /// Initial decrypted and SNI matched a blocklist - the (sip, dip, port)
    /// 3-tuple should be dropped for 180 s.
    BlockSni {
        sni: String,
        matched_rule: String,
        dcid: Vec<u8>,
    },
    /// Initial decrypted but no SNI extension was present. The simulator's
    /// configurable policy decides whether to allow or escalate.
    NoSni { dcid: Vec<u8> },
    /// Anything that prevented decryption / parsing.
    Failed(String),
}

pub struct QuicInitialDetector {
    blocklist: super::super::data::sni_blocklist::SniBlocklist,
    drop_window: Duration,
    triples: std::cell::RefCell<Vec<(QuicTriple, Instant)>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct QuicTriple {
    pub client_ip: std::net::IpAddr,
    pub server_ip: std::net::IpAddr,
    pub server_port: u16,
}

impl Default for QuicInitialDetector {
    fn default() -> Self {
        Self {
            blocklist: super::super::data::sni_blocklist::SniBlocklist::default_circumvention(),
            drop_window: Duration::from_secs(180),
            triples: std::cell::RefCell::new(Vec::new()),
        }
    }
}

impl QuicInitialDetector {
    pub fn new(
        blocklist: super::super::data::sni_blocklist::SniBlocklist,
        drop_window: Duration,
    ) -> Self {
        Self {
            blocklist,
            drop_window,
            triples: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// Run the full pipeline on a raw QUIC Initial packet captured from the
    /// wire. The returned verdict tells the caller whether to drop the 3-tuple.
    pub fn inspect(&self, packet: &[u8], triple: Option<QuicTriple>) -> QuicInitialVerdict {
        if let Some(triple) = &triple {
            if self.is_dropped(triple) {
                return QuicInitialVerdict::BlockSni {
                    sni: String::from("<residual-drop>"),
                    matched_rule: String::from("<residual-3tuple>"),
                    dcid: Vec::new(),
                };
            }
        }
        if packet.len() < QUIC_MIN_INITIAL_SIZE {
            return QuicInitialVerdict::Failed(format!("{}", QuicInitialError::TooSmall));
        }
        let decrypted = match decrypt_initial_packet(packet) {
            Ok(d) => d,
            Err(e) => return QuicInitialVerdict::Failed(format!("{e}")),
        };
        let crypto = reassemble_crypto_stream(&decrypted.frames);
        let parsed_ch = match parse_tls_handshake_clienthello(&crypto) {
            Ok(rec) => rec,
            Err(e) => return QuicInitialVerdict::Failed(format!("{e}")),
        };
        self.classify_sni(parsed_ch.sni, decrypted.dcid, triple)
    }

    /// Inspect a sequence of Initial packets belonging to one connection,
    /// reassembling a ClientHello that is fragmented across several datagrams.
    /// The inspector only spends [`MAX_PARSE_PKT_NUM`] packets and reassembles
    /// at most [`MAX_CLIENT_HELLO_CHUNK_SIZE`] bytes; a ClientHello fragmented
    /// beyond either bound is never recovered (and thus escapes).
    pub fn inspect_multi(&self, packets: &[(Vec<u8>, Option<QuicTriple>)]) -> QuicInitialVerdict {
        if let Some((_, Some(triple))) = packets.first() {
            if self.is_dropped(triple) {
                return QuicInitialVerdict::BlockSni {
                    sni: String::from("<residual-drop>"),
                    matched_rule: String::from("<residual-3tuple>"),
                    dcid: Vec::new(),
                };
            }
        }
        let mut reassembler = QuicChloReassembler::default();
        let mut last_dcid = Vec::new();
        let mut last_triple = None;
        for (packet, triple) in packets {
            if packet.len() < QUIC_MIN_INITIAL_SIZE {
                return QuicInitialVerdict::Failed(format!("{}", QuicInitialError::TooSmall));
            }
            let decrypted = match decrypt_initial_packet(packet) {
                Ok(d) => d,
                Err(e) => return QuicInitialVerdict::Failed(format!("{e}")),
            };
            last_dcid = decrypted.dcid.clone();
            last_triple = triple.clone();
            let chunks: Vec<(u64, Vec<u8>)> = decrypted
                .frames
                .iter()
                .filter_map(|f| match f {
                    InitialFrame::Crypto { offset, data } => Some((*offset, data.clone())),
                    _ => None,
                })
                .collect();
            match reassembler.accept(&decrypted.dcid, &chunks) {
                ChloStatus::Complete(crypto) => {
                    let parsed_ch = match parse_tls_handshake_clienthello(&crypto) {
                        Ok(rec) => rec,
                        Err(e) => return QuicInitialVerdict::Failed(format!("{e}")),
                    };
                    return self.classify_sni(parsed_ch.sni, decrypted.dcid, triple.clone());
                }
                ChloStatus::Fragmented => continue,
                ChloStatus::BudgetExceeded => {
                    return QuicInitialVerdict::Failed(String::from(
                        "ClientHello fragmented beyond the inspection budget",
                    ));
                }
                ChloStatus::Unsupported => {
                    return QuicInitialVerdict::Failed(String::from(
                        "leading CRYPTO chunk is not a ClientHello",
                    ));
                }
            }
        }
        let _ = last_triple;
        // Ran out of packets without completing a ClientHello.
        QuicInitialVerdict::NoSni { dcid: last_dcid }
    }

    fn classify_sni(
        &self,
        sni: Option<String>,
        dcid: Vec<u8>,
        triple: Option<QuicTriple>,
    ) -> QuicInitialVerdict {
        let sni = match sni {
            Some(s) => s,
            None => return QuicInitialVerdict::NoSni { dcid },
        };
        if let Some(rule) = self.blocklist.matched_rule(&sni) {
            if let Some(triple) = triple {
                self.triples.borrow_mut().push((triple, Instant::now()));
            }
            QuicInitialVerdict::BlockSni {
                sni,
                matched_rule: rule,
                dcid,
            }
        } else {
            QuicInitialVerdict::AllowSni { sni, dcid }
        }
    }

    fn is_dropped(&self, triple: &QuicTriple) -> bool {
        let now = Instant::now();
        let mut triples = self.triples.borrow_mut();
        triples.retain(|(_, when)| now.duration_since(*when) <= self.drop_window);
        triples.iter().any(|(t, _)| t == triple)
    }

    pub fn drop_window(&self) -> Duration {
        self.drop_window
    }
}

/// A single Initial packet after header unprotection and AEAD decryption.
#[derive(Debug, Clone)]
pub struct DecryptedInitial {
    pub dcid: Vec<u8>,
    pub version: u32,
    pub frames: Vec<InitialFrame>,
}

/// Parse, unprotect and decrypt one Initial packet, returning its frames. The
/// Initial salt is selected from the packet's own version field so that
/// non-v1 (and gQUIC Q050/T050/T051) Initials decrypt correctly.
pub fn decrypt_initial_packet(packet: &[u8]) -> Result<DecryptedInitial, QuicInitialError> {
    let mut packet = packet.to_vec();
    let mut header = parse_protected_long_header(&packet)?;
    let keys = derive_client_initial_keys_for_version(&header.dcid, header.version)?;
    unprotect_header(&mut packet, &mut header, &keys)?;
    let payload = decrypt_payload(&packet, &header, &keys)?;
    let frames = parse_initial_frames(&payload)?;
    Ok(DecryptedInitial {
        dcid: header.dcid,
        version: header.version,
        frames,
    })
}

/// Status of a cross-datagram ClientHello reassembly attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChloStatus {
    /// A complete ClientHello handshake message was reconstructed.
    Complete(Vec<u8>),
    /// More Initial packets are needed; the ClientHello is still partial.
    Fragmented,
    /// The reassembly budget was exhausted before the ClientHello completed.
    BudgetExceeded,
    /// The leading CRYPTO byte is not a ClientHello handshake type.
    Unsupported,
}

/// Reassembles a ClientHello that is fragmented across several Initial packets.
/// CRYPTO chunks are written at their declared offsets (out-of-order tolerated)
/// into a single buffer; completion is detected once the buffer holds the full
/// handshake message indicated by its own 3-byte length field.
#[derive(Debug, Default)]
pub struct QuicChloReassembler {
    buffer: Vec<u8>,
    high_water: usize,
    packets_seen: usize,
}

impl QuicChloReassembler {
    /// Fold one packet's CRYPTO chunks into the reassembly buffer for `_dcid`.
    /// The `_dcid` argument keys the connection in callers that multiplex
    /// several handshakes through one reassembler instance per connection.
    pub fn accept(&mut self, _dcid: &[u8], chunks: &[(u64, Vec<u8>)]) -> ChloStatus {
        self.packets_seen += 1;
        if self.packets_seen > MAX_PARSE_PKT_NUM {
            return ChloStatus::BudgetExceeded;
        }
        for (offset, data) in chunks {
            let start = *offset as usize;
            let end = start + data.len();
            if end > MAX_CLIENT_HELLO_CHUNK_SIZE {
                return ChloStatus::BudgetExceeded;
            }
            if self.buffer.len() < end {
                self.buffer.resize(end, 0);
            }
            self.buffer[start..end].copy_from_slice(data);
            if end > self.high_water {
                self.high_water = end;
            }
        }
        if self.high_water < 4 {
            return ChloStatus::Fragmented;
        }
        if self.buffer[0] != 0x01 {
            return ChloStatus::Unsupported;
        }
        let hs_len = (usize::from(self.buffer[1]) << 16)
            | (usize::from(self.buffer[2]) << 8)
            | usize::from(self.buffer[3]);
        let needed = 4 + hs_len;
        if needed > MAX_CLIENT_HELLO_CHUNK_SIZE {
            return ChloStatus::BudgetExceeded;
        }
        if self.high_water >= needed {
            ChloStatus::Complete(self.buffer[..needed].to_vec())
        } else if self.packets_seen >= MAX_PARSE_PKT_NUM {
            ChloStatus::BudgetExceeded
        } else {
            ChloStatus::Fragmented
        }
    }
}

/// USENIX Security 2025 (Zohaib et al., *"Exposing and Circumventing SNI-based
/// QUIC Censorship of the Great Firewall of China"*) 5-tuple flow tracking key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuicFlowTuple {
    pub client_ip: std::net::IpAddr,
    pub client_port: u16,
    pub server_ip: std::net::IpAddr,
    pub server_port: u16,
}

impl QuicFlowTuple {
    pub fn triple(self) -> QuicTriple {
        QuicTriple {
            client_ip: self.client_ip,
            server_ip: self.server_ip,
            server_port: self.server_port,
        }
    }
}

/// Rolling deduplication window of the GFW's QUIC 5-tuple flow table (Zohaib
/// et al., USENIX Security 2025: only the first UDP datagram of a newly seen
/// 5-tuple within 60 s triggers Initial decryption).
pub const QUIC_FLOW_DEDUP_WINDOW: Duration = Duration::from_secs(60);

/// Outcome of the full USENIX'25 / PETS'26 QUIC censorship pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicPipelineVerdict {
    /// Skipped by the `UDP sport > dport` port heuristic (bypasses ~70% of UDP
    /// while still capturing >92% of client Initials — Zohaib et al. 2025).
    PortHeuristicBypass { client_port: u16, server_port: u16 },
    /// Skipped because this 5-tuple was already seen within the 60 s flow table
    /// deduplication window (GFW only decrypts the first datagram of a flow).
    FlowDedupBypass,
    /// Skipped because the GFW's Initial decryption hardware hit its per-window
    /// capacity ceiling (diurnal / flood overload bottleneck — USENIX'25).
    OverloadBypass { decrypts_in_window: usize },
    /// Initial packet was processed by the underlying [`QuicInitialDetector`].
    Inspected(QuicInitialVerdict),
}

/// Full USENIX Security 2025 + PETS 2026 (QUICstep) QUIC censorship pipeline:
/// port heuristic (`sport > dport`), 60-second 5-tuple deduplication, bounded
/// decryption capacity (overload modeling), and RFC 9001 Initial decryption.
pub struct QuicGfwPipeline {
    pub detector: QuicInitialDetector,
    pub enforce_sport_gt_dport: bool,
    pub dedup_window: Duration,
    /// Optional per-window decryption capacity cap (`None` = unlimited).
    pub max_decrypts_per_window: Option<usize>,
    seen_flows: std::cell::RefCell<std::collections::HashMap<QuicFlowTuple, Instant>>,
    budget_window_start: std::cell::Cell<Option<Instant>>,
    decrypts_used: std::cell::Cell<usize>,
}

impl Default for QuicGfwPipeline {
    fn default() -> Self {
        Self {
            detector: QuicInitialDetector::default(),
            enforce_sport_gt_dport: true,
            dedup_window: QUIC_FLOW_DEDUP_WINDOW,
            max_decrypts_per_window: None,
            seen_flows: std::cell::RefCell::new(std::collections::HashMap::new()),
            budget_window_start: std::cell::Cell::new(None),
            decrypts_used: std::cell::Cell::new(0),
        }
    }
}

impl QuicGfwPipeline {
    pub fn with_decrypt_budget(mut self, max_decrypts: usize) -> Self {
        self.max_decrypts_per_window = Some(max_decrypts);
        self
    }

    pub fn inspect_datagram(
        &self,
        packet: &[u8],
        flow: QuicFlowTuple,
        now: Instant,
    ) -> QuicPipelineVerdict {
        // Residual 3-tuple drop applies even before the port heuristic once a
        // (client_ip, server_ip, server_port) triple has been blocked (which is
        // why PETS 2026 QUICstep connection migration must either change the
        // server endpoint or evade the initial trigger).
        let triple = flow.triple();
        if self.detector.is_dropped(&triple) {
            return QuicPipelineVerdict::Inspected(QuicInitialVerdict::BlockSni {
                sni: String::from("<residual-drop>"),
                matched_rule: String::from("<residual-3tuple>"),
                dcid: Vec::new(),
            });
        }

        // Stage 1: USENIX'25 UDP sport > dport heuristic.
        if self.enforce_sport_gt_dport && flow.client_port <= flow.server_port {
            return QuicPipelineVerdict::PortHeuristicBypass {
                client_port: flow.client_port,
                server_port: flow.server_port,
            };
        }

        // Stage 2: 60-second 5-tuple first-datagram-only deduplication.
        {
            let mut seen = self.seen_flows.borrow_mut();
            seen.retain(|_, ts| now.saturating_duration_since(*ts) < self.dedup_window);
            if seen.contains_key(&flow) {
                return QuicPipelineVerdict::FlowDedupBypass;
            }
            seen.insert(flow, now);
        }

        // Stage 3: Decryption-engine hardware capacity check (USENIX'25 overload).
        // Replenish the per-window counter once `dedup_window` elapses so overload
        // sheds traffic only during the active burst window rather than forever.
        match self.budget_window_start.get() {
            Some(start) if now.saturating_duration_since(start) >= self.dedup_window => {
                self.budget_window_start.set(Some(now));
                self.decrypts_used.set(0);
            }
            None => {
                self.budget_window_start.set(Some(now));
            }
            Some(_) => {}
        }
        let used = self.decrypts_used.get();
        if let Some(cap) = self.max_decrypts_per_window {
            if used >= cap {
                return QuicPipelineVerdict::OverloadBypass {
                    decrypts_in_window: used,
                };
            }
        }
        self.decrypts_used.set(used + 1);

        // Stage 4: RFC 9001 Initial decryption + SNI blocklist.
        QuicPipelineVerdict::Inspected(self.detector.inspect(packet, Some(triple)))
    }
}

/// Crypto stream parser: TLS ClientHello carried inside QUIC Initial does *not*
/// have the outer 5-byte TLS record header (the Crypto-frame payload is the
/// handshake message starting at type=0x01). We add a synthetic TLS record
/// header so we can reuse the standard ClientHello parser.
fn parse_tls_handshake_clienthello(
    crypto: &[u8],
) -> Result<super::sni_filter::ParsedClientHello, QuicInitialError> {
    if crypto.len() < 4 {
        return Err(QuicInitialError::IncompleteClientHello);
    }
    if crypto[0] != 0x01 {
        return Err(QuicInitialError::IncompleteClientHello);
    }
    let hs_len = (u32::from(crypto[1]) << 16) | (u32::from(crypto[2]) << 8) | u32::from(crypto[3]);
    let needed = 4 + hs_len as usize;
    if crypto.len() < needed {
        return Err(QuicInitialError::IncompleteClientHello);
    }
    let mut wrapped = Vec::with_capacity(5 + needed);
    wrapped.push(super::sni_filter::TLS_CONTENT_HANDSHAKE);
    wrapped.extend_from_slice(&[0x03, 0x03]);
    wrapped.extend_from_slice(&(needed as u16).to_be_bytes());
    wrapped.extend_from_slice(&crypto[..needed]);
    Ok(parse_client_hello(&wrapped)?)
}

// ---------------------- Test-only encryption helper ----------------------

/// Construct a QUIC v1 Initial packet that wraps a single Crypto frame holding
/// `handshake_bytes` (a TLS ClientHello handshake message starting at type=0x01,
/// NOT a TLS record). Pads to `total_len`. Returns the encrypted packet.
///
/// Available only via tests; this is the encryption inverse of the detector and
/// is what red-team scenarios use to feed the simulator. Real GFW deployments
/// do not need to encrypt - they only decrypt.
#[cfg(test)]
pub(crate) fn build_test_initial_packet(
    dcid: &[u8],
    scid: &[u8],
    handshake_bytes: &[u8],
    packet_number: u32,
    total_len: usize,
) -> Result<Vec<u8>, QuicInitialError> {
    build_test_initial_packet_ext(
        dcid,
        scid,
        handshake_bytes,
        0,
        packet_number,
        total_len,
        QUIC_VERSION_V1,
    )
}

/// Like [`build_test_initial_packet`] but lets a test choose the CRYPTO-frame
/// offset (to fragment a ClientHello across packets) and the QUIC version.
#[cfg(test)]
pub(crate) fn build_test_initial_packet_ext(
    dcid: &[u8],
    scid: &[u8],
    handshake_bytes: &[u8],
    crypto_offset: u64,
    packet_number: u32,
    total_len: usize,
    version: u32,
) -> Result<Vec<u8>, QuicInitialError> {
    use aes_gcm::aead::Aead as AeadEnc;

    let keys = derive_client_initial_keys_for_version(dcid, version)?;

    // Construct unprotected header (without packet number length set yet).
    let mut header = Vec::new();
    let pn_len = 4_usize; // always 4 bytes for simplicity
    header.push(0xc0 | ((pn_len - 1) as u8));
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    header.extend_from_slice(&encode_varint(0)); // token_len = 0

    let mut frames = Vec::new();
    frames.push(0x06); // CRYPTO
    frames.extend_from_slice(&encode_varint(crypto_offset)); // offset
    frames.extend_from_slice(&encode_varint(handshake_bytes.len() as u64));
    frames.extend_from_slice(handshake_bytes);

    let header_overhead = header.len();
    let varint_max_size = 2; // assume length fits in 2-byte varint (<=16383)
    let auth_tag = 16;
    let bare = header_overhead + varint_max_size + pn_len + frames.len() + auth_tag;
    let pad = total_len.saturating_sub(bare);
    let mut padded_payload = frames;
    padded_payload.extend(std::iter::repeat_n(0_u8, pad));
    let payload_plus_pn_plus_tag = padded_payload.len() + pn_len + auth_tag;
    if payload_plus_pn_plus_tag > 16383 {
        return Err(QuicInitialError::BadLength);
    }
    let mut varint_two = (payload_plus_pn_plus_tag as u16).to_be_bytes();
    varint_two[0] |= 0x40;
    header.extend_from_slice(&varint_two);
    header.extend_from_slice(&packet_number.to_be_bytes());
    let aad = header.clone();

    // Encrypt payload.
    let mut nonce_bytes = keys.iv;
    let off = nonce_bytes.len() - 8;
    // Promote pn to u64 BE for nonce XOR.
    let pn_full_be = (packet_number as u64).to_be_bytes();
    for (i, b) in pn_full_be.iter().enumerate() {
        nonce_bytes[off + i] ^= b;
    }
    let cipher = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| QuicInitialError::Aead)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &padded_payload,
                aad: &aad,
            },
        )
        .map_err(|_| QuicInitialError::Aead)?;

    // Build the full packet (still unprotected).
    let mut packet = aad;
    packet.extend_from_slice(&ciphertext);

    // Apply header protection.
    let pn_offset = packet.len() - pn_len - ciphertext.len();
    let sample_start = pn_offset + 4;
    let mut sample = [0_u8; 16];
    sample.copy_from_slice(&packet[sample_start..sample_start + 16]);
    let mask = hp_mask(&keys.hp, &sample);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfw_sim::fixtures::synthetic_tls13_client_hello;

    #[test]
    fn varint_round_trip_within_each_class() {
        for value in [0_u64, 63, 64, 16383, 16384, 1 << 29, 1 << 30, (1 << 62) - 1] {
            let encoded = encode_varint(value);
            let (decoded, n) = read_varint(&encoded).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(n, encoded.len());
        }
    }

    #[test]
    fn rfc9001_initial_keys_match_appendix_a() {
        // From RFC 9001 Appendix A.1:
        //   initial_secret = ebf8fa56f12931b9f1d63cfdb9a9b1d6
        //                    2acd00c8c8c75e2c66c80ad8e6ed3cf3
        //   client_initial_secret = c00cf151ca5be075ed0ebfb5c80323c4
        //                           2d6b7db67881289af4008f1f6c357aea
        //   key = 1f369613dd76d5467730efcbe3b1a22d
        //   iv  = fa044b2f42a3fd3b46fb255c
        //   hp  = 9f50449e04a0e810283a1e9933adedd2
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = derive_client_initial_keys_v2(&dcid).unwrap();
        let key_hex: String = keys.key.iter().map(|b| format!("{:02x}", b)).collect();
        let iv_hex: String = keys.iv.iter().map(|b| format!("{:02x}", b)).collect();
        let hp_hex: String = keys.hp.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(key_hex, "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(iv_hex, "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hp_hex, "9f50449e04a0e810283a1e9933adedd2");
    }

    fn build_parallax_initial_packet(sni: &str) -> (Vec<u8>, Vec<u8>) {
        let record = synthetic_tls13_client_hello(sni, 13);
        // Strip the 5-byte TLS record header to get the handshake message.
        let handshake = record[5..].to_vec();
        let dcid = b"01234567";
        let packet = build_test_initial_packet(dcid, b"abcd", &handshake, 0, 1200).unwrap();
        (packet, dcid.to_vec())
    }

    #[test]
    fn detector_extracts_sni_from_self_encrypted_initial() {
        let (packet, dcid) = build_parallax_initial_packet("cloudflare.com");
        let det = QuicInitialDetector::default();
        match det.inspect(&packet, None) {
            QuicInitialVerdict::AllowSni {
                sni,
                dcid: out_dcid,
            } => {
                assert_eq!(sni, "cloudflare.com");
                assert_eq!(out_dcid, dcid);
            }
            other => panic!("expected AllowSni, got {other:?}"),
        }
    }

    #[test]
    fn detector_blocks_known_circumvention_sni_inside_initial() {
        let (packet, _) = build_parallax_initial_packet("relay7.shadowsocks.io");
        let det = QuicInitialDetector::default();
        match det.inspect(&packet, None) {
            QuicInitialVerdict::BlockSni {
                sni, matched_rule, ..
            } => {
                assert_eq!(sni, "relay7.shadowsocks.io");
                assert_eq!(matched_rule, "*.shadowsocks.io");
            }
            other => panic!("expected BlockSni, got {other:?}"),
        }
    }

    #[test]
    fn invalid_long_header_returns_failed() {
        let det = QuicInitialDetector::default();
        match det.inspect(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06], None) {
            QuicInitialVerdict::Failed(_) => {}
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn draft_version_is_inferred() {
        assert_eq!(draft_version(0xff00_001d), Some(29));
        assert_eq!(draft_version(0xff00_0016), Some(22));
        assert_eq!(draft_version(0x0a0a_0a0a), Some(29));
        assert_eq!(draft_version(QUIC_VERSION_V1), None);
    }

    #[test]
    fn salt_table_covers_supported_versions_and_rejects_v2() {
        assert!(salt_for_version(QUIC_VERSION_V1).is_some());
        assert!(salt_for_version(QUIC_VERSION_GQUIC_Q050).is_some());
        assert!(salt_for_version(QUIC_VERSION_GQUIC_T050).is_some());
        assert!(salt_for_version(QUIC_VERSION_GQUIC_T051).is_some());
        assert!(salt_for_version(0xff00_0019).is_some()); // draft-25
                                                          // QUIC v2 has no Initial salt the inspector can key.
        assert!(salt_for_version(QUIC_VERSION_V2).is_none());
    }

    #[test]
    fn quic_v2_initial_is_unsupported() {
        let record = synthetic_tls13_client_hello("cloudflare.com", 13);
        let handshake = record[5..].to_vec();
        // Build a v1 packet, then rewrite the version bytes to QUIC v2. The
        // inspector must reject it rather than mis-decrypt.
        let mut packet = build_test_initial_packet(b"01234567", b"abcd", &handshake, 0, 1200)
            .expect("build packet");
        packet[1..5].copy_from_slice(&QUIC_VERSION_V2.to_be_bytes());
        let det = QuicInitialDetector::default();
        match det.inspect(&packet, None) {
            QuicInitialVerdict::Failed(msg) => assert!(msg.contains("unsupported")),
            other => panic!("expected Failed(unsupported), got {other:?}"),
        }
    }

    #[test]
    fn sub_1200_initial_is_rejected() {
        let record = synthetic_tls13_client_hello("cloudflare.com", 13);
        let handshake = record[5..].to_vec();
        let packet =
            build_test_initial_packet(b"01234567", b"abcd", &handshake, 0, 800).expect("build");
        assert!(packet.len() < QUIC_MIN_INITIAL_SIZE);
        let det = QuicInitialDetector::default();
        match det.inspect(&packet, None) {
            QuicInitialVerdict::Failed(msg) => assert!(msg.contains("1200")),
            other => panic!("expected Failed(too small), got {other:?}"),
        }
    }

    #[test]
    fn reserved_bits_set_is_rejected() {
        let record = synthetic_tls13_client_hello("cloudflare.com", 13);
        let handshake = record[5..].to_vec();
        let mut packet = build_test_initial_packet(b"01234567", b"abcd", &handshake, 0, 1200)
            .expect("build packet");
        // Re-derive keys, recover the HP mask, and flip a reserved bit under
        // protection so the unprotected first byte carries a reserved-bit set.
        let header = parse_protected_long_header(&packet).unwrap();
        let keys = derive_client_initial_keys_v2(&header.dcid).unwrap();
        let sample_start = header.packet_number_offset + 4;
        let mut sample = [0_u8; 16];
        sample.copy_from_slice(&packet[sample_start..sample_start + 16]);
        let mask = hp_mask(&keys.hp, &sample);
        // Current protected low nibble unmasks to the real first byte; inject a
        // reserved bit (0x08) into the to-be-unprotected value.
        packet[0] ^= 0x08;
        let _ = mask;
        let det = QuicInitialDetector::default();
        match det.inspect(&packet, None) {
            QuicInitialVerdict::Failed(msg) => {
                assert!(msg.contains("reserved") || msg.contains("authentication"))
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn cross_packet_clienthello_is_reassembled() {
        // Split a ClientHello handshake message into two CRYPTO fragments
        // carried by two separate Initial packets.
        let record = synthetic_tls13_client_hello("relay7.shadowsocks.io", 13);
        let handshake = record[5..].to_vec();
        let split = handshake.len() / 2;
        let (a, b) = handshake.split_at(split);
        let dcid = b"01234567";
        let p1 = build_test_initial_packet_ext(dcid, b"abcd", a, 0, 0, 1200, QUIC_VERSION_V1)
            .expect("p1");
        let p2 =
            build_test_initial_packet_ext(dcid, b"abcd", b, split as u64, 1, 1200, QUIC_VERSION_V1)
                .expect("p2");
        let det = QuicInitialDetector::default();
        match det.inspect_multi(&[(p1, None), (p2, None)]) {
            QuicInitialVerdict::BlockSni { sni, .. } => {
                assert_eq!(sni, "relay7.shadowsocks.io")
            }
            other => panic!("expected BlockSni from reassembly, got {other:?}"),
        }
    }

    #[test]
    fn clienthello_fragmented_beyond_budget_escapes() {
        // Four single-byte CRYPTO fragments exceed the 3-packet budget before
        // the ClientHello can complete: it escapes inspection.
        let record = synthetic_tls13_client_hello("relay7.shadowsocks.io", 13);
        let handshake = record[5..].to_vec();
        let dcid = b"01234567";
        let mut packets = Vec::new();
        let chunk = handshake.len() / 4 + 1;
        for (i, frag) in handshake.chunks(chunk).enumerate() {
            let p = build_test_initial_packet_ext(
                dcid,
                b"abcd",
                frag,
                (i * chunk) as u64,
                i as u32,
                1200,
                QUIC_VERSION_V1,
            )
            .expect("frag packet");
            packets.push((p, None));
        }
        assert!(packets.len() >= 4);
        let det = QuicInitialDetector::default();
        match det.inspect_multi(&packets) {
            QuicInitialVerdict::Failed(msg) => assert!(msg.contains("budget")),
            other => panic!("expected budget-exceeded escape, got {other:?}"),
        }
    }

    #[test]
    fn usenix25_quic_pipeline_enforces_sport_gt_dport_and_dedup_and_overload() {
        use std::net::{IpAddr, Ipv4Addr};

        let (blocked_pkt, _) = build_parallax_initial_packet("relay7.shadowsocks.io");
        let (clean_pkt, _) = build_parallax_initial_packet("cloudflare.com");
        let now = Instant::now();
        let cip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        let sip = IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229));

        // 1) sport <= dport skips Initial decryption (USENIX'25 port heuristic).
        let pipe = QuicGfwPipeline::default();
        let low_port = QuicFlowTuple {
            client_ip: cip,
            client_port: 400,
            server_ip: sip,
            server_port: 443,
        };
        assert_eq!(
            pipe.inspect_datagram(&blocked_pkt, low_port, now),
            QuicPipelineVerdict::PortHeuristicBypass {
                client_port: 400,
                server_port: 443
            }
        );

        // 2) First datagram on a new 5-tuple with sport > dport is decrypted;
        //    a second datagram on the SAME 5-tuple within 60 s hits FlowDedupBypass.
        let flow1 = QuicFlowTuple {
            client_ip: cip,
            client_port: 50001,
            server_ip: sip,
            server_port: 443,
        };
        assert!(matches!(
            pipe.inspect_datagram(&clean_pkt, flow1, now),
            QuicPipelineVerdict::Inspected(QuicInitialVerdict::AllowSni { .. })
        ));
        assert_eq!(
            pipe.inspect_datagram(&blocked_pkt, flow1, now + Duration::from_secs(5)),
            QuicPipelineVerdict::FlowDedupBypass
        );

        // 3) Decryption-engine overload sheds subsequent Initials (USENIX'25).
        let overloaded = QuicGfwPipeline::default().with_decrypt_budget(1);
        let flow_a = QuicFlowTuple {
            client_ip: cip,
            client_port: 51000,
            server_ip: sip,
            server_port: 443,
        };
        let flow_b = QuicFlowTuple {
            client_ip: cip,
            client_port: 51001,
            server_ip: sip,
            server_port: 443,
        };
        assert!(matches!(
            overloaded.inspect_datagram(&clean_pkt, flow_a, now),
            QuicPipelineVerdict::Inspected(QuicInitialVerdict::AllowSni { .. })
        ));
        assert_eq!(
            overloaded.inspect_datagram(&blocked_pkt, flow_b, now),
            QuicPipelineVerdict::OverloadBypass {
                decrypts_in_window: 1
            }
        );

        // 4) Once the window expires, decryption budget replenishes so a fresh
        //    blocked-SNI flow is inspected and blocked again.
        let flow_c = QuicFlowTuple {
            client_ip: cip,
            client_port: 51002,
            server_ip: sip,
            server_port: 443,
        };
        assert!(matches!(
            overloaded.inspect_datagram(&blocked_pkt, flow_c, now + QUIC_FLOW_DEDUP_WINDOW),
            QuicPipelineVerdict::Inspected(QuicInitialVerdict::BlockSni { .. })
        ));
    }
}
