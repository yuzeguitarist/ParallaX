//! QUIC packet protection (AEAD) and header protection (RFC 9001 §5.3 / §5.4),
//! plus the per-direction / per-space key aggregates the engine and transport
//! pass around.
//!
//! These are ParallaX-owned types with inherent methods used directly by the
//! hand-written transport's packet/header protection. Packet AEAD and header
//! protection each reuse an AWS-LC key context for the lifetime of the key.

use aws_lc_rs::aead::{
    quic, Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use zeroize::{Zeroize, Zeroizing};

use super::suite::CipherSuite;
use super::QuicTlsError;

/// AEAD tag length for every supported suite (RFC 9001 §5.3).
pub const AEAD_TAG_LEN: usize = 16;
/// QUIC AEAD nonce / IV length (RFC 9001 §5.3).
const IV_LEN: usize = 12;
/// Scratch covers MTU-sized packets without allocating.
const PACKET_OPEN_STACK_LEN: usize = 1536;
/// Header-protection sample length for every supported suite (RFC 9001 §5.4.2).
const SAMPLE_LEN: usize = 16;
/// Header-protection mask length actually consumed (1 first-byte + up to 4 PN).
const MASK_LEN: usize = 5;

/// A generic local/remote pair (mirrors quinn-proto's `crypto::KeyPair`).
pub struct KeyPair<T> {
    /// Key that protects outbound packets.
    pub local: T,
    /// Key that unprotects inbound packets.
    pub remote: T,
}

/// One direction's full protection key set for a packet-number space.
pub struct DirectionalKeys {
    pub packet: PacketKey,
    pub header: HeaderProtectionKey,
}

impl DirectionalKeys {
    /// Derive `quic key`/`quic iv`/`quic hp` from a traffic `secret` (RFC 9001
    /// §5.1). The same secret feeds both the packet AEAD and the header
    /// protection.
    pub(crate) fn from_secret(suite: CipherSuite, secret: &[u8]) -> Result<Self, QuicTlsError> {
        Ok(Self {
            packet: PacketKey::from_secret(suite, secret)?,
            header: HeaderProtectionKey::from_secret(suite, secret)?,
        })
    }
}

/// Both directions' keys for one packet-number space (Initial / Handshake / 1-RTT).
pub struct Keys {
    pub local: DirectionalKeys,
    pub remote: DirectionalKeys,
}

/// Packet-protection AEAD key for one direction of one packet-number space.
///
/// The derived `quic key` bytes are wiped after initializing the AWS-LC context.
/// AWS-LC's default allocator wipes the context before freeing it. The QUIC
/// packet number is supplied per call and folded into the nonce as
/// `iv XOR pad(pn)`.
pub struct PacketKey {
    suite: CipherSuite,
    cipher: LessSafeKey,
    iv: [u8; IV_LEN],
}

impl PacketKey {
    pub(crate) fn from_secret(suite: CipherSuite, secret: &[u8]) -> Result<Self, QuicTlsError> {
        let key =
            Zeroizing::new(suite.hkdf_expand_label(secret, "quic key", &[], suite.key_len())?);
        let iv_vec = Zeroizing::new(suite.hkdf_expand_label(secret, "quic iv", &[], IV_LEN)?);
        let mut iv = [0_u8; IV_LEN];
        iv.copy_from_slice(&iv_vec);
        let algorithm = match suite {
            CipherSuite::Aes128GcmSha256 => &AES_128_GCM,
            CipherSuite::Aes256GcmSha384 => &AES_256_GCM,
            CipherSuite::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        };
        let cipher = UnboundKey::new(algorithm, &key)
            .map(LessSafeKey::new)
            .map_err(|_| QuicTlsError::Crypto("failed to initialize QUIC packet AEAD".into()))?;
        Ok(Self { suite, cipher, iv })
    }

    /// AEAD tag length (always 16).
    pub fn tag_len(&self) -> usize {
        AEAD_TAG_LEN
    }

    /// RFC 9001 §6.6 confidentiality limit (max packets before a forced key
    /// update): 2^23 for AES-GCM, effectively unlimited for ChaCha20-Poly1305.
    pub fn confidentiality_limit(&self) -> u64 {
        match self.suite {
            CipherSuite::Aes128GcmSha256 | CipherSuite::Aes256GcmSha384 => 1 << 23,
            CipherSuite::ChaCha20Poly1305Sha256 => u64::MAX,
        }
    }

    /// RFC 9001 §6.6 integrity limit (max forged packets tolerated): 2^52 for
    /// AES-GCM, 2^36 for ChaCha20-Poly1305.
    pub fn integrity_limit(&self) -> u64 {
        match self.suite {
            CipherSuite::Aes128GcmSha256 | CipherSuite::Aes256GcmSha384 => 1 << 52,
            CipherSuite::ChaCha20Poly1305Sha256 => 1 << 36,
        }
    }

    /// Nonce = `iv XOR pad(pn)` (RFC 9001 §5.3): the 64-bit packet number is
    /// written big-endian into the low 8 bytes of the 12-byte IV.
    fn nonce(&self, packet_number: u64) -> [u8; IV_LEN] {
        let mut nonce = self.iv;
        let pn = packet_number.to_be_bytes();
        for (dst, src) in nonce[IV_LEN - 8..].iter_mut().zip(pn) {
            *dst ^= src;
        }
        nonce
    }

    /// Seal in place. `buf` is `[plaintext .. | AEAD_TAG_LEN reserved]`; on return
    /// the plaintext region is ciphertext and the trailing region holds the tag.
    /// `header` is the unprotected packet header (the AEAD AAD).
    pub fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        buf: &mut [u8],
    ) -> Result<(), QuicTlsError> {
        if buf.len() < AEAD_TAG_LEN {
            return Err(QuicTlsError::Crypto(
                "packet buffer shorter than tag".into(),
            ));
        }
        let split = buf.len() - AEAD_TAG_LEN;
        let (plaintext, tag_out) = buf.split_at_mut(split);
        let nonce = Nonce::assume_unique_for_key(self.nonce(packet_number));
        let tag = self
            .cipher
            .seal_in_place_separate_tag(nonce, Aad::from(header), plaintext)
            .map_err(|_| QuicTlsError::Crypto("AEAD seal failed".into()))?;
        tag_out.copy_from_slice(tag.as_ref());
        Ok(())
    }

    /// Open in place. `buf` is `[ciphertext | AEAD_TAG_LEN tag]`; on success the
    /// returned slice is the decrypted plaintext (the leading region of `buf`).
    /// On failure the input buffer remains intact.
    pub fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a [u8], QuicTlsError> {
        if buf.len() < AEAD_TAG_LEN {
            return Err(QuicTlsError::alert(
                super::ALERT_BAD_RECORD_MAC,
                "packet shorter than AEAD tag",
            ));
        }
        let pt_len = buf.len() - AEAD_TAG_LEN;
        let nonce = Nonce::assume_unique_for_key(self.nonce(packet_number));
        let (ciphertext, tag) = buf.split_at_mut(pt_len);
        // AWS-LC can write to its output before authentication succeeds.
        // Publish plaintext to the caller only after the tag is verified.
        let mut stack;
        let mut heap;
        let output = if pt_len <= PACKET_OPEN_STACK_LEN {
            stack = [0_u8; PACKET_OPEN_STACK_LEN];
            &mut stack[..pt_len]
        } else {
            heap = vec![0_u8; pt_len];
            &mut heap[..]
        };
        let opened =
            self.cipher
                .open_separate_gather(nonce, Aad::from(header), ciphertext, tag, output);
        if opened.is_ok() {
            ciphertext.copy_from_slice(output);
        }
        output.zeroize();
        opened.map_err(|_| QuicTlsError::alert(super::ALERT_BAD_RECORD_MAC, "AEAD open failed"))?;
        Ok(ciphertext)
    }
}

impl Drop for PacketKey {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

/// Header-protection key for one direction of one packet-number space.
///
/// Holds the AWS-LC mask cipher at a stable heap address so its expanded key
/// does not enlarge the connection's inline state. The header-protection key
/// persists through 1-RTT key updates (RFC 9001 §6).
pub struct HeaderProtectionKey {
    cipher: Box<quic::HeaderProtectionKey>,
}

impl HeaderProtectionKey {
    pub(crate) fn from_secret(suite: CipherSuite, secret: &[u8]) -> Result<Self, QuicTlsError> {
        let key =
            Zeroizing::new(suite.hkdf_expand_label(secret, "quic hp", &[], suite.key_len())?);
        let algorithm = match suite {
            CipherSuite::Aes128GcmSha256 => &quic::AES_128,
            CipherSuite::Aes256GcmSha384 => &quic::AES_256,
            CipherSuite::ChaCha20Poly1305Sha256 => &quic::CHACHA20,
        };
        let cipher = quic::HeaderProtectionKey::new(algorithm, &key).map_err(|_| {
            QuicTlsError::Crypto("failed to initialize QUIC header protection".into())
        })?;
        Ok(Self {
            cipher: Box::new(cipher),
        })
    }

    /// Header-protection sample length (16 for every supported suite).
    pub fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }

    /// Compute the 5-byte header-protection mask from the 16-byte `sample`.
    fn mask(&self, sample: &[u8]) -> Result<[u8; MASK_LEN], QuicTlsError> {
        self.cipher.new_mask(sample).map_err(|_| {
            QuicTlsError::Crypto("failed to compute QUIC header-protection mask".into())
        })
    }

    /// Apply header protection to an outbound packet (RFC 9001 §5.4.1). `pn_offset`
    /// is the byte offset of the packet-number field; the packet number must still
    /// be plaintext.
    pub fn encrypt_header(&self, pn_offset: usize, packet: &mut [u8]) -> Result<(), QuicTlsError> {
        let (first_mask, pn_mask, first_bits) = self.header_mask(pn_offset, packet)?;
        // PN length is read from the (still-plaintext) first byte before masking.
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        packet[0] ^= first_mask & first_bits;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= pn_mask[i];
        }
        Ok(())
    }

    /// Remove header protection from an inbound packet (RFC 9001 §5.4.1).
    /// Unmasks the first byte first to recover the packet-number length, then
    /// unmasks exactly that many packet-number bytes.
    pub fn decrypt_header(&self, pn_offset: usize, packet: &mut [u8]) -> Result<(), QuicTlsError> {
        let (first_mask, pn_mask, first_bits) = self.header_mask(pn_offset, packet)?;
        packet[0] ^= first_mask & first_bits;
        let pn_len = ((packet[0] & 0x03) as usize) + 1;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= pn_mask[i];
        }
        Ok(())
    }

    /// Shared mask derivation for encrypt/decrypt: returns
    /// `(first_byte_mask, pn_mask[..4], first_byte_bit_mask)`. The first-byte bit
    /// mask is 0x0f for long headers and 0x1f for short headers (RFC 9001 §5.4.1).
    fn header_mask(
        &self,
        pn_offset: usize,
        packet: &[u8],
    ) -> Result<(u8, [u8; 4], u8), QuicTlsError> {
        let sample = packet
            .get(pn_offset..)
            .and_then(|tail| tail.get(4..4 + SAMPLE_LEN))
            .ok_or_else(|| {
                QuicTlsError::alert(
                    super::ALERT_DECODE_ERROR,
                    "packet too short for header-protection sample",
                )
            })?;
        let mask = self.mask(sample)?;
        let first_bits = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let pn_mask = [mask[1], mask[2], mask[3], mask[4]];
        Ok((mask[0], pn_mask, first_bits))
    }
}

#[cfg(test)]
mod tests {
    use chacha20::ChaChaCore;
    use chacha20poly1305::aead::AeadInPlace;
    use chacha20poly1305::ChaCha20Poly1305;
    use cipher::{
        consts::U10, generic_array::GenericArray, BlockEncrypt, KeyInit, KeyIvInit,
        StreamCipherCore, StreamCipherSeekCore,
    };

    use super::*;

    // Keep the RustCrypto reference independent of the cached AWS-LC context.
    struct LegacyPacketKey {
        suite: CipherSuite,
        key: Zeroizing<Vec<u8>>,
        iv: [u8; IV_LEN],
    }

    impl LegacyPacketKey {
        fn from_secret(suite: CipherSuite, secret: &[u8]) -> Self {
            let key = Zeroizing::new(
                suite
                    .hkdf_expand_label(secret, "quic key", &[], suite.key_len())
                    .unwrap(),
            );
            let iv = suite
                .hkdf_expand_label(secret, "quic iv", &[], IV_LEN)
                .unwrap()
                .try_into()
                .unwrap();
            Self { suite, key, iv }
        }

        fn nonce(&self, packet_number: u64) -> [u8; IV_LEN] {
            let padded = u128::from(packet_number).to_be_bytes();
            std::array::from_fn(|i| self.iv[i] ^ padded[i + 4])
        }
    }

    fn legacy_encrypt(
        key: &LegacyPacketKey,
        packet_number: u64,
        header: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, QuicTlsError> {
        if buf.len() < AEAD_TAG_LEN {
            return Err(QuicTlsError::Crypto(
                "packet buffer shorter than tag".into(),
            ));
        }
        let split = buf.len() - AEAD_TAG_LEN;
        let (plaintext, tag_out) = buf.split_at_mut(split);
        let nonce = GenericArray::from_slice(&key.nonce(packet_number)[..]).to_owned();
        let aead_err = || QuicTlsError::Crypto("AEAD seal failed".into());
        let tag = match key.suite {
            CipherSuite::Aes128GcmSha256 => aes_gcm::Aes128Gcm::new_from_slice(&key.key)
                .map_err(|_| aead_err())?
                .encrypt_in_place_detached(&nonce, header, plaintext)
                .map_err(|_| aead_err())?,
            CipherSuite::Aes256GcmSha384 => aes_gcm::Aes256Gcm::new_from_slice(&key.key)
                .map_err(|_| aead_err())?
                .encrypt_in_place_detached(&nonce, header, plaintext)
                .map_err(|_| aead_err())?,
            CipherSuite::ChaCha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&key.key)
                .map_err(|_| aead_err())?
                .encrypt_in_place_detached(&nonce, header, plaintext)
                .map_err(|_| aead_err())?,
        };
        tag_out.copy_from_slice(&tag);
        Ok(split)
    }

    fn current_encrypt(
        key: &PacketKey,
        packet_number: u64,
        header: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, QuicTlsError> {
        key.encrypt_in_place(packet_number, header, buf)?;
        Ok(buf.len() - AEAD_TAG_LEN)
    }

    fn legacy_decrypt(
        key: &LegacyPacketKey,
        packet_number: u64,
        header: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, QuicTlsError> {
        if buf.len() < AEAD_TAG_LEN {
            return Err(QuicTlsError::alert(
                super::super::ALERT_BAD_RECORD_MAC,
                "packet shorter than AEAD tag",
            ));
        }
        let pt_len = buf.len() - AEAD_TAG_LEN;
        let nonce = GenericArray::from_slice(&key.nonce(packet_number)[..]).to_owned();
        let aead_err =
            || QuicTlsError::alert(super::super::ALERT_BAD_RECORD_MAC, "AEAD open failed");
        let (ciphertext, tag) = buf.split_at_mut(pt_len);
        let tag = GenericArray::from_slice(tag);
        match key.suite {
            CipherSuite::Aes128GcmSha256 => aes_gcm::Aes128Gcm::new_from_slice(&key.key)
                .map_err(|_| aead_err())?
                .decrypt_in_place_detached(&nonce, header, ciphertext, tag)
                .map_err(|_| aead_err())?,
            CipherSuite::Aes256GcmSha384 => aes_gcm::Aes256Gcm::new_from_slice(&key.key)
                .map_err(|_| aead_err())?
                .decrypt_in_place_detached(&nonce, header, ciphertext, tag)
                .map_err(|_| aead_err())?,
            CipherSuite::ChaCha20Poly1305Sha256 => ChaCha20Poly1305::new_from_slice(&key.key)
                .map_err(|_| aead_err())?
                .decrypt_in_place_detached(&nonce, header, ciphertext, tag)
                .map_err(|_| aead_err())?,
        }
        Ok(pt_len)
    }

    fn current_decrypt(
        key: &PacketKey,
        packet_number: u64,
        header: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, QuicTlsError> {
        key.decrypt_in_place(packet_number, header, buf)
            .map(|plaintext| plaintext.len())
    }

    fn reference_mask(suite: CipherSuite, key: &[u8], sample: &[u8]) -> [u8; MASK_LEN] {
        let mut mask = [0; MASK_LEN];
        match suite {
            CipherSuite::Aes128GcmSha256 => {
                let cipher = aes::Aes128::new(GenericArray::from_slice(key));
                let mut block = *GenericArray::from_slice(sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..MASK_LEN]);
            }
            CipherSuite::Aes256GcmSha384 => {
                let cipher = aes::Aes256::new(GenericArray::from_slice(key));
                let mut block = *GenericArray::from_slice(sample);
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..MASK_LEN]);
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
                let nonce = GenericArray::from_slice(&sample[4..16]);
                let mut cipher = ChaChaCore::<U10>::new(GenericArray::from_slice(key), nonce);
                let mut block = cipher::Block::<ChaChaCore<U10>>::default();
                cipher.set_block_pos(counter);
                cipher.write_keystream_block(&mut block);
                mask.copy_from_slice(&block[..MASK_LEN]);
            }
        }
        mask
    }

    #[test]
    fn packet_protection_matches_full_aes_bytes_errors_and_failed_buffers() {
        let header = b"\xc3header-bytes";
        for suite in [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::ChaCha20Poly1305Sha256,
        ] {
            let secret = vec![0x42; suite.hash_len()];
            let key = PacketKey::from_secret(suite, &secret).unwrap();
            let legacy_key = LegacyPacketKey::from_secret(suite, &secret);
            for packet_number in [0, 1, u32::MAX as u64, 1 << 32, u64::MAX] {
                for len in [
                    0,
                    1,
                    64,
                    1200,
                    PACKET_OPEN_STACK_LEN,
                    PACKET_OPEN_STACK_LEN + 1,
                    16384,
                ] {
                    let plaintext: Vec<_> = (0..len).map(|index| index as u8).collect();
                    for aad in [header.as_slice(), &[]] {
                        let mut actual = plaintext.clone();
                        actual.resize(len + AEAD_TAG_LEN, 0);
                        let mut expected = actual.clone();
                        let result = current_encrypt(&key, packet_number, aad, &mut actual);
                        let reference =
                            legacy_encrypt(&legacy_key, packet_number, aad, &mut expected);
                        assert_eq!(format!("{result:?}"), format!("{reference:?}"));
                        assert_eq!(actual, expected);
                        assert_eq!(result.unwrap(), len);
                        let sealed = actual.clone();
                        let result = current_decrypt(&key, packet_number, aad, &mut actual);
                        let reference =
                            legacy_decrypt(&legacy_key, packet_number, aad, &mut expected);
                        assert_eq!(format!("{result:?}"), format!("{reference:?}"));
                        assert_eq!(actual, expected);
                        assert_eq!(&actual[..result.unwrap()], plaintext);

                        for failure in 0..3 {
                            let mut actual = sealed.clone();
                            let mut expected = sealed.clone();
                            let (pn, bad_aad) = match failure {
                                0 => {
                                    *actual.last_mut().unwrap() ^= 1;
                                    *expected.last_mut().unwrap() ^= 1;
                                    (packet_number, aad)
                                }
                                1 => (packet_number, b"different header".as_slice()),
                                _ => (packet_number ^ 1, aad),
                            };
                            let result = current_decrypt(&key, pn, bad_aad, &mut actual);
                            let reference = legacy_decrypt(&legacy_key, pn, bad_aad, &mut expected);
                            assert!(result.is_err());
                            assert_eq!(format!("{result:?}"), format!("{reference:?}"));
                            assert_eq!(actual, expected);
                        }
                    }
                }
            }
            for len in 0..AEAD_TAG_LEN {
                for open in [false, true] {
                    let mut actual = vec![0x5a; len];
                    let mut expected = actual.clone();
                    let (result, reference) = if open {
                        (
                            current_decrypt(&key, 7, header, &mut actual),
                            legacy_decrypt(&legacy_key, 7, header, &mut expected),
                        )
                    } else {
                        (
                            current_encrypt(&key, 7, header, &mut actual),
                            legacy_encrypt(&legacy_key, 7, header, &mut expected),
                        )
                    };
                    assert!(result.is_err());
                    assert_eq!(format!("{result:?}"), format!("{reference:?}"));
                    assert_eq!(actual, expected);
                }
            }
            let hp = HeaderProtectionKey::from_secret(suite, &secret).unwrap();
            let hp_key = Zeroizing::new(
                suite
                    .hkdf_expand_label(&secret, "quic hp", &[], suite.key_len())
                    .unwrap(),
            );
            for seed in 0..64u8 {
                let sample: [u8; SAMPLE_LEN] =
                    std::array::from_fn(|index| seed.wrapping_add((index * 17) as u8));
                assert_eq!(
                    hp.mask(&sample).unwrap(),
                    reference_mask(suite, &hp_key, &sample)
                );
            }
        }
    }

    #[test]
    fn chacha_header_protection_covers_counter_boundaries() {
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let secret = [0x42; 32];
        let hp = HeaderProtectionKey::from_secret(suite, &secret).unwrap();
        let key = Zeroizing::new(
            suite
                .hkdf_expand_label(&secret, "quic hp", &[], suite.key_len())
                .unwrap(),
        );
        let mut sample = [0x5a; SAMPLE_LEN];
        for counter in [0, 1, u32::MAX - 1, u32::MAX] {
            sample[..4].copy_from_slice(&counter.to_le_bytes());
            assert_eq!(
                hp.mask(&sample).unwrap(),
                reference_mask(suite, &key, &sample)
            );
        }
    }

    type PacketOperation<K> = fn(&K, u64, &[u8], &mut [u8]) -> Result<usize, QuicTlsError>;

    /// Same-process controls for per-packet cipher construction and protection.
    /// Run in release mode with --ignored --nocapture.
    #[test]
    #[ignore = "key protection timing benchmark; run manually in release mode"]
    fn packet_key_protection_benchmark() {
        use std::{hint::black_box, time::Instant};

        const ITERATIONS: u64 = if cfg!(debug_assertions) { 32 } else { 10_000 };
        const SAMPLES: usize = 7;
        let header = b"\xc3header-bytes";
        let packet_number = 0x1_0000_ffff;
        let report = |suite: CipherSuite, name: &str, mut samples: Vec<f64>| {
            samples.sort_by(f64::total_cmp);
            eprintln!(
                "packet key {suite:?}, {name}: ns/op samples={samples:?}, median={:.0}",
                samples[SAMPLES / 2],
            );
        };
        for suite in [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::ChaCha20Poly1305Sha256,
        ] {
            let secret = vec![0x42; suite.hash_len()];
            let key = PacketKey::from_secret(suite, &secret).unwrap();
            let legacy_key = LegacyPacketKey::from_secret(suite, &secret);
            for len in [64, 1200] {
                for open in [false, true] {
                    let mut fixture = vec![0x5a; len + AEAD_TAG_LEN];
                    if open {
                        legacy_encrypt(&legacy_key, packet_number, header, &mut fixture).unwrap();
                    }
                    let (current, legacy): (
                        PacketOperation<PacketKey>,
                        PacketOperation<LegacyPacketKey>,
                    ) = if open {
                        (current_decrypt, legacy_decrypt)
                    } else {
                        (current_encrypt, legacy_encrypt)
                    };
                    let mut scratch = fixture.clone();
                    let mut samples = [Vec::with_capacity(SAMPLES), Vec::with_capacity(SAMPLES)];
                    for sample in 0..=SAMPLES {
                        let order = if sample % 2 == 0 { [0, 1] } else { [1, 0] };
                        for index in order {
                            let start = Instant::now();
                            for _ in 0..ITERATIONS {
                                scratch.copy_from_slice(&fixture);
                                let len = if index == 0 {
                                    black_box(current)(&key, packet_number, header, &mut scratch)
                                } else {
                                    black_box(legacy)(
                                        &legacy_key,
                                        packet_number,
                                        header,
                                        &mut scratch,
                                    )
                                };
                                black_box(len.unwrap());
                            }
                            let elapsed = start.elapsed().as_secs_f64() * 1e9 / ITERATIONS as f64;
                            if sample != 0 {
                                samples[index].push(elapsed);
                            }
                        }
                    }
                    let name = format!("{}-{len}", if open { "open" } else { "seal" });
                    report(suite, &name, std::mem::take(&mut samples[0]));
                    report(
                        suite,
                        &format!("{name}-legacy"),
                        std::mem::take(&mut samples[1]),
                    );
                }
            }
            let hp = HeaderProtectionKey::from_secret(suite, &secret).unwrap();
            let hp_key = Zeroizing::new(
                suite
                    .hkdf_expand_label(&secret, "quic hp", &[], suite.key_len())
                    .unwrap(),
            );
            let mut samples = [Vec::with_capacity(SAMPLES), Vec::with_capacity(SAMPLES)];
            let mut sample_bytes = [0x5a; SAMPLE_LEN];
            for sample in 0..=SAMPLES {
                let order = if sample % 2 == 0 { [0, 1] } else { [1, 0] };
                for index in order {
                    let start = Instant::now();
                    for counter in 0..ITERATIONS {
                        sample_bytes[..4].copy_from_slice(&(counter as u32).to_le_bytes());
                        let mask = if index == 0 {
                            black_box(HeaderProtectionKey::mask)(&hp, &sample_bytes).unwrap()
                        } else {
                            black_box(reference_mask)(suite, &hp_key, &sample_bytes)
                        };
                        black_box(mask);
                    }
                    let elapsed = start.elapsed().as_secs_f64() * 1e9 / ITERATIONS as f64;
                    if sample != 0 {
                        samples[index].push(elapsed);
                    }
                }
            }
            report(suite, "hp", std::mem::take(&mut samples[0]));
            report(suite, "hp-legacy", std::mem::take(&mut samples[1]));
        }
    }

    // RFC 9001 Appendix A.2/A.3 client Initial vectors. DCID 8394c8f03e515708.
    const CLIENT_KEY: &str = "1f369613dd76d5467730efcbe3b1a22d";
    const CLIENT_IV: &str = "fa044b2f42a3fd3b46fb255c";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn client_initial_keys() -> (PacketKey, HeaderProtectionKey) {
        let suite = CipherSuite::Aes128GcmSha256;
        // RFC 9001 §5.2 QUIC v1 Initial salt.
        let salt = unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
        let dcid = unhex("8394c8f03e515708");
        let initial_secret = suite.hkdf_extract(&salt, &dcid);
        let client_secret = suite
            .hkdf_expand_label(&initial_secret, "client in", &[], 32)
            .unwrap();
        (
            PacketKey::from_secret(suite, &client_secret).unwrap(),
            HeaderProtectionKey::from_secret(suite, &client_secret).unwrap(),
        )
    }

    #[test]
    fn initial_packet_key_iv_match_rfc9001() {
        let (pk, hp) = client_initial_keys();
        let expected_key = LegacyPacketKey {
            suite: CipherSuite::Aes128GcmSha256,
            key: Zeroizing::new(unhex(CLIENT_KEY)),
            iv: unhex(CLIENT_IV).try_into().unwrap(),
        };
        assert_eq!(pk.iv, expected_key.iv);
        let sample = unhex("d1b1c98dd7689fb8ec11d242b123dc9b");
        assert_eq!(hp.mask(&sample).unwrap().as_slice(), unhex("437b9aec36"));
        let mut actual = [0x5a; 32 + AEAD_TAG_LEN];
        let mut expected = actual;
        pk.encrypt_in_place(2, b"initial-header", &mut actual)
            .unwrap();
        legacy_encrypt(&expected_key, 2, b"initial-header", &mut expected).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn nonce_xors_packet_number_right_aligned() {
        let (pk, _) = client_initial_keys();
        // RFC 9001 Appendix A.2 uses packet number 2; nonce = iv XOR 0x..0002.
        let nonce = pk.nonce(2);
        let mut expected = unhex(CLIENT_IV);
        expected[IV_LEN - 1] ^= 2;
        assert_eq!(nonce.to_vec(), expected);
    }

    #[test]
    fn aead_seal_open_roundtrip_all_suites() {
        for suite in [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::ChaCha20Poly1305Sha256,
        ] {
            let secret = vec![0x42_u8; suite.hash_len()];
            let pk = PacketKey::from_secret(suite, &secret).unwrap();
            let header = b"\xc3header-bytes";
            let plaintext = b"the quick brown fox";
            let mut buf = Vec::from(&plaintext[..]);
            buf.extend_from_slice(&[0_u8; AEAD_TAG_LEN]);
            pk.encrypt_in_place(7, header, &mut buf).unwrap();
            assert_ne!(
                &buf[..plaintext.len()],
                &plaintext[..],
                "ciphertext differs"
            );
            let pt = pk.decrypt_in_place(7, header, &mut buf).unwrap();
            assert_eq!(pt, &plaintext[..]);
        }
    }

    #[test]
    fn aead_open_rejects_tampered_tag() {
        let suite = CipherSuite::Aes128GcmSha256;
        let secret = vec![0x11_u8; 32];
        let pk = PacketKey::from_secret(suite, &secret).unwrap();
        let mut buf = Vec::from(&b"payload"[..]);
        buf.extend_from_slice(&[0_u8; AEAD_TAG_LEN]);
        pk.encrypt_in_place(1, b"hdr", &mut buf).unwrap();
        let last = buf.len() - 1;
        buf[last] ^= 0x01;
        assert!(pk.decrypt_in_place(1, b"hdr", &mut buf).is_err());
    }

    #[test]
    fn header_protect_unprotect_roundtrip_long_header() {
        for suite in [
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
            CipherSuite::ChaCha20Poly1305Sha256,
        ] {
            let secret = vec![0x7e_u8; suite.hash_len()];
            let hp = HeaderProtectionKey::from_secret(suite, &secret).unwrap();
            // Long header (first byte high bit set), 4-byte PN at offset 5,
            // followed by >=16 bytes of "ciphertext" to sample.
            let mut packet = vec![0xc3_u8, 0, 0, 0, 0, 1, 2, 3, 4];
            packet.extend_from_slice(&[0xaa_u8; 20]);
            let original = packet.clone();
            hp.encrypt_header(5, &mut packet).unwrap();
            assert_ne!(packet, original, "header protection changed the bytes");
            hp.decrypt_header(5, &mut packet).unwrap();
            assert_eq!(packet, original, "unprotect inverts protect");
        }
    }
}
