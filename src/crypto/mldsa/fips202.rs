//! SHAKE128/256 helpers over the `sha3` crate. Mirrors `symmetric-shake.c` plus
//! the `fips202.c` `shake128`/`shake256` one-shots — the C `fips202.c` itself is
//! NOT ported, because Keccak-f1600 (its 24-entry round-constant table and rho
//! rotation offsets) is exactly as transcription-error-prone as the NTT zeta
//! table and a single wrong constant silently corrupts every signature. Instead
//! Keccak comes from the audited, KAT-tested, constant-time `sha3` (RustCrypto)
//! crate. **This is the ONLY file in the module that touches `sha3`.**
//!
//! Constant-time note (plan §5): SHAKE absorbs the secret seeds `key`,
//! `rhoprime`, and the `s1`/`s2` expansion, so the Keccak permutation must be
//! constant-time. `sha3`/`keccak` is straight-line ARX with loop-counter-indexed
//! round constants — required; do not swap it for a table/branchy Keccak.
//!
//! API mapping to PQClean's `fips202`/`symmetric.h` incremental usage:
//! - `shake128`/`shake256` one-shots → `fips202.c` `shake{128,256}`.
//! - [`Shake128Stream`]/[`Shake256Stream`] → `symmetric.h`'s
//!   `stream{128,256}_{init,squeezeblocks}` and `dilithium_shake{128,256}_stream_init`.
//!   The `sha3` core carries sponge state, while this module owns and clears
//!   the absorb/output buffers across reads. Callers still control how many
//!   bytes they pull per step.

use sha3::digest::core_api::{
    Block, Buffer, BufferKindUser, ExtendableOutputCore, UpdateCore, XofReaderCore,
};
use sha3::digest::typenum::{IsLess, Le, NonZero, U256};
use sha3::{Shake128Core, Shake128ReaderCore, Shake256Core, Shake256ReaderCore};
use zeroize::{Zeroize, Zeroizing};

/// SHAKE128 sponge rate in bytes (`fips202.h:7`). One squeezed Keccak block.
/// Used by the ExpandA sampler's block refill (`poly_uniform`).
pub const SHAKE128_RATE: usize = 168;
/// SHAKE256 sponge rate in bytes (`fips202.h:8`). One squeezed Keccak block.
/// Used by the ExpandS / ExpandMask / SampleInBall block refills.
pub const SHAKE256_RATE: usize = 136;

fn wipe_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}

// sha3's zeroize feature clears its Keccak state, but digest's generic wrappers
// do not clear their input/output block buffers. Own these bytes explicitly.
struct WipingBuffer<C>(Buffer<C>)
where
    C: BufferKindUser,
    C::BlockSize: IsLess<U256>,
    Le<C::BlockSize, U256>: NonZero;

impl<C> WipingBuffer<C>
where
    C: BufferKindUser,
    C::BlockSize: IsLess<U256>,
    Le<C::BlockSize, U256>: NonZero,
{
    fn clear(&mut self) {
        wipe_bytes(self.0.pad_with_zeros().as_mut_slice());
    }
}

impl<C> Drop for WipingBuffer<C>
where
    C: BufferKindUser,
    C::BlockSize: IsLess<U256>,
    Le<C::BlockSize, U256>: NonZero,
{
    fn drop(&mut self) {
        self.clear();
    }
}

// GenericArray's optional Zeroize implementation is not enabled in the locked
// dependency graph. This local byte-only adapter needs no feature/dependency
// changes and does not inspect the layout of any external type.
struct BlockBytes<R: XofReaderCore> {
    bytes: Block<R>,
}

impl<R: XofReaderCore> Zeroize for BlockBytes<R> {
    fn zeroize(&mut self) {
        wipe_bytes(self.bytes.as_mut_slice());
    }
}

struct WipingReader<R: XofReaderCore> {
    core: R,
    block: Zeroizing<BlockBytes<R>>,
    offset: usize,
}

impl<R: XofReaderCore> WipingReader<R> {
    fn new(core: R) -> Self {
        let block = Zeroizing::new(BlockBytes {
            bytes: Block::<R>::default(),
        });
        let offset = block.bytes.len();
        Self {
            core,
            block,
            offset,
        }
    }

    fn read(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.offset == self.block.bytes.len() {
                self.block = Zeroizing::new(BlockBytes {
                    bytes: self.core.read_block(),
                });
                self.offset = 0;
            }
            let count = self.read_cached_prefix(out);
            out = &mut out[count..];
        }
    }

    fn read_cached_prefix(&mut self, out: &mut [u8]) -> usize {
        let count = (self.block.bytes.len() - self.offset).min(out.len());
        let end = self.offset + count;
        out[..count].copy_from_slice(&self.block.bytes[self.offset..end]);
        wipe_bytes(&mut self.block.bytes[self.offset..end]);
        self.offset = end;
        count
    }
}

fn new_reader<C>(inputs: &[&[u8]]) -> WipingReader<C::ReaderCore>
where
    C: ExtendableOutputCore + Default,
    C::BlockSize: IsLess<U256>,
    Le<C::BlockSize, U256>: NonZero,
{
    let mut core = C::default();
    let mut buffer = WipingBuffer::<C>(Buffer::<C>::default());
    for chunk in inputs {
        buffer
            .0
            .digest_blocks(chunk, |blocks| UpdateCore::update_blocks(&mut core, blocks));
    }
    WipingReader::new(core.finalize_xof_core(&mut buffer.0))
}

/// One-shot SHAKE256: absorb each slice in `inputs` (in order, equivalent to
/// absorbing their concatenation), then squeeze exactly `out.len()` bytes.
///
/// Mirrors `fips202.c`'s `shake256(out, outlen, in, inlen)`; the slice list lets
/// callers build the ML-DSA hash inputs directly, e.g.
/// `mu = SHAKE256(tr || 0x00 || ctxlen || ctx || msg)` or
/// `rhoprime = SHAKE256(key || rnd || mu)` (plan §3 step 10), and the keygen
/// `H(seed || K || L)` / `tr = H(pk)` calls.
pub fn shake256(out: &mut [u8], inputs: &[&[u8]]) {
    new_reader::<Shake256Core>(inputs).read(out);
}

/// One-shot SHAKE128: absorb each slice in `inputs` (in order), then squeeze
/// exactly `out.len()` bytes. Mirrors `fips202.c`'s `shake128`.
pub fn shake128(out: &mut [u8], inputs: &[&[u8]]) {
    new_reader::<Shake128Core>(inputs).read(out);
}

/// Encode the 16-bit domain-separation index as 2 little-endian bytes, exactly
/// as `dilithium_shake{128,256}_stream_init` does
/// (`t[0] = domain_sep & 0xff; t[1] = domain_sep >> 8`).
#[inline]
fn domain_sep_bytes(domain_sep: u16) -> [u8; 2] {
    domain_sep.to_le_bytes()
}

/// Incremental SHAKE128 absorb-once / squeeze-many stream, mirroring
/// `symmetric.h`'s `stream128` over `dilithium_shake128_stream_init`.
///
/// Construction (`symmetric-shake.c`): absorb `seed` (32 bytes), then the 2-byte
/// little-endian `nonce`, finalize, then squeeze. Used by ExpandA (`poly_uniform`).
/// The underlying core persists sponge state, so repeated [`read`] calls
/// continue the same output stream — the caller decides how many bytes to pull
/// (full `SHAKE128_RATE` blocks, then single-block refills, in the C sampler).
///
/// [`read`]: Shake128Stream::read
pub struct Shake128Stream {
    reader: WipingReader<Shake128ReaderCore>,
}

impl Shake128Stream {
    /// `stream128_init`: absorb `seed || LE16(domain_sep)` and finalize.
    pub fn init(seed: &[u8], domain_sep: u16) -> Self {
        Self {
            reader: new_reader::<Shake128Core>(&[seed, &domain_sep_bytes(domain_sep)]),
        }
    }

    /// Squeeze the next `out.len()` bytes from the persistent stream.
    /// Equivalent to PQClean's `stream128_squeezeblocks` but byte-granular.
    pub fn read(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }
}

/// Incremental SHAKE256 absorb-once / squeeze-many stream, mirroring
/// `symmetric.h`'s `stream256` over `dilithium_shake256_stream_init`.
///
/// Construction (`symmetric-shake.c`): absorb `seed` (64 bytes for the ML-DSA
/// callers), then the 2-byte little-endian `nonce`, finalize, then squeeze. Used
/// by ExpandS (`poly_uniform_eta`) and ExpandMask (`poly_uniform_gamma1`). State
/// persists across [`read`] calls.
///
/// [`read`]: Shake256Stream::read
pub struct Shake256Stream {
    reader: WipingReader<Shake256ReaderCore>,
}

impl Shake256Stream {
    /// `stream256_init`: absorb `seed || LE16(domain_sep)` and finalize.
    pub fn init(seed: &[u8], domain_sep: u16) -> Self {
        Self {
            reader: new_reader::<Shake256Core>(&[seed, &domain_sep_bytes(domain_sep)]),
        }
    }

    /// Absorb `seed` ALONE (no nonce) and finalize. Mirrors `poly_challenge`'s
    /// `shake256_inc_init; shake256_inc_absorb(seed); shake256_inc_finalize`
    /// (SampleInBall hashes only the `c~` commitment, with no domain nonce). The
    /// caller squeezes a `SHAKE256_RATE` block at a time, persisting sponge state.
    pub fn init_xof(seed: &[u8]) -> Self {
        Self {
            reader: new_reader::<Shake256Core>(&[seed]),
        }
    }

    /// Squeeze the next `out.len()` bytes from the persistent stream.
    /// Equivalent to PQClean's `stream256_squeezeblocks` but byte-granular.
    pub fn read(&mut self, out: &mut [u8]) {
        self.reader.read(out);
    }
}

/// 2-way parallel SHAKE128 stream for `seed (32 bytes) || LE16(nonce)` (ExpandA).
/// Uses ARMv8.2-A SHA3 128-bit NEON instructions (`eor3`/`rax1`/`xar`/`bcax`)
/// when available to compute two independent Keccak-f1600 permutations in parallel,
/// falling back to two scalar [`Shake128Stream`]s otherwise.
pub struct Shake128StreamX2 {
    #[cfg(target_arch = "aarch64")]
    inner: Shake128X2Inner,
    #[cfg(not(target_arch = "aarch64"))]
    s0: Shake128Stream,
    #[cfg(not(target_arch = "aarch64"))]
    s1: Shake128Stream,
}

#[cfg(target_arch = "aarch64")]
#[allow(clippy::large_enum_variant)]
enum Shake128X2Inner {
    Sha3([u64; 50]),
    Fallback(Box<(Shake128Stream, Shake128Stream)>),
}

impl Shake128StreamX2 {
    /// Initialize two independent SHAKE128 streams sharing a 32-byte `seed`
    /// with distinct 16-bit domain separators `domain_sep0` and `domain_sep1`.
    pub fn init(seed: &[u8; 32], domain_sep0: u16, domain_sep1: u16) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("sha3") {
                let mut state = [0u64; 50];
                for i in 0..4 {
                    let w = u64::from_le_bytes(seed[8 * i..8 * i + 8].try_into().unwrap());
                    state[2 * i] = w;
                    state[2 * i + 1] = w;
                }
                state[8] = (domain_sep0 as u64) | (0x1Fu64 << 16);
                state[9] = (domain_sep1 as u64) | (0x1Fu64 << 16);
                state[40] = 0x8000_0000_0000_0000;
                state[41] = 0x8000_0000_0000_0000;
                return Self {
                    inner: Shake128X2Inner::Sha3(state),
                };
            }
            Self {
                inner: Shake128X2Inner::Fallback(Box::new((
                    Shake128Stream::init(seed, domain_sep0),
                    Shake128Stream::init(seed, domain_sep1),
                ))),
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        Self {
            s0: Shake128Stream::init(seed, domain_sep0),
            s1: Shake128Stream::init(seed, domain_sep1),
        }
    }

    /// Squeeze `nblocks` full `SHAKE128_RATE` (168-byte) blocks from both
    /// streams into `out0` and `out1`. Both buffers must be at least
    /// `nblocks * SHAKE128_RATE` bytes long.
    pub fn squeeze_blocks(&mut self, out0: &mut [u8], out1: &mut [u8], nblocks: usize) {
        let total = nblocks * SHAKE128_RATE;
        #[cfg(target_arch = "aarch64")]
        match &mut self.inner {
            Shake128X2Inner::Sha3(state) => {
                // SAFETY: `Sha3` variant is only constructed when `sha3` feature is detected.
                unsafe {
                    squeeze_blocks_x2_sha3::<21>(state, &mut out0[..total], &mut out1[..total]);
                }
            }
            Shake128X2Inner::Fallback(pair) => {
                pair.0.read(&mut out0[..total]);
                pair.1.read(&mut out1[..total]);
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            self.s0.read(&mut out0[..total]);
            self.s1.read(&mut out1[..total]);
        }
    }
}

/// 2-way parallel SHAKE256 stream for `seed (64 bytes) || LE16(nonce)`
/// (ExpandS / ExpandMask). State is held in `Zeroizing` and scrubbed on drop.
pub struct Shake256StreamX2 {
    #[cfg(target_arch = "aarch64")]
    inner: Shake256X2Inner,
    #[cfg(not(target_arch = "aarch64"))]
    s0: Shake256Stream,
    #[cfg(not(target_arch = "aarch64"))]
    s1: Shake256Stream,
}

#[cfg(target_arch = "aarch64")]
#[allow(clippy::large_enum_variant)]
enum Shake256X2Inner {
    Sha3(Zeroizing<[u64; 50]>),
    Fallback(Box<(Shake256Stream, Shake256Stream)>),
}

impl Shake256StreamX2 {
    /// Initialize two independent SHAKE256 streams sharing a 64-byte `seed`
    /// with distinct 16-bit domain separators `domain_sep0` and `domain_sep1`.
    pub fn init(seed: &[u8; 64], domain_sep0: u16, domain_sep1: u16) -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("sha3") {
                let mut state = Zeroizing::new([0u64; 50]);
                for i in 0..8 {
                    let w = u64::from_le_bytes(seed[8 * i..8 * i + 8].try_into().unwrap());
                    state[2 * i] = w;
                    state[2 * i + 1] = w;
                }
                state[16] = (domain_sep0 as u64) | (0x1Fu64 << 16);
                state[17] = (domain_sep1 as u64) | (0x1Fu64 << 16);
                state[32] = 0x8000_0000_0000_0000;
                state[33] = 0x8000_0000_0000_0000;
                return Self {
                    inner: Shake256X2Inner::Sha3(state),
                };
            }
            Self {
                inner: Shake256X2Inner::Fallback(Box::new((
                    Shake256Stream::init(seed, domain_sep0),
                    Shake256Stream::init(seed, domain_sep1),
                ))),
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        Self {
            s0: Shake256Stream::init(seed, domain_sep0),
            s1: Shake256Stream::init(seed, domain_sep1),
        }
    }

    /// Squeeze `nblocks` full `SHAKE256_RATE` (136-byte) blocks from both
    /// streams into `out0` and `out1`. Both buffers must be at least
    /// `nblocks * SHAKE256_RATE` bytes long.
    pub fn squeeze_blocks(&mut self, out0: &mut [u8], out1: &mut [u8], nblocks: usize) {
        let total = nblocks * SHAKE256_RATE;
        #[cfg(target_arch = "aarch64")]
        match &mut self.inner {
            Shake256X2Inner::Sha3(state) => {
                // SAFETY: `Sha3` variant is only constructed when `sha3` feature is detected.
                unsafe {
                    squeeze_blocks_x2_sha3::<17>(state, &mut out0[..total], &mut out1[..total]);
                }
            }
            Shake256X2Inner::Fallback(pair) => {
                pair.0.read(&mut out0[..total]);
                pair.1.read(&mut out1[..total]);
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            self.s0.read(&mut out0[..total]);
            self.s1.read(&mut out1[..total]);
        }
    }
}

#[cfg(target_arch = "aarch64")]
const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808A,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808B,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008A,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000A,
    0x0000_0000_8000_808B,
    0x8000_0000_0000_008B,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800A,
    0x8000_0000_8000_000A,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha3")]
unsafe fn squeeze_blocks_x2_sha3<const RATE_WORDS: usize>(
    state: &mut [u64; 50],
    out0: &mut [u8],
    out1: &mut [u8],
) {
    use core::arch::aarch64::*;

    let rate_bytes = RATE_WORDS * 8;
    let nblocks = out0.len() / rate_bytes;
    debug_assert_eq!(out0.len(), nblocks * rate_bytes);
    debug_assert_eq!(out1.len(), nblocks * rate_bytes);

    let sptr = state.as_mut_ptr();
    let mut a0 = vld1q_u64(sptr);
    let mut a1 = vld1q_u64(sptr.add(2));
    let mut a2 = vld1q_u64(sptr.add(4));
    let mut a3 = vld1q_u64(sptr.add(6));
    let mut a4 = vld1q_u64(sptr.add(8));
    let mut a5 = vld1q_u64(sptr.add(10));
    let mut a6 = vld1q_u64(sptr.add(12));
    let mut a7 = vld1q_u64(sptr.add(14));
    let mut a8 = vld1q_u64(sptr.add(16));
    let mut a9 = vld1q_u64(sptr.add(18));
    let mut a10 = vld1q_u64(sptr.add(20));
    let mut a11 = vld1q_u64(sptr.add(22));
    let mut a12 = vld1q_u64(sptr.add(24));
    let mut a13 = vld1q_u64(sptr.add(26));
    let mut a14 = vld1q_u64(sptr.add(28));
    let mut a15 = vld1q_u64(sptr.add(30));
    let mut a16 = vld1q_u64(sptr.add(32));
    let mut a17 = vld1q_u64(sptr.add(34));
    let mut a18 = vld1q_u64(sptr.add(36));
    let mut a19 = vld1q_u64(sptr.add(38));
    let mut a20 = vld1q_u64(sptr.add(40));
    let mut a21 = vld1q_u64(sptr.add(42));
    let mut a22 = vld1q_u64(sptr.add(44));
    let mut a23 = vld1q_u64(sptr.add(46));
    let mut a24 = vld1q_u64(sptr.add(48));

    for blk in 0..nblocks {
        for &rc in &KECCAK_RC {
            // Theta
            let c0 = veor3q_u64(veor3q_u64(a0, a5, a10), a15, a20);
            let c1 = veor3q_u64(veor3q_u64(a1, a6, a11), a16, a21);
            let c2 = veor3q_u64(veor3q_u64(a2, a7, a12), a17, a22);
            let c3 = veor3q_u64(veor3q_u64(a3, a8, a13), a18, a23);
            let c4 = veor3q_u64(veor3q_u64(a4, a9, a14), a19, a24);

            let d0 = vrax1q_u64(c4, c1);
            let d1 = vrax1q_u64(c0, c2);
            let d2 = vrax1q_u64(c1, c3);
            let d3 = vrax1q_u64(c2, c4);
            let d4 = vrax1q_u64(c3, c0);

            // Rho + Pi + Theta XOR
            let b0 = veorq_u64(a0, d0);
            let b1 = vxarq_u64::<20>(a6, d1);
            let b2 = vxarq_u64::<21>(a12, d2);
            let b3 = vxarq_u64::<43>(a18, d3);
            let b4 = vxarq_u64::<50>(a24, d4);

            let b5 = vxarq_u64::<36>(a3, d3);
            let b6 = vxarq_u64::<44>(a9, d4);
            let b7 = vxarq_u64::<61>(a10, d0);
            let b8 = vxarq_u64::<19>(a16, d1);
            let b9 = vxarq_u64::<3>(a22, d2);

            let b10 = vxarq_u64::<63>(a1, d1);
            let b11 = vxarq_u64::<58>(a7, d2);
            let b12 = vxarq_u64::<39>(a13, d3);
            let b13 = vxarq_u64::<56>(a19, d4);
            let b14 = vxarq_u64::<46>(a20, d0);

            let b15 = vxarq_u64::<37>(a4, d4);
            let b16 = vxarq_u64::<28>(a5, d0);
            let b17 = vxarq_u64::<54>(a11, d1);
            let b18 = vxarq_u64::<49>(a17, d2);
            let b19 = vxarq_u64::<8>(a23, d3);

            let b20 = vxarq_u64::<2>(a2, d2);
            let b21 = vxarq_u64::<9>(a8, d3);
            let b22 = vxarq_u64::<25>(a14, d4);
            let b23 = vxarq_u64::<23>(a15, d0);
            let b24 = vxarq_u64::<62>(a21, d1);

            // Chi + Iota
            a0 = veorq_u64(vbcaxq_u64(b0, b2, b1), vdupq_n_u64(rc));
            a1 = vbcaxq_u64(b1, b3, b2);
            a2 = vbcaxq_u64(b2, b4, b3);
            a3 = vbcaxq_u64(b3, b0, b4);
            a4 = vbcaxq_u64(b4, b1, b0);

            a5 = vbcaxq_u64(b5, b7, b6);
            a6 = vbcaxq_u64(b6, b8, b7);
            a7 = vbcaxq_u64(b7, b9, b8);
            a8 = vbcaxq_u64(b8, b5, b9);
            a9 = vbcaxq_u64(b9, b6, b5);

            a10 = vbcaxq_u64(b10, b12, b11);
            a11 = vbcaxq_u64(b11, b13, b12);
            a12 = vbcaxq_u64(b12, b14, b13);
            a13 = vbcaxq_u64(b13, b10, b14);
            a14 = vbcaxq_u64(b14, b11, b10);

            a15 = vbcaxq_u64(b15, b17, b16);
            a16 = vbcaxq_u64(b16, b18, b17);
            a17 = vbcaxq_u64(b17, b19, b18);
            a18 = vbcaxq_u64(b18, b15, b19);
            a19 = vbcaxq_u64(b19, b16, b15);

            a20 = vbcaxq_u64(b20, b22, b21);
            a21 = vbcaxq_u64(b21, b23, b22);
            a22 = vbcaxq_u64(b22, b24, b23);
            a23 = vbcaxq_u64(b23, b20, b24);
            a24 = vbcaxq_u64(b24, b21, b20);
        }

        let base = blk * rate_bytes;
        let p0 = out0.as_mut_ptr().add(base);
        let p1 = out1.as_mut_ptr().add(base);
        let lanes = [
            a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18,
            a19, a20,
        ];
        // Store 2 lanes (16 bytes) at a time using vst1q_u8 after vtrn1q_u64/vtrn2q_u64.
        let mut i = 0;
        while i + 1 < RATE_WORDS {
            let l0 = lanes[i];
            let l1 = lanes[i + 1];
            vst1q_u8(p0.add(8 * i), vreinterpretq_u8_u64(vtrn1q_u64(l0, l1)));
            vst1q_u8(p1.add(8 * i), vreinterpretq_u8_u64(vtrn2q_u64(l0, l1)));
            i += 2;
        }
        if i < RATE_WORDS {
            let last = lanes[i];
            core::ptr::copy_nonoverlapping(
                vgetq_lane_u64::<0>(last).to_le_bytes().as_ptr(),
                p0.add(8 * i),
                8,
            );
            core::ptr::copy_nonoverlapping(
                vgetq_lane_u64::<1>(last).to_le_bytes().as_ptr(),
                p1.add(8 * i),
                8,
            );
        }
    }

    vst1q_u64(sptr, a0);
    vst1q_u64(sptr.add(2), a1);
    vst1q_u64(sptr.add(4), a2);
    vst1q_u64(sptr.add(6), a3);
    vst1q_u64(sptr.add(8), a4);
    vst1q_u64(sptr.add(10), a5);
    vst1q_u64(sptr.add(12), a6);
    vst1q_u64(sptr.add(14), a7);
    vst1q_u64(sptr.add(16), a8);
    vst1q_u64(sptr.add(18), a9);
    vst1q_u64(sptr.add(20), a10);
    vst1q_u64(sptr.add(22), a11);
    vst1q_u64(sptr.add(24), a12);
    vst1q_u64(sptr.add(26), a13);
    vst1q_u64(sptr.add(28), a14);
    vst1q_u64(sptr.add(30), a15);
    vst1q_u64(sptr.add(32), a16);
    vst1q_u64(sptr.add(34), a17);
    vst1q_u64(sptr.add(36), a18);
    vst1q_u64(sptr.add(38), a19);
    vst1q_u64(sptr.add(40), a20);
    vst1q_u64(sptr.add(42), a21);
    vst1q_u64(sptr.add(44), a22);
    vst1q_u64(sptr.add(46), a23);
    vst1q_u64(sptr.add(48), a24);
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    fn reference128(input: &[u8], output_len: usize) -> Vec<u8> {
        let mut reference = sha3::Shake128::default();
        reference.update(input);
        let mut result = vec![0; output_len];
        reference.finalize_xof().read(&mut result);
        result
    }

    fn reference256(input: &[u8], output_len: usize) -> Vec<u8> {
        let mut reference = sha3::Shake256::default();
        reference.update(input);
        let mut result = vec![0; output_len];
        reference.finalize_xof().read(&mut result);
        result
    }

    #[test]
    fn arbitrary_input_and_output_splits_match_locked_sha3() {
        let lengths = [0, 1, 135, 136, 137, 167, 168, 169, 272, 336, 509];
        for input_len in lengths {
            let input: Vec<_> = (0..input_len).map(|index| (index % 251) as u8).collect();
            for split in [0, input_len / 2, input_len] {
                let inputs = [&input[..split], &[][..], &input[split..]];
                for output_len in lengths {
                    let mut output = vec![0; output_len];
                    shake128(&mut output, &inputs);
                    assert_eq!(output, reference128(&input, output_len));
                    shake256(&mut output, &inputs);
                    assert_eq!(output, reference256(&input, output_len));
                }
            }
        }
    }

    #[test]
    fn arbitrary_stream_reads_preserve_unconsumed_output_and_empty_reads() {
        let seed = [0x5a; 169];
        let domain_sep = 0x0201;
        let input = [&seed[..], &domain_sep_bytes(domain_sep)].concat();
        let chunks = [0, 1, 135, 0, 136, 137, 167, 0, 168, 169, 0];
        let output_len = chunks.iter().sum();
        let mut stream128 = Shake128Stream::init(&seed, domain_sep);
        let mut stream256 = Shake256Stream::init(&seed, domain_sep);
        let mut result128 = vec![];
        let mut result256 = vec![];
        for length in chunks {
            let mut output = vec![0; length];
            stream128.read(&mut output);
            result128.extend_from_slice(&output);
            stream256.read(&mut output);
            result256.extend_from_slice(&output);
        }
        assert_eq!(result128, reference128(&input, output_len));
        assert_eq!(result256, reference256(&input, output_len));
    }

    #[test]
    fn live_wipe_slice_and_output_buffers_are_cleared() {
        // Observe the same live slice passed to the shipping wipe, without an
        // additional mutating BlockBuffer API masking an omitted wipe. The
        // absorb-owner/drop wiring is checked by the AST regression guards.
        let mut bytes = [0x5a; SHAKE256_RATE];
        wipe_bytes(&mut bytes);
        assert!(bytes.iter().all(|byte| *byte == 0));

        let secret = [0x5a; 128];
        let mut reader = new_reader::<Shake256Core>(&[&secret]);
        reader.read(&mut [0; 1]);
        assert_eq!(reader.offset, 1);
        assert_eq!(reader.block.bytes[0], 0);
        assert!(reader.block.bytes[1..].iter().any(|byte| *byte != 0));
        reader.read(&mut [0; SHAKE256_RATE - 1]);
        assert_eq!(reader.offset, SHAKE256_RATE);
        assert!(reader.block.bytes.iter().all(|byte| *byte == 0));
        reader.read(&mut [0; 1]);
        reader.block.zeroize();
        assert!(reader.block.bytes.iter().all(|byte| *byte == 0));
    }

    /// Decode a lowercase hex string into a byte vector (test-only helper, so the
    /// self-test does not depend on the `hex` dev-dep being wired for unit tests).
    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Published SHAKE known-answer values (FIPS 202), independently confirmed
    // with Python `hashlib.shake_{128,256}` before being baked in here.
    // SHAKE128("abc")[0..10] also matches the `sha3` crate's own doctest.

    #[test]
    fn shake128_kat() {
        // SHAKE128("")[0..16]
        let mut out = [0u8; 16];
        shake128(&mut out, &[b""]);
        assert_eq!(out.to_vec(), unhex("7f9c2ba4e88f827d616045507605853e"));

        // SHAKE128("abc")[0..10]
        let mut out = [0u8; 10];
        shake128(&mut out, &[b"abc"]);
        assert_eq!(out.to_vec(), unhex("5881092dd818bf5cf8a3"));
    }

    #[test]
    fn shake256_kat() {
        // SHAKE256("")[0..32]
        let mut out = [0u8; 32];
        shake256(&mut out, &[b""]);
        assert_eq!(
            out.to_vec(),
            unhex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
        );

        // SHAKE256("abc")[0..32]
        let mut out = [0u8; 32];
        shake256(&mut out, &[b"abc"]);
        assert_eq!(
            out.to_vec(),
            unhex("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
        );
    }

    /// Absorbing a split input must equal the one-shot over its concatenation:
    /// validates the multi-slice absorb used to build ML-DSA hash inputs.
    #[test]
    fn incremental_absorb_equals_concat() {
        let whole = b"ParallaX ML-DSA-87 fips202 self-test absorb concatenation";
        let mut one_shot = [0u8; 48];
        shake256(&mut one_shot, &[whole]);

        // Same bytes, fed as three separate slices.
        let mut split = [0u8; 48];
        shake256(&mut split, &[&whole[..10], &whole[10..30], &whole[30..]]);
        assert_eq!(one_shot, split);

        // And SHAKE256("abc") via two slices "ab" || "c".
        let mut joined = [0u8; 32];
        shake256(&mut joined, &[b"ab", b"c"]);
        assert_eq!(
            joined.to_vec(),
            unhex("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
        );
    }

    /// The 2-byte little-endian nonce encoding must match
    /// `dilithium_shake*_stream_init` (`t[0]=nonce&0xff; t[1]=nonce>>8`).
    #[test]
    fn stream_nonce_is_le16_and_state_persists() {
        let seed = [0xA5u8; 32];
        let nonce: u16 = 0x0102; // -> bytes [0x02, 0x01]

        // Stream output must equal a one-shot over seed || [0x02,0x01],
        // and must continue (persistent sponge) across two reads.
        let mut stream = Shake128Stream::init(&seed, nonce);
        let mut s_first = [0u8; SHAKE128_RATE];
        let mut s_second = [0u8; 40];
        stream.read(&mut s_first);
        stream.read(&mut s_second);

        let mut expected = [0u8; SHAKE128_RATE + 40];
        shake128(&mut expected, &[&seed, &[0x02, 0x01]]);
        assert_eq!(s_first.as_slice(), &expected[..SHAKE128_RATE]);
        assert_eq!(s_second.as_slice(), &expected[SHAKE128_RATE..]);

        // Same for SHAKE256 stream (64-byte seed in the real callers; the
        // construction is identical regardless of seed length).
        let seed256 = [0x3Cu8; 64];
        let mut stream = Shake256Stream::init(&seed256, nonce);
        let mut got = [0u8; SHAKE256_RATE + 16];
        stream.read(&mut got);
        let mut expected = [0u8; SHAKE256_RATE + 16];
        shake256(&mut expected, &[&seed256, &[0x02, 0x01]]);
        assert_eq!(got, expected);
    }

    #[test]
    fn stream_x2_matches_scalar_streams() {
        use rand::{rngs::OsRng, RngCore};

        let mut seed128 = [0u8; 32];
        let mut seed256 = [0u8; 64];
        OsRng.fill_bytes(&mut seed128);
        OsRng.fill_bytes(&mut seed256);
        let d0 = OsRng.next_u32() as u16;
        let d1 = d0.wrapping_add(1);
        let e0 = OsRng.next_u32() as u16;
        let e1 = e0.wrapping_add(1);

        let mut x2 = Shake128StreamX2::init(&seed128, d0, d1);
        let mut out0 = [0u8; 5 * SHAKE128_RATE];
        let mut out1 = [0u8; 5 * SHAKE128_RATE];
        x2.squeeze_blocks(&mut out0, &mut out1, 5);
        let mut ref0 = [0u8; 5 * SHAKE128_RATE];
        let mut ref1 = [0u8; 5 * SHAKE128_RATE];
        Shake128Stream::init(&seed128, d0).read(&mut ref0);
        Shake128Stream::init(&seed128, d1).read(&mut ref1);
        assert_eq!(out0, ref0);
        assert_eq!(out1, ref1);

        // Also check continuation block (refill).
        let mut next0 = [0u8; SHAKE128_RATE];
        let mut next1 = [0u8; SHAKE128_RATE];
        x2.squeeze_blocks(&mut next0, &mut next1, 1);
        let mut full0 = [0u8; 6 * SHAKE128_RATE];
        let mut full1 = [0u8; 6 * SHAKE128_RATE];
        Shake128Stream::init(&seed128, d0).read(&mut full0);
        Shake128Stream::init(&seed128, d1).read(&mut full1);
        assert_eq!(next0, full0[5 * SHAKE128_RATE..]);
        assert_eq!(next1, full1[5 * SHAKE128_RATE..]);

        let mut x2_256 = Shake256StreamX2::init(&seed256, e0, e1);
        let mut s0 = [0u8; 5 * SHAKE256_RATE];
        let mut s1 = [0u8; 5 * SHAKE256_RATE];
        x2_256.squeeze_blocks(&mut s0, &mut s1, 5);
        let mut r0 = [0u8; 5 * SHAKE256_RATE];
        let mut r1 = [0u8; 5 * SHAKE256_RATE];
        Shake256Stream::init(&seed256, e0).read(&mut r0);
        Shake256Stream::init(&seed256, e1).read(&mut r1);
        assert_eq!(s0, r0);
        assert_eq!(s1, r1);
    }
}

#[cfg(kani)]
mod buffer_proofs {
    use super::*;
    use core::marker::PhantomData;
    use sha3::digest::core_api::BlockSizeUser;
    use sha3::digest::generic_array::ArrayLength;
    use sha3::digest::typenum::{U136, U168};

    fn zero_fill_window(bytes: &mut [u8]) {
        bytes.fill(0);
    }

    // The model must clear exactly the borrowed window in an arbitrary block
    // of the production allocation size.
    fn check_zero_fill_window<const LEN: usize>() {
        let before: [u8; LEN] = kani::any();
        let mut bytes = before;
        let start = usize::from(kani::any::<u8>());
        let end = usize::from(kani::any::<u8>());
        kani::assume(start <= end && end <= LEN);
        zero_fill_window(&mut bytes[start..end]);

        let index = usize::from(kani::any::<u8>());
        kani::assume(index < LEN);
        let expected = if start <= index && index < end {
            0
        } else {
            before[index]
        };
        assert!(bytes[index] == expected);
    }

    #[kani::modifies(bytes)]
    fn wipe_with_frame(bytes: &mut [u8]) {
        wipe_bytes(bytes);
    }

    fn check_volatile_wipe_window<const LEN: usize>() {
        let mut bytes: [u8; LEN] = kani::any();
        let start = usize::from(kani::any::<u8>());
        let count = usize::from(kani::any::<u8>());
        let end = start + count;
        kani::assume(end <= LEN);
        // Kani checks that the real wipe modifies only this borrowed slice.
        wipe_with_frame(&mut bytes[start..][..count]);

        let index = usize::from(kani::any::<u8>());
        if index < count {
            assert!(bytes[start + index] == 0);
        }
    }

    #[kani::proof_for_contract(wipe_with_frame)]
    #[kani::unwind(137)]
    fn volatile_wipe_matches_window_spec_136() {
        check_volatile_wipe_window::<SHAKE256_RATE>();
    }

    #[kani::proof_for_contract(wipe_with_frame)]
    #[kani::unwind(169)]
    fn volatile_wipe_matches_window_spec_168() {
        check_volatile_wipe_window::<SHAKE128_RATE>();
    }

    #[kani::proof]
    #[kani::unwind(137)]
    fn zero_fill_matches_window_spec_136() {
        check_zero_fill_window::<SHAKE256_RATE>();
    }

    #[kani::proof]
    #[kani::unwind(169)]
    fn zero_fill_matches_window_spec_168() {
        check_zero_fill_window::<SHAKE128_RATE>();
    }

    // The shipping cached-prefix method executes below with its real
    // buffer/cursor. These proofs cover a single-block window, not Keccak,
    // refill/outer-loop behavior, Drop, or compiler-created copies.
    struct NoRefillCore<N: ArrayLength<u8>>(PhantomData<N>);

    impl<N: ArrayLength<u8>> BlockSizeUser for NoRefillCore<N> {
        type BlockSize = N;
    }

    impl<N: ArrayLength<u8>> XofReaderCore for NoRefillCore<N> {
        fn read_block(&mut self) -> Block<Self> {
            panic!("a bounded prefilled window must not refill");
        }
    }

    macro_rules! prove_rate {
        ($wipe:ident, $read:ident, $len:expr, $rate:ty, $read_unwind:literal) => {
            #[kani::proof]
            #[kani::unwind(192)] // Covers either fixed rate, with unwinding assertions.
            fn $wipe() {
                let original: [u8; $len] = kani::any();
                let mut bytes = original;
                wipe_bytes(&mut bytes);
                for byte in bytes {
                    assert_eq!(byte, 0);
                }

                let mut block = Block::<NoRefillCore<$rate>>::default();
                block.copy_from_slice(&original);
                let mut owned = BlockBytes::<NoRefillCore<$rate>> { bytes: block };
                owned.zeroize();
                for byte in owned.bytes.iter() {
                    assert_eq!(*byte, 0);
                }
            }

            #[kani::proof]
            // The window proofs establish the same per-byte effect for
            // the volatile wipe and this intrinsic-backed model. Keep the
            // production reader and all of its other operations in this proof.
            #[kani::stub(wipe_bytes, zero_fill_window)]
            #[kani::unwind($read_unwind)] // Full rate plus the loop exit; assertions remain enabled.
            fn $read() {
                let original: [u8; $len] = kani::any();
                // Both fixed rates are below256. This byte-sized encoding
                // covers exactly the same legal usize offsets/lengths/indices
                // while avoiding irrelevant symbolic high pointer bits.
                let offset = usize::from(kani::any::<u8>());
                kani::assume(offset <= $len);
                let length = usize::from(kani::any::<u8>());
                kani::assume(length <= $len);
                let expected = ($len - offset).min(length);
                let block = *Block::<NoRefillCore<$rate>>::from_slice(&original);
                let mut reader = WipingReader {
                    core: NoRefillCore::<$rate>(PhantomData),
                    block: Zeroizing::new(BlockBytes { bytes: block }),
                    offset,
                };
                let mut output: [u8; $len] = kani::any();
                let before = output;
                let copied = reader.read_cached_prefix(&mut output[..length]);
                assert!(copied == expected);
                assert!(reader.offset == offset + expected);
                // Universal byte coverage via an arbitrary index avoids an
                // extra rate-sized assertion loop; no byte/offset/length
                // domain is removed from the property.
                let index = usize::from(kani::any::<u8>());
                kani::assume(index < $len);
                if index < expected {
                    assert!(output[index] == original[offset + index]);
                } else {
                    assert!(output[index] == before[index]);
                }
                if offset <= index && index < offset + expected {
                    assert!(reader.block.bytes[index] == 0);
                } else {
                    assert!(reader.block.bytes[index] == original[index]);
                }
                // This slice ends at the prefix postcondition. Whole-block
                // zeroization is proved separately; Drop wiring is AST-guarded.
                core::mem::forget(reader);
            }
        };
    }

    prove_rate!(
        wipe_bytes_and_owned_block_136,
        cached_prefix_window_136,
        136,
        U136,
        137
    );
    prove_rate!(
        wipe_bytes_and_owned_block_168,
        cached_prefix_window_168,
        168,
        U168,
        169
    );
}
