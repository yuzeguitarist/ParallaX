//! Scrubbing of bulk plaintext buffers.
//!
//! `zeroize` clears a `[u8]` with one volatile store per byte. That is fine for
//! keys, but relay buffers are scrubbed once per 16 KiB frame, where the byte
//! stores took a third of the server's upload CPU. [`wipe`] clears the same
//! memory with one `memset` that the compiler cannot drop.

use std::{
    mem::MaybeUninit,
    ops::{Deref, DerefMut},
};

/// Overwrites `bytes` with zeros, even if nothing reads them again.
pub(crate) fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    keep_zeros(bytes);
}

/// Empties `buf` and overwrites its whole allocation, spare capacity included.
pub(crate) fn wipe_vec(buf: &mut Vec<u8>) {
    buf.clear();
    let spare = buf.spare_capacity_mut();
    spare.fill(MaybeUninit::new(0));
    keep_zeros(spare);
}

/// Hands the address of just-zeroed memory to an empty assembly block. The
/// compiler must assume the block reads it, so the stores before it stay.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(any(miri, kani))
))]
#[inline]
fn keep_zeros<T>(zeroed: &mut [T]) {
    // SAFETY: the block contains no instruction; it only receives a pointer to
    // memory this function borrows exclusively.
    unsafe {
        std::arch::asm!("/* {0} */", in(reg) zeroed.as_mut_ptr(), options(nostack, preserves_flags));
    }
}

/// Without inline assembly, repeat the clear with `zeroize`'s volatile stores.
#[cfg(not(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    not(any(miri, kani))
)))]
fn keep_zeros<T>(zeroed: &mut [T])
where
    [T]: zeroize::Zeroize,
{
    zeroize::Zeroize::zeroize(zeroed);
}

/// A relay buffer that is wiped, spare capacity included, when it is dropped.
/// Bulk counterpart of `Zeroizing<Vec<u8>>`.
#[derive(Default)]
pub(crate) struct WipeOnDrop(Vec<u8>);

impl WipeOnDrop {
    pub(crate) fn new(buf: Vec<u8>) -> Self {
        Self(buf)
    }
}

impl Deref for WipeOnDrop {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl DerefMut for WipeOnDrop {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for WipeOnDrop {
    fn drop(&mut self) {
        wipe_vec(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_clears_exactly_the_given_range() {
        let mut bytes = [0xa5_u8; 64];
        wipe(&mut bytes[3..61]);
        assert_eq!(bytes[..3], [0xa5; 3]);
        assert!(bytes[3..61].iter().all(|&byte| byte == 0));
        assert_eq!(bytes[61..], [0xa5; 3]);
        wipe(&mut []);
    }

    #[test]
    fn wipe_vec_clears_live_bytes_and_spare_capacity() {
        let mut buf = Vec::with_capacity(4096);
        buf.resize(4096, 0xa5_u8);
        buf.truncate(100);
        let capacity = buf.capacity();
        wipe_vec(&mut buf);
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), capacity);
        // SAFETY: every byte of the allocation was initialized by the resize
        // above and overwritten by the wipe.
        unsafe { buf.set_len(4096) };
        assert!(buf.iter().all(|&byte| byte == 0));
        wipe_vec(&mut Vec::new());
    }
}
