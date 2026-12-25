mod good {
    // ok: parallax-replay-copy-and-wipe
    fn cache_mac_key_from_digest(digest: &mut [u8]) -> CacheMacKey {
        let mut key = CacheMacKey([0_u8; 32]);
        key.0.copy_from_slice(digest);
        digest.zeroize();
        key
    }
}
mod missing_wipe {
    // ruleid: parallax-replay-copy-and-wipe
    fn cache_mac_key_from_digest(digest: &mut [u8]) -> CacheMacKey {
        let mut key = CacheMacKey([0_u8; 32]);
        key.0.copy_from_slice(digest);
        key
    }
}
mod partial_wipe {
    // ruleid: parallax-replay-copy-and-wipe
    fn cache_mac_key_from_digest(digest: &mut [u8]) -> CacheMacKey {
        let mut key = CacheMacKey([0_u8; 32]);
        key.0.copy_from_slice(digest);
        digest[..1].zeroize();
        key
    }
}
fn fsync_parent_dir(path: &Path) -> io::Result<()> {
    let directory = fs::File::open(path)?;
    // ruleid: parallax-replay-no-ignored-directory-sync
    let _ = directory.sync_all();
    Ok(())
}
fn compact_authenticated_entries(path: &Path) -> io::Result<()> {
    // ruleid: parallax-replay-no-ignored-compaction-sync
    let _ = fsync_parent_dir(path);
    Ok(())
}
impl ReplayCache {
    fn persist_authenticated_entry(&mut self, path: &Path, mac_key: &CacheMacKey) -> Result<(), ReplayCacheError> {
        let mut journal_io = self.sync_io.journal.lock().unwrap();
        // ok: parallax-replay-compaction-callers
        journal_io.compact_authenticated_entries(path, mac_key, &self.order)?;
        // ruleid: parallax-replay-compaction-callers
        let _ = journal_io.compact_authenticated_entries(path, mac_key, &self.order);
        // ruleid: parallax-replay-compaction-callers
        journal_io.compact_authenticated_entries(path, mac_key, &VecDeque::new())?;
        Ok(())
    }
}
