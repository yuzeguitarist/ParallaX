use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    fs::{self, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::util::{
    fs::{open_regular_file, require_regular_file},
    hex::push_hex,
};

pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 2 * 60;
/// Maximum clock skew tolerated on a client-supplied (MAC-bound) handshake
/// timestamp dated in the FUTURE. The past bound stays at `window_secs`, but the
/// future bound is clamped tight: without this, a PSK-holding client could date
/// an entry up to `now + window_secs` ahead, doubling its retention lifetime
/// and accelerating CacheFull fail-close. 5s covers real clock skew without
/// giving an attacker a future-dating lever.
const MAX_FUTURE_SKEW_SECS: u64 = 5;
const AUTH_JOURNAL_VERSION: &str = "parallax-replay-cache-v4";
/// Previous on-disk format: ONE header line rewritten in place at offset 0 on
/// every insert. A crash during that rewrite could tear the only header and
/// wedge startup with `MacMismatch` (fail-closed availability loss, issue #143
/// L11). Still accepted on load — verified with the legacy header MAC that does
/// not bind a generation — and upgraded to the v4 double-buffered layout by the
/// atomic compaction rewrite on first load.
const LEGACY_AUTH_JOURNAL_VERSION_V3: &str = "parallax-replay-cache-v3";
const CACHE_KEY_LABEL: &[u8] = b"ParallaX v1 replay cache MAC key";
const CACHE_JOURNAL_HEADER_MAC_LABEL: &[u8] = b"ParallaX v1 replay cache journal header MAC";
const CACHE_JOURNAL_ENTRY_MAC_LABEL: &[u8] = b"ParallaX v1 replay cache journal entry MAC";
/// Byte length of ONE fixed-size v4 header slot, including its trailing
/// newline. The journal carries [`AUTH_JOURNAL_HEADER_SLOTS`] of these back to
/// back at the top of the file (an A/B superblock pair). Each per-insert
/// header commit overwrites only the currently-INACTIVE slot, so the last
/// committed header is never being written and can never be torn by a crash:
/// at least one slot always MAC-verifies, and the highest-generation valid
/// slot is the last committed state.
const AUTH_JOURNAL_HEADER_LEN: usize = 208;
const AUTH_JOURNAL_HEADER_SLOTS: usize = 2;
/// Total bytes occupied by the header region (both slots); entry lines start
/// at this offset.
const AUTH_JOURNAL_HEADER_REGION_LEN: usize = AUTH_JOURNAL_HEADER_LEN * AUTH_JOURNAL_HEADER_SLOTS;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEntry {
    pub timestamp: u64,
    pub nonce: [u8; 8],
    pub transcript_fingerprint: [u8; 32],
}

#[derive(Debug, Error)]
pub enum ReplayCacheError {
    #[error("replay cache I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("replay cache line is malformed: {0}")]
    MalformedLine(String),
    #[error("replay cache hex field is malformed")]
    MalformedHex,
    #[error("replay cache MAC mismatch")]
    MacMismatch,
    #[error("system clock is before UNIX epoch")]
    Clock,
}

/// Outcome of attempting to record an authenticated handshake in the replay
/// cache. Lets callers distinguish a genuine replay from operational conditions
/// (stale timestamp, capacity exhaustion) so the two are not conflated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayInsertOutcome {
    /// Recorded; this handshake is fresh and unseen (or replay protection is off).
    Inserted,
    /// The nonce or transcript fingerprint was already present — a real replay.
    Replayed,
    /// The timestamp falls outside the freshness window (stale or future-skewed).
    Stale,
    /// The cache is full of still-fresh entries; nothing was evicted (evicting a
    /// fresh entry would re-open it to replay). A load-shed, not an attack.
    CacheFull,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct CacheMacKey([u8; 32]);

impl fmt::Debug for CacheMacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AuthJournalState {
    /// Monotonically-increasing header-commit number, bound into the header
    /// MAC. The loader picks the highest-generation slot that verifies; the
    /// writer commits `generation + 1` into the slot NOT holding the current
    /// generation, so the committed slot is never overwritten in place.
    generation: u64,
    count: u64,
    tail_mac: [u8; 32],
    /// Index of the header slot holding the committed `generation`. The next
    /// header commit targets the OTHER slot, so a crash mid-write can only
    /// tear the not-yet-committed slot.
    active_slot: usize,
}

#[derive(Debug)]
struct JournalIoState {
    auth_journal: Option<AuthJournalState>,
    /// One-shot injected failure consumed by the next header commit in
    /// authenticated journal appends (tests only).
    #[cfg(test)]
    fail_header_commit: Option<HeaderCommitFailure>,
    #[cfg(all(test, unix))]
    fail_directory_sync: Option<DirectorySyncFailure>,
    /// One-shot pause inside synchronous group-commit persistence while holding
    /// ONLY the journal I/O lock (NOT the outer `Mutex<ReplayCache>`), so tests
    /// can deterministically assert burst concurrency and durability ordering.
    #[cfg(test)]
    pause_sync_persist_once: Option<(
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    )>,
}

impl JournalIoState {
    fn new(
        auth_journal: Option<AuthJournalState>,
        #[cfg(all(test, unix))] fail_directory_sync: Option<DirectorySyncFailure>,
    ) -> Self {
        Self {
            auth_journal,
            #[cfg(test)]
            fail_header_commit: None,
            #[cfg(all(test, unix))]
            fail_directory_sync,
            #[cfg(test)]
            pause_sync_persist_once: None,
        }
    }

    fn compact_authenticated_entries(
        &mut self,
        path: &Path,
        mac_key: &CacheMacKey,
        entries: &VecDeque<ReplayEntry>,
    ) -> Result<(), ReplayCacheError> {
        let (raw, journal) = serialize_authenticated_journal(entries, mac_key);
        // A rename or its directory sync can fail after replacing the file.
        // The caller may then roll back its tentative entry, so an old
        // count/tail must never be reused for a later append. Retry by rewrite.
        self.auth_journal = None;
        let tmp = cache_tmp_path(path);
        write_cache_file(&tmp, raw.as_bytes())?;
        fs::rename(tmp, path)?;
        // Make the rename itself durable so a crash right after compaction/heal
        // cannot leave the directory entry pointing at the pre-rename state.
        fsync_parent_dir(
            path,
            #[cfg(all(test, unix))]
            self.fail_directory_sync.take(),
        )?;
        self.auth_journal = Some(journal);
        Ok(())
    }

    /// Appends a non-empty batch of MAC-chained entries to an existing committed
    /// v4 journal using the exact two-phase crash-atomic protocol:
    ///   Phase 1: write all entry lines + `sync_data()` (truncate on error).
    ///   Phase 2: write one inactive-slot header advertising `count + entries.len()`
    ///            and the final `tail_mac` + `sync_data()` (never truncate on error).
    ///
    /// Returns `Ok(true)` if the on-disk file was externally truncated to 0 bytes
    /// (caller must compact from memory instead), or `Ok(false)` once durable.
    fn append_authenticated_batch(
        &mut self,
        path: &Path,
        mac_key: &CacheMacKey,
        entries: &[ReplayEntry],
    ) -> Result<bool, ReplayCacheError> {
        let Some(journal) = self.auth_journal else {
            return Ok(true);
        };
        if journal.count == 0 || entries.is_empty() {
            return Ok(true);
        }

        let next_generation = journal.generation.saturating_add(1);
        let mut next_count = journal.count;
        let mut next_tail_mac = journal.tail_mac;
        let mut batch_lines = String::with_capacity(entries.len().saturating_mul(160));
        for entry in entries {
            next_count = next_count.saturating_add(1);
            let (line, entry_mac) =
                encode_authenticated_journal_entry(mac_key, next_count, entry, &next_tail_mac);
            batch_lines.push_str(&line);
            next_tail_mac = entry_mac;
        }
        let next_header =
            authenticated_journal_header(mac_key, next_generation, next_count, &next_tail_mac);
        // Commit the new header into the currently-INACTIVE slot: the slot holding
        // the committed generation is never written, so a crash (or torn write)
        // during this commit can only damage the slot that was already stale — the
        // last committed header always survives intact (crash-atomic, issue #143
        // L11) and the loader falls back to it via the generation ordering.
        let target_slot = (journal.active_slot + 1) % AUTH_JOURNAL_HEADER_SLOTS;
        let header_offset = (target_slot * AUTH_JOURNAL_HEADER_LEN) as u64;

        let mut file = open_cache_file_for_append(path)?;
        if file.metadata()?.len() == 0 {
            // count >= 1 is guaranteed here, so a 0-length file is an
            // externally-truncated journal: signal caller to rewrite cleanly
            // via tmp-file + rename rather than appending onto a missing header.
            return Ok(true);
        }
        let committed_len = file.seek(SeekFrom::End(0))?;
        // Phase 1 — append all batch entries and make them durable BEFORE the
        // header that will advertise them. On failure, truncating back to
        // `committed_len` is safe and correct because no header byte has been
        // written yet.
        let append_entries = |file: &mut fs::File| -> io::Result<()> {
            file.write_all(batch_lines.as_bytes())?;
            file.sync_data()
        };
        if let Err(err) = append_entries(&mut file) {
            if file.set_len(committed_len).is_ok() {
                let _ = file.sync_data();
            } else {
                // The rollback itself failed, so the tail may keep partial
                // orphan bytes and appending after it would desync the entry
                // chain. Drop the in-memory journal state so the next persist
                // rewrites cleanly via atomic compaction.
                self.auth_journal = None;
            }
            return Err(err.into());
        }

        #[cfg(test)]
        let injected_failure = self.fail_header_commit.take();
        // Phase 2 — commit the new header into the inactive slot. From here on
        // the appended entries must NEVER be truncated.
        let commit_header = |file: &mut fs::File| -> io::Result<()> {
            #[cfg(test)]
            if matches!(injected_failure, Some(HeaderCommitFailure::BeforeWrite)) {
                return Err(io::Error::other("injected header-commit failure"));
            }
            file.seek(SeekFrom::Start(header_offset))?;
            file.write_all(next_header.as_bytes())?;
            file.sync_data()?;
            #[cfg(test)]
            if matches!(
                injected_failure,
                Some(HeaderCommitFailure::AfterDurableWrite)
            ) {
                return Err(io::Error::other(
                    "injected header-commit failure (write landed)",
                ));
            }
            Ok(())
        };
        if let Err(err) = commit_header(&mut file) {
            // Whether the commit landed is unknown, so the in-memory
            // generation/count/tail no longer reliably describe the file. Drop
            // them so the next persist reconciles disk to memory via atomic
            // compaction.
            self.auth_journal = None;
            return Err(err.into());
        }
        self.auth_journal = Some(AuthJournalState {
            generation: next_generation,
            count: next_count,
            tail_mac: next_tail_mac,
            active_slot: target_slot,
        });
        Ok(false)
    }
}

struct PendingSyncCommit {
    entry: ReplayEntry,
    done: std::sync::mpsc::SyncSender<Result<(), (io::ErrorKind, String)>>,
}

impl fmt::Debug for PendingSyncCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSyncCommit")
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct GroupCommitQueue {
    waiting: Vec<PendingSyncCommit>,
    leader_active: bool,
}

#[derive(Debug)]
struct SyncReplayCoordinator {
    journal: Mutex<JournalIoState>,
    queue: Mutex<GroupCommitQueue>,
}

impl SyncReplayCoordinator {
    fn new(
        auth_journal: Option<AuthJournalState>,
        #[cfg(all(test, unix))] fail_directory_sync: Option<DirectorySyncFailure>,
    ) -> Self {
        Self {
            journal: Mutex::new(JournalIoState::new(
                auth_journal,
                #[cfg(all(test, unix))]
                fail_directory_sync,
            )),
            queue: Mutex::new(GroupCommitQueue::default()),
        }
    }
}

#[derive(Debug)]
pub struct ReplayCache {
    capacity: usize,
    window_secs: u64,
    path: Option<PathBuf>,
    mac_key: Option<CacheMacKey>,
    sync_io: Arc<SyncReplayCoordinator>,
    order: VecDeque<ReplayEntry>,
    /// Minimum retained timestamp, independent of arrival order. No entry can
    /// expire before this timestamp plus the current `window_secs`.
    oldest_timestamp: Option<u64>,
    encoded_entries: VecDeque<String>,
    nonces: HashSet<[u8; 8]>,
    transcripts: HashSet<[u8; 32]>,
    /// Entries recorded in memory by [`Self::insert_new_outcome_deferred`] whose
    /// durable journal write has not run yet; drained (oldest first) by
    /// [`Self::persist_pending`] so the blocking fsync can run off the async
    /// executor. Do not mix deferred and immediate inserts on one cache while
    /// this queue is non-empty: the immediate path's append would journal its own
    /// entry ahead of the still-queued ones.
    pending_persist: VecDeque<ReplayEntry>,
    /// In-flight pre-PQ handshakes per authenticated nonce. A copy of a ClientHello
    /// counts under the original's nonce, whatever unauthenticated bytes
    /// (padding/GREASE/extensions) it changes.
    pending_nonces: HashMap<[u8; 8], usize>,
    /// Nonces staged into `order`/`nonces`/`transcripts` by [`Self::commit_shared`]
    /// whose synchronous disk `fsync` is still in-flight. Excluded from any
    /// concurrent compaction snapshot of an earlier batch, and consulted during
    /// exact per-batch rollback so concurrent staging or pruning never corrupts
    /// unrelated entries.
    uncommitted_nonces: HashSet<[u8; 8]>,
    source_commits: HashMap<IpAddr, usize>,
    nonce_sources: HashMap<[u8; 8], IpAddr>,
    #[cfg(test)]
    prune_scanned_entries: usize,
    #[cfg(test)]
    pause_persist_once: Option<(
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    )>,
    /// Number of upcoming [`Self::persist_pending`] calls that fail before
    /// touching disk (tests only).
    #[cfg(test)]
    fail_persist_pending: usize,
}

/// Backoff between retries of a background journal persist that failed while
/// no new admission was queued behind it. Without a retry, an entry whose
/// persist failed would stay in memory only until the next admission, and a
/// restart before then would admit its replay. The retries are bounded so a
/// persistently failing disk does not pin a blocking thread forever.
pub(crate) const BACKGROUND_PERSIST_RETRY_BACKOFF: [std::time::Duration; 4] = [
    std::time::Duration::from_millis(100),
    std::time::Duration::from_millis(500),
    std::time::Duration::from_secs(2),
    std::time::Duration::from_secs(5),
];

/// Bound the admissions waiting behind a QUIC replay journal worker.
pub(crate) const MAX_PENDING_PERSISTS: usize = 16_384;

/// Test-only fault injection for the header-commit phase of
/// [`ReplayCache::persist_authenticated_entry`]: deterministically reproduces
/// the two on-disk outcomes a failed commit can leave behind (no header byte
/// landed / the full slot landed with only the error report surviving) without
/// needing a faulty disk.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
enum HeaderCommitFailure {
    /// Report an error before any header byte is written.
    BeforeWrite,
    /// Perform the full durable header write, then report an error anyway.
    AfterDurableWrite,
}

#[cfg(all(test, unix))]
#[derive(Debug, Clone, Copy)]
enum DirectorySyncFailure {
    Open,
    Sync,
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            path: None,
            mac_key: None,
            sync_io: Arc::new(SyncReplayCoordinator::new(
                None,
                #[cfg(all(test, unix))]
                None,
            )),
            order: VecDeque::with_capacity(capacity),
            oldest_timestamp: None,
            encoded_entries: VecDeque::with_capacity(capacity),
            nonces: HashSet::with_capacity(capacity),
            transcripts: HashSet::with_capacity(capacity),
            pending_persist: VecDeque::new(),
            pending_nonces: HashMap::new(),
            uncommitted_nonces: HashSet::new(),
            source_commits: HashMap::new(),
            nonce_sources: HashMap::new(),
            #[cfg(test)]
            prune_scanned_entries: 0,
            #[cfg(test)]
            pause_persist_once: None,
            #[cfg(test)]
            fail_persist_pending: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_pause_persist_once(
        &mut self,
        entered: std::sync::mpsc::SyncSender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    ) {
        self.pause_persist_once = Some((entered, resume));
    }

    #[cfg(test)]
    pub(crate) fn set_pause_sync_persist_once(
        &mut self,
        entered: std::sync::mpsc::SyncSender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    ) {
        self.sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pause_sync_persist_once = Some((entered, resume));
    }

    #[cfg(test)]
    pub(crate) fn fail_next_persists_for_test(&mut self, count: usize) {
        self.fail_persist_pending = count;
    }

    /// Whether entries admitted with a deferred persist still wait for the journal.
    pub(crate) fn has_pending_persist(&self) -> bool {
        !self.pending_persist.is_empty()
    }

    /// Whether this cache writes entries to a durable backing file on disk.
    pub(crate) fn is_persistent(&self) -> bool {
        self.path.is_some()
    }

    /// Whether `nonce` is currently retained in the cache's live dedup set.
    pub(crate) fn contains_nonce(&self, nonce: &[u8; 8]) -> bool {
        self.nonces.contains(nonce)
    }

    #[cfg(test)]
    pub(crate) fn fail_next_header_commit_before_write_for_test(&mut self) {
        self.sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_header_commit = Some(HeaderCommitFailure::BeforeWrite);
    }

    #[cfg(test)]
    fn auth_journal_state(&self) -> Option<AuthJournalState> {
        self.sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .auth_journal
    }

    #[cfg(test)]
    fn set_auth_journal_state(&mut self, state: Option<AuthJournalState>) {
        self.sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .auth_journal = state;
    }

    #[cfg(test)]
    fn set_fail_header_commit(&mut self, failure: Option<HeaderCommitFailure>) {
        self.sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_header_commit = failure;
    }

    #[cfg(all(test, unix))]
    fn set_fail_directory_sync(&mut self, failure: Option<DirectorySyncFailure>) {
        self.sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .fail_directory_sync = failure;
    }

    /// Overrides the PAST/retention window (default [`DEFAULT_REPLAY_WINDOW_SECS`]).
    /// This bound governs only how far in the PAST a ClientHello timestamp may be
    /// and how long entries are retained for replay detection (via `prune_expired`);
    /// the FUTURE bound is the fixed [`MAX_FUTURE_SKEW_SECS`] regardless of this
    /// value (see `is_fresh`). Widening it is safe ONLY if the SAME window is also
    /// used for the load-time prune — otherwise entries pruned at load would be
    /// accepted at runtime, opening a post-restart replay gap; construct via
    /// [`Self::load_or_create_authenticated_with_window`] to keep them consistent.
    pub fn with_window_secs(mut self, window_secs: u64) -> Self {
        self.window_secs = window_secs;
        self
    }

    pub fn load_or_create(
        path: impl AsRef<Path>,
        capacity: usize,
    ) -> Result<Self, ReplayCacheError> {
        let path = path.as_ref().to_path_buf();
        let mut cache = Self {
            path: Some(path.clone()),
            ..Self::new(capacity)
        };
        if !path.exists() {
            return Ok(cache);
        }

        let raw = read_cache_file(&path, max_cache_file_bytes(capacity))?;
        for line in raw.lines().filter(|line| !line.trim().is_empty()) {
            let entry = parse_entry(line)?;
            cache.insert_loaded(entry);
        }
        cache.prune_expired(current_unix_timestamp()?);
        Ok(cache)
    }

    pub fn load_or_create_authenticated(
        path: impl AsRef<Path>,
        capacity: usize,
        key_material: &[u8],
    ) -> Result<Self, ReplayCacheError> {
        Self::load_or_create_authenticated_with_window(
            path,
            capacity,
            key_material,
            DEFAULT_REPLAY_WINDOW_SECS,
        )
    }

    /// Like [`load_or_create_authenticated`] but applies `window_secs` BEFORE the
    /// load-time `prune_expired`. Critical: building the cache with the default
    /// window and widening it afterwards prunes entries at load that the wider
    /// runtime window would then ACCEPT — opening a replay-protection gap for the
    /// `(now - window_secs, now - DEFAULT_REPLAY_WINDOW_SECS]` timestamp band
    /// immediately after every restart (the persisted journal exists precisely to
    /// survive restarts). Setting the window first keeps load-prune and runtime
    /// retention consistent.
    pub fn load_or_create_authenticated_with_window(
        path: impl AsRef<Path>,
        capacity: usize,
        key_material: &[u8],
        window_secs: u64,
    ) -> Result<Self, ReplayCacheError> {
        Self::load_authenticated_with_window(
            path,
            capacity,
            key_material,
            window_secs,
            #[cfg(all(test, unix))]
            None,
        )
    }

    fn load_authenticated_with_window(
        path: impl AsRef<Path>,
        capacity: usize,
        key_material: &[u8],
        window_secs: u64,
        #[cfg(all(test, unix))] fail_directory_sync: Option<DirectorySyncFailure>,
    ) -> Result<Self, ReplayCacheError> {
        let path = path.as_ref().to_path_buf();
        let mac_key = cache_mac_key(key_material);
        let mut cache = Self {
            path: Some(path.clone()),
            mac_key: Some(mac_key),
            sync_io: Arc::new(SyncReplayCoordinator::new(
                Some(AuthJournalState {
                    generation: 0,
                    count: 0,
                    tail_mac: [0_u8; 32],
                    active_slot: 0,
                }),
                #[cfg(all(test, unix))]
                fail_directory_sync,
            )),
            ..Self::new(capacity)
        }
        .with_window_secs(window_secs);
        if !path.exists() {
            return Ok(cache);
        }

        let raw = read_cache_file(&path, max_cache_file_bytes(capacity))?;
        // A crash during the FIRST append can materialize a 0-byte (or, via a
        // partial write, whitespace-only) file before the empty header is written
        // and synced. Treat that the same as "no file": a fresh, empty, loadable
        // journal (auth_journal is already count=0). The header-only crash variant
        // is healed by the count=0 parse below; this covers the pre-header window.
        // The next insert_new -> persist_authenticated sees count==0 and rewrites the
        // file cleanly via compact (tmp-file + rename), discarding any stale bytes.
        if raw.trim().is_empty() {
            return Ok(cache);
        }
        let mac_key_owned = cache.mac_key.clone().expect("authenticated cache has key");
        let (entries, journal, needs_rewrite) =
            parse_authenticated_journal_entries(&raw, &mac_key_owned)?;
        cache
            .sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .auth_journal = Some(journal);
        for entry in entries {
            cache.insert_loaded(entry);
        }
        cache.prune_expired(current_unix_timestamp()?);
        // Rewrite the journal to a clean committed state when the on-disk file
        // is not one: an uncommitted trailing entry left by a crash mid-persist
        // (so a later append starts at the correct offset), a torn header slot
        // left by a crash mid-header-commit (so both slots are valid again), or
        // a legacy v3 single-header journal (upgraded to the v4 double-buffered
        // layout). The rewrite is the atomic tmp-file + rename compaction.
        if needs_rewrite {
            cache.compact_authenticated_journal(&path, &mac_key_owned)?;
        }
        Ok(cache)
    }

    pub fn insert_new(&mut self, entry: ReplayEntry, now: u64) -> Result<bool, ReplayCacheError> {
        Ok(self.insert_new_outcome(entry, now)? == ReplayInsertOutcome::Inserted)
    }

    /// Reserve a fresh, unseen hello only for the lifetime of its in-flight
    /// handshake. Probers cannot burn a journal entry without the data proof.
    ///
    /// Someone on the path can deliver a copy of a hello ahead of the original. Only
    /// the data proof tells the two apart, and just one of them can commit, so both
    /// may wait for it if `admit_copy` has room for one more.
    pub(crate) fn reserve_pending(
        &mut self,
        entry: &ReplayEntry,
        now: u64,
        admit_copy: impl FnOnce() -> bool,
    ) -> bool {
        self.prune_expired(now);
        let is_copy = self.pending_nonces.contains_key(&entry.nonce);
        if !is_copy && self.pending_nonces.len() >= self.capacity.max(1) {
            return false;
        }
        if !(self.is_fresh(entry.timestamp, now)
            && !self.nonces.contains(&entry.nonce)
            && !self.transcripts.contains(&entry.transcript_fingerprint))
        {
            return false;
        }
        if is_copy && !admit_copy() {
            return false;
        }
        *self.pending_nonces.entry(entry.nonce).or_default() += 1;
        true
    }

    pub(crate) fn release_pending(&mut self, entry: &ReplayEntry) {
        if let Some(in_flight) = self.pending_nonces.get_mut(&entry.nonce) {
            *in_flight -= 1;
            if *in_flight == 0 {
                self.pending_nonces.remove(&entry.nonce);
            }
        }
    }

    fn stage_insert_for_source(
        &mut self,
        entry: ReplayEntry,
        now: u64,
        source: IpAddr,
    ) -> ReplayInsertOutcome {
        self.prune_expired(now);
        if self.capacity > 0
            && self
                .source_commits
                .get(&source)
                .is_some_and(|count| *count >= (self.capacity / 4).max(1))
        {
            return ReplayInsertOutcome::CacheFull;
        }
        let nonce = entry.nonce;
        let outcome = self.stage_insert(entry, now);
        if outcome == ReplayInsertOutcome::Inserted && self.capacity > 0 {
            *self.source_commits.entry(source).or_default() += 1;
            self.nonce_sources.insert(nonce, source);
        }
        outcome
    }

    /// Reverses ONLY the exact failed staged batch from in-memory state.
    /// Unlike `pop_pushed_entry`, this is safe under concurrent staging where
    /// newer batches have pushed entries after the failed batch.
    fn rollback_staged_batch(&mut self, failed_nonces: &HashSet<[u8; 8]>) {
        let mut to_remove = HashSet::new();
        for nonce in failed_nonces {
            if self.uncommitted_nonces.remove(nonce) {
                to_remove.insert(*nonce);
            }
        }
        if to_remove.is_empty() {
            return;
        }
        self.order.retain(|entry| {
            if to_remove.contains(&entry.nonce) {
                self.nonces.remove(&entry.nonce);
                self.transcripts.remove(&entry.transcript_fingerprint);
                if let Some(source) = self.nonce_sources.remove(&entry.nonce) {
                    if let Some(count) = self.source_commits.get_mut(&source) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.source_commits.remove(&source);
                        }
                    }
                }
                false
            } else {
                true
            }
        });
        self.oldest_timestamp = self.order.iter().map(|entry| entry.timestamp).min();
        if self.path.is_some() && self.mac_key.is_none() {
            self.encoded_entries.clear();
            self.encoded_entries
                .extend(self.order.iter().map(encode_plain_entry));
        }
    }

    /// Builds a snapshot of all entries committed so far plus `batch_nonces`,
    /// excluding entries belonging to later uncommitted batches still waiting
    /// for their own `fsync`.
    fn compaction_snapshot(&self, batch_nonces: &HashSet<[u8; 8]>) -> VecDeque<ReplayEntry> {
        self.order
            .iter()
            .filter(|entry| {
                !self.uncommitted_nonces.contains(&entry.nonce)
                    || batch_nonces.contains(&entry.nonce)
            })
            .cloned()
            .collect()
    }

    /// Stages `entry` under `cache` (holding `cache` only for microseconds so
    /// incoming `try_lock()` reservations never hit `WouldBlock` during disk I/O),
    /// then synchronously persists the batch via group-commit under the decoupled
    /// journal I/O lock before returning.
    ///
    /// - Never holds `cache`, `sync_io.queue`, and `sync_io.journal` simultaneously
    ///   (ABBA deadlock impossible).
    /// - Never returns `Ok(ReplayInsertOutcome::Inserted)` until an `fsync`
    ///   covering this caller's own entry has completed on disk.
    /// - On disk I/O error, rolls back ONLY the failed batch (including
    ///   `source_commits`/`nonce_sources`/`oldest_timestamp`) and delivers `Err`
    ///   to every waiter in that batch.
    pub(crate) fn commit_shared(
        cache: &Mutex<ReplayCache>,
        entry: ReplayEntry,
        now: u64,
        source: Option<IpAddr>,
    ) -> Result<ReplayInsertOutcome, ReplayCacheError> {
        let (sync_io, path, mac_key, capacity) = {
            let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
            if guard.capacity == 0 {
                return Ok(ReplayInsertOutcome::Inserted);
            }
            if !guard.pending_persist.is_empty() {
                return match source {
                    Some(src) => guard.insert_new_outcome_for_source(entry, now, src),
                    None => guard.insert_new_outcome(entry, now),
                };
            }
            let outcome = match source {
                Some(src) => guard.stage_insert_for_source(entry.clone(), now, src),
                None => guard.stage_insert(entry.clone(), now),
            };
            if outcome != ReplayInsertOutcome::Inserted {
                return Ok(outcome);
            }
            let Some(path) = guard.path.clone() else {
                return Ok(ReplayInsertOutcome::Inserted);
            };
            guard.uncommitted_nonces.insert(entry.nonce);
            (
                Arc::clone(&guard.sync_io),
                path,
                guard.mac_key.clone(),
                guard.capacity,
            )
        };

        let (done_tx, done_rx) =
            std::sync::mpsc::sync_channel::<Result<(), (io::ErrorKind, String)>>(1);
        let first_batch = {
            let mut queue = sync_io.queue.lock().unwrap_or_else(|p| p.into_inner());
            queue.waiting.push(PendingSyncCommit {
                entry,
                done: done_tx,
            });
            if queue.leader_active {
                None
            } else {
                queue.leader_active = true;
                Some(std::mem::take(&mut queue.waiting))
            }
        };

        if let Some(mut batch) = first_batch {
            struct LeaderGuard<'a> {
                sync_io: &'a SyncReplayCoordinator,
                active: bool,
            }
            impl Drop for LeaderGuard<'_> {
                fn drop(&mut self) {
                    if !self.active {
                        return;
                    }
                    let mut queue = self.sync_io.queue.lock().unwrap_or_else(|p| p.into_inner());
                    queue.leader_active = false;
                    for item in queue.waiting.drain(..) {
                        let _ = item.done.send(Err((
                            io::ErrorKind::Other,
                            "replay cache sync leader aborted".to_owned(),
                        )));
                    }
                }
            }
            let mut leader_guard = LeaderGuard {
                sync_io: &sync_io,
                active: true,
            };

            loop {
                let batch_entries: Vec<ReplayEntry> =
                    batch.iter().map(|item| item.entry.clone()).collect();
                let batch_nonces: HashSet<[u8; 8]> =
                    batch_entries.iter().map(|e| e.nonce).collect();

                let persist_result = Self::persist_shared_batch(
                    cache,
                    &sync_io,
                    &path,
                    mac_key.as_ref(),
                    capacity,
                    &batch_entries,
                    &batch_nonces,
                );

                {
                    let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                    match &persist_result {
                        Ok(()) => {
                            for nonce in &batch_nonces {
                                guard.uncommitted_nonces.remove(nonce);
                            }
                        }
                        Err(_) => {
                            guard.rollback_staged_batch(&batch_nonces);
                        }
                    }
                }

                let notify_result: Result<(), (io::ErrorKind, String)> = match persist_result {
                    Ok(()) => Ok(()),
                    Err(ReplayCacheError::Io(err)) => Err((err.kind(), err.to_string())),
                    Err(other) => Err((io::ErrorKind::Other, other.to_string())),
                };
                for item in batch.drain(..) {
                    let _ = item.done.send(notify_result.clone());
                }

                let next_batch = {
                    let mut queue = sync_io.queue.lock().unwrap_or_else(|p| p.into_inner());
                    if queue.waiting.is_empty() {
                        queue.leader_active = false;
                        leader_guard.active = false;
                        None
                    } else {
                        Some(std::mem::take(&mut queue.waiting))
                    }
                };
                match next_batch {
                    Some(next) => batch = next,
                    None => break,
                }
            }
        }

        match done_rx.recv() {
            Ok(Ok(())) => Ok(ReplayInsertOutcome::Inserted),
            Ok(Err((kind, msg))) => Err(ReplayCacheError::Io(io::Error::new(kind, msg))),
            Err(_) => Err(ReplayCacheError::Io(io::Error::other(
                "replay cache sync commit waiter disconnected",
            ))),
        }
    }

    fn persist_shared_batch(
        cache: &Mutex<ReplayCache>,
        sync_io: &SyncReplayCoordinator,
        path: &Path,
        mac_key: Option<&CacheMacKey>,
        capacity: usize,
        batch_entries: &[ReplayEntry],
        batch_nonces: &HashSet<[u8; 8]>,
    ) -> Result<(), ReplayCacheError> {
        let Some(mac_key) = mac_key else {
            let snapshot = {
                let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                guard.compaction_snapshot(batch_nonces)
            };
            let encoded: VecDeque<String> = snapshot.iter().map(encode_plain_entry).collect();
            let _journal = sync_io.journal.lock().unwrap_or_else(|p| p.into_inner());
            let body = serialize_cached_entries(&encoded);
            let tmp = cache_tmp_path(path);
            write_cache_file(&tmp, body.as_bytes())?;
            fs::rename(tmp, path)?;
            return Ok(());
        };

        let stale_threshold = capacity.max(1024) as u64;
        let current_journal = {
            let journal = sync_io.journal.lock().unwrap_or_else(|p| p.into_inner());
            journal.auth_journal
        };
        let mut needs_compaction = match current_journal {
            None => true,
            Some(j) if j.count == 0 => true,
            Some(j) if j.count > stale_threshold => {
                let active_len = {
                    let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                    guard.order.len() as u64
                };
                j.count.saturating_sub(active_len) > stale_threshold
            }
            Some(_) => false,
        };

        if !needs_compaction {
            let mut journal = sync_io.journal.lock().unwrap_or_else(|p| p.into_inner());
            #[cfg(test)]
            if let Some((entered, resume)) = journal.pause_sync_persist_once.take() {
                let _ = entered.send(());
                let _ = resume.recv();
            }
            needs_compaction = journal.append_authenticated_batch(path, mac_key, batch_entries)?;
        }

        if needs_compaction {
            let snapshot = {
                let guard = cache.lock().unwrap_or_else(|p| p.into_inner());
                guard.compaction_snapshot(batch_nonces)
            };
            let mut journal = sync_io.journal.lock().unwrap_or_else(|p| p.into_inner());
            #[cfg(test)]
            if let Some((entered, resume)) = journal.pause_sync_persist_once.take() {
                let _ = entered.send(());
                let _ = resume.recv();
            }
            journal.compact_authenticated_entries(path, mac_key, &snapshot)?;
        }

        Ok(())
    }

    /// A single source may consume at most one quarter of the live replay
    /// journal. Quotas expire with actual retained entries, including clock skew,
    /// rather than a shorter wall-clock admission bucket.
    pub(crate) fn insert_new_outcome_for_source(
        &mut self,
        entry: ReplayEntry,
        now: u64,
        source: IpAddr,
    ) -> Result<ReplayInsertOutcome, ReplayCacheError> {
        self.prune_expired(now);
        if self.capacity > 0
            && self
                .source_commits
                .get(&source)
                .is_some_and(|count| *count >= (self.capacity / 4).max(1))
        {
            return Ok(ReplayInsertOutcome::CacheFull);
        }
        let nonce = entry.nonce;
        let result = self.insert_new_outcome(entry, now)?;
        if result == ReplayInsertOutcome::Inserted && self.capacity > 0 {
            *self.source_commits.entry(source).or_default() += 1;
            self.nonce_sources.insert(nonce, source);
        }
        Ok(result)
    }

    /// Like [`insert_new`] but distinguishes WHY an entry was not inserted.
    ///
    /// The boolean [`insert_new`] collapses four very different conditions —
    /// a genuine replay (nonce/transcript seen), a stale/out-of-window
    /// timestamp, and the cache being full of still-fresh entries — into a
    /// single `false`. Callers that gate a connection on the result must be able
    /// to tell a real replay (close, it is an attack/duplicate) from capacity
    /// exhaustion (a load-shed/operational condition), otherwise once the cache
    /// fills with fresh entries every legitimate handshake is logged and dropped
    /// as a "replay".
    pub fn insert_new_outcome(
        &mut self,
        entry: ReplayEntry,
        now: u64,
    ) -> Result<ReplayInsertOutcome, ReplayCacheError> {
        if self.capacity == 0 {
            return Ok(ReplayInsertOutcome::Inserted);
        }

        // A cache is driven by EITHER the immediate path (this method) OR the
        // deferred path, never both — but flush any queued deferred entries first
        // as defense-in-depth. `persist()` below appends only the newest entry,
        // while a later `persist_pending()` may compact the whole journal; leaving
        // queued entries here would let that compaction re-append lines already
        // written, duplicating journal state after a restart. In practice
        // `pending_persist` is always empty here, so this is a no-op.
        if !self.pending_persist.is_empty() {
            self.persist_pending()?;
        }

        let nonce = entry.nonce;
        let transcript = entry.transcript_fingerprint;
        let outcome = self.stage_insert(entry, now);
        if outcome != ReplayInsertOutcome::Inserted {
            return Ok(outcome);
        }
        if let Err(err) = self.persist() {
            // Roll back the in-memory mutation for THIS entry so memory tracks
            // durable state exactly: a legitimate retry can re-insert (no false
            // Replayed), and no later append skips an entry that was never written.
            if self.pop_pushed_entry().is_some() {
                self.nonces.remove(&nonce);
                self.transcripts.remove(&transcript);
            }
            return Err(err);
        }
        Ok(ReplayInsertOutcome::Inserted)
    }

    /// Like [`Self::insert_new_outcome`] but performs NO disk I/O: the entry is
    /// recorded in memory (so it gates replays immediately, exactly like the
    /// immediate variant) and queued for a later [`Self::persist_pending`], which
    /// runs the blocking journal append + fsync. This lets async callers keep the
    /// dedup decision synchronous under their lock while offloading the fsync to
    /// a blocking thread (issue #24). Until `persist_pending` runs, the entry's
    /// replay protection does not yet survive a restart.
    pub fn insert_new_outcome_deferred(
        &mut self,
        entry: ReplayEntry,
        now: u64,
    ) -> ReplayInsertOutcome {
        if self.capacity == 0 {
            return ReplayInsertOutcome::Inserted;
        }

        let pending = entry.clone();
        let outcome = self.stage_insert(entry, now);
        if outcome == ReplayInsertOutcome::Inserted {
            self.pending_persist.push_back(pending);
        }
        outcome
    }

    /// Construct a pure in-memory mirror of this cache's live retention state
    /// (`path = None`). Used by non-blocking QUIC admission guards so the fast
    /// in-memory gate stays resident while the disk-backed [`ReplayCache`] runs
    /// its journal `fsync` on a blocking worker without holding the gate lock.
    pub(crate) fn in_memory_mirror(&self) -> Self {
        Self {
            capacity: self.capacity,
            window_secs: self.window_secs,
            path: None,
            mac_key: None,
            sync_io: Arc::new(SyncReplayCoordinator::new(
                None,
                #[cfg(all(test, unix))]
                None,
            )),
            order: self.order.clone(),
            oldest_timestamp: self.oldest_timestamp,
            encoded_entries: VecDeque::new(),
            nonces: self.nonces.clone(),
            transcripts: self.transcripts.clone(),
            pending_persist: VecDeque::new(),
            pending_nonces: HashMap::new(),
            uncommitted_nonces: HashSet::new(),
            source_commits: HashMap::new(),
            nonce_sources: HashMap::new(),
            #[cfg(test)]
            prune_scanned_entries: 0,
            #[cfg(test)]
            pause_persist_once: None,
            #[cfg(test)]
            fail_persist_pending: 0,
        }
    }

    /// Stage an entry into an in-memory mirror without queuing a deferred disk
    /// write (`pending_persist` stays empty on mirrors that never touch disk).
    pub(crate) fn insert_in_memory(&mut self, entry: ReplayEntry, now: u64) -> ReplayInsertOutcome {
        if self.capacity == 0 {
            return ReplayInsertOutcome::Inserted;
        }
        self.stage_insert(entry, now)
    }

    /// Advance expiration on the disk-backed cache to match the highest `now`
    /// observed by its paired in-memory gate before replaying queued inserts.
    pub(crate) fn prune_expired_at(&mut self, now: u64) {
        self.prune_expired(now);
    }

    /// Durably persists every entry queued by [`Self::insert_new_outcome_deferred`],
    /// oldest first. This is the blocking half of the deferred insert (journal
    /// append + fsync, or a full compaction); run it off the async executor (e.g.
    /// via `spawn_blocking`). On error the unpersisted remainder stays queued so a
    /// later call retries; the in-memory record is NOT rolled back — the entry
    /// keeps gating replays for this process's lifetime, only its restart
    /// durability is pending.
    pub fn persist_pending(&mut self) -> Result<(), ReplayCacheError> {
        #[cfg(test)]
        if let Some((entered, resume)) = self.pause_persist_once.take() {
            let _ = entered.send(());
            let _ = resume.recv();
        }
        #[cfg(test)]
        if self.fail_persist_pending > 0 {
            self.fail_persist_pending -= 1;
            return Err(ReplayCacheError::Io(io::Error::other(
                "injected persist failure",
            )));
        }
        while let Some(entry) = self.pending_persist.front().cloned() {
            // An entry pruned from memory while queued has already expired: a
            // fresh load would prune its journal line immediately, and skipping
            // it bounds the queue under a persistently failing disk.
            if !self.nonces.contains(&entry.nonce) {
                self.pending_persist.pop_front();
                continue;
            }
            let Some(path) = self.path.clone() else {
                // In-memory cache: nothing to persist.
                self.pending_persist.clear();
                return Ok(());
            };
            let compacted = match self.mac_key.clone() {
                Some(mac_key) => self.persist_authenticated_entry(&path, &mac_key, Some(entry))?,
                None => {
                    // The plain journal is always rewritten whole from
                    // `encoded_entries`, which already includes every queued entry.
                    self.persist_plain(&path)?;
                    true
                }
            };
            if compacted {
                // The write covered EVERY in-memory entry, including everything
                // still queued; appending those again would duplicate journal
                // lines.
                self.pending_persist.clear();
            } else {
                self.pending_persist.pop_front();
            }
        }
        Ok(())
    }

    /// Shared in-memory stage of the insert paths: prune, freshness check, dedup
    /// insert and push — everything except persistence.
    fn stage_insert(&mut self, entry: ReplayEntry, now: u64) -> ReplayInsertOutcome {
        self.prune_expired(now);
        if !self.is_fresh(entry.timestamp, now) {
            return ReplayInsertOutcome::Stale;
        }

        if !self.nonces.insert(entry.nonce) {
            return ReplayInsertOutcome::Replayed;
        }
        if !self.transcripts.insert(entry.transcript_fingerprint) {
            self.nonces.remove(&entry.nonce);
            return ReplayInsertOutcome::Replayed;
        }
        if self.order.len() >= self.capacity {
            self.nonces.remove(&entry.nonce);
            self.transcripts.remove(&entry.transcript_fingerprint);
            return ReplayInsertOutcome::CacheFull;
        }

        self.push_loaded_entry(entry);
        ReplayInsertOutcome::Inserted
    }

    fn is_fresh(&self, timestamp: u64, now: u64) -> bool {
        // Future bound clamped to MAX_FUTURE_SKEW_SECS (not window_secs) to
        // limit future-dated retention; past bound stays at the full replay window.
        timestamp <= now.saturating_add(MAX_FUTURE_SKEW_SECS)
            && timestamp.saturating_add(self.window_secs) >= now
    }

    fn insert_loaded(&mut self, entry: ReplayEntry) {
        self.nonces.insert(entry.nonce);
        self.transcripts.insert(entry.transcript_fingerprint);
        self.push_loaded_entry(entry);
    }

    fn push_loaded_entry(&mut self, entry: ReplayEntry) {
        let encoded =
            (self.path.is_some() && self.mac_key.is_none()).then(|| encode_plain_entry(&entry));
        self.oldest_timestamp = Some(
            self.oldest_timestamp
                .map_or(entry.timestamp, |oldest| oldest.min(entry.timestamp)),
        );
        self.order.push_back(entry);
        if let Some(encoded) = encoded {
            self.encoded_entries.push_back(encoded);
        }
    }

    /// Reverses exactly one [`push_loaded_entry`]: pops the just-pushed entry and,
    /// in plain-on-disk mode, its encoded line. Used to roll back a staged insert
    /// when `persist` fails so in-memory state never drifts ahead of the journal.
    fn pop_pushed_entry(&mut self) -> Option<ReplayEntry> {
        let entry = self.order.pop_back()?;
        if self.oldest_timestamp == Some(entry.timestamp) {
            self.oldest_timestamp = self.order.iter().map(|entry| entry.timestamp).min();
        }
        if self.path.is_some() && self.mac_key.is_none() {
            self.encoded_entries.pop_back();
        }
        Some(entry)
    }

    fn prune_expired(&mut self, now: u64) {
        let Some(oldest) = self.oldest_timestamp else {
            return;
        };
        if oldest.saturating_add(self.window_secs) >= now {
            return;
        }
        let previous_len = self.order.len();
        let window_secs = self.window_secs;
        let is_unexpired = |entry: &ReplayEntry| entry.timestamp.saturating_add(window_secs) >= now;
        // Arrival order is not timestamp order: a still-fresh entry can precede
        // expired entries, even when every timestamp was valid on arrival.
        // Keep recorded future timestamps across clock rollback: once the clock
        // catches up, those handshakes must still be blocked as replays.
        #[cfg(test)]
        let scanned_entries = &mut self.prune_scanned_entries;
        let source_commits = &mut self.source_commits;
        let nonce_sources = &mut self.nonce_sources;
        self.order.retain(|entry| {
            #[cfg(test)]
            {
                *scanned_entries += 1;
            }
            let keep = is_unexpired(entry);
            if !keep {
                if let Some(source) = nonce_sources.remove(&entry.nonce) {
                    if let Some(count) = source_commits.get_mut(&source) {
                        *count -= 1;
                        if *count == 0 {
                            source_commits.remove(&source);
                        }
                    }
                }
            }
            keep
        });
        if self.order.len() == previous_len {
            return;
        }

        // A journal can contain an expired entry whose fields were reused by a
        // later fresh entry. Rebuild from survivors so pruning the old line on
        // load cannot remove the fresh entry's replay protection.
        self.nonces.clear();
        self.transcripts.clear();
        self.oldest_timestamp = None;
        for entry in &self.order {
            self.nonces.insert(entry.nonce);
            self.transcripts.insert(entry.transcript_fingerprint);
            self.oldest_timestamp = Some(
                self.oldest_timestamp
                    .map_or(entry.timestamp, |oldest| oldest.min(entry.timestamp)),
            );
        }
        if self.path.is_some() && self.mac_key.is_none() {
            self.encoded_entries.clear();
            self.encoded_entries
                .extend(self.order.iter().map(encode_plain_entry));
        }
        self.pending_persist.retain(is_unexpired);
        self.uncommitted_nonces
            .retain(|nonce| self.nonces.contains(nonce));
        // The authenticated count/tail still describe the committed on-disk
        // chain, including expired lines, until its next atomic compaction.
    }

    fn persist(&mut self) -> Result<(), ReplayCacheError> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let Some(mac_key) = self.mac_key.clone() else {
            return self.persist_plain(&path);
        };

        self.persist_authenticated(&path, &mac_key)
    }

    fn persist_plain(&self, path: &Path) -> Result<(), ReplayCacheError> {
        let body = serialize_cached_entries(&self.encoded_entries);
        let tmp = cache_tmp_path(path);
        write_cache_file(&tmp, body.as_bytes())?;
        fs::rename(tmp, path)?;
        Ok(())
    }

    fn persist_authenticated(
        &mut self,
        path: &Path,
        mac_key: &CacheMacKey,
    ) -> Result<(), ReplayCacheError> {
        let entry = self.order.back().cloned();
        self.persist_authenticated_entry(path, mac_key, entry)
            .map(|_compacted| ())
    }

    /// Appends `entry` to the committed journal, or compacts (rewriting the whole
    /// journal from the in-memory `order`) when appending is impossible or
    /// uneconomical. Returns `true` when the write was a compaction: a compaction
    /// persists EVERY in-memory entry — including any still queued in
    /// `pending_persist` — so a caller draining that queue must stop rather than
    /// re-append already-durable entries (duplicating journal lines).
    fn persist_authenticated_entry(
        &mut self,
        path: &Path,
        mac_key: &CacheMacKey,
        entry: Option<ReplayEntry>,
    ) -> Result<bool, ReplayCacheError> {
        let mut journal_io = self
            .sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(journal) = journal_io.auth_journal else {
            journal_io.compact_authenticated_entries(path, mac_key, &self.order)?;
            return Ok(true);
        };
        if journal.count == 0 || self.should_compact_authenticated_journal(journal) {
            journal_io.compact_authenticated_entries(path, mac_key, &self.order)?;
            return Ok(true);
        }
        let Some(entry) = entry else {
            journal_io.compact_authenticated_entries(path, mac_key, &self.order)?;
            return Ok(true);
        };
        let needs_compact =
            journal_io.append_authenticated_batch(path, mac_key, std::slice::from_ref(&entry))?;
        if needs_compact {
            journal_io.compact_authenticated_entries(path, mac_key, &self.order)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn should_compact_authenticated_journal(&self, journal: AuthJournalState) -> bool {
        let active_len = self.order.len() as u64;
        let stale_entries = journal.count.saturating_sub(active_len);
        let stale_threshold = self.capacity.max(1024) as u64;
        stale_entries > stale_threshold
    }

    fn compact_authenticated_journal(
        &mut self,
        path: &Path,
        mac_key: &CacheMacKey,
    ) -> Result<(), ReplayCacheError> {
        let mut journal_io = self
            .sync_io
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        journal_io.compact_authenticated_entries(path, mac_key, &self.order)
    }
}

/// Derives the temp path for the atomic tmp-file + rename writes by APPENDING
/// `.tmp` to the FULL cache file name (`parallax-replay.cache.0rtt` ->
/// `parallax-replay.cache.0rtt.tmp`). `Path::with_extension("tmp")` would
/// REPLACE the final extension instead, mapping the sibling `.cache.0rtt` and
/// `.cache.marker` caches onto the SAME `<dir>/parallax-replay.cache.tmp` —
/// and since each sibling cache has its own lock, concurrent compaction could
/// rename one cache's (same-PSK, MAC-valid) content into the other's file.
fn cache_tmp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

/// Upper bound on a replay journal file read at startup so a corrupted or
/// planted multi-gigabyte file cannot exhaust memory before MAC verification.
fn max_cache_file_bytes(capacity: usize) -> usize {
    capacity
        .max(1024)
        .saturating_mul(4)
        .saturating_mul(256)
        .max(32 * 1024 * 1024)
}

/// Read the replay-cache journal, refusing to follow a symlinked final path
/// component on unix (`O_NOFOLLOW`), matching the project's secret-file discipline
/// (`config::read_secret_config_file`, the cache write helpers' 0600). Bounded to
/// `max_bytes` so an oversized/planted file fails closed instead of OOMing.
fn read_cache_file(path: &Path, max_bytes: usize) -> io::Result<String> {
    let file = open_regular_file(path)?;
    let mut raw = Vec::new();
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut raw)?;
    if raw.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("replay cache file exceeds maximum size ({max_bytes} bytes)"),
        ));
    }
    String::from_utf8(raw).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn open_cache_file_for_append(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    require_regular_file(&file.metadata()?)?;
    Ok(file)
}

fn write_cache_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let _ = fs::remove_file(path);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.flush()?;
    // Make the contents durable. This helper backs both the runtime journal
    // compaction and the load-time self-heal, and compaction renames this file
    // into place: without the fsync a crash can leave the renamed file empty or
    // truncated (forcing a re-heal or, worse, an unloadable cache). `flush` alone
    // only reaches the OS page cache.
    file.sync_all()
}

#[cfg(all(test, unix))]
thread_local! {
    // Test-only observation of the actual directory selected for sync. On-disk
    // crash durability itself cannot be asserted without a crash/fault harness.
    static LAST_FSYNC_PARENT_DIR: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Sync `path`'s parent directory after a rename. A Unix directory open or sync
/// failure must reject the commit, including unsupported-filesystem errors.
#[cfg(unix)]
fn fsync_parent_dir(
    path: &Path,
    #[cfg(test)] failure: Option<DirectorySyncFailure>,
) -> io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let open = || -> io::Result<fs::File> {
        #[cfg(test)]
        if matches!(failure, Some(DirectorySyncFailure::Open)) {
            return Err(io::Error::other("injected directory-open failure"));
        }
        fs::File::open(dir)
    };
    let dir_file = open()?;
    #[cfg(test)]
    LAST_FSYNC_PARENT_DIR.with(|last| *last.borrow_mut() = Some(dir.to_path_buf()));
    #[cfg(test)]
    if matches!(failure, Some(DirectorySyncFailure::Sync)) {
        return Err(io::Error::other("injected directory-sync failure"));
    }
    dir_file.sync_all()
}

// Preserve the existing non-Unix behavior. This branch does not provide the
// Unix directory-entry durability guarantee; no portable directory sync is used.
#[cfg(not(unix))]
fn fsync_parent_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

pub fn current_unix_timestamp() -> Result<u64, ReplayCacheError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ReplayCacheError::Clock)?
        .as_secs())
}

fn parse_entry(line: &str) -> Result<ReplayEntry, ReplayCacheError> {
    let mut parts = line.split_whitespace();
    let timestamp = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?
        .parse::<u64>()
        .map_err(|_| ReplayCacheError::MalformedLine(line.to_owned()))?;
    let nonce_hex = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?;
    let transcript_hex = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?;
    if parts.next().is_some() {
        return Err(ReplayCacheError::MalformedLine(line.to_owned()));
    }

    let mut nonce = [0_u8; 8];
    decode_hex_exact(nonce_hex, &mut nonce)?;
    let mut transcript_fingerprint = [0_u8; 32];
    decode_hex_exact(transcript_hex, &mut transcript_fingerprint)?;
    Ok(ReplayEntry {
        timestamp,
        nonce,
        transcript_fingerprint,
    })
}

/// Parses a full authenticated journal (v4 double-buffered, or legacy v3
/// single-header). Returns the entries, the committed journal state, and
/// whether the caller must rewrite the file to a clean committed state (an
/// uncommitted trailing entry, a torn header slot, or a legacy v3 layout that
/// needs upgrading).
fn parse_authenticated_journal_entries(
    raw: &str,
    mac_key: &CacheMacKey,
) -> Result<(Vec<ReplayEntry>, AuthJournalState, bool), ReplayCacheError> {
    if raw.starts_with(LEGACY_AUTH_JOURNAL_VERSION_V3) {
        let (header, body) = raw.split_once('\n').ok_or_else(|| {
            ReplayCacheError::MalformedLine("missing replay cache header".to_owned())
        })?;
        let (count, tail_mac) = parse_legacy_v3_journal_header(header, mac_key)?;
        let (entries, _has_uncommitted_tail) =
            parse_authenticated_journal_body(body, mac_key, count, &tail_mac)?;
        let journal = AuthJournalState {
            generation: 0,
            count,
            tail_mac,
            active_slot: 0,
        };
        // A v3 journal is ALWAYS rewritten on load: the upgrade to the v4
        // double-buffered layout rides the same atomic compaction that heals an
        // uncommitted tail, so the single-header format (and its torn-header
        // startup wedge) disappears after the first load.
        return Ok((entries, journal, true));
    }

    // v4 layout: AUTH_JOURNAL_HEADER_SLOTS fixed-length header slots back to
    // back, then the entry lines. Pick the highest-generation slot whose MAC
    // verifies: the per-insert header commit only ever overwrites the slot NOT
    // holding the newest committed generation, so a crash mid-commit tears at
    // most that one slot and the other still holds the last committed state.
    // Both header and torn-slot bytes come from our own ASCII writes, so a torn
    // slot never breaks the UTF-8 read; `str::get` guards the residual
    // (externally corrupted) non-boundary case without panicking.
    let mut best: Option<(usize, HeaderSlot)> = None;
    let mut any_slot_invalid = false;
    let mut saw_mac_mismatch = false;
    for slot_index in 0..AUTH_JOURNAL_HEADER_SLOTS {
        let start = slot_index * AUTH_JOURNAL_HEADER_LEN;
        let raw_slot = raw.get(start..start + AUTH_JOURNAL_HEADER_LEN);
        match raw_slot.map(|slot| parse_authenticated_journal_header_slot(slot, mac_key)) {
            Some(Ok(slot)) => {
                // Strictly-greater keeps the LOWEST index on a generation tie
                // (identical twin slots written by a compaction).
                let newer = match &best {
                    Some((_, current)) => slot.generation > current.generation,
                    None => true,
                };
                if newer {
                    best = Some((slot_index, slot));
                }
            }
            Some(Err(err)) => {
                any_slot_invalid = true;
                saw_mac_mismatch |= matches!(err, ReplayCacheError::MacMismatch);
            }
            None => any_slot_invalid = true,
        }
    }
    let Some((active_slot, header)) = best else {
        // NO slot verifies: fail closed exactly like the v3 single-header
        // format did. Chain-walk recovery is deliberately NOT attempted — a
        // trusted header count is what distinguishes a torn-header crash from
        // malicious truncation of committed entries.
        return Err(if saw_mac_mismatch {
            ReplayCacheError::MacMismatch
        } else {
            ReplayCacheError::MalformedLine("no valid replay cache header slot".to_owned())
        });
    };
    let body = raw.get(AUTH_JOURNAL_HEADER_REGION_LEN..).ok_or_else(|| {
        ReplayCacheError::MalformedLine("truncated replay cache header region".to_owned())
    })?;
    let (entries, has_uncommitted_tail) =
        parse_authenticated_journal_body(body, mac_key, header.count, &header.tail_mac)?;
    let journal = AuthJournalState {
        generation: header.generation,
        count: header.count,
        tail_mac: header.tail_mac,
        active_slot,
    };
    // A torn (invalid) slot is healed by the same rewrite that drops an
    // uncommitted tail; the two almost always co-occur (the entry append is
    // synced BEFORE the header commit that a crash tears).
    Ok((entries, journal, has_uncommitted_tail || any_slot_invalid))
}

/// Verifies the entry lines in `body` against a trusted (MAC-verified) header
/// `count`/`tail_mac`. Returns the committed entries and whether uncommitted
/// trailing lines follow them.
fn parse_authenticated_journal_body(
    body: &str,
    mac_key: &CacheMacKey,
    count: u64,
    tail_mac: &[u8; 32],
) -> Result<(Vec<ReplayEntry>, bool), ReplayCacheError> {
    let mut entries = Vec::with_capacity(count.min(8192) as usize);
    let mut previous_mac = [0_u8; 32];
    let mut lines = body.lines().filter(|line| !line.trim().is_empty());
    for index in 1..=count {
        let line = lines.next().ok_or_else(|| {
            ReplayCacheError::MalformedLine("truncated replay journal".to_owned())
        })?;
        let (entry, entry_mac) =
            parse_authenticated_journal_entry(line, mac_key, index, &previous_mac)?;
        previous_mac = entry_mac;
        entries.push(entry);
    }
    if !bool::from(previous_mac.ct_eq(tail_mac)) {
        return Err(ReplayCacheError::MacMismatch);
    }
    // A crash between the durable entry append and the header-slot commit can
    // leave one (or more) committed-looking lines beyond `count`. The header
    // (and its validated tail MAC) is authoritative, so we accept the prefix
    // but flag the uncommitted tail so the caller can rewrite the file to the
    // committed length. Without this, the next append seeks past the stale
    // line, and a later restart parses it as the committed next entry and fails
    // with MacMismatch, blocking startup.
    let has_uncommitted_tail = lines.next().is_some();
    Ok((entries, has_uncommitted_tail))
}

/// One MAC-verified v4 header slot, before slot selection.
struct HeaderSlot {
    generation: u64,
    count: u64,
    tail_mac: [u8; 32],
}

fn parse_authenticated_journal_header_slot(
    raw_slot: &str,
    mac_key: &CacheMacKey,
) -> Result<HeaderSlot, ReplayCacheError> {
    let header = raw_slot
        .strip_suffix('\n')
        .ok_or_else(|| ReplayCacheError::MalformedLine("unterminated header slot".to_owned()))?;
    let mut parts = header.split_whitespace();
    if parts.next() != Some(AUTH_JOURNAL_VERSION) {
        return Err(ReplayCacheError::MalformedLine(header.to_owned()));
    }
    let generation_hex = parts
        .next()
        .and_then(|part| part.strip_prefix("gen="))
        .ok_or_else(|| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let count_hex = parts
        .next()
        .and_then(|part| part.strip_prefix("count="))
        .ok_or_else(|| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let tail_hex = parts
        .next()
        .and_then(|part| part.strip_prefix("tail="))
        .ok_or_else(|| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let header_mac_hex = parts
        .next()
        .and_then(|part| part.strip_prefix("mac="))
        .ok_or_else(|| ReplayCacheError::MalformedLine(header.to_owned()))?;
    if parts.next().is_some() {
        return Err(ReplayCacheError::MalformedLine(header.to_owned()));
    }

    let generation = u64::from_str_radix(generation_hex, 16)
        .map_err(|_| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let count = u64::from_str_radix(count_hex, 16)
        .map_err(|_| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let mut tail_mac = [0_u8; 32];
    decode_hex_exact(tail_hex, &mut tail_mac)?;
    let mut expected_header_mac = [0_u8; 32];
    decode_hex_exact(header_mac_hex, &mut expected_header_mac)?;
    let actual_header_mac = cache_journal_header_mac(mac_key, generation, count, &tail_mac);
    if !bool::from(actual_header_mac.ct_eq(&expected_header_mac)) {
        return Err(ReplayCacheError::MacMismatch);
    }

    Ok(HeaderSlot {
        generation,
        count,
        tail_mac,
    })
}

/// Parses and verifies a legacy v3 single-header line (no generation binding).
/// Read-only compatibility for the upgrade-on-first-load path; v3 headers are
/// never written.
fn parse_legacy_v3_journal_header(
    header: &str,
    mac_key: &CacheMacKey,
) -> Result<(u64, [u8; 32]), ReplayCacheError> {
    let mut parts = header.split_whitespace();
    if parts.next() != Some(LEGACY_AUTH_JOURNAL_VERSION_V3) {
        return Err(ReplayCacheError::MalformedLine(header.to_owned()));
    }
    let count_hex = parts
        .next()
        .and_then(|part| part.strip_prefix("count="))
        .ok_or_else(|| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let tail_hex = parts
        .next()
        .and_then(|part| part.strip_prefix("tail="))
        .ok_or_else(|| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let header_mac_hex = parts
        .next()
        .and_then(|part| part.strip_prefix("mac="))
        .ok_or_else(|| ReplayCacheError::MalformedLine(header.to_owned()))?;
    if parts.next().is_some() {
        return Err(ReplayCacheError::MalformedLine(header.to_owned()));
    }

    let count = u64::from_str_radix(count_hex, 16)
        .map_err(|_| ReplayCacheError::MalformedLine(header.to_owned()))?;
    let mut tail_mac = [0_u8; 32];
    decode_hex_exact(tail_hex, &mut tail_mac)?;
    let mut expected_header_mac = [0_u8; 32];
    decode_hex_exact(header_mac_hex, &mut expected_header_mac)?;
    let actual_header_mac = legacy_cache_journal_header_mac_v3(mac_key, count, &tail_mac);
    if !bool::from(actual_header_mac.ct_eq(&expected_header_mac)) {
        return Err(ReplayCacheError::MacMismatch);
    }

    Ok((count, tail_mac))
}

fn parse_authenticated_journal_entry(
    line: &str,
    mac_key: &CacheMacKey,
    index: u64,
    expected_previous_mac: &[u8; 32],
) -> Result<(ReplayEntry, [u8; 32]), ReplayCacheError> {
    let mut parts = line.split_whitespace();
    let timestamp = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?
        .parse::<u64>()
        .map_err(|_| ReplayCacheError::MalformedLine(line.to_owned()))?;
    let nonce_hex = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?;
    let transcript_hex = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?;
    let previous_mac_hex = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?;
    let entry_mac_hex = parts
        .next()
        .ok_or_else(|| ReplayCacheError::MalformedLine(line.to_owned()))?;
    if parts.next().is_some() {
        return Err(ReplayCacheError::MalformedLine(line.to_owned()));
    }

    let mut nonce = [0_u8; 8];
    decode_hex_exact(nonce_hex, &mut nonce)?;
    let mut transcript_fingerprint = [0_u8; 32];
    decode_hex_exact(transcript_hex, &mut transcript_fingerprint)?;
    let mut previous_mac = [0_u8; 32];
    decode_hex_exact(previous_mac_hex, &mut previous_mac)?;
    if !bool::from(previous_mac.ct_eq(expected_previous_mac)) {
        return Err(ReplayCacheError::MacMismatch);
    }
    let mut expected_entry_mac = [0_u8; 32];
    decode_hex_exact(entry_mac_hex, &mut expected_entry_mac)?;
    let actual_entry_mac = cache_journal_entry_mac(
        mac_key,
        index,
        timestamp,
        &nonce,
        &transcript_fingerprint,
        expected_previous_mac,
    );
    if !bool::from(actual_entry_mac.ct_eq(&expected_entry_mac)) {
        return Err(ReplayCacheError::MacMismatch);
    }

    Ok((
        ReplayEntry {
            timestamp,
            nonce,
            transcript_fingerprint,
        },
        actual_entry_mac,
    ))
}

fn serialize_cached_entries(entries: &VecDeque<String>) -> String {
    let mut body = String::with_capacity(entries.iter().map(String::len).sum());
    for entry in entries {
        body.push_str(entry);
    }
    body
}

fn encode_plain_entry(entry: &ReplayEntry) -> String {
    let mut line = String::with_capacity(103);
    line.push_str(&entry.timestamp.to_string());
    line.push(' ');
    push_hex(&mut line, &entry.nonce);
    line.push(' ');
    push_hex(&mut line, &entry.transcript_fingerprint);
    line.push('\n');
    line
}

fn serialize_authenticated_journal(
    entries: &VecDeque<ReplayEntry>,
    mac_key: &CacheMacKey,
) -> (String, AuthJournalState) {
    let mut body = String::new();
    let mut previous_mac = [0_u8; 32];
    let mut count = 0_u64;
    for entry in entries {
        count += 1;
        let (line, entry_mac) =
            encode_authenticated_journal_entry(mac_key, count, entry, &previous_mac);
        body.push_str(&line);
        previous_mac = entry_mac;
    }

    // A compaction replaces the whole file atomically (tmp + rename), so the
    // generation counter restarts: both slots are written identically at
    // generation 1, the tie-break picks slot 0 as active, and the next insert
    // commits generation 2 into slot 1. Generations only order slots WITHIN one
    // file, so the restart is harmless.
    let journal = AuthJournalState {
        generation: 1,
        count,
        tail_mac: previous_mac,
        active_slot: 0,
    };
    let header =
        authenticated_journal_header(mac_key, journal.generation, count, &journal.tail_mac);
    let mut raw = String::with_capacity(AUTH_JOURNAL_HEADER_REGION_LEN + body.len());
    for _ in 0..AUTH_JOURNAL_HEADER_SLOTS {
        raw.push_str(&header);
    }
    raw.push_str(&body);
    (raw, journal)
}

/// Encodes ONE fixed-length v4 header slot. The `generation` is bound into the
/// header MAC so a stale slot can never masquerade as a newer commit; the
/// loader picks the highest-generation slot that verifies.
fn authenticated_journal_header(
    mac_key: &CacheMacKey,
    generation: u64,
    count: u64,
    tail_mac: &[u8; 32],
) -> String {
    let header_mac = cache_journal_header_mac(mac_key, generation, count, tail_mac);
    let mut raw = String::with_capacity(AUTH_JOURNAL_HEADER_LEN);
    raw.push_str(AUTH_JOURNAL_VERSION);
    raw.push_str(" gen=");
    raw.push_str(&format!("{generation:016x}"));
    raw.push_str(" count=");
    raw.push_str(&format!("{count:016x}"));
    raw.push_str(" tail=");
    push_hex(&mut raw, tail_mac);
    raw.push_str(" mac=");
    push_hex(&mut raw, &header_mac);
    raw.push('\n');
    debug_assert_eq!(raw.len(), AUTH_JOURNAL_HEADER_LEN);
    raw
}

fn encode_authenticated_journal_entry(
    mac_key: &CacheMacKey,
    index: u64,
    entry: &ReplayEntry,
    previous_mac: &[u8; 32],
) -> (String, [u8; 32]) {
    let entry_mac = cache_journal_entry_mac(
        mac_key,
        index,
        entry.timestamp,
        &entry.nonce,
        &entry.transcript_fingerprint,
        previous_mac,
    );
    let mut line = String::with_capacity(240);
    line.push_str(&entry.timestamp.to_string());
    line.push(' ');
    push_hex(&mut line, &entry.nonce);
    line.push(' ');
    push_hex(&mut line, &entry.transcript_fingerprint);
    line.push(' ');
    push_hex(&mut line, previous_mac);
    line.push(' ');
    push_hex(&mut line, &entry_mac);
    line.push('\n');
    (line, entry_mac)
}

fn cache_mac_key(key_material: &[u8]) -> CacheMacKey {
    let mut mac = HmacSha256::new_from_slice(key_material).expect("HMAC accepts any key length");
    mac.update(CACHE_KEY_LABEL);
    let mut digest = mac.finalize().into_bytes();
    cache_mac_key_from_digest(&mut digest)
}

fn cache_mac_key_from_digest(digest: &mut [u8]) -> CacheMacKey {
    // The only production input is SHA-256's fixed 32-byte output. Construct
    // directly in the wiping owner, then erase the named digest copy.
    let mut key = CacheMacKey([0_u8; 32]);
    key.0.copy_from_slice(digest);
    digest.zeroize();
    key
}

/// v4 header-slot MAC: binds the GENERATION as well as the count/tail so a
/// stale-but-intact slot can never be replayed as a newer commit — slot
/// selection on load orders by generation, and only MAC-verified generations
/// participate. The 8-byte generation prefix also makes the MAC input 8 bytes
/// longer than the legacy v3 header MAC's, so the two can never collide under
/// the shared label.
fn cache_journal_header_mac(
    mac_key: &CacheMacKey,
    generation: u64,
    count: u64,
    tail_mac: &[u8; 32],
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(&mac_key.0).expect("HMAC accepts any key length");
    mac.update(CACHE_JOURNAL_HEADER_MAC_LABEL);
    mac.update(&generation.to_be_bytes());
    mac.update(&count.to_be_bytes());
    mac.update(tail_mac);
    mac.finalize().into_bytes().into()
}

/// Legacy v3 header MAC (no generation). Verify-only: used to authenticate a
/// pre-upgrade journal before it is rewritten in the v4 layout.
fn legacy_cache_journal_header_mac_v3(
    mac_key: &CacheMacKey,
    count: u64,
    tail_mac: &[u8; 32],
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(&mac_key.0).expect("HMAC accepts any key length");
    mac.update(CACHE_JOURNAL_HEADER_MAC_LABEL);
    mac.update(&count.to_be_bytes());
    mac.update(tail_mac);
    mac.finalize().into_bytes().into()
}

fn cache_journal_entry_mac(
    mac_key: &CacheMacKey,
    index: u64,
    timestamp: u64,
    nonce: &[u8; 8],
    transcript_fingerprint: &[u8; 32],
    previous_mac: &[u8; 32],
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(&mac_key.0).expect("HMAC accepts any key length");
    mac.update(CACHE_JOURNAL_ENTRY_MAC_LABEL);
    mac.update(&index.to_be_bytes());
    mac.update(&timestamp.to_be_bytes());
    mac.update(nonce);
    mac.update(transcript_fingerprint);
    mac.update(previous_mac);
    mac.finalize().into_bytes().into()
}

fn decode_hex_exact(input: &str, out: &mut [u8]) -> Result<(), ReplayCacheError> {
    if input.len() != out.len() * 2 {
        return Err(ReplayCacheError::MalformedHex);
    }
    for (idx, chunk) in input.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[idx] = (hex_value(chunk[0])? << 4) | hex_value(chunk[1])?;
    }
    Ok(())
}

fn hex_value(byte: u8) -> Result<u8, ReplayCacheError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ReplayCacheError::MalformedHex),
    }
}

#[cfg(kani)]
mod proofs {
    use super::cache_mac_key_from_digest;

    /// Proves the shipping post-HMAC copy/wipe over every 32-byte digest and
    /// observation index. This excludes HMAC internals, compiler-created copies
    /// and filesystem/crash behavior.
    #[kani::proof]
    #[kani::unwind(33)]
    fn cache_mac_key_copy_preserves_bytes_and_wipes_digest() {
        let mut digest: [u8; 32] = kani::any();
        let before = digest;
        let index: usize = kani::any();
        kani::assume(index < digest.len());
        let key = cache_mac_key_from_digest(&mut digest);
        assert_eq!(key.0[index], before[index]);
        assert_eq!(digest[index], 0);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn source_quota_preserves_other_sources_and_expires_with_entries() {
        let mut cache = ReplayCache::new(8);
        let source = "192.0.2.1".parse().unwrap();
        let other = "192.0.2.2".parse().unwrap();
        let entry = |n| ReplayEntry {
            timestamp: 100,
            nonce: [n; 8],
            transcript_fingerprint: [n; 32],
        };
        for n in 1..=2 {
            assert_eq!(
                cache
                    .insert_new_outcome_for_source(entry(n), 100, source)
                    .unwrap(),
                ReplayInsertOutcome::Inserted
            );
        }
        assert_eq!(
            cache
                .insert_new_outcome_for_source(entry(3), 100, source)
                .unwrap(),
            ReplayInsertOutcome::CacheFull
        );
        assert_eq!(
            cache
                .insert_new_outcome_for_source(entry(4), 100, other)
                .unwrap(),
            ReplayInsertOutcome::Inserted
        );
        let next = ReplayEntry {
            timestamp: 221,
            ..entry(5)
        };
        assert_eq!(
            cache
                .insert_new_outcome_for_source(next, 221, source)
                .unwrap(),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(cache.source_commits.len(), 1);
        assert_eq!(cache.nonce_sources.len(), 1);
    }

    #[test]
    fn pending_reservations_reject_duplicate_stale_and_committed_hellos() {
        let mut cache = ReplayCache::new(8);
        let entry = ReplayEntry {
            timestamp: 100,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        assert!(!cache.reserve_pending(&entry, 221, || true));
        assert!(cache.reserve_pending(&entry, 100, || unreachable!("not a copy")));
        assert!(!cache.reserve_pending(&entry, 100, || false));
        cache.release_pending(&entry);
        assert!(cache.reserve_pending(&entry, 100, || unreachable!("not a copy")));
        assert!(cache.insert_new(entry.clone(), 100).unwrap());
        cache.release_pending(&entry);
        assert!(!cache.reserve_pending(&entry, 100, || true));
    }
    use super::*;

    #[cfg(unix)]
    #[test]
    fn directory_sync_failure_rejects_first_insert_and_allows_retry() {
        for failure in [DirectorySyncFailure::Open, DirectorySyncFailure::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("first-directory-sync.cache");
            let now = current_unix_timestamp().unwrap();
            let key = b"directory-sync-test-key";
            let entry = ReplayEntry {
                timestamp: now,
                nonce: [1; 8],
                transcript_fingerprint: [2; 32],
            };
            let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            cache.set_fail_directory_sync(Some(failure));

            assert!(matches!(
                cache.insert_new_outcome(entry.clone(), now),
                Err(ReplayCacheError::Io(_))
            ));
            assert!(cache.order.is_empty(), "immediate insert must roll back");
            assert!(
                cache.auth_journal_state().is_none(),
                "rename outcome is uncertain"
            );
            assert!(path.exists(), "fault occurs after the actual rename");

            assert!(cache.insert_new(entry.clone(), now).unwrap());
            let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            assert!(!reloaded.insert_new(entry, now).unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_failure_invalidates_old_journal_before_compaction_retry() {
        for failure in [DirectorySyncFailure::Open, DirectorySyncFailure::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("compaction-directory-sync.cache");
            let now = current_unix_timestamp().unwrap();
            let key = b"directory-sync-test-key";
            let entry = |id| ReplayEntry {
                timestamp: now,
                nonce: [id; 8],
                transcript_fingerprint: [id; 32],
            };
            let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            assert!(cache.insert_new(entry(1), now).unwrap());
            assert_eq!(cache.auth_journal_state().unwrap().count, 1);
            // Exercise the existing real compaction route for an externally
            // truncated journal, while its old count/tail remain in memory.
            fs::write(&path, []).unwrap();
            cache.set_fail_directory_sync(Some(failure));
            assert!(matches!(
                cache.insert_new_outcome(entry(2), now),
                Err(ReplayCacheError::Io(_))
            ));
            assert_eq!(cache.order.len(), 1);
            assert!(
                cache.auth_journal_state().is_none(),
                "old count/tail cannot be reused"
            );
            let raw = read_cache_file(&path, max_cache_file_bytes(8)).unwrap();
            let mac_key = cache.mac_key.as_ref().unwrap();
            let (renamed_entries, _, _) =
                parse_authenticated_journal_entries(&raw, mac_key).unwrap();
            assert_eq!(renamed_entries.len(), 2, "rename landed before the error");

            // This must rewrite the rolled-back in-memory state, not append
            // using the old count/tail to the already-replaced two-entry file.
            assert!(cache.insert_new(entry(3), now).unwrap());
            let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            assert_eq!(reloaded.order.len(), 2);
            assert!(!reloaded.insert_new(entry(1), now).unwrap());
            assert!(!reloaded.insert_new(entry(3), now).unwrap());
            assert!(reloaded.insert_new(entry(2), now).unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_failure_rejects_load_time_heal() {
        for failure in [DirectorySyncFailure::Open, DirectorySyncFailure::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("heal-directory-sync.cache");
            let key = b"directory-sync-test-key";
            let (first, second, now) = journal_with_divergent_slots(&path, key);
            tear_header_slot(&path, 0);

            assert!(matches!(
                ReplayCache::load_authenticated_with_window(
                    &path,
                    8,
                    key,
                    DEFAULT_REPLAY_WINDOW_SECS,
                    Some(failure),
                ),
                Err(ReplayCacheError::Io(_))
            ));
            let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            assert!(!reloaded.insert_new(first, now).unwrap());
            assert!(!reloaded.insert_new(second, now).unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_sync_failure_preserves_deferred_queue_for_retry() {
        for failure in [DirectorySyncFailure::Open, DirectorySyncFailure::Sync] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("deferred-directory-sync.cache");
            let now = current_unix_timestamp().unwrap();
            let key = b"directory-sync-test-key";
            let entries = [1, 2].map(|id| ReplayEntry {
                timestamp: now,
                nonce: [id; 8],
                transcript_fingerprint: [id; 32],
            });
            let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            for entry in &entries {
                assert_eq!(
                    cache.insert_new_outcome_deferred(entry.clone(), now),
                    ReplayInsertOutcome::Inserted
                );
            }
            cache.set_fail_directory_sync(Some(failure));
            assert!(matches!(
                cache.persist_pending(),
                Err(ReplayCacheError::Io(_))
            ));
            assert_eq!(cache.pending_persist.len(), 2);
            assert!(cache.auth_journal_state().is_none());
            assert_eq!(
                cache.insert_new_outcome_deferred(entries[0].clone(), now),
                ReplayInsertOutcome::Replayed
            );

            cache.persist_pending().unwrap();
            assert!(cache.pending_persist.is_empty());
            assert_eq!(
                read_cache_file(&path, max_cache_file_bytes(8))
                    .unwrap()
                    .lines()
                    .count(),
                AUTH_JOURNAL_HEADER_SLOTS + 2
            );
            let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            for entry in entries {
                assert!(!reloaded.insert_new(entry, now).unwrap());
            }
        }
    }

    #[test]
    fn cache_mac_key_copy_wipes_the_input_digest() {
        let mut digest = std::array::from_fn::<_, 32, _>(|index| index as u8 + 1);
        let expected = digest;
        let key = cache_mac_key_from_digest(&mut digest);
        assert_eq!(key.0, expected);
        assert_eq!(digest, [0; 32]);
    }

    #[test]
    fn journal_compaction_only_when_stale_entries_exceed_capacity_floor() {
        let mut cache = ReplayCache::new(8);
        let journal = |count| AuthJournalState {
            generation: 1,
            count,
            tail_mac: [0_u8; 32],
            active_slot: 0,
        };
        assert!(!cache.should_compact_authenticated_journal(journal(1024)));
        assert!(cache.should_compact_authenticated_journal(journal(1025)));

        // A larger cache uses its capacity rather than the 1024-entry floor.
        cache = ReplayCache::new(2048);
        assert!(!cache.should_compact_authenticated_journal(journal(2048)));
        assert!(cache.should_compact_authenticated_journal(journal(2049)));
    }

    #[test]
    fn replay_window_constant_and_mac_key_debug_redaction_are_exact() {
        // A mutation from multiplication to addition would silently shorten
        // the two-minute default replay-protection horizon to 62 seconds.
        assert_eq!(DEFAULT_REPLAY_WINDOW_SECS, 120);
        let key = CacheMacKey([0x42; 32]);
        assert_eq!(format!("{key:?}"), "<redacted>");
    }

    #[test]
    fn fresh_authenticated_cache_initializes_and_commits_its_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("initial-journal.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(matches!(
            cache.auth_journal_state(),
            Some(AuthJournalState {
                count: 0,
                generation: 0,
                ..
            })
        ));
        assert!(cache
            .insert_new(
                ReplayEntry {
                    timestamp: now,
                    nonce: [0x13; 8],
                    transcript_fingerprint: [0x24; 32],
                },
                now,
            )
            .unwrap());
        assert!(matches!(
            cache.auth_journal_state(),
            Some(AuthJournalState { count: 1, .. })
        ));
        assert!(fs::read_to_string(&path)
            .unwrap()
            .starts_with(AUTH_JOURNAL_VERSION));
        let reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert_eq!(reloaded.order.len(), 1);
        assert_eq!(reloaded.auth_journal_state().unwrap().count, 1);
    }

    #[test]
    fn uncommitted_header_with_nonempty_stale_prefix_must_compact_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stale-prefix.cache");
        let psk = b"0123456789abcdef0123456789abcdef";
        let mac_key = cache_mac_key(psk);
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [0x51; 8],
            transcript_fingerprint: [0x61; 32],
        };
        let mut cache = ReplayCache::new(8);
        cache.path = Some(path.clone());
        cache.mac_key = Some(mac_key.clone());
        cache.set_auth_journal_state(Some(AuthJournalState {
            generation: 0,
            count: 0,
            tail_mac: [0; 32],
            active_slot: 0,
        }));
        cache.insert_loaded(entry.clone());
        fs::write(&path, b"leftover incomplete header").unwrap();

        assert!(
            cache
                .persist_authenticated_entry(&path, &mac_key, Some(entry.clone()))
                .unwrap(),
            "count=0 must force an atomic rewrite rather than append to stale bytes"
        );
        assert!(fs::read_to_string(&path)
            .unwrap()
            .starts_with(AUTH_JOURNAL_VERSION));
        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, psk).unwrap();
        assert_eq!(
            reloaded.insert_new_outcome(entry, now).unwrap(),
            ReplayInsertOutcome::Replayed
        );
    }

    #[test]
    fn authenticated_append_and_externally_truncated_journal_choose_distinct_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("append-versus-truncated.cache");
        let psk = b"0123456789abcdef0123456789abcdef";
        let mac_key = cache_mac_key(psk);
        let now = current_unix_timestamp().unwrap();
        // These deduplication keys flow into journal MACs. Generate them at
        // runtime rather than using literal-derived cryptographic fixtures.
        let entries: [ReplayEntry; 3] = std::array::from_fn(|_| ReplayEntry {
            timestamp: now,
            nonce: rand::random(),
            transcript_fingerprint: rand::random(),
        });
        let entry = |index: usize| entries[index - 1].clone();
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, psk).unwrap();
        assert!(cache.insert_new(entry(1), now).unwrap());
        assert_eq!(cache.auth_journal_state().unwrap().count, 1);

        cache.insert_loaded(entry(2));
        assert!(
            !cache
                .persist_authenticated_entry(&path, &mac_key, Some(entry(2)))
                .unwrap(),
            "a nonempty authenticated journal must append, not compact"
        );
        assert_eq!(cache.auth_journal_state().unwrap().count, 2);

        // External truncation must be healed by a fresh atomic rewrite even
        // though the in-memory committed header still advertises count=2.
        fs::write(&path, []).unwrap();
        cache.insert_loaded(entry(3));
        assert!(
            cache
                .persist_authenticated_entry(&path, &mac_key, Some(entry(3)))
                .unwrap(),
            "a truncated file must be re-created atomically, not appended"
        );
        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, psk).unwrap();
        for byte in 1..=3 {
            assert_eq!(
                reloaded.insert_new_outcome(entry(byte), now).unwrap(),
                ReplayInsertOutcome::Replayed
            );
        }
    }

    #[test]
    fn authenticated_rollback_never_discards_plain_journal_lines() {
        let mut cache = ReplayCache::new(4);
        cache.path = Some(PathBuf::from("authenticated-journal.cache"));
        cache.mac_key = Some(CacheMacKey([0x11; 32]));
        // Deliberately seed a sentinel in the normally-unused plain queue so
        // the && guard is testable: authenticated rollback must never pop it.
        cache
            .encoded_entries
            .push_back("plain-only sentinel".to_owned());
        let entry = ReplayEntry {
            timestamp: 42,
            nonce: [0x23; 8],
            transcript_fingerprint: [0x34; 32],
        };
        cache.push_loaded_entry(entry.clone());
        assert_eq!(cache.pop_pushed_entry(), Some(entry));
        assert_eq!(
            cache.encoded_entries.front().map(String::as_str),
            Some("plain-only sentinel")
        );
    }

    #[test]
    fn authenticated_pruning_does_not_build_a_plaintext_journal_queue() {
        let mut cache = ReplayCache::new(4);
        cache.path = Some(PathBuf::from("authenticated-journal.cache"));
        cache.mac_key = Some(CacheMacKey([0x11; 32]));
        for (timestamp, byte) in [(100, 1), (1000, 2)] {
            cache.insert_loaded(ReplayEntry {
                timestamp,
                nonce: [byte; 8],
                transcript_fingerprint: [byte; 32],
            });
        }
        assert!(cache.encoded_entries.is_empty());
        cache.prune_expired(1000);
        assert_eq!(cache.order.len(), 1, "the expired entry was pruned");
        assert_eq!(cache.order[0].timestamp, 1000);
        assert!(
            cache.encoded_entries.is_empty(),
            "authenticated journals must never accumulate plaintext encoded entries"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fsync_parent_dir_uses_the_real_journal_directory() {
        let dir = tempfile::tempdir().unwrap();
        LAST_FSYNC_PARENT_DIR.with(|last| last.borrow_mut().take());
        fsync_parent_dir(&dir.path().join("replay.cache"), None).unwrap();
        let synced = LAST_FSYNC_PARENT_DIR.with(|last| last.borrow().clone());
        assert_eq!(synced.as_deref(), Some(dir.path()));
    }

    #[test]
    fn rejects_recent_nonce_or_transcript_replay() {
        let mut cache = ReplayCache::new(8);
        let first = ReplayEntry {
            timestamp: 100,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };

        assert!(cache.insert_new(first.clone(), 100).unwrap());
        assert!(!cache.insert_new(first.clone(), 100).unwrap());
        assert!(!cache
            .insert_new(
                ReplayEntry {
                    timestamp: 101,
                    nonce: [1; 8],
                    transcript_fingerprint: [3; 32],
                },
                101,
            )
            .unwrap());
        assert!(!cache
            .insert_new(
                ReplayEntry {
                    timestamp: 101,
                    nonce: [4; 8],
                    transcript_fingerprint: [2; 32],
                },
                101,
            )
            .unwrap());
    }

    #[test]
    fn transcript_replay_rolls_back_tentative_nonce_insert() {
        let mut cache = ReplayCache::new(8);
        let first = ReplayEntry {
            timestamp: 100,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };

        assert!(cache.insert_new(first, 100).unwrap());
        assert!(!cache
            .insert_new(
                ReplayEntry {
                    timestamp: 101,
                    nonce: [9; 8],
                    transcript_fingerprint: [2; 32],
                },
                101,
            )
            .unwrap());
        assert!(cache
            .insert_new(
                ReplayEntry {
                    timestamp: 102,
                    nonce: [9; 8],
                    transcript_fingerprint: [10; 32],
                },
                102,
            )
            .unwrap());
    }

    #[test]
    fn insert_outcome_distinguishes_replay_stale_and_capacity_full() {
        let mut cache = ReplayCache::new(1);
        let first = ReplayEntry {
            timestamp: 100,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        // Fresh insert.
        assert_eq!(
            cache.insert_new_outcome(first.clone(), 100).unwrap(),
            ReplayInsertOutcome::Inserted
        );
        // Same entry again -> genuine replay (nonce + transcript already seen).
        assert_eq!(
            cache.insert_new_outcome(first, 100).unwrap(),
            ReplayInsertOutcome::Replayed
        );
        // A distinct fresh entry while the cache is full -> CacheFull, NOT Replayed.
        // This is the crucial distinction: a full cache must not mislabel every new
        // session as a replay (which would fail-close all clients).
        let second = ReplayEntry {
            timestamp: 100,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(second, 100).unwrap(),
            ReplayInsertOutcome::CacheFull
        );
        // A timestamp far outside the freshness window -> Stale.
        let stale = ReplayEntry {
            timestamp: 100,
            nonce: [5; 8],
            transcript_fingerprint: [6; 32],
        };
        assert_eq!(
            cache
                .insert_new_outcome(stale, 100 + DEFAULT_REPLAY_WINDOW_SECS + 10)
                .unwrap(),
            ReplayInsertOutcome::Stale
        );
    }

    #[test]
    fn fresh_within_widened_window_commits() {
        // A widened window (as the server derives from the pre-PQ deadline) must
        // accept a commit whose gap exceeds the default 120s but is within the
        // window, and still retain the entry for replay detection.
        let mut cache = ReplayCache::new(8).with_window_secs(720);
        let entry = ReplayEntry {
            timestamp: 100,
            nonce: [7; 8],
            transcript_fingerprint: [8; 32],
        };
        // Gap of 605s: well past the old 120s window, inside the 720s one.
        let now = 100 + 600 + 5;
        assert_eq!(
            cache.insert_new_outcome(entry.clone(), now).unwrap(),
            ReplayInsertOutcome::Inserted,
        );
        // The widened window retains the entry (does not prune it early), so a
        // replay of the same nonce/transcript at the same instant is caught.
        assert_eq!(
            cache.insert_new_outcome(entry, now).unwrap(),
            ReplayInsertOutcome::Replayed,
        );
        // Sanity: the default-window cache would have rejected the same gap.
        let mut default_cache = ReplayCache::new(8);
        let same = ReplayEntry {
            timestamp: 100,
            nonce: [9; 8],
            transcript_fingerprint: [10; 32],
        };
        assert_eq!(
            default_cache.insert_new_outcome(same, now).unwrap(),
            ReplayInsertOutcome::Stale,
        );
    }

    #[test]
    fn fresh_entry_survives_capacity_pressure() {
        let mut cache = ReplayCache::new(2);
        let first = ReplayEntry {
            timestamp: 100,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let second = ReplayEntry {
            timestamp: 100,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };
        let third = ReplayEntry {
            timestamp: 100,
            nonce: [5; 8],
            transcript_fingerprint: [6; 32],
        };

        assert!(cache.insert_new(first.clone(), 100).unwrap());
        assert!(cache.insert_new(second, 100).unwrap());
        assert!(!cache.insert_new(third, 100).unwrap());
        assert!(!cache.insert_new(first, 100).unwrap());
    }

    #[test]
    fn out_of_order_expiry_releases_capacity_and_keeps_fresh_replays_blocked() {
        let entry = |timestamp, id| ReplayEntry {
            timestamp,
            nonce: [id; 8],
            transcript_fingerprint: [id; 32],
        };
        let mut cache = ReplayCache::new(2);
        let fresh = entry(1_000, 1);
        let expired = entry(880, 2);
        let next = entry(1_001, 3);
        assert!(cache.insert_new(fresh.clone(), 1_000).unwrap());
        assert!(cache.insert_new(expired.clone(), 1_000).unwrap());
        assert_eq!(cache.oldest_timestamp, Some(880));
        assert_eq!(
            cache.insert_new_outcome(next.clone(), 1_001).unwrap(),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(cache.order, VecDeque::from([fresh.clone(), next]));
        assert_eq!(cache.oldest_timestamp, Some(1_000));
        assert!(!cache.nonces.contains(&expired.nonce));
        assert!(!cache.transcripts.contains(&expired.transcript_fingerprint));
        for replay in [
            ReplayEntry {
                nonce: fresh.nonce,
                ..entry(1_001, 4)
            },
            ReplayEntry {
                transcript_fingerprint: fresh.transcript_fingerprint,
                ..entry(1_001, 5)
            },
        ] {
            assert_eq!(
                cache.insert_new_outcome(replay, 1_001).unwrap(),
                ReplayInsertOutcome::Replayed
            );
        }
    }

    #[test]
    fn full_fresh_cache_repeated_checks_do_not_scan_entries() {
        let capacity = 49_152;
        let mut cache = ReplayCache::new(capacity);
        let entry = |id: u64| {
            let mut transcript_fingerprint = [0; 32];
            transcript_fingerprint[..8].copy_from_slice(&id.to_be_bytes());
            ReplayEntry {
                timestamp: 1_000,
                nonce: id.to_be_bytes(),
                transcript_fingerprint,
            }
        };
        // Match the default capacity without making setup depend on the insert
        // path under test: loading records uses the same push helper as inserts.
        for id in 0..capacity as u64 {
            cache.insert_loaded(entry(id));
        }
        for _ in 0..64 {
            assert_eq!(
                cache.insert_new_outcome_deferred(entry(0), 1_001),
                ReplayInsertOutcome::Replayed
            );
            assert_eq!(
                cache.insert_new_outcome_deferred(entry(capacity as u64), 1_001),
                ReplayInsertOutcome::CacheFull
            );
        }
        assert_eq!(cache.prune_scanned_entries, 0);
        assert_eq!(cache.order.len(), capacity);
    }

    #[test]
    fn expiry_watermark_tracks_survivors_window_changes_and_empty_cache() {
        let mut cache = ReplayCache::new(4);
        for (timestamp, id) in [(1_000, 1), (900, 2), (880, 3), (1_005, 4)] {
            assert!(cache
                .insert_new(
                    ReplayEntry {
                        timestamp,
                        nonce: [id; 8],
                        transcript_fingerprint: [id; 32],
                    },
                    1_000,
                )
                .unwrap());
        }
        cache.prune_expired(1_000);
        assert_eq!(cache.prune_scanned_entries, 0);
        cache.prune_expired(1_001);
        assert_eq!(cache.oldest_timestamp, Some(900));
        assert_eq!(cache.prune_scanned_entries, 4);
        cache.prune_expired(1_020);
        assert_eq!(cache.prune_scanned_entries, 4);
        cache.prune_expired(1_021);
        assert_eq!(cache.oldest_timestamp, Some(1_000));
        assert_eq!(cache.prune_scanned_entries, 7);
        cache.prune_expired(990);
        assert_eq!(cache.prune_scanned_entries, 7);

        // Store a timestamp rather than a precomputed deadline so a changed
        // retention window takes effect without invalidating the watermark.
        cache = cache.with_window_secs(720);
        cache.prune_expired(1_121);
        assert_eq!(cache.prune_scanned_entries, 7);
        cache = cache.with_window_secs(120);
        cache.prune_expired(1_121);
        assert_eq!(cache.oldest_timestamp, Some(1_005));
        assert_eq!(cache.prune_scanned_entries, 9);
        cache.prune_expired(1_126);
        assert_eq!(cache.oldest_timestamp, None);
        assert_eq!(cache.prune_scanned_entries, 10);
        cache.prune_expired(u64::MAX);
        assert_eq!(cache.prune_scanned_entries, 10);
    }

    #[test]
    fn persist_rollback_recomputes_watermark_when_failed_entry_was_oldest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-watermark-rollback.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let entry = |timestamp, id| ReplayEntry {
            timestamp,
            nonce: [id; 8],
            transcript_fingerprint: [id; 32],
        };
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap();
        let recorded = entry(now, 1);
        assert!(cache.insert_new(recorded.clone(), now).unwrap());
        cache.set_fail_header_commit(Some(HeaderCommitFailure::BeforeWrite));
        assert!(matches!(
            cache.insert_new_outcome(entry(now - DEFAULT_REPLAY_WINDOW_SECS, 2), now),
            Err(ReplayCacheError::Io(_))
        ));
        assert_eq!(cache.oldest_timestamp, Some(now));
        assert_eq!(
            cache.insert_new_outcome(recorded, now + 1).unwrap(),
            ReplayInsertOutcome::Replayed
        );
        assert_eq!(cache.prune_scanned_entries, 0);
    }

    #[test]
    fn clock_rollback_keeps_recorded_entries_protected_when_clock_recovers() {
        let mut cache = ReplayCache::new(2);
        let entry = |timestamp, id| ReplayEntry {
            timestamp,
            nonce: [id; 8],
            transcript_fingerprint: [id; 32],
        };
        let recorded = entry(1_000, 1);
        assert!(cache.insert_new(recorded.clone(), 1_000).unwrap());
        assert!(cache.insert_new(entry(995, 2), 1_000).unwrap());
        assert_eq!(
            cache.insert_new_outcome(entry(990, 3), 990).unwrap(),
            ReplayInsertOutcome::CacheFull,
            "a clock rollback must not discard an unexpired recorded handshake"
        );
        assert_eq!(
            cache.insert_new_outcome(recorded, 1_000).unwrap(),
            ReplayInsertOutcome::Replayed
        );
    }

    #[test]
    fn out_of_order_expiry_preserves_plain_and_authenticated_journals() {
        let entry = |timestamp, id| ReplayEntry {
            timestamp,
            nonce: [id; 8],
            transcript_fingerprint: [id; 32],
        };
        for authenticated in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("replay-out-of-order.cache");
            let key = b"0123456789abcdef0123456789abcdef";
            let load = || {
                if authenticated {
                    ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap()
                } else {
                    ReplayCache::load_or_create(&path, 2).unwrap()
                }
            };
            let now = current_unix_timestamp().unwrap();
            let fresh = entry(now - 1, 1);
            let expired = entry(now - 1 - DEFAULT_REPLAY_WINDOW_SECS, 2);
            let next = entry(now, 3);
            let mut cache = load();
            assert!(cache.insert_new(fresh.clone(), now - 1).unwrap());
            assert!(cache.insert_new(expired, now - 1).unwrap());
            drop(cache);

            // Loading must prune the expired tail even though the first entry is fresh.
            let mut cache = load();
            assert_eq!(cache.order, VecDeque::from([fresh.clone()]));
            assert_eq!(cache.oldest_timestamp, Some(fresh.timestamp));
            assert!(cache.insert_new(next.clone(), now).unwrap());
            if authenticated {
                // Pruning memory must not change the committed count/tail MAC:
                // the next append still extends the original authenticated chain.
                let raw = fs::read_to_string(&path).unwrap();
                let (_, journal, needs_rewrite) =
                    parse_authenticated_journal_entries(&raw, &cache_mac_key(key)).unwrap();
                assert_eq!(journal.count, 3);
                assert!(!needs_rewrite);
            } else {
                assert_eq!(cache.encoded_entries.len(), 2);
                assert_eq!(
                    fs::read_to_string(&path).unwrap(),
                    serialize_cached_entries(&VecDeque::from([
                        encode_plain_entry(&fresh),
                        encode_plain_entry(&next),
                    ]))
                );
            }
            drop(cache);
            let mut reloaded = load();
            assert_eq!(
                reloaded.order,
                VecDeque::from([fresh.clone(), next.clone()])
            );
            for replay in [fresh, next] {
                assert_eq!(
                    reloaded.insert_new_outcome(replay, now).unwrap(),
                    ReplayInsertOutcome::Replayed
                );
            }
        }
    }

    #[test]
    fn load_pruning_keeps_reused_nonce_and_transcript_protected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-reused-fields.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let old_time = now - DEFAULT_REPLAY_WINDOW_SECS - 1;
        let entry = |timestamp, nonce, transcript| ReplayEntry {
            timestamp,
            nonce: [nonce; 8],
            transcript_fingerprint: [transcript; 32],
        };
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap();
        assert!(cache.insert_new(entry(old_time, 1, 2), old_time).unwrap());
        assert!(cache.insert_new(entry(now, 1, 3), now).unwrap());
        assert!(cache.insert_new(entry(now, 4, 2), now).unwrap());
        drop(cache);

        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap();
        for replay in [entry(now, 1, 5), entry(now, 6, 2)] {
            assert_eq!(
                reloaded.insert_new_outcome(replay, now).unwrap(),
                ReplayInsertOutcome::Replayed,
                "pruning an old journal line must not remove a fresh entry's reused field"
            );
        }
    }

    #[test]
    fn out_of_order_pruning_survives_authenticated_persist_rollback() {
        let entry = |timestamp, id| ReplayEntry {
            timestamp,
            nonce: [id; 8],
            transcript_fingerprint: [id; 32],
        };
        for failure in [
            HeaderCommitFailure::BeforeWrite,
            HeaderCommitFailure::AfterDurableWrite,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("replay-out-of-order-rollback.cache");
            let key = b"0123456789abcdef0123456789abcdef";
            let now = current_unix_timestamp().unwrap();
            let fresh = entry(now - 1, 1);
            let expired = entry(now - 1 - DEFAULT_REPLAY_WINDOW_SECS, 2);
            let next = entry(now, 3);
            let mut cache = ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap();
            assert!(cache.insert_new(fresh.clone(), now - 1).unwrap());
            assert!(cache.insert_new(expired, now - 1).unwrap());
            cache.set_fail_header_commit(Some(failure));
            assert!(matches!(
                cache.insert_new_outcome(next.clone(), now),
                Err(ReplayCacheError::Io(_))
            ));
            assert_eq!(cache.order, VecDeque::from([fresh.clone()]));
            assert_eq!(
                cache.insert_new_outcome(fresh.clone(), now).unwrap(),
                ReplayInsertOutcome::Replayed
            );
            assert!(cache.insert_new(next.clone(), now).unwrap());
            drop(cache);
            let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap();
            for replay in [fresh, next] {
                assert_eq!(
                    reloaded.insert_new_outcome(replay, now).unwrap(),
                    ReplayInsertOutcome::Replayed
                );
            }
        }
    }

    #[test]
    fn out_of_order_pruning_removes_expired_pending_entry_before_nonce_reuse() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-out-of-order-pending.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let entry = |timestamp, id| ReplayEntry {
            timestamp,
            nonce: [id; 8],
            transcript_fingerprint: [id; 32],
        };
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap();
        assert!(cache.insert_new(entry(now - 1, 1), now - 1).unwrap());
        assert_eq!(
            cache.insert_new_outcome_deferred(
                entry(now - 1 - DEFAULT_REPLAY_WINDOW_SECS, 2),
                now - 1
            ),
            ReplayInsertOutcome::Inserted
        );
        let next = entry(now, 2);
        assert_eq!(
            cache.insert_new_outcome_deferred(next.clone(), now),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(cache.pending_persist, VecDeque::from([next.clone()]));
        cache.persist_pending().unwrap();
        assert_eq!(cache.auth_journal_state().unwrap().count, 2);
        drop(cache);
        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 2, key).unwrap();
        assert_eq!(
            reloaded.insert_new_outcome(next, now).unwrap(),
            ReplayInsertOutcome::Replayed
        );
    }

    #[test]
    fn in_memory_cache_skips_plain_journal_encoding() {
        let mut cache = ReplayCache::new(8);

        assert!(cache
            .insert_new(
                ReplayEntry {
                    timestamp: 100,
                    nonce: [1; 8],
                    transcript_fingerprint: [2; 32],
                },
                100,
            )
            .unwrap());
        assert!(cache.encoded_entries.is_empty());
    }

    #[test]
    fn rejects_stale_timestamp() {
        let mut cache = ReplayCache::new(8);
        let entry = ReplayEntry {
            timestamp: 1,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };

        assert!(!cache
            .insert_new(entry, DEFAULT_REPLAY_WINDOW_SECS + 2)
            .unwrap());
    }

    #[test]
    fn persists_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.cache");
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };

        let mut cache = ReplayCache::load_or_create(&path, 8).unwrap();
        assert!(cache.insert_new(entry.clone(), now).unwrap());

        let mut loaded = ReplayCache::load_or_create(&path, 8).unwrap();
        assert!(!loaded.insert_new(entry, now).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn persisted_cache_files_are_private_when_created() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let plain_path = dir.path().join("replay.cache");
        let auth_path = dir.path().join("replay-auth.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();

        let mut plain = ReplayCache::load_or_create(&plain_path, 8).unwrap();
        assert!(plain
            .insert_new(
                ReplayEntry {
                    timestamp: now,
                    nonce: [1; 8],
                    transcript_fingerprint: [2; 32],
                },
                now,
            )
            .unwrap());
        let mut authenticated =
            ReplayCache::load_or_create_authenticated(&auth_path, 8, key).unwrap();
        assert!(authenticated
            .insert_new(
                ReplayEntry {
                    timestamp: now,
                    nonce: [3; 8],
                    transcript_fingerprint: [4; 32],
                },
                now,
            )
            .unwrap());

        assert_eq!(
            fs::metadata(&plain_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_load_refuses_to_follow_a_symlinked_path() {
        // O_NOFOLLOW (C-2): a cache path whose final component is a symlink must
        // fail to load rather than read through to the symlink target, matching the
        // secret-file discipline used everywhere else.
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let mut cache = ReplayCache::load_or_create_authenticated(&real, 8, key).unwrap();
        assert!(cache
            .insert_new(
                ReplayEntry {
                    timestamp: now,
                    nonce: [9; 8],
                    transcript_fingerprint: [9; 32],
                },
                now,
            )
            .unwrap());

        let link = dir.path().join("link.cache");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = ReplayCache::load_or_create_authenticated(&link, 8, key)
            .expect_err("loading through a symlinked cache path must fail closed");
        assert!(
            matches!(err, ReplayCacheError::Io(_)),
            "symlinked cache path must surface an I/O error (O_NOFOLLOW), got {err:?}",
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_append_refuses_a_symlink_swapped_after_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay.cache");
        let victim = dir.path().join("victim");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        let entry = |nonce| ReplayEntry {
            timestamp: now,
            nonce: [nonce; 8],
            transcript_fingerprint: [nonce; 32],
        };
        assert!(cache.insert_new(entry(1), now).unwrap());
        fs::write(&victim, b"must remain unchanged").unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        assert!(matches!(
            cache.insert_new(entry(2), now),
            Err(ReplayCacheError::Io(_))
        ));
        assert_eq!(fs::read(&victim).unwrap(), b"must remain unchanged");
    }

    #[test]
    fn authenticated_cache_persists_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-auth.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(cache.insert_new(entry.clone(), now).unwrap());
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.starts_with(AUTH_JOURNAL_VERSION));
        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(!loaded.insert_new(entry, now).unwrap());

        fs::write(
            &path,
            raw.replacen("0303030303030303", "0703030303030303", 1),
        )
        .unwrap();
        assert!(matches!(
            ReplayCache::load_or_create_authenticated(&path, 8, key),
            Err(ReplayCacheError::MacMismatch) | Err(ReplayCacheError::MalformedHex)
        ));
    }

    #[test]
    fn full_fresh_cache_rejects_new_entries_without_evicting_old_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-full.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let first = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let second = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 1, key).unwrap();
        assert!(cache.insert_new(first.clone(), now).unwrap());
        assert!(!cache.insert_new(second, now).unwrap());
        assert!(!cache.insert_new(first.clone(), now).unwrap());

        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.starts_with(AUTH_JOURNAL_VERSION));
        assert!(raw.contains("0101010101010101"));
        assert!(!raw.contains("0303030303030303"));

        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 1, key).unwrap();
        assert!(!loaded.insert_new(first, now).unwrap());
    }

    #[test]
    fn authenticated_journal_detects_committed_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-truncate.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(cache
            .insert_new(
                ReplayEntry {
                    timestamp: now,
                    nonce: [1; 8],
                    transcript_fingerprint: [2; 32],
                },
                now,
            )
            .unwrap());
        assert!(cache
            .insert_new(
                ReplayEntry {
                    timestamp: now,
                    nonce: [3; 8],
                    transcript_fingerprint: [4; 32],
                },
                now,
            )
            .unwrap());

        let raw = fs::read_to_string(&path).unwrap();
        // Keep the full header region (both slots — their committed count=2 is the
        // truncation detector) plus only the FIRST entry line.
        let mut lines = raw.lines();
        let truncated = format!(
            "{}\n{}\n{}\n",
            lines.next().expect("journal header slot A"),
            lines.next().expect("journal header slot B"),
            lines.next().expect("first journal entry")
        );
        fs::write(&path, truncated).unwrap();

        assert!(matches!(
            ReplayCache::load_or_create_authenticated(&path, 8, key),
            Err(ReplayCacheError::MalformedLine(_)) | Err(ReplayCacheError::MacMismatch)
        ));
    }

    /// Builds a journal whose two header slots differ: two inserts leave slot A
    /// holding the first commit (generation 1, count 1, via the compaction that
    /// writes a fresh file) and slot B holding the second insert's commit
    /// (generation 2, count 2), with both entry lines appended after the header
    /// region. Returns the two entries and `now`.
    fn journal_with_divergent_slots(path: &Path, key: &[u8]) -> (ReplayEntry, ReplayEntry, u64) {
        let now = current_unix_timestamp().unwrap();
        let first = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let second = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };
        let mut cache = ReplayCache::load_or_create_authenticated(path, 8, key).unwrap();
        assert!(cache.insert_new(first.clone(), now).unwrap());
        assert!(cache.insert_new(second.clone(), now).unwrap());
        (first, second, now)
    }

    /// Overwrites part of one fixed-length header slot in place, as a crash
    /// mid-`write_all` would.
    fn tear_header_slot(path: &Path, slot: usize) {
        let mut raw = fs::read(path).unwrap();
        let start = slot * AUTH_JOURNAL_HEADER_LEN + 40;
        for byte in &mut raw[start..start + 40] {
            *byte = b'!';
        }
        fs::write(path, &raw).unwrap();
    }

    #[test]
    fn torn_active_header_slot_falls_back_to_the_surviving_commit() {
        // Issue #143 L11: a crash DURING the in-place header write must not wedge
        // startup. Tear the ACTIVE (highest-generation) slot — exactly what an
        // interrupted commit leaves — and the load must fall back to the other
        // slot's last committed header instead of failing with MacMismatch.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-torn-active.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let (first, second, now) = journal_with_divergent_slots(&path, key);
        // Slot B (index 1) carries generation 2 = the active commit.
        tear_header_slot(&path, 1);

        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key)
            .expect("torn active slot must fall back to the surviving slot, not fail closed");
        // The surviving slot committed count=1: entry 1 is present and still
        // gates replays (the trusted count + entry set are intact).
        assert!(
            !reloaded.insert_new(first.clone(), now).unwrap(),
            "committed entry survives the torn header"
        );
        // Entry 2's commit never completed, so its appended line is an
        // uncommitted tail: dropped on load (crash-consistent) and re-insertable.
        assert!(
            reloaded.insert_new(second.clone(), now).unwrap(),
            "the uncommitted entry is re-insertable, not falsely Replayed"
        );

        // The load healed the torn slot (compaction rewrite): a further reload
        // succeeds and sees both entries committed.
        let raw = fs::read_to_string(&path).unwrap();
        assert!(!raw.contains('!'), "torn slot bytes healed by the rewrite");
        let mut again = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(!again.insert_new(first, now).unwrap());
        assert!(!again.insert_new(second, now).unwrap());
    }

    #[test]
    fn torn_inactive_header_slot_keeps_the_newest_commit() {
        // The complementary tear: the STALE slot is damaged (a crash during the
        // NEXT commit, before the new header landed). The newest committed slot
        // still verifies, so nothing is lost — count=2 and both entries stand.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-torn-inactive.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let (first, second, now) = journal_with_divergent_slots(&path, key);
        // Slot A (index 0) carries generation 1 = the stale commit.
        tear_header_slot(&path, 0);

        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key)
            .expect("torn inactive slot must not affect the newest commit");
        assert!(!reloaded.insert_new(first, now).unwrap());
        assert!(!reloaded.insert_new(second, now).unwrap());
    }

    #[test]
    fn both_header_slots_torn_fails_closed() {
        // With NO verifying slot there is no trusted count, and a chain walk
        // cannot distinguish a torn-header crash from malicious truncation of
        // committed entries — so the load must fail closed, exactly like v3.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-torn-both.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let _ = journal_with_divergent_slots(&path, key);
        tear_header_slot(&path, 0);
        tear_header_slot(&path, 1);

        assert!(matches!(
            ReplayCache::load_or_create_authenticated(&path, 8, key),
            Err(ReplayCacheError::MalformedLine(_)) | Err(ReplayCacheError::MacMismatch)
        ));
    }

    #[test]
    fn header_mac_binds_the_generation() {
        // The v4 header MAC must bind the generation, otherwise a stale slot's
        // MAC could be replayed onto a forged higher generation and win slot
        // selection with a rolled-back count.
        let mac_key = cache_mac_key(b"0123456789abcdef0123456789abcdef");
        let tail = [7_u8; 32];
        assert_ne!(
            cache_journal_header_mac(&mac_key, 1, 5, &tail),
            cache_journal_header_mac(&mac_key, 2, 5, &tail),
            "same count/tail under different generations must MAC differently"
        );
    }

    #[test]
    fn legacy_v3_journal_loads_and_upgrades_to_v4() {
        // A journal written by the previous release (single in-place header, no
        // generation) must still load — entries, count-based truncation
        // detection and replay gating intact — and be rewritten in the v4
        // double-buffered layout on first load.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-legacy-v3.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        // Fill the fixture nonces/fingerprints from a runtime RNG rather than byte
        // literals: they feed the hand-built journal HMAC below, and any hard-coded
        // (or literal-derived) byte array flowing into a MAC trips CodeQL's
        // `rust/hard-coded-cryptographic-value` query (a false positive on test
        // fixtures). The test only needs distinct dedup entries, which OsRng gives.
        let mk_entry = || {
            // `rand::random()` with no zero-array initializer: a `fill_bytes` into a
            // `[0u8; N]` still leaves the zero literal for CodeQL's
            // `rust/hard-coded-cryptographic-value` query to flag (a false positive
            // on this test fixture, whose bytes only need to be distinct dedup keys).
            let nonce: [u8; 8] = rand::random();
            let fp: [u8; 32] = rand::random();
            ReplayEntry {
                timestamp: now,
                nonce,
                transcript_fingerprint: fp,
            }
        };
        let first = mk_entry();
        let second = mk_entry();

        // Hand-write the exact v3 on-disk format: one header line whose MAC does
        // NOT bind a generation, then the chained entry lines.
        let mac_key = cache_mac_key(key);
        let (line1, mac1) = encode_authenticated_journal_entry(&mac_key, 1, &first, &[0_u8; 32]);
        let (line2, mac2) = encode_authenticated_journal_entry(&mac_key, 2, &second, &mac1);
        let header_mac = legacy_cache_journal_header_mac_v3(&mac_key, 2, &mac2);
        let mut header = String::new();
        header.push_str(LEGACY_AUTH_JOURNAL_VERSION_V3);
        header.push_str(" count=");
        header.push_str(&format!("{:016x}", 2));
        header.push_str(" tail=");
        push_hex(&mut header, &mac2);
        header.push_str(" mac=");
        push_hex(&mut header, &header_mac);
        header.push('\n');
        let v3_raw = format!("{header}{line1}{line2}");
        fs::write(&path, &v3_raw).unwrap();

        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key)
            .expect("a legacy v3 journal must load");
        assert!(
            !loaded.insert_new(first.clone(), now).unwrap(),
            "v3 entries survive the upgrade"
        );
        assert!(!loaded.insert_new(second.clone(), now).unwrap());

        // The first load upgraded the file to the v4 double-buffered layout.
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.starts_with(AUTH_JOURNAL_VERSION));
        assert!(!raw.contains(LEGACY_AUTH_JOURNAL_VERSION_V3));

        // The upgraded journal keeps working: a new entry appends and everything
        // reloads cleanly.
        let third = mk_entry();
        assert!(loaded.insert_new(third.clone(), now).unwrap());
        drop(loaded);
        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(!reloaded.insert_new(first, now).unwrap());
        assert!(!reloaded.insert_new(second, now).unwrap());
        assert!(!reloaded.insert_new(third, now).unwrap());

        // A tampered v3 header (count bumped without a matching MAC) still fails
        // closed: the legacy compatibility path stays authenticated.
        let tampered_path = dir.path().join("replay-legacy-v3-tampered.cache");
        fs::write(
            &tampered_path,
            v3_raw.replacen("count=0000000000000002", "count=0000000000000003", 1),
        )
        .unwrap();
        assert!(matches!(
            ReplayCache::load_or_create_authenticated(&tampered_path, 8, key),
            Err(ReplayCacheError::MacMismatch)
        ));
    }

    #[test]
    fn future_dated_entry_cannot_starve_pruning() {
        // M-11: a PSK-holding client cannot park a far-future-dated entry at the
        // front of `order` to starve prune_expired — anything more than
        // MAX_FUTURE_SKEW_SECS ahead is rejected as Stale and never inserted, so a
        // later legitimate (now-dated) handshake still inserts cleanly.
        let mut cache = ReplayCache::new(8);
        let now = 1_000_000_u64;
        let future = ReplayEntry {
            timestamp: now + DEFAULT_REPLAY_WINDOW_SECS,
            nonce: [1_u8; 8],
            transcript_fingerprint: [1_u8; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(future, now).unwrap(),
            ReplayInsertOutcome::Stale,
            "a far-future-dated entry must be rejected, not parked at the prune front",
        );
        let fresh = ReplayEntry {
            timestamp: now,
            nonce: [2_u8; 8],
            transcript_fingerprint: [2_u8; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(fresh, now).unwrap(),
            ReplayInsertOutcome::Inserted,
        );
    }

    #[test]
    fn accepts_small_future_clock_skew() {
        // A few seconds of genuine future clock skew (<= MAX_FUTURE_SKEW_SECS) is
        // still accepted, so honest clients with a slightly fast clock are not
        // rejected.
        let mut cache = ReplayCache::new(8);
        let now = 2_000_000_u64;
        let skewed = ReplayEntry {
            timestamp: now + 3,
            nonce: [3_u8; 8],
            transcript_fingerprint: [3_u8; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(skewed, now).unwrap(),
            ReplayInsertOutcome::Inserted,
        );
    }

    #[test]
    fn future_skew_boundary_is_exact() {
        // The future bound is `timestamp <= now + MAX_FUTURE_SKEW_SECS`. An entry
        // exactly at the edge is accepted; one second beyond is Stale. Existing
        // tests only probe `now + 3` (inside) and `now + window` (far outside), so
        // pin the exact edge here — a `<` vs `<=` mutant on the skew check dies.
        let now = 3_000_000_u64;

        let mut cache = ReplayCache::new(8);
        let at_edge = ReplayEntry {
            timestamp: now + MAX_FUTURE_SKEW_SECS,
            nonce: [1_u8; 8],
            transcript_fingerprint: [1_u8; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(at_edge, now).unwrap(),
            ReplayInsertOutcome::Inserted,
            "exactly MAX_FUTURE_SKEW_SECS ahead is still fresh",
        );

        let past_edge = ReplayEntry {
            timestamp: now + MAX_FUTURE_SKEW_SECS + 1,
            nonce: [2_u8; 8],
            transcript_fingerprint: [2_u8; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(past_edge, now).unwrap(),
            ReplayInsertOutcome::Stale,
            "one second past the skew edge is rejected",
        );
    }

    #[test]
    fn past_window_boundary_is_exact() {
        // The past bound is `timestamp + window_secs >= now`. An entry whose age is
        // exactly the window is still fresh; one second older is Stale.
        let window = DEFAULT_REPLAY_WINDOW_SECS;
        let now = 5_000_000_u64;

        let mut cache = ReplayCache::new(8);
        let at_edge = ReplayEntry {
            timestamp: now - window,
            nonce: [3_u8; 8],
            transcript_fingerprint: [3_u8; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(at_edge, now).unwrap(),
            ReplayInsertOutcome::Inserted,
            "an entry exactly `window` seconds old is still fresh",
        );

        let past_edge = ReplayEntry {
            timestamp: now - window - 1,
            nonce: [4_u8; 8],
            transcript_fingerprint: [4_u8; 32],
        };
        assert_eq!(
            cache.insert_new_outcome(past_edge, now).unwrap(),
            ReplayInsertOutcome::Stale,
            "one second older than the window is rejected",
        );
    }

    #[test]
    fn authenticated_cache_heals_empty_file_left_by_first_append_crash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-empty.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();

        // A crash during the first append leaves the 0-byte file that create(true)
        // materialized before the header was written. It must heal to a fresh
        // journal, not refuse to load (pre-fix: MalformedLine "missing header").
        fs::write(&path, b"").unwrap();
        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key)
            .expect("empty cache file must heal to a fresh journal, not error");

        // The healed cache is functional and writes a valid header on first insert.
        let entry = ReplayEntry {
            timestamp: now,
            nonce: [5; 8],
            transcript_fingerprint: [6; 32],
        };
        assert!(cache.insert_new(entry.clone(), now).unwrap());
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.starts_with(AUTH_JOURNAL_VERSION));

        // And it reloads cleanly with the entry recorded.
        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(!loaded.insert_new(entry, now).unwrap());

        // A whitespace-only file (a partial write) heals the same way.
        let ws_path = dir.path().join("replay-ws.cache");
        fs::write(&ws_path, b"   \n").unwrap();
        ReplayCache::load_or_create_authenticated(&ws_path, 8, key)
            .expect("whitespace-only cache file must heal");
    }

    /// Makes every journal open fail with `EISDIR`, for root as well as for
    /// ordinary users: a permission bit would be bypassed by CAP_DAC_OVERRIDE.
    /// Dropping the guard puts the untouched journal inode back.
    #[cfg(unix)]
    struct JournalOpenBlocked {
        path: PathBuf,
        parked: PathBuf,
    }

    #[cfg(unix)]
    impl JournalOpenBlocked {
        fn new(path: &Path) -> Self {
            let mut parked = path.as_os_str().to_os_string();
            parked.push(".parked");
            let parked = PathBuf::from(parked);
            fs::rename(path, &parked).unwrap();
            fs::create_dir(path).unwrap();
            Self {
                path: path.to_path_buf(),
                parked,
            }
        }
    }

    #[cfg(unix)]
    impl Drop for JournalOpenBlocked {
        fn drop(&mut self) {
            fs::remove_dir(&self.path).unwrap();
            fs::rename(&self.parked, &self.path).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn persist_failure_rolls_back_in_memory_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-rollback.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let entry1 = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let entry2 = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(cache.insert_new(entry1.clone(), now).unwrap());

        // Force the NEXT persist to fail at the OS level, in
        // open_cache_file_for_append, before any journal byte is written.
        let committed = fs::read(&path).unwrap();
        let blocked = JournalOpenBlocked::new(&path);
        assert!(matches!(
            cache.insert_new_outcome(entry2.clone(), now),
            Err(ReplayCacheError::Io(err)) if err.kind() == io::ErrorKind::IsADirectory
        ));
        drop(blocked);
        assert_eq!(fs::read(&path).unwrap(), committed);

        // Retry the SAME entry on the restored journal. Pre-fix this returned
        // Replayed (Ok(false)) because the nonce was left in memory after the
        // failed persist; post-fix the rollback lets the legitimate retry insert.
        assert!(
            cache.insert_new(entry2.clone(), now).unwrap(),
            "rolled-back entry must be re-insertable, not falsely Replayed"
        );

        // On-disk state is consistent: a fresh load sees both entries (no orphan,
        // no lost entry), so the journal reloads cleanly with both recorded.
        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(
            !loaded.insert_new(entry1, now).unwrap(),
            "entry1 still recorded"
        );
        assert!(
            !loaded.insert_new(entry2, now).unwrap(),
            "entry2 recorded after retry"
        );
    }

    #[test]
    fn header_commit_failure_after_durable_append_never_truncates_the_entry() {
        // Regression (cubic P2): the entry append and the header commit are
        // separate failure domains. If the header commit reports an error AFTER
        // the new (higher-generation) slot durably landed, the old shared error
        // path truncated the appended entry — leaving a MAC-valid header
        // advertising a removed body, which
        // `authenticated_journal_detects_committed_truncation` pins as
        // permanently unloadable. Inject exactly that failure and assert the
        // entry is left in place and every subsequent load is consistent.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-header-commit-fail.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let first = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let second = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(cache.insert_new(first.clone(), now).unwrap());
        let committed_len = fs::metadata(&path).unwrap().len();

        cache.set_fail_header_commit(Some(HeaderCommitFailure::AfterDurableWrite));
        assert!(matches!(
            cache.insert_new_outcome(second.clone(), now),
            Err(ReplayCacheError::Io(_))
        ));

        // The durable append must NOT be rolled back: the landed gen-2 header
        // advertises count=2, so truncating the body would wedge the next load.
        assert!(
            fs::metadata(&path).unwrap().len() > committed_len,
            "a failed header commit must not truncate the appended entry"
        );

        // A restart sees the landed header: the journal loads (no wedge) and the
        // entry it advertises is committed, still gating replays.
        let mut restarted = ReplayCache::load_or_create_authenticated(&path, 8, key)
            .expect("journal must stay loadable after a failed header commit");
        assert!(!restarted.insert_new(first.clone(), now).unwrap());
        assert!(
            !restarted.insert_new(second.clone(), now).unwrap(),
            "the entry advertised by the landed header is committed"
        );
        drop(restarted);

        // The ORIGINAL process also recovers: the commit state is unknown, so
        // the next persist routes through the atomic compaction rewrite, and the
        // rolled-back entry is re-insertable (not falsely Replayed).
        assert!(
            cache.insert_new(second.clone(), now).unwrap(),
            "rolled-back entry must be re-insertable after the failed commit"
        );
        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(!reloaded.insert_new(first, now).unwrap());
        assert!(!reloaded.insert_new(second, now).unwrap());
    }

    #[test]
    fn header_commit_failure_with_no_header_bytes_leaves_a_healable_tail() {
        // The complementary phase-2 outcome: the commit fails before ANY header
        // byte lands, so both slots still hold the old committed state (a valid
        // generation tie) and the durable entry beyond their count is an
        // uncommitted tail. The load must fall back to the old count, drop and
        // heal the tail, and keep the entry re-insertable — never wedge.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-header-commit-fail-early.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let first = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let second = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(cache.insert_new(first.clone(), now).unwrap());
        let committed_raw = fs::read(&path).unwrap();

        cache.set_fail_header_commit(Some(HeaderCommitFailure::BeforeWrite));
        assert!(matches!(
            cache.insert_new_outcome(second.clone(), now),
            Err(ReplayCacheError::Io(_))
        ));
        drop(cache);

        // The durable entry stays (only the append's OWN failure rolls it back)
        // and the header region is byte-for-byte untouched.
        let raw_after = fs::read(&path).unwrap();
        assert!(
            raw_after.len() > committed_raw.len(),
            "the durable append must survive the failed header commit"
        );
        assert_eq!(
            &raw_after[..AUTH_JOURNAL_HEADER_REGION_LEN],
            &committed_raw[..AUTH_JOURNAL_HEADER_REGION_LEN],
            "no header byte landed"
        );

        // A restart falls back to the old header: it loads cleanly, the
        // committed entry still gates replays, and the uncommitted tail is
        // dropped (and healed) so the failed entry is re-insertable rather than
        // falsely Replayed.
        let mut restarted = ReplayCache::load_or_create_authenticated(&path, 8, key)
            .expect("journal must stay loadable after a failed header commit");
        assert!(!restarted.insert_new(first, now).unwrap());
        assert!(
            restarted.insert_new(second, now).unwrap(),
            "the uncommitted tail entry is re-insertable after the fallback"
        );
    }

    #[test]
    fn widened_window_retains_entries_across_reload_with_no_replay_gap() {
        // Regression for the post-restart replay gap: building the cache with the
        // default window and widening afterwards pruned entries at load that the
        // wider runtime window then accepted. Loading WITH the wide window must
        // retain them so a replay is still caught after a restart.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-window-reload.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        // `now` from the real clock (prune uses the real clock internally). The
        // entry is dated 300s in the past: inside a 720s window, outside the 120s
        // default. 300s >> test runtime, so the few-ms drift is irrelevant.
        let now = current_unix_timestamp().unwrap();
        let entry = ReplayEntry {
            timestamp: now - 300,
            nonce: [9; 8],
            transcript_fingerprint: [9; 32],
        };

        let mut cache =
            ReplayCache::load_or_create_authenticated_with_window(&path, 8, key, 720).unwrap();
        assert!(cache.insert_new(entry.clone(), now).unwrap());
        drop(cache);

        // Reload with the SAME wide window: the 300s-old entry must survive the
        // load-time prune, so replaying it is caught as Replayed — not silently
        // re-Inserted (which was the gap).
        let mut reloaded =
            ReplayCache::load_or_create_authenticated_with_window(&path, 8, key, 720).unwrap();
        assert_eq!(
            reloaded.insert_new_outcome(entry, now).unwrap(),
            ReplayInsertOutcome::Replayed,
            "a 300s-old entry must be retained by the wide-window load prune, not replayable",
        );
    }

    #[test]
    fn sibling_cache_tmp_paths_are_distinct() {
        // #196: the temp name must be derived by APPENDING to the full cache file
        // name; `with_extension("tmp")` replaced the final `.0rtt`/`.marker`
        // component, collapsing both siblings onto one `parallax-replay.cache.tmp`.
        let zero = cache_tmp_path(Path::new("/var/lib/parallax/parallax-replay.cache.0rtt"));
        let marker = cache_tmp_path(Path::new("/var/lib/parallax/parallax-replay.cache.marker"));
        assert_ne!(zero, marker, "sibling caches must not share one temp path");
        assert_eq!(
            zero,
            Path::new("/var/lib/parallax/parallax-replay.cache.0rtt.tmp")
        );
        assert_eq!(
            marker,
            Path::new("/var/lib/parallax/parallax-replay.cache.marker.tmp")
        );
    }

    #[test]
    fn concurrent_sibling_compaction_does_not_clobber_either_cache() {
        // #196 regression: the `.cache.0rtt` and `.cache.marker` siblings each have
        // their own lock, so their compactions can run concurrently. With a shared
        // temp path, one cache's (same-PSK, MAC-valid) content could be renamed into
        // the other's file, or the tmp create/rename could fail EEXIST/ENOENT.
        let dir = tempfile::tempdir().unwrap();
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let handles: Vec<_> = ["parallax-replay.cache.0rtt", "parallax-replay.cache.marker"]
            .into_iter()
            .enumerate()
            .map(|(idx, name)| {
                let path = dir.path().join(name);
                std::thread::spawn(move || {
                    let mut cache =
                        ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
                    let entry = ReplayEntry {
                        timestamp: now,
                        nonce: [idx as u8 + 1; 8],
                        transcript_fingerprint: [idx as u8 + 1; 32],
                    };
                    assert!(cache.insert_new(entry.clone(), now).unwrap());
                    let mac_key = cache.mac_key.clone().expect("authenticated cache has key");
                    for _ in 0..256 {
                        cache
                            .compact_authenticated_journal(&path, &mac_key)
                            .expect("compaction must not race the sibling cache");
                    }
                    (path, entry)
                })
            })
            .collect();
        for handle in handles {
            let (path, entry) = handle.join().unwrap();
            // Each cache must reload cleanly and still hold ITS OWN entry — a
            // sibling's journal renamed into place would load fine (same PSK) but
            // record the WRONG entry, so the own-entry replay check catches it.
            let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
            assert!(
                !loaded.insert_new(entry, now).unwrap(),
                "cache at {} must still hold its own entry after concurrent compaction",
                path.display()
            );
        }
    }

    #[test]
    fn deferred_insert_gates_replays_in_memory_and_persists_on_drain() {
        // Issue #24: the deferred insert must dedup immediately (in memory,
        // without touching the disk), and a later persist_pending must make every
        // queued entry durable, in insertion order.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-deferred.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let first = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let second = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert_eq!(
            cache.insert_new_outcome_deferred(first.clone(), now),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(
            cache.insert_new_outcome_deferred(first.clone(), now),
            ReplayInsertOutcome::Replayed,
            "replay gated by the in-memory record before any persist"
        );
        assert_eq!(
            cache.insert_new_outcome_deferred(second.clone(), now),
            ReplayInsertOutcome::Inserted
        );
        assert!(!path.exists(), "deferred insert must not perform disk I/O");

        cache.persist_pending().unwrap();
        drop(cache);

        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(!loaded.insert_new(first, now).unwrap(), "first persisted");
        assert!(!loaded.insert_new(second, now).unwrap(), "second persisted");
    }

    #[test]
    fn deferred_entries_append_to_a_committed_journal() {
        // Exercise persist_pending's APPEND path (a committed count >= 1 journal,
        // no compaction): each queued entry lands as its own journal line and the
        // already-committed entry is neither duplicated nor lost.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-deferred-append.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let committed = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let queued_a = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };
        let queued_b = ReplayEntry {
            timestamp: now,
            nonce: [5; 8],
            transcript_fingerprint: [6; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(cache.insert_new(committed.clone(), now).unwrap());
        assert_eq!(
            cache.insert_new_outcome_deferred(queued_a.clone(), now),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(
            cache.insert_new_outcome_deferred(queued_b.clone(), now),
            ReplayInsertOutcome::Inserted
        );
        cache.persist_pending().unwrap();
        drop(cache);

        let raw = fs::read_to_string(&path).unwrap();
        assert_eq!(
            raw.lines().count(),
            AUTH_JOURNAL_HEADER_SLOTS + 3,
            "both header slots + one line per entry (no duplicates): {raw:?}"
        );
        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(!loaded.insert_new(committed, now).unwrap());
        assert!(!loaded.insert_new(queued_a, now).unwrap());
        assert!(!loaded.insert_new(queued_b, now).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn deferred_persist_failure_keeps_entry_queued_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-deferred-retry.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let committed = ReplayEntry {
            timestamp: now,
            nonce: [1; 8],
            transcript_fingerprint: [2; 32],
        };
        let queued = ReplayEntry {
            timestamp: now,
            nonce: [3; 8],
            transcript_fingerprint: [4; 32],
        };

        let mut cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(cache.insert_new(committed, now).unwrap());

        // Queue an entry, then block the journal so the drain fails.
        assert_eq!(
            cache.insert_new_outcome_deferred(queued.clone(), now),
            ReplayInsertOutcome::Inserted
        );
        let committed_bytes = fs::read(&path).unwrap();
        let blocked = JournalOpenBlocked::new(&path);
        assert!(matches!(
            cache.persist_pending(),
            Err(ReplayCacheError::Io(err)) if err.kind() == io::ErrorKind::IsADirectory
        ));
        // Unlike the immediate path there is no rollback: the in-memory record
        // still gates a replay while durability is pending.
        assert_eq!(
            cache.insert_new_outcome_deferred(queued.clone(), now),
            ReplayInsertOutcome::Replayed
        );

        // Restore the journal: the retained queue drains on the next call and the
        // entry becomes durable.
        drop(blocked);
        assert_eq!(fs::read(&path).unwrap(), committed_bytes);
        cache.persist_pending().unwrap();
        drop(cache);
        let mut loaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(
            !loaded.insert_new(queued, now).unwrap(),
            "queued entry persisted by the retry"
        );
    }

    // --- Journal-parse helper coverage (decode_hex_exact / hex_value / parse_entry) ---
    //
    // These pure helpers run on the replay-cache LOAD path: `decode_hex_exact` fires on
    // every persisted entry (inside `parse_authenticated_journal_entry`, BEFORE its MAC
    // check), so a corrupted or tampered journal line reaches them. The existing load
    // tests only assert a coarse `MalformedLine | MacMismatch` OR and never call these
    // helpers directly, so their malformed/boundary branches were unpinned. Tests-only —
    // no production change. (`ReplayCacheError` derives no `PartialEq`, hence `matches!`.)

    #[test]
    fn hex_value_maps_every_valid_nibble_and_rejects_the_rest() {
        assert_eq!(hex_value(b'0').unwrap(), 0);
        assert_eq!(hex_value(b'9').unwrap(), 9);
        // BOTH letter cases decode (the uppercase A-F arm has no other coverage).
        assert_eq!(hex_value(b'a').unwrap(), 10);
        assert_eq!(hex_value(b'f').unwrap(), 15);
        assert_eq!(hex_value(b'A').unwrap(), 10);
        assert_eq!(hex_value(b'F').unwrap(), 15);
        // Everything else is rejected, including the bytes adjacent to the valid ASCII
        // ranges ('/' = '0'-1, ':' = '9'+1, 'g'/'G' = 'f'/'F'+1) and the extremes.
        for bad in *b" /:gGx\x00\xff" {
            assert!(
                matches!(hex_value(bad), Err(ReplayCacheError::MalformedHex)),
                "0x{bad:02x} must be rejected as non-hex"
            );
        }
    }

    #[test]
    fn decode_hex_exact_round_trips_and_is_case_insensitive() {
        let mut out = [0_u8; 4];
        decode_hex_exact("0102FfaB", &mut out).unwrap();
        assert_eq!(out, [0x01, 0x02, 0xff, 0xab]);
    }

    #[test]
    fn decode_hex_exact_rejects_wrong_length() {
        // The guard is `input.len() != out.len() * 2`: too short, too long, and empty
        // all fail before any nibble is decoded.
        let mut two = [0_u8; 2]; // expects exactly 4 hex chars
        assert!(matches!(
            decode_hex_exact("abc", &mut two),
            Err(ReplayCacheError::MalformedHex)
        ));
        assert!(matches!(
            decode_hex_exact("aabbcc", &mut two),
            Err(ReplayCacheError::MalformedHex)
        ));
        let mut one = [0_u8; 1]; // expects exactly 2 hex chars
        assert!(matches!(
            decode_hex_exact("", &mut one),
            Err(ReplayCacheError::MalformedHex)
        ));
    }

    #[test]
    fn decode_hex_exact_rejects_non_hex_at_correct_length() {
        // Correct length, but a non-hex byte in either nibble position.
        let mut one = [0_u8; 1];
        assert!(matches!(
            decode_hex_exact("zz", &mut one),
            Err(ReplayCacheError::MalformedHex)
        ));
        assert!(matches!(
            decode_hex_exact("0g", &mut one),
            Err(ReplayCacheError::MalformedHex)
        ));
        assert!(matches!(
            decode_hex_exact("g0", &mut one),
            Err(ReplayCacheError::MalformedHex)
        ));
    }

    #[test]
    fn parse_entry_accepts_a_well_formed_line() {
        let nonce_hex = "0102030405060708"; // 8 bytes
        let transcript_hex = "ab".repeat(32); // 32 bytes
        let line = format!("100 {nonce_hex} {transcript_hex}");
        assert_eq!(
            parse_entry(&line).unwrap(),
            ReplayEntry {
                timestamp: 100,
                nonce: [1, 2, 3, 4, 5, 6, 7, 8],
                transcript_fingerprint: [0xab; 32],
            }
        );
    }

    #[test]
    fn parse_entry_rejects_structurally_malformed_lines() {
        let nonce_hex = "0102030405060708";
        let transcript_hex = "ab".repeat(32);
        // Non-numeric timestamp.
        assert!(matches!(
            parse_entry(&format!("nope {nonce_hex} {transcript_hex}")),
            Err(ReplayCacheError::MalformedLine(_))
        ));
        // Empty line (no fields at all).
        assert!(matches!(
            parse_entry(""),
            Err(ReplayCacheError::MalformedLine(_))
        ));
        // Missing both nonce and transcript.
        assert!(matches!(
            parse_entry("100"),
            Err(ReplayCacheError::MalformedLine(_))
        ));
        // Missing transcript.
        assert!(matches!(
            parse_entry(&format!("100 {nonce_hex}")),
            Err(ReplayCacheError::MalformedLine(_))
        ));
        // Trailing extra field.
        assert!(matches!(
            parse_entry(&format!("100 {nonce_hex} {transcript_hex} extra")),
            Err(ReplayCacheError::MalformedLine(_))
        ));
    }

    #[test]
    fn parse_entry_propagates_hex_errors_from_its_fields() {
        let transcript_hex = "ab".repeat(32);
        // Nonce field has the right structure but wrong hex length -> MalformedHex,
        // proving parse_entry surfaces decode_hex_exact's error rather than swallowing
        // it or mislabelling it as MalformedLine.
        assert!(matches!(
            parse_entry(&format!("100 abcd {transcript_hex}")),
            Err(ReplayCacheError::MalformedHex)
        ));
        // Nonce field is the correct length (16 chars) but all non-hex.
        let bad_nonce = "zz".repeat(8);
        assert!(matches!(
            parse_entry(&format!("100 {bad_nonce} {transcript_hex}")),
            Err(ReplayCacheError::MalformedHex)
        ));
    }

    #[test]
    fn reserve_pending_counts_a_hello_with_mutated_bytes_as_a_copy() {
        // Room for one hello: copies need none of it.
        let mut cache = ReplayCache::new(1);
        let original = ReplayEntry {
            timestamp: 1_000,
            nonce: [0x55; 8],
            transcript_fingerprint: [0x11; 32],
        };
        let mutated_padding = ReplayEntry {
            timestamp: 1_000,
            nonce: [0x55; 8],
            transcript_fingerprint: [0x22; 32],
        };
        let not_a_copy = || unreachable!("no other connection carries this nonce");
        assert!(cache.reserve_pending(&original, 1_000, not_a_copy));
        assert!(
            !cache.reserve_pending(&mutated_padding, 1_000, || false),
            "mutating unauthenticated ClientHello bytes must not allow uncounted nonce reuse"
        );
        // The original may arrive second. While either connection is in flight, any
        // further one is a copy.
        assert!(cache.reserve_pending(&mutated_padding, 1_000, || true));
        cache.release_pending(&original);
        assert!(!cache.reserve_pending(&original, 1_000, || false));
        cache.release_pending(&mutated_padding);
        assert!(
            cache.reserve_pending(&mutated_padding, 1_000, not_a_copy),
            "releasing the last pending entry must clear pending_nonces cleanly"
        );
        // Only one of them can commit.
        assert!(cache.reserve_pending(&original, 1_000, || true));
        assert!(cache.insert_new(original.clone(), 1_000).unwrap());
        assert!(!cache.insert_new(mutated_padding.clone(), 1_000).unwrap());
        assert!(!cache.reserve_pending(&mutated_padding, 1_000, || true));
    }

    #[test]
    fn commit_shared_group_commit_eliminates_wouldblock_and_enforces_sync_durability() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group-commit.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let make = |id: u8| ReplayEntry {
            timestamp: now,
            nonce: [id; 8],
            transcript_fingerprint: [id.wrapping_add(0x40); 32],
        };

        let mut raw_cache = ReplayCache::load_or_create_authenticated(&path, 16, key).unwrap();
        // Seed one entry so the subsequent batch takes the v4 append fast path.
        assert!(raw_cache.insert_new(make(1), now).unwrap());

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        raw_cache.set_pause_sync_persist_once(entered_tx, resume_rx);
        let cache = Arc::new(Mutex::new(raw_cache));

        // Thread 1 becomes the group-commit leader and pauses inside the journal I/O lock.
        let c1 = Arc::clone(&cache);
        let e2 = make(2);
        let (done1_tx, done1_rx) = std::sync::mpsc::sync_channel(1);
        let t1 = std::thread::spawn(move || {
            let res = ReplayCache::commit_shared(&c1, e2, now, None);
            let _ = done1_tx.send(res);
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("leader must enter paused disk persist");

        // While leader is mid-fsync, incoming handle_connection try_lock() MUST NOT hit WouldBlock!
        {
            let mut guard = cache
                .try_lock()
                .expect("try_lock must succeed with zero WouldBlock during active fsync");
            let probe = make(99);
            assert!(guard.reserve_pending(&probe, now, || false));
            guard.release_pending(&probe);
        }

        // Threads 2 & 3 stage concurrently and wait in Batch 2 for their own durable fsync.
        let c2 = Arc::clone(&cache);
        let e3 = make(3);
        let (done2_tx, done2_rx) = std::sync::mpsc::sync_channel(1);
        let t2 = std::thread::spawn(move || {
            let res = ReplayCache::commit_shared(&c2, e3, now, None);
            let _ = done2_tx.send(res);
        });
        let c3 = Arc::clone(&cache);
        let e4 = make(4);
        let (done3_tx, done3_rx) = std::sync::mpsc::sync_channel(1);
        let t3 = std::thread::spawn(move || {
            let res = ReplayCache::commit_shared(&c3, e4, now, None);
            let _ = done3_tx.send(res);
        });

        // Wait until both followers have staged into memory (proving they didn't block on cache lock).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let staged = {
                let guard = cache.lock().unwrap();
                guard.contains_nonce(&make(3).nonce) && guard.contains_nonce(&make(4).nonce)
            };
            if staged {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "concurrent followers must stage in memory while leader fsyncs"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        // Synchronous durability gate: NO caller may return before its fsync finishes!
        assert!(
            done1_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "leader must not return before fsync finishes"
        );
        assert!(
            done2_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "follower 2 must not return before its batch fsync finishes"
        );
        assert!(
            done3_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "follower 3 must not return before its batch fsync finishes"
        );

        // Resume disk persistence; all 3 threads must finish with Inserted and survive reload.
        resume_tx.send(()).unwrap();
        assert_eq!(
            done1_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .unwrap(),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(
            done2_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .unwrap(),
            ReplayInsertOutcome::Inserted
        );
        assert_eq!(
            done3_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .unwrap(),
            ReplayInsertOutcome::Inserted
        );
        t1.join().unwrap();
        t2.join().unwrap();
        t3.join().unwrap();

        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 16, key).unwrap();
        for id in 1..=4 {
            assert_eq!(
                reloaded.insert_new_outcome(make(id), now).unwrap(),
                ReplayInsertOutcome::Replayed,
                "entry {id} must survive restart after group-commit"
            );
        }
    }

    #[test]
    fn commit_shared_rolls_back_only_failed_batch_and_preserves_concurrent_batch_and_source_quota()
    {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("group-commit-rollback.cache");
        let key = b"0123456789abcdef0123456789abcdef";
        let now = current_unix_timestamp().unwrap();
        let make = |id: u8| ReplayEntry {
            timestamp: now,
            nonce: [id; 8],
            transcript_fingerprint: [id.wrapping_add(0x80); 32],
        };
        let src_a: IpAddr = "198.51.100.1".parse().unwrap();
        let src_b: IpAddr = "198.51.100.2".parse().unwrap();

        let mut raw_cache = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert!(raw_cache.insert_new(make(1), now).unwrap());

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        raw_cache.set_pause_sync_persist_once(entered_tx, resume_rx);
        raw_cache.set_fail_header_commit(Some(HeaderCommitFailure::BeforeWrite));
        let cache = Arc::new(Mutex::new(raw_cache));

        // Batch 1 (entry 2 from src_a) will fail its header commit.
        let c1 = Arc::clone(&cache);
        let e2 = make(2);
        let t1 = std::thread::spawn(move || ReplayCache::commit_shared(&c1, e2, now, Some(src_a)));
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("batch 1 must pause inside persist");

        // While Batch 1 is paused, Batch 2 (entry 3 from src_b) stages concurrently.
        let c2 = Arc::clone(&cache);
        let e3 = make(3);
        let t2 = std::thread::spawn(move || ReplayCache::commit_shared(&c2, e3, now, Some(src_b)));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !cache.lock().unwrap().contains_nonce(&make(3).nonce) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        resume_tx.send(()).unwrap();
        assert!(
            matches!(t1.join().unwrap(), Err(ReplayCacheError::Io(_))),
            "failed batch 1 must return Io error"
        );
        assert_eq!(
            t2.join().unwrap().unwrap(),
            ReplayInsertOutcome::Inserted,
            "batch 2 must heal via compaction and succeed"
        );

        // Batch 1's entry & source quota were rolled back; Batch 2 remained committed.
        {
            let guard = cache.lock().unwrap();
            assert!(!guard.contains_nonce(&make(2).nonce));
            assert!(guard.contains_nonce(&make(3).nonce));
            assert_eq!(guard.source_commits.get(&src_a).copied().unwrap_or(0), 0);
            assert_eq!(guard.source_commits.get(&src_b).copied().unwrap_or(0), 1);
            assert!(guard.uncommitted_nonces.is_empty());
        }

        // Reloading from disk reflects exact committed set {1, 3} and allows retry of {2}.
        let mut reloaded = ReplayCache::load_or_create_authenticated(&path, 8, key).unwrap();
        assert_eq!(
            reloaded.insert_new_outcome(make(1), now).unwrap(),
            ReplayInsertOutcome::Replayed
        );
        assert_eq!(
            reloaded.insert_new_outcome(make(3), now).unwrap(),
            ReplayInsertOutcome::Replayed
        );
        assert_eq!(
            reloaded.insert_new_outcome(make(2), now).unwrap(),
            ReplayInsertOutcome::Inserted
        );
    }

    #[test]
    fn read_cache_file_rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oversized.cache");
        fs::write(&path, vec![b'a'; 1025]).unwrap();
        let err = read_cache_file(&path, 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
