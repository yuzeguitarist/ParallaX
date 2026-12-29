//! Static "no new untimed inbound-read loop" ratchet (Phase 3 #5, PART 1).
//!
//! What this guards
//! ----------------
//! ParallaX's documented DoS class is an inbound (client- or origin-facing)
//! `read` inside a `loop {}` / `select!` with no wall-clock bound: a peer that
//! connects, authenticates (or just opens), and then trickles or withholds bytes
//! pins the connection slot, the per-source/global admission permits, and both
//! file descriptors indefinitely. The security review found this shape in the
//! pre-PQ data loop, the relay (upload/download) loops, and their client-side
//! mirrors. Several were since wrapped in `timeout(...)`; the rest are bounded
//! only *structurally* (an external idle-watchdog future raced in a sibling
//! `select!` arm, or a `sleep`/`sleep_until` deadline branch), which a per-read
//! scan cannot see — exactly the cases most at risk of a silent regression.
//!
//! This test does NOT prove the surviving untimed reads are safe. It is a
//! ratchet: it pins TODAY's count of untimed inbound-read sites so that *adding a
//! new one* (a fresh `read` in a loop with no nearby `timeout(`) turns the build
//! RED, forcing the author to either add a timeout or consciously bump the
//! baseline with justification. It is deliberately biased toward catching a gross
//! regression, not toward proving the current tree correct.
//!
//! SCOPE (not whole-tree): this scans only `src/handshake/server.rs` and
//! `src/client/runtime.rs` — the TCP handshake/relay read-loop surface — and
//! only the `read_record_into` / `read_exact` / `.read(` token shapes. An untimed
//! read introduced in another module (e.g. a UDP/QUIC datagram path) or via a
//! different read primitive is OUT of scope and would NOT trip this ratchet; a
//! green build means "no new untimed read of the watched shapes in those two
//! files", not "no new untimed read anywhere".
//!
//! How it works (deterministic static text scan)
//! ---------------------------------------------
//! At test time we `read_to_string` two source files via `CARGO_MANIFEST_DIR`
//! (so no xtask, workspace, or build-graph wiring is needed), restrict to each
//! file's *production* region (everything above its `#[cfg(test)] mod tests`
//! line, so test helpers — which legitimately use bare bounded reads — never
//! inflate the count), and:
//!
//!   1. Find every inbound-read call site: a line containing `read_record_into(`
//!      (excluding the non-blocking `try_read_record_into(`, which returns `None`
//!      on would-block and so cannot hang), `read_exact(`, or `.read(`.
//!   2. Classify each TIMED vs UNTIMED by whether the literal token `timeout(`
//!      or `timeout_at(` appears within a symmetric ±`WINDOW`-line window around
//!      the call. The window is symmetric on purpose: the QUIC teardown reads sit
//!      *inside* a `select!` whose `timeout(...)` wrapper is a few lines *below*
//!      the read (the async block is defined first, then awaited under a
//!      timeout), so a backward-only window would misclassify a genuinely-bounded
//!      read as untimed. `WINDOW` is kept small (6) so a `timeout(` belonging to
//!      an unrelated nearby construct cannot leak into an untimed read's window
//!      (the closest such gap in today's tree is ~31 lines).
//!   3. Count the UNTIMED sites and assert the total equals the pinned baseline.
//!
//! Determinism / flakiness
//! ------------------------
//! Pure function of the two source files' bytes: same source → same counts,
//! every run, on every platform. Whitespace/formatting churn does not change the
//! result (the classifier keys on tokens and a generous line window, not on exact
//! columns). Renaming a variable does not change it. Only adding/removing an
//! inbound-read call site, or moving a `timeout(` into/out of a read's window,
//! moves the numbers — which is precisely the signal we want.
//!
//! If this test goes RED
//! ---------------------
//! * You added a TIMED loop (a read already wrapped in `timeout(`/`timeout_at(`
//!   within the window): the untimed count is unchanged — this test stays GREEN.
//!   If it went red anyway, the total-site or per-file expectations below need a
//!   one-line bump (you added a read site, which is fine).
//! * You added an UNTIMED inbound read in a `loop`/`select!`: either wrap it in a
//!   `timeout(...)` (preferred — closes the DoS), or, if it is provably bounded
//!   another way (an external watchdog you are confident in, an EOF-terminated
//!   bulk read, etc.), consciously bump `EXPECTED_UNTIMED_*` below and add a
//!   one-line justification next to the fingerprint list so the next reader knows
//!   why the count moved.

use std::fs;

/// Symmetric half-window (in lines) searched around each inbound-read call site
/// for a `timeout(` / `timeout_at(` token. Small enough that an unrelated nearby
/// timeout cannot leak in (the tightest untimed-read-to-foreign-timeout gap in
/// the current tree is ~31 lines), large enough to catch the QUIC teardown reads
/// whose `timeout(...)` wrapper sits ~4 lines below the read.
const WINDOW: usize = 6;

/// Untimed inbound-read sites in `src/handshake/server.rs` production code.
///
/// Reflects (top to bottom): the userspace fallback relay's two `select!` reads
/// (bounded by an `idle_sleep` branch, not `timeout(`); the pre-PQ data loop's
/// client- and fallback-reader `select!` arms (bounded by a `sleep_until`
/// deadline branch); the relay-loop reads — `server_upload_loop`'s
/// client read, plus `server_download_loop`'s target reads in its cover-traffic
/// branch AND the three reads of its saturated-gate read-ahead pipeline (the prime
/// read, the `write_batch_with_read_ahead` read-ahead in the saturated branch, and
/// the serial read in the non-saturated branch), each bounded only by the external
/// `relay_idle_watchdog` future raced in a sibling `select!` arm and by the loop's
/// own EOF termination; and the mux-over-QUIC session-end watcher's one-shot TCP
/// read (`run_authenticated_mux_quic_data_mode`): not a relay loop and holds no
/// per-substream resources (each substream has its own `relay_idle_watchdog`), so
/// an unbounded wait here only delays the whole-session end until the QUIC
/// connection's own idle-timeout closes it — no per-read DoS to bound. The
/// substream's ConnectRequest read IS bounded (`PX1_CONTROL_READ_TIMEOUT`) and
/// classifies as TIMED, so it does not appear here.
///
/// +3 vs the prior baseline of 8: `server_download_loop`'s saturated-gate
/// read-ahead pipeline adds a prime read, a `write_batch_with_read_ahead`
/// read-ahead (saturated branch), and a serial read (non-saturated branch). All
/// three are inbound origin reads in the same loop, bounded identically to the
/// loop's other reads (EOF termination + the external `relay_idle_watchdog`), so
/// they are a conscious no-new-DoS bump, not a new untimed DoS surface.
///
/// +2: the TCP mux session's `client_records.read_record_into(&mut client_record)`
/// and substream's `target_read.read(&mut target_buf)` now share activity across
/// both directions instead of timing each read; their sibling/supervisor
/// `relay_idle_watchdog` bounds are pinned below, and Cover does not renew them.
///
/// +1: streaming first-record inspection replaces the old timed collector read
/// with client and origin reads in one `select!`. Both share the immutable
/// `first_record_wait_timeout()` deadline, whose sibling `sleep_until(deadline)`
/// is farther than WINDOW from the client read. The origin read classifies as
/// TIMED because a nearby write helper contains the `timeout(` token; the
/// structural guard below independently pins the actual deadline for BOTH reads.
const EXPECTED_UNTIMED_SERVER: usize = 14;

/// Untimed inbound-read sites in `src/client/runtime.rs` production code.
///
/// Reflects: the three handshake reads (UDP-negotiation response read, the
/// key-exchange-after-residuals loop, the server-identity reassembly loop), the
/// `client_upload_loop` reads of the *local* SOCKS app socket (loopback, not
/// network-facing, but matched by the same `.read(` token) — the three reads of its
/// saturated-gate read-ahead pipeline (prime + `write_batch_with_read_ahead`
/// read-ahead in the saturated branch + serial read in the non-saturated branch)
/// plus the cover-traffic branch read — the `client_mux_upload_loop` local read,
/// and `client_download_loop`'s server read — the client-side mirror of the server
/// relay loop, bounded only by `client_relay_idle_watchdog`.
///
/// +2 vs the prior baseline of 7: `client_upload_loop`'s non-cover branch now
/// runs the saturated-gate read-ahead pipeline — its single serial local read is
/// replaced by a prime read, a `write_batch_with_read_ahead` read-ahead (saturated
/// branch), and a serial read (non-saturated branch), a net +2 read sites. All are
/// loopback reads bounded by the loop's EOF termination and the external
/// `client_relay_idle_watchdog`, so this is a conscious no-new-DoS bump.
///
/// +1: `client_mux_reader_loop`'s server read (in its helper `read_next_record`)
/// now shares business activity with the writer; its priority sibling
/// `client_relay_idle_watchdog` replaces the per-read timeout and excludes Cover.
///
/// +1: a single read observes the parked QUIC mux control socket. Its sibling
/// `control_dropped` future races the read and ends the task when the last
/// carrier handle drops. It uses the existing socket and occupies no substream.
///
/// +1: a single local app read races QUIC mux response readiness. The sibling
/// response reader enforces the shared Open deadline inside the same try_join.
const EXPECTED_UNTIMED_RUNTIME: usize = 12;

/// One classified inbound-read call site.
struct ReadSite {
    /// 1-based line number in the source file (for diagnostics).
    line: usize,
    /// Whether a `timeout(`/`timeout_at(` token was found within ±WINDOW lines.
    timed: bool,
    /// The trimmed source line, used as a human-readable fingerprint so a diff
    /// in the failure output points at the exact call that moved the count.
    fingerprint: String,
}

/// Read a production source file relative to the crate root, returning only the
/// region above its `#[cfg(test)] mod tests` declaration. Test helpers below that
/// boundary legitimately use bare bounded reads and must not be scanned.
fn read_production_region(relative_path: &str) -> Vec<String> {
    let full_path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), relative_path);
    let source = fs::read_to_string(&full_path)
        .unwrap_or_else(|e| panic!("failed to read {full_path}: {e}"));
    let lines: Vec<String> = source.lines().map(str::to_owned).collect();

    // Find the `mod tests {` that follows a `#[cfg(test)]` attribute — the start
    // of the in-file unit-test module. Everything from there down is excluded.
    let boundary = lines
        .iter()
        .position(|l| l.trim_start().starts_with("mod tests"))
        .unwrap_or_else(|| {
            panic!(
                "{relative_path}: could not locate `mod tests` boundary; \
                    the scan must exclude the in-file test module"
            )
        });

    lines.into_iter().take(boundary).collect()
}

/// Does this line contain a blocking inbound-read call we care about?
///
/// Matches `read_record_into(`, `read_exact(`, and `.read(`. Excludes the
/// non-blocking `try_read_record_into(` (it returns `None` on would-block and so
/// cannot hang). Note `.read(` does not match `.read_record_into(` (the latter
/// has `_` after `read`, not `(`), so there is no double counting between the two
/// token families. Also matches `= read_arrived(`, the userspace fallback relay's
/// two reads, but not the definition of that helper.
fn read_call_count(line: &str) -> usize {
    let mut count = 0;

    // `read_record_into(` occurrences that are NOT `try_read_record_into(`.
    let mut search_from = 0;
    while let Some(idx) = line[search_from..].find("read_record_into(") {
        let abs = search_from + idx;
        let preceded_by_try = line[..abs].ends_with("try_");
        if !preceded_by_try {
            count += 1;
        }
        search_from = abs + "read_record_into(".len();
    }

    count += line.matches("read_exact(").count();
    count += line.matches(".read(").count();
    count += line.matches("= read_arrived(").count();
    count
}

/// Scan a production region for inbound-read sites and classify each TIMED vs
/// UNTIMED by `timeout(`/`timeout_at(` proximity within ±WINDOW lines.
fn scan_read_sites(lines: &[String]) -> Vec<ReadSite> {
    let mut sites = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let hits = read_call_count(line);
        if hits == 0 {
            continue;
        }
        let lo = i.saturating_sub(WINDOW);
        let hi = (i + WINDOW + 1).min(lines.len());
        let window = lines[lo..hi].join("\n");
        let timed = window.contains("timeout(") || window.contains("timeout_at(");
        // A single line could in principle hold two read calls; record one site
        // per call so the count is exact. They share the same classification and
        // fingerprint (same enclosing window).
        for _ in 0..hits {
            sites.push(ReadSite {
                line: i + 1,
                timed,
                fingerprint: line.trim().chars().take(80).collect(),
            });
        }
    }
    sites
}

/// Render the classified sites as a stable, greppable block for failure output.
fn render(label: &str, sites: &[ReadSite]) -> String {
    let mut out = format!("--- {label} ---\n");
    for s in sites {
        let tag = if s.timed { "TIMED  " } else { "UNTIMED" };
        out.push_str(&format!("  L{:<5} {}  {}\n", s.line, tag, s.fingerprint));
    }
    out
}

/// Core assertion shared by both files: pin the untimed count and self-check the
/// classifier for non-vacuity (it must find reads at all, and must classify at
/// least one as TIMED — otherwise a broken classifier that saw nothing, or
/// labelled everything untimed, would pass trivially).
fn assert_ratchet(label: &str, relative_path: &str, expected_untimed: usize) {
    let lines = read_production_region(relative_path);
    let sites = scan_read_sites(&lines);

    let total = sites.len();
    let timed = sites.iter().filter(|s| s.timed).count();
    let untimed = total - timed;
    let report = render(label, &sites);

    // Non-vacuity #1: the scan must actually find inbound reads. If this fires,
    // the read APIs were renamed (e.g. `read_record_into` -> something else) and
    // `read_call_count` needs updating — the ratchet is silently disarmed
    // otherwise.
    assert!(
        total > 0,
        "{label}: found zero inbound-read sites — the read-API tokens are stale \
         and this ratchet is disarmed. Update `read_call_count`.\n{report}"
    );

    // Non-vacuity #2: at least one site must classify as TIMED. If everything is
    // untimed, the `timeout(`/`timeout_at(` detection (or the window) is broken
    // and every future untimed read would be invisible against the baseline.
    assert!(
        timed > 0,
        "{label}: classifier found NO timed reads — the `timeout(` detection or \
         the ±{WINDOW}-line window is broken; the ratchet cannot distinguish a \
         new untimed read.\n{report}"
    );

    // The ratchet itself: a new untimed inbound read in a loop/select raises this
    // count. See the module header for what to do if this fires.
    assert_eq!(
        untimed, expected_untimed,
        "{label}: untimed inbound-read count changed ({untimed}, baseline \
         {expected_untimed}). If you ADDED an untimed read in a loop/select, add \
         a `timeout(...)` (preferred) or consciously bump the baseline with \
         justification. If you added a TIMED read, this baseline is unchanged — \
         adjust only the total-site self-check.\n{report}"
    );
}

/// Server handshake/relay path: pre-PQ loop, fallback relay, and the
/// upload/download relay loops.
#[test]
fn server_inbound_reads_have_no_new_untimed_loop() {
    assert_ratchet(
        "server.rs",
        "src/handshake/server.rs",
        EXPECTED_UNTIMED_SERVER,
    );
}

/// Client runtime path: handshake reads and the client-side relay mirror.
#[test]
fn client_inbound_reads_have_no_new_untimed_loop() {
    assert_ratchet(
        "runtime.rs",
        "src/client/runtime.rs",
        EXPECTED_UNTIMED_RUNTIME,
    );
}

/// Combined-tree self-check: pins the aggregate total and timed/untimed split so
/// a change that removed an untimed read from one file while adding one to the
/// other (leaving each per-file count unchanged) is still caught, and so the
/// global "we have inbound reads, and some are timed" invariant is asserted once
/// more over both files together.
#[test]
fn combined_inbound_read_census_is_pinned() {
    let server = scan_read_sites(&read_production_region("src/handshake/server.rs"));
    let runtime = scan_read_sites(&read_production_region("src/client/runtime.rs"));

    let total = server.len() + runtime.len();
    let timed =
        server.iter().filter(|s| s.timed).count() + runtime.iter().filter(|s| s.timed).count();
    let untimed = total - timed;

    // Total inbound-read call sites across both production files today: 29
    // (server) + 15 (runtime) = 44. This catches a *removed* read site too,
    // which would otherwise slip past the per-file untimed-only assertions.
    // (+2 server vs the mux-over-QUIC baseline of 28: the speed QUIC-run request
    // read and the speed QUIC-run TCP DONE read — both TIMED. +5 for the
    // saturated-gate read-ahead pipeline: server_download_loop adds 3 (it keeps the
    // serial cover-traffic read, then adds prime + saturated read-ahead + the
    // non-saturated serial read), and client_upload_loop adds a net 2 (its serial
    // no-cover read is replaced by prime + saturated read-ahead + non-saturated
    // serial read) — all UNTIMED, all in their existing relay loops.)
    // (+2 server vs the prior baseline of 35: the FIN-first teardown drain adds two
    // reads — `graceful_fin_then_drain` and `graceful_fin_then_drain_stream` — each
    // a `read()` bounded by `timeout_at(GRACEFUL_FIN_DRAIN_BUDGET)`, so both TIMED.)
    // (+1 server vs 37: a nonempty mux tail reads under its existing absolute
    // `timeout_at` deadline; the no-tail read still uses the shared idle watchdog.
    // This adds one TIMED site without adding an untimed read.)
    // (+1 runtime vs 38: the TCP mux upload producer now reads under the oldest
    // tail's `timeout_at` deadline when a tail exists. Its empty-tail read retains
    // the existing shared watchdog. Untimed baselines remain unchanged.)
    // (+1 server vs 39: the old timed first-record collector read is replaced by
    // client/origin select reads. Their shared absolute deadline is pinned by
    // `first_record_inspection_deadline_is_pinned`, independent of WINDOW.)
    // (+1 server vs 40: completing an already-started origin record before PQ
    // cutover reads under the existing absolute pre-PQ deadline. The untimed
    // baselines remain unchanged.)
    // (+1 runtime vs 41: the lifetime-canceled QUIC mux control observer.)
    // (+1 runtime vs 42: one bounded pre-response read from the local app.)
    // (+1 server vs 43: the origin's flight up to its ServerHello is read as it
    // arrives, under the handshake timeout that bounded its records before.)
    const EXPECTED_TOTAL_SITES: usize = 44;
    // Timed sites: 15 (server) + 3 (runtime) = 18. The three existing TCP mux
    // reads moved from per-read timeouts to shared idle watchdogs, not new reads;
    // `mux_structural_idle_bounds_are_pinned` guards their enclosing boundaries.
    const EXPECTED_TIMED_SITES: usize = 18;

    assert_eq!(
        total, EXPECTED_TOTAL_SITES,
        "combined inbound-read site count changed ({total}, baseline \
         {EXPECTED_TOTAL_SITES}). A read site was added or removed; reconcile \
         with the per-file ratchets and bump this baseline."
    );
    assert_eq!(
        timed, EXPECTED_TIMED_SITES,
        "combined TIMED read count changed ({timed}, baseline \
         {EXPECTED_TIMED_SITES})."
    );
    assert_eq!(
        untimed,
        EXPECTED_UNTIMED_SERVER + EXPECTED_UNTIMED_RUNTIME,
        "combined UNTIMED read count ({untimed}) disagrees with the sum of the \
         per-file baselines ({} + {}).",
        EXPECTED_UNTIMED_SERVER,
        EXPECTED_UNTIMED_RUNTIME
    );
}

/// Streaming a partial hello must not let either peer reset or remove the
/// absolute assembly deadline, even though the local proximity scan cannot see
/// that deadline from the client read.
#[test]
fn first_record_inspection_deadline_is_pinned() {
    let lines = read_production_region("src/handshake/server.rs");
    let start = lines
        .iter()
        .position(|line| line.starts_with("async fn read_first_client_record_predialing("))
        .expect("missing first-record inspector");
    let end = lines[start..]
        .iter()
        .position(|line| line == "}")
        .expect("missing inspector closing brace");
    let source = lines[start..=start + end].join("\n");
    assert_eq!(
        source.matches("tokio::select! {").count(),
        1,
        "both reads and the deadline must remain in one select"
    );
    assert_eq!(
        source.matches("let deadline =").count(),
        1,
        "the immutable deadline must not be reset inside the loop"
    );
    let fingerprints = [
        "let deadline = Instant::now() + first_record_wait_timeout();",
        "loop {",
        "tokio::select! {",
        "read = client.read(&mut scratch[..read_len]) => {",
        "origin.as_mut().expect(\"guarded origin\").read(&mut origin_reply).await",
        "_ = sleep_until(deadline) => {}",
    ];
    let mut remaining = source.as_str();
    for fingerprint in fingerprints {
        let index = remaining.find(fingerprint).unwrap_or_else(|| {
            panic!("missing or reordered first-record deadline fingerprint: {fingerprint}")
        });
        remaining = &remaining[index + fingerprint.len()..];
    }
}

/// The three mux reads reclassified above must retain their shared idle bounds;
/// changing only the count must not allow a removed watchdog to go unnoticed.
#[test]
fn mux_structural_idle_bounds_are_pinned() {
    fn function(relative_path: &str, name: &str) -> String {
        let lines = read_production_region(relative_path);
        let signature = format!("async fn {name}");
        let start = lines
            .iter()
            .position(|line| line.starts_with(&signature))
            .unwrap_or_else(|| panic!("missing production function {name}"));
        // rustfmt leaves the function's closing brace at column zero; inner
        // blocks are indented. Keep fingerprints inside this function's scope.
        let end = lines[start..]
            .iter()
            .position(|line| line == "}")
            .expect("missing function closing brace");
        lines[start..=start + end].join("\n")
    }

    fn assert_ordered(source: &str, fingerprints: &[&str]) {
        let mut remaining = source;
        for fingerprint in fingerprints {
            let index = remaining.find(fingerprint).unwrap_or_else(|| {
                panic!("missing or reordered mux idle-bound fingerprint: {fingerprint}")
            });
            remaining = &remaining[index + fingerprint.len()..];
        }
    }

    let client = function("src/client/runtime.rs", "client_mux_reader_loop");
    assert_ordered(
        &client,
        &[
            // One watchdog for the whole loop: it reads the activity clock when its
            // timer fires and re-arms itself, so it must outlive every iteration.
            "let idle_backstop = client_relay_idle_watchdog(health.relay_activity.clone(), idle);",
            "tokio::pin!(idle_backstop);",
            "loop {",
            "tokio::select! {",
            "biased;",
            "_ = &mut idle_backstop => {",
            "return Ok(MuxSessionEnd::Idle);",
            "result = read_next_record(&mut server_records, &mut server_record) => result,",
            "if frame.kind != MuxFrameKind::Cover {",
            "bump_client_relay_activity(&health.relay_activity);",
        ],
    );
    // `read_next_record` waits for the network without a bound of its own, also
    // through `fill_window`, which the token scan above does not watch. The select
    // just pinned must stay its only caller.
    let runtime = read_production_region("src/client/runtime.rs").join("\n");
    for (token, uses) in [("read_next_record(", 1), (".fill_window(", 1)] {
        assert_eq!(
            runtime.matches(token).count(),
            uses,
            "{token}: an idle-bounded caller must cover every use"
        );
    }

    let server = function("src/handshake/server.rs", "server_mux_client_reader_loop");
    assert_ordered(
        &server,
        &[
            "None => tokio::select! {",
            "result = client_records.read_record_into(&mut client_record) => result,",
            "_ = relay_idle_watchdog(activity.clone(), context.idle_timeout) => {",
            "streams.teardown().await;",
            "return Ok(MuxSessionEnd::Idle);",
            "if frame.kind != MuxFrameKind::Cover {",
            "bump_relay_activity(&activity);",
        ],
    );

    let target = function("src/handshake/server.rs", "server_mux_target_reader_loop");
    assert_ordered(
        &target,
        &[
            "let read = if let Some(deadline) = tail_deadline {",
            "if Instant::now() >= deadline {",
            "flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline)",
            "continue;",
            "match timeout_at(deadline, target_read.read(&mut target_buf)).await {",
            "Err(_) => {",
            "flush_server_mux_tail(&downlink, &payload_pool, &mut tail, &mut tail_deadline)",
            "continue;",
            "} else {\n            target_read.read(&mut target_buf).await",
            "let n = match read {",
        ],
    );
    let supervisor = function("src/handshake/server.rs", "server_mux_upstream_task");
    assert_ordered(
        &supervisor,
        &[
            "let activity: RelayActivity = Arc::new(AtomicU64::new(relay_now_millis()));",
            "let reader = server_mux_target_reader_loop(",
            "activity.clone(),",
            "let writer = server_mux_upload_drain(",
            "activity.clone(),",
            "tokio::select! {",
            "_ = async { tokio::try_join!(reader, writer) } => {}",
            "_ = relay_idle_watchdog(activity, ctx.idle_timeout) => {",
            "let _ = downlink.send(MuxFrameKind::Fin, Vec::new()).await;",
        ],
    );
}

/// Self-test of the classifier's mechanics on synthetic input, with no
/// dependence on the real source files. Guards the three subtle behaviors the
/// whole ratchet rests on: (a) `try_read_record_into(` is excluded; (b) a
/// `timeout(` *below* the read (within the window) still classifies it TIMED
/// (the symmetric-window requirement); and (c) a bare read in a loop with no
/// nearby timeout is UNTIMED.
#[test]
fn classifier_mechanics_self_test() {
    // (a) try_ prefix excluded; plain call counted.
    assert_eq!(
        read_call_count("    foo.try_read_record_into(&mut b).await"),
        0
    );
    assert_eq!(read_call_count("    foo.read_record_into(&mut b).await"), 1);
    assert_eq!(read_call_count("    s.read_exact(&mut b).await"), 1);
    assert_eq!(read_call_count("    s.read(&mut b).await"), 1);
    // `.read(` must not match inside `.read_record_into(`.
    assert_eq!(read_call_count("    s.read_record_into(&mut b)"), 1);

    // (b) timeout BELOW the read, within the window -> TIMED.
    let below: Vec<String> = [
        "let done = async {",
        "    select! {",
        "        res = reader.read_record_into(&mut r) => res,",
        "        _ = conn.closed() => Ok(()),",
        "    }",
        "};",
        "let out = timeout(BACKSTOP, done).await;",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let sites = scan_read_sites(&below);
    assert_eq!(sites.len(), 1);
    assert!(
        sites[0].timed,
        "a timeout() within +WINDOW lines below the read must classify it TIMED"
    );

    // (c) bare read in a loop, no timeout anywhere near -> UNTIMED.
    let untimed: Vec<String> = [
        "loop {",
        "    let n = target_read.read(&mut buf).await?;",
        "    if n == 0 { break; }",
        "    sink.write_all(&buf[..n]).await?;",
        "}",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let sites = scan_read_sites(&untimed);
    assert_eq!(sites.len(), 1);
    assert!(
        !sites[0].timed,
        "a bare read in a loop with no nearby timeout must classify UNTIMED"
    );
}
