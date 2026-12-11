#!/usr/bin/env bash
# ParallaX distributed-fuzz cluster — corpus sync (GROUP 2).
#
# Runs every ~10 min from plx-sync.timer. The corpus store is a GitHub RELEASE
# (tag from /etc/plxfuzz/campaign-tag, e.g. fuzz-corpus-d240e663), NOT a branch.
#
# For each target this box OWNS  (owner_box == this node-id):
#   download every contrib-<target>-*.tar.zst, merge them + local finds with
#   `cargo fuzz run <t> <corpus> <contribs..> -- -merge=1`, re-tar (zstd,
#   excluding .DS_Store/dotfiles), upload as the canonical corpus-<target>.tar.zst
#   (--clobber). The owner is the SINGLE writer of that asset → no clobber race.
#
# For each NON-owned target:
#   download the canonical corpus-<target>.tar.zst, untar into fuzz/corpus/<t>
#   (so the running libFuzzer reloads it), then upload only THIS node's net-new
#   inputs as contrib-<target>-<nodeid>.tar.zst (--clobber). The owner folds
#   those in on its next tick.
#
# Every gh/git network op is wrapped so a transient failure never kills the box;
# the next timer tick retries. Idempotent.
set -uo pipefail

export CARGO_HOME="${CARGO_HOME:-/var/lib/plxfuzz/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-/var/lib/plxfuzz/.rustup}"
export PATH="$CARGO_HOME/bin:$PATH"

# --- box state (written by bootstrap, root) -----------------------------------
ETC=/etc/plxfuzz
NODE_ID="$(cat "$ETC/node-id" 2>/dev/null || true)"
REPO="$(cat "$ETC/repo" 2>/dev/null || echo 'yuzeguitarist/ParallaX')"
TAG="$(cat "$ETC/campaign-tag" 2>/dev/null || true)"
PIN="$(cat "$ETC/pinned-commit" 2>/dev/null || true)"
export GH_TOKEN="${GH_TOKEN:-$(cat "$ETC/pat" 2>/dev/null || true)}"

# --- source tree --------------------------------------------------------------
SRC="${PLXFUZZ_SRC:-/var/lib/plxfuzz/src}"
[ -d "$SRC" ] || { echo "sync: source tree $SRC missing" >&2; exit 0; }
cd "$SRC" || exit 0

# --- locate + source the AUTHORITATIVE shard table ----------------------------
# In the repo it lives at ops/fuzz-cluster/lib/shard-table.sh; on the box the
# bin/ scripts are copied to /var/lib/plxfuzz/bin/ with lib/ alongside.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SHARD_TABLE=""
for cand in \
  "$SCRIPT_DIR/../lib/shard-table.sh" \
  "$SCRIPT_DIR/lib/shard-table.sh" \
  "/var/lib/plxfuzz/bin/lib/shard-table.sh" \
  "/var/lib/plxfuzz/bin/shard-table.sh" \
  "$SRC/ops/fuzz-cluster/lib/shard-table.sh"; do
  if [ -f "$cand" ]; then SHARD_TABLE="$cand"; break; fi
done
[ -n "$SHARD_TABLE" ] || { echo "sync: shard-table.sh not found" >&2; exit 0; }
# shellcheck source=/dev/null
. "$SHARD_TABLE"

CORPUS_ARCHIVE_LIB=""
for cand in \
  "$SCRIPT_DIR/../lib/corpus-archive.sh" \
  "$SCRIPT_DIR/lib/corpus-archive.sh" \
  "/var/lib/plxfuzz/bin/lib/corpus-archive.sh" \
  "/usr/local/lib/plxfuzz/lib/corpus-archive.sh" \
  "$SRC/ops/fuzz-cluster/lib/corpus-archive.sh"; do
  if [ -f "$cand" ]; then CORPUS_ARCHIVE_LIB="$cand"; break; fi
done
[ -n "$CORPUS_ARCHIVE_LIB" ] || { echo "sync: corpus-archive.sh not found" >&2; exit 0; }
# shellcheck source=/dev/null
. "$CORPUS_ARCHIVE_LIB"

[ -n "$NODE_ID" ] || { echo "sync: node-id missing" >&2; exit 0; }
[ -n "$TAG" ]     || { echo "sync: campaign-tag missing" >&2; exit 0; }

# --- toolchain ----------------------------------------------------------------
NIGHTLY="${PLXFUZZ_NIGHTLY:-nightly-2026-06-10}"
# Sanitizer + extra RUSTFLAGS for the merge build must match how the fuzzer was
# built on this box, or cargo-fuzz rebuilds (and box-c is --sanitizer none).
SAN="$(shard_sanitizer "$NODE_ID" 2>/dev/null || echo address)"
EXTRA_RUSTFLAGS="$(shard_rustflags "$NODE_ID" 2>/dev/null || true)"
[ -n "$EXTRA_RUSTFLAGS" ] && export RUSTFLAGS="${RUSTFLAGS:-} $EXTRA_RUSTFLAGS"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/plxfuzz-sync.XXXXXX")" || exit 0
trap 'rm -rf "$WORK"' EXIT

# retry wrapper: run a network command up to 3x, never fatal.
retry() {
  local n=0
  until "$@"; do
    n=$((n + 1))
    [ "$n" -ge 3 ] && return 1
    sleep $((n * 5))
  done
  return 0
}

# rss cap for a target on THIS box (from its shard line); fallback backstop.
rss_for() {
  local t="$1" line
  line="$(shard_targets "$NODE_ID" 2>/dev/null | awk -v t="$t" '$1==t{print $2; exit}')"
  [ -n "$line" ] && printf '%s' "$line" || printf '2048'
}

# extra libFuzzer flags for a target on THIS box (max_len matters for the H1
# bomb so a 4 MB input is not silently dropped during -merge).
maxlen_for() {
  local t="$1" v
  v="$(shard_targets "$NODE_ID" 2>/dev/null | awk -v t="$t" '$1==t{print $3; exit}')"
  [ -n "$v" ] && printf '%s' "$v" || printf '65536'
}

# tar a corpus dir excluding macOS cruft / dotfiles, atomically and validated
# against reader policy before returning success so partial or oversized
# archives are never uploaded over a canonical asset.
tar_corpus() {  # <dir> <out.tar.zst> [max_total_bytes]
  local dir="$1" out="$2"
  local max_total="${3:-$PLXFUZZ_MAX_ARCHIVE_BYTES}"
  local tmp="${out}.tmp.$$"
  rm -f "$tmp" "$out" 2>/dev/null || true
  # NOTE: do NOT add --exclude='.*' here. With `-C "$dir" .` every member is
  # "./<sha1>", and the glob '.*' matches that leading "./" -> it excludes the
  # ENTIRE corpus, producing a 21-byte empty archive. Only drop known cruft.
  if ! COPYFILE_DISABLE=1 tar --use-compress-program='zstd -19' \
      --exclude='.DS_Store' --exclude='._*' --exclude='.plxfuzz-tmp.*' \
      -cf "$tmp" -C "$dir" . 2>/dev/null; then
    rm -f "$tmp" 2>/dev/null || true
    return 1
  fi
  if ! safe_validate_corpus_archive "$tmp" \
      "$PLXFUZZ_MAX_FILE_BYTES" "$max_total" "$PLXFUZZ_MAX_ARCHIVE_FILES"; then
    rm -f "$tmp" 2>/dev/null || true
    return 1
  fi
  mv -f "$tmp" "$out"
}

# --- race-safe release creation ------------------------------------------------
ensure_release() {
  # If the release already exists this is a no-op. Concurrent first-boots race;
  # the loser's create fails with 'already_exists' which we swallow.
  if ! gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
    # target_commitish must be a FULL sha or a branch name — the abbreviated
    # pinned-commit (e.g. d240e663) is rejected by the Releases API, which made
    # this create silently fail and no corpus ever uploaded. Resolve the full sha
    # from the checked-out source tree; omit --target if it can't be resolved
    # (the corpus release is just an asset bucket, the tag location is cosmetic).
    local full=""
    full="$(git -C "$SRC" rev-parse HEAD 2>/dev/null || true)"
    case "$full" in *[!0-9a-f]*|"") full="" ;; esac
    gh release create "$TAG" --repo "$REPO" \
      ${full:+--target "$full"} \
      --title "fuzz corpus ${PIN:-$TAG}" \
      --notes "auto: distributed-fuzz corpus store" \
      --prerelease >/dev/null 2>&1 || true
  fi
}

# --- owner path: merge contribs + local into the canonical asset --------------
sync_owned() {  # <target>
  local t="$1"
  local cdir="$SRC/fuzz/corpus/$t"
  mkdir -p "$cdir"

  # C-1: SEED the live corpus from the durable canonical BEFORE merging/clobbering
  # (exactly as sync_pull does). Without this, a fresh-disk boot re-tars the near-
  # empty local dir over the multi-day canonical and destroys it. Single attempt:
  # a missing asset is not transient, so don't burn the retry budget (L-1).
  local seed="$WORK/seed/$t"; mkdir -p "$seed"
  local budget="$WORK/budget-$t"; printf '0\n' > "$budget"
  local dl_rc=0
  safe_download_asset "$TAG" "corpus-$t.tar.zst" "$seed" "$REPO" || dl_rc=$?
  if [ "$dl_rc" -eq 0 ]; then
    if ! safe_extract_corpus "$seed/corpus-$t.tar.zst" "$cdir" \
        "$PLXFUZZ_MAX_FILE_BYTES" "$PLXFUZZ_MAX_ARCHIVE_BYTES" "$PLXFUZZ_MAX_ARCHIVE_FILES" "$budget"; then
      echo "sync: owned $t REFUSING to merge/upload because existing canonical failed validation" >&2
      rm -rf "$seed" "$budget" 2>/dev/null || true
      return 0
    fi
  elif [ "$dl_rc" -ne 2 ]; then
    echo "sync: owned $t REFUSING to merge/upload because canonical download failed (rc=$dl_rc)" >&2
    rm -rf "$seed" "$budget" 2>/dev/null || true
    return 0
  fi

  local cdir_contrib="$WORK/contrib/$t"
  mkdir -p "$cdir_contrib"
  # Pull ONLY known peer nodes' contributions (never unbounded wildcard globs)
  # and share one aggregate extracted-byte budget per target.
  local extracted=()
  local peer f d contrib_count=0
  for peer in $PLXFUZZ_PEER_NODES; do
    [ "$peer" = "$NODE_ID" ] && continue
    [ "$contrib_count" -ge "$PLXFUZZ_MAX_CONTRIB_ARCHIVES" ] && break
    safe_download_asset "$TAG" "contrib-$t-$peer.tar.zst" "$cdir_contrib" "$REPO" || continue
    f="$cdir_contrib/contrib-$t-$peer.tar.zst"
    [ -f "$f" ] || continue
    contrib_count=$((contrib_count + 1))
    d="$WORK/x/$t/contrib-$t-$peer"
    mkdir -p "$d"
    safe_extract_corpus "$f" "$d" \
      "$PLXFUZZ_MAX_FILE_BYTES" "$PLXFUZZ_MAX_ARCHIVE_BYTES" "$PLXFUZZ_MAX_ARCHIVE_FILES" "$budget" || continue
    extracted+=("$d")
  done

  local rss; rss="$(rss_for "$t")"
  local mlen; mlen="$(maxlen_for "$t")"
  # Coverage-dedup merge: canonical corpus is the destination (first dir), each
  # contrib dir is an additional source. NO -jobs/-workers (would hide crashes).
  # --sanitizer matches this box's build so cargo-fuzz reuses it.
  # Build argv as an array so each contrib dir is a separate word even with
  # awkward paths; "${extracted[@]}" is empty-safe on bash >= 4.4 (Ubuntu 24.04).
  cargo "+$NIGHTLY" fuzz run --sanitizer "$SAN" "$t" "$cdir" "${extracted[@]}" -- \
      -merge=1 -rss_limit_mb="$rss" -malloc_limit_mb="$rss" -max_len="$mlen" \
      >/dev/null 2>&1 || true

  # re-tar the (now merged) canonical corpus and publish it under a per-target
  # flock so the owner's cmin (now owner-only) and sync never clobber each other
  # mid-upload (L-5). The lock dir is shared with cmin.sh ($STATE/corpus-<t>.lock).
  # Validate canonical publication against min(archive_cap, target_cap) so the
  # published canonical can always be seeded on the next owner tick.
  local owner_max_bytes="$PLXFUZZ_MAX_ARCHIVE_BYTES"
  if [ "$PLXFUZZ_MAX_TARGET_BYTES" -lt "$owner_max_bytes" ]; then
    owner_max_bytes="$PLXFUZZ_MAX_TARGET_BYTES"
  fi
  local out="$WORK/corpus-$t.tar.zst"
  if tar_corpus "$cdir" "$out" "$owner_max_bytes"; then
    local nf; nf="$(find "$cdir" -type f 2>/dev/null | wc -l | tr -d ' ')"
    local lockdir=/var/lib/plxfuzz/state; mkdir -p "$lockdir" 2>/dev/null || true
    if flock "$lockdir/corpus-$t.lock" gh release upload "$TAG" "$out" --repo "$REPO" --clobber >/dev/null 2>&1; then
      echo "sync: owned $t merged ($nf files) uploaded"
    else
      echo "sync: owned $t merged ($nf files) UPLOAD FAILED (will retry next tick)" >&2
    fi
  else
    echo "sync: owned $t skipped canonical publish because live corpus exceeded archive/target limits or failed packaging (run cmin.sh to prune)" >&2
  fi
  rm -rf "$seed" "$cdir_contrib" "$WORK/x/$t" "$budget" "$out" 2>/dev/null || true
}

# --- non-owner path: pull canonical, ship net-new as a contrib ----------------
sync_pull() {  # <target>
  local t="$1"
  local cdir="$SRC/fuzz/corpus/$t"
  mkdir -p "$cdir"

  # snapshot of regular local files BEFORE touching $cdir (NUL-delimited).
  local before="$WORK/before-$t.lst"
  if ! safe_list_corpus_files "$cdir" > "$before"; then
    echo "sync: pull $t skipping target because local corpus listing failed" >&2
    rm -f "$before" 2>/dev/null || true
    return 0
  fi

  # pull the canonical asset into an isolated scratch directory with strict
  # regular-file and decompressed-byte limits BEFORE overlaying $cdir.
  # Single attempt: a missing asset (e.g. box-c-owned target, box-c absent) is not
  # transient, so don't burn the 15s retry budget every tick (L-1).
  local dl="$WORK/dl/$t"; mkdir -p "$dl"
  local cextract="$WORK/canon-x/$t"; mkdir -p "$cextract"
  local canon_ok=0
  local dl_rc=0
  safe_download_asset "$TAG" "corpus-$t.tar.zst" "$dl" "$REPO" || dl_rc=$?
  if [ "$dl_rc" -eq 0 ] && [ -f "$dl/corpus-$t.tar.zst" ]; then
    if safe_extract_corpus "$dl/corpus-$t.tar.zst" "$cextract"; then
      canon_ok=1
    fi
  elif [ "$dl_rc" -ne 2 ]; then
    echo "sync: pull $t skipping target because canonical download failed (rc=$dl_rc)" >&2
    rm -rf "$dl" "$cextract" "$before" 2>/dev/null || true
    return 0
  fi

  # canonical set = verified regular files that came from the pulled asset.
  local canon="$WORK/canon-$t.lst"
  if [ "$canon_ok" -eq 1 ]; then
    if ! safe_list_corpus_files "$cextract" > "$canon"; then
      echo "sync: pull $t skipping target because canonical listing failed" >&2
      rm -rf "$dl" "$cextract" "$before" "$canon" 2>/dev/null || true
      return 0
    fi
  else
    : > "$canon"
  fi

  # net-new = local files (pre-pull) NOT in the canonical asset.
  # Stage net-new files directly from $cdir via O_NOFOLLOW before overlaying the
  # canonical archive so downloaded members can never replace a local file with
  # a symlink prior to publication.
  local newlist="$WORK/new-$t.lst"
  local stage="$WORK/stage-$t"; mkdir -p "$stage"
  local staged_count=0
  if safe_diff_corpus_lists "$before" "$canon" "$newlist"; then
    if [ -s "$newlist" ]; then
      staged_count="$(safe_stage_corpus_files "$cdir" "$newlist" "$stage" 2>/dev/null || echo 0)"
    fi
  else
    echo "sync: pull $t skipping contrib upload because corpus diff failed" >&2
  fi

  # Overlay verified regular canonical files into $cdir so libFuzzer reloads.
  if [ "$canon_ok" -eq 1 ]; then
    safe_overlay_corpus "$cextract" "$cdir" || true
  fi

  if [ "$staged_count" -gt 0 ]; then
    local out="$WORK/contrib-$t-$NODE_ID.tar.zst"
    if tar_corpus "$stage" "$out"; then
      if retry gh release upload "$TAG" "$out" --repo "$REPO" --clobber >/dev/null 2>&1; then
        echo "sync: pull $t shipped $staged_count net-new as contrib"
      else
        echo "sync: pull $t shipped $staged_count net-new — CONTRIB UPLOAD FAILED (will retry next tick)" >&2
      fi
    fi
    rm -f "$out" 2>/dev/null || true
  fi
  rm -rf "$dl" "$cextract" "$stage" "$before" "$canon" "$newlist" 2>/dev/null || true
}

# --- main ---------------------------------------------------------------------
ensure_release

for t in $ALL_TARGETS; do
  owner="$(owner_box "$t" 2>/dev/null || true)"
  if [ "$owner" = "$NODE_ID" ]; then
    sync_owned "$t" || true
  else
    sync_pull "$t" || true
  fi
done

exit 0
