#!/usr/bin/env bash
# ops/fuzz-cluster/bootstrap.sh
#
# One-line paste target for a fresh Ubuntu 24.04 DigitalOcean c-4 box. Run as
# root. Brings the box from bare image to a live fuzz node, unattended except
# for ONE PAT prompt.
#
#   curl -fsSL https://raw.githubusercontent.com/yuzeguitarist/ParallaX/main/ops/fuzz-cluster/bootstrap.sh \
#     | bash -s -- box-a
#
# The trailing arg is the node-id (box-a | box-b | box-c) and is the ONLY
# per-box difference; the shard table maps it to a target/rss/sanitizer plan.
# The PAT is read at a prompt from the controlling terminal (/dev/tty) and is
# NEVER taken from argv or committed.
#
# Idempotent: re-pasting on a half-built box self-heals (every step checks for
# its own completion). Every network op is wrapped so a transient failure is
# retried rather than aborting the box.
set +x
set -uo pipefail
umask 077

# ---------------------------------------------------------------------------
# Locked campaign constants.
# ---------------------------------------------------------------------------
REPO="yuzeguitarist/ParallaX"
PINNED_COMMIT="d240e663"
CAMPAIGN_TAG="fuzz-corpus-d240e663"
NIGHTLY="nightly-2026-06-10"
CARGO_FUZZ_VERSION="0.13.2"

FUZZ_USER="plxfuzz"
ETC=/etc/plxfuzz
HOME_DIR=/var/lib/plxfuzz
SRC="$HOME_DIR/src"
BIN=/usr/local/lib/plxfuzz
LOGS="$HOME_DIR/logs"
REPO_URL="https://github.com/${REPO}.git"

log()  { printf '\n>>> %s\n' "$*"; }
warn() { printf 'bootstrap: WARN %s\n' "$*" >&2; }
die()  { printf 'bootstrap: FATAL %s\n' "$*" >&2; exit 1; }

# retry <n> <sleep> <cmd...> : run cmd, retrying on failure; returns cmd's last
# status. Used to wrap network ops so a flaky link doesn't abort the bootstrap.
retry() {
  local n="$1" s="$2"; shift 2
  local i=0 rc=0
  while :; do
    "$@" && return 0
    rc=$?
    i=$((i+1))
    [ "$i" -ge "$n" ] && return "$rc"
    warn "'$1' failed (rc=$rc), retry $i/$n in ${s}s"
    sleep "$s"
  done
}

[ "$(id -u)" -eq 0 ] || die "must run as root (paste the line as root)"

# ---------------------------------------------------------------------------
# 0. node-id (argv) — the only per-box parameter. PAT is NOT in argv.
# ---------------------------------------------------------------------------
NODE_ID="${1:-}"
case "$NODE_ID" in
  box-a|box-b|box-c) ;;
  *) die "usage: bootstrap.sh <box-a|box-b|box-c>   (PAT is prompted, never argv)" ;;
esac
log "bootstrapping cluster node: $NODE_ID  (repo=$REPO pin=$PINNED_COMMIT)"

export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------------------
# 1. APT deps + GitHub CLI.
# ---------------------------------------------------------------------------
log "[1/11] apt deps + gh CLI"
APT_PKGS="build-essential pkg-config libssl-dev clang lld git curl jq zstd python3 ca-certificates gnupg"
retry 3 10 apt-get update -y || warn "apt-get update failed; continuing with cached lists"
# shellcheck disable=SC2086
retry 3 10 apt-get install -y $APT_PKGS || die "apt install of build deps failed"

if ! command -v gh >/dev/null 2>&1; then
  log "installing gh from the official apt repo"
  install -d -m 0755 /etc/apt/keyrings
  if [ ! -s /etc/apt/keyrings/githubcli-archive-keyring.gpg ]; then
    retry 3 10 bash -c 'curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
      | gpg --dearmor -o /etc/apt/keyrings/githubcli-archive-keyring.gpg' \
      || warn "fetching gh keyring failed"
    chmod 0644 /etc/apt/keyrings/githubcli-archive-keyring.gpg 2>/dev/null || true
  fi
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
    > /etc/apt/sources.list.d/github-cli.list
  retry 3 10 apt-get update -y || warn "apt-get update (gh repo) failed"
  retry 3 10 apt-get install -y gh || die "gh install failed"
fi
command -v gh >/dev/null 2>&1 || die "gh CLI not available after install"

# ---------------------------------------------------------------------------
# 2. plxfuzz user + state dirs (before rustup so we can install the toolchain
#    into the user's home and own everything correctly).
# ---------------------------------------------------------------------------
log "[2/11] create $FUZZ_USER user + $HOME_DIR"
if ! id "$FUZZ_USER" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir "$HOME_DIR" --shell /usr/sbin/nologin "$FUZZ_USER" \
    || die "useradd $FUZZ_USER failed"
fi
# status.sh runs as $FUZZ_USER and reads each fuzz unit's journal for exec/s and
# crash/oom counts; reading a *system* unit's journal requires membership in the
# systemd-journal group. Without it those journal-derived metrics silently read
# 0 (corpus/RSS still work, since they come from the FS + systemctl). Idempotent;
# the next oneshot plx-status run picks up the new group automatically.
usermod -aG systemd-journal "$FUZZ_USER" 2>/dev/null \
  || warn "could not add $FUZZ_USER to systemd-journal; exec/s will read 0"
# The home entry is below root-owned /var/lib. Never dereference an entry the
# service user can replace while root is changing ownership or permissions.
[ ! -L "$HOME_DIR" ] || die "service home must not be a symlink"
if [ ! -e "$HOME_DIR" ]; then
  install -d -o "$FUZZ_USER" -g "$FUZZ_USER" -m 0700 "$HOME_DIR" || die "create home failed"
fi
[ -d "$HOME_DIR" ] && [ "$(stat -c %u "$HOME_DIR")" = "$(id -u "$FUZZ_USER")" ] \
  || die "service home must be an owned directory"
sudo -u "$FUZZ_USER" -- chmod 0700 "$HOME_DIR" || die "secure home failed"
sudo -u "$FUZZ_USER" -- mkdir -p "$LOGS" || die "create logs failed"

# ---------------------------------------------------------------------------
# 3. rustup + pinned nightly + cargo-fuzz (installed AS the plxfuzz user so the
#    fuzz units find the toolchain on their PATH without root-owned files).
# ---------------------------------------------------------------------------
log "[3/11] rustup + $NIGHTLY + cargo-fuzz $CARGO_FUZZ_VERSION"
RUSTUP="$HOME_DIR/.cargo/bin/rustup"
# run a command as the fuzz user with the cargo env on PATH
as_fuzz() { sudo -u "$FUZZ_USER" -H --preserve-env=GH_TOKEN env PATH="$HOME_DIR/.cargo/bin:/usr/local/bin:/usr/bin:/bin" "$@"; }

if [ ! -x "$RUSTUP" ]; then
  retry 3 10 bash -c "curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs \
    | sudo -u '$FUZZ_USER' -H sh -s -- -y --default-toolchain none --profile minimal" \
    || die "rustup install failed"
fi
[ -x "$RUSTUP" ] || die "rustup not found at $RUSTUP after install"

retry 3 15 as_fuzz rustup toolchain install "$NIGHTLY" --profile minimal --component rust-src \
  || die "installing $NIGHTLY failed"

if ! as_fuzz cargo "+$NIGHTLY" fuzz --version >/dev/null 2>&1; then
  retry 3 15 as_fuzz cargo "+$NIGHTLY" install cargo-fuzz --version "$CARGO_FUZZ_VERSION" --locked \
    || die "cargo install cargo-fuzz $CARGO_FUZZ_VERSION failed"
fi

# ---------------------------------------------------------------------------
# 4. PROMPT for the PAT before the first private-repo clone.
#    (When run via `curl | bash`, stdin is the pipe, so we read /dev/tty.)
#    PLXFUZZ_PAT may pre-seed it for non-interactive re-runs; still not argv.
# ---------------------------------------------------------------------------
log "[4/11] GitHub PAT"
PAT="${PLXFUZZ_PAT:-}"
if [ -z "$PAT" ] && [ -s "$ETC/pat" ]; then
  PAT="$(tr -d ' \t\r\n' < "$ETC/pat")"
  [ -n "$PAT" ] && log "reusing existing $ETC/pat"
fi
if [ -z "$PAT" ]; then
  # Prefer the controlling terminal (stdin is the pipe under `curl | bash`).
  # Try it, but if the read yields nothing (no usable tty), fall back to stdin
  # so non-interactive automation (heredoc/pipe) can feed the token too.
  if { true >/dev/tty; } 2>/dev/null; then
    printf 'Paste the fine-grained GitHub PAT (input hidden): ' > /dev/tty
    IFS= read -rs PAT < /dev/tty 2>/dev/null || true
    printf '\n' > /dev/tty 2>/dev/null || true
  fi
  if [ -z "$PAT" ]; then
    # No usable terminal, or the tty read was empty: read from stdin.
    IFS= read -rs PAT || true
  fi
fi
PAT="$(printf '%s' "$PAT" | tr -d ' \t\r\n')"
[ -n "$PAT" ] || die "no PAT provided"

# ---------------------------------------------------------------------------
# 5. Write /etc/plxfuzz/{node-id,pat,pinned-commit,repo,campaign-tag}.
# ---------------------------------------------------------------------------
log "[5/11] write $ETC/*"
install -d -m 0755 "$ETC"
umask 077
printf '%s\n' "$NODE_ID"       > "$ETC/node-id"
printf '%s\n' "$PINNED_COMMIT" > "$ETC/pinned-commit"
printf '%s\n' "$REPO"          > "$ETC/repo"
printf '%s\n' "$CAMPAIGN_TAG"  > "$ETC/campaign-tag"
printf '%s\n' "$PAT"           > "$ETC/pat"
chmod 0644 "$ETC/node-id" "$ETC/pinned-commit" "$ETC/repo" "$ETC/campaign-tag"
# The PAT file is mode 0600 (contract) and OWNED BY plxfuzz so the fuzz units
# (sync.sh/crash-push.sh/status.sh run as plxfuzz) can read it via owner-read,
# while it stays unreadable to every other user. Bootstrap runs as root and can
# chown down to the unprivileged owner.
chown "$FUZZ_USER:$FUZZ_USER" "$ETC/pat"
chmod 0600 "$ETC/pat"

# ---------------------------------------------------------------------------
# 6. GitHub CLI credential helper. Only the private PAT file persists the
#    token; gh and git read GH_TOKEN from the environment, never a URL/argv.
# ---------------------------------------------------------------------------
log "[6/11] configure GitHub credential helper"
export GH_TOKEN="$PAT"
unset PAT PLXFUZZ_PAT
as_fuzz gh auth setup-git --hostname github.com --force \
  || die "could not configure GitHub credential helper"

# Migrate all existing clones before any fetch/push. Replace ALL fetch URLs
# and remove explicit push URLs left by older bootstraps.
for clone in "$SRC" "$HOME_DIR/state/branch-fuzz-status" "$HOME_DIR/state/branch-fuzz-crashes"; do
  [ -e "$clone/.git" ] || continue
  as_fuzz git -C "$clone" config --replace-all remote.origin.url "$REPO_URL" \
    || die "could not clean origin URL in $clone"
  as_fuzz git -C "$clone" config --unset-all remote.origin.pushurl || true
done

# ---------------------------------------------------------------------------
# 7. Clone the pinned source and check out the exact commit.
# ---------------------------------------------------------------------------
log "[7/11] clone + checkout $PINNED_COMMIT into $SRC"
if [ ! -d "$SRC/.git" ]; then
  rm -rf "$SRC" 2>/dev/null || true
  # Full single-branch history is needed for the ancestor campaign pin.
  retry 3 10 as_fuzz git clone --single-branch "$REPO_URL" "$SRC" \
    || die "git clone failed"
fi
if ! as_fuzz git -C "$SRC" cat-file -e "${PINNED_COMMIT}^{commit}" 2>/dev/null; then
  retry 3 10 as_fuzz git -C "$SRC" fetch --unshallow origin 2>/dev/null \
    || retry 3 10 as_fuzz git -C "$SRC" fetch origin '+refs/heads/*:refs/remotes/origin/*' \
    || warn "fetch to obtain $PINNED_COMMIT failed; checkout may fail"
fi
as_fuzz git -C "$SRC" checkout -q --detach "$PINNED_COMMIT" \
  || die "could not check out $PINNED_COMMIT"
ACTUAL="$(as_fuzz git -C "$SRC" rev-parse HEAD 2>/dev/null || true)"
case "$ACTUAL" in
  "$PINNED_COMMIT"*) log "source at $ACTUAL" ;;
  *) warn "HEAD is $ACTUAL, expected $PINNED_COMMIT* (continuing)" ;;
esac

# ---------------------------------------------------------------------------
# 8. Copy bin/ + lib/ + config/ next to each other under $BIN so every
#    sibling's shard-table / suppressions probe path resolves on the box.
# ---------------------------------------------------------------------------
log "[8/11] install scripts to $BIN"
# Root consumes operator code only from a fresh private clone of the configured
# HTTPS repository. Never adopt CWD or archive from the service-owned clone.
  OPS_REV="${PLXFUZZ_OPS_COMMIT:-main}"
  PKG_TMP="$(mktemp -d /var/tmp/plxfuzz-ops.XXXXXX)" || die "could not create operator package directory"
  trap 'rm -rf "$PKG_TMP"' EXIT
  chmod 0700 "$PKG_TMP" || die "could not restrict operator package directory"
  OPS_GIT="$PKG_TMP/repository"
  # Pass GH_TOKEN via a root-only 0600 file read by a private credential helper
  # rather than placing the token in external env(1) argv.
  (umask 077 && printf '%s\n' "$GH_TOKEN" > "$PKG_TMP/token") \
    || die "could not stage operator credential file"
  (umask 077 && cat <<'EOF' > "$PKG_TMP/gh-credential"
#!/bin/sh
IFS= read -r GH_TOKEN < "$PLXFUZZ_TOKEN_FILE" || exit 1
export GH_TOKEN
exec /usr/bin/gh auth git-credential "$@"
EOF
  ) || die "could not create operator credential helper"
  chmod 0700 "$PKG_TMP/gh-credential" || die "could not restrict operator credential helper"
  # No inherited Git configuration, helper, template, URL rewrite or HOME from
  # the fuzz user is allowed to influence privileged operator installation.
  root_git() {
    env -i PATH=/usr/bin:/bin HOME="$PKG_TMP" PLXFUZZ_TOKEN_FILE="$PKG_TMP/token" \
      GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
      git -c credential.helper= -c "credential.helper=!$PKG_TMP/gh-credential" "$@"
  }
  root_git init -q --template= "$OPS_GIT" || die "could not initialize operator repository"
  retry 3 10 root_git -C "$OPS_GIT" fetch --depth 1 "$REPO_URL" "$OPS_REV" \
    || die "could not fetch operator revision $OPS_REV"
  rm -f "$PKG_TMP/token"
  OPS_COMMIT="$(root_git -C "$OPS_GIT" rev-parse 'FETCH_HEAD^{commit}')" \
    || die "could not resolve operator revision"
  log "installing operator scripts at $OPS_COMMIT (fuzz pin=$PINNED_COMMIT)"
  # Materialize the complete archive before extracting trusted operator code.
  # Complete the archive first: tar may stop before consuming trailing padding.
  root_git -C "$OPS_GIT" archive "$OPS_COMMIT" ops/fuzz-cluster \
    > "$PKG_TMP/operator.tar" || die "could not archive operator scripts"
  tar -xf "$PKG_TMP/operator.tar" -C "$PKG_TMP" \
    || die "could not extract operator scripts"
  PKG_DIR="$PKG_TMP/ops/fuzz-cluster"

for directory in "$BIN" "$BIN/lib" "$BIN/config"; do
  [ ! -L "$directory" ] || die "operator package directory must not be a symlink"
  if [ -e "$directory" ]; then
    directory_mode="$(stat -c %a "$directory")" || die "could not inspect operator directory"
    [ -d "$directory" ] && [ "$(stat -c %u "$directory")" = 0 ] \
      && [ "$((8#$directory_mode & 8#022))" -eq 0 ] \
      || die "operator directory must be root-owned and not writable by other users"
  fi
done
install -d -o root -g root -m 0755 "$BIN" "$BIN/lib" "$BIN/config"
install -o root -g root -m 0755 "$PKG_DIR"/bin/*.sh "$BIN/"
install -o root -g root -m 0644 "$PKG_DIR"/lib/*.sh "$BIN/lib/"
if compgen -G "$PKG_DIR/config/*" >/dev/null 2>&1; then
  install -o root -g root -m 0644 "$PKG_DIR"/config/* "$BIN/config/" 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 9. One-time warm build of all fuzz targets (multi-GB; reused on every
#    restart). Built per-box because box-c uses a different sanitizer; we build
#    the box's sanitizer here so `run-one.sh` starts fuzzing immediately.
# ---------------------------------------------------------------------------
log "[9/11] warm build (cargo +$NIGHTLY fuzz build) — one-time, slow"
# shellcheck source=/dev/null
. "$PKG_DIR/lib/shard-table.sh" || die "could not source shard-table.sh"
_shard_assert "$NODE_ID" || die "shard plan invariant violated for $NODE_ID"

BUILD_SAN="$(shard_sanitizer "$NODE_ID")"; BUILD_SAN="${BUILD_SAN:-address}"
BUILD_RF="$(shard_rustflags "$NODE_ID")"
# Build from the source tree, as the fuzz user, with the box's sanitizer +
# rustflags so the cached artifacts match what run-one.sh will run. No --locked:
# `cargo fuzz build` (no target = all targets) templates `cargo build --bin`, and
# cargo-fuzz 0.13.2 appends post-`--` args AFTER --bin, so `-- --locked` lands as
# the --bin value and breaks. The committed fuzz/Cargo.lock is used by default,
# and run-one.sh (the actual fuzzer) also runs without --locked, so dropping it
# keeps the warm artifacts identical to what the units will reuse.
if [ -n "$BUILD_RF" ]; then
  retry 2 5 sudo -u "$FUZZ_USER" -H env \
    PATH="$HOME_DIR/.cargo/bin:/usr/local/bin:/usr/bin:/bin" \
    RUSTFLAGS="$BUILD_RF" \
    bash -c "cd '$SRC' && cargo '+$NIGHTLY' fuzz build --sanitizer '$BUILD_SAN'" \
    || warn "warm fuzz build failed; units will build on first start"
else
  retry 2 5 sudo -u "$FUZZ_USER" -H env \
    PATH="$HOME_DIR/.cargo/bin:/usr/local/bin:/usr/bin:/bin" \
    bash -c "cd '$SRC' && cargo '+$NIGHTLY' fuzz build --sanitizer '$BUILD_SAN'" \
    || warn "warm fuzz build failed; units will build on first start"
fi

# ---------------------------------------------------------------------------
# 10. Install systemd units + journald/logrotate drop-ins; enable timers.
# ---------------------------------------------------------------------------
log "[10/11] install systemd units + log caps"
UNIT_SRC="$PKG_DIR/systemd"
if [ -d "$UNIT_SRC" ]; then
  # Copy every unit/timer present (other agents add more over time); enabling
  # is selective below. Template units (foo@.service) are installed but enabled
  # only via their instances.
  for u in "$UNIT_SRC"/*.service "$UNIT_SRC"/*.timer; do
    [ -e "$u" ] || continue
    install -m 0644 "$u" "/etc/systemd/system/$(basename "$u")"
  done
else
  warn "no systemd/ dir found; skipping unit install"
fi

# journald cap drop-in.
if [ -f "$PKG_DIR/config/journald-plxfuzz.conf" ]; then
  install -d -m 0755 /etc/systemd/journald.conf.d
  install -m 0644 "$PKG_DIR/config/journald-plxfuzz.conf" /etc/systemd/journald.conf.d/plxfuzz.conf
  systemctl restart systemd-journald 2>/dev/null || warn "journald restart failed"
fi
# logrotate for per-unit plain-file logs.
if [ -f "$PKG_DIR/config/logrotate-plxfuzz" ]; then
  install -m 0644 "$PKG_DIR/config/logrotate-plxfuzz" /etc/logrotate.d/plxfuzz
fi

systemctl daemon-reload 2>/dev/null || warn "daemon-reload failed"

# ---------------------------------------------------------------------------
# 11. Enable+start one plx-fuzz@<target> per shard target, plus all timers.
# ---------------------------------------------------------------------------
log "[11/11] enable+start fuzz units + timers for $NODE_ID"
# Fuzz units: one per target this box runs (column 1 of the shard plan).
MY_TARGETS="$(shard_targets "$NODE_ID" | awk 'NF{print $1}')"
[ -n "$MY_TARGETS" ] || die "shard_targets returned nothing for $NODE_ID"
for t in $MY_TARGETS; do
  systemctl enable --now "plx-fuzz@${t}.service" 2>/dev/null \
    || warn "could not enable plx-fuzz@${t}"
done

# Enable every timer that got installed (sync/status/diskguard — whichever
# exist). Timers self-trigger their .service; do not enable the .service forms.
for tf in /etc/systemd/system/*.timer; do
  [ -e "$tf" ] || continue
  case "$(basename "$tf")" in
    plx-*.timer) systemctl enable --now "$(basename "$tf")" 2>/dev/null \
        || warn "could not enable $(basename "$tf")" ;;
  esac
done

# crash-push@ is event-driven (OnFailure of plx-fuzz@); it is installed but
# intentionally NOT enabled here — systemd starts the instance on demand.

log "summary"
systemctl --no-pager --type=service list-units 'plx-fuzz@*' 2>/dev/null | sed -n '1,20p' || true

printf '\ncluster node %s live\n' "$NODE_ID"
