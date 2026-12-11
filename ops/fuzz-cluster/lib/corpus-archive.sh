#!/usr/bin/env bash
# ops/fuzz-cluster/lib/corpus-archive.sh
#
# Safe corpus archive extraction, validation, listing, diffing, overlay,
# download, and staging helpers for sync.sh and cmin.sh. Enforces:
#   - compressed archive size caps before download and before decompression,
#   - regular-file-only flat corpus members (no symlinks, hardlinks, devices,
#     FIFOs, subdirectories, dotfiles, absolute paths, or path traversal),
#   - streaming decompression byte caps plus per-file, total-byte,
#     member-count, and tar end-of-archive integrity checks before any file
#     enters a live or scratch directory,
#   - strict dir_fd-relative replacements (no path-based rename fallback),
#   - O_NOFOLLOW + O_NONBLOCK + S_ISREG + single-link checks when staging or
#     overlaying local corpus files.
#
# Safe to source under `set -uo pipefail`: defines functions only.

PLXFUZZ_MAX_FILE_BYTES="${PLXFUZZ_MAX_FILE_BYTES:-8388608}"
PLXFUZZ_MAX_ARCHIVE_BYTES="${PLXFUZZ_MAX_ARCHIVE_BYTES:-268435456}"
PLXFUZZ_MAX_COMPRESSED_BYTES="${PLXFUZZ_MAX_COMPRESSED_BYTES:-$PLXFUZZ_MAX_ARCHIVE_BYTES}"
PLXFUZZ_MAX_ARCHIVE_FILES="${PLXFUZZ_MAX_ARCHIVE_FILES:-50000}"
PLXFUZZ_MAX_TARGET_BYTES="${PLXFUZZ_MAX_TARGET_BYTES:-536870912}"
PLXFUZZ_MAX_CONTRIB_ARCHIVES="${PLXFUZZ_MAX_CONTRIB_ARCHIVES:-8}"
PLXFUZZ_PEER_NODES="${PLXFUZZ_PEER_NODES:-box-a box-b}"

# safe_download_asset <tag> <asset_name> <dest_dir> [repo]
# Checks release asset existence and compressed byte size before downloading.
# Return codes:
#   0 = asset downloaded cleanly into <dest_dir>/<asset_name>
#   2 = asset confirmed absent from release (e.g. first publication)
#   1 = asset oversized, metadata/download error, or missing output file
safe_download_asset() {
  local tag="$1"
  local asset="$2"
  local dest_dir="$3"
  local repo="${4:-}"
  local repo_args=()
  [ -n "$repo" ] && repo_args=(--repo "$repo")

  local meta_json=""
  if meta_json="$(gh release view "$tag" "${repo_args[@]}" --json assets 2>/dev/null)"; then
    local status
    status="$(META_JSON="$meta_json" python3 - "$asset" "$PLXFUZZ_MAX_COMPRESSED_BYTES" <<'PY'
import json, os, sys
asset, cap = sys.argv[1], int(sys.argv[2])
try:
    doc = json.loads(os.environ.get("META_JSON", ""))
    assets = doc.get("assets")
    if not isinstance(assets, list):
        print("unknown")
        sys.exit(0)
except Exception:
    print("unknown")
    sys.exit(0)
for entry in assets:
    if isinstance(entry, dict) and entry.get("name") == asset:
        size = entry.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            print("invalid_size")
        elif size > cap:
            print(f"oversize:{size}")
        else:
            print("ok")
        sys.exit(0)
print("absent")
PY
)"
    case "$status" in
      absent)
        return 2
        ;;
      invalid_size)
        echo "corpus-archive: refusing to download asset $asset with missing/invalid size metadata" >&2
        return 1
        ;;
      oversize:*)
        echo "corpus-archive: refusing to download oversized asset $asset (${status#oversize:} > $PLXFUZZ_MAX_COMPRESSED_BYTES bytes)" >&2
        return 1
        ;;
      ok|unknown)
        ;;
    esac
  fi

  python3 - "$tag" "$asset" "$dest_dir" "$PLXFUZZ_MAX_COMPRESSED_BYTES" "$repo" <<'PY'
import os
import subprocess
import sys
import tempfile

tag, asset, dest_dir, cap_raw, repo = sys.argv[1:6]
cap = int(cap_raw)
if (
    not asset
    or asset in (".", "..")
    or asset.startswith(".")
    or "/" in asset
    or "\\" in asset
    or "\x00" in asset
):
    sys.stderr.write(f"corpus-archive: invalid asset name {asset!r}\n")
    sys.exit(1)

dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
cmd = ["gh", "release", "download", tag]
if repo:
    cmd.extend(["--repo", repo])
cmd.extend(["--pattern", asset, "--output", "-"])

dest_dir_fd = os.open(dest_dir, dir_flags)
tmp_name = f".plxfuzz-dl.{os.getpid()}"
out_fd = None
proc = None
try:
    try:
        os.unlink(asset, dir_fd=dest_dir_fd)
    except FileNotFoundError:
        pass
    try:
        os.unlink(tmp_name, dir_fd=dest_dir_fd)
    except FileNotFoundError:
        pass
    out_fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dest_dir_fd)
    with tempfile.TemporaryFile() as err_tmp:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err_tmp)
        written = 0
        oversized = False
        assert proc.stdout is not None
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            if written + len(chunk) > cap:
                oversized = True
                proc.kill()
                break
            view = memoryview(chunk)
            offset = 0
            while offset < len(view):
                offset += os.write(out_fd, view[offset:])
            written += len(chunk)
        proc.stdout.close()
        rc = proc.wait()
        os.close(out_fd)
        out_fd = None
        if oversized:
            os.unlink(tmp_name, dir_fd=dest_dir_fd)
            sys.stderr.write(
                f"corpus-archive: aborted streaming download of {asset} exceeding {cap} bytes\n"
            )
            sys.exit(1)
        if rc != 0:
            os.unlink(tmp_name, dir_fd=dest_dir_fd)
            err_tmp.seek(0)
            err_msg = err_tmp.read(4096).decode("utf-8", errors="replace")
            if any(tok in err_msg for tok in ("no assets match", "release not found", "Not Found")):
                sys.exit(2)
            sys.exit(1)
        os.replace(tmp_name, asset, src_dir_fd=dest_dir_fd, dst_dir_fd=dest_dir_fd)
except BaseException:
    if proc is not None and proc.poll() is None:
        proc.kill()
        proc.wait()
    if out_fd is not None:
        try:
            os.close(out_fd)
        except OSError:
            pass
    try:
        os.unlink(tmp_name, dir_fd=dest_dir_fd)
    except OSError:
        pass
    raise
finally:
    os.close(dest_dir_fd)
PY
}

# safe_extract_corpus <archive.tar.zst> <dest_dir> [max_file_bytes] [max_total_bytes] [max_files] [budget_file]
safe_extract_corpus() {
  local archive="$1"
  local dest="$2"
  local max_file="${3:-$PLXFUZZ_MAX_FILE_BYTES}"
  local max_total="${4:-$PLXFUZZ_MAX_ARCHIVE_BYTES}"
  local max_files="${5:-$PLXFUZZ_MAX_ARCHIVE_FILES}"
  local budget_file="${6:-}"

  python3 - "$archive" "$dest" "$max_file" "$max_total" "$max_files" "$budget_file" "$PLXFUZZ_MAX_TARGET_BYTES" "$PLXFUZZ_MAX_COMPRESSED_BYTES" "extract" <<'PY'
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

archive_path = sys.argv[1]
dest_dir = sys.argv[2]
max_file_bytes = int(sys.argv[3])
max_total_bytes = int(sys.argv[4])
max_files = int(sys.argv[5])
budget_file = sys.argv[6]
max_target_bytes = int(sys.argv[7])
max_compressed_bytes = int(sys.argv[8])
mode = sys.argv[9]

budget_used = 0
if budget_file:
    try:
        with open(budget_file, "r", encoding="utf-8") as bf:
            budget_used = int(bf.read().strip() or "0")
    except FileNotFoundError:
        budget_used = 0
    remaining_target_bytes = max(0, max_target_bytes - budget_used)
    max_total_bytes = min(max_total_bytes, remaining_target_bytes)

# Cap raw decompressed tar stream (file payload + PAX/USTAR header & padding
# slack) so crafted zstd/tar bombs are killed immediately instead of spinning
# or filling disk.
max_stream_bytes = max_total_bytes + max_files * 4096 + 4 * 1024 * 1024


class LimitExceeded(Exception):
    pass


class BoundedStream:
    def __init__(self, raw, limit):
        self.raw = raw
        self.limit = limit
        self.seen = 0
        self.last_nonzero = -1

    def read(self, size=-1):
        if size is None or size < 0:
            chunk = self.raw.read(65536)
        else:
            chunk = self.raw.read(size)
        if not chunk:
            return chunk
        new_seen = self.seen + len(chunk)
        if new_seen > self.limit:
            raise LimitExceeded(f"decompressed stream exceeded {self.limit} bytes")
        stripped = chunk.rstrip(b"\x00")
        if stripped:
            self.last_nonzero = self.seen + len(stripped) - 1
        self.seen = new_seen
        return chunk


def normalize_leaf(name):
    cleaned = name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned in ("", "."):
        return None
    if (
        cleaned.startswith("/")
        or cleaned.startswith(".")
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or cleaned in (".", "..")
    ):
        raise ValueError(f"unsafe archive member path: {name!r}")
    return cleaned


def open_dir_nofollow(path):
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"destination is not a directory: {path}")
        return fd
    except Exception:
        os.close(fd)
        raise


def validate_compressed_archive(path, cap):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"archive is not a regular file: {path}")
        if st.st_size > cap:
            raise LimitExceeded(f"compressed archive size {st.st_size} exceeds cap {cap}")
    finally:
        os.close(fd)


if mode == "extract":
    if os.path.islink(dest_dir):
        sys.stderr.write(f"corpus-archive: refusing symlink destination {dest_dir}\n")
        sys.exit(1)
    os.makedirs(dest_dir, exist_ok=True)

try:
    validate_compressed_archive(archive_path, max_compressed_bytes)
except Exception as exc:
    sys.stderr.write(f"corpus-archive: rejected {archive_path}: {exc}\n")
    sys.exit(1)

unzstd = shutil.which("unzstd")
if unzstd:
    cmd = [unzstd, "--stdout", archive_path]
else:
    zstd = shutil.which("zstd")
    if not zstd:
        sys.stderr.write("corpus-archive: neither unzstd nor zstd found\n")
        sys.exit(1)
    cmd = [zstd, "-d", "-c", archive_path]

staging = None
if mode == "extract":
    parent_dir = os.path.dirname(os.path.abspath(dest_dir)) or "."
    staging = tempfile.mkdtemp(prefix=".plxfuzz-extract.", dir=parent_dir)
    os.chmod(staging, 0o700)

proc = None
committed_bytes = 0
try:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    bounded = BoundedStream(proc.stdout, max_stream_bytes)
    total_bytes = 0
    file_count = 0
    staged_entries = []
    seen_names = set()

    with tarfile.open(fileobj=bounded, mode="r|") as tf:
        for member in tf:
            leaf = normalize_leaf(member.name)
            if leaf is None:
                if not member.isdir():
                    raise ValueError(f"non-directory root entry: {member.name!r}")
                continue
            if leaf in seen_names:
                raise ValueError(f"duplicate archive member rejected: {leaf!r}")
            seen_names.add(leaf)
            if not member.isreg():
                raise ValueError(f"non-regular archive member rejected: {member.name!r} (type={member.type!r})")
            if member.size < 0 or member.size > max_file_bytes:
                raise LimitExceeded(f"member {leaf!r} size {member.size} exceeds per-file cap {max_file_bytes}")
            file_count += 1
            if file_count > max_files:
                raise LimitExceeded(f"archive member count exceeded {max_files}")
            if total_bytes + member.size > max_total_bytes:
                raise LimitExceeded(f"archive total extracted bytes exceeded {max_total_bytes}")

            src = tf.extractfile(member)
            if src is None:
                raise ValueError(f"failed to read member stream for {leaf!r}")
            written = 0
            if mode == "extract":
                dst_path = os.path.join(staging, leaf)
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(dst_path, flags, 0o600)
                try:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_file_bytes or total_bytes + written > max_total_bytes:
                            raise LimitExceeded(f"archive payload exceeded cap while reading {leaf!r}")
                        view = memoryview(chunk)
                        offset = 0
                        while offset < len(view):
                            offset += os.write(fd, view[offset:])
                finally:
                    os.close(fd)
            else:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_file_bytes or total_bytes + written > max_total_bytes:
                        raise LimitExceeded(f"archive payload exceeded cap while reading {leaf!r}")
            if written != member.size:
                raise ValueError(f"truncated member {leaf!r}: got {written}, expected {member.size}")
            total_bytes += written
            staged_entries.append((leaf, written))
        end_offset = tf.offset

    # Drain remaining tar end-of-archive zero blocks up to the stream budget
    # and require a valid tar EOF (at least two 512-byte zero blocks and no
    # trailing non-zero / damaged header bytes after end_offset).
    while bounded.read(65536):
        pass
    rc = proc.wait()
    if rc != 0:
        raise ValueError(f"decompressor exited with status {rc}")
    if bounded.last_nonzero >= end_offset:
        raise ValueError("corrupted or trailing non-zero tar header after last valid member")
    if bounded.seen < end_offset + 1024:
        raise ValueError("truncated tar stream missing end-of-archive zero blocks")

    if mode == "extract":
        dest_fd = open_dir_nofollow(dest_dir)
        staging_fd = open_dir_nofollow(staging)
        try:
            # Pre-check destination conflicts before moving any file.
            for leaf, _ in staged_entries:
                try:
                    st = os.lstat(leaf, dir_fd=dest_fd)
                except FileNotFoundError:
                    st = None
                if st is not None and stat.S_ISDIR(st.st_mode):
                    raise ValueError(f"destination entry {leaf!r} is a directory")

            def write_budget_atomic(value):
                budget_abs = os.path.abspath(budget_file)
                budget_dir = os.path.dirname(budget_abs) or "."
                budget_base = os.path.basename(budget_abs)
                budget_dir_fd = open_dir_nofollow(budget_dir)
                budget_tmp = f".plxfuzz-budget.{os.getpid()}"
                try:
                    try:
                        os.unlink(budget_tmp, dir_fd=budget_dir_fd)
                    except FileNotFoundError:
                        pass
                    bf_fd = os.open(
                        budget_tmp,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                        0o600,
                        dir_fd=budget_dir_fd,
                    )
                    try:
                        payload = f"{value}\n".encode("utf-8")
                        view = memoryview(payload)
                        off = 0
                        while off < len(view):
                            off += os.write(bf_fd, view[off:])
                    finally:
                        os.close(bf_fd)
                    os.replace(budget_tmp, budget_base, src_dir_fd=budget_dir_fd, dst_dir_fd=budget_dir_fd)
                except BaseException:
                    try:
                        os.unlink(budget_tmp, dir_fd=budget_dir_fd)
                    except OSError:
                        pass
                    raise
                finally:
                    os.close(budget_dir_fd)

            # Atomically reserve the target-budget charge BEFORE moving any
            # staged file into dest_dir so a failed budget write can never
            # undercount committed bytes for subsequent archives. If a later
            # move fails mid-batch, reconcile the budget back to actual
            # committed bytes so subsequent archives do not lose capacity.
            budget_reserved = False
            if budget_file and total_bytes > 0:
                write_budget_atomic(budget_used + total_bytes)
                budget_reserved = True

            try:
                for leaf, size in staged_entries:
                    try:
                        st = os.lstat(leaf, dir_fd=dest_fd)
                    except FileNotFoundError:
                        st = None
                    if st is not None and not stat.S_ISREG(st.st_mode):
                        if stat.S_ISDIR(st.st_mode):
                            raise ValueError(f"destination entry {leaf!r} is a directory")
                        os.unlink(leaf, dir_fd=dest_fd)
                    os.replace(leaf, leaf, src_dir_fd=staging_fd, dst_dir_fd=dest_fd)
                    committed_bytes += size
            except BaseException:
                if budget_reserved and committed_bytes < total_bytes:
                    try:
                        write_budget_atomic(budget_used + committed_bytes)
                    except OSError:
                        pass
                raise
        finally:
            os.close(staging_fd)
            os.close(dest_fd)
except Exception as exc:
    if proc is not None and proc.poll() is None:
        proc.kill()
        proc.wait()
    sys.stderr.write(f"corpus-archive: rejected {archive_path}: {exc}\n")
    sys.exit(1)
finally:
    if proc is not None and proc.stdout is not None:
        proc.stdout.close()
    if staging is not None:
        shutil.rmtree(staging, ignore_errors=True)
PY
}

# safe_validate_corpus_archive <archive.tar.zst> [max_file_bytes] [max_total_bytes] [max_files]
# Validates an archive against the exact reader policy (compressed size,
# streaming decompressed cap, regular flat members, member count, total bytes,
# and valid tar end-of-archive) without extracting files to disk.
safe_validate_corpus_archive() {
  local archive="$1"
  local max_file="${2:-$PLXFUZZ_MAX_FILE_BYTES}"
  local max_total="${3:-$PLXFUZZ_MAX_ARCHIVE_BYTES}"
  local max_files="${4:-$PLXFUZZ_MAX_ARCHIVE_FILES}"

  python3 - "$archive" "" "$max_file" "$max_total" "$max_files" "" "$PLXFUZZ_MAX_TARGET_BYTES" "$PLXFUZZ_MAX_COMPRESSED_BYTES" "validate" <<'PY'
import os
import shutil
import stat
import subprocess
import sys
import tarfile

archive_path = sys.argv[1]
max_file_bytes = int(sys.argv[3])
max_total_bytes = int(sys.argv[4])
max_files = int(sys.argv[5])
max_compressed_bytes = int(sys.argv[8])

max_stream_bytes = max_total_bytes + max_files * 4096 + 4 * 1024 * 1024


class LimitExceeded(Exception):
    pass


class BoundedStream:
    def __init__(self, raw, limit):
        self.raw = raw
        self.limit = limit
        self.seen = 0
        self.last_nonzero = -1

    def read(self, size=-1):
        chunk = self.raw.read(65536 if (size is None or size < 0) else size)
        if not chunk:
            return chunk
        new_seen = self.seen + len(chunk)
        if new_seen > self.limit:
            raise LimitExceeded(f"decompressed stream exceeded {self.limit} bytes")
        stripped = chunk.rstrip(b"\x00")
        if stripped:
            self.last_nonzero = self.seen + len(stripped) - 1
        self.seen = new_seen
        return chunk


def normalize_leaf(name):
    cleaned = name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if cleaned in ("", "."):
        return None
    if (
        cleaned.startswith("/")
        or cleaned.startswith(".")
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
        or cleaned in (".", "..")
    ):
        raise ValueError(f"unsafe archive member path: {name!r}")
    return cleaned


flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
try:
    fd = os.open(archive_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"archive is not a regular file: {archive_path}")
        if st.st_size > max_compressed_bytes:
            raise LimitExceeded(f"compressed archive size {st.st_size} exceeds cap {max_compressed_bytes}")
    finally:
        os.close(fd)
except Exception as exc:
    sys.stderr.write(f"corpus-archive: rejected {archive_path}: {exc}\n")
    sys.exit(1)

unzstd = shutil.which("unzstd")
if unzstd:
    cmd = [unzstd, "--stdout", archive_path]
else:
    zstd = shutil.which("zstd")
    if not zstd:
        sys.stderr.write("corpus-archive: neither unzstd nor zstd found\n")
        sys.exit(1)
    cmd = [zstd, "-d", "-c", archive_path]

proc = None
try:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    bounded = BoundedStream(proc.stdout, max_stream_bytes)
    total_bytes = 0
    file_count = 0
    seen_names = set()
    with tarfile.open(fileobj=bounded, mode="r|") as tf:
        for member in tf:
            leaf = normalize_leaf(member.name)
            if leaf is None:
                if not member.isdir():
                    raise ValueError(f"non-directory root entry: {member.name!r}")
                continue
            if leaf in seen_names:
                raise ValueError(f"duplicate archive member rejected: {leaf!r}")
            seen_names.add(leaf)
            if not member.isreg():
                raise ValueError(f"non-regular archive member rejected: {member.name!r}")
            if member.size < 0 or member.size > max_file_bytes:
                raise LimitExceeded(f"member {leaf!r} size {member.size} exceeds per-file cap {max_file_bytes}")
            file_count += 1
            if file_count > max_files:
                raise LimitExceeded(f"archive member count exceeded {max_files}")
            if total_bytes + member.size > max_total_bytes:
                raise LimitExceeded(f"archive total extracted bytes exceeded {max_total_bytes}")
            src = tf.extractfile(member)
            if src is None:
                raise ValueError(f"failed to read member stream for {leaf!r}")
            written = 0
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_file_bytes or total_bytes + written > max_total_bytes:
                    raise LimitExceeded(f"archive payload exceeded cap while reading {leaf!r}")
            if written != member.size:
                raise ValueError(f"truncated member {leaf!r}: got {written}, expected {member.size}")
            total_bytes += written
        end_offset = tf.offset
    while bounded.read(65536):
        pass
    rc = proc.wait()
    if rc != 0:
        raise ValueError(f"decompressor exited with status {rc}")
    if bounded.last_nonzero >= end_offset:
        raise ValueError("corrupted or trailing non-zero tar header after last valid member")
    if bounded.seen < end_offset + 1024:
        raise ValueError("truncated tar stream missing end-of-archive zero blocks")
except Exception as exc:
    if proc is not None and proc.poll() is None:
        proc.kill()
        proc.wait()
    sys.stderr.write(f"corpus-archive: rejected {archive_path}: {exc}\n")
    sys.exit(1)
finally:
    if proc is not None and proc.stdout is not None:
        proc.stdout.close()
PY
}

# safe_list_corpus_files <dir>
# Prints NUL-delimited byte-sorted leaf names of regular, non-symlink,
# single-link, non-hidden files. Missing optional directories yield empty
# output; symlinks, non-directories, and unexpected stat/read errors fail closed.
safe_list_corpus_files() {
  local dir="$1"
  python3 - "$dir" <<'PY'
import errno
import os
import stat
import sys

root = sys.argv[1]
flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
try:
    fd = os.open(root, flags)
except FileNotFoundError:
    sys.exit(0)
except OSError as exc:
    sys.stderr.write(f"corpus-archive: cannot open corpus directory {root}: {exc}\n")
    sys.exit(1)
try:
    names = []
    for entry in os.listdir(fd):
        if not entry or entry.startswith("."):
            continue
        try:
            st = os.lstat(entry, dir_fd=fd)
        except FileNotFoundError:
            # Concurrent unlink during live fuzzing is benign.
            continue
        except OSError as exc:
            sys.stderr.write(f"corpus-archive: failed to stat {entry!r} in {root}: {exc}\n")
            sys.exit(1)
        if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            names.append(entry)
    for name in sorted(names, key=os.fsencode):
        sys.stdout.buffer.write(os.fsencode(name) + b"\x00")
finally:
    os.close(fd)
PY
}

# safe_diff_corpus_lists <before_nul_file> <canon_nul_file> <out_nul_file>
# Writes NUL-delimited byte-sorted entries present in before_nul_file but not
# in canon_nul_file. Locale-independent and safe for filenames containing \r/\n.
safe_diff_corpus_lists() {
  local before="$1"
  local canon="$2"
  local out="$3"
  python3 - "$before" "$canon" "$out" <<'PY'
import sys

def read_nul(path):
    with open(path, "rb") as f:
        raw = f.read()
    return [entry for entry in raw.split(b"\x00") if entry]

before = set(read_nul(sys.argv[1]))
canon = set(read_nul(sys.argv[2]))
diff = sorted(before - canon)
with open(sys.argv[3], "wb") as f:
    for entry in diff:
        f.write(entry + b"\x00")
PY
}

# safe_stage_corpus_files <src_dir> <nul_list_file> <stage_dir> [max_file_bytes] [max_total_bytes] [max_files]
# Batch-copies regular, single-link files listed in NUL-delimited list_file
# from src_dir into stage_dir without following symlinks or blocking on FIFOs,
# verifying SHA-1 integrity for 40-hex libFuzzer filenames. Prints staged count.
safe_stage_corpus_files() {
  local src_dir="$1"
  local list_file="$2"
  local stage_dir="$3"
  local max_file="${4:-$PLXFUZZ_MAX_FILE_BYTES}"
  local max_total="${5:-$PLXFUZZ_MAX_ARCHIVE_BYTES}"
  local max_files="${6:-$PLXFUZZ_MAX_ARCHIVE_FILES}"

  python3 - "$src_dir" "$list_file" "$stage_dir" "$max_file" "$max_total" "$max_files" <<'PY'
import hashlib
import os
import re
import stat
import sys

src_dir, list_file, stage_dir = sys.argv[1], sys.argv[2], sys.argv[3]
max_file, max_total, max_files = int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])

dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
sha1_re = re.compile(r"^[0-9a-f]{40}$")

def iter_nul_entries(path, max_entry_bytes=4096):
    buf = bytearray()
    with open(path, "rb") as lf:
        while True:
            chunk = lf.read(65536)
            if not chunk:
                if buf:
                    if len(buf) <= max_entry_bytes:
                        yield os.fsdecode(bytes(buf))
                break
            start = 0
            while True:
                nul = chunk.find(b"\x00", start)
                if nul == -1:
                    rem = chunk[start:]
                    if len(buf) + len(rem) <= max_entry_bytes + 1:
                        buf.extend(rem)
                    else:
                        buf = bytearray(b"!" * (max_entry_bytes + 1))
                    break
                piece = chunk[start:nul]
                if len(buf) + len(piece) <= max_entry_bytes:
                    buf.extend(piece)
                    if buf:
                        yield os.fsdecode(bytes(buf))
                buf.clear()
                start = nul + 1

staged = 0
total_bytes = 0
src_dir_fd = os.open(src_dir, dir_flags)
stage_dir_fd = os.open(stage_dir, dir_flags)
try:
    for filename in iter_nul_entries(list_file):
        if staged >= max_files or total_bytes >= max_total:
            break
        if (
            not filename
            or filename in (".", "..")
            or filename.startswith(".")
            or "/" in filename
            or "\\" in filename
            or "\x00" in filename
        ):
            continue
        try:
            in_fd = os.open(filename, file_flags, dir_fd=src_dir_fd)
        except OSError:
            continue
        try:
            st = os.fstat(in_fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_nlink != 1
                or st.st_size > max_file
                or total_bytes + st.st_size > max_total
            ):
                continue
            data = bytearray()
            oversize = False
            while True:
                chunk = os.read(in_fd, 65536)
                if not chunk:
                    break
                if len(data) + len(chunk) > max_file or total_bytes + len(data) + len(chunk) > max_total:
                    oversize = True
                    break
                data.extend(chunk)
            if oversize:
                continue
        except OSError:
            continue
        finally:
            os.close(in_fd)

        if sha1_re.match(filename) and hashlib.sha1(data).hexdigest() != filename:
            continue

        try:
            out_fd = os.open(filename, out_flags, 0o600, dir_fd=stage_dir_fd)
        except OSError:
            continue
        try:
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                offset += os.write(out_fd, view[offset:])
        except OSError:
            try:
                os.unlink(filename, dir_fd=stage_dir_fd)
            except OSError:
                pass
            continue
        finally:
            os.close(out_fd)

        staged += 1
        total_bytes += len(data)
finally:
    os.close(src_dir_fd)
    os.close(stage_dir_fd)

sys.stdout.write(f"{staged}\n")
PY
}

# safe_overlay_corpus <src_dir> <dest_dir> [max_file_bytes]
# Copies verified regular files from src_dir into dest_dir using strict
# dir_fd-relative replacements and short unique temporary names (safe for
# NAME_MAX-length corpus filenames) without following symlinks or blocking on FIFOs.
safe_overlay_corpus() {
  local src_dir="$1"
  local dest_dir="$2"
  local max_file="${3:-$PLXFUZZ_MAX_FILE_BYTES}"

  python3 - "$src_dir" "$dest_dir" "$max_file" <<'PY'
import os
import stat
import sys

src_dir, dest_dir, max_file = sys.argv[1], sys.argv[2], int(sys.argv[3])
if os.path.islink(src_dir) or os.path.islink(dest_dir):
    sys.exit(1)
os.makedirs(dest_dir, exist_ok=True)
dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

src_fd = os.open(src_dir, dir_flags)
dest_fd = os.open(dest_dir, dir_flags)
seq = 0
pid = os.getpid()
try:
    for name in os.listdir(src_fd):
        if not name or name.startswith(".") or "/" in name:
            continue
        try:
            in_fd = os.open(name, file_flags, dir_fd=src_fd)
        except OSError:
            continue
        try:
            st = os.fstat(in_fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > max_file:
                continue
            data = bytearray()
            while True:
                chunk = os.read(in_fd, 65536)
                if not chunk:
                    break
                if len(data) + len(chunk) > max_file:
                    data = None
                    break
                data.extend(chunk)
        except OSError:
            continue
        finally:
            os.close(in_fd)
        if data is None:
            continue
        seq += 1
        tmp_name = f".plxfuzz-tmp.{pid}.{seq}"
        out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            out_fd = os.open(tmp_name, out_flags, 0o600, dir_fd=dest_fd)
        except OSError:
            continue
        replaced = False
        try:
            try:
                view = memoryview(data)
                offset = 0
                while offset < len(view):
                    offset += os.write(out_fd, view[offset:])
            finally:
                os.close(out_fd)
            try:
                existing = os.lstat(name, dir_fd=dest_fd)
            except FileNotFoundError:
                existing = None
            if existing is not None and not stat.S_ISREG(existing.st_mode):
                if stat.S_ISDIR(existing.st_mode):
                    continue
                os.unlink(name, dir_fd=dest_fd)
            os.replace(tmp_name, name, src_dir_fd=dest_fd, dst_dir_fd=dest_fd)
            replaced = True
        except OSError:
            continue
        finally:
            if not replaced:
                try:
                    os.unlink(tmp_name, dir_fd=dest_fd)
                except OSError:
                    pass
finally:
    os.close(src_fd)
    os.close(dest_fd)
PY
}
