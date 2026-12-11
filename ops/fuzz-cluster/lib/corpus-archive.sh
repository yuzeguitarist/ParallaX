#!/usr/bin/env bash
# ops/fuzz-cluster/lib/corpus-archive.sh
#
# Safe corpus archive extraction, listing, overlay, and staging helpers for
# sync.sh and cmin.sh. Enforces:
#   - regular-file-only flat corpus members (no symlinks, hardlinks, devices,
#     FIFOs, subdirectories, dotfiles, absolute paths, or path traversal),
#   - streaming decompression byte caps plus per-file, total-byte, and
#     member-count budgets before any file enters a live or scratch directory,
#   - O_NOFOLLOW + S_ISREG + single-link checks when staging local corpus files.
#
# Safe to source under `set -uo pipefail`: defines functions only.

PLXFUZZ_MAX_FILE_BYTES="${PLXFUZZ_MAX_FILE_BYTES:-8388608}"
PLXFUZZ_MAX_ARCHIVE_BYTES="${PLXFUZZ_MAX_ARCHIVE_BYTES:-268435456}"
PLXFUZZ_MAX_ARCHIVE_FILES="${PLXFUZZ_MAX_ARCHIVE_FILES:-50000}"
PLXFUZZ_MAX_TARGET_BYTES="${PLXFUZZ_MAX_TARGET_BYTES:-536870912}"
PLXFUZZ_MAX_CONTRIB_ARCHIVES="${PLXFUZZ_MAX_CONTRIB_ARCHIVES:-8}"
PLXFUZZ_PEER_NODES="${PLXFUZZ_PEER_NODES:-box-a box-b}"

# safe_extract_corpus <archive.tar.zst> <dest_dir> [max_file_bytes] [max_total_bytes] [max_files] [budget_file]
safe_extract_corpus() {
  local archive="$1"
  local dest="$2"
  local max_file="${3:-$PLXFUZZ_MAX_FILE_BYTES}"
  local max_total="${4:-$PLXFUZZ_MAX_ARCHIVE_BYTES}"
  local max_files="${5:-$PLXFUZZ_MAX_ARCHIVE_FILES}"
  local budget_file="${6:-}"

  python3 - "$archive" "$dest" "$max_file" "$max_total" "$max_files" "$budget_file" "$PLXFUZZ_MAX_TARGET_BYTES" <<'PY'
import errno
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

archive_path, dest_dir = sys.argv[1], sys.argv[2]
max_file_bytes = int(sys.argv[3])
max_total_bytes = int(sys.argv[4])
max_files = int(sys.argv[5])
budget_file = sys.argv[6]
max_target_bytes = int(sys.argv[7])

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

    def read(self, size=-1):
        if size is None or size < 0:
            chunk = self.raw.read(65536)
        else:
            chunk = self.raw.read(size)
        if not chunk:
            return chunk
        self.seen += len(chunk)
        if self.seen > self.limit:
            raise LimitExceeded(f"decompressed stream exceeded {self.limit} bytes")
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


if os.path.islink(dest_dir):
    sys.stderr.write(f"corpus-archive: refusing symlink destination {dest_dir}\n")
    sys.exit(1)
os.makedirs(dest_dir, exist_ok=True)

unzstd = shutil.which("unzstd")
if unzstd:
    cmd = [unzstd, "--stdout", archive_path]
else:
    zstd = shutil.which("zstd")
    if not zstd:
        sys.stderr.write("corpus-archive: neither unzstd nor zstd found\n")
        sys.exit(1)
    cmd = [zstd, "-d", "-c", archive_path]

parent_dir = os.path.dirname(os.path.abspath(dest_dir)) or "."
staging = tempfile.mkdtemp(prefix=".plxfuzz-extract.", dir=parent_dir)
os.chmod(staging, 0o700)
proc = None
try:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    bounded = BoundedStream(proc.stdout, max_stream_bytes)
    total_bytes = 0
    file_count = 0
    staged_names = []

    with tarfile.open(fileobj=bounded, mode="r|") as tf:
        for member in tf:
            leaf = normalize_leaf(member.name)
            if leaf is None:
                if not member.isdir():
                    raise ValueError(f"non-directory root entry: {member.name!r}")
                continue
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
            dst_path = os.path.join(staging, leaf)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            written = 0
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
            total_bytes += written
            staged_names.append(leaf)

    # Drain any remaining tar end-of-archive zero blocks up to the stream budget
    # so the decompressor finishes cleanly without SIGPIPE or unbounded trailing data.
    while bounded.read(65536):
        pass
    rc = proc.wait()
    if rc != 0:
        raise ValueError(f"decompressor exited with status {rc}")

    dest_fd = open_dir_nofollow(dest_dir)
    staging_fd = open_dir_nofollow(staging)
    try:
        for leaf in staged_names:
            try:
                st = os.lstat(leaf, dir_fd=dest_fd)
            except FileNotFoundError:
                st = None
            if st is not None and not stat.S_ISREG(st.st_mode):
                if stat.S_ISDIR(st.st_mode):
                    raise ValueError(f"destination entry {leaf!r} is a directory")
                os.unlink(leaf, dir_fd=dest_fd)
            if os.replace in os.supports_dir_fd:
                os.replace(leaf, leaf, src_dir_fd=staging_fd, dst_dir_fd=dest_fd)
            else:
                os.replace(os.path.join(staging, leaf), os.path.join(dest_dir, leaf))
    finally:
        os.close(staging_fd)
        os.close(dest_fd)
    if budget_file:
        with open(budget_file, "w", encoding="utf-8") as bf:
            bf.write(f"{budget_used + total_bytes}\n")
except Exception as exc:
    if proc is not None and proc.poll() is None:
        proc.kill()
        proc.wait()
    sys.stderr.write(f"corpus-archive: rejected {archive_path}: {exc}\n")
    sys.exit(1)
finally:
    if proc is not None and proc.stdout is not None:
        proc.stdout.close()
    shutil.rmtree(staging, ignore_errors=True)
PY
}

# safe_list_corpus_files <dir>
# Prints sorted leaf names of regular, non-symlink, single-link, non-hidden files.
safe_list_corpus_files() {
  local dir="$1"
  python3 - "$dir" <<'PY'
import os
import stat
import sys

root = sys.argv[1]
if os.path.islink(root) or not os.path.isdir(root):
    sys.exit(0)
flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(root, flags)
try:
    names = []
    for entry in os.listdir(fd):
        if not entry or entry.startswith("."):
            continue
        try:
            st = os.lstat(entry, dir_fd=fd)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            names.append(entry)
    for name in sorted(names):
        sys.stdout.write(name + "\n")
finally:
    os.close(fd)
PY
}

# safe_stage_corpus_file <src_dir> <filename> <stage_dir> [max_file_bytes]
# Copies a single regular, single-link file confined to src_dir without following
# symlinks, verifying SHA-1 content integrity for 40-hex libFuzzer filenames.
safe_stage_corpus_file() {
  local src_dir="$1"
  local filename="$2"
  local stage_dir="$3"
  local max_file="${4:-$PLXFUZZ_MAX_FILE_BYTES}"

  python3 - "$src_dir" "$filename" "$stage_dir" "$max_file" <<'PY'
import hashlib
import os
import re
import stat
import sys

src_dir, filename, stage_dir, max_file = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
if (
    not filename
    or filename in (".", "..")
    or filename.startswith(".")
    or "/" in filename
    or "\\" in filename
    or "\x00" in filename
):
    sys.exit(1)

dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

src_dir_fd = os.open(src_dir, dir_flags)
try:
    in_fd = os.open(filename, file_flags, dir_fd=src_dir_fd)
    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > max_file:
            sys.exit(1)
        data = bytearray()
        while True:
            chunk = os.read(in_fd, 65536)
            if not chunk:
                break
            if len(data) + len(chunk) > max_file:
                sys.exit(1)
            data.extend(chunk)
    finally:
        os.close(in_fd)
finally:
    os.close(src_dir_fd)

if re.fullmatch(r"[0-9a-f]{40}", filename):
    if hashlib.sha1(data).hexdigest() != filename:
        sys.exit(1)

stage_dir_fd = os.open(stage_dir, dir_flags)
try:
    out_fd = os.open(filename, out_flags, 0o600, dir_fd=stage_dir_fd)
    try:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            offset += os.write(out_fd, view[offset:])
    finally:
        os.close(out_fd)
finally:
    os.close(stage_dir_fd)
PY
}

# safe_stage_corpus_files <src_dir> <list_file> <stage_dir> [max_file_bytes] [max_total_bytes] [max_files]
# Batch-copies regular, single-link files listed in list_file from src_dir into
# stage_dir without following symlinks, verifying SHA-1 integrity for 40-hex
# libFuzzer filenames. Prints the number of staged files to stdout.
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
file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
sha1_re = re.compile(r"^[0-9a-f]{40}$")

staged = 0
total_bytes = 0
src_dir_fd = os.open(src_dir, dir_flags)
stage_dir_fd = os.open(stage_dir, dir_flags)
try:
    with open(list_file, "r", encoding="utf-8", errors="surrogateescape") as lf:
        for raw_line in lf:
            filename = raw_line.rstrip("\r\n")
            if (
                not filename
                or filename in (".", "..")
                or filename.startswith(".")
                or "/" in filename
                or "\\" in filename
                or "\x00" in filename
            ):
                continue
            if staged >= max_files or total_bytes >= max_total:
                break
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
# Moves/copies verified regular files from src_dir into dest_dir without
# following symlinks in either directory.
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
file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

src_fd = os.open(src_dir, dir_flags)
dest_fd = os.open(dest_dir, dir_flags)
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
        tmp_name = f".plxfuzz-tmp.{os.getpid()}.{name}"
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
            if os.replace in os.supports_dir_fd:
                os.replace(tmp_name, name, src_dir_fd=dest_fd, dst_dir_fd=dest_fd)
            else:
                os.replace(os.path.join(dest_dir, tmp_name), os.path.join(dest_dir, name))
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
