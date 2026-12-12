#!/usr/bin/env python3
"""Permanent regression tests for corpus sync/cmin extraction and staging (F-005, F-018)."""

import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest


PACKAGE = Path(__file__).resolve().parents[1]
ZSTD = shutil.which("zstd")


def build_tar_bytes(entries) -> bytes:
    """Build raw tar bytes with arbitrary TarInfo entries."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for entry in entries:
            kind = entry["kind"]
            info = tarfile.TarInfo(name=entry["name"])
            if kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tf.addfile(info)
            elif kind == "reg":
                data = entry["data"]
                info.type = tarfile.REGTYPE
                info.size = len(data)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = entry["target"]
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = entry["target"]
                tf.addfile(info)
            else:
                raise ValueError(f"unsupported kind: {kind}")
    return buf.getvalue()


def compress_zst(dest: Path, raw: bytes):
    return subprocess.run(
        [ZSTD, "-q", "-19", "-o", str(dest)],
        input=raw,
        capture_output=True,
        check=True,
    )


def build_tar_zst(dest: Path, entries):
    """Build a .tar.zst archive with arbitrary TarInfo entries."""
    return compress_zst(dest, build_tar_bytes(entries))


@unittest.skipUnless(ZSTD, "zstd is required")
class CorpusArchiveSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def run_lib(self, script_body: str, extra_env=None):
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        cmd = f'set -euo pipefail\n. "{PACKAGE / "lib/corpus-archive.sh"}"\n{script_body}\n'
        return subprocess.run(
            ["bash", "-c", cmd],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )

    def test_archive_readers_strip_repeated_current_directory_prefixes(self):
        dest = self.root / "dest"
        dest.mkdir()
        for leaf in ("seed", ".hidden"):
            archive = self.root / f"{leaf}.tar.zst"
            build_tar_zst(archive, [{"kind": "reg", "name": f"././{leaf}", "data": b"ok"}])
            for command in (f'safe_validate_corpus_archive "{archive}"',
                            f'safe_extract_corpus "{archive}" "{dest}"'):
                with self.subTest(command=command):
                    result = self.run_lib(command)
                    self.assertEqual(result.returncode, 0 if leaf == "seed" else 1, result.stderr)
        self.assertEqual(list(dest.iterdir()), [dest / "seed"])
        self.assertEqual((dest / "seed").read_bytes(), b"ok")

    def test_safe_extract_rejects_symlinks_hardlinks_and_traversal(self):
        # F-005 regression: canonical or contrib archives must only contain flat
        # regular files; symlinks, hardlinks, subdirectories, dotfiles, and ..
        # must be rejected before anything lands in the target directory or parent.
        secret = self.root / "secret.txt"
        secret.write_text("TOP-SECRET-PAT\n")
        good_data = b"hello-fuzz"
        good_name = hashlib.sha1(good_data).hexdigest()

        bad_cases = [
            ("symlink", [
                {"kind": "reg", "name": f"./{good_name}", "data": good_data},
                {"kind": "symlink", "name": "./pwned", "target": str(secret)},
            ]),
            ("hardlink", [
                {"kind": "reg", "name": f"./{good_name}", "data": good_data},
                {"kind": "hardlink", "name": "./hl", "target": f"./{good_name}"},
            ]),
            ("traversal", [
                {"kind": "reg", "name": "../escape", "data": b"bad"},
            ]),
            ("subdir", [
                {"kind": "reg", "name": "sub/file", "data": b"bad"},
            ]),
            ("dotfile", [
                {"kind": "reg", "name": "./.hidden", "data": b"bad"},
            ]),
        ]
        for label, entries in bad_cases:
            with self.subTest(case=label):
                archive = self.root / f"{label}.tar.zst"
                dest = self.root / f"dest-{label}"
                dest.mkdir()
                build_tar_zst(archive, entries)
                res = self.run_lib(f'safe_extract_corpus "{archive}" "{dest}"')
                self.assertNotEqual(res.returncode, 0, f"{label} unexpectedly succeeded")
                self.assertEqual(list(dest.iterdir()), [], f"{label} polluted destination")
                if label == "traversal":
                    self.assertFalse((self.root / "escape").exists(), "traversal escaped dest directory")

    def test_safe_extract_enforces_decompression_compressed_damaged_and_file_budgets(self):
        # F-018 regression: small highly-compressed zstd bombs, stream-level
        # zero-padding bombs, oversized compressed assets, damaged headers, and
        # oversized member/count archives must all fail closed.
        # 1. Single-file cap (highly compressible zero payload)
        big_file = self.root / "big-file.tar.zst"
        build_tar_zst(big_file, [{"kind": "reg", "name": "./a", "data": b"\0" * (2 * 1024 * 1024)}])
        self.assertLess(big_file.stat().st_size, 4096)
        dest1 = self.root / "dest-big"
        dest1.mkdir()
        res1 = self.run_lib(
            f'safe_extract_corpus "{big_file}" "{dest1}" 65536 131072 100'
        )
        self.assertNotEqual(res1.returncode, 0)
        self.assertEqual(list(dest1.iterdir()), [])

        # 2. True BoundedStream bomb: valid 1-byte member followed by 6 MiB of
        #    compressed zero padding so member metadata passes but raw stream
        #    bytes exceed max_stream_bytes (~4.1 MiB for these caps).
        stream_bomb = self.root / "stream-bomb.tar.zst"
        raw_valid = build_tar_bytes([{"kind": "reg", "name": "./ok", "data": b"x"}])
        compress_zst(stream_bomb, raw_valid + (b"\x00" * (6 * 1024 * 1024)))
        dest_bomb = self.root / "dest-stream-bomb"
        dest_bomb.mkdir()
        res_bomb = self.run_lib(
            f'safe_extract_corpus "{stream_bomb}" "{dest_bomb}" 65536 131072 10'
        )
        self.assertNotEqual(res_bomb.returncode, 0)
        self.assertIn("decompressed stream exceeded", res_bomb.stderr)
        self.assertEqual(list(dest_bomb.iterdir()), [])

        # 3. Compressed archive file-size cap checked BEFORE decompression.
        oversize_comp = self.root / "oversize-comp.tar.zst"
        build_tar_zst(oversize_comp, [{"kind": "reg", "name": "./seed", "data": os.urandom(4096)}])
        dest_comp = self.root / "dest-comp"
        dest_comp.mkdir()
        res_comp = self.run_lib(
            f'safe_extract_corpus "{oversize_comp}" "{dest_comp}" 65536 131072 10',
            extra_env={"PLXFUZZ_MAX_COMPRESSED_BYTES": "1024"},
        )
        self.assertNotEqual(res_comp.returncode, 0)
        self.assertIn("compressed archive size", res_comp.stderr)
        self.assertEqual(list(dest_comp.iterdir()), [])

        # 4. Damaged second member header must reject the whole archive rather
        #    than committing the first-member prefix.
        damaged = self.root / "damaged.tar.zst"
        raw_two = bytearray(build_tar_bytes([
            {"kind": "reg", "name": "./first", "data": b"hello"},
            {"kind": "reg", "name": "./second", "data": b"world"},
        ]))
        raw_two[1024] ^= 0xFF
        compress_zst(damaged, bytes(raw_two))
        dest_dmg = self.root / "dest-damaged"
        dest_dmg.mkdir()
        res_dmg = self.run_lib(f'safe_extract_corpus "{damaged}" "{dest_dmg}"')
        self.assertNotEqual(res_dmg.returncode, 0)
        self.assertEqual(list(dest_dmg.iterdir()), [])

        # 5. Aggregate byte cap across multiple valid-sized files
        multi_file = self.root / "multi-file.tar.zst"
        entries = [
            {"kind": "reg", "name": f"./f{i}", "data": bytes([i % 251]) * 40000}
            for i in range(5)
        ]
        build_tar_zst(multi_file, entries)
        dest2 = self.root / "dest-multi"
        dest2.mkdir()
        res2 = self.run_lib(
            f'safe_extract_corpus "{multi_file}" "{dest2}" 65536 100000 100'
        )
        self.assertNotEqual(res2.returncode, 0)
        self.assertEqual(list(dest2.iterdir()), [])

        # 6. File count cap
        many_files = self.root / "many-files.tar.zst"
        build_tar_zst(
            many_files,
            [{"kind": "reg", "name": f"./m{i}", "data": b"x"} for i in range(10)],
        )
        dest3 = self.root / "dest-many"
        dest3.mkdir()
        res3 = self.run_lib(
            f'safe_extract_corpus "{many_files}" "{dest3}" 65536 131072 5'
        )
        self.assertNotEqual(res3.returncode, 0)
        self.assertEqual(list(dest3.iterdir()), [])

        # 7. Valid archive within caps succeeds cleanly
        good_archive = self.root / "good.tar.zst"
        payload = b"valid-input"
        sha = hashlib.sha1(payload).hexdigest()
        build_tar_zst(
            good_archive,
            [
                {"kind": "dir", "name": "."},
                {"kind": "reg", "name": f"./{sha}", "data": payload},
            ],
        )
        dest4 = self.root / "dest-good"
        dest4.mkdir()
        res4 = self.run_lib(
            f'safe_extract_corpus "{good_archive}" "{dest4}" 65536 131072 10'
        )
        self.assertEqual(res4.returncode, 0, res4.stderr)
        self.assertEqual((dest4 / sha).read_bytes(), payload)

    def test_sync_pull_symlink_replacement_cannot_exfiltrate_host_file(self):
        # F-005 end-to-end regression exercising the real sync.sh sync_pull flow:
        # a canonical archive attempting to replace a preexisting corpus filename
        # with a symlink to a sensitive host file must never exfiltrate that file.
        secret = self.root / "etc-secret-pat"
        secret.write_text("SECRET-HOST-CREDENTIAL\n")

        local_payload = b"local-corpus-seed"
        local_name = hashlib.sha1(local_payload).hexdigest()

        malicious_canon = self.root / "malicious-canonical.tar.zst"
        build_tar_zst(
            malicious_canon,
            [
                {"kind": "dir", "name": "."},
                {"kind": "symlink", "name": f"./{local_name}", "target": str(secret)},
            ],
        )

        src = self.root / "src"
        corpus_dir = src / "fuzz/corpus/tls_client_hello"
        corpus_dir.mkdir(parents=True)
        (corpus_dir / local_name).write_bytes(local_payload)

        # Exercise the production batch stager safe_stage_corpus_files directly
        # with a valid file (positive control), a symlink, a mismatched-SHA1 file,
        # and a FIFO (must not block!).
        stage_check = self.root / "stage-check"
        stage_check.mkdir()
        sym_name = hashlib.sha1(b"something").hexdigest()
        (corpus_dir / sym_name).symlink_to(secret)
        bad_sha_name = "0" * 40
        (corpus_dir / bad_sha_name).write_bytes(b"wrong-content")
        fifo_name = "fifo-trap"
        os.mkfifo(corpus_dir / fifo_name)

        list_file = self.root / "stage-list.nul"
        list_file.write_bytes(
            b"\x00".join(n.encode("utf-8") for n in (local_name, sym_name, bad_sha_name, fifo_name)) + b"\x00"
        )
        res_batch = self.run_lib(
            f'safe_stage_corpus_files "{corpus_dir}" "{list_file}" "{stage_check}"'
        )
        self.assertEqual(res_batch.returncode, 0, res_batch.stderr)
        self.assertEqual(res_batch.stdout.strip(), "1")
        self.assertEqual([p.name for p in stage_check.iterdir()], [local_name])
        self.assertEqual((stage_check / local_name).read_bytes(), local_payload)
        (corpus_dir / sym_name).unlink()
        (corpus_dir / bad_sha_name).unlink()
        (corpus_dir / fifo_name).unlink()

        # Run real sync.sh with a mocked gh that serves the malicious canonical archive
        # and captures any uploaded contribution archive.
        etc = self.root / "etc/plxfuzz"
        etc.mkdir(parents=True)
        owner_out = subprocess.run(
            ["bash", "-c", f'. "{PACKAGE / "lib/shard-table.sh"}"; owner_box tls_client_hello'],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        peer_node = "box-b" if owner_out == "box-a" else "box-a"
        (etc / "node-id").write_text(peer_node + "\n")
        (etc / "campaign-tag").write_text("fuzz-corpus-test\n")
        (etc / "repo").write_text("yuzeguitarist/ParallaX\n")

        uploads = self.root / "uploads"
        uploads.mkdir()
        mockbin = self.root / "mockbin"
        mockbin.mkdir()
        gh_mock = mockbin / "gh"
        gh_mock.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "release" ] && [ "$2" = "view" ]; then\n'
            '  echo \'{"assets":[{"name":"corpus-tls_client_hello.tar.zst","size":1024}]}\'\n'
            '  exit 0\n'
            'fi\n'
            'if [ "$1" = "release" ] && [ "$2" = "download" ]; then\n'
            '  dir="" pat="" out=""\n'
            '  while [ "$#" -gt 0 ]; do\n'
            '    case "$1" in\n'
            '      --dir) dir="$2"; shift 2 ;;\n'
            '      --pattern) pat="$2"; shift 2 ;;\n'
            '      --output) out="$2"; shift 2 ;;\n'
            '      *) shift ;;\n'
            '    esac\n'
            '  done\n'
            '  if [ "$pat" = "corpus-tls_client_hello.tar.zst" ]; then\n'
            f'    if [ "$out" = "-" ]; then cat "{malicious_canon}"; else cp "{malicious_canon}" "$dir/corpus-tls_client_hello.tar.zst"; fi\n'
            '    exit 0\n'
            '  fi\n'
            '  exit 1\n'
            'fi\n'
            'if [ "$1" = "release" ] && [ "$2" = "upload" ]; then\n'
            f'  cp "$4" "{uploads}/$(basename "$4")"\n'
            '  exit 0\n'
            'fi\n'
            'exit 0\n'
        )
        gh_mock.chmod(0o755)

        sync_src = (
            (PACKAGE / "bin/sync.sh")
            .read_text()
            .replace("ETC=/etc/plxfuzz", f"ETC={etc}")
            .replace("for t in $ALL_TARGETS; do", "for t in tls_client_hello; do")
        )
        sync_copy = self.root / "sync.sh"
        sync_copy.write_text(sync_src)
        lib_dir = self.root / "lib"
        lib_dir.mkdir()
        shutil.copyfile(PACKAGE / "lib/shard-table.sh", lib_dir / "shard-table.sh")
        shutil.copyfile(PACKAGE / "lib/corpus-archive.sh", lib_dir / "corpus-archive.sh")

        env = os.environ.copy()
        env["PATH"] = f"{mockbin}:{env['PATH']}"
        env["PLXFUZZ_SRC"] = str(src)
        res = subprocess.run(
            ["bash", str(sync_copy)],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertFalse((corpus_dir / local_name).is_symlink())
        self.assertEqual((corpus_dir / local_name).read_bytes(), local_payload)

        uploaded = uploads / f"contrib-tls_client_hello-{peer_node}.tar.zst"
        self.assertTrue(uploaded.is_file(), "expected net-new local corpus file to be uploaded")
        decompressed = subprocess.run(
            [ZSTD, "-d", "-c", str(uploaded)],
            capture_output=True,
            check=True,
        ).stdout
        self.assertNotIn(b"SECRET-HOST-CREDENTIAL", decompressed)
        with tarfile.open(fileobj=io.BytesIO(decompressed), mode="r:") as tf:
            members = [m for m in tf.getmembers() if m.isreg()]
            self.assertEqual(len(members), 1)
            self.assertEqual(tf.extractfile(members[0]).read(), local_payload)

    def test_sync_owned_refuses_to_clobber_canonical_when_existing_canonical_fails_extraction(self):
        # Regression: if an existing canonical archive exceeds caps or fails
        # validation, sync_owned must NOT upload local-only files with --clobber.
        oversized_canon = self.root / "oversized-canonical.tar.zst"
        build_tar_zst(
            oversized_canon,
            [{"kind": "reg", "name": f"./c{i}", "data": b"x"} for i in range(6)],
        )
        src = self.root / "owner-src"
        corpus_dir = src / "fuzz/corpus/tls_client_hello"
        corpus_dir.mkdir(parents=True)
        (corpus_dir / "local_seed").write_bytes(b"tiny-local")

        etc = self.root / "owner-etc/plxfuzz"
        etc.mkdir(parents=True)
        owner_out = subprocess.run(
            ["bash", "-c", f'. "{PACKAGE / "lib/shard-table.sh"}"; owner_box tls_client_hello'],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        (etc / "node-id").write_text(owner_out + "\n")
        (etc / "campaign-tag").write_text("fuzz-corpus-test\n")
        (etc / "repo").write_text("yuzeguitarist/ParallaX\n")

        uploads = self.root / "owner-uploads"
        uploads.mkdir()
        mockbin = self.root / "owner-mockbin"
        mockbin.mkdir()
        canon_size = oversized_canon.stat().st_size
        (mockbin / "gh").write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "release" ] && [ "$2" = "view" ]; then\n'
            f'  echo \'{{"assets":[{{"name":"corpus-tls_client_hello.tar.zst","size":{canon_size}}}]}}\'\n'
            '  exit 0\n'
            'fi\n'
            'if [ "$1" = "release" ] && [ "$2" = "download" ]; then\n'
            '  dir="" pat="" out=""\n'
            '  while [ "$#" -gt 0 ]; do\n'
            '    case "$1" in\n'
            '      --dir) dir="$2"; shift 2 ;;\n'
            '      --pattern) pat="$2"; shift 2 ;;\n'
            '      --output) out="$2"; shift 2 ;;\n'
            '      *) shift ;;\n'
            '    esac\n'
            '  done\n'
            '  if [ "$pat" = "corpus-tls_client_hello.tar.zst" ]; then\n'
            f'    if [ "$out" = "-" ]; then cat "{oversized_canon}"; else cp "{oversized_canon}" "$dir/corpus-tls_client_hello.tar.zst"; fi\n'
            '    exit 0\n'
            '  fi\n'
            '  exit 1\n'
            'fi\n'
            'if [ "$1" = "release" ] && [ "$2" = "upload" ]; then\n'
            f'  cp "$4" "{uploads}/$(basename "$4")"\n'
            '  exit 0\n'
            'fi\n'
            'exit 0\n'
        )
        (mockbin / "gh").chmod(0o755)
        (mockbin / "flock").write_text('#!/usr/bin/env bash\nshift\nexec "$@"\n')
        (mockbin / "flock").chmod(0o755)
        (mockbin / "cargo").write_text('#!/usr/bin/env bash\nexit 0\n')
        (mockbin / "cargo").chmod(0o755)

        sync_src = (
            (PACKAGE / "bin/sync.sh")
            .read_text()
            .replace("ETC=/etc/plxfuzz", f"ETC={etc}")
            .replace("for t in $ALL_TARGETS; do", "for t in tls_client_hello; do")
        )
        sync_copy = self.root / "owner-sync.sh"
        sync_copy.write_text(sync_src)
        lib_dir = self.root / "lib"
        lib_dir.mkdir(exist_ok=True)
        shutil.copyfile(PACKAGE / "lib/shard-table.sh", lib_dir / "shard-table.sh")
        shutil.copyfile(PACKAGE / "lib/corpus-archive.sh", lib_dir / "corpus-archive.sh")

        env = os.environ.copy()
        env["PATH"] = f"{mockbin}:{env['PATH']}"
        env["PLXFUZZ_SRC"] = str(src)
        env["PLXFUZZ_MAX_ARCHIVE_FILES"] = "3"
        res = subprocess.run(
            ["bash", str(sync_copy)],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(list(uploads.iterdir()), [], "sync_owned must NOT clobber canonical when seed extraction fails")
        self.assertIn("existing canonical failed validation", res.stderr)
        self.assertIn("archive member count exceeded 3", res.stderr)

    def test_cmin_untar_extracts_valid_and_rejects_bomb_and_symlink_without_running_main(self):
        # F-018 + F-005 regression exercising real cmin.sh untar() without
        # triggering cmin's main() entry point.
        valid = self.root / "cmin-valid.tar.zst"
        build_tar_zst(valid, [{"kind": "reg", "name": "./ok", "data": b"good-seed"}])
        bomb = self.root / "cmin-bomb.tar.zst"
        build_tar_zst(bomb, [{"kind": "reg", "name": "./big", "data": b"\0" * (2 * 1024 * 1024)}])
        symlink_arch = self.root / "cmin-sym.tar.zst"
        build_tar_zst(symlink_arch, [{"kind": "symlink", "name": "./evil", "target": "/etc/passwd"}])

        dest_ok = self.root / "cmin-dest-ok"
        dest_bomb = self.root / "cmin-dest-bomb"
        dest_sym = self.root / "cmin-dest-sym"
        for d in (dest_ok, dest_bomb, dest_sym):
            d.mkdir()
        cmin_copy = self.root / "cmin.sh"
        cmin_copy.write_text((PACKAGE / "bin/cmin.sh").read_text())
        lib_dir = self.root / "lib"
        lib_dir.mkdir(exist_ok=True)
        shutil.copyfile(PACKAGE / "lib/shard-table.sh", lib_dir / "shard-table.sh")
        shutil.copyfile(PACKAGE / "lib/corpus-archive.sh", lib_dir / "corpus-archive.sh")

        env = os.environ.copy()
        env["PLXFUZZ_MAX_FILE_BYTES"] = "65536"
        env["PLXFUZZ_MAX_ARCHIVE_BYTES"] = "131072"
        invocation = (
            f'source "{cmin_copy}"\n'
            f'untar "{valid}" "{dest_ok}"\n'
            f'if untar "{bomb}" "{dest_bomb}"; then exit 91; fi\n'
            f'if untar "{symlink_arch}" "{dest_sym}"; then exit 92; fi\n'
        )
        res = subprocess.run(
            ["bash", "-c", invocation],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual((dest_ok / "ok").read_bytes(), b"good-seed")
        self.assertEqual(list(dest_bomb.iterdir()), [], "cmin untar must not leave bomb files on disk")
        self.assertEqual(list(dest_sym.iterdir()), [], "cmin untar must not leave symlink files on disk")

    def test_aggregate_target_budget_and_overlay_symlinks_fifo_and_long_names(self):
        # F-018 + F-005 regression: multiple individually-valid archives must
        # respect one shared PLXFUZZ_MAX_TARGET_BYTES budget, and
        # safe_overlay_corpus must skip symlinks & FIFOs without blocking,
        # handle 255-byte NAME_MAX filenames, and leave zero .plxfuzz-tmp.* artifacts.
        a1 = self.root / "a1.tar.zst"
        a2 = self.root / "a2.tar.zst"
        build_tar_zst(a1, [{"kind": "reg", "name": "./p1", "data": b"A" * 4000}])
        build_tar_zst(a2, [{"kind": "reg", "name": "./p2", "data": b"B" * 4000}])
        dest = self.root / "multi-dest"
        dest.mkdir()
        budget = self.root / "budget"
        budget.write_text("0\n")

        env = os.environ.copy()
        env["PLXFUZZ_MAX_FILE_BYTES"] = "5000"
        env["PLXFUZZ_MAX_ARCHIVE_BYTES"] = "5000"
        env["PLXFUZZ_MAX_TARGET_BYTES"] = "6000"
        res = subprocess.run(
            [
                "bash",
                "-c",
                f'source "{PACKAGE / "lib/corpus-archive.sh"}"; '
                f'safe_extract_corpus "{a1}" "{dest}" 5000 5000 100 "{budget}"; '
                f'safe_extract_corpus "{a2}" "{dest}" 5000 5000 100 "{budget}" && exit 99 || exit 0',
            ],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertTrue((dest / "p1").is_file())
        self.assertFalse((dest / "p2").exists(), "second archive exceeding aggregate target budget must be rejected")

        src = self.root / "overlay-src"
        dst = self.root / "overlay-dst"
        src.mkdir()
        dst.mkdir()
        long_name = "f" * 255
        (src / "good").write_bytes(b"ok")
        (src / long_name).write_bytes(b"max-name")
        (src / "badlink").symlink_to("/etc/hosts")
        os.mkfifo(src / "fifo-entry")
        res2 = subprocess.run(
            [
                "bash",
                "-c",
                f'source "{PACKAGE / "lib/corpus-archive.sh"}"; safe_overlay_corpus "{src}" "{dst}"',
            ],
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertEqual((dst / "good").read_bytes(), b"ok")
        self.assertEqual((dst / long_name).read_bytes(), b"max-name")
        self.assertFalse((dst / "badlink").exists())
        self.assertFalse((dst / "fifo-entry").exists())
        self.assertEqual([p.name for p in dst.iterdir() if p.name.startswith(".")], [])

    def test_safe_download_asset_enforces_streaming_size_cap_and_rejects_missing_size(self):
        # Regression: safe_download_asset must fail closed when asset metadata
        # omits size, AND must enforce PLXFUZZ_MAX_COMPRESSED_BYTES while
        # streaming from `gh release download --output -` if metadata is stale
        # or forged (cleaning up any partial temp file).
        mockbin = self.root / "dl-mockbin"
        mockbin.mkdir()
        dest = self.root / "dl-dest"
        dest.mkdir()

        # Case 1: release metadata omits `size` -> refused before download.
        (mockbin / "gh").write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "release" ] && [ "$2" = "view" ]; then\n'
            '  echo \'{"assets":[{"name":"corpus-t.tar.zst"}]}\'\n'
            '  exit 0\n'
            'fi\n'
            'echo "should not have invoked download" >&2\n'
            'exit 99\n'
        )
        (mockbin / "gh").chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = f"{mockbin}:{env['PATH']}"
        env["PLXFUZZ_MAX_COMPRESSED_BYTES"] = "2048"
        res1 = subprocess.run(
            [
                "bash",
                "-c",
                f'source "{PACKAGE / "lib/corpus-archive.sh"}"; safe_download_asset tag corpus-t.tar.zst "{dest}"',
            ],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res1.returncode, 1)
        self.assertIn("missing/invalid size metadata", res1.stderr)
        self.assertEqual(list(dest.iterdir()), [])

        # Case 2: metadata lies (says 100 bytes), but download streams 128 KiB ->
        # aborted mid-stream with zero leftover files.
        (mockbin / "gh").write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "release" ] && [ "$2" = "view" ]; then\n'
            '  echo \'{"assets":[{"name":"corpus-t.tar.zst","size":100}]}\'\n'
            '  exit 0\n'
            'fi\n'
            'if [ "$1" = "release" ] && [ "$2" = "download" ]; then\n'
            '  python3 -c "import sys; sys.stdout.buffer.write(b\'X\' * 131072)"\n'
            '  exit 0\n'
            'fi\n'
            'exit 1\n'
        )
        (mockbin / "gh").chmod(0o755)
        res2 = subprocess.run(
            [
                "bash",
                "-c",
                f'source "{PACKAGE / "lib/corpus-archive.sh"}"; safe_download_asset tag corpus-t.tar.zst "{dest}"',
            ],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res2.returncode, 1)
        self.assertIn("aborted streaming download", res2.stderr)
        self.assertEqual(list(dest.iterdir()), [])

    def test_safe_download_asset_only_reports_absence_from_valid_listing(self):
        # A download 404 after a successful listing can be a replacement race.
        # Returning 2 would let sync publish a local-only corpus over the old one.
        gh = self.root / "gh"
        gh.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$2" = "view" ]; then echo "$LISTING"; exit "$VIEW_RC"; fi\n'
            'echo partial\n'
            'echo "HTTP 404: Not Found" >&2\n'
            'exit 1\n'
        )
        gh.chmod(0o755)
        dest = self.root / "dest"
        dest.mkdir()
        for listing, view_rc, expected in [
            ('{"assets":[{"name":"corpus-t.tar.zst","size":100}]}', 0, 1),
            ('{"assets":[{}]}', 0, 1),
            ('{"assets":[]}', 1, 1),
            ('{"assets":[]}', 0, 2),
        ]:
            with self.subTest(listing=listing, view_rc=view_rc):
                result = self.run_lib(
                    f'safe_download_asset tag corpus-t.tar.zst "{dest}"',
                    {
                        "PATH": f"{self.root}:{os.environ['PATH']}",
                        "LISTING": listing,
                        "VIEW_RC": str(view_rc),
                    },
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(list(dest.iterdir()), [])

    def test_sync_pull_skips_contrib_upload_when_canonical_download_errors(self):
        # Regression: safe_download_asset returns 1 on download/size error and
        # 2 only when the asset is confirmed absent. sync_pull must skip the
        # target on rc=1 instead of treating canonical as empty and uploading
        # a full-corpus contrib overwrite.
        src = self.root / "pull-err-src"
        corpus_dir = src / "fuzz/corpus/tls_client_hello"
        corpus_dir.mkdir(parents=True)
        (corpus_dir / "local_seed").write_bytes(b"local-only")

        etc = self.root / "pull-err-etc/plxfuzz"
        etc.mkdir(parents=True)
        owner_out = subprocess.run(
            ["bash", "-c", f'. "{PACKAGE / "lib/shard-table.sh"}"; owner_box tls_client_hello'],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()
        peer_node = "box-b" if owner_out == "box-a" else "box-a"
        (etc / "node-id").write_text(peer_node + "\n")
        (etc / "campaign-tag").write_text("fuzz-corpus-test\n")
        (etc / "repo").write_text("yuzeguitarist/ParallaX\n")

        uploads = self.root / "pull-err-uploads"
        uploads.mkdir()
        mockbin = self.root / "pull-err-mockbin"
        mockbin.mkdir()
        (mockbin / "gh").write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "release" ] && [ "$2" = "view" ]; then\n'
            '  echo \'{"assets":[{"name":"corpus-tls_client_hello.tar.zst","size":999999999999}]}\'\n'
            '  exit 0\n'
            'fi\n'
            'if [ "$1" = "release" ] && [ "$2" = "upload" ]; then\n'
            f'  cp "$4" "{uploads}/$(basename "$4")"\n'
            '  exit 0\n'
            'fi\n'
            'exit 1\n'
        )
        (mockbin / "gh").chmod(0o755)

        sync_src = (
            (PACKAGE / "bin/sync.sh")
            .read_text()
            .replace("ETC=/etc/plxfuzz", f"ETC={etc}")
            .replace("for t in $ALL_TARGETS; do", "for t in tls_client_hello; do")
        )
        sync_copy = self.root / "pull-err-sync.sh"
        sync_copy.write_text(sync_src)
        lib_dir = self.root / "lib"
        lib_dir.mkdir(exist_ok=True)
        shutil.copyfile(PACKAGE / "lib/shard-table.sh", lib_dir / "shard-table.sh")
        shutil.copyfile(PACKAGE / "lib/corpus-archive.sh", lib_dir / "corpus-archive.sh")

        env = os.environ.copy()
        env["PATH"] = f"{mockbin}:{env['PATH']}"
        env["PLXFUZZ_SRC"] = str(src)
        res = subprocess.run(
            ["bash", str(sync_copy)],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(
            list(uploads.iterdir()),
            [],
            "sync_pull must not upload contrib when canonical download returns rc=1",
        )
        self.assertIn("skipping target because canonical download failed", res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
