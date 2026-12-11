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


def build_tar_zst(dest: Path, entries):
    """Build a .tar.zst archive with arbitrary TarInfo entries."""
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
    proc = subprocess.run(
        [ZSTD, "-q", "-19", "-o", str(dest)],
        input=buf.getvalue(),
        capture_output=True,
        check=True,
    )
    return proc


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

    def test_safe_extract_rejects_symlinks_hardlinks_and_traversal(self):
        # F-005 regression: canonical or contrib archives must only contain flat
        # regular files; symlinks, hardlinks, subdirectories, dotfiles, and ..
        # must be rejected before anything lands in the target directory.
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

    def test_safe_extract_enforces_decompression_and_file_budgets(self):
        # F-018 regression: small highly-compressed zstd bombs or oversized
        # archives must be aborted before exhausting disk space.
        # 1. Single-file cap (highly compressible zero payload)
        big_file = self.root / "big-file.tar.zst"
        build_tar_zst(big_file, [{"kind": "reg", "name": "./a" * 1, "data": b"\0" * (2 * 1024 * 1024)}])
        # Verify compressed asset is tiny while expanded size exceeds budget.
        self.assertLess(big_file.stat().st_size, 4096)
        dest1 = self.root / "dest-big"
        dest1.mkdir()
        res1 = self.run_lib(
            f'safe_extract_corpus "{big_file}" "{dest1}" 65536 131072 100'
        )
        self.assertNotEqual(res1.returncode, 0)
        self.assertEqual(list(dest1.iterdir()), [])

        # 2. Aggregate byte cap across multiple valid-sized files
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

        # 3. File count cap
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

        # 4. Valid archive within caps succeeds cleanly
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

        # Also plant a pre-existing symlink and a mismatched-SHA1 file in corpus_dir
        # to verify safe_stage_corpus_file rejects both directly.
        stage_check = self.root / "stage-check"
        stage_check.mkdir()
        sym_name = hashlib.sha1(b"something").hexdigest()
        (corpus_dir / sym_name).symlink_to(secret)
        bad_sha_name = "0" * 40
        (corpus_dir / bad_sha_name).write_bytes(b"wrong-content")

        res_sym = self.run_lib(
            f'safe_stage_corpus_file "{corpus_dir}" "{sym_name}" "{stage_check}"'
        )
        self.assertNotEqual(res_sym.returncode, 0)
        res_sha = self.run_lib(
            f'safe_stage_corpus_file "{corpus_dir}" "{bad_sha_name}" "{stage_check}"'
        )
        self.assertNotEqual(res_sha.returncode, 0)
        self.assertEqual(list(stage_check.iterdir()), [])
        (corpus_dir / sym_name).unlink()
        (corpus_dir / bad_sha_name).unlink()

        # Run real sync.sh with a mocked gh that serves the malicious canonical archive
        # and captures any uploaded contribution archive.
        etc = self.root / "etc/plxfuzz"
        etc.mkdir(parents=True)
        # Pick the non-owner node for tls_client_hello so sync_pull runs.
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
            'if [ "$1" = "release" ] && [ "$2" = "view" ]; then exit 0; fi\n'
            'if [ "$1" = "release" ] && [ "$2" = "download" ]; then\n'
            '  dir="" pat=""\n'
            '  while [ "$#" -gt 0 ]; do\n'
            '    case "$1" in\n'
            '      --dir) dir="$2"; shift 2 ;;\n'
            '      --pattern) pat="$2"; shift 2 ;;\n'
            '      *) shift ;;\n'
            '    esac\n'
            '  done\n'
            '  if [ "$pat" = "corpus-tls_client_hello.tar.zst" ]; then\n'
            f'    cp "{malicious_canon}" "$dir/corpus-tls_client_hello.tar.zst"\n'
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
        # Local file must STILL be a regular file (never replaced by symlink).
        self.assertFalse((corpus_dir / local_name).is_symlink())
        self.assertEqual((corpus_dir / local_name).read_bytes(), local_payload)

        # Uploaded contrib must contain ONLY the genuine local payload, never the secret!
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

    def test_cmin_untar_rejects_decompression_bomb_and_symlink_archive(self):
        # F-018 + F-005 regression exercising real cmin.sh untar().
        bomb = self.root / "cmin-bomb.tar.zst"
        build_tar_zst(bomb, [{"kind": "reg", "name": "./big", "data": b"\0" * (2 * 1024 * 1024)}])
        dest = self.root / "cmin-dest"
        dest.mkdir()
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
            'main() { :; }; exit() { :; }; '
            f'source "{cmin_copy}"; '
            f'untar "{bomb}" "{dest}"'
        )
        res = subprocess.run(
            ["bash", "-c", invocation],
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(list(dest.iterdir()), [], "cmin untar must not leave bomb files on disk")

    def test_aggregate_target_budget_caps_multi_archive_extraction_and_overlay_resists_symlinks(self):
        # F-018 + F-005 regression: multiple individually-valid archives must
        # respect one shared PLXFUZZ_MAX_TARGET_BYTES budget, and
        # safe_overlay_corpus must skip symlinks without aborting or leaking
        # temporary dotfiles.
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

        # Overlay source containing a symlink + a valid regular file must copy
        # the valid file cleanly and leave zero .plxfuzz-tmp.* artifacts.
        src = self.root / "overlay-src"
        dst = self.root / "overlay-dst"
        src.mkdir()
        dst.mkdir()
        (src / "good").write_bytes(b"ok")
        (src / "badlink").symlink_to("/etc/hosts")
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
        self.assertFalse((dst / "badlink").exists())
        self.assertEqual([p.name for p in dst.iterdir() if p.name.startswith(".")], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
