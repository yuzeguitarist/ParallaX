"""Exercise the generated deploy payload's replay-cache rotation in a sandbox.

Run with: python3 -m unittest discover -s tests -p test_deploy_vps_replay.py
"""

import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/deploy-vps.sh"
CACHE = "var/lib/parallax/replay-parallax.cache"
SUFFIXES = ("", ".0rtt", ".marker")
# Exact payload snapshots include the protected seal staging and cleanup paths.
# All option combinations must retain their reviewed emitted shell content.
PAYLOAD_SHA256 = {
    ("0", "0", "none"): "a19b46cef51956ae9152c96938395862258bf33626b4e70bb121bda63f8c688f",
    ("0", "0", "polar-cloud"): "8951eda4aa8f4f8c2b1cdf6624eeb0947e6d1e77b56b1626a68dbc561db6d262",
    ("0", "1", "none"): "636d30c1393f202f42643e55b7bc6d0d24a121b22283f7d6ca9cd1f380f8610a",
    ("0", "1", "polar-cloud"): "aeb2e545a346e2c703bae6ea2f70a72c918693a2431f9c8deb899810f2311d1e",
    ("1", "0", "none"): "2e5146936e7a7beafd78a57fe04db227f23cf7b86782bd6685d28f522dec7ee6",
    ("1", "0", "polar-cloud"): "0d3b1d528c6a6c5c7cf0c03f191f45d6988edb49893e268fd6d0f44b947bf689",
    ("1", "1", "none"): "a629ae0a5d12e7cc535da2e90604a6c991228869573061a425e125cb064b40bb",
    ("1", "1", "polar-cloud"): "e37cc2108f48d325fa7ad37590a7e9fb36003ba4c82393bfe67a325a6bdfc8e2",
}


def run_bash(script, *, env, check=False):
    # A regular input file avoids a second, tiny Darwin pipe while the child is
    # also writing output; communicate can then enforce the timeout while reading.
    with tempfile.TemporaryFile(mode="w+") as script_input:
        script_input.write(script)
        script_input.seek(0)
        process = subprocess.Popen(["bash", "-s"], stdin=script_input,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, env=env, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=5)
            raise
    result = subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)
    if check:
        result.check_returncode()
    return result


STUB = r'''
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys

root = Path(os.environ["VPS_ROOT"])
command = Path(sys.argv[0]).name
args = sys.argv[1:]
with (root / "commands.jsonl").open("a") as log:
    log.write(json.dumps([command, *args]) + "\n")
if command == "rm":
    for arg in args:
        if arg.startswith("-"):
            continue
        path = Path(arg)
        if not path.is_relative_to(root):
            raise SystemExit("refusing removal outside sandbox: " + arg)
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)
elif command == "systemctl" and args[0] == "stop":
    # Assert the actual files still exist when the old server is being stopped.
    if not os.environ.get("FAIL_RESTART") or (
            '["systemctl", "restart",' not in (root / "commands.jsonl").read_text()):
        for cache in json.loads(os.environ["STOP_CACHES"]):
            assert Path(cache).is_file()
    raise SystemExit(int(os.environ.get("STOP_EXIT", "0")))
elif command == "systemctl" and args[0] == "is-active":
    raise SystemExit(0 if os.environ.get("PREVIOUSLY_ACTIVE") else 3)
elif command == "systemctl" and args[0] == "show":
    print(42 if "MainPID" in args else os.environ.get("LOAD_STATE", "loaded"))
elif command == "systemctl" and args[0] == "restart" and os.environ.get("FAIL_RESTART"):
    raise SystemExit(89)
elif command == "systemctl" and args[0] == "restart" and os.environ.get("SIMULATE_SERVER"):
    service = args[1].removesuffix(".service")
    config = (root / f"etc/parallax/{service}.toml").read_text()
    cache = root / re.search(r'replay_cache_path = "([^"]+)"', config)[1].lstrip("/")
    for suffix in ("", ".0rtt", ".marker"):
        Path(str(cache) + suffix).write_text(f"MAC state for {service}\n")
elif command == "install":
    if "-d" in args:
        Path(args[-1]).mkdir(parents=True, exist_ok=True)
        Path(args[-1]).chmod(int(args[args.index("-m") + 1], 8))
    else:
        shutil.copyfile(args[-2], args[-1])
elif command == "mv":
    source, destination = map(Path, args[-2:])
    assert source.is_relative_to(root) and destination.is_relative_to(root)
    source.replace(destination)
elif command == "cp":
    source, destination = map(Path, args[-2:])
    assert source.is_relative_to(root) and destination.is_relative_to(root)
    if "--remove-destination" in args:
        destination.unlink(missing_ok=True)
    shutil.copy2(source, destination, follow_symlinks=False)
elif command == "id":
    print(os.environ["SERVICE_UID"])
elif command == "stat":
    path = Path(args[-1])
    owner = 0
    mode = 0o755
    if path.is_relative_to(root):
        mode = stat.S_IMODE(path.stat().st_mode)
        if path == root / "var/lib/parallax":
            owner = int(os.environ["STATE_UID"])
        if str(path) == os.environ["UNTRUSTED_PATH"]:
            owner = 1002
    values = {"%u": str(owner), "%g": "27", "%a": format(mode, "o"), "%h": str(path.stat().st_nlink)}
    print(" ".join(values[item] for item in args[1].split()))
elif command == "runuser":
    if args[-1] == "--version":
        assert args[:5] == ["-u", "parallax", "-g", "parallax", "--"]
        assert Path(args[-2]).read_text() == "binary fixture"
        raise SystemExit(126 if os.environ.get("INCOMPATIBLE_BINARY") else 0)
    assert args[:7] == ["-u", "parallax", "-g", "parallax", "--", "test", "-x"]
    raise SystemExit(args[-1] == os.environ["UNTRAVERSABLE_PATH"])
elif command == "ss":
    print('users:(("plx",pid=42,fd=5))')
elif command == "uname":
    print("Darwin")
elif command == "ufw":
    print("Status: inactive")
'''


class DeployReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = SCRIPT.read_text()
        functions, rest = source.split('\nSSH_TARGET=""\n', 1)
        defaults = 'SSH_TARGET=""\n' + rest.split("\nORIGINAL_ARGS=", 1)[0]
        generator = functions + "\n" + defaults + r'''
DRY_RUN=1
ENABLE_BBR="${TEST_ENABLE_BBR:-0}"
SEAL_SECRETS="${TEST_SEAL_SECRETS:-0}"
PROFILE_MODE="${TEST_PROFILE_MODE:-none}"
PARCA_UNIT_FILE=/unused/parca-agent.service
POLAR_ENV_FILE=/unused/polarsignals.env
POLAR_TOKEN_UPLOAD_FILE=/unused/polarsignals.token
PARCA_HTTP_ADDRESS="${TEST_PARCA_HTTP_ADDRESS:-$PARCA_HTTP_ADDRESS}"
REMOTE_SUDO=""
SSH_TARGET=root@sandbox.invalid
SERVICE_NAME="$TEST_SERVICE_NAME"
REMOTE_CONFIG="/etc/parallax/$SERVICE_NAME.toml"
REUSE_CONFIG="$TEST_REUSE_CONFIG"
trap 'rm -rf "$SSH_CONTROL_DIR"' EXIT
run() {
  if [[ "${!#}" == $'set -Eeuo pipefail\n'* ]]; then
    printf 'REMOTE_SCRIPT\n%s\nEND_REMOTE_SCRIPT\n' "${!#}"
    return "${TEST_REMOTE_STATUS:-0}"
  fi
}
DRY_RUN=0
normalize_server_replay_cache_path "$TEST_SERVER_CONFIG"
DRY_RUN=1
install_remote /unused /unused/server.toml /unused/parallax.service
'''
        cls.generator = generator
        cls.payloads = {}
        cls.configs = {}
        cls.original_config = ('[server]\npsk = { sealed = "legacy.secrets.enc#psk" }\n'
                               'replay_cache_path = "/var/lib/parallax/parallax-replay.cache"\n')
        with tempfile.TemporaryDirectory(prefix="parallax-deploy-configs-") as directory:
            config = Path(directory) / "server.toml"
            for service in ("parallax", "edge-b"):
                for reuse in ("0", "1"):
                    config.write_text(cls.original_config)
                    result = run_bash(generator,
                                      env={**os.environ, "TEST_REUSE_CONFIG": reuse,
                                           "TEST_SERVICE_NAME": service,
                                           "TEST_SERVER_CONFIG": str(config)}, check=True)
                    cls.payloads[service, reuse] = result.stdout.split("REMOTE_SCRIPT\n", 1)[1].split(
                        "\nEND_REMOTE_SCRIPT", 1)[0]
                    cls.configs[service, reuse] = config.read_text()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="parallax-deploy-replay-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        for directory in ("etc", "etc/systemd", "etc/systemd/system", "run", "var", "var/lib", "var/lib/parallax"):
            (self.root / directory).mkdir(mode=0o755)
        stub = self.root / "stub"
        stub.write_text(f"#!{sys.executable}\n{STUB}")
        stub.chmod(0o755)
        commands = self.root / "commands"
        commands.mkdir()
        for command in ("systemctl", "rm", "id", "uname", "ufw", "install", "chown", "stat", "runuser", "mv", "ss", "cp"):
            (commands / command).symlink_to(stub)
        self.related = [CACHE + suffix for suffix in SUFFIXES]
        self.unrelated = ["var/lib/parallax/host.key", "var/lib/parallax/other.cache",
                          "var/lib/parallax/parallax-replay.cache.other"]
        self.unrelated += ["var/lib/parallax/other.cache" + s for s in SUFFIXES[1:]]
        self.legacy = ["var/lib/parallax/parallax-replay.cache" + s for s in SUFFIXES]
        self.second = ["var/lib/parallax/replay-edge-b.cache" + s for s in SUFFIXES]
        self.unrelated += self.legacy
        for relative in self.related + self.unrelated + self.second:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("old state\n")

    def run_payload(self, reuse="0", stop_exit="0", load_state="loaded", systemctl=True,
                    service="parallax", simulate_server=False, state_uid="1001",
                    service_uid="1001", untrusted_path="", untraversable_path="",
                    incompatible_binary=False, fail_restart=False, vps_busy=False, runuser=True):
        upload = self.root / "tmp/parallax-deploy.XXXXXX"
        upload.mkdir(parents=True, exist_ok=True)
        if vps_busy:
            (self.root / "run/parallax-deploy-lock").mkdir(mode=0o700)
        for name, content in (("plx", "binary fixture"), ("parallax.service", "unit fixture"),
                              ("parallax.server.toml", self.configs[service, reuse])):
            (upload / name).write_text(content)
        payload = re.sub(r"/(?:etc/|run/|var/lib/|usr/local/|tmp/parallax-deploy\.)",
                         lambda match: f"{self.root}{match[0]}", self.payloads[service, reuse])
        unavailable = [command for command, present in [("systemctl", systemctl), ("runuser", runuser)]
                       if not present]
        if unavailable:
            checks = "".join(f'  if [[ "$*" == "-v {command}" ]]; then return 1; fi\n'
                             for command in unavailable)
            payload = f'command() {{\n{checks}  builtin command "$@"\n}}\n' + payload
        result = run_bash(payload, env={**os.environ,
                                "PATH": f"{self.root}/commands:{os.environ['PATH']}",
                                "VPS_ROOT": str(self.root), "STOP_EXIT": stop_exit,
                                "LOAD_STATE": load_state,
                                "STATE_UID": state_uid, "SERVICE_UID": service_uid,
                                "UNTRUSTED_PATH": untrusted_path,
                                "UNTRAVERSABLE_PATH": untraversable_path,
                                "INCOMPATIBLE_BINARY": "1" if incompatible_binary else "",
                                "PREVIOUSLY_ACTIVE": "1" if fail_restart else "",
                                "FAIL_RESTART": "1" if fail_restart else "",
                                "STOP_CACHES": json.dumps([str(p) for s in SUFFIXES
                                    if (p := self.root / f"var/lib/parallax/replay-{service}.cache{s}").exists()]),
                                "SIMULATE_SERVER": "1" if simulate_server else ""})
        self.commands = [json.loads(line) for line in
                         (self.root / "commands.jsonl").read_text().splitlines()]
        for relative in self.unrelated:
            self.assertEqual((self.root / relative).read_text(), "old state\n", relative)
        return result

    def assert_preflight_failure(self, result, detail):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(detail, result.stderr)
        self.assertFalse(any(command[0] in ("install", "chown", "systemctl")
                             for command in self.commands), self.commands)

    def test_refuses_symlinked_config_parent_before_install(self):
        config_dir = self.root / "etc/parallax"
        target = self.root / "unrelated"
        target.mkdir()
        config_dir.symlink_to(target, target_is_directory=True)
        self.assert_preflight_failure(self.run_payload(), "parent directory must not be a symlink")
        self.assertFalse(list(target.iterdir()))

    def test_refuses_writable_or_nonroot_config_parent(self):
        config_dir = self.root / "etc/parallax"
        config_dir.mkdir(mode=0o770)
        config_dir.chmod(0o770)
        self.assert_preflight_failure(self.run_payload(), "parent must be root-owned and not writable")
        config_dir.chmod(0o750)
        result = self.run_payload(untrusted_path=str(config_dir))
        self.assert_preflight_failure(result, "parent must be root-owned and not writable")

    def test_refuses_destination_directory_and_dangling_symlink(self):
        config = self.root / "etc/parallax/parallax.toml"
        config.parent.mkdir(mode=0o755)
        config.mkdir()
        self.assert_preflight_failure(self.run_payload(), "destination must be a regular file or absent")
        config.rmdir()
        config.symlink_to(self.root / "missing")
        self.assert_preflight_failure(self.run_payload(), "destination must be a regular file or absent")
        self.assertTrue(config.is_symlink())

    def test_current_install_preserves_config_directory_mode_and_state_entries(self):
        config_dir = self.root / "etc/parallax"
        config_dir.mkdir(mode=0o750)
        config_dir.chmod(0o750)
        result = self.run_payload(reuse="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(config_dir.stat().st_mode & 0o777, 0o750)
        self.assertFalse(any(command[0] == "chown" for command in self.commands))
        self.assertIn(["install", "-T", "-m", "0600", "-o", "parallax", "-g", "parallax",
                       str(self.root / "tmp/parallax-deploy.XXXXXX/parallax.server.toml"),
                       str(config_dir / "parallax.toml")], self.commands)

    def test_adopts_known_legacy_state_files_only(self):
        result = self.run_payload(reuse="1", state_uid="0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        adopted = [command[-1] for command in self.commands if command[0] == "chown"]
        self.assertCountEqual(adopted, [str(self.root / path) for path in
                                       ["var/lib/parallax/host.key", *self.legacy, *self.related]])

    def test_refuses_foreign_owned_legacy_state_file_before_install(self):
        state_file = self.root / "var/lib/parallax/host.key"
        result = self.run_payload(reuse="1", state_uid="0", untrusted_path=str(state_file))
        self.assert_preflight_failure(
            result, "legacy state file must be owned by root or the parallax service account")
        self.assertIn(str(state_file), result.stderr)

    def test_refuses_protected_directory_without_service_traversal(self):
        config_dir = self.root / "etc/parallax"
        config_dir.mkdir(mode=0o750)
        self.assert_preflight_failure(self.run_payload(untraversable_path=str(config_dir)),
                                      "parallax service account requires search (execute) permission")

    def test_rejects_root_service_uid(self):
        self.assert_preflight_failure(self.run_payload(service_uid="0"), "must be unprivileged")

    def test_fresh_config_rotates_all_three_after_service_stop(self):
        result = self.run_payload()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for relative in self.related:
            self.assertFalse((self.root / relative).exists(), relative)
        removal = ["rm", "-f", *[str(self.root / p) for p in self.related]]
        stop = self.commands.index(["systemctl", "stop", "parallax.service"])
        remove = self.commands.index(removal)
        for path in ("usr/local/bin/plx", "etc/parallax/parallax.toml"):
            live = str(self.root / path)
            install = next(i for i, argv in enumerate(self.commands)
                           if argv[0] in ("install", "mv") and argv[-1] == live)
            self.assertLess(stop, install)
            self.assertLess(install, remove)
        for relative in self.second:
            self.assertEqual((self.root / relative).read_text(), "old state\n", relative)
        self.assertIn('replay_cache_path = "/' + CACHE + '"', self.configs["parallax", "0"])

    def test_reused_config_preserves_all_three(self):
        result = self.run_payload(reuse="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for relative in self.related:
            self.assertEqual((self.root / relative).read_text(), "old state\n", relative)
        self.assertNotIn(["systemctl", "stop", "parallax.service"], self.commands)
        self.assertEqual(self.configs["parallax", "1"], self.original_config)
        self.assertEqual((self.root / "etc/parallax/parallax.toml").read_text(), self.original_config)

    def test_two_units_use_separate_generated_cache_paths(self):
        # Start B with the actual generated payload/config, then rotate A while B
        # remains running. The restart stub writes each configured cache's state.
        result = self.run_payload(service="edge-b", simulate_server=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        before = {p: (self.root / p).read_bytes() for p in self.second}
        command_count = len(self.commands)
        result = self.run_payload(simulate_server=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(["systemctl", "stop", "edge-b.service"], self.commands[command_count:])
        for relative, contents in before.items():
            self.assertEqual((self.root / relative).read_bytes(), contents, relative)
        for relative in self.related:
            self.assertEqual((self.root / relative).read_text(), "MAC state for parallax\n")
        self.assertIn('replay_cache_path = "/var/lib/parallax/replay-edge-b.cache"',
                      (self.root / "etc/parallax/edge-b.toml").read_text())

    def test_fresh_migration_preserves_other_legacy_reused_instance(self):
        result = self.run_payload(service="edge-b", reuse="1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for relative in self.related:
            (self.root / relative).unlink()
        before = {p: (self.root / p).read_bytes() for p in self.legacy}
        command_count = len(self.commands)
        result = self.run_payload(simulate_server=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn(["systemctl", "stop", "edge-b.service"], self.commands[command_count:])
        self.assertEqual((self.root / "etc/parallax/edge-b.toml").read_text(), self.original_config)
        for relative, contents in before.items():
            self.assertEqual((self.root / relative).read_bytes(), contents, relative)

    def test_reusing_current_instance_config_does_not_rewrite_sealed_secrets(self):
        config = self.root / "reused.toml"
        original = self.configs["parallax", "0"]
        config.write_text(original)
        result = run_bash(self.generator,
                          env={**os.environ, "TEST_REUSE_CONFIG": "1",
                               "TEST_SERVICE_NAME": "parallax",
                               "TEST_SERVER_CONFIG": str(config)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(config.read_text(), original)

    def test_all_optional_payloads_start_within_timeout(self):
        config = self.root / "startup.toml"
        # Repeated startup catches the intermittent pipe-capacity failure. Every
        # option combination also exercises the large expanded final payload.
        for repeat, bbr, seal, profile in itertools.product(range(5), ("0", "1"),
                                                          ("0", "1"), ("none", "polar-cloud")):
            with self.subTest(repeat=repeat, bbr=bbr, seal=seal, profile=profile):
                config.write_text(self.original_config)
                result = run_bash(self.generator, env={**os.environ,
                    "TEST_REUSE_CONFIG": "0", "TEST_SERVICE_NAME": "parallax",
                    "TEST_SERVER_CONFIG": str(config), "TEST_ENABLE_BBR": bbr,
                    "TEST_SEAL_SECRETS": seal, "TEST_PROFILE_MODE": profile})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                payload = result.stdout.split("REMOTE_SCRIPT\n", 1)[1].split(
                    "\nEND_REMOTE_SCRIPT", 1)[0]
                self.assertEqual("Checking VPS TCP BBR/fq tuning..." in payload, bbr == "1")
                self.assertEqual("Sealing server secrets at rest" in payload, seal == "1")
                self.assertEqual("systemctl restart parca-agent.service" in payload,
                                 profile == "polar-cloud")
                self.assertEqual(hashlib.sha256(payload.encode()).hexdigest(),
                                 PAYLOAD_SHA256[bbr, seal, profile])

    def test_failed_stop_preserves_live_files_and_all_three_caches(self):
        live_files = {
            "usr/local/bin/plx": b"old binary\x00",
            "etc/parallax/parallax.toml": b"# old config\n",
            "etc/systemd/system/parallax.service": b"# old service\n",
        }
        for relative, content in live_files.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        result = self.run_payload(stop_exit="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed to stop parallax.service", result.stderr)
        for relative, content in live_files.items():
            self.assertEqual((self.root / relative).read_bytes(), content, relative)
        for relative in self.related:
            self.assertEqual((self.root / relative).read_text(), "old state\n", relative)
        self.assertNotIn(["systemctl", "restart", "parallax.service"], self.commands)

    def test_incompatible_binary_preserves_live_service(self):
        self.assert_existing_generation_survives(incompatible_binary=True)
        self.assertFalse(any(argv[0] == "systemctl" for argv in self.commands))

    def test_missing_runuser_aborts_before_staging_unsealed_binary(self):
        self.assert_preflight_failure(self.run_payload(runuser=False), "requires runuser")
        self.assertFalse((self.root / "usr/local/bin").exists())

    def test_ssh_failure_reports_unknown_state_and_retained_candidate_path(self):
        config = self.root / "server.toml"
        config.write_text(self.original_config)
        result = run_bash(self.generator, env={**os.environ, "TEST_REUSE_CONFIG": "0",
            "TEST_SERVICE_NAME": "parallax", "TEST_SERVER_CONFIG": str(config),
            "TEST_REMOTE_STATUS": "255"})
        self.assertEqual(result.returncode, 255)
        self.assertIn("The active VPS configuration could not be confirmed", result.stderr)
        self.assertIn("Candidate client config retained at /unused/parallax.client.toml", result.stderr)

    def test_locked_vps_preserves_live_service(self):
        self.assert_existing_generation_survives(vps_busy=True)
        self.assertTrue((self.root / "run/parallax-deploy-lock").is_dir())
        self.assertFalse(any(argv[0] == "systemctl" for argv in self.commands))

    def test_parca_probe_uses_configured_listener(self):
        config = self.root / "profile.toml"
        config.write_text(self.original_config)
        result = run_bash(self.generator, env={**os.environ,
            "TEST_REUSE_CONFIG": "0", "TEST_SERVICE_NAME": "parallax",
            "TEST_SERVER_CONFIG": str(config), "TEST_PROFILE_MODE": "polar-cloud",
            "TEST_PARCA_HTTP_ADDRESS": "[::]:7199"}, check=True)
        self.assertEqual(result.stdout.count("'http://[::1]:7199/metrics'"), 2)
        self.assertNotIn("http://127.0.0.1:7071/metrics", result.stdout)

    def test_failed_restart_restores_live_files_and_restarts_previous_service(self):
        self.assert_existing_generation_survives(fail_restart=True)
        self.assertIn(["systemctl", "start", "parallax.service"], self.commands)

    def test_failed_restart_restores_legacy_key_owner_before_restart(self):
        key = self.root / "var/lib/parallax/host.key"
        self.assert_existing_generation_survives(fail_restart=True, state_uid="0")
        adopt = ["chown", "-h", "parallax:parallax", "--", str(key)]
        restore = ["chown", "-h", "0:27", "--", str(key)]
        start = ["systemctl", "start", "parallax.service"]
        self.assertLess(self.commands.index(adopt), self.commands.index(restore))
        self.assertLess(self.commands.index(restore), self.commands.index(start))

    def assert_existing_generation_survives(self, **options):
        previous = {
            "usr/local/bin/plx": b"prior binary",
            "etc/parallax/parallax.toml": b"prior config",
            "etc/systemd/system/parallax.service": b"prior unit",
            **{path: b"old state\n" for path in self.related},
        }
        for name, contents in previous.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(contents)
        result = self.run_payload(**options)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        for name, contents in previous.items():
            self.assertEqual((self.root / name).read_bytes(), contents, name)

    def test_first_install_allows_missing_unit_and_cache(self):
        for relative in self.related:
            (self.root / relative).unlink()
        result = self.run_payload(stop_exit="5", load_state="not-found")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(["systemctl", "restart", "parallax.service"], self.commands)

    def test_no_systemctl_refuses_to_remove_existing_caches(self):
        result = self.run_payload(systemctl=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("without systemctl to stop the old service", result.stderr)
        for relative in self.related:
            self.assertEqual((self.root / relative).read_text(), "old state\n", relative)

    def test_no_systemctl_refuses_existing_unit_even_without_caches(self):
        for relative in self.related:
            (self.root / relative).unlink()
        unit = self.root / "etc/systemd/system/parallax.service"
        unit.write_bytes(b"# old service\n")
        result = self.run_payload(systemctl=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("without systemctl to stop the old service", result.stderr)
        self.assertEqual(unit.read_bytes(), b"# old service\n")

    def test_first_install_without_systemctl_has_no_cache_to_rotate(self):
        for relative in self.related:
            (self.root / relative).unlink()
        result = self.run_payload(systemctl=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
