"""Exercise local deploy helpers without SSH, builds, or a heredoc pipe."""

import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/deploy-vps.sh"
SHELLS = list(dict.fromkeys(str(Path(shell).resolve()) for shell in
                          ("/bin/bash", shutil.which("bash"), "/opt/homebrew/bin/bash",
                           "/usr/local/bin/bash") if shell and Path(shell).is_file()))
# Reviewed deployment artifacts, including the server unit's sandbox settings.
FILE_SHA256 = {
    "server.service": "8b8dc17b026a7d0f4b3290ef51b7f58724df7fd35fa48facf8f59eec0391a139",
    "parca.service": "ef8dbae74b2cd0dfc8488df343d338296f536f2b7f8f6a12df403218b41e1938",
    "polar.env": "55a779eab8b8cc8c1b41578d387fb7bfc76c20c0c899df7fe761a6a8db96c94d",
}
GUIDANCE_SHA256 = {
    "none": "ddf7ffe22238036387dfa3985c27eec1d3596b4050e2c5672522e159a61ef16c",
    "polar-cloud": "a5cd77080d74bcf5a5c5eb742b759a1a94aed25c7587599affcc8a3cff900bf0",
}
VALUES = {
    "REMOTE_BIN": "/usr/local/bin/plx-$literal-quote'-slash\\",
    "REMOTE_CONFIG": "/etc/parallax/config-$literal-quote'-slash\\.toml",
    "POLAR_STORE_ADDRESS": "grpc.example.invalid:443",
    "POLAR_NODE": "node-$literal-quote'-slash\\",
    "PARCA_HTTP_ADDRESS": "127.0.0.1:7071",
    "POLAR_LABELS": "service=parallax;quote=';dollar=$literal;slash=\\",
    "POLAR_PROJECT_ID": "12345678-1234-1234-1234-123456789abc",
    "CLIENT_CFG": "/tmp/client-$literal-quote'-slash\\.toml",
    "SSH_PORT": "2222",
    "SSH_TARGET": "root@example.invalid",
    "REMOTE_SUDO": "sudo",
    "SERVICE_NAME": "parallax-test",
    "DRY_RUN": "0",
    "REUSE_CONFIG": "1",
    "PROFILE_DEPLOY_FAILED": "0",
}


def run_bash(shell, args, *, script=None, env=None):
    # Keep script input out of a second pipe: Darwin can shrink pipe capacity
    # while communicate is feeding input and the child is writing its output.
    with tempfile.TemporaryFile() as script_input:
        if script is not None:
            script_input.write(script)
            script_input.seek(0)
        process = subprocess.Popen([shell, *args], stdin=script_input,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=env, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=5)
            raise
    if process.returncode:
        raise AssertionError(stderr.decode(errors="replace"))
    return stdout


class DeployShellCompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SHELLS:
            raise unittest.SkipTest("Bash is not installed; deployment shell compatibility tests were not run")
        source = SCRIPT.read_text()
        cls.functions = source.split('\nSSH_TARGET=""\n', 1)[0]
        cls.guidance = source.split(
            '\ninstall_remote "$DEPLOY_DIR" "$SERVER_CFG" "$UNIT_FILE"\n', 1)[1]

    def test_complete_file_syntax_and_help_launches(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                run_bash(shell, ["-n", str(SCRIPT)])
                for _ in range(5):
                    output = run_bash(shell, [str(SCRIPT), "--help"])
                    self.assertTrue(output.startswith(b"ParallaX private VPS deployer.\n"))
                    self.assertIn(b"--enable-quic", output)
                    self.assertTrue(output.endswith(b"https://ifconfig.me\n"))

    def test_generated_files_and_guidance_keep_reviewed_bytes(self):
        program = self.functions + '''
usage
interactive_banner
write_unit_file "$OUTPUT_DIR/server.service"
write_parca_agent_unit_file "$OUTPUT_DIR/parca.service"
write_polar_env_file "$OUTPUT_DIR/polar.env"
''' + self.guidance
        for shell in SHELLS:
            for mode in ("none", "polar-cloud"):
                for attempt in range(3):
                    with self.subTest(shell=shell, mode=mode, attempt=attempt):
                        with tempfile.TemporaryDirectory(prefix="parallax-deploy-shell-") as folder:
                            env = {**os.environ, **VALUES, "PROFILE_MODE": mode, "OUTPUT_DIR": folder}
                            output = run_bash(shell, ["-s"], script=program.encode(), env=env)
                            self.assertEqual(hashlib.sha256(output).hexdigest(), GUIDANCE_SHA256[mode])
                            for name, expected in FILE_SHA256.items():
                                self.assertEqual(hashlib.sha256((Path(folder) / name).read_bytes()).hexdigest(),
                                                 expected, name)

    def test_trim_large_input_without_preloading_a_pipe(self):
        expected = "literal-'\"-$-`-\\" * 2000
        program = (self.functions + '\ntrim_space "$TRIM_INPUT"\n').encode()
        for shell in SHELLS:
            with self.subTest(shell=shell):
                env = {**os.environ, "TRIM_INPUT": " \t" + expected + "\r \t"}
                self.assertEqual(run_bash(shell, ["-s"], script=program, env=env), expected.encode())

    def test_listener_ownership_controls_firewall_rules(self):
        program = (self.functions + '''
sudo() { "$@"; }
sleep() { :; }
systemctl() { printf '%s\\n' 42; }
ss() {
  printf 'ss %s\\n' "$*" >> "$TRACE"
  local owner=42
  if [[ "$1" == '-Hlnup' ]]; then owner="$UDP_OWNER"; fi
  printf 'users:(("plx",pid=%s,fd=5))\\n' "$owner"
}
env() {
  [[ "$1" == 'LC_ALL=C' ]] || return 92
  shift
  "$@"
}
ufw() {
  printf 'ufw %s\\n' "$*" >> "$TRACE"
  if [[ "$1" == 'status' ]]; then
    printf 'Status: active\\n'
    return 0
  fi
  [[ "$3" != "$FAIL_PROTOCOL" ]]
}
if configure_remote_listener parallax.service "$LISTENER" "$QUIC" sudo; then
  printf 'success\\n'
else
  printf 'failure\\n'
fi
''').encode()
        for shell in SHELLS:
            for name, listener, destination, family, quic, owner, fail, outcome, protocols in (
                ("IPv6 QUIC", "[::1]:28443", "::1", "inet6", "true", "42", "", b"success", ["tcp", "udp"]),
                ("IPv4-mapped QUIC", "[::ffff:127.0.0.1]:28443", "127.0.0.1", "inet6", "true", "42", "",
                 b"success", ["tcp", "udp"]),
                ("IPv4 TCP", "127.0.0.1:28443", "127.0.0.1", "inet", "false", "42", "", b"success", ["tcp"]),
                ("IPv4 wildcard", "0.0.0.0:28443", "0.0.0.0/0", "inet", "true", "42", "",
                 b"success", ["tcp", "udp"]),
                ("IPv6 wildcard", "[::]:28443", "::/0", "inet6", "true", "42", "",
                 b"success", ["tcp", "udp"]),
                ("unrelated UDP", "127.0.0.1:28443", "127.0.0.1", "inet", "true", "142", "", b"failure", []),
                ("UFW error", "127.0.0.1:28443", "127.0.0.1", "inet", "true", "42", "udp",
                 b"failure", ["tcp", "udp"]),
            ):
                with self.subTest(shell=shell, case=name), tempfile.TemporaryDirectory() as folder:
                    trace = Path(folder) / "trace"
                    env = {**os.environ, "TRACE": str(trace), "LISTENER": listener, "QUIC": quic,
                           "UDP_OWNER": owner, "FAIL_PROTOCOL": fail}
                    output = run_bash(shell, ["-s"], script=program, env=env)
                    self.assertEqual(output.splitlines()[-1], outcome)
                    events = trace.read_text().splitlines()
                    self.assertEqual([line for line in events if line.startswith("ufw allow")],
                                     [f"ufw allow proto {proto} from any to {destination} port 28443 comment ParallaX"
                                      for proto in protocols])
                    if quic == "true" and owner == "42":
                        self.assertEqual(events[:3], [f"ss -Hlntp -f {family} src = {listener}",
                                                      f"ss -Hlnup -f {family} src = {listener}",
                                                      "ufw status"])
                    if name == "unrelated UDP":
                        self.assertTrue(all(line.startswith("ss ") for line in events))

    def test_existing_config_supplies_the_effective_listener(self):
        program = (self.functions + '''
cargo() {
  if [[ "$*" == *'--server-listener'* ]]; then
    [[ "${!#}" == "$CONFIG_DIR/parallax.server.toml" ]] || return 92
    printf '%s\\n' "$LISTENER_INFO"
  fi
}
DRY_RUN=0
REUSE_CONFIG=1
SERVER_LISTEN=0.0.0.0:443
DEST=example.invalid
SERVICE_NAME=parallax
build_host_tools_and_configs "$CONFIG_DIR" "$CONFIG_DIR/parallax.server.toml" "$CONFIG_DIR/parallax.client.toml"
printf '%s %s\\n' "$DEPLOY_LISTENER" "$DEPLOY_QUIC"
''').encode()
        for shell in SHELLS:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                existing = 'replay_cache_path = "/var/lib/parallax/parallax-replay.cache"\n'
                (root / "parallax.server.toml").write_text(existing)
                (root / "parallax.client.toml").touch()
                root.chmod(0o750)
                env = {**os.environ, "CONFIG_DIR": folder, "LISTENER_INFO": "[::1]:28443 true"}
                self.assertEqual(run_bash(shell, ["-s"], script=program, env=env), b"[::1]:28443 true\n")
                self.assertEqual(root.stat().st_mode & 0o777, 0o700)
                self.assertEqual((root / "parallax.server.toml").read_text(), existing)
                env["LISTENER_INFO"] = "[::1]:0 true"
                with self.assertRaisesRegex(AssertionError, "fixed server listen port"):
                    run_bash(shell, ["-s"], script=program, env=env)
                env["LISTENER_INFO"] = "[fe80::1%2]:28443 true"
                with self.assertRaisesRegex(AssertionError, "does not support scoped IPv6 listeners"):
                    run_bash(shell, ["-s"], script=program, env=env)

    def test_selected_cargo_artifact_uses_reported_executable(self):
        program = (self.functions + '''
cargo() { [[ "$*" == *--message-format=json* ]] && printf '%s\\n' "$CARGO_ARTIFACT"; }
docker() { [[ "$*" == *--message-format=json* ]] && printf '%s\\n' "$CARGO_ARTIFACT"; }
ensure_zigbuild_tools() { :; }
ensure_rust_target() { :; }
DRY_RUN=0
CARGO_PROFILE=release
LINUX_TARGET=aarch64-unknown-linux-gnu
DOCKER_IMAGE=rust:1-bookworm
build_linux_binary "$ROOT"
printf '%s\\n' "$LINUX_PLX"
''').encode()
        for shell in SHELLS:
            for mode in ("native", "zigbuild", "docker"):
                with self.subTest(shell=shell, mode=mode), tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    executable = root / "custom target" / "plx"
                    executable.parent.mkdir()
                    executable.touch(mode=0o700)
                    reported = f"/work/{executable.relative_to(root)}" if mode == "docker" else str(executable)
                    artifact = ('{"reason":"compiler-artifact","target":{"name":"plx"},'
                                f'"executable":"{reported}"}}')
                    env = {**os.environ, "ROOT": folder, "BUILD_MODE": mode, "CARGO_ARTIFACT": artifact}
                    output = run_bash(shell, ["-s"], script=program, env=env)
                    self.assertEqual(output.decode().strip(), str(executable))

    def test_new_generations_do_not_replace_prior_configs_or_other_instances(self):
        program = (self.functions + '''
DRY_RUN=0
REUSE_CONFIG=0
instance=$(local_instance_dir)
lock_local_instance "$instance"
select_local_config_generation "$instance"
first=$DEPLOY_DIR
printf first >"$first/parallax.client.toml"
publish_local_config_generation "$instance"
select_local_config_generation "$instance"
second=$DEPLOY_DIR
printf second >"$second/parallax.client.toml"
REUSE_CONFIG=1
select_local_config_generation "$instance"
[[ "$DEPLOY_DIR" == "$first" ]]
publish_local_config_generation "$instance" # preserve the first pointer until success
DEPLOY_DIR=$second
publish_local_config_generation "$instance"
select_local_config_generation "$instance"
[[ "$DEPLOY_DIR" == "$second" && $(cat "$first/parallax.client.toml") == first ]]
SSH_PORT=2223
other_port=$(local_instance_dir)
[[ "$other_port" != "$instance" ]]
SSH_PORT=2222
SERVICE_NAME=other-instance
other_service=$(local_instance_dir)
[[ "$other_service" != "$instance" && "$other_service" != "$other_port" ]]
''').encode()
        for shell in SHELLS:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as folder:
                env = {**os.environ, **VALUES, "ROOT": folder}
                run_bash(shell, ["-s"], script=program, env=env)

    def test_instance_lock_excludes_a_second_deploy_until_failure_exits(self):
        program = (self.functions + '''
instance=$(local_instance_dir)
if (
  lock_local_instance "$instance"
  if (lock_local_instance "$instance") 2>"$ROOT/concurrent.stderr"; then exit 96; fi
  other="$instance-other"
  (lock_local_instance "$other") || exit 95
  exit 97
); then
  exit 94
else
  [[ "$?" == 97 ]]
fi
[[ -f "$instance.lock" && ! -e "$instance/.deploy.lock" ]]
lock_local_instance "$instance"
''').encode()
        for shell in SHELLS:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as folder:
                env = {**os.environ, **VALUES, "ROOT": folder}
                run_bash(shell, ["-s"], script=program, env=env)
                self.assertIn("Check for another deployment", (Path(folder) / "concurrent.stderr").read_text())

    def test_selecting_a_legacy_config_holds_its_directory_lock(self):
        program = (self.functions + '''
SSH_PORT=22
SERVICE_NAME=parallax
instance=$(local_instance_dir)
lock_local_instance "$instance"
select_local_config_generation "$instance"
legacy="$ROOT/target/parallax-deploy/root_example.invalid"
[[ "$DEPLOY_DIR" == "$legacy" ]]
if (lock_local_config_directory "$legacy" 9) 2>"$ROOT/concurrent.stderr"; then exit 96; fi
''').encode()
        for shell in SHELLS:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as folder:
                env = {**os.environ, **VALUES, "ROOT": folder}
                run_bash(shell, ["-s"], script=program, env=env)
                self.assertIn("Check for another deployment", (Path(folder) / "concurrent.stderr").read_text())

    def test_dry_runs_preserve_existing_files_and_report_effective_listener(self):
        for shell in SHELLS:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                scripts = root / "scripts"
                scripts.mkdir()
                deployed = root / "target/parallax-deploy/root_example.invalid"
                deployed.mkdir(parents=True)
                deployed.chmod(0o750)
                filenames = ("parallax.server.toml", "parallax.client.toml", "parallax.service",
                             "parca-agent.service", "polarsignals.env", "polarsignals.token")
                for name in filenames:
                    (deployed / name).write_text(name)
                shutil.copyfile(SCRIPT, scripts / SCRIPT.name)
                (root / "Cargo.toml").touch()
                for command in ("cargo", "ssh", "scp"):
                    executable = root / command
                    executable.write_text("#!/bin/sh\nexit 93\n")
                    executable.chmod(0o755)
                env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}"}
                capture = ["-c", 'exec "$BASH" "$@" 2>&1', "deploy-test"]
                args = [str(scripts / SCRIPT.name), "root@example.invalid", "example.com", "--non-interactive", "--dry-run",
                        "--build-mode", "native", "--server-listen", "127.0.0.1:28443"]
                output = run_bash(shell, [*capture, *args, "--enable-quic"], env=env)
                self.assertIn(b"--server-addr example.invalid:28443", output)
                self.assertIn(b"configure_remote_listener", output)
                preflight = output.index(b"QUIC listener verification requires systemd")
                self.assertLess(output.index(b"trap cleanup_remote_tmp EXIT"), preflight)
                self.assertLess(preflight, output.index(b"refuse_install_path()"))
                self.assertLess(preflight, output.index(b"Configuring VPS socket-buffer maxima"))
                self.assertLess(output.index(b"systemctl restart"), output.index(b"did not bind both TCP and UDP"))
                self.assertIn(b"dry run finished without applying changes", output)
                output = run_bash(shell, [*capture, *args], env=env)
                self.assertNotIn(b"QUIC listener verification requires systemd", output)
                output = run_bash(shell, [*capture, *args, "--reuse-config"], env=env)
                self.assertIn(b"reused listener and firewall rules unresolved", output)
                self.assertNotIn(b"configure_remote_listener", output)
                with self.assertRaisesRegex(AssertionError, "does not support scoped IPv6 listeners"):
                    run_bash(shell, [*args[:-1], "[fe80::1%2]:28443", "--enable-quic"], env=env)
                for name in filenames:
                    self.assertEqual((deployed / name).read_text(), name)
                self.assertEqual(deployed.stat().st_mode & 0o777, 0o750)

    def test_artifacts_replace_old_links_with_private_files(self):
        program = self.functions + '''
write_unit_file "$OUTPUT_DIR/server.service"
write_parca_agent_unit_file "$OUTPUT_DIR/parca.service"
write_polar_env_file "$OUTPUT_DIR/polar.env"
'''
        for shell in SHELLS:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                untouched = root / "unrelated"
                untouched.write_text("unrelated data")
                server, parca, env_file = (root / name for name in FILE_SHA256)
                server.symlink_to(untouched)
                os.link(untouched, parca)
                env_file.symlink_to(root / "missing")
                run_bash(shell, ["-s"], script=program.encode(),
                         env={**os.environ, **VALUES, "OUTPUT_DIR": folder})
                self.assertEqual(untouched.read_text(), "unrelated data")
                self.assertFalse((root / "missing").exists())
                for artifact in (server, parca, env_file):
                    self.assertFalse(artifact.is_symlink())
                    self.assertEqual(artifact.stat().st_nlink, 1)
                    self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
