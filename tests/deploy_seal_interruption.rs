//! Execute the emitted deployment payload with real sealing and injected failure.

#![cfg(unix)]

use std::{
    fs,
    io::{Seek, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        process::CommandExt,
    },
    path::Path,
    process::Command,
};

use parallax::config::Config;

const STUB: &str = r#"
import json, os, pathlib, shutil, stat, subprocess, sys
root = pathlib.Path(os.environ['VPS_ROOT'])
command = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
with (root / 'commands.jsonl').open('a') as log:
    log.write(json.dumps([command, *args]) + '\n')
def checked(value):
    path = pathlib.Path(value)
    assert path == root or root in path.parents, 'mutation outside sandbox: ' + value
    return path
if command == 'install':
    paths, mode, directory = [], 0o755, False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ('-m', '-o', '-g'):
            if arg == '-m': mode = int(args[i + 1], 8)
            i += 2
        elif arg == '-d':
            directory = True
            i += 1
        elif arg == '-T':
            i += 1
        else:
            paths.append(pathlib.Path(arg) if arg == '/dev/stdin' else checked(arg))
            i += 1
    if directory:
        for path in paths:
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(mode)
    else:
        source, destination = paths
        if str(source) == '/dev/stdin': destination.write_bytes(sys.stdin.buffer.read())
        else: shutil.copyfile(source, destination)
        destination.chmod(mode)
        if (os.environ.get('FAIL_AFTER_BUNDLE') == '1'
                and destination == root / 'etc/parallax/parallax.toml.secrets.enc'):
            raise SystemExit(97)
elif command == 'rm':
    for arg in args:
        if arg.startswith('-'): continue
        path = checked(arg)
        if path.is_dir(): shutil.rmtree(path)
        else: path.unlink(missing_ok=True)
elif command == 'cp':
    source, destination = map(checked, args[-2:])
    if '--remove-destination' in args:
        destination.unlink(missing_ok=True)
    shutil.copy2(source, destination, follow_symlinks=False)
elif command == 'runuser':
    child = args[args.index('--') + 1:]
    if child[0] == 'cat' and os.environ.get('SWAP_SEAL_OUTPUT') == '1':
        victim = root / 'root-only'
        if pathlib.Path(child[1]).resolve() == victim.resolve():
            raise SystemExit(13)  # model the service UID's permission boundary
    result = subprocess.run(child)
    if (result.returncode == 0 and 'seal' in child
            and os.environ.get('SWAP_SEAL_OUTPUT') == '1'):
        config = pathlib.Path(child[child.index('-c') + 1])
        bundle = pathlib.Path(str(config) + '.secrets.enc')
        bundle.unlink()
        bundle.symlink_to(root / 'root-only')
    raise SystemExit(result.returncode)
elif command == 'id':
    print(1001)
elif command == 'stat':
    path = pathlib.Path(args[-1])
    metadata = path.stat()
    # Model ownership in the guest independently from the local test runner.
    owner = 1001 if path == root / 'var/lib/parallax' else 0
    mode = stat.S_IMODE(metadata.st_mode) if root in path.parents else 0o755
    fields = {'%u': str(owner), '%g': '27', '%a': format(mode, 'o'), '%h': str(metadata.st_nlink)}
    print(' '.join(fields[item] for item in args[1].split()))
elif command == 'uname':
    print('Darwin')
elif command == 'ufw':
    print('Status: inactive')
elif command == 'systemctl' and 'MainPID' in args:
    print(42)
elif command == 'ss':
    print('users:(("plx",pid=42,fd=5))')
"#;

fn bash(script: &str, root: &Path, fail_after_bundle: bool) -> std::process::Output {
    // Feed the script through a private regular file: writing piped stdin before
    // reading output can deadlock against a child blocked on its stdout pipe.
    let mut input = tempfile::tempfile_in(root).unwrap();
    input.write_all(script.as_bytes()).unwrap();
    input.rewind().unwrap();
    let child = Command::new("bash")
        .arg("-s")
        .process_group(0)
        .env("VPS_ROOT", root)
        .env("TMPDIR", root)
        .env(
            "FAIL_AFTER_BUNDLE",
            if fail_after_bundle { "1" } else { "0" },
        )
        .env(
            "PATH",
            format!(
                "{}:{}",
                root.join("commands").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .stdin(input)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let group = rustix::process::Pid::from_child(&child);
    let (done, finished) = std::sync::mpsc::channel();
    let watchdog = std::thread::spawn(move || {
        if finished.recv_timeout(std::time::Duration::from_secs(20))
            == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        {
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            return true;
        }
        false
    });
    let output = child.wait_with_output();
    let _ = done.send(());
    assert!(
        !watchdog.join().unwrap(),
        "sandbox bash exceeded 20 seconds"
    );
    output.unwrap()
}

fn fixture(root: &Path, domain: &str) -> std::path::PathBuf {
    let output = root.join(domain);
    fs::create_dir(&output).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_plx"))
        .args(["init", domain, "--inline-secrets", "--output"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    output.join("parallax.server.toml")
}

fn assert_same_config(actual: &Config, expected: &Config) {
    assert!(
        actual.crypto.psk.as_b64() == expected.crypto.psk.as_b64(),
        "the restored PSK differs"
    );
    let actual = actual.server.as_ref().unwrap();
    let expected = expected.server.as_ref().unwrap();
    assert!(
        actual.private_key.as_b64() == expected.private_key.as_b64(),
        "the restored private key differs"
    );
    assert!(
        actual.identity_secret_key.as_b64() == expected.identity_secret_key.as_b64(),
        "the restored identity key differs"
    );
    assert_eq!(actual.authorized_sni, expected.authorized_sni);
    assert_eq!(actual.fallback_addr, expected.fallback_addr);
}

#[test]
fn server_listener_check_keeps_tracing_off_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let config = fixture(dir.path(), "127.0.0.1:9443");
    let result = Command::new(env!("CARGO_BIN_EXE_plx"))
        .args(["check", "--server-listener", "-c"])
        .arg(config)
        .env("RUST_LOG", "warn")
        .env_remove("NO_COLOR")
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(result.stdout, b"0.0.0.0:443 false\n");
    assert!(String::from_utf8_lossy(&result.stderr).contains("configured outbound target"));
    assert!(
        !result.stderr.contains(&0x1b),
        "a log that no terminal shows must stay plain text"
    );
}

#[test]
fn failed_activation_preserves_previous_sealed_config() {
    let dir = tempfile::tempdir().unwrap();
    // macOS places tempfiles below /var, which is a host symlink. The payload
    // sees the canonical sandbox path, as it would on the simulated VPS.
    let sandbox_root = dir.path().canonicalize().unwrap();
    let root = sandbox_root.as_path();
    let host_key = root.join("host.key");
    std::env::set_var(parallax::secret_store::HOST_KEY_ENV, &host_key);
    let python = Command::new("python3")
        .args(["-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    assert!(python.status.success());
    let stub = root.join("stub");
    fs::write(
        &stub,
        format!(
            "#!{}\n{STUB}",
            String::from_utf8(python.stdout).unwrap().trim()
        ),
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir(root.join("commands")).unwrap();
    let mut system_dirs = fs::DirBuilder::new();
    system_dirs.recursive(true).mode(0o755);
    system_dirs.create(root.join("etc/systemd/system")).unwrap();
    system_dirs.create(root.join("run")).unwrap();
    for command in [
        "install",
        "rm",
        "runuser",
        "id",
        "uname",
        "ufw",
        "chown",
        "cp",
        "stat",
        "systemctl",
        "ss",
    ] {
        std::os::unix::fs::symlink(&stub, root.join("commands").join(command)).unwrap();
    }

    // Generate the actual payload through install_remote; suppress transport only.
    let source = include_str!("../scripts/deploy-vps.sh");
    let generator = format!(
        "{}\nDRY_RUN=1\nENABLE_BBR=0\nSEAL_SECRETS=1\nREMOTE_SUDO=''\nSSH_TARGET=root@sandbox.invalid\nREUSE_CONFIG=0\n\
         trap cleanup_on_exit EXIT\n\
         run() {{ if [[ \"${{!#}}\" == $'set -Eeuo pipefail\\n'* ]]; then printf 'REMOTE_SCRIPT\\n%s\\nEND_REMOTE_SCRIPT\\n' \"${{!#}}\"; fi; }}\n\
         install_remote /unused /unused/server.toml /unused/parallax.service\n",
        source.split("\nORIGINAL_ARGS=").next().unwrap()
    );
    let generated = bash(&generator, root, false);
    assert!(generated.status.success(), "{:?}", generated);
    let generated = String::from_utf8(generated.stdout).unwrap();
    let payload = generated
        .split_once("REMOTE_SCRIPT\n")
        .unwrap()
        .1
        .split_once("\nEND_REMOTE_SCRIPT")
        .unwrap()
        .0;
    let mut payload = payload.to_owned();
    for prefix in [
        "/etc/",
        "/var/lib/",
        "/usr/local/bin",
        "/run/",
        "/tmp/parallax-deploy.",
    ] {
        payload = payload.replace(prefix, &format!("{}{prefix}", root.display()));
    }
    let upload = root.join("tmp/parallax-deploy.XXXXXX");
    let stage_upload = |config: &Path| {
        fs::create_dir_all(&upload).unwrap();
        fs::copy(env!("CARGO_BIN_EXE_plx"), upload.join("plx")).unwrap();
        fs::copy(config, upload.join("parallax.server.toml")).unwrap();
        fs::write(upload.join("parallax.service"), "[Service]\n").unwrap();
    };
    let old_path = fixture(root, "old.example");
    let new_path = fixture(root, "new.example");
    let old = Config::load(&old_path).unwrap();
    let expected = Config::load(&new_path).unwrap();
    assert!(
        old.crypto.psk.as_b64() != expected.crypto.psk.as_b64(),
        "the test configurations must have distinct PSKs"
    );
    assert_ne!(
        old.server.as_ref().unwrap().authorized_sni,
        expected.server.as_ref().unwrap().authorized_sni
    );
    let active = root.join("etc/parallax/parallax.toml");
    stage_upload(&old_path);
    let initial = bash(&payload, root, false);
    assert!(initial.status.success(), "{:?}", initial);
    let old_sealed_text = fs::read_to_string(&active).unwrap();
    assert!(old_sealed_text.contains("sealed ="));
    assert_same_config(&Config::load(&active).unwrap(), &old);

    stage_upload(&new_path);
    fs::write(
        upload.join("plx"),
        "#!/bin/sh\nprintf '%s\\n' candidate-was-executed\n",
    )
    .unwrap();
    let before = fs::read_to_string(root.join("commands.jsonl"))
        .unwrap()
        .len();
    let no_runuser_payload = format!(
        "command() {{ if [[ \"$*\" == '-v runuser' ]]; then return 1; fi; builtin command \"$@\"; }}\n{payload}"
    );
    let missing_runuser = bash(&no_runuser_payload, root, false);
    assert!(!missing_runuser.status.success(), "{missing_runuser:?}");
    assert!(String::from_utf8_lossy(&missing_runuser.stderr).contains("requires runuser"));
    assert!(!String::from_utf8_lossy(&missing_runuser.stdout).contains("candidate-was-executed"));
    let commands = fs::read_to_string(root.join("commands.jsonl")).unwrap();
    assert!(!commands[before..].contains(r#"["systemctl""#));
    assert!(
        fs::read_to_string(&active).unwrap() == old_sealed_text,
        "a staging failure must preserve the live config"
    );
    assert_same_config(&Config::load(&active).unwrap(), &old);

    stage_upload(&new_path);
    let interrupted = bash(&payload, root, true);
    assert_eq!(interrupted.status.code(), Some(97), "{:?}", interrupted);
    // Failure after the bundle install restores the previous sealed pair.
    assert!(
        fs::read_to_string(&active).unwrap() == old_sealed_text,
        "a failed activation must restore the live config"
    );
    let current = Config::load(&active).unwrap();
    assert!(current.inline_secret_fields().is_empty());
    assert_same_config(&current, &old);

    stage_upload(&new_path);
    let completed = bash(&payload, root, false);
    assert!(completed.status.success(), "{:?}", completed);
    let current = Config::load(&active).unwrap();
    assert!(current.inline_secret_fields().is_empty());
    assert_same_config(&current, &expected);
    let bundle: toml::Value =
        fs::read_to_string(active.with_file_name("parallax.toml.secrets.enc"))
            .unwrap()
            .parse()
            .unwrap();
    assert_eq!(
        bundle["entries"].as_table().unwrap().len(),
        3,
        "redeploys must retain a stable config namespace"
    );

    // Operators can reuse a downloaded legacy config and ciphertext without
    // copying the VPS host key locally. Migrate its relative bare fragments
    // while another instance keeps using distinct entries in the old bundle.
    let old_server = old.server.as_ref().unwrap();
    let new_server = expected.server.as_ref().unwrap();
    let legacy = parallax::secret_store::seal_all(
        &parallax::secret_store::load_host_key(None).unwrap(),
        [
            ("psk", old.crypto.psk.as_b64()),
            ("private_key", old_server.private_key.as_b64()),
            (
                "identity_secret_key",
                old_server.identity_secret_key.as_b64(),
            ),
            ("other_psk", expected.crypto.psk.as_b64()),
            ("other_private_key", new_server.private_key.as_b64()),
            (
                "other_identity_secret_key",
                new_server.identity_secret_key.as_b64(),
            ),
        ],
    );
    let legacy_bytes = parallax::secret_store::bundle_to_toml(&legacy);
    let legacy_bundle = active.with_file_name("parallax.secrets.enc");
    fs::write(&legacy_bundle, &legacy_bytes).unwrap();
    fs::write(
        old_path.with_file_name("parallax.secrets.enc"),
        &legacy_bytes,
    )
    .unwrap();
    let legacy_text = |path: &Path, config: &Config, prefix: &str| {
        let mut text = fs::read_to_string(path).unwrap();
        let server = config.server.as_ref().unwrap();
        for (field, value) in [
            ("psk", config.crypto.psk.as_b64()),
            ("private_key", server.private_key.as_b64()),
            ("identity_secret_key", server.identity_secret_key.as_b64()),
        ] {
            let assignment = format!("{field} = \"{value}\"");
            assert!(text.contains(&assignment));
            text = text.replacen(
                &assignment,
                &format!("{field} = {{ sealed = \"parallax.secrets.enc#{prefix}{field}\" }}"),
                1,
            );
        }
        text
    };
    let legacy_config = old_path.with_file_name("legacy.toml");
    fs::write(&legacy_config, legacy_text(&old_path, &old, "")).unwrap();
    fs::set_permissions(&legacy_config, fs::Permissions::from_mode(0o600)).unwrap();
    let other = active.with_file_name("other.toml");
    fs::write(&other, legacy_text(&new_path, &expected, "other_")).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    assert_same_config(&Config::load(&other).unwrap(), &expected);
    let local_check = Command::new(env!("CARGO_BIN_EXE_plx"))
        .args(["check", "--config"])
        .arg(&legacy_config)
        .env(
            parallax::secret_store::HOST_KEY_ENV,
            root.join("missing.key"),
        )
        .output()
        .unwrap();
    assert!(local_check.status.success(), "{:?}", local_check);
    let local_summary = String::from_utf8(local_check.stdout).unwrap();
    assert!(local_summary.contains("config structure and permissions validated"));
    assert!(local_summary.contains("One or more secret sources are unavailable"));
    assert!(!local_summary.contains("config and secrets validated"));

    let reuse_generator = generator.replace("\nREUSE_CONFIG=0\n", "\nREUSE_CONFIG=1\n");
    assert_ne!(reuse_generator, generator);
    let generated = bash(&reuse_generator, root, false);
    assert!(generated.status.success(), "{:?}", generated);
    let generated = String::from_utf8(generated.stdout).unwrap();
    let mut reuse_payload = generated
        .split_once("REMOTE_SCRIPT\n")
        .unwrap()
        .1
        .split_once("\nEND_REMOTE_SCRIPT")
        .unwrap()
        .0
        .to_owned();
    for prefix in [
        "/etc/",
        "/var/lib/",
        "/usr/local/bin",
        "/run/",
        "/tmp/parallax-deploy.",
    ] {
        reuse_payload = reuse_payload.replace(prefix, &format!("{}{prefix}", root.display()));
    }
    stage_upload(&legacy_config);
    let interrupted = bash(&reuse_payload, root, true);
    assert_eq!(interrupted.status.code(), Some(97), "{:?}", interrupted);
    assert_same_config(&Config::load(&active).unwrap(), &expected);
    assert_same_config(&Config::load(&other).unwrap(), &expected);
    assert_eq!(fs::read_to_string(&legacy_bundle).unwrap(), legacy_bytes);

    stage_upload(&legacy_config);
    let migrated = bash(&reuse_payload, root, false);
    assert!(migrated.status.success(), "{:?}", migrated);
    let migrated_text = fs::read_to_string(&active).unwrap();
    assert!(migrated_text.contains("parallax.toml.secrets.enc#config-"));
    assert!(!migrated_text.contains("parallax.secrets.enc#"));
    assert_same_config(&Config::load(&active).unwrap(), &old);
    assert_same_config(&Config::load(&other).unwrap(), &expected);
    assert_eq!(fs::read_to_string(&legacy_bundle).unwrap(), legacy_bytes);
    let installed_bundle = active.with_file_name("parallax.toml.secrets.enc");
    let before_attack = fs::read(&installed_bundle).unwrap();
    fs::write(root.join("root-only"), "privileged sentinel").unwrap();
    stage_upload(&new_path);
    std::env::set_var("SWAP_SEAL_OUTPUT", "1");
    let attack = bash(&payload, root, false);
    std::env::remove_var("SWAP_SEAL_OUTPUT");
    assert!(!attack.status.success(), "{:?}", attack);
    assert_eq!(fs::read(&installed_bundle).unwrap(), before_attack);
    assert_eq!(
        fs::read_to_string(root.join("root-only")).unwrap(),
        "privileged sentinel"
    );
    assert_same_config(&Config::load(&active).unwrap(), &old);
    // F-008 regression: plaintext sealing input must never be created with
    // group/world permissions or parallax group ownership; it must be staged
    // root-only (0600 root:root) and streamed directly over inherited stdin to
    // parallax without reopening /dev/stdin (which fails EACCES on Linux pipefs).
    let all_commands = fs::read_to_string(root.join("commands.jsonl")).unwrap();
    let mut saw_root_only_input = false;
    let mut saw_stdin_handoff = false;
    for line in all_commands.lines() {
        let cmd: Vec<String> = serde_json::from_str(line).unwrap();
        if cmd.first().map(String::as_str) == Some("install") {
            let dest = cmd.last().map(String::as_str).unwrap_or("");
            if dest.ends_with("/input") {
                let mode_idx = cmd.iter().position(|a| a == "-m").unwrap();
                let mode = u32::from_str_radix(&cmd[mode_idx + 1], 8).unwrap();
                assert_eq!(
                    mode & 0o777,
                    0o600,
                    "plaintext sealing input must have exact 0600 permissions: {cmd:?}"
                );
                let owner_idx = cmd.iter().position(|a| a == "-o").unwrap();
                let group_idx = cmd.iter().position(|a| a == "-g").unwrap();
                assert_eq!(cmd[owner_idx + 1], "root");
                assert_eq!(cmd[group_idx + 1], "root");
                saw_root_only_input = true;
            }
            assert!(
                !(cmd.iter().any(|a| a == "/dev/stdin") && dest.contains("/work/")),
                "parallax user must not reopen /dev/stdin via install: {cmd:?}"
            );
        }
        if cmd.first().map(String::as_str) == Some("runuser")
            && cmd
                .iter()
                .any(|a| a.contains("umask 077 && set -C && exec cat"))
            && cmd.last().is_some_and(|dest| dest.contains("/work/"))
        {
            saw_stdin_handoff = true;
        }
    }
    assert!(
        saw_root_only_input,
        "expected root-only 0600 sealing input staging"
    );
    assert!(
        saw_stdin_handoff,
        "expected inherited-stdin umask 077 handoff into parallax sealing staging dir"
    );
    std::env::remove_var(parallax::secret_store::HOST_KEY_ENV);
}
