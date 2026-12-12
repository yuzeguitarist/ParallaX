#!/usr/bin/env python3
"""Fail-closed dependency assurance for every ParallaX Cargo workspace (Python 3.11+).

No exemption, publisher trust, wildcard audit, or missing-audit baseline can make
the strict check pass. Delivery can explicitly allow reported audit gaps.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
WORKSPACES = {
    "main": ("Cargo.toml", "supply-chain", "parallax", "safe-to-deploy"),
    "fuzz": ("fuzz/Cargo.toml", "fuzz/supply-chain", "parallax-fuzz", "safe-to-run"),
    "gfw-lab": ("ci/gfw-lab/Cargo.toml", "ci/gfw-lab/supply-chain", "gfw-lab", "safe-to-run"),
    "concurrency": ("verification/concurrency/Cargo.toml", "verification/concurrency/supply-chain",
                    "parallax-concurrency", "safe-to-run"),
}
STD_ONLY = "verification/sanitizers/Cargo.toml"
IMPORTS = {
    "google": "https://raw.githubusercontent.com/google/supply-chain/8cec794c38751495cf7a6c083220c207af1303d6/audits.toml",
    "mozilla": "https://raw.githubusercontent.com/mozilla/supply-chain/4716047f88d72d0685224af330bf21d0c2435b69/audits.toml",
}
CRITERIA = {"safe-to-run", "safe-to-deploy"}
IMPORT_LOCK_SHA256 = {
    "main": "63c3e4a4d49177ff92a6ae07c36cb53b02212019a7d3372cefc3064ba6306c9e",
    "fuzz": "bc64165d98ecc6af0662d41b2cf09e08d7e29b163cdf43a634ffd1c00a48a905",
    "gfw-lab": "3276d14fe647b44bfaeb31716a4891cd574f00bd7ec649c6c90b1e90ccb8765b",
    "concurrency": "5485dd125f401af30f0e4c9961c27262f3f1da02662a037874bfab120a03f18a",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_toml(path):
    require(path.is_file() and not path.is_symlink(), f"Missing regular file: {path}")
    return tomllib.loads(path.read_text())


def no_blanket_trust(value, path=""):
    if isinstance(value, dict):
        for key, child in value.items():
            require(key not in {"trusted", "wildcard-audits", "publisher"} or not child,
                    f"Publisher/wildcard trust is prohibited: {path}/{key}")
            no_blanket_trust(child, f"{path}/{key}")
    elif isinstance(value, list):
        for child in value:
            no_blanket_trust(child, path)


def validate_config(config, workspace):
    _, _, package, criterion = WORKSPACES[workspace]
    require(set(config) <= {"cargo-vet", "imports", "policy", "exemptions"},
            f"{workspace}: unexpected policy fields")
    require(config.get("cargo-vet") == {"version": "0.10"}, "Unexpected cargo-vet store version")
    require(not config.get("exemptions"), f"{workspace}: exemptions are prohibited; audit missing source")
    expected = {package: {"audit-as-crates-io": False, "criteria": criterion, "dev-criteria": "safe-to-run"}}
    if workspace == "fuzz":
        expected["parallax"] = {"audit-as-crates-io": False}
    require(config.get("policy") == expected, f"{workspace}: changed audit criteria or first-party policy")
    imports = config.get("imports", {})
    expected_names = {"google"} if workspace == "main" else {"google", "mozilla"}
    require(set(imports) == expected_names, f"{workspace}: changed import trust set")
    for name, settings in imports.items():
        require(settings.get("url") == IMPORTS[name], f"{workspace}: import is not the reviewed immutable snapshot")
        require(set(settings) <= {"url", "exclude"}, f"{workspace}: criteria remapping is prohibited")
        require(settings.get("exclude", []) in ([], ["unicode-xid"]), "Unexpected import exclusion")


def validate_std_only(manifest, lock):
    require(manifest.get("package", {}).get("name") == "parallax-sanitizer-canaries",
            "Unexpected std-only package")
    require(manifest["package"].get("publish") is False, "Sanitizer canaries must be unpublished")
    def no_dependencies(value):
        if isinstance(value, dict):
            for key, child in value.items():
                require(key not in {"dependencies", "dev-dependencies", "build-dependencies",
                                    "dev_dependencies", "build_dependencies"} or not child,
                        "Std-only sanitizer workspace acquired dependencies")
                no_dependencies(child)
    no_dependencies(manifest)
    packages = lock.get("package", [])
    require(len(packages) == 1, "Std-only lock acquired packages")
    require(packages[0] == {"name": "parallax-sanitizer-canaries", "version": manifest["package"]["version"]},
            "Std-only lock has third-party or path dependencies")


def validate_cargo_config_document(document, location):
    require(not document.get("source"), f"Unreviewed Cargo source replacement is prohibited: {location}")
    require(not document.get("patch") and not document.get("replace"),
            f"Unreviewed Cargo [patch]/[replace] override is prohibited: {location}")
    require(not document.get("paths"),
            f"Unreviewed Cargo paths override is prohibited: {location}")
    aliases = document.get("alias")
    if aliases is not None:
        require(isinstance(aliases, dict) and "vet" not in aliases,
                f"Cargo alias.vet override is prohibited: {location}")
    registries = document.get("registries")
    if registries is not None:
        require(isinstance(registries, dict) and set(registries) <= {"crates-io"},
                f"Unreviewed Cargo registry configuration is prohibited: {location}")
        crates_io = registries.get("crates-io")
        if crates_io is not None:
            require(isinstance(crates_io, dict) and set(crates_io) <= {"protocol"}
                    and crates_io.get("protocol") in (None, "sparse", "git"),
                    f"Unreviewed crates-io registry override is prohibited: {location}")


def _resolve_cargo_home(env):
    raw = env.get("CARGO_HOME")
    if not raw:
        return Path.home() / ".cargo"
    cargo_home = Path(raw)
    require(cargo_home.is_absolute(), f"Relative CARGO_HOME is prohibited: {raw}")
    return cargo_home


def validate_cargo_config(root=ROOT, env=None):
    root_path = Path(root)
    root_resolved = root_path.resolve()
    env = os.environ if env is None else env

    # Reject any repository-local Cargo configuration file (tracked, untracked,
    # gitignored, symlinked, or case-variant for macOS/Windows filesystems) so
    # contributor changes cannot inject source replacements, registry mirrors,
    # or subcommand aliases.
    for current, dirnames, filenames in os.walk(root_path, followlinks=False):
        current_path = Path(current)
        for filename in filenames:
            if filename.lower() == ".cargo":
                candidate = current_path / filename
                rel = candidate.relative_to(root_path)
                if candidate.is_symlink():
                    raise ValueError(
                        f"Unreviewed repository Cargo configuration symlink is prohibited: {rel}"
                    )
                raise ValueError(
                    f"Unreviewed repository Cargo configuration path is prohibited: {rel}"
                )
        pruned = []
        for dirname in dirnames:
            if dirname in {".git", "target"}:
                continue
            child = current_path / dirname
            if dirname.lower() == ".cargo":
                if child.is_symlink():
                    rel = child.relative_to(root_path)
                    raise ValueError(f"Unreviewed repository Cargo configuration symlink is prohibited: {rel}")
                try:
                    entries = list(child.iterdir())
                except OSError as exc:
                    rel = child.relative_to(root_path)
                    raise ValueError(f"Unreadable repository Cargo configuration directory: {rel}") from exc
                for candidate in entries:
                    if candidate.name.lower() in {"config", "config.toml"}:
                        rel = candidate.relative_to(root_path)
                        raise ValueError(f"Unreviewed repository Cargo configuration is prohibited: {rel}")
                continue
            pruned.append(dirname)
        dirnames[:] = pruned

    # Reject Cargo environment variables that can replace crates.io or alias vet.
    for key, value in env.items():
        if key.startswith(("CARGO_SOURCE_", "CARGO_ALIAS_", "CARGO_PATCH_")):
            raise ValueError(f"Unreviewed Cargo environment override is prohibited: {key}")
        if key.startswith("CARGO_REGISTRIES_"):
            require(key == "CARGO_REGISTRIES_CRATES_IO_PROTOCOL" and value in {"sparse", "git"},
                    f"Unreviewed Cargo registry environment override is prohibited: {key}")

    # Inspect effective ancestor and CARGO_HOME configuration files for source
    # replacement rules or alias.vet overrides.
    external_configs = []
    for parent in root_resolved.parents:
        for config_name in ("config.toml", "config"):
            external_configs.append(parent / ".cargo" / config_name)
    cargo_home = _resolve_cargo_home(env)
    for config_name in ("config.toml", "config"):
        external_configs.append(cargo_home / config_name)
    seen = set()
    for candidate in external_configs:
        if not (candidate.exists() or candidate.is_symlink()):
            continue
        key = str(candidate)
        if key in seen:
            continue
        seen.add(key)
        try:
            resolved = candidate.resolve(strict=True)
            require(resolved.is_file(), f"Invalid Cargo configuration file: {candidate}")
            document = tomllib.loads(resolved.read_text())
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise ValueError(f"Unreadable Cargo configuration file {candidate}: {error}") from error
        validate_cargo_config_document(document, str(candidate))


def _validated_external_binary(candidate, name, root_resolved):
    try:
        candidate_dir = candidate.parent.resolve(strict=True)
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise ValueError(f"Unresolvable {name} executable: {candidate}") from error
    invocation_path = candidate_dir / candidate.name
    require(not invocation_path.is_relative_to(root_resolved),
            f"{name} executable must reside outside the repository: {invocation_path}")
    require(not resolved.is_relative_to(root_resolved),
            f"{name} executable must reside outside the repository: {resolved}")
    require(resolved.is_file() and os.access(resolved, os.X_OK),
            f"{name} executable is not an executable regular file: {resolved}")
    return invocation_path


def resolve_trusted_binary(name, root, explicit=None, env=None):
    root_resolved = Path(root).resolve()
    env = os.environ if env is None else env
    if explicit is not None:
        explicit_path = Path(explicit)
        if not (explicit_path.exists() or explicit_path.is_symlink()):
            raise ValueError(f"Trusted {name} executable not found: {explicit_path}")
        return _validated_external_binary(explicit_path, name, root_resolved)

    candidates = []
    cargo_home = _resolve_cargo_home(env)
    candidates.append(cargo_home / "bin" / name)
    which_hit = shutil.which(name, path=env.get("PATH"))
    if which_hit:
        candidates.append(Path(which_hit))
    for candidate in candidates:
        if not (candidate.exists() or candidate.is_symlink()):
            continue
        return _validated_external_binary(candidate, name, root_resolved)
    if name == "cargo-vet":
        raise ValueError("Install cargo-vet 0.10.3 with --locked")
    raise ValueError(f"Trusted {name} executable not found")


def policy(root=ROOT, base=None):
    validate_cargo_config(root)
    result = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
         "Cargo.toml", "**/Cargo.toml"], cwd=root, text=True, capture_output=True, check=True,
    )
    manifests = set(filter(None, result.stdout.split("\0")))
    expected = {entry[0] for entry in WORKSPACES.values()} | {STD_ONLY}
    require(manifests == expected, f"Uncovered/missing Cargo manifests: {sorted(manifests ^ expected)}")
    protected = []
    for workspace, (manifest, store, package, _) in WORKSPACES.items():
        manifest_path = root / manifest
        data = read_toml(manifest_path)
        require(data["package"]["name"] == package, f"{workspace}: package identity changed")
        require(not data.get("patch") and not data.get("replace"),
                f"{workspace}: Cargo [patch]/[replace] overrides are prohibited")
        lock_path = manifest_path.with_name("Cargo.lock")
        lock = read_toml(lock_path)
        for dependency in lock["package"]:
            source = dependency.get("source")
            if source:
                require(source == "registry+https://github.com/rust-lang/crates.io-index",
                        f"{workspace}: unreviewed registry/git dependency")
                require(re.fullmatch(r"[0-9a-f]{64}", dependency.get("checksum", "")),
                        f"{workspace}: missing source checksum")
            else:
                require(dependency["name"] in {package, "parallax"}, f"{workspace}: unreviewed first-party dependency")
        config_path = root / store / "config.toml"
        validate_config(read_toml(config_path), workspace)
        for filename in ("audits.toml", "imports.lock"):
            path = root / store / filename
            document = read_toml(path)
            no_blanket_trust(document)
            if filename == "imports.lock":
                require(sha(path) == IMPORT_LOCK_SHA256[workspace],
                        f"{workspace}: imported audit snapshot bytes changed")
            if filename == "audits.toml":
                require(not document.get("criteria"), "Local criteria overrides are prohibited")
                for name, audits in document.get("audits", {}).items():
                    for audit in audits:
                        criteria = audit.get("criteria", [])
                        criteria = [criteria] if isinstance(criteria, str) else criteria
                        require(criteria and set(criteria) <= CRITERIA, f"Unknown audit criteria: {name}")
                        require(audit.get("who") and audit.get("notes"), f"Audit lacks attribution/evidence: {name}")
            protected.append(path)
        protected.extend([manifest_path, lock_path, config_path])
    manifest_path = root / STD_ONLY
    std_manifest = read_toml(manifest_path)
    require(not std_manifest.get("patch") and not std_manifest.get("replace"),
            "std-only: Cargo [patch]/[replace] overrides are prohibited")
    validate_std_only(std_manifest, read_toml(manifest_path.with_name("Cargo.lock")))
    protected.extend([manifest_path, manifest_path.with_name("Cargo.lock")])
    if base:
        require(re.fullmatch(r"[0-9a-f]{40}", base), "Base must be an exact commit SHA")
        subprocess.run(["git", "cat-file", "-e", f"{base}^{{commit}}"], cwd=root, check=True)
        # A same-PR exemption/trust addition cannot be hidden by replacing a debt
        # ledger. The current zero-exemption policy above is unconditional.
        for workspace, (_, store, _, _) in WORKSPACES.items():
            result = subprocess.run(["git", "show", f"{base}:{store}/config.toml"],
                                    cwd=root, capture_output=True, text=True)
            if result.returncode == 0:
                previous = tomllib.loads(result.stdout)
                require(not previous.get("exemptions"), "Base contains exemptions; explicit policy migration required")
                require(previous.get("imports") == read_toml(root / store / "config.toml").get("imports"),
                        "Import trust changes require separate security policy review")
                snapshot = subprocess.run(["git", "show", f"{base}:{store}/imports.lock"],
                                          cwd=root, capture_output=True)
                require(snapshot.returncode == 0,
                        f"{workspace}: base audit snapshot missing; explicit policy migration required")
                require(snapshot.stdout == (root / store / "imports.lock").read_bytes(),
                        f"{workspace}: base audit snapshot bytes changed; separate security policy review required")
    return protected


def check(root, protected, executable, report_path, *, allow_missing_audits=False):
    validate_cargo_config(root)
    cargo_bin = resolve_trusted_binary("cargo", root)
    vet_bin = resolve_trusted_binary("cargo-vet", root, executable)
    tool = [str(vet_bin), "vet"]
    environment = {**os.environ, "CARGO": str(cargo_bin)}
    version = subprocess.run(tool + ["--version"], cwd=root, env=environment,
                             text=True, capture_output=True, check=True).stdout.strip()
    require(version == "cargo-vet 0.10.3", "Install cargo-vet 0.10.3 with --locked")
    before = {str(path.relative_to(root)): sha(path) for path in protected}
    report = {
        "schema": 1, "tool": version, "source_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "policy": "Zero exemptions. The inventory never grants criteria.",
        "allow_missing_audits": allow_missing_audits,
        "passed": False, "gate_passed": False,
        "std_only": STD_ONLY, "workspaces": {},
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    missing_audits = False
    scan_failed = False
    for workspace, (manifest, store, _, criterion) in WORKSPACES.items():
        entry = {"manifest": manifest, "required": criterion, "cargo_lock_sha256": sha((root / manifest).with_name("Cargo.lock"))}
        report["workspaces"][workspace] = entry
        # Fetch crates with Cargo's lock enforced, then forbid ALL network while
        # vet resolves the committed audit snapshot. Neither command builds code.
        fetch = subprocess.run([str(cargo_bin), "fetch", "--locked", "--manifest-path", manifest],
                               cwd=root, env=environment, text=True, capture_output=True)
        if fetch.returncode:
            entry.update({"status": "fetch-error", "stderr": fetch.stderr})
            scan_failed = True
            print(f"{workspace}: cargo fetch failed: {fetch.stderr}", file=sys.stderr, flush=True)
        else:
            vet = subprocess.run(tool + [
                "--manifest-path", manifest, "--store-path", store, "--locked", "--frozen",
                "--no-minimize-exemptions", "--no-registry-suggestions", "--output-format", "json",
            ], cwd=root, env=environment, text=True, capture_output=True)
            try:
                result = json.loads(vet.stdout)
            except json.JSONDecodeError:
                result = {"error": "Invalid or empty cargo-vet JSON", "stdout": vet.stdout}
            entry.update({"exit_code": vet.returncode, "result": result, "stderr": vet.stderr})
            try:
                missing = vet_missing_audit_keys(vet, result, workspace)
                if missing and allow_missing_audits:
                    reject_violation_gaps(root / store, missing, workspace)
            except ValueError as error:
                entry.update({"status": "vet-error", "error": str(error)})
                scan_failed = True
                print(error, file=sys.stderr, flush=True)
            else:
                count = len(result["failures"]) if missing else 0
                entry["missing_audit_count"] = count
                entry["status"] = "fail" if missing else "pass"
                missing_audits |= bool(missing)
                suffix = " (nonblocking audit gaps)" if missing and allow_missing_audits else ""
                print(f"{workspace}: {entry['status']}. {count} crate versions lack required audits{suffix}",
                      flush=True)
        # Preserve partial evidence even if a later workspace/tool fails.
        report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    after = {str(path.relative_to(root)): sha(path) for path in protected}
    require(after == before, "Dependency check mutated a manifest, lockfile, or audit store")
    report["passed"] = not scan_failed and not missing_audits
    report["gate_passed"] = not scan_failed and (allow_missing_audits or not missing_audits)
    report_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    return 0 if report["gate_passed"] else 1


def audit_package(item, fields):
    require(isinstance(item, dict) and set(item) == fields
            and all(isinstance(item[key], str) and item[key] for key in ("name", "version")),
            "Invalid cargo-vet package")
    return (item["name"], item["version"])


def missing_audit_keys(entries):
    require(isinstance(entries, list) and entries, "Invalid missing-audit list")
    keys = set()
    packages = set()
    for item in entries:
        package = audit_package(item, {"name", "version", "missing_criteria"})
        require(package not in packages, "Duplicate missing-audit package")
        packages.add(package)
        criteria = item["missing_criteria"]
        require(isinstance(criteria, list) and criteria and all(
            isinstance(criterion, str) and criterion in CRITERIA for criterion in criteria),
            "Invalid missing-audit criteria")
        for criterion in criteria:
            keys.add((*package, criterion))
        # safe-to-deploy includes safe-to-run, so reducing a requirement is not
        # new debt even when cargo-vet reports only the weaker criterion.
        if "safe-to-deploy" in criteria:
            keys.add((*package, "safe-to-run"))
    return keys


def vet_missing_audit_keys(vet, result, workspace):
    require(isinstance(result, dict), f"{workspace}: invalid cargo-vet result")
    conclusion = result.get("conclusion")
    if vet.returncode == 0 and conclusion == "success":
        require(set(result) == {"conclusion", "vetted_fully", "vetted_partially", "vetted_with_exemptions"}
                and isinstance(result["vetted_fully"], list)
                and result["vetted_partially"] == [] and result["vetted_with_exemptions"] == [],
                f"{workspace}: invalid successful cargo-vet result")
        for item in result["vetted_fully"]:
            audit_package(item, {"name", "version"})
        return set()
    # Cargo-vet 0.10.3 returns -1 for a finished but failed audit. A locked
    # run never produces suggestions. Error and violation reports have other shapes.
    require(vet.returncode == 255 and conclusion == "fail (vetting)"
            and set(result) == {"conclusion", "failures", "suggest"} and result["suggest"] is None,
            f"{workspace}: cargo-vet failed (exit {vet.returncode}, {conclusion!r}): {vet.stderr}")
    return missing_audit_keys(result["failures"])


def reject_violation_gaps(store, missing, workspace):
    # Cargo Vet reports violation conflicts against positive audits. A package
    # without a positive audit can appear as an ordinary coverage gap even
    # with a negative statement. Leave its recorded range for explicit review.
    documents = [read_toml(store / "audits.toml"),
                 *read_toml(store / "imports.lock").get("audits", {}).values()]
    names = {name for name, _, _ in missing}
    blocked = sorted({name for document in documents
                      for name, audits in document.get("audits", {}).items()
                      if name in names and any("violation" in audit for audit in audits)})
    require(not blocked, f"{workspace}: missing audit coverage with explicit violation records: {blocked}")


def audit_debt(root, cargo_bin, tool, environment, *, allow_missing_audits=False):
    protected = policy(root)
    before = {path: sha(path) for path in protected}
    debt = {}
    for workspace, (manifest, store, _, _) in WORKSPACES.items():
        fetch = subprocess.run([str(cargo_bin), "fetch", "--locked", "--manifest-path", manifest],
                               cwd=root, env=environment, text=True, capture_output=True)
        require(fetch.returncode == 0, f"{workspace}: cargo fetch failed: {fetch.stderr}")
        vet = subprocess.run(tool + [
            "--manifest-path", manifest, "--store-path", store, "--locked", "--frozen",
            "--no-minimize-exemptions", "--no-registry-suggestions", "--output-format", "json",
        ], cwd=root, env=environment, text=True, capture_output=True)
        try:
            result = json.loads(vet.stdout)
        except json.JSONDecodeError as error:
            raise ValueError(f"{workspace}: invalid cargo-vet JSON") from error
        missing = vet_missing_audit_keys(vet, result, workspace)
        if missing and allow_missing_audits:
            reject_violation_gaps(root / store, missing, workspace)
        debt[workspace] = missing
    require(all(sha(path) == digest for path, digest in before.items()),
            "Dependency check mutated a manifest, lockfile, or audit store")
    return debt


def check_delta(root, executable, base, *, allow_missing_audits=False):
    require(base and re.fullmatch(r"[0-9a-f]{40}", base),
            "Delta check requires --base with an exact commit SHA")
    validate_cargo_config(root)
    cargo_bin = resolve_trusted_binary("cargo", root)
    vet_bin = resolve_trusted_binary("cargo-vet", root, executable)
    tool = [str(vet_bin), "vet"]
    environment = {**os.environ, "CARGO": str(cargo_bin)}
    version = subprocess.run(tool + ["--version"], cwd=root, env=environment,
                             text=True, capture_output=True, check=True).stdout.strip()
    require(version == "cargo-vet 0.10.3", "Install cargo-vet 0.10.3 with --locked")
    # Recompute the base's real debt. The historical JSON inventory must never
    # authorize a missing audit, even if a prior change poisoned or outgrew it.
    with tempfile.TemporaryDirectory(prefix="parallax-audit-base-") as temporary:
        checkout = Path(temporary) / "base"
        subprocess.run(["git", "worktree", "add", "--detach", str(checkout), base],
                       cwd=root, capture_output=True, text=True, check=True)
        try:
            previous = audit_debt(checkout, cargo_bin, tool, environment)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(checkout)],
                           cwd=root, capture_output=True, text=True, check=True)
    current = audit_debt(root, cargo_bin, tool, environment, allow_missing_audits=allow_missing_audits)
    failures = []
    for workspace in WORKSPACES:
        added = sorted(current[workspace] - previous[workspace])
        if not added:
            print(f"{workspace}: no new audit debt", flush=True)
        elif allow_missing_audits:
            print(f"{workspace}: new unaudited dependencies (nonblocking): {added}", flush=True)
        else:
            failures.append(f"{workspace}: new unaudited dependencies: {added}")
    require(not failures, "\n".join(failures))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("policy", "check", "check-delta"))
    parser.add_argument("--base")
    parser.add_argument("--vet-bin", type=Path)
    parser.add_argument("--report", type=Path, default=Path("target/security/dependency-report.json"))
    parser.add_argument("--allow-missing-audits", action="store_true",
                        help="report missing audit coverage without blocking delivery")
    args = parser.parse_args()
    try:
        protected = policy(ROOT, args.base)
        if args.command == "policy":
            print("Dependency policy valid: four workspaces under audit policy, one verified std-only workspace, zero exemptions.")
            return 0
        if args.command == "check-delta":
            return check_delta(ROOT, args.vet_bin, args.base, allow_missing_audits=args.allow_missing_audits)
        return check(ROOT, protected, args.vet_bin, args.report.resolve(),
                     allow_missing_audits=args.allow_missing_audits)
    except (ValueError, OSError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"Dependency assurance failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
