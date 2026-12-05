#!/usr/bin/env python3
"""Compare Lean-generated witnesses with Rust and require semantic mutations to fail."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


DIRECTORY = Path(__file__).resolve().parent
ROOT = DIRECTORY.parents[1]
WITNESSES = {
    "records": (
        "crypto::session::tests::lean_records_correspondence_counter",
        "crypto::session::tests::lean_records_correspondence_nonce",
        "protocol::data::tests::lean_records_correspondence_aes_preflight",
    ),
    "policy": (
        "handshake::client::lean_policy_witness::lean_policy_correspondence_client",
        "handshake::client::lean_policy_witness::lean_policy_correspondence_wire",
        "handshake::server::tests::lean_policy_correspondence_server",
    ),
}
RUST_MUTATIONS = (
    (
        "wrong nonce byte order",
        "src/crypto/session.rs",
        ".zip(sequence.to_be_bytes())",
        ".zip(sequence.to_le_bytes())",
        WITNESSES["records"][1],
        "Lean nonce row:",
    ),
    (
        "ignored client cipher pin",
        "src/handshake/client.rs",
        "if selected != required {",
        "if selected != required && false {",
        WITNESSES["policy"][0],
        "differs from Lean",
    ),
    (
        "wrong server cipher installation",
        "src/handshake/server.rs",
        "server_seal.rekey_with_suite(suite, next_keys.server_key, next_keys.server_nonce);",
        "server_seal.rekey_with_suite(CipherSuite::ChaCha20Poly1305, next_keys.server_key, next_keys.server_nonce);",
        WITNESSES["policy"][2],
        "could not open a Aes256Gcm record",
    ),
)


def run(args, cwd, env=None):
    return subprocess.run(
        args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )


def require(condition, description, output=""):
    if not condition:
        detail = f"\n{output}" if output else ""
        raise ValueError(f"{description}{detail}")


def test_results(output):
    return sorted(re.findall(r"^test ([\w:]+) \.\.\. (ok|FAILED)$", output, re.MULTILINE))


def check_axioms(model, output):
    expected = re.findall(r"^#print axioms (\w+)$", model.read_text(), re.MULTILINE)
    audits = re.findall(
        rf"^'ParallaX\.{model.stem}\.(\w+)' (?:does not depend on any axioms|"
        r"depends on axioms: \[([^\]]*)\])$",
        output,
        re.MULTILINE,
    )
    require(expected and sorted(theorem for theorem, _ in audits) == sorted(expected),
            f"Missing or duplicate Lean theorem audits in {model.name}", output)
    for theorem, axioms in audits:
        unexpected = set(axioms.split(", ")) - {"", "propext", "Quot.sound"}
        require(not unexpected, f"Unexpected Lean axioms for {theorem}: {', '.join(sorted(unexpected))}")


def check_witnesses(lean, env, temporary):
    for model, expected in WITNESSES.items():
        fixture = f"{model}.tsv"
        output = temporary / fixture
        proof = DIRECTORY / f"{model.capitalize()}.lean"
        generated = run(
            [lean, "-DwarningAsError=true", "--run", proof.name, str(output)],
            cwd=DIRECTORY,
        )
        require(generated.returncode == 0, f"Lean witness generation failed for {model}", generated.stdout)
        check_axioms(proof, generated.stdout)
        require(
            output.read_bytes() == (DIRECTORY / fixture).read_bytes(),
            f"Stale {fixture}. Review and regenerate it from {proof.name}.",
        )
        print(f"Lean {model} fixture matches; running the Rust witnesses", flush=True)
        baseline = run(["cargo", "test", "--locked", "--lib", f"lean_{model}_correspondence"], ROOT, env)
        require(
            baseline.returncode == 0 and test_results(baseline.stdout) == sorted((name, "ok") for name in expected),
            f"Expected all {len(expected)} named Rust witnesses to pass for {model}",
            baseline.stdout,
        )


def rust_sources():
    paths = subprocess.check_output(
        [
            "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
            "Cargo.toml", "Cargo.lock", "src", "tests/support/property.rs",
            "formal/lean/records.tsv", "formal/lean/policy.tsv",
        ], cwd=ROOT,
    )
    return sorted({Path(os.fsdecode(path)) for path in paths.split(b"\0") if path})


def replace_once(path, original, replacement):
    source = path.read_text()
    require(source.count(original) == 1, f"Mutation anchor changed in {path.name}: {original!r}")
    path.write_text(source.replace(original, replacement, 1))


def check_mutations(lean, env, temporary):
    paths = rust_sources()
    # Cargo can reuse a same-named unit-test executable across source roots.
    # Keep mutable crate artifacts apart from the baseline and from each other.
    # Third-party dependencies are reused only inside this temporary target.
    target = str(temporary / "rust-target")
    mutation_env = dict(env, CARGO_TARGET_DIR=target, CARGO_BUILD_BUILD_DIR=target)
    for index, (label, relative, original, replacement, test, assertion) in enumerate(RUST_MUTATIONS):
        project = temporary / f"rust-{index}"
        for path in paths:
            target = project / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)
        replace_once(project / relative, original, replacement)
        if index:
            clean = run(["cargo", "clean", "--package", "parallax"], project, mutation_env)
            require(clean.returncode == 0, "Could not clear the prior temporary crate artifacts", clean.stdout)
        print(f"Compiling the isolated Rust mutation for {label}", flush=True)
        command = ["cargo", "test", "--locked", "--lib", test, "--", "--exact"]
        result = run(command, project, mutation_env)
        require(
            result.returncode != 0
            and test_results(result.stdout) == [(test, "FAILED")]
            and assertion in result.stdout,
            f"Expected compiled mutation for {label} to fail its witness assertion",
            result.stdout,
        )
        baseline = run(command, ROOT, env)
        require(
            baseline.returncode == 0 and test_results(baseline.stdout) == [(test, "ok")],
            f"Workspace witness changed after the isolated mutation for {label}",
            baseline.stdout,
        )
        print(f"Rust witness rejected {label}", flush=True)

    proof = temporary / "lean-mutant"
    proof.mkdir()
    for file in ("Records.lean", "lean-toolchain"):
        shutil.copyfile(DIRECTORY / file, proof / file)
    replace_once(
        proof / "Records.lean", "base ^^^ sequence.setWidth 96",
        "base ^^^ (sequence &&& (0 : BitVec 64)).setWidth 96",
    )
    result = run([lean, "-DwarningAsError=true", "Records.lean"], proof)
    require(
        result.returncode != 0
        and re.search(r"^Records\.lean:\d+:\d+: error:", result.stdout, re.MULTILINE)
        and re.search(r"recordNonce_injective' depends on axioms: \[[^\n]*\bsorryAx\b", result.stdout),
        "Expected the Lean compiler to reject a noninjective nonce model",
        result.stdout,
    )
    print("Lean rejected the noninjective nonce model", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean", default="lean", help="Lean executable (defaults to the toolchain on PATH)")
    parser.add_argument("--mutations", action="store_true", help="Compile isolated Rust and Lean mutants")
    args = parser.parse_args()
    try:
        lean = shutil.which(args.lean)
        require(lean is not None, f"Lean executable unavailable: {args.lean!r}")
        lean = str(Path(lean).absolute())
        env = os.environ.copy()
        target = ROOT / env.get("CARGO_TARGET_DIR", "target")
        env["CARGO_TARGET_DIR"] = str(target.resolve())
        with tempfile.TemporaryDirectory(prefix="parallax-lean-witnesses-") as directory:
            temporary = Path(directory)
            check_witnesses(lean, env, temporary)
            if args.mutations:
                check_mutations(lean, env, temporary)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
