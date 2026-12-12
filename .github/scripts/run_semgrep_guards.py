#!/usr/bin/env python3
"""Run the blocking project Semgrep checks in balanced CI shards."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from time import monotonic


SHARDS = {
    "key-phase": ("check_quic_key_phase.py",),
    "ack-mux": (
        "check_client_activation.py",
        "check_tls_drain.py",
        "check_quic_ack.py",
        "check_peer_ack.py",
        "check_mux_coalescing.py",
        "check_client_mux_tail.py",
        "check_mux_record_planning.py",
    ),
    "packets-buffers": (
        "check_crypto_rules.py",
        "check_mldsa_buffers.py",
        "check_quic_packet_guards.py",
        "check_mux_receipts.py",
        "check_replay_persistence.py",
    ),
}

# These guards scan single-file Rust ASTs and generate fixtures from the
# production files listed here. The crypto rules additionally scan all of src/.
# The caller supplies all guards when a changed input falls outside the audited groups.
RUST_INPUTS = {
    "check_crypto_rules.py": None,
    "check_client_activation.py": {"src/client/runtime.rs", "src/client/socks.rs"},
    "check_client_mux_tail.py": {"src/client/runtime.rs"},
    "check_mldsa_buffers.py": {"src/crypto/mldsa/fips202.rs", "src/crypto/mldsa/polyvec.rs"},
    "check_mux_coalescing.py": {"src/handshake/server.rs"},
    # ENCODER_SCOPES contains observation labels, all evaluated on server.rs.
    "check_mux_record_planning.py": {"src/bench.rs", "src/config.rs", "src/handshake/server.rs"},
    "check_mux_receipts.py": {"src/client/runtime.rs", "src/handshake/server.rs", "src/protocol/command.rs"},
    "check_peer_ack.py": {"src/transport/udp/quic/conn.rs", "src/transport/udp/quic/transport_params.rs"},
    "check_quic_ack.py": {"src/transport/udp/quic/conn.rs"},
    "check_quic_key_phase.py": {"src/tls/quic/suite.rs", "src/transport/udp/quic/conn.rs",
                                "src/transport/udp/quic/spaces.rs"},
    "check_quic_packet_guards.py": {"src/transport/udp/quic/conn.rs"},
    "check_replay_persistence.py": {"src/crypto/replay.rs"},
    "check_tls_drain.py": {"src/tls/safari26.rs"},
}
RUST_PATH = re.compile(r"src/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.rs")


def select_guards(source_paths, event_name):
    guards = tuple(name for names in SHARDS.values() for name in names)
    if event_name != "pull_request" or set(guards) != RUST_INPUTS.keys():
        return guards
    try:
        paths = json.loads(source_paths)
    except (TypeError, ValueError):
        return guards
    if (not isinstance(paths, list) or not paths
            or any(not isinstance(path, str) or not RUST_PATH.fullmatch(path) for path in paths)
            or len(paths) != len(set(paths))):
        return guards
    return tuple(name for name in guards
                 if RUST_INPUTS[name] is None or not RUST_INPUTS[name].isdisjoint(paths))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=[*SHARDS, "all"])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--semgrep")
    mode.add_argument("--check-empty", action="store_true", help="Check shard selection before installing Semgrep")
    args = parser.parse_args()
    shards = SHARDS.values() if args.shard == "all" else (SHARDS[args.shard],)
    scripts = Path(__file__).resolve().parent
    workflow = (scripts.parent / "workflows/semgrep.yml").read_text(encoding="utf-8")
    rows = re.findall(r"^        shard: (\[[^\n]*\])$", workflow, re.MULTILINE)
    if len(rows) != 1 or sorted(json.loads(rows[0])) != sorted(SHARDS):
        parser.exit(1, "Semgrep workflow omits or duplicates a project guard shard\n")
    selected = select_guards(os.environ.get("SEMGREP_SOURCE_PATHS", "[]"), os.environ.get("GITHUB_EVENT_NAME"))
    if args.check_empty:
        print("false" if any(name in selected for shard in shards for name in shard) else "true")
        return
    for shard in shards:
        for name in shard:
            if name not in selected:
                print(f"Skipping {name} because its input files are unchanged", flush=True)
                continue
            started = monotonic()
            print(f"Running {name}", flush=True)
            try:
                subprocess.run(
                    [sys.executable, str(scripts / name), "--semgrep", args.semgrep],
                    check=True,
                )
            finally:
                print(f"{name} took {monotonic() - started:.1f}s", flush=True)


if __name__ == "__main__":
    main()
