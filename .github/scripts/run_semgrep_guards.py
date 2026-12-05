#!/usr/bin/env python3
"""Run the blocking project Semgrep checks in balanced CI shards."""

import argparse
import json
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=[*SHARDS, "all"])
    parser.add_argument("--semgrep", required=True)
    args = parser.parse_args()
    shards = SHARDS.values() if args.shard == "all" else (SHARDS[args.shard],)
    scripts = Path(__file__).resolve().parent
    workflow = (scripts.parent / "workflows/semgrep.yml").read_text(encoding="utf-8")
    rows = re.findall(r"^        shard: (\[[^\n]*\])$", workflow, re.MULTILINE)
    if len(rows) != 1 or sorted(json.loads(rows[0])) != sorted(SHARDS):
        parser.exit(1, "Semgrep workflow omits or duplicates a project guard shard\n")
    for shard in shards:
        for name in shard:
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
