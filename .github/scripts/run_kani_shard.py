#!/usr/bin/env python3
"""Partition the compiler's complete Kani harness inventory without omissions."""

import argparse
import json
from pathlib import Path
import re
import subprocess


# Keep the counts explicit: adding/removing a proof requires reviewing its CI
# assignment. Kani's compiler inventory includes macro-generated harnesses.
WIPE_SOURCE = "src/crypto/mldsa/fips202.rs"
WIPE_CONTRACTS = [
    "crypto::mldsa::fips202::buffer_proofs::volatile_wipe_matches_window_spec_136",
    "crypto::mldsa::fips202::buffer_proofs::volatile_wipe_matches_window_spec_168",
]
SHARDS = {
    "crypto-buffers": ((WIPE_SOURCE, "src/crypto/replay.rs"), 9),
    "core": (("src/crypto/session.rs", "src/client/runtime.rs", "src/handshake/server.rs",
              "src/traffic.rs", "src/protocol/data.rs", "src/tls/safari26.rs"), 23),
    "quic-conn": (("src/transport/udp/quic/conn.rs",), 31),
    "quic-params": (("src/transport/udp/quic/spaces.rs",
                     "src/transport/udp/quic/transport_params.rs"), 11),
}
SHAKE_WINDOW_PROOFS = {
    "crypto::mldsa::fips202::buffer_proofs::cached_prefix_window_136",
    "crypto::mldsa::fips202::buffer_proofs::cached_prefix_window_168",
    *WIPE_CONTRACTS,
    "crypto::mldsa::fips202::buffer_proofs::zero_fill_matches_window_spec_136",
    "crypto::mldsa::fips202::buffer_proofs::zero_fill_matches_window_spec_168",
}


def partition(document):
    if document.get("kani-version") != "0.67.0" or document.get("file-version") != "0.1":
        raise ValueError("unexpected Kani inventory version")
    expected_total = sum(count for _, count in SHARDS.values())
    totals = {
        "standard-harnesses": expected_total - len(WIPE_CONTRACTS),
        "contract-harnesses": len(WIPE_CONTRACTS),
        "functions-under-contract": 1,
    }
    contracts = [{
        "function": "crypto::mldsa::fips202::buffer_proofs::wipe_with_frame",
        "file": WIPE_SOURCE,
        "harnesses": WIPE_CONTRACTS,
    }]
    if (document.get("totals") != totals
            or document.get("contract-harnesses") != {WIPE_SOURCE: WIPE_CONTRACTS}
            or document.get("contracts") != contracts):
        raise ValueError("proof inventory changed; review all shard assignments")
    groups = {shard: [] for shard in SHARDS}
    seen = set()
    inventory = document.get("standard-harnesses")
    if not isinstance(inventory, dict):
        raise ValueError("missing compiler harness inventory")
    for source, names in inventory.items():
        owners = [shard for shard, (paths, _) in SHARDS.items() if source in paths]
        if len(owners) != 1 or not isinstance(names, list) or not names:
            raise ValueError(f"unassigned, duplicate or empty proof source: {source}")
        if source == WIPE_SOURCE:
            names = [*names, *WIPE_CONTRACTS]
        for name in names:
            if not isinstance(name, str) or "::" not in name or name in seen:
                raise ValueError(f"invalid or duplicate harness: {name!r}")
            seen.add(name)
            groups[owners[0]].append(name)
    if len(seen) != expected_total:
        raise ValueError("compiler harness count differs from inventory totals")
    if not SHAKE_WINDOW_PROOFS.issubset(groups["crypto-buffers"]):
        raise ValueError("missing SHAKE window, real wipe, or model equivalence proof")
    for shard, (_, count) in SHARDS.items():
        if len(groups[shard]) != count:
            raise ValueError(f"{shard}: expected {count} harnesses, got {len(groups[shard])}")
        groups[shard].sort()
    return groups


def check_workflow_matrix():
    workflow = Path(__file__).resolve().parents[1] / "workflows/kani.yml"
    rows = re.findall(r"^        shard: \$\{\{ fromJSON\(inputs\.shards \|\| '(\[[^\n]*\])'\) \}\}$",
                      workflow.read_text(), re.MULTILINE)
    if len(rows) != 1:
        raise ValueError("expected one literal JSON default shard matrix")
    matrix = json.loads(rows[0])
    if len(matrix) != len(SHARDS) or set(matrix) != set(SHARDS):
        raise ValueError("workflow matrix omits or duplicates a proof shard")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shard", choices=SHARDS)
    parser.add_argument("--inventory", type=Path,
                        help="validate an existing compiler inventory without recompiling")
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--jobs", type=int, default=1,
                        help="run independent proofs in parallel")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    check_workflow_matrix()
    inventory = args.inventory
    if inventory is None:
        inventory = Path("kani-list.json")
        inventory.unlink(missing_ok=True)
        # Kani 0.67 reads the manifest's flag for verification but does not
        # forward it to the list subcommand.
        subprocess.run(["cargo", "kani", "list", "-Z", "stubbing", "-Z", "function-contracts",
                        "--format", "json"], check=True)
    groups = partition(json.loads(inventory.read_text()))
    print("Complete compiler inventory: " + ", ".join(
        f"{shard}={len(names)}" for shard, names in groups.items()), flush=True)
    for shard, names in groups.items():
        for name in names:
            print(f"{shard}: {name}", flush=True)
    if args.check_only:
        return
    # Exact fully qualified names avoid substring/regex ambiguity. The
    # wipe-window proofs run in the same shard as the proofs using the model.
    # The two volatile-wipe contract proofs each peak at ~9-10 GiB in CBMC,
    # so serialize crypto-buffers to stay within the 16 GiB hosted runner.
    effective_jobs = 1 if args.shard == "crypto-buffers" else args.jobs
    command = ["cargo", "kani", "--exact"]
    if effective_jobs > 1:
        command.extend(["--jobs", str(effective_jobs), "--output-format", "terse"])
    for name in groups[args.shard]:
        command.extend(["--harness", name])
    subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
