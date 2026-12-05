#!/usr/bin/env python3
"""Run every test from a Miri module with expensive tests in parallel."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import re
import subprocess


CARGO = ["cargo", "+nightly", "miri", "test", "--locked", "--lib", "--"]

# Each Miri interpreter is single-threaded. Give the expensive tests their own
# processes and keep all remaining tests together, including any new tests.
SLOW_GROUPS = {
    "transport::udp::quic::varint::": (),
    "transport::udp::quic::frame::": (
        ("generated_properties::generated_frame_families_preserve_fields_and_concatenation",),
        ("generated_properties::generated_length_frames_reject_truncation_and_ack_underflow",),
    ),
    "traffic::": (("tests::unpadded_len_never_panics_on_arbitrary_bytes",),),
    "protocol::command::": (
        ("tests::connect_shaped_sizes_are_dequantized_not_a_uniform_comb",),
        ("tests::pq_flight_shaped_sizes_are_dequantized_not_a_uniform_comb",),
        ("tests::browser_shaped_sizes_holds_under_a_clamped_record_cap",
         "tests::shaping_extra_pad_decorrelates_from_host_len"),
    ),
}


def partition(module, listing):
    tests = [line.removesuffix(": test") for line in listing.splitlines()
             if line.endswith(": test")]
    if not tests:
        raise ValueError(f"Miri filter matched no tests: {module}")
    totals = re.findall(r"^(\d+) tests?, (\d+) benchmarks?$", listing, flags=re.MULTILINE)
    if (totals != [(str(len(tests)), "0")] or len(set(tests)) != len(tests)
            or any(module not in name for name in tests)):
        raise ValueError(f"invalid Miri test inventory for {module}")

    remaining = set(tests)
    groups = []
    for selected in SLOW_GROUPS[module]:
        group = [module + name for name in selected]
        for name in group:
            if name not in remaining:
                raise ValueError(f"Miri test missing or assigned twice: {name}")
            remaining.remove(name)
        groups.append(group)
    if remaining:
        groups.append(sorted(remaining))
    return groups


def run_group(tests):
    print(f"Miri running {len(tests)} tests starting with {tests[0]}", flush=True)
    return subprocess.run(CARGO + ["--exact", *tests], check=False).returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("module", choices=SLOW_GROUPS)
    args = parser.parse_args()
    listing = subprocess.run(CARGO + [args.module, "--list"], text=True, stdout=subprocess.PIPE)
    print(listing.stdout, end="", flush=True)
    if listing.returncode:
        return listing.returncode
    try:
        groups = partition(args.module, listing.stdout)
    except ValueError as error:
        parser.exit(1, f"::error::{error}\n")
    with ThreadPoolExecutor(max_workers=len(groups)) as executor:
        results = list(executor.map(run_group, groups))
    return next((code for code in results if code), 0)


if __name__ == "__main__":
    raise SystemExit(main())
