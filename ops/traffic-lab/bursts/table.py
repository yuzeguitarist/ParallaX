#!/usr/bin/env python3
"""Write the burst tables of src/bursts from connections that tap.py recorded.

usage: table.py OUT_DIR CAPTURE.jsonl...

A burst is what one side sends until the other side answers or 40 ms pass. Each output
line is one burst: TLS record payload lengths in order, `N*K` for K equal ones. Left out
are each connection's first records (the end of its TLS handshake and the HTTP/2
preface), origins that do not cut long responses into full records, and bursts above
64 KiB, which ParallaX sends as full records anyway.
"""
import collections, itertools, json, sys
from pathlib import Path

APPLICATION_DATA, FULL, OVERHEAD = 23, 16401, 18
OPENING_RECORDS, GAP_MS, LONGEST = 10, 40, 65536


def bursts(records):
    out = []
    for ms, length in records:
        if out and (out[-1][0] > 0) == (length > 0) and ms - out[-1][1] < GAP_MS:
            out[-1][1] = ms
            out[-1][2].append(abs(length))
        else:
            out.append([length, ms, [abs(length)]])
    return [(first > 0, sizes) for first, _, sizes in out]


def main():
    out, flows = Path(sys.argv[1]), []
    for path in sys.argv[2:]:
        for line in open(path):
            flow = json.loads(line)
            flows.append((flow["host"], [(t, n) for t, n, kind in flow["records"] if kind == APPLICATION_DATA]))
    long = collections.defaultdict(collections.Counter)
    for host, records in flows:
        long[host].update(-n for _, n in records if n < -1000)
    full = {host for host, sizes in long.items()
            if sum(sizes.values()) < 30 or abs(sizes.most_common(1)[0][0] - FULL) <= 7}
    tables = {True: [], False: []}
    for host, records in flows:
        if host in full:
            for up, sizes in bursts(records[OPENING_RECORDS:]):
                if OVERHEAD <= min(sizes) and max(sizes) <= FULL and sum(sizes) <= LONGEST:
                    tables[up].append(sizes)
    for up, name in ((True, "client.txt"), (False, "server.txt")):
        rows = sorted(tables[up], key=lambda sizes: (sum(sizes) - OVERHEAD * len(sizes), sizes))
        text = "\n".join(" ".join(f"{n}*{len(k)}" if len(k) > 1 else str(n) for n, k in
                                  ((n, list(k)) for n, k in itertools.groupby(row))) for row in rows)
        (out / name).write_text(text + "\n")
        print(name, len(rows), "bursts", sum(map(len, rows)), "records")


if __name__ == "__main__":
    main()
