#!/usr/bin/env python3
"""Generate the small structured seeds for the business-oracle fuzz targets.

The inputs mirror the regression sequences embedded in the target unit tests.
Keeping them as seed corpus entries lets the short PR smoke start inside the
interesting state machine instead of rediscovering multi-step admit/drop or
fresh/stale marker structure from an empty corpus.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent


def write(target: str, name: str, data: bytes) -> None:
    directory = HERE / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data)


source_rotation = bytes(
    [
        4, 1, 20, 2,  # caps: v6=1, /64 prefix
        0, 3, 0, 0, 0,  # admit first /64
        0, 3, 1, 0, 0,  # rotate inside one /48
        0, 3, 2, 0, 0,
        0, 3, 3, 0, 0,  # fill the aggregate cap of four
        7, 0, 0, 0, 0,  # release one permit
        0, 3, 4, 0, 0,  # released aggregate capacity admits another /64
    ]
)
write("source_limit_admission", "aggregate_release_rotation", source_rotation)

write("config_embedded_profile", "valid", bytes([0, 4, 0, 0, 0, 1, 2, 3, 0]))
for bit, name in (
    (1, "unsafe_listen"),
    (2, "bad_server_addr"),
    (4, "empty_sni"),
    (8, "bad_accept_language"),
    (16, "short_psk"),
    (32, "short_server_key"),
    (64, "short_identity_key"),
    (128, "bad_base64"),
):
    accept_language_case = 2 if bit == 8 else 0
    write(
        "config_embedded_profile",
        name,
        bytes([bit, 4, 0, accept_language_case, 0, 1, 2, 3, 0]),
    )

marker_prefix = [7] * (32 + 32 + 12 + 8)
marker_shape = [0, 0, 0, 30]  # now = 1_000_000, window = 30
marker_tail = list(b"\x04test\x04dcid\x00")
for mode, name in ((0, "fresh_roundtrip"), (4, "stale_reject")):
    write(
        "quic_marker_roundtrip",
        name,
        bytes(marker_prefix + marker_shape + [mode] + marker_tail),
    )
