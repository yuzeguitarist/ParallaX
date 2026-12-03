#!/usr/bin/env bash
# netem-bdp-bench.sh — Linux netns + tc/netem single-connection throughput
# bench for the ParallaX TCP and QUIC data planes over a shaped link.
#
# WHY THIS EXISTS
# ---------------
# `plx netmatrix` uses a userspace TCP-stream shaper. That shaper buffers up to
# tens of MiB inside its own delay-line channel, so it can NOT exert real
# cwnd/sndbuf backpressure on the sender — it measures latency and bandwidth but
# structurally cannot reproduce the "sndbuf < BDP starves the pipe" regime where
# an application-layer single-write-in-flight relay loop would cap throughput at
# one batch per RTT. This bench builds a real kernel path (veth + netem delay +
# a bounded bottleneck queue) so the sender is genuinely backpressured, which is
# the only environment in which the multi-batch in-flight pipeline change can be
# observed to help (or proven a no-op).
#
# WHAT IT DOES
# ------------
# 1. Connects a client and server through a forwarding network namespace.
# 2. Applies delay, rate, optional loss, and a queue on the router's egress.
#    This puts shaping after source-side segmentation for both transports.
# 3. Starts a loopback TLS origin in the server namespace. Runs `plx speed`
#    across the shaped path and verifies that the report contains both carriers.
#
# Requires root (ip netns / tc). Designed to run on a GitHub Actions
# ubuntu-latest runner (which grants passwordless sudo) and is equally runnable
# on any Linux box / VPS for a real-link sanity check.
#
# Usage:
#   sudo PLX_BIN=./target/release/plx RTT_MS=150 RATE_MBIT=100 \
#        scripts/netem-bdp-bench.sh
#
# Env knobs (all optional, with defaults):
#   PLX_BIN     path to the plx binary           (default: ./target/release/plx)
#   RTT_MS      round-trip delay in milliseconds (default: 150)
#   RATE_MBIT   per-direction rate cap in Mbit/s (default: 100)
#   LOSS_PERCENT  per-direction random packet loss percentage (default: 0)
#   QUEUE_KB    bottleneck queue depth in KiB    (default: derived ~0.5*BDP)
#   WORKDIR     scratch dir for configs/logs     (default: mktemp -d)
#   OUT_JSON    where to write the speed JSON     (default: $WORKDIR/speed.json)
set -euo pipefail

PLX_BIN="${PLX_BIN:-./target/release/plx}"
RTT_MS="${RTT_MS:-150}"
RATE_MBIT="${RATE_MBIT:-100}"
LOSS_PERCENT="${LOSS_PERCENT:-0}"
WORKDIR="${WORKDIR:-$(mktemp -d)}"
OUT_JSON="${OUT_JSON:-$WORKDIR/speed.json}"

if ! [[ "$RTT_MS" =~ ^[0-9]+$ && "$RATE_MBIT" =~ ^[1-9][0-9]*$ &&
        "$LOSS_PERCENT" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
  echo "RTT_MS, RATE_MBIT, and LOSS_PERCENT must be numeric, with a positive rate" >&2
  exit 2
fi

# One-way delay is half the RTT.
HALF_RTT_MS=$(( 10#$RTT_MS / 2 ))

# Bandwidth-delay product (bytes) = rate(bytes/s) * RTT(s).
#   rate_bytes_per_s = RATE_MBIT * 125000
#   bdp_bytes        = rate_bytes_per_s * RTT_MS / 1000
BDP_BYTES=$(( RATE_MBIT * 125000 * 10#$RTT_MS / 1000 ))
# Bottleneck queue: ~0.5x BDP so the link is genuinely backpressured (a queue
# >= BDP would hide the single-in-flight cost the way netmatrix does). Floor at
# 64 KiB so tiny configs still pass a couple of segments.
QUEUE_KB="${QUEUE_KB:-$(( (BDP_BYTES / 2 / 1024) > 64 ? (BDP_BYTES / 2 / 1024) : 64 ))}"
if ! [[ "$QUEUE_KB" =~ ^[0-9]+$ ]]; then
  echo "QUEUE_KB must be a nonnegative integer" >&2
  exit 2
fi

# Per-run-unique namespace names ($$ = this script's pid) so cleanup only ever
# deletes namespaces THIS run created, and concurrent/leftover runs never collide
# or destroy each other's namespaces. veth names are scoped inside the namespaces,
# so they need no suffix.
SNS_S="plxbenchS$$"
SNS_C="plxbenchC$$"
SNS_R="plxbenchR$$"
VETH_S="vethS"
VETH_C="vethC"
VETH_RS="vethRS"
VETH_RC="vethRC"
IP_S="10.123.0.1"
IP_C="10.123.1.1"
IP_RS="10.123.0.254"
IP_RC="10.123.1.254"
PORT="8443"
COVER_PORT="24443"
COVER_NAME="parallax-bench.invalid"

abs_plx="$(cd "$(dirname "$PLX_BIN")" && pwd)/$(basename "$PLX_BIN")"

log() { printf '[netem-bench] %s\n' "$*" >&2; }

cleanup() {
  for pid in "${SRV_PID:-}" "${COVER_PID:-}"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  ip netns del "$SNS_S" 2>/dev/null || true
  ip netns del "$SNS_C" 2>/dev/null || true
  ip netns del "$SNS_R" 2>/dev/null || true
}
trap cleanup EXIT

if [[ "$(id -u)" -ne 0 ]]; then
  log "must run as root (ip netns / tc)"; exit 2
fi
if [[ ! -x "$abs_plx" ]]; then
  log "plx binary not found/executable at: $abs_plx"; exit 2
fi

mkdir -p "$WORKDIR"
WORKDIR="$(cd "$WORKDIR" && pwd)"
log "RTT=${RTT_MS}ms rate=${RATE_MBIT}Mbit loss=${LOSS_PERCENT}% BDP=${BDP_BYTES}B queue=${QUEUE_KB}KiB"

# --- build the shaped netns topology -------------------------------------------------
ip netns add "$SNS_S"
ip netns add "$SNS_C"
ip netns add "$SNS_R"
ip link add "$VETH_S" netns "$SNS_S" type veth peer name "$VETH_RS" netns "$SNS_R"
ip link add "$VETH_C" netns "$SNS_C" type veth peer name "$VETH_RC" netns "$SNS_R"

ip -n "$SNS_S" addr add "${IP_S}/24" dev "$VETH_S"
ip -n "$SNS_C" addr add "${IP_C}/24" dev "$VETH_C"
ip -n "$SNS_R" addr add "${IP_RS}/24" dev "$VETH_RS"
ip -n "$SNS_R" addr add "${IP_RC}/24" dev "$VETH_RC"
ip -n "$SNS_S" link set "$VETH_S" up
ip -n "$SNS_C" link set "$VETH_C" up
ip -n "$SNS_R" link set "$VETH_RS" up
ip -n "$SNS_R" link set "$VETH_RC" up
ip -n "$SNS_S" link set lo up
ip -n "$SNS_C" link set lo up
ip -n "$SNS_S" route add "${IP_C}/32" via "$IP_RS"
ip -n "$SNS_C" route add "${IP_S}/32" via "$IP_RC"
ip netns exec "$SNS_R" sysctl -qw net.ipv4.ip_forward=1

# netem's packet limit includes packets holding the configured delay. Reserve
# the one-way BDP before adding the requested bottleneck queue.
QUEUE_PKTS=$(( (BDP_BYTES / 2 + 10#$QUEUE_KB * 1024 + 1499) / 1500 ))
QUEUE_PKTS=$(( QUEUE_PKTS > 32 ? QUEUE_PKTS : 32 ))
disable_offloads() {
  ip netns exec "$1" ethtool -K "$2" tso off gso off gro off tx-udp-segmentation off
}
disable_offloads "$SNS_S" "$VETH_S"
disable_offloads "$SNS_C" "$VETH_C"
disable_offloads "$SNS_R" "$VETH_RS"
disable_offloads "$SNS_R" "$VETH_RC"
shape() {
  ip netns exec "$SNS_R" tc qdisc add dev "$1" root handle 1: netem \
    delay "${HALF_RTT_MS}ms" rate "${RATE_MBIT}mbit" loss random "${LOSS_PERCENT}%" \
    limit "${QUEUE_PKTS}"
}
shape "$VETH_RS"
shape "$VETH_RC"
log "shaped: delay=${HALF_RTT_MS}ms rate=${RATE_MBIT}mbit limit=${QUEUE_PKTS}pkts per direction"
# Connectivity self-check across the shaped link before starting plx, so a
# topology/routing failure surfaces here rather than as an opaque TLS EOF.
if ! ip netns exec "$SNS_C" ping -c3 -W3 "$IP_S" >/dev/null 2>&1; then
  log "client-ns cannot reach server-ns across the shaped link; tc/topology broken"
  ip netns exec "$SNS_R" tc -s qdisc show dev "$VETH_RS" >&2 || true
  exit 1
fi

# A private CA and TLS 1.3 origin keep the topology completely inside the test
# namespaces. Only the benchmark client receives the CA through SSL_CERT_FILE.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj '/CN=ParallaX Netem Root' -addext 'basicConstraints=critical,CA:TRUE' \
  -keyout "$WORKDIR/ca.key" -out "$WORKDIR/ca.pem" 2>"$WORKDIR/openssl.log"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -subj "/CN=$COVER_NAME" -addext "subjectAltName=DNS:$COVER_NAME" \
  -keyout "$WORKDIR/cover.key" -out "$WORKDIR/cover.csr" 2>>"$WORKDIR/openssl.log"
openssl x509 -req -in "$WORKDIR/cover.csr" -CA "$WORKDIR/ca.pem" -CAkey "$WORKDIR/ca.key" \
  -CAcreateserial -copy_extensions copy -out "$WORKDIR/cover.pem" 2>>"$WORKDIR/openssl.log"
ip netns exec "$SNS_S" openssl s_server -accept "127.0.0.1:$COVER_PORT" \
  -tls1_3 -alpn h2 -quiet -www -key "$WORKDIR/cover.key" -cert "$WORKDIR/cover.pem" \
  >"$WORKDIR/cover.log" 2>&1 &
COVER_PID=$!

# --- generate paired configs ---------------------------------------------------------
"$abs_plx" init "$COVER_NAME" \
  --server-addr "${IP_S}:${PORT}" \
  --server-listen "${IP_S}:${PORT}" \
  --client-listen "127.0.0.1:1080" \
  --inline-secrets -o "$WORKDIR" >/dev/null

python3 - "$WORKDIR" "$COVER_PORT" <<'PY'
import json
from pathlib import Path
import re
import sys

work = Path(sys.argv[1])
server = work / "parallax.server.toml"
source = re.sub(r"^fallback_addr = .*$", f'fallback_addr = "127.0.0.1:{sys.argv[2]}"',
                server.read_text(), count=1, flags=re.MULTILINE)
source = re.sub(r"^replay_cache_path = .*$",
                lambda _: f"replay_cache_path = {json.dumps(str(work / 'replay.cache'))}",
                source, count=1, flags=re.MULTILINE)
server.write_text(source)
for config in [server, work / "parallax.client.toml"]:
    with config.open("a") as out:
        out.write("\n[udp]\nenabled = true\n")
PY

# --- run server in server-ns, speed client in client-ns ------------------------------
ip netns exec "$SNS_S" env NO_COLOR=1 RUST_LOG=parallax=info \
  "$abs_plx" serve -c "$WORKDIR/parallax.server.toml" \
  >"$WORKDIR/server.log" 2>&1 &
SRV_PID=$!
sleep 2
if ! kill -0 "$SRV_PID" 2>/dev/null; then
  log "server failed to start"; cat "$WORKDIR/server.log" >&2; exit 1
fi
# Confirm the origin and server bound their intended sockets before dialing.
if ! ip netns exec "$SNS_S" ss -ltnH "sport = :$COVER_PORT" | grep -Fq "127.0.0.1:$COVER_PORT" ||
   ! ip netns exec "$SNS_S" ss -ltnH "sport = :$PORT" | grep -Fq "$IP_S:$PORT" ||
   ! ip netns exec "$SNS_S" ss -lunH "sport = :$PORT" | grep -Fq "$IP_S:$PORT"; then
  log "the origin or the server did not bind its expected sockets"
  cat "$WORKDIR/cover.log" >&2
  cat "$WORKDIR/server.log" >&2
  exit 1
fi

log "running plx speed across shaped link..."
if ip netns exec "$SNS_C" env SSL_CERT_FILE="$WORKDIR/ca.pem" NO_COLOR=1 RUST_LOG=parallax=info \
  timeout 120 "$abs_plx" speed -c "$WORKDIR/parallax.client.toml" --json \
  >"$OUT_JSON" 2>"$WORKDIR/speed.err"; then
  speed_status=0
else
  speed_status=$?
fi

for side in server client; do
  if [[ "$side" == server ]]; then ns="$SNS_S"; dev="$VETH_RS"; else ns="$SNS_C"; dev="$VETH_RC"; fi
  ip netns exec "$SNS_R" tc -s qdisc show dev "$dev" >"$WORKDIR/$side.qdisc"
  ip netns exec "$ns" awk '/^Udp:/' /proc/net/snmp >"$WORKDIR/$side.udp"
done

if [[ "$speed_status" -ne 0 ]] ||
   ! jq -e '.schema == "parallax.speed.evidence.v2" and
             [.runs[].transport] == ["tcp", "quic"]' "$OUT_JSON" >/dev/null; then
  log "speed run did not measure both TCP and QUIC (exit=$speed_status)"
  echo "----- speed.err -----" >&2; cat "$WORKDIR/speed.err" >&2
  echo "----- server.log -----" >&2; cat "$WORKDIR/server.log" >&2
  echo "----- tc stats (towards server) -----" >&2; cat "$WORKDIR/server.qdisc" >&2
  echo "----- tc stats (towards client) -----" >&2; cat "$WORKDIR/client.qdisc" >&2
  exit 1
fi

cat "$OUT_JSON"
log "JSON written to $OUT_JSON"
log "qdisc and UDP socket counters saved in $WORKDIR"
