#!/usr/bin/env bash
# ParallaX end-to-end GFW lab orchestrator.
#
# Topology (single host, loopback):
#
#   trafficgen --SOCKS5--> plx client --TCP/UDP--> [ gfw-box ] --> plx server --> origin (HTTP)
#                                                   (MITM censor)
#                                                   link impairment
#                                                   + traffic analysis
#
# The gfw-box transparently relays the wire traffic while (a) applying a
# link-quality profile in userspace and (b) passively fingerprinting every flow
# the way a national middle-box would. A separate active differential probe
# compares the ParallaX server's response to unauthenticated probes against the
# genuine reference origin it camouflages as.
#
# The camouflage handshake splices to the real fallback origin, so the run needs
# outbound internet to $FALLBACK_HOST (GitHub-hosted runners have it).
#
# Exit codes:
#   0 = PASS.
#   1 = a genuine lab FAILURE (a scenario failed, a QUIC-only check saw TCP,
#       a ParallaX flow was flagged, the active probe found a distinguisher,
#       or the strong-pipeline replay blocked ParallaX / missed the control).
#   2 = a HARNESS/SETUP error (plx init/check, config rewrite, readiness wait) —
#       a real bug that must fail CI.
#   3 = an ENVIRONMENT error ONLY: the fallback origin is unreachable over IPv4.
#       CI converts *only* this code into a non-fatal "skipped" warning.

set -uo pipefail

# --------------------------------------------------------------------------
# Configuration (override via environment)
# --------------------------------------------------------------------------
PLX="${PLX:?set PLX to the plx binary path}"
LAB_BIN_DIR="${LAB_BIN_DIR:?set LAB_BIN_DIR to the gfw-lab target dir}"
TRANSPORT="${TRANSPORT:-tcp}"            # tcp | quic
PROFILES="${PROFILES:-perfect broadband mobile_4g transpacific}"
# Both generated configurations use mux, so both carriers run the parallel
# download, web-object and mixed video/call workloads as well.
SCENARIOS="${SCENARIOS:-download upload bidirectional serial parallel single-stream video call web \
large-upload video-hd web-heavy chat burst api-poll mixed download-ramp}"
FALLBACK_HOST="${FALLBACK_HOST:-www.cloudflare.com}"
FALLBACK_PORT="${FALLBACK_PORT:-443}"
WORKDIR="${WORKDIR:-$(mktemp -d /tmp/plx-lab.XXXXXX)}"
READY_TIMEOUT="${READY_TIMEOUT:-30}"

GFW_BOX="$LAB_BIN_DIR/gfw-box"
ORIGIN="$LAB_BIN_DIR/origin"
TRAFFICGEN="$LAB_BIN_DIR/trafficgen"
LABREPORT="$LAB_BIN_DIR/labreport"

# Addresses. In QUIC mode the server lives on 127.0.0.2 so the box can own the
# advertised UDP port on 127.0.0.1 without colliding with the server.
ORIGIN_ADDR="127.0.0.1:18080"
if [ "$TRANSPORT" = "quic" ]; then
  SERVER_LISTEN="127.0.0.2:8443"
  SERVER_HOST="127.0.0.2"
else
  SERVER_LISTEN="127.0.0.1:8443"
  SERVER_HOST="127.0.0.1"
fi
SERVER_PORT="8443"
BOX_TCP="127.0.0.1:9443"          # client dials this (the censor's ingress)
BOX_UDP="127.0.0.1:${SERVER_PORT}" # QUIC fast plane ingress (advertised port)
CLIENT_SOCKS="127.0.0.1:1080"

mkdir -p "$WORKDIR"
echo "== ParallaX GFW lab =="
echo "   transport   : $TRANSPORT"
echo "   profiles    : $PROFILES"
echo "   scenarios   : $SCENARIOS"
echo "   fallback    : $FALLBACK_HOST:$FALLBACK_PORT"
echo "   workdir     : $WORKDIR"

PIDS=()
cleanup() {
  echo "== cleanup =="
  for pid in "${PIDS[@]:-}"; do
    [ -n "${pid:-}" ] && kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 1
  for pid in "${PIDS[@]:-}"; do
    [ -n "${pid:-}" ] && kill -KILL "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

wait_for_log() { # <file> <pattern> <timeout>
  local file="$1" pat="$2" to="$3" i=0
  while [ "$i" -lt "$to" ]; do
    [ -f "$file" ] && grep -q "$pat" "$file" 2>/dev/null && return 0
    sleep 1; i=$((i+1))
  done
  echo "!! timed out waiting for '$pat' in $file"; tail -n 20 "$file" 2>/dev/null || true
  return 1
}

record_quic_relay_evidence() { # <server log> <client-start log offset> <scenario JSON> <relay policy>
  # A verified probe alone cannot prove the relay selected QUIC. The generated
  # clients use mux and share sessions across scenarios, so inspect the isolated
  # client's whole server-log window through each completed application transfer.
  # A successful workload plus QUIC mux and zero TCP mux sessions rules out a
  # successful transfer on a TCP fallback, even when both modes were negotiated.
  python3 - "$@" <<'PY'
import json
import sys

log_path, offset, report_path, policy = sys.argv[1:]
if policy not in ("quic-only", "allow-fallback", "observe-fallback"):
    sys.exit(f"invalid QUIC relay evidence policy: {policy}")
try:
    with open(log_path, "rb") as log:
        if log.seek(0, 2) < int(offset):
            raise OSError("server log was truncated during QUIC measurement")
        log.seek(int(offset))
        lines = log.read()
except OSError as err:
    verified = False
    evidence = f"relay evidence unavailable: {err}"
else:
    tcp = lines.count(b"ParallaX mux data mode started")
    quic = lines.count(b"ParallaX mux-over-QUIC data mode started")
    if policy == "quic-only":
        verified = quic > 0 and tcp == 0
    elif policy == "allow-fallback":
        verified = quic > 0
    else:
        verified = (quic + tcp) > 0
    evidence = f"relay sessions since client startup ({policy}): QUIC={quic}, TCP={tcp}"

with open(report_path, encoding="utf-8") as report:
    outcome = json.load(report)
outcome["ok"] = outcome["ok"] and verified
outcome["detail"] += f" | {evidence}"
with open(report_path, "w", encoding="utf-8") as report:
    json.dump(outcome, report, indent=2)
    report.write("\n")
print(f"   {evidence}")
sys.exit(0 if outcome["ok"] else 1)
PY
}

# --------------------------------------------------------------------------
# 1. Preflight: fallback origin reachable over IPv4? (retry a few times so a
#    transient egress blip does not turn CI red — exit 3 = environment error.)
# --------------------------------------------------------------------------
reachable=0
for attempt in 1 2 3 4; do
  if curl -4 -sS -o /dev/null --max-time 15 "https://$FALLBACK_HOST:$FALLBACK_PORT/" 2>/dev/null; then
    reachable=1; break
  fi
  echo "-- fallback preflight attempt $attempt failed; retrying"
  sleep $((attempt * 3))
done
if [ "$reachable" -ne 1 ]; then
  echo "!! fallback origin https://$FALLBACK_HOST:$FALLBACK_PORT unreachable over IPv4."
  echo "   The authenticated handshake requires it; aborting as an environment error (exit 3)."
  exit 3
fi
echo "-- fallback origin reachable"

# --------------------------------------------------------------------------
# 2. Generate paired configs (client dials the BOX, not the server directly)
# --------------------------------------------------------------------------
rm -f "$WORKDIR"/parallax.*.toml
"$PLX" init "$FALLBACK_HOST:$FALLBACK_PORT" \
  --server-addr "$BOX_TCP" \
  --server-listen "$SERVER_LISTEN" \
  --client-listen "$CLIENT_SOCKS" \
  --inline-secrets -o "$WORKDIR" >/dev/null || { echo "!! plx init failed"; exit 2; }

SERVER_CFG="$WORKDIR/parallax.server.toml"
CLIENT_CFG="$WORKDIR/parallax.client.toml"

# Rewrite the generated server config for a hermetic, writable, controlled run:
#   * replay cache in the workdir (default /var/lib is not writable),
#   * data_target pinned to the local origin (operator-fixed target bypasses the
#     SSRF screen so all proxied bytes land on our HTTP origin).
if ! python3 - "$SERVER_CFG" "$WORKDIR/replay.cache" "$ORIGIN_ADDR" <<'PY'
import sys
cfg, replay, origin = sys.argv[1:4]
lines = open(cfg).read().splitlines()
out = []
for ln in lines:
    if ln.startswith("replay_cache_path"):
        ln = f'replay_cache_path = "{replay}"'
    out.append(ln)
text = "\n".join(out)
# Pin the relay target to the local origin (operator-fixed target bypasses the
# SSRF screen so all proxied bytes land on our controlled HTTP endpoint).
if "[server]\n" not in text:
    print("no [server] section to inject data_target into", file=sys.stderr)
    sys.exit(1)
text = text.replace("[server]\n", f'[server]\ndata_target = "{origin}"\n', 1)
open(cfg, "w").write(text + "\n")
PY
then
  echo "!! server config rewrite failed"; exit 2
fi

# Assert the critical rewrite actually took effect (guards against a silent
# no-op, since the script runs without `set -e`).
grep -q '^data_target' "$SERVER_CFG" || { echo "!! data_target not injected into server config"; exit 2; }

if [ "$TRANSPORT" = "quic" ]; then
  # In the QUIC-only suite the lossy link must have enough time to establish
  # the carrier and finish HTTP/3 setup even when initial packets are lost.
  # Pair the fixture budgets so the server holds its offer for the full probe.
  for cfg in "$SERVER_CFG" "$CLIENT_CFG"; do
    printf '\n[udp]\nenabled = true\nprobe_timeout_ms = 5000\n' >> "$cfg" || exit 2
  done
fi
chmod 600 "$SERVER_CFG" "$CLIENT_CFG"

"$PLX" check -c "$SERVER_CFG" >/dev/null 2>&1 || { echo "!! server config invalid"; "$PLX" check -c "$SERVER_CFG"; exit 2; }
"$PLX" check -c "$CLIENT_CFG" >/dev/null 2>&1 || { echo "!! client config invalid"; "$PLX" check -c "$CLIENT_CFG"; exit 2; }
echo "-- configs generated and validated"

# --------------------------------------------------------------------------
# 3. Start origin + server
# --------------------------------------------------------------------------
"$ORIGIN" --listen "$ORIGIN_ADDR" >"$WORKDIR/origin.log" 2>&1 &
PIDS+=("$!")
wait_for_log "$WORKDIR/origin.log" "origin listening" 10 || exit 2

SERVER_LOG="$WORKDIR/server.log"
RUST_LOG=parallax=info "$PLX" serve -c "$SERVER_CFG" >"$SERVER_LOG" 2>&1 &
PIDS+=("$!")
wait_for_log "$SERVER_LOG" "server listening on" "$READY_TIMEOUT" || exit 2
echo "-- origin + server up"

FAIL=0
SCEN_ARGS=()

# --------------------------------------------------------------------------
# 4. For each link profile: (re)start the box, run scenarios + speed
# --------------------------------------------------------------------------
for PROFILE in $PROFILES; do
  echo "== link profile: $PROFILE =="
  BOX_REPORT="$WORKDIR/box-$PROFILE.json"
  BOX_LOG="$WORKDIR/box-$PROFILE.log"

  UDP_ARGS=()
  if [ "$TRANSPORT" = "quic" ]; then
    UDP_ARGS=(--udp-listen "$BOX_UDP" --udp-upstream "$SERVER_HOST:$SERVER_PORT")
  fi
  "$GFW_BOX" relay --listen "$BOX_TCP" --upstream "$SERVER_HOST:$SERVER_PORT" \
    "${UDP_ARGS[@]}" --profile "$PROFILE" --report "$BOX_REPORT" \
    --role parallax --capture "$WORKDIR/box-$PROFILE.capture.json" >"$BOX_LOG" 2>&1 &
  BOX_PID="$!"
  PIDS+=("$BOX_PID")
  # Wait for the post-bind readiness line (printed only once the ingress socket
  # is actually listening).
  wait_for_log "$BOX_LOG" "gfw-box relay listening" 10 || { FAIL=1; }
  if [ "$TRANSPORT" = "quic" ]; then
    wait_for_log "$BOX_LOG" "gfw-box udp relay listening" 10 || { FAIL=1; }
  fi

  # Start the client (dials the box).
  CLIENT_LOG="$WORKDIR/client-$PROFILE.log"
  if [ "$TRANSPORT" = "quic" ]; then
    SERVER_LOG_OFFSET=$(wc -c <"$SERVER_LOG") || exit 2
  fi
  RUST_LOG=parallax=info "$PLX" client -c "$CLIENT_CFG" >"$CLIENT_LOG" 2>&1 &
  CLIENT_PID="$!"
  PIDS+=("$CLIENT_PID")
  wait_for_log "$CLIENT_LOG" "client SOCKS5 listening on" "$READY_TIMEOUT" || { FAIL=1; }

  # Hostile links (high loss/latency) legitimately need a bigger budget for the
  # large bulk transfers than a fast link does.
  case "$PROFILE" in
    lossy|satellite|mobile_3g) SCEN_TIMEOUT=300 ;;
    *) SCEN_TIMEOUT=120 ;;
  esac

  # Run each traffic scenario through the SOCKS port.
  # Clean profiles require QUIC with zero TCP fallback on every workload. On
  # the hostile `lossy` link (5% loss / 3% reorder), an initial UDP probe may
  # legitimately fall back to TCP while later sessions recover onto QUIC; record
  # relay sessions throughout and enforce QUIC > 0 by the final workload (before
  # `plx speed` runs) so pure-TCP regressions still fail.
  # shellcheck disable=SC2206
  SCEN_LIST=($SCENARIOS)
  SCEN_TOTAL="${#SCEN_LIST[@]}"
  SCEN_IDX=0
  for S in "${SCEN_LIST[@]}"; do
    SCEN_IDX=$((SCEN_IDX + 1))
    if [ "$PROFILE" = "lossy" ]; then
      if [ "$SCEN_IDX" -lt "$SCEN_TOTAL" ]; then
        RELAY_POLICY=observe-fallback
      else
        RELAY_POLICY=allow-fallback
      fi
    else
      RELAY_POLICY=quic-only
    fi
    OUT="$WORKDIR/scenario-$PROFILE-$S.json"
    # On hostile links (high loss/latency, esp. over QUIC) the big bulk
    # transfers are far too slow to finish in a CI time budget — a 32 MiB upload
    # over 5% loss can exceed several minutes. Shrink the payloads there: the
    # goal on these profiles is to prove loss/latency are SURVIVED (recovery
    # works, stream still completes), not to measure raw throughput. Fast links
    # keep the full sizes.
    SIZE_ARGS=()
    case "$PROFILE" in
      lossy | satellite | mobile_3g)
        case "$S" in
          large-upload) SIZE_ARGS=(--bytes 2097152) ;;   # 32 MiB -> 2 MiB
          single-stream) SIZE_ARGS=(--bytes 2097152) ;;  # 16 MiB -> 2 MiB
          download) SIZE_ARGS=(--bytes 2097152) ;;       #  8 MiB -> 2 MiB
          upload) SIZE_ARGS=(--bytes 2097152) ;;         #  4 MiB -> 2 MiB
          bidirectional) SIZE_ARGS=(--bytes 1048576) ;;  #  4 MiB -> 1 MiB
          video-hd) SIZE_ARGS=(--video-kbps 2000) ;;     # 15 Mbit -> 2 Mbit
          video) SIZE_ARGS=(--video-kbps 2000) ;;        #  5 Mbit -> 2 Mbit
          chat) SIZE_ARGS=(--iterations 15) ;;           # 40 -> 15 messages
        esac
        ;;
    esac
    if "$TRAFFICGEN" --socks "$CLIENT_SOCKS" --connect-host origin.internal --connect-port 80 \
        --scenario "$S" --link-name "$PROFILE" --timeout-secs "$SCEN_TIMEOUT" \
        "${SIZE_ARGS[@]}" \
        --report "$OUT" >>"$WORKDIR/trafficgen.log" 2>&1 &&
       { [ "$TRANSPORT" != "quic" ] || record_quic_relay_evidence "$SERVER_LOG" "$SERVER_LOG_OFFSET" "$OUT" "$RELAY_POLICY"; }; then
      echo "   [ok]   $S"
    else
      echo "   [FAIL] $S"
      FAIL=1
    fi
    [ -f "$OUT" ] && SCEN_ARGS+=(--scenario "$OUT")
  done

  # Stop the client so `plx speed` (RuntimeGuard) can run over the same box.
  kill -TERM "$CLIENT_PID" 2>/dev/null || true
  sleep 2

  # Throughput evidence over the impaired link (also analysed by the box).
  SPEED_OUT="$WORKDIR/speed-$PROFILE.json"
  if timeout 120 "$PLX" speed -c "$CLIENT_CFG" --json >"$SPEED_OUT" 2>"$WORKDIR/speed-$PROFILE.err"; then
    if [ "$TRANSPORT" = "quic" ] && ! python3 - "$SPEED_OUT" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report:
    runs = json.load(report)["runs"]
sys.exit(0 if [run["transport"] for run in runs] == ["tcp", "quic"] else 1)
PY
    then
      echo "   [warn] plx speed lacks verified TCP and QUIC measurements (see speed-$PROFILE.json)"
    else
      echo "   [ok]   plx speed"
    fi
  else
    echo "   [warn] plx speed did not complete (see speed-$PROFILE.err)"
  fi

  # Stop the box so it flushes its passive analysis report. Block on the
  # process (it exits only after writing the report) instead of a fixed sleep,
  # so a slow flush on a loaded runner cannot cause a false "no report" FAIL.
  kill -TERM "$BOX_PID" 2>/dev/null || true
  wait "$BOX_PID" 2>/dev/null || true
  if [ -f "$BOX_REPORT" ]; then
    FLAGGED=$(python3 -c "import json;print(json.load(open('$BOX_REPORT'))['flagged_flows'])" 2>/dev/null || echo "?")
    TOTAL=$(python3 -c "import json;print(json.load(open('$BOX_REPORT'))['total_flows'])" 2>/dev/null || echo "?")
    OMITTED=$(python3 -c "import json;print(json.load(open('$BOX_REPORT')).get('omitted_data_flows', 0))" 2>/dev/null || echo "?")
    INCOMPLETE=$(python3 -c "import json;print(json.load(open('$BOX_REPORT')).get('incomplete_observation_flows', 0))" 2>/dev/null || echo "?")
    echo "   passive: $TOTAL flows, $FLAGGED flagged as proxy, $OMITTED omitted, $INCOMPLETE truncated"
    [ "$FLAGGED" != "0" ] && FAIL=1
    [ "$OMITTED" != "0" ] && FAIL=1
    [ "$INCOMPLETE" != "0" ] && FAIL=1
  else
    echo "   !! no box report produced"; FAIL=1
  fi
done

# --------------------------------------------------------------------------
# 4b. Real-user live-internet reachability. The controlled scenarios above pin
#     the relay target to the local origin (hermetic + deterministic). This
#     phase instead lets the server relay to whatever the SOCKS client requests
#     and fetches REAL public HTTPS sites through the tunnel — the closest thing
#     to "can an actual user browse the internet through this build?". This is
#     the test most likely to catch real-world "connects but can't proxy" bugs.
# --------------------------------------------------------------------------
echo "== live-internet reachability (real-user check) =="
LIVE_SERVER_CFG="$WORKDIR/parallax.server.live.toml"
LIVE_CLIENT_CFG="$WORKDIR/parallax.client.live.toml"
cp "$SERVER_CFG" "$LIVE_SERVER_CFG"
cp "$CLIENT_CFG" "$LIVE_CLIENT_CFG"
# Drop data_target so the server relays to the client's SOCKS-requested target,
# and move listen/replay off the main ports so both stacks can run together.
if ! python3 - "$LIVE_SERVER_CFG" "$WORKDIR/replay.live.cache" "$SERVER_HOST:18444" <<'PY'
import sys
cfg, replay, listen = sys.argv[1:4]
out = []
for ln in open(cfg).read().splitlines():
    if ln.startswith("data_target"):
        continue
    if ln.startswith("replay_cache_path"):
        ln = f'replay_cache_path = "{replay}"'
    if ln.startswith("listen "):
        ln = f'listen = "{listen}"'
    out.append(ln)
open(cfg, "w").write("\n".join(out) + "\n")
PY
then
  echo "!! live server config rewrite failed"; exit 2
fi
# The whole point of this phase is a NON-fixed target, so data_target must be gone.
grep -q '^data_target' "$LIVE_SERVER_CFG" && { echo "!! data_target not removed from live server config"; exit 2; }
# Point the live client straight at the live server (no box) on a fresh SOCKS port.
sed -i "s#^server_addr = .*#server_addr = \"$SERVER_HOST:18444\"#" "$LIVE_CLIENT_CFG"
sed -i "s#^listen = .*#listen = \"127.0.0.1:1099\"#" "$LIVE_CLIENT_CFG"
chmod 600 "$LIVE_SERVER_CFG" "$LIVE_CLIENT_CFG"

REACH_OK=1
if "$PLX" check -c "$LIVE_SERVER_CFG" >/dev/null 2>&1 && "$PLX" check -c "$LIVE_CLIENT_CFG" >/dev/null 2>&1; then
  RUST_LOG=parallax=info "$PLX" serve -c "$LIVE_SERVER_CFG" >"$WORKDIR/server.live.log" 2>&1 &
  LIVE_SRV_PID="$!"; PIDS+=("$LIVE_SRV_PID")
  wait_for_log "$WORKDIR/server.live.log" "server listening on" "$READY_TIMEOUT" || REACH_OK=0
  RUST_LOG=parallax=info "$PLX" client -c "$LIVE_CLIENT_CFG" >"$WORKDIR/client.live.log" 2>&1 &
  LIVE_CLI_PID="$!"; PIDS+=("$LIVE_CLI_PID")
  wait_for_log "$WORKDIR/client.live.log" "client SOCKS5 listening on" "$READY_TIMEOUT" || REACH_OK=0

  if [ "$REACH_OK" -eq 1 ]; then
    # Direct-fetch gating so we never blame the proxy for a site/network outage:
    # only sites that are reachable DIRECTLY (no proxy) count; each such site
    # must then also work THROUGH the tunnel. We require at least 2 healthy
    # sites to have succeeded through the proxy (a single success can't rule out
    # e.g. an MTU bug that only breaks larger responses).
    reach_pass=0
    reach_eligible=0
    for site in www.cloudflare.com www.wikipedia.org example.com www.apple.com; do
      if ! direct=$(curl -4 --noproxy '*' -sS -o /dev/null -w '%{http_code}' \
          --max-time 20 "https://$site/" 2>>"$WORKDIR/reachability.log") ||
          ! [[ "$direct" =~ ^[23][0-9]{2}$ ]]; then
        echo "   [skip] https://$site (direct fetch $direct — site/network, not proxy)"
        continue
      fi
      reach_eligible=$((reach_eligible + 1))
      if code=$(curl -4 --noproxy '' --socks5-hostname 127.0.0.1:1099 -sS -o /dev/null \
          -w '%{http_code}' --max-time 30 "https://$site/" 2>>"$WORKDIR/reachability.log") &&
          [[ "$code" =~ ^[23][0-9]{2}$ ]]; then
        echo "   [ok]   https://$site -> $code (direct $direct)"
        reach_pass=$((reach_pass + 1))
      else
        echo "   [FAIL] https://$site -> $code (direct $direct — proxy could not reach a healthy site)"
        REACH_OK=0
      fi
    done
    if [ "$reach_eligible" -eq 0 ]; then
      echo "   !! no site was reachable even directly — environment issue"
      REACH_ENV_ERROR=1
    elif [ "$reach_pass" -lt 2 ]; then
      echo "   !! fewer than 2 sites reached through the tunnel"
      REACH_OK=0
    fi
  fi
  kill -TERM "$LIVE_CLI_PID" 2>/dev/null || true
  kill -TERM "$LIVE_SRV_PID" 2>/dev/null || true
else
  echo "   !! live config invalid"; REACH_OK=0
fi
LIVE_SCEN="$WORKDIR/scenario-live-reachability.json"
if [ "${REACH_ENV_ERROR:-0}" -eq 1 ]; then
  # No site reachable even directly: environment/egress issue, not a product
  # regression. Record it as ok with a note (do not fail the product verdict).
  printf '{"scenario":"live-reachability","link_profile":"real-internet","ok":true,"detail":"skipped: no public site reachable even directly (environment)"}\n' >"$LIVE_SCEN"
  echo "::warning::live-reachability skipped (no direct internet)" 2>/dev/null || true
elif [ "$REACH_OK" -eq 1 ]; then
  printf '{"scenario":"live-reachability","link_profile":"real-internet","ok":true,"detail":"fetched real public HTTPS sites through the tunnel"}\n' >"$LIVE_SCEN"
  if [ "$TRANSPORT" = "quic" ] && ! record_quic_relay_evidence "$WORKDIR/server.live.log" 0 "$LIVE_SCEN" quic-only; then
    echo "   [FAIL] live reachability lacked a QUIC-only relay"
    FAIL=1
  fi
else
  printf '{"scenario":"live-reachability","link_profile":"real-internet","ok":false,"detail":"could not fetch real HTTPS sites through the tunnel"}\n' >"$LIVE_SCEN"
  FAIL=1
fi
SCEN_ARGS+=(--scenario "$LIVE_SCEN")

# --------------------------------------------------------------------------
# 4c. Negative control (detector self-test). Run a dedicated box and emit
#     KNOWN-detectable flows (obfuscated/random + plaintext). The SAME analyzer
#     must flag them — proving it has teeth and the "0 flagged" verdict above is
#     meaningful, not rigged. If the control is NOT flagged, the run FAILS.
# --------------------------------------------------------------------------
echo "== negative control (detector self-test) =="
CONTROL_REPORT="$WORKDIR/control.json"
CONTROL_LOG="$WORKDIR/control.log"
"$GFW_BOX" relay --listen 127.0.0.1:9500 --upstream "$SERVER_HOST:$SERVER_PORT" \
  --profile perfect --report "$CONTROL_REPORT" \
  --role control --capture "$WORKDIR/control.capture.json" >"$CONTROL_LOG" 2>&1 &
CONTROL_BOX_PID="$!"; PIDS+=("$CONTROL_BOX_PID")
wait_for_log "$CONTROL_LOG" "gfw-box relay listening" 10 || FAIL=1
# 2 rounds x 4 flavours = 8 known-bad flows: random-not-TLS + plaintext + a
# TLS-framed high-entropy body (ONLY the entropy classifier catches it) for the
# simple analyzer's two teeth-paths, plus a well-formed blocklisted-SNI
# ClientHello that the STRONG replay pipeline blocks deterministically.
"$GFW_BOX" adversary --target 127.0.0.1:9500 --rounds 2 >>"$CONTROL_LOG" 2>&1 || true
kill -TERM "$CONTROL_BOX_PID" 2>/dev/null || true
wait "$CONTROL_BOX_PID" 2>/dev/null || true
if [ -f "$CONTROL_REPORT" ]; then
  CFLAG=$(python3 -c "import json;print(json.load(open('$CONTROL_REPORT'))['flagged_flows'])" 2>/dev/null || echo 0)
  echo "   control flagged $CFLAG known-bad flow(s) (detector self-test)"
fi

# --------------------------------------------------------------------------
# 5. Active differential probe (direct to server, A/B vs reference origin).
#    A missing probe report is a real gap, not a free pass: mark FAIL.
# --------------------------------------------------------------------------
PROBE_REPORT="$WORKDIR/probe.json"
"$GFW_BOX" probe --server "$SERVER_HOST:$SERVER_PORT" \
  --reference "$FALLBACK_HOST:$FALLBACK_PORT" --sni "$FALLBACK_HOST" \
  --report "$PROBE_REPORT" >"$WORKDIR/probe.log" 2>&1 || true
if [ ! -f "$PROBE_REPORT" ]; then
  echo "   !! active probe produced no report"; FAIL=1
fi

# --------------------------------------------------------------------------
# 6. Assemble the verdict
# --------------------------------------------------------------------------
# Pass EVERY per-profile box report so the verdict aggregates all profiles.
# Exclude the *.capture.json files (different schema, consumed by the strong
# replay test, not labreport).
BOX_ARG=()
for BR in "$WORKDIR"/box-*.json; do
  case "$BR" in
    *.capture.json) continue ;;
  esac
  [ -f "$BR" ] && BOX_ARG+=(--box-report "$BR")
done
PROBE_ARG=()
[ -f "$PROBE_REPORT" ] && PROBE_ARG=(--probe "$PROBE_REPORT")
CONTROL_ARG=()
[ -f "$CONTROL_REPORT" ] && CONTROL_ARG=(--control-report "$CONTROL_REPORT")

echo "== verdict =="
if "$LABREPORT" --transport "$TRANSPORT" "${SCEN_ARGS[@]}" \
    "${PROBE_ARG[@]}" "${BOX_ARG[@]}" "${CONTROL_ARG[@]}" --out "$WORKDIR/lab-report.json"; then
  LAB_PASS=0
else
  LAB_PASS=1
fi

echo "== artifacts in $WORKDIR =="
ls -1 "$WORKDIR"/*.json 2>/dev/null | sed 's/^/   /'

if [ "$FAIL" -ne 0 ] || [ "$LAB_PASS" -ne 0 ]; then
  echo "RESULT: FAIL"
  exit 1
fi
echo "RESULT: PASS"
exit 0
