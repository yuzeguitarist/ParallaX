# QUIC Fast Plane (Experimental UDP Transport)

> Navigation: [Index](README.md) | [Transport Layer](Transport-Layer.md) | [QUIC Origin-Splice & Active-Probing Resistance](QUIC-Origin-Splice-&-Active-Probing-Resistance.md) | [HTTP/3 Fingerprint Façade](HTTP-3-Fingerprint-Facade.md) | [GFW Simulator & QUIC Research](<GFW-Simulator-&-QUIC-Research.md>)

## Status

The UDP/QUIC fast plane is **experimental and off by default**. With
`[udp].enabled = false` (the default) every code path stays byte-identical to
TCP-only and this whole subsystem is inert. Enabling it requires `enabled = true`
on **both** ends with matched binaries. The QUIC client already emits a Safari-26
H3-shaped ClientHello by default, but the plane is **not yet a production-ready,
censorship-resistant operator mode** — it is for throughput experimentation. There
is no `--quic` CLI flag; the plane is configured only through the `[udp]` table in
[Configuration Reference](Configuration-Reference.md).

This page documents how the plane is built. For why TCP remains the default and
only fingerprint-hardened transport, see [Transport Layer](Transport-Layer.md).

## What it is

A clean-room, `quinn`-free QUIC stack (`src/transport/udp/quic/`) built directly
from RFC 9000 (transport), RFC 9001 (TLS), and RFC 9002 (loss recovery), carrying
single-Connect relays over a reliable bidirectional QUIC stream, mux-over-QUIC
substreams as separate H3-shaped request bidis, and `plx speed`'s optional QUIC
transport run. The vendored `quinn` + `quinn-proto` fork it replaced is gone from
the dependency tree (Phase 2 of de-vendoring); each module carries its own RFC
round-trip / KAT tests.

When the plane is active, the relay is wrapped in the same `Leg` abstraction
(`src/transport/leg.rs`) that unifies TCP and QUIC stream carriers, so the rest of
the relay machinery does not care which transport it rides on.

## Module map

| Area | Code | Responsibility |
|---|---|---|
| Endpoint / HTTP-3 face | `src/transport/udp/endpoint.rs`, `src/transport/udp/h3.rs` | QUIC connection, the H3 control + QPACK encoder uni streams, and request bidis for the reachability probe, single-Connect relay, mux substreams, and speed run. |
| Happy-Eyeballs probe | `src/transport/udp/probe.rs` | Decide UDP reachability before committing, with a TCP-only fallback on timeout. |
| Stable-:443 carrier | `src/transport/udp/stable.rs` | Process-wide shared endpoint that marker-terminates authenticated clients, splices everything else to the origin, and routes accepted connections back to their session by DCID. |
| Exporter-bound auth | `src/transport/udp/auth.rs` | RFC 5705 keying-material export backing the UDP auth token. |
| 0-RTT resumption | `src/transport/udp/zero_rtt.rs` | Single-use replay guard paired with a fresh ticket-encryption key for each running server carrier. |
| Origin-splice marker replay | `src/transport/udp/marker_replay.rs` | Single-use guard in memory with asynchronous persistence for the origin-splice marker. |
| QUIC transport core | `src/transport/udp/quic/` | Hand-written packet/frame codec, packet-number spaces, loss recovery, congestion control, stream mux, and the splice path. |
| QUIC-side TLS 1.3 | `src/tls/quic/` | Hand-written QUIC TLS handshake, key schedule, transcript, ClientHello, and certificate verification. |
| Packet and header protection | `src/tls/quic/keys.rs` | AWS-LC packet AEAD and RFC 9001 header protection for AES-128, AES-256, and ChaCha20. |

## QUIC transport core (`src/transport/udp/quic/`)

| Module | Owns |
|---|---|
| `mod.rs`, `conn.rs`, `endpoint.rs` | Connection state machine and endpoint driver. |
| `packet.rs`, `frame.rs`, `varint.rs` | Long/short header packets, frame encode/decode, QUIC varints. |
| `spaces.rs` | Initial / Handshake / Application packet-number spaces and ACK tracking. |
| `recovery.rs` | RFC 9002 loss detection, PTO, and retransmission. |
| `congestion.rs` | BBR-style congestion control (the safe default). |
| `mux.rs` | Multiplexes the relay over native QUIC streams (mux-over-QUIC). |
| `splice.rs` | Origin-splice decision and verbatim relay of non-ParallaX Initials. |
| `transport_params.rs` | QUIC transport parameters (the Safari-shaped set; client list is the Safari 27.2 id set, ascending but rotated to a random, Safari-weighted start per connection, with `max_idle_timeout` = 300 s and no vendor id; the server grants the client 2 bidi streams). |
| `netsim.rs` | Deterministic loss/reorder network simulator used by transport tests. |

### Congestion control

The live default is **BBR-style** congestion control (`congestion.rs`), pacing
output rather than relying on a loss-triggered window collapse. The
config-selectable `"brutal"` controller (Hysteria-style fixed-rate) and the FEC
profiles are **RESERVED** (Phase 3) — parsed and validated but not yet honored;
see the `[udp]` table in [Configuration Reference](Configuration-Reference.md).

During Startup, acknowledgments for the tail of a flight can raise an existing
bandwidth estimate even after the send queue empties. The controller caps these
samples by the previous pacing rate and the highest normal Startup sample times
the Startup gain. Only normal samples advance the bandwidth rounds or raise the
independent cap.

### Mux over QUIC

When the mux relay is active, it is multiplexed over native QUIC streams rather
than tunneled inside a single stream. Business connections open as bidirectional
QUIC streams carrying H3 request HEADERS, so the stream-open pattern stays
H3-shaped rather than exposing a ParallaX-specific framing. Because every
connection first opens and cancels an unused request stream (see
[HTTP/3 Fingerprint Façade](HTTP-3-Fingerprint-Facade.md)), the server grants the
client two bidi streams. The probe uses stream 4. After the authenticated mux
starts, the sender rotates among business streams with data or a FIN ready.
HTTP/3 control and negotiation streams keep priority.

Flow-control credit is released for every byte charged to the connection window,
including bytes of a stream that was reset (counted once) or a receive half dropped
unread (e.g. a substream rejected at the per-connection cap); otherwise a few
rejected or reset streams could fill the 16 MiB window and wedge the session.
The receive side replenishes credit in 256 KiB increments. With a measured RTT
of at least 100 ms, an authenticated endpoint can grow the receive window from
2 MiB to 4 MiB on one eligible stream per connection after consuming 1 MiB of
its data. One eligible send stream can buffer up to 4 MiB within the connection
backlog cap. Its larger allocation is returned on full acknowledgment, reset or
retirement. The embedded `Constrained` client keeps 2 MiB limits in both
directions. The sender releases write capacity as soon as ACKs cover the
buffered prefix.

A mux Open has one deadline for request HEADERS, the first sealed record and
response HEADERS. After queuing Open on the authenticated bidi, a client with
cover traffic disabled can send one batch of up to 32 KiB while waiting for
response HEADERS. Normal upload resumes once the response is accepted, so short
requests can reach the target without waiting for a separate return trip.

After the authenticated mux send queue drains, the pacer can bank up to ten
packet intervals for the next burst. Queued work blocked by flow control or
by the congestion window does not count as idle. The congestion window
still applies to every data packet.

The connection timer can end an authenticated QUIC relay
when a business stream has data outstanding, three PTOs have gone unanswered,
and both the backlog and authenticated receive silence are at least three
seconds old. The timer also gives the first acknowledgment-eliciting
transmission after two seconds of silence a full base PTO to get a response.
If transport backoff leaves no fresh transmission and the next regular PTO
would miss the stall deadline, the connection can send one PING within its
congestion window after the grace plus one base PTO.
If the peer ends the parked TCP control connection, the receiving side can end
its affected relay too. Affected requests fail without replay.

A confirmed local UDP stall sends new sessions to TCP during the 30-second
circuit-breaker interval. With recent client activity, the mux pool can try one
authenticated QUIC recovery while a TCP session is available. The recovered
QUIC session takes new byte streams and existing TCP streams continue.

## Connection lifecycle

1. **Probe (client).** The client runs a Happy-Eyeballs UDP reachability probe
   (`probe.rs`). One deadline covers the QUIC handshake, probe exchange, and
   HTTP/3 setup. The client clamps six times the observed TCP control-plane RTT
   between `probe_timeout_ms` and `1.75 × probe_timeout_ms`. On failure the
   client sends the authenticated outcome on TCP, and the server can start the
   TCP relay immediately. The entire client establishment, including TCP
   authentication, has a separate 15-second deadline.
2. **Carrier (server).** A process-wide shared QUIC endpoint listens on the
   configured service port, typically `443` (`stable.rs`). The first Initial flight decides the
   connection's fate: an authenticated ParallaX client (valid + fresh origin-splice
   marker in `ClientHello.random`) is terminated locally; everything else is
   spliced byte-for-byte to the real origin. See
   [QUIC Origin-Splice & Active-Probing Resistance](QUIC-Origin-Splice-&-Active-Probing-Resistance.md).
3. **Handshake.** The hand-written QUIC TLS 1.3 engine (`src/tls/quic/`) completes
   the handshake, emitting a Safari-26 H3-shaped ClientHello and the H3 SETTINGS /
   control-stream flight. Accepted connections are routed back to their waiting
   session by Destination Connection ID. The first-Initial DCID is the first 8
   bytes of the session `offer_id` (`OFFER_DCID_LEN = 8`, Safari's length; a 16-byte
   DCID would be visible to any observer since Initial keys are public). The
   ClientHello is cut 999 + rest across Initials, and an ACK-only client Initial is
   padded to 1200 and held until the ServerHello is complete, so a multi-datagram
   server Initial flight draws one ACK as Safari sends. The exporter-bound token
   below still uses the full 16-byte `offer_id`.
4. **Auth.** The client proves itself with an exporter-bound UDP auth token
   (`auth.rs`) derived from RFC 5705 keying material, so the token is bound to that
   specific TLS session and cannot be transplanted.
5. **Relay / evidence.** Single-Connect relays, mux-over-QUIC substreams, and
   `plx speed`'s optional QUIC run are carried over reliable QUIC streams behind
   the `Leg` abstraction, unified with the TCP path.

## Resumption (0-RTT)

The server issues early-data tickets and accepts early data only while its
ticket encryption key and replay guard are both active. The key is generated
with OS randomness for each running carrier. A replayed ticket, a ticket from a
previous server run or a different instance, and a disabled replay guard all
lead to a full 1-RTT handshake. Each client runtime owns its own cached ticket,
discards it at expiry, and removes it when offering it for resumption.

Early data carries the H3 setup and probe challenge. Relay activation waits for
the 1-RTT exporter-bound probe and authorization on the authenticated TCP
control connection. After the first authenticated, newly accepted 1-RTT packet,
the server drops the early-data receive keys. [QUIC TLS and key retirement](../SPEC.md#128-quic-0-rtt-resumption-optional)

## Configuration

All knobs live in `[udp]` (see [Configuration Reference](Configuration-Reference.md)).
LIVE today: `enabled`, `probe_timeout_ms`, `max_udp_payload_bytes`,
`send_buffer_bytes`, `recv_buffer_bytes`. The
congestion-control (`cc`, `brutal_*`, `fec_profile`) and dropped Phase-2 camouflage
knobs (`port_hop`, `masque_front`, `ech`) are RESERVED no-ops that log a startup
warning if set.

Native QUIC mux substreams use ChaCha20-Poly1305. An explicit `data_aead =
"aes-256-gcm"` is incompatible with enabling this fast plane on either peer.

`max_udp_payload_bytes` caps the datagram size the carrier reads in one recv (and
the origin-splice relay buffer); unset keeps the conservative `2048` default, and
the value must stay in `1200..=65527` so a legal RFC 9000 §14.1 Initial is always
receivable.

## Validation

- QUIC transport invariants and codec round-trips: unit tests under
  `src/transport/udp/quic/` (each module carries its own RFC KAT / round-trip
  tests).
- Deterministic loss/reorder behavior: the `netsim.rs` simulator.
- Matched TCP and QUIC throughput with Linux packet-layer impairment:
  `sudo RTT_MS=150 RATE_MBIT=100 LOSS_PERCENT=0.5 bash scripts/netem-bdp-bench.sh`.
  The report requires both transport runs and records the router queue and
  endpoint UDP counters.
- Origin-splice and marker behavior:
  [QUIC Origin-Splice & Active-Probing Resistance](QUIC-Origin-Splice-&-Active-Probing-Resistance.md).
- Adversary / detector context:
  [GFW Simulator & QUIC Research](<GFW-Simulator-&-QUIC-Research.md>).

## Drift risks

This subsystem is under active development and pre-production gated. Treat the
"experimental, off by default, not production-ready" framing as load-bearing: do
not document the plane as a production transport. When the `[udp]` LIVE/RESERVED
split, the congestion controller, or the Safari-26 ClientHello shape changes,
update this page together with [Configuration Reference](Configuration-Reference.md),
[Transport Layer](Transport-Layer.md), and the
[Documentation Metadata & Search Graph](Documentation-Metadata-Search-Graph.md).
