# Coverage ledger

This is the ceiling. It is not a proof.

`python3 formal/plx_formal.py check` exhausts the finite control machines in
`formal/plx_formal.py`, classifies every QUIC first byte and every PX1P status
byte, and checks that this list names every `src/**/*.rs` file. It does not
prove the repository character by character. A whole-program proof would have
to include X25519, ML-KEM, ML-DSA, AEAD, HMAC, HKDF, the operating system,
clocks, the network, and unbounded byte strings. Those domains are not a
finite state vector of a few hundred states, so they are not in this checker.
Kani proofs that do exist stay in the Kani workflow; they are not on this
fast path.

A row is one of:

| Class | Meaning |
| --- | --- |
| `exhaustive` | The named machine is the whole behavior of that file. Nothing here qualifies: every file also contains bytes, I/O, or crypto the machines do not see. |
| `bounded-elsewhere` | A `#[kani::proof]` in that file covers a bounded property. The rest of the file is not that proof. |
| `not-exhaustive` | Not exhaustively checkable here, for the reason in the last column. A machine name means that file's control slice is one of the machines above; the rest of the file is not. |

A new `src/**/*.rs` file fails `check` until it is added here.

| File | Class | Why |
| --- | --- | --- |
| `src/bench.rs` | not-exhaustive | benchmark timings and generated payloads |
| `src/bin/plx.rs` | not-exhaustive | process entrypoint |
| `src/cli.rs` | not-exhaustive | argv parsing and filesystem paths |
| `src/client/initial_payload.rs` | not-exhaustive | first-record bytes and socket deadlines |
| `src/client/local.rs` | not-exhaustive | application-side stream adapters over sockets and embedder byte streams |
| `src/client/mod.rs` | not-exhaustive | module wiring |
| `src/client/runtime.rs` | bounded-elsewhere | Kani checks mux activation and bounded tail append arithmetic. ParallaXSession and ParallaXZeroRtt cover control order; ParallaXIdentityChunks covers bounded PX1I caller metadata, completion/verification/CONNECT gates, and establishment failure outcomes. TCP and QUIC I/O are not proved |
| `src/client/runtime_security_tests.rs` | not-exhaustive | test-only security regression suite for client runtime validation, teardown, and authenticated EOF |
| `src/client/socks.rs` | not-exhaustive | SOCKS byte parser and sockets |
| `src/concurrency.rs` | not-exhaustive | std synchronization facade; isolated Loom/Shuttle builds substitute instrumented primitives, not a whole-program OS model |
| `src/config.rs` | not-exhaustive | config files, secrets, and OS paths |
| `src/crypto/auth.rs` | not-exhaustive | PSK, HMAC, and X25519 shared-secret bytes |
| `src/crypto/frodo.rs` | not-exhaustive | FrodoKEM-1344-AES provider adapter, randomness, and serialized key and ciphertext bytes |
| `src/crypto/identity.rs` | not-exhaustive | ML-DSA-87 and SLH-DSA-SHA2-256f identity-proof bytes |
| `src/crypto/mldsa/fips202.rs` | bounded-elsewhere | Kani checks fixed-rate SHAKE buffer reads and wiping; it does not prove the SHAKE cryptographic function |
| `src/crypto/mldsa/mod.rs` | not-exhaustive | ML-DSA-87 scheme assembly |
| `src/crypto/mldsa/ntt.rs` | not-exhaustive | NTT over polynomial coefficients |
| `src/crypto/mldsa/packing.rs` | not-exhaustive | public-key, secret-key, and signature byte packing |
| `src/crypto/mldsa/params.rs` | not-exhaustive | ML-DSA parameter constants |
| `src/crypto/mldsa/poly.rs` | not-exhaustive | polynomial arithmetic |
| `src/crypto/mldsa/polyvec.rs` | not-exhaustive | vector and matrix arithmetic |
| `src/crypto/mldsa/reduce.rs` | not-exhaustive | modular reduction |
| `src/crypto/mldsa/rounding.rs` | not-exhaustive | coefficient rounding and hints |
| `src/crypto/mldsa/sign.rs` | not-exhaustive | keygen, sign, and verify, including randomness |
| `src/crypto/mod.rs` | not-exhaustive | module wiring |
| `src/crypto/parallel.rs` | not-exhaustive | thread pool and AEAD fan-out |
| `src/crypto/pq.rs` | not-exhaustive | KEM encapsulation and hybrid combiner bytes. ParallaXSession anchors the all-zero X25519 reject in hybrid_sandwich_rekey |
| `src/crypto/quic_marker.rs` | not-exhaustive | ParallaXSplice consumes valid/replayed/rejected marker outcomes at the UDP routing fork; the HMAC and ClientHello.random byte encoding are not proved |
| `src/crypto/pool.rs` | not-exhaustive | production worker queue and lifecycle are exercised under bounded Loom/Shuttle schedules; arbitrary closures, OS threads and all schedules are not proved |
| `src/crypto/replay.rs` | bounded-elsewhere | Kani checks post-HMAC digest copying and wiping. ParallaXReplay is the in-memory stage_insert order for one slot; ParallaXSession separates early pending admission refusal/splice from the late data-proof commit refusal/close. The journal MAC and disk are not proved |
| `src/crypto/session.rs` | bounded-elsewhere | Kani proves nonce injectivity in the sequence and substream HKDF-info injectivity in the stream id. AEAD and HKDF bytes are not enumerated. ParallaXSession anchors the degenerate-secret check; ParallaXRecords covers a three-sequence reservation window and permanent poison across fresh-key rekey |
| `src/crypto/slh.rs` | not-exhaustive | SLH-DSA-SHA2-256f provider adapter, signing randomness, and signature bytes |
| `src/embed.rs` | not-exhaustive | embedding API over the client runtime: in-memory profiles, byte counting, and sockets the host owns |
| `src/fingerprint/http2.rs` | not-exhaustive | HTTP/2 frame bytes |
| `src/fingerprint/http3.rs` | not-exhaustive | HTTP/3 and QPACK bytes |
| `src/fingerprint/mod.rs` | not-exhaustive | module wiring |
| `src/handshake/client.rs` | not-exhaustive | ParallaXSession rekey order only; records and crypto calls do the rest |
| `src/handshake/mod.rs` | not-exhaustive | module wiring |
| `src/handshake/server.rs` | bounded-elsewhere | Kani checks mux receipt claims, bounded tail append and record-planning arithmetic. ParallaXSession, ParallaXInbound, and the ParallaXProbe retention gate cover control slices. ParallaXMux covers two TCP streams under capacity one/two, half-close, asynchronous cancellation, local setup failure, and sibling isolation; sockets, scheduler liveness, and arbitrary stream counts are not proved |
| `src/handshake/source_limit.rs` | not-exhaustive | ParallaXSources covers bounded permit admission/release, per-source caps, and the IPv6 /48 aggregate ceiling; timed eviction, arbitrary IP maps, and OS scheduling are not proved |
| `src/handshake/transcript.rs` | not-exhaustive | transcript hash bytes |
| `src/lib.rs` | not-exhaustive | crate root |
| `src/main.rs` | not-exhaustive | process entry and async runtime |
| `src/netmatrix.rs` | not-exhaustive | live network measurements |
| `src/probe.rs` | not-exhaustive | external reachability probe over sockets and clocks; not the UDP probe machine |
| `src/process_hardening.rs` | not-exhaustive | OS sandbox, rlimits, and procfs |
| `src/protocol/command.rs` | not-exhaustive | command codecs over unbounded records. The PX1P status byte is exhausted by check_probe_status_bytes for ParallaXProbe. ParallaXFragments covers all partitions of 1..3-byte PX1F payloads, two frames, and abstract reject classes; arbitrary bytes and PX1I caller reassembly are not proved |
| `src/protocol/data.rs` | bounded-elsewhere | Kani checks record capacity, nonce-budget reservation, and poisoned-state rejection. ParallaXRecords covers parallel seal reservation, failure poison, and publication control; AEAD bodies and arbitrary record batches are not proved |
| `src/protocol/mod.rs` | not-exhaustive | module wiring |
| `src/runtime_guard.rs` | not-exhaustive | OS user, group, and process role |
| `src/secret_store.rs` | not-exhaustive | sealed secret files and the OS keystore |
| `src/speed.rs` | not-exhaustive | timed byte transfer |
| `src/tls/client_hello.rs` | not-exhaustive | ClientHello byte parser |
| `src/tls/mod.rs` | not-exhaustive | module wiring |
| `src/tls/quic/client_hello.rs` | not-exhaustive | ClientHello construction bytes |
| `src/tls/quic/handshake.rs` | not-exhaustive | ParallaXQuic read order and ParallaXKeys client install order; handshake transcripts are bytes |
| `src/tls/quic/keys.rs` | not-exhaustive | AEAD and header-protection bytes |
| `src/tls/quic/mod.rs` | not-exhaustive | TLS driver glue and module wiring |
| `src/tls/quic/schedule.rs` | not-exhaustive | HKDF key-schedule bytes |
| `src/tls/quic/server.rs` | not-exhaustive | ParallaXQuic, ParallaXKeys, and the ParallaXZeroRtt binder-then-guard order; certificate and key bytes are not |
| `src/tls/quic/suite.rs` | not-exhaustive | cipher-suite identifiers and HKDF |
| `src/tls/quic/ticket.rs` | not-exhaustive | STEK-sealed ticket bytes |
| `src/tls/quic/verify.rs` | not-exhaustive | certificate-chain bytes |
| `src/tls/record.rs` | not-exhaustive | TLS record framing bytes |
| `src/tls/safari27.rs` | bounded-elsewhere | Kani checks bounded post-handshake prefixes, KeyUpdate framing and minimal ticket vectors; Safari templates and the full TLS handshake are not proved |
| `src/tls/safari_shape.rs` | not-exhaustive | ClientHello shape bytes |
| `src/tls/server_hello.rs` | not-exhaustive | ServerHello byte parser |
| `src/traffic.rs` | bounded-elsewhere | Kani proves the padding-length parser does not panic for every input up to 8 bytes. Cover-traffic sampling uses OS randomness |
| `src/transport/leg.rs` | not-exhaustive | socket reads and writes of records |
| `src/transport/mod.rs` | not-exhaustive | module wiring |
| `src/transport/fd_budget.rs` | not-exhaustive | atomic reservation and RAII release use bounded Loom/Shuttle models; process-wide FD ownership and OS limits are not proved |
| `src/transport/tcp.rs` | not-exhaustive | TCP sockets and timeouts |
| `src/transport/window.rs` | not-exhaustive | record framing in a receive window over an unbounded byte stream |
| `src/transport/udp/auth.rs` | not-exhaustive | exporter-bound HMAC token |
| `src/transport/udp/endpoint.rs` | not-exhaustive | UDP socket setup |
| `src/transport/udp/h3.rs` | not-exhaustive | HTTP/3 stream I/O |
| `src/transport/udp/marker_replay.rs` | not-exhaustive | persistent marker-nonce set on disk; the nonce space is not a tiny vector |
| `src/transport/udp/mod.rs` | not-exhaustive | module wiring |
| `src/transport/udp/probe.rs` | not-exhaustive | ParallaXProbe classification only; the HMAC and the socket round-trip are not |
| `src/transport/udp/quic/congestion.rs` | not-exhaustive | ParallaXBbr is the mode graph only; cwnd, bandwidth, and RTT samples are unbounded |
| `src/transport/udp/quic/conn.rs` | bounded-elsewhere | Kani checks frame admission, ACK arithmetic, key-phase transitions and exhausted-close handling. ParallaXClose is the close and drain control only; packets, timers, and streams are not proved |
| `src/transport/udp/quic/endpoint.rs` | not-exhaustive | ParallaXSplice covers the buffer-decide terminate/splice/drop fork, preplanted-splice override, and splice admission budget; the asynchronous disk-backed marker-persistence wait (`persisting` generation gate) is checked by source-correspondence and Rust unit tests rather than model-checked in ParallaXSplice; async UDP I/O, arbitrary datagrams, and unbounded flow counts are not proved |
| `src/transport/udp/quic/frame.rs` | not-exhaustive | frame codec over unbounded payloads |
| `src/transport/udp/quic/mod.rs` | not-exhaustive | module wiring |
| `src/transport/udp/quic/mux.rs` | not-exhaustive | per-substream key derivation |
| `src/transport/udp/quic/netsim.rs` | not-exhaustive | simulated network scheduler with an unbounded event queue |
| `src/transport/udp/quic/offload.rs` | not-exhaustive | Linux GSO and GRO socket options |
| `src/transport/udp/quic/pacer.rs` | not-exhaustive | pacing uses clocks and byte rates |
| `src/transport/udp/quic/packet.rs` | not-exhaustive | ParallaXPacket plus every first-byte value; connection IDs and packet numbers are not |
| `src/transport/udp/quic/pmtud.rs` | not-exhaustive | DPLPMTUD search over MTU integers and loss counters; unit-tested in Rust, not encoded here |
| `src/transport/udp/quic/recovery.rs` | not-exhaustive | RTT samples and loss detection over time |
| `src/transport/udp/quic/spaces.rs` | bounded-elsewhere | Kani checks packet-number allocation and bounded replay-range state preservation; the complete packet-number history is not proved |
| `src/transport/udp/quic/splice.rs` | not-exhaustive | UDP splice to the camouflage origin |
| `src/transport/udp/quic/transport_params.rs` | bounded-elsewhere | Kani checks selected single-parameter decodes with bounded value bytes; arbitrary parameter streams are not proved |
| `src/transport/udp/quic/varint.rs` | not-exhaustive | variable-length integers cover 2^62 values |
| `src/transport/udp/stable.rs` | not-exhaustive | ParallaXSplice covers registered/expired/invalid offer-DCID handoff outcomes; stable carrier sockets, cancellation timing, and task scheduling are not proved |
| `src/transport/udp/zero_rtt.rs` | not-exhaustive | ParallaXZeroRtt guard outcomes only; the cache stores ticket bytes on disk |
| `src/util/fs.rs` | not-exhaustive | OS file opening flags and filesystem metadata checks |
| `src/util/hex.rs` | not-exhaustive | hex encoding of arbitrary bytes |
| `src/util/mod.rs` | not-exhaustive | module wiring |
| `src/util/wipe.rs` | not-exhaustive | clearing of plaintext buffers of any length |
