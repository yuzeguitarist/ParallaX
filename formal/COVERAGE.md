# Coverage ledger

This is the ceiling. It is not a proof.

`python3 formal/plx_formal.py check` exhausts the finite control machines in
`formal/plx_formal.py` and checks that this list names every `src/**/*.rs`
file. It does not prove the repository character by character. A whole-program
proof would have to include X25519, ML-KEM, ML-DSA, AEAD, HMAC, HKDF, the
operating system, clocks, the network, and unbounded byte strings. Those
domains are not a finite state vector of a few hundred states, so they are not
in this checker. Kani proofs that do exist stay in the Kani workflow; they are
not on this fast path.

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
| `src/bursts.rs` | not-exhaustive | random choice among recorded record lengths; tests check that every write fits its records within the padding budget |
| `src/cli.rs` | not-exhaustive | argv parsing and filesystem paths |
| `src/client/initial_payload.rs` | not-exhaustive | first-record bytes and socket deadlines |
| `src/client/local.rs` | not-exhaustive | application-side stream adapters over sockets and embedder byte streams |
| `src/client/mod.rs` | not-exhaustive | module wiring |
| `src/client/runtime.rs` | bounded-elsewhere | Kani checks mux activation and bounded tail append arithmetic. ParallaXSession covers control order; ParallaXIdentityChunks covers bounded PX1I caller metadata, completion/verification/CONNECT gates, and establishment failure outcomes. TCP I/O is not proved |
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
| `src/crypto/pool.rs` | not-exhaustive | production worker queue and lifecycle are exercised under bounded Loom/Shuttle schedules; arbitrary closures, OS threads and all schedules are not proved |
| `src/crypto/replay.rs` | bounded-elsewhere | Kani checks post-HMAC digest copying and wiping. ParallaXReplay is the in-memory stage_insert order for one slot; ParallaXSession separates early pending admission refusal/splice from the late data-proof commit refusal/close. The journal MAC and disk are not proved |
| `src/crypto/session.rs` | bounded-elsewhere | Kani proves nonce injectivity in the sequence. AEAD and HKDF bytes are not enumerated. ParallaXSession anchors the degenerate-secret check; ParallaXRecords covers a three-sequence reservation window and permanent poison across fresh-key rekey |
| `src/crypto/slh.rs` | not-exhaustive | SLH-DSA-SHA2-256f provider adapter, signing randomness, and signature bytes |
| `src/embed.rs` | not-exhaustive | embedding API over the client runtime: in-memory profiles, byte counting, and sockets the host owns |
| `src/fingerprint/http2.rs` | not-exhaustive | HTTP/2 frame bytes |
| `src/fingerprint/mod.rs` | not-exhaustive | module wiring |
| `src/handshake/client.rs` | not-exhaustive | ParallaXSession rekey order only; records and crypto calls do the rest |
| `src/handshake/mod.rs` | not-exhaustive | module wiring |
| `src/handshake/queue_heap.rs` | not-exhaustive | one process-wide semaphore charge per queued mux payload; heap size, waiting order, and OS memory are not proved |
| `src/handshake/server.rs` | bounded-elsewhere | Kani checks mux receipt claims, bounded tail append and the server record budget. ParallaXSession and ParallaXInbound cover control slices. ParallaXMux covers two TCP streams under capacity one/two, half-close, asynchronous cancellation, local setup failure, and sibling isolation; sockets, scheduler liveness, and arbitrary stream counts are not proved |
| `src/handshake/source_limit.rs` | not-exhaustive | ParallaXSources covers bounded permit admission/release, per-source caps, and the IPv6 /48 aggregate ceiling; timed eviction, arbitrary IP maps, and OS scheduling are not proved |
| `src/handshake/transcript.rs` | not-exhaustive | transcript hash bytes |
| `src/lib.rs` | not-exhaustive | crate root |
| `src/main.rs` | not-exhaustive | process entry and async runtime |
| `src/netmatrix.rs` | not-exhaustive | live network measurements |
| `src/probe.rs` | not-exhaustive | external reachability probe over sockets and clocks |
| `src/process_hardening.rs` | not-exhaustive | OS sandbox, rlimits, and procfs |
| `src/protocol/command.rs` | not-exhaustive | command codecs over unbounded records. ParallaXFragments covers all partitions of 1..3-byte PX1F payloads, two frames, and abstract reject classes; arbitrary bytes and PX1I caller reassembly are not proved |
| `src/protocol/data.rs` | bounded-elsewhere | Kani checks record capacity, nonce-budget reservation, and poisoned-state rejection. ParallaXRecords covers parallel seal reservation, failure poison, and publication control; AEAD bodies and arbitrary record batches are not proved |
| `src/protocol/mod.rs` | not-exhaustive | module wiring |
| `src/protocol/mux_records.rs` | bounded-elsewhere | Kani checks that a frame cursor consumes exactly what it takes and that Data pieces stay positive and bounded. Whole batches are covered by a randomized round-trip test, not a proof |
| `src/runtime_guard.rs` | not-exhaustive | OS user, group, and process role |
| `src/secret_store.rs` | not-exhaustive | sealed secret files and the OS keystore |
| `src/speed.rs` | not-exhaustive | timed byte transfer |
| `src/tls/client_hello.rs` | not-exhaustive | ClientHello byte parser |
| `src/tls/mod.rs` | not-exhaustive | module wiring |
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
| `src/util/fs.rs` | not-exhaustive | OS file opening flags and filesystem metadata checks |
| `src/util/hex.rs` | not-exhaustive | hex encoding of arbitrary bytes |
| `src/util/mod.rs` | not-exhaustive | module wiring |
| `src/util/wipe.rs` | not-exhaustive | clearing of plaintext buffers of any length |
