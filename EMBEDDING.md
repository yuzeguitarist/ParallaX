# Embedding ParallaX

`parallax::embed` runs the ParallaX client inside another process: an iOS or
macOS packet tunnel, a desktop TUN engine, a test harness. It is the same client
the CLI runs (same handshake, same mux sessions, same frames and records on the
wire) without the parts that belong to the CLI process: the SOCKS5 listener,
config files, process hardening, logging setup, and the Tokio runtime.

The host keeps everything it already owns. It accepts application flows itself
(for example from a userspace TCP/IP stack behind `utun`) and hands each one to
the client as a pair of byte-stream halves, or as a datagram flow.

This file is the contract between this crate and its embedders. The Apple client
builds against it; `scripts/check-apple.sh` and `tests/embed_contract.rs` keep
it true.

## 1. API (version 13)

```rust
use parallax::embed::{Client, ClientOptions, ClientProfile, MemoryProfile, Target};

let profile = ClientProfile::from_toml_str(&client_toml)?;  // inline secrets only
let client = Client::start(
    profile,
    ClientOptions::default()
        .with_memory(MemoryProfile::Constrained)
        .with_cert_verifier(platform_verifier),             // required on iOS
)?;                                                          // inside a Tokio runtime

let report = client.relay_tcp(Target::Domain(host, 443), read_half, write_half).await?;
let mut udp = client.open_udp(Target::Ip(dns_server)).await?;  // PX1A, SPEC §6.7
udp.send(&query)?;
let len = udp.recv(&mut buf).await?;

client.network_changed();   // Wi-Fi <-> cellular, interface lost
client.shutdown();          // or drop the last clone
```

For Absolute, the host loads the independently provisioned TOML package from
its own secret store and passes it alongside the client TOML.

```rust
let profile = ClientProfile::from_toml_str_with_absolute_key(&client_toml, &key_toml)?;
```

| Item | Contract |
| --- | --- |
| `API_VERSION: u32` | `13`. See §9. |
| `ClientProfile::from_toml_str(&str)` | Parses a Standard or Fortress client profile. The regular PSK must be inline and decode to 32–4096 bytes. `file`/`env`/`sealed` references for it are rejected (`ConfigError::EmbeddedSecretReference`). `client.listen` may be omitted. `client.pq_mode` defaults to `standard` and accepts `fortress`. The aliases `legacy` and `frodo` map to those tiers. The server must use the same tier. Accessors are `server_addr()`, `sni()`, `max_concurrent_streams()`, `pq_mode()` (the tier, as `PqMode`), and `data_aead()` (the cipher pin, as `DataAeadPolicy`). `Debug` never renders secrets. |
| `ClientProfile::from_toml_str_with_absolute_key(toml: &str, key_toml: &str)` | Parses an Absolute client profile (`absolute` or `high`) and the separately provisioned in-memory package produced by `plx import-absolute-key`. `toml` contains the inline 32-byte regular PSK and may omit `crypto.absolute_key` or keep the file-reference placeholder from `plx init`. `key_toml` contains the `entropy_source = "physical-trng"` declaration and the base64 `absolute_key` entry. The parser reads only the two supplied strings and performs no filesystem I/O. It rejects a package supplied for another tier, an unmarked package, and weak or identical inputs. The declaration records the operator's assertion about the source. |
| `ClientOptions` | `memory: MemoryProfile` (§4) and `cert_verifier: Option<Arc<dyn ServerCertVerifier>>` (§5). Builders: `with_memory`, `with_cert_verifier`. `#[non_exhaustive]`. |
| `warm_up()` | Optional. Does the cryptography library's one-time setup, about 20 ms of CPU time that the first session build would otherwise spend. Blocks; call it once per process on a thread that may block. |
| `Client::start(profile, options)` | Synchronous, no I/O. Must run inside a Tokio runtime (`EmbedError::NoRuntime` otherwise); any flavor. Spawns one parked warm-keeper task. |
| `Client::relay_tcp(target, read, write)` | Relays one stream until both directions end. Returns `RelayReport { bytes_up, bytes_down }`. On a TCP mux, losing the carrier before the stream's authenticated FIN, stalling mid-record for 25 s, or failing to shut down the local writer within the idle timeout returns a relay error. On stream reset with queued download bytes, a backpressured `LocalWriter` gets at most 2 s total drain grace before `LocalWriter::abort` (continuing the in-flight write without duplicating bytes); `network_changed()` still aborts immediately. Cancel-safe (§6). |
| `Client::open_udp(target)` | Opens a datagram stream over an authenticated TCP mux, including with QUIC enabled (§7). |
| `Client::network_changed()` | Retires every session built on the previous network (§6). Any thread. |
| `Client::shutdown()` / `is_shut_down()` | Ends every task the client started; later calls fail with `EmbedError::Shutdown`. Any thread, idempotent. Dropping the last `Client` clone does the same. |
| `LocalReader` | `AsyncRead + Send + Unpin + 'static` plus `drain_ready(&mut self, buf, filled) -> io::Result<usize>`: append bytes readable *now* without waiting. The default (no-op) is correct; implementing it lets a burst seal as one batch, as the CLI does for sockets. |
| `LocalWriter` | `AsyncWrite + Send + Unpin + 'static` plus two methods with defaults. `abort(self: Box<Self>)` ends the stream abortively (TCP RST). It is called when the server reset the stream or the download failed; a clean end uses `shutdown()`. Default: drop. `direct(&self) -> Option<Box<dyn DirectWriter>>` returns a second handle that accepts bytes without waiting. Default: `None`. |
| `DirectWriter` | `write_now(&mut self, &[u8]) -> usize`: take a prefix of the bytes now and return its length; `0` when the stream is full or over. The relay calls it from the record reader while nothing is queued for the stream, so a payload goes from the decrypted record to the application with one copy, no queue slot, and no task wakeup. Whatever it leaves goes through the queue and the `LocalWriter`, in order. After `abort` or `shutdown` it must take nothing. It must not block: it holds up every stream of the session. |
| `ServerCertVerifier` | `verify(&self, end_entity, intermediates, server_name, now_unix_secs) -> Result<(), String>`, all DER (§5). |
| `UdpAssociation` | `send(&self, &[u8]) -> Result<bool, _>` (never waits; `Ok(false)` = dropped), `recv(&mut self, &mut [u8]) -> Result<usize, _>`, `max_datagram_len()`, `dropped() -> UdpDrops`, `close(self)`. |
| `EmbedError` | `Profile`, `NoRuntime`, `Shutdown`, `UdpUnsupported`, `UdpRefused`, `DatagramTooLarge { max }`, `UdpClosed`, `Relay(ClientRuntimeError)`. `#[non_exhaustive]`. Profile errors report the category, field, or location and omit submitted values. |

Implementations of `LocalReader`/`LocalWriter` ship for Tokio's
`OwnedReadHalf`/`OwnedWriteHalf` (the CLI's own path), `ReadHalf<T>`/`WriteHalf<T>`
(from `tokio::io::split`), and `DuplexStream`.

The CLI's SOCKS5 mux path is now an adapter over the same relay function the
embedding API calls (`client::runtime::relay_mux_stream`), so a change to the
relay is a change to both.

`client.data_aead` accepts `auto` (the default), `aes-256-gcm`, or
`chacha20-poly1305`. An explicit choice requires the server to select that
cipher for inner TCP data. Absolute accepts `auto` and `chacha20-poly1305`.
An AES pin requires `udp.enabled = false` because experimental QUIC substreams
use ChaCha20-Poly1305.

## 2. Runtime and threading

- Call `Client::start` inside a Tokio runtime. A current-thread runtime is fully
  supported and is what the Apple client uses (one data-plane thread).
- Blocking cryptography during session setup runs on Tokio's
  blocking pool. With `MemoryProfile::Constrained` no bulk AEAD work leaves the
  relay's own task: the process-wide AEAD crypto pool is never started.
- `network_changed` and `shutdown` may be called from any thread, including
  threads outside the runtime (an iOS path-monitor queue); they signal
  synchronously and finish their cleanup on the client's runtime.
- The warm-keeper polls every 5 s during the 90 s following demand. New byte
  streams activate this window. In a TCP-only profile, new datagram associations
  activate it as well. Outside the window, the keeper parks. A slot release
  can wake it for local pruning. Established sessions keep their own timers.

## 3. What the embedding path never does

These are process-wide effects that belong to the host. The embedding path must
not perform them; `scripts/check-apple.sh` greps `src/embed.rs` and
`src/client/local.rs` for the APIs behind them.

| Never | Why |
| --- | --- |
| Install a `tracing` subscriber, read `RUST_LOG` | The host owns logging. `tracing` events are emitted; route them if you install a subscriber. |
| Read environment variables or config/secret files | Profiles are in memory; secrets are inline. |
| `setrlimit` (core dumps, file descriptors), `prctl`, `PT_DENY_ATTACH`, seccomp | Process policy is the host's. |
| Create runtime-guard lock files | No filesystem access. |
| Bind a listener | Flows arrive from the host. |
| Leave a task running after `shutdown` or the last `Client` drop | `tests/embed_contract.rs` checks the host runtime's task count drops to zero. |
| `process::exit`, signal handlers | Never anywhere in the crate. |

Process-wide state the client path still touches (shared, read-mostly, no effect
outside this crate): a connection-id counter, the relay clock epoch, a 32-slot
DNS lookup limiter, the TCP fd-budget cache derived from `getrlimit` (read, never
written), the QUIC resumption ticket slot (QUIC plane only), and the per-record
core-dump toggle, which `Client::start` fixes off so the CLI's
`PARALLAX_HARDEN_TRANSIENT_PLAINTEXT` is never read. Session secrets are
`mlock`ed best-effort where the platform allows it; failures are ignored. With
no `cert_verifier`, the default root store honors `SSL_CERT_FILE`/`SSL_CERT_DIR`
exactly as the CLI does; pass a verifier to avoid that read.

## 4. Memory profiles

`MemoryProfile::budget()` returns the record and relay buffer bounds as data.
The numbers below use the default record size. QUIC transport buffers, socket
buffers in the OS, and the host's own halves are accounted for separately.

| Bound | `Standard` (CLI) | `Constrained` (iOS) |
| --- | --- | --- |
| One idle stream | 272 KiB | 4 KiB |
| One stream at full speed, both directions | 928 KiB | 132 KiB |
| One mux session (shared by its streams) | ~6.2 MiB | 257 KiB |
| Idle sessions kept | 2 | 1 |
| Crypto pool threads | up to 4 | none |

`Constrained` shrinks the local read buffer to 4 KiB (16 KiB with
`traffic.max_delay_ms` set, which turns off the hold that joins short reads into
full frames), the per-stream download queue to 4 frames, each byte stream's
upload queue to 2 frames (round-robin scheduled; UDP associations keep at least
8 slots), writer batches to 4 frames, and the recycled-buffer pool to 8.
A stream with nothing to send allocates no upload frame; it can only keep one
recycled from a stream that was busy, whose peak already counted it. Record
sizes and padding are the same for both profiles. A session carries
`max_concurrent_streams` streams (default `16`); because upload queues are
bounded per stream, the `4 KiB` / `132 KiB` / `257 KiB` bounds stay unchanged at
16 streams while the pool opens fewer sessions under load and keeps at most one
idle.

Because no record leaves the relay's own task, `Constrained` also works in place.
A session receives up to four full records into one window and opens each where
the socket put it, and the writer encodes and seals frames in the outgoing
buffer. On Apple platforms a session that holds part of a long record asks the
kernel to wake it only when the rest has arrived (`SO_RCVLOWAT`), since a mobile
link delivers one record in several bursts, and TCP carriers set
`TCP_RXT_CONNDROPTIME` to 30 s post-connect (best-effort, zero SYN or idle-link
impact) alongside the 25 s mid-record stall watchdog so silent carrier blackholes
fail promptly instead of waiting for the idle timeout.

With opt-in QUIC, both profiles start with a 2 MiB receive window per stream.
`Constrained` keeps the 2 MiB receive window and send backlog limit. After
authentication and a measured long RTT, `Standard` may raise the send backlog
and receive window to 4 MiB on one eligible relay stream in each direction per
connection. The transport's connection-wide byte limits still apply.

## 5. Certificate verification

The camouflage TLS handshake validates the origin's certificate chain for the
configured `sni`. The CLI does that with webpki and the platform root store
loaded by `rustls-native-certs`. On iOS that store cannot be loaded (the
generic-Unix path finds no certificate files in the sandbox), so an iOS embedder
**must** pass a `ServerCertVerifier`, normally one that builds a `SecTrust` with
`SecPolicyCreateSSL(true, sni)` from the DER chain and calls
`SecTrustEvaluateWithError`.

- The verifier replaces the chain-and-name check only. The client still checks
  the server's CertificateVerify signature against the leaf key and the
  Finished MAC itself.
- It runs at the same point as the default check: on the Certificate message,
  before CertificateVerify or Finished are parsed.
- With no verifier the path is unchanged, byte for byte.
- The QUIC plane does not use it: its server certificate is camouflage and its
  trust is the exporter-bound token (SPEC §14.1).

## 6. Lifecycle, cancellation, network changes

- **Cancellation.** Dropping a `relay_tcp` future at any point is safe. Before
  the stream is announced nothing reaches the server; after, the stream is reset
  on the server and released locally. A session build the dropped caller started
  still completes and joins the pool for the next caller (`acquire` is
  cancel-safe).
- **Network change.** `network_changed()` moves the client to a new network
  epoch: every session built earlier is retired at once (its TCP carrier tasks
  are aborted, its QUIC connection closed), so streams on it fail promptly and
  applications reconnect instead of waiting for a watchdog. The next build
  re-resolves the server name, clears the UDP circuit breaker, and ignores a
  failure backoff earned on the old network. A build that was in flight is
  abandoned. An abandoned DNS lookup leaves the refresh pending, and an answer
  from an earlier network cannot replace the current cache. Local application
  flows owned by the host are unaffected.
- **Shutdown.** `shutdown()` retires everything, stops the keeper, abandons
  builds, and fails later calls with `EmbedError::Shutdown`.
- **IPv6-only networks (NAT64).** On Apple platforms an IPv4-literal
  `server_addr` goes through the system resolver (`getaddrinfo`, `AI_DEFAULT`)
  like a host name, so on an IPv6-only network with NAT64 the client connects to
  the synthesized IPv6 address, and a network change re-synthesizes it with the
  new network's prefix. IPv6 literals, and IPv4 literals on other platforms, are
  used as written.

## 7. UDP (`PX1A`)

`open_udp` uses an authenticated TCP mux with an available slot or establishes
one when needed (SPEC §6.7). The pool can carry datagrams over TCP while QUIC
carries byte streams. Byte-stream activity drives QUIC negotiation. The client
sends each association's `OPEN` request once.

Each datagram is one mux DATA frame. Both sides drop datagrams when their queue
fills so a busy association cannot stall the session's byte streams.
`send` returns `Ok(false)` when it drops an empty datagram or has a full send
queue. `DatagramTooLarge` means the datagram exceeded `max_datagram_len()`
(16370 bytes with default padding).

- `EmbedError::UdpUnsupported` means the TCP peer returned a `RESET` without an
  association status on a live session or sent bytes that failed status
  decoding. The peer may predate `PX1A` or relay only to an operator-fixed
  `data_target`. Older peers can also reset while temporarily full. A later
  attempt can reuse the same live session.
- `EmbedError::UdpRefused` means the server declined the association due to
  capacity, target resolution, an egress rule, or a socket error.
- The server ends an association after 60 s of silence (30 s for port 53);
  `recv` then returns `UdpClosed`.

## 8. Checks

```bash
scripts/check-apple.sh
```

1. `cargo check --locked --lib` for `aarch64-apple-ios`, `aarch64-apple-ios-sim`
   and `aarch64-apple-darwin` with `IPHONEOS_DEPLOYMENT_TARGET=26.0`.
2. `tests/embed_contract.rs`, including the loopback tests (`--ignored`).
3. A grep guard: the embedding modules contain none of the process-global APIs
   in §3.

Run it after any change to `src/client/`, `src/embed.rs`, `src/tls/safari27.rs`,
`src/protocol/`, `src/handshake/server.rs` or `Cargo.toml`.

## 9. Versioning

`API_VERSION` names the contract in this file, not the crate version.

- Bump it for any change an embedder can observe: a public item added, removed,
  renamed, or retyped in `parallax::embed` (including the re-exported traits); a
  changed default; a changed memory bound; a changed `PX1A` rule.
- Do not bump it for internal changes that keep this file true.
- Every bump adds a changelog entry below, and `tests/embed_contract.rs` pins the
  current value.

Embedders pin the value they were written against and fail their build on a
mismatch. The Apple client does this at compile time.

### Changelog

| Version | Change |
| --- | --- |
| 1 | First release: `ClientProfile`, `Client` (`start`, `relay_tcp`, `open_udp`, `network_changed`, `shutdown`), `MemoryProfile`/`MemoryBudget`, `ServerCertVerifier`, `LocalReader`/`LocalWriter`, `UdpAssociation`, `PX1A` UDP associations. |
| 2 | Added the FrodoKEM-1344-AES hybrid and the optional SLH-DSA-SHA2-256f server identity proof. |
| 3 | Client profiles use the Standard, Fortress, and Absolute names. `ClientProfile::from_toml_str_with_absolute_key` loads Absolute with the independent offline key supplied in memory. Absolute requires the combined ML-DSA-87 and SLH-DSA pin produced by `plx init --pq-mode absolute --inline-secrets`. |
| 4 | `ClientProfile::from_toml_str_with_absolute_key` takes the Absolute key package as an in-memory TOML string. Absolute requires a `physical-trng` declaration and a 32-byte key captured from a trusted external physical TRNG. Deploy a freshly imported package to both peers when replacing a version 3 key and use a new server replay journal. |
| 5 | The opt-in QUIC carrier uses one RTT-aware deadline for negotiation. A probe that times out reports `Unreachable` over TCP. An established QUIC mux schedules eligible business streams in rotation and, with cover traffic disabled, can send one bounded upload batch before response headers arrive. `Standard` can use larger QUIC relay windows on long-RTT paths. A detected QUIC path stall returns a relay error and directs new work to TCP. During recent use the mux pool can recover QUIC for new byte streams without closing existing TCP streams. |
| 6 | `Client::open_udp` can establish a TCP mux for `PX1A` datagrams when the pool has only QUIC sessions. Byte-stream activity can establish or recover QUIC alongside a TCP datagram carrier. |
| 7 | Client profiles can pin the cipher for inner TCP data through `client.data_aead`. The AES-GCM receiver enforces the inner record size limit and the same per-key record budget as the sender. Each embedded client owns its QUIC resumption ticket and discards an expired ticket before connecting. |
| 8 | Profile diagnostics omit submitted values. A TCP carrier that closes during a record reports a relay failure. `open_udp` can retry on a live session after an ambiguous reset, and a server at capacity returns `UdpRefused`. |
| 9 | `traffic.tls_in_tls_shaping` (default `true`) shapes only the 2–3 outer data records carrying an inner TLS handshake (`ClientHello`, `ServerHello+Cert`, `ClientFinished`) via the existing self-describing record padding trailer, leaving non-TLS traffic and post-handshake bulk `16401`-byte records unpadded and wire-compatible with older peers. |
| 10 | `LocalWriter::direct` and `DirectWriter` let the relay hand download bytes to the host without its queue. `warm_up` moves the cryptography library's setup off the first session build. `ClientProfile::pq_mode` and `data_aead` report the profile's tier and cipher pin. `Constrained` opens and seals records in place, and its memory bounds fall to 4 KiB per idle stream, 132 KiB per busy stream, and 257 KiB per session. An Absolute profile that keeps a secret outside the file reports `EmbeddedSecretReference` before asking for its key. Session bounds count sealed records whole, and `Standard`'s also the crypto pool's copies (~6.2 MiB). |
| 11 | Standard and Fortress profiles reject PSKs over 4096 decoded bytes. A TCP mux resets unfinished downloads on carrier EOF or idle timeout. A failed or stalled local shutdown on that path calls `LocalWriter::abort` and fails the relay. The mux wire format is unchanged. |
| 12 | Migrated the Safari camouflage module and `ClientRuntimeError` variant to Safari 27 (`src/tls/safari27.rs`, `ClientRuntimeError::Safari27Tls(Safari27TlsError)`, `Version/27.3` HTTP/2 UA). Added pre-`OPEN` dead-session single retry on TCP/QUIC/`open_udp`, lossless post-AEAD TCP-mux reverse feedback under `tls_in_tls_shaping`, and bounded `CryptoPool` worker fan-out (`up to 4`). |
| 13 | Raised default `traffic.max_concurrent_streams` from `4` to `16` with per-stream round-robin upload scheduling (keeping `Constrained` bounds unchanged at 4 KiB / 132 KiB / 257 KiB, and preserving an 8-slot upload burst queue for `PX1A` UDP associations). On TCP mux carriers, added 25 s mid-record stall detection, an aggregate 2 s `Reset` drain grace before calling `LocalWriter::abort` on backpressured writers without duplicating bytes (while `network_changed()` still aborts immediately), non-blocking post-error stream teardown, and post-connect 30 s TCP retransmit bounds (`TCP_RXT_CONNDROPTIME` on Apple, `TCP_USER_TIMEOUT` on Linux). |

## 10. Known limits

- A zero-length datagram cannot be carried (empty DATA is control in the mux).
- Each `DATA` frame for a datagram is copied once into the per-stream queue. So is
  a byte stream's, unless its `LocalWriter` has a `direct` handle that keeps up.
