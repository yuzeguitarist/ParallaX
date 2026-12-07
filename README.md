# ParallaX

> **Look like the web. Move like the web.**
>
> A Rust proxy that does not try to hide TLS. It hides that the TLS flow is not
> an ordinary browser session.

ParallaX is a single-binary censorship-resistance proxy. The current product
path is deliberately narrow: local SOCKS5 ingress, a TCP/TLS camouflage
transport, ClientHello-embedded authentication, fallback passthrough for
unauthenticated traffic, and an AEAD data plane that rekeys with ML-KEM-1024.

```text
Application ──SOCKS5──► plx client ──TLS 1.3 / Safari-like ClientHello──► plx serve ──► target
                                      │
                                      └─ unauthenticated or malformed traffic ──► fallback origin
```

The codebase also carries a source-level GFW simulator and censorship research
notes. Those are validation and research assets, not a second production
transport.

There is no `--quic` CLI flag, but an **experimental** UDP/QUIC fast plane (the
"U" in TUDP) *is* wired into the client and server runtimes: setting
`[udp].enabled = true` on **both** ends activates a masquerading-h3 QUIC carrier
for single-Connect relays, mux-over-QUIC substreams, and `plx speed`'s optional
QUIC run, authenticated by an exporter-bound probe token (the QUIC leg treats
its server certificate as camouflage, not the trust anchor).
It is **off by default**; while disabled, every path stays byte-identical on TCP.
When enabled, its QUIC client already emits a Safari-26 H3-shaped ClientHello by
default, but the fast plane is not yet a production-ready operator mode, so
enabling it is for experimentation, not censorship-resistant production use.

---

## What ParallaX optimizes for

1. **Browser-shaped ingress to the server.** The client drives ParallaX's
   single Safari 26 TLS 1.3 state machine and patches only the entropy fields
   needed for authentication. The visible handshake is shaped around the
   Safari 26 / macOS Tahoe profile implemented in `src/tls/safari26.rs`.
2. **Probe-safe failure behavior.** If the first record is malformed,
   unauthenticated, unauthorized for SNI, or only a partial probe prefix, the
   server relays traffic to a configured fallback TLS origin instead of
   exposing a proxy-shaped rejection.
3. **Cryptographic agility.** After the camouflage TLS handshake,
   the ParallaX data plane performs a bound ML-KEM-1024 + X25519 + PSK
   "sandwich" rekey and verifies an ML-DSA-87 server identity proof. Paired
   profiles can add FrodoKEM-1344-AES to key establishment and
   SLH-DSA-SHA2-256f to server authentication. The inner keys and proof use a
   256-bit generated PSK and dedicated ParallaX credentials, independently of
   the outer TLS traffic keys. [Cryptographic resilience](#cryptographic-resilience)
4. **Operational simplicity.** `plx init`, `plx probe`, `plx check`,
   `plx speed`, and `scripts/deploy-vps.sh` are intended to keep deployment
   reproducible without copying source code onto the VPS.
5. **Evidence-driven validation.** CI and local verification use the Rust test
   suite, ignored loopback relay tests, fixed-parameter benchmarks, and the
   GFW simulator scenarios under `tests/gfw_simulator.rs`.

---

## Feature map

| Area | Current behavior | Main code |
|---|---|---|
| CLI and config | `check`, `keygen`, `crypto-self-test`, `serve`, `client`, `speed`, `netmatrix`, `bench`, `config-template`, `probe`, `init`, `seal`; TOML config with secret-permission checks. | `src/cli.rs`, `src/config.rs` |
| Client runtime | Loopback-only SOCKS5 listener, authenticated server connection, PQ rekey, ML-DSA identity verification, bidirectional relay. | `src/client/runtime.rs`, `src/client/socks.rs` |
| Server runtime | First-record classification, authorized-SNI check, fallback passthrough, authenticated data relay, fixed `server.data_target` support. | `src/handshake/server.rs` |
| TLS camouflage | Handwritten Safari 26 TLS 1.3 client state machine with Safari cipher/group/extension ordering, GREASE, ALPN, ClientHello authentication fields, certificate verification, and HTTP/2 preface support. | `src/tls/safari26.rs`, `src/tls/client_hello.rs`, `src/fingerprint/http2.rs` |
| Handshake authentication | PSK + X25519 material embedded into `ClientHello.random` and compatibility `SessionID`; replay cache gates authenticated handshakes. | `src/crypto/auth.rs`, `src/crypto/replay.rs` |
| PQ and identity | Transcript-bound X25519 + ML-KEM-1024 + PSK rekey, optional FrodoKEM-1344-AES, and ML-DSA-87 server identity with an optional SLH-DSA-SHA2-256f co-signature. | `src/crypto/pq.rs`, `src/crypto/identity.rs`, `src/protocol/command.rs` |
| Data plane | AEAD records (server-negotiated AES-256-GCM or ChaCha20-Poly1305; 96-bit per-record counter nonce) carried inside TLS `ApplicationData` frames, per-direction nonce ratchets, optional padding/timing/cover traffic; bulk batches seal/open across a shared multi-core crypto pool. | `src/crypto/session.rs`, `src/protocol/data.rs`, `src/crypto/parallel.rs`, `src/traffic.rs` |
| TCP transport | Default TCP product transport with `TCP_NODELAY`, cross-platform TCP keepalive (SO_KEEPALIVE), fd-limit based relay concurrency, and 256 KiB relay buffers. | `src/transport/tcp.rs` |
| Process hardening | Best-effort no-core-dump setup, non-dumpable process flag, `mlock`, `MADV_DONTDUMP`, and strict config file ownership/mode checks. | `src/process_hardening.rs`, `src/config.rs` |
| Operations | Local build, binary-only VPS upload, hardened systemd unit, optional BBR/fq setup, optional Polar Signals / parca-agent profiling. | `scripts/deploy-vps.sh`, `scripts/uninstall-vps.sh` |
| Validation | Unit/integration tests, Safari parity fixtures, ignored loopback tests, GFW simulator, fixed 65-case benchmark suite, speed evidence report. | `tests/`, `src/bench.rs`, `src/speed.rs` |

---

## Build

Requirements:

- A recent stable Rust toolchain. The FrodoKEM provider requires Rust 1.89 or newer.
- `cargo`
- No `openssl-sys` or system OpenSSL dependency

```bash
cargo build --locked --release
```

The crate builds two entry points:

- `parallax` — canonical package binary
- `plx` — short operational alias used in the docs

Install both from the repository root:

```bash
cargo install --locked --path .
```

---

## Quick start

### 1. Probe a fallback origin

```bash
plx probe cloudflare.com
```

`probe` accepts `domain`, `domain:port`, or `https://domain`. It checks TCP
connectivity, TLS handshake behavior, TLS 1.3, ALPN, post-handshake records,
and prints a score so you can decide whether the origin is a good camouflage
fallback.

### 2. Generate paired configs

```bash
plx init cloudflare.com --server-addr YOUR_VPS_IP:443
```

This writes (by default, with secrets kept **out** of the config files):

- `parallax.server.toml`, `parallax.client.toml` — configs that *reference* their
  secrets, so a leaked config alone is not a credential.
- `parallax.server.secrets.toml`, `parallax.client.secrets.toml` — the 0600
  sidecar files holding the actual base64 secrets. Keep these off version control
  (they are git-ignored) and upload the server pair together.

All files are created with mode `0600` on Unix, and `init` refuses to overwrite
existing files. Pass `--inline-secrets` to write the generated secrets directly
into the config file. The generated material includes:

- 32-byte PSK
- X25519 server key pair
- ML-DSA-87 server identity key pair

Pass `--pq-mode fortress` to add FrodoKEM-1344-AES or `--pq-mode absolute`
to also require SLH-DSA-SHA2-256f and a separately provisioned physical-entropy key.
Both generated configs carry the chosen setting. Keep the client and server
profiles paired. [Post-quantum modes](#post-quantum-modes) · [Absolute offline key](#absolute-offline-key)

To machine-bind the secrets on the server, encrypt them at rest under a
host-local key.

```bash
plx seal -c parallax.server.toml
```

On Unix, add `--remove-generated-sidecar` during sealing if only this config
uses the original sidecar generated by `plx init`. By default, sealing retains
plaintext sidecars and reports their paths.

See [Secret handling & config threat model](./SECURITY.md#secret-handling--config-threat-model)
for which fields are public vs secret and exactly what sealing does and does not
protect against.

### 3. Deploy the server

Guided mode:

```bash
bash scripts/deploy-vps.sh
```

Explicit mode:

```bash
bash scripts/deploy-vps.sh root@YOUR_VPS_IP cloudflare.com
```

The deploy script uses Cargo and Python 3 to build and locate the local Linux
`plx` executable. It uploads the binary, server config, and systemd unit, then
checks that the uploaded executable runs on the VPS and that sealing succeeds
before replacing the live deployment. Use `--no-seal` to keep inline credentials
in the server config with mode `0600`. The script can enable BBR + `fq` and set
up Polar Signals Cloud profiling through `parca-agent`.

Each new config pair has its own generation under `target/parallax-deploy/`,
grouped by SSH target, SSH port, and service name. `--reuse-config` uses the last
successful generation. It can still read the older host-only config directory
when using SSH port 22 and service name `parallax`. The uninstaller accepts
`--local-dir` for explicit removal of legacy local files.

### 4. Run the client

```bash
plx client -c /path/printed/by/deploy/parallax.client.toml
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

If you generated configs manually, use the path to your local
`parallax.client.toml` instead.

For an operator-specific NAT64 translator, including a more-specific prefix inside
`64:ff9b:1::/48`, list its actual translation prefix in `[server]`, for example
`nat64_prefixes = ["2606:4700:1234::/96"]`
(replace this with your network's prefix). Client-selected destinations under
these prefixes receive the same embedded IPv4 private/metadata checks as the
built-in NAT64 prefixes. Supported prefix lengths are 32, 40, 48, 56, 64 and 96;
prefixes with host bits set are rejected.

---

## CLI reference

```text
plx check [-c parallax.toml] [--require-secrets]
    Validate config syntax, required sections, key lengths, traffic bounds,
    loopback-only client listen addresses, server SNI allowlist, and Unix
    secret-file permissions. Reports the configured crypto profile, data AEAD
    policy and QUIC setting. With --require-secrets, unresolved secret
    references cause a nonzero exit status.

plx keygen
    Print a fresh X25519 key pair.

plx import-absolute-key --entropy-file RAW --output PATH
    Import exactly 32 raw binary bytes captured from a trusted external
    physical TRNG. Use an owner-only file and run the import offline. Write
    a separate 0600 TOML key package on Unix. Existing files are preserved.
    keygen-absolute is an alias and also requires --entropy-file.

plx crypto-self-test
    Derive ephemeral AEAD keys, seal and open a local test payload.

plx serve [-c parallax.toml]
    Run the server handshake/fallback listener.

plx client [-c parallax.toml]
    Run the local SOCKS5 client.

plx speed [-c parallax.toml] [--json]
    Run a one-shot network speed evidence test against the configured server.
    JSON reports contain runs[]: TCP first, plus a QUIC run when [udp] is enabled
    and the UDP probe verifies.

plx netmatrix [-c parallax.toml] [--json]
    Run a reproducible controlled-network RTT/bandwidth speed matrix against the
    configured server via an emulated TCP loopback shaper.

plx bench [--quick] [--json]
    Run the fixed-parameter CPU benchmark suite.

plx config-template [--server-listen ...] [--client-listen ...]
                    [--server-addr ...] [--fallback-addr ...] [--sni ...]
    Print paired server/client TOML templates to stdout.

plx probe [DEST] [-c parallax.toml]
    Probe an explicit fallback destination, or infer one from config.

plx init <DEST> [--server-addr ...] [--server-listen ...]
                [--client-listen ...] [--pq-mode standard|fortress|absolute]
                [-o DIR] [--inline-secrets]
    Generate paired config files with fresh key material. Generated secrets go
    into 0600 sidecar files by default or into the config with --inline-secrets.
    Absolute always leaves an offline-key file reference for you to provision.

plx seal [-c parallax.toml] [--output BUNDLE] [--host-key PATH]
         [--remove-generated-sidecar]
    Encrypt the regular config secrets into a machine-bound sealed bundle (default
    <config-path>.secrets.enc) under a host-local key, then rewrite the
    config to reference it. Plaintext sidecars are retained and reported by
    default. On Unix, request removal of the sidecar from the unmodified
    `plx init` layout with --remove-generated-sidecar only when this config
    is its sole consumer.
    After sealing, the config and bundle are useless on any other machine.
    Bundle entries are scoped to the config, including when --output shares a
    bundle. Existing sealed references remain readable when re-sealing migrates
    them to config-scoped entries; old entries are retained for other configs.
    The Absolute key file and its reference stay separate from the bundle.
    On Unix, keep the host key in a directory owned by the service user or root
    with group and world writes disabled. With a non-default --host-key, set
    PARALLAX_HOST_KEY_FILE to that path in the runtime environment.
```

Every command supports `--help`.

---

## Configuration shape

Minimal generated server shape:

```toml
mode = "server"

[crypto]
# Must be a CSPRNG-generated key (>= 32 bytes), e.g. `openssl rand -base64 32`.
# A server refuses to start with a low-entropy / guessable PSK (any build).
psk = "base64..."

[traffic]
min_padding = 0
max_padding = 0
min_delay_ms = 0
max_delay_ms = 0
cover_min_interval_ms = 0
cover_max_interval_ms = 0
max_concurrent_streams = 4

[server]
listen = "0.0.0.0:443"
fallback_addr = "cloudflare.com:443"
private_key = "base64-x25519-secret"
identity_secret_key = "base64-mldsa87-secret"
replay_cache_path = "/var/lib/parallax/parallax-replay.cache"
authorized_sni = ["cloudflare.com"]
strict_tls13 = true
```

The server's replay cache requires durable writes. On Unix, its filesystem must
support syncing both the cache file and its parent directory; an I/O or sync
failure rejects the authenticated handshake. Choose a writable local filesystem
with those guarantees rather than a mount that cannot persist directory changes.

Minimal generated client shape:

```toml
mode = "client"

[crypto]
psk = "same-base64-psk"

[traffic]
min_padding = 0
max_padding = 0
min_delay_ms = 0
max_delay_ms = 0
cover_min_interval_ms = 0
cover_max_interval_ms = 0
max_concurrent_streams = 4

[client]
listen = "127.0.0.1:1080"
server_addr = "YOUR_VPS_IP:443"
sni = "cloudflare.com"
server_public_key = "base64-x25519-public"
server_identity_public_key = "base64-mldsa87-public"
```

The three secret fields (`crypto.psk`, `server.private_key`,
`server.identity_secret_key`) accept either an inline base64 string (shown above,
back-compat) or an indirection that keeps the bytes out of the config file:

```toml
psk = "base64=="                              # inline — file IS a credential
psk = { file = "parallax.secrets.toml#psk" } # 0600 sidecar file (init default)
psk = { env = "PARALLAX_PSK" }               # environment / systemd credential
psk = { sealed = "parallax.toml.secrets.enc#config-<hash>.psk" } # written by `plx seal`
```

Absolute also requires a file reference for `crypto.absolute_key`. See
[Secret handling & config threat model](./SECURITY.md#secret-handling--config-threat-model)
for the regular credential fields and [Absolute offline key](#absolute-offline-key)
for the second key.

See the full configuration reference in
[`ParallaX-DeepWiki/Configuration-Reference.md`](./ParallaX-DeepWiki/Configuration-Reference.md).

### Post-quantum modes

Set `pq_mode` in `[client]` and `[server]` to the same tier. A mismatch fails
the handshake. The client never retries with a weaker profile. Use the lowercase
values below in TOML and on the CLI. The aliases `legacy`, `frodo`, and `high`
are also accepted for `standard`, `fortress`, and `absolute`, respectively.
Standard preserves the original handshake bytes. The `high` alias requires the
same separate offline key as Absolute. Pre-release `high` peers that derive
their keys from the regular PSK alone are incompatible.

| Tier (`pq_mode`) | Key establishment | Required server signatures | Inner TCP AEAD |
|---|---|---|---|
| Standard (`standard`, default) | X25519, ML-KEM-1024, PSK | ML-DSA-87 | AES-256-GCM or ChaCha20-Poly1305 |
| Fortress (`fortress`) | X25519, ML-KEM-1024, FrodoKEM-1344-AES, PSK | ML-DSA-87 | AES-256-GCM or ChaCha20-Poly1305 |
| Absolute (`absolute`) | X25519, ML-KEM-1024, FrodoKEM-1344-AES, regular PSK plus independent physical-entropy key | ML-DSA-87 and SLH-DSA-SHA2-256f | ChaCha20-Poly1305 required |

Generate a paired configuration with the correct keys in an empty directory.
For Absolute, `plx init` also creates the SLH-DSA identity and includes it in the
existing `server.identity_secret_key` and `client.server_identity_public_key`
fields. Those values encode the concatenated ML-DSA key bytes followed by the
SLH-DSA key bytes.

```bash
plx init cloudflare.com --server-addr YOUR_VPS_IP:443 --pq-mode fortress
mkdir -m 0700 "$HOME/parallax-absolute"
plx init cloudflare.com --server-addr YOUR_VPS_IP:443 --pq-mode absolute \
  --output "$HOME/parallax-absolute"
```

Choose one command per directory. The extra key, ciphertext, and mode byte
add 43,217 bytes of inner handshake payload across both directions. Absolute
adds a further 49,856-byte signature. Both modes use the existing handshake
flights. Initial connection time can still grow with CPU work and transfer
time, especially on slow links. Multiplexed streams reuse a completed handshake.
The added payload changes the observable handshake burst sizes. The existing
Safari traffic parity measurements cover Standard. Fortress and Absolute
currently have functional loopback coverage.
On Linux ARM64, the Frodo modes require the CPU to advertise both SHA-3 and
SHA-512 instructions, or neither.

### Absolute offline key

On a trusted offline machine, save exactly 32 bytes from a trusted external
physical true random number generator (TRNG) to an owner-only regular file.
Use the device's validated, conditioned random output without software PRNG
expansion. Write the binary bytes directly, without hex or base64 encoding.
Run the importer once for the pair.

```bash
plx import-absolute-key --entropy-file absolute-trng.bin --output parallax.absolute.secrets.toml
```

`plx init --pq-mode absolute` writes this reference in each config. Provision
the same resulting TOML package on both endpoints through a trusted channel
separate from the one used for the regular PSK.

```toml
[crypto]
# Keep the PSK field from the paired profile.
absolute_key = { file = "parallax.absolute.secrets.toml#absolute_key" }
```

Relative paths resolve from the config file's directory. To use a separate
read-only mount, point each config at the mounted file. On Unix, give each
copy `0600` permissions and ownership by the user running ParallaX. The package
must be a regular file of at most 4 KiB. On Linux, use a single hard link and a
path through real directories owned by root or the process user. Those
directories must deny group and other write access unless they have the sticky
bit, as is typical for `/tmp`. `plx seal` keeps the Absolute package outside the
regular credential bundle. Run `plx check --require-secrets -c <config>` on each endpoint after
provisioning.

The imported package contains `entropy_source = "physical-trng"` and an
`absolute_key` entry containing the source bytes in standard base64. The
physical-source requirement applies to the offline factor. The independently
generated regular PSK uses the system provider and must also decode to 32
bytes. Other protocol keys use their existing providers. Absolute rejects
identical inputs and inputs that fail its low-entropy checks. Keep the package
in a file distinct from the main config and other secret stores.

The `physical-trng` marker records the operator's declaration. ParallaX checks
that declaration, the format, the byte count, and basic weak-value patterns.
Trust in the generator and uniformity of its output depend on the source and
how it was validated. An OS CSPRNG output file cannot substitute for the
physical capture. The additional factor provides computational protection.

If you provisioned an older unmarked Absolute key, import a fresh physical
capture. When either PSK input changes, update both peers and set
`[server].replay_cache_path` to a new journal path with a writable parent
directory. Close sessions using the previous credentials.

### Cryptographic resilience

Use the [cryptographic inventory and migration guide](docs/security/crypto-readiness.md)
to choose and verify paired `pq_mode` and `data_aead` settings. An explicit AES
pin requires experimental QUIC to be disabled.

If the outer TLS traffic keys are exposed, the tunnel still derives and checks
its own keys and server identity. An origin certificate failure, TLS protocol
failure, or complete carrier block can still prevent a connection. QUIC also
requires the TCP bootstrap. [Failure and recovery boundaries](./SPEC.md#181-cryptographic-agility-and-recovery)

For a staged migration, bring up a second server endpoint with the new profile
and a fresh 32-byte PSK. Give it a distinct `[server].listen` address, a
separate `[server].replay_cache_path` with a writable parent directory, and a
matching `[client].server_addr`. Replay journals are authenticated by the
profile's effective PSK. Distribute its paired client profile and identity pin
through a trusted channel. For Absolute, provision its offline key separately.
Confirm a fresh connection, then retire the old endpoint and drain its active
sessions. Each connection authenticates the configured
profile in its handshake. The endpoints do not negotiate a fallback.
If clients need independent rotation and revocation, issue a separate pair with
its own PSK per client and run each server profile on its own endpoint. The
server currently accepts one PSK per configuration.

NIST selected the code-based HQC KEM to complement ML-KEM. ParallaX tracks the
standardization as a future source of algorithm diversity. [NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final)

---

## Verification

Use these checks after code or documentation changes:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked --no-fail-fast
```

Ignored loopback relay tests open local TCP sockets. Run them separately and
serially:

```bash
cargo test --locked -- --ignored --test-threads=1
```

Run the GFW simulator directly:

```bash
cargo test --locked --test gfw_simulator
```

Project-specific security suites are documented in the
[security assurance guide](./docs/security/README.md): actual-source Loom/Shuttle
models, Linux ASan/TSan/LSan workloads, protocol differential and fault tests,
and real-listener admission/replay checks. They run in dedicated Actions jobs
and retain their test selections, bounds and diagnostics.

The [protocol verification matrix](./verification/PROTOCOL.md) maps the complete
protocol lifecycle to formal models, binary E2E, generated property tests and
independent differential oracles, with commands, replay seeds and explicit
coverage limits. All four layers run in pull-request CI.

See the [threat model](./docs/security/threat-model.md).
Strict cargo-vet fails until missing source audits are completed. PR and
release CI report missing source audits and can continue when the only audit
failure is missing review evidence.

Check the protocol state machines (handshake, PQ rekey, identity, 0-RTT,
reconnect, replay insert, UDP probe, QUIC key install, close, BBR mode, and
the QUIC first byte). `check` exhausts the model and fails if a new
`src/**/*.rs` file is missing from the coverage ledger. `correspond` checks
that the Rust control flow still matches it. TLC runs in the `formal` GitHub
Actions workflow. See [`formal/README.md`](formal/README.md) and
[`formal/COVERAGE.md`](formal/COVERAGE.md). This is not a proof of every byte.

```bash
python3 formal/plx_formal.py check
python3 formal/plx_formal.py correspond
```

---

## Benchmarking and speed evidence

Local CPU benchmark:

```bash
plx bench
plx bench --quick
plx bench --json
```

The fixed-parameter suite runs 65 cases across `handshake.crypto`,
`handshake.protocol`, `record.aead`, `record.pipeline`, `traffic`, and `state`.
The cryptographic cases include FrodoKEM key generation, encapsulation, and
decapsulation, and SLH-DSA key generation, signing, and verification.

Network speed evidence test:

```bash
plx speed -c parallax.client.toml
plx speed -c parallax.client.toml --json
```

`plx speed` is not a local CPU benchmark. It connects to the configured server,
runs a fixed warmup plus three upload/download samples, and emits a structured
report with config fingerprint, server address, SNI, traffic profile, payload
sizes, handshake timing, warmup timing, per-sample throughput, and summary
statistics. Upload timing includes the authenticated server confirmation of
the received byte count. The `parallax.speed.evidence.v2` JSON report contains a
`runs[]` array with TCP first and a QUIC run when `[udp].enabled` is on and the
UDP probe verifies.

`plx client` and `plx speed` use a runtime guard so a normal client process and
a speed run do not accidentally compete against the same configured server.

---

## Documentation map

The maintained technical knowledge base lives in
[`ParallaX-DeepWiki/`](./ParallaX-DeepWiki/). It is organized as a graph:
operator docs, architecture docs, cryptography docs, camouflage docs,
validation docs, and a metadata/search layer that maps pages back to source
files.

Start with:

- [Knowledge Base Index](./ParallaX-DeepWiki/README.md)
- [Documentation Metadata & Search Graph](./ParallaX-DeepWiki/Documentation-Metadata-Search-Graph.md)
- [ParallaX Overview](./ParallaX-DeepWiki/ParallaX-Overview.md)
- [Getting Started & CLI Reference](./ParallaX-DeepWiki/Getting-Started-&-CLI-Reference.md)
- [Core Architecture](./ParallaX-DeepWiki/Core-Architecture.md)
- [Deployment](./ParallaX-DeepWiki/Deployment.md)
- [Glossary](./ParallaX-DeepWiki/Glossary.md)

Useful searches:

| Search intent | Query terms | Start here |
|---|---|---|
| Source file to documentation owner | `source-to-document ownership`, `doc-id`, a path like `src/handshake/server.rs` | [Documentation Metadata & Search Graph](./ParallaX-DeepWiki/Documentation-Metadata-Search-Graph.md) |
| Operator rollout | `plx init`, `plx probe`, `deploy-vps`, `systemd`, `BBR` | [Getting Started & CLI Reference](./ParallaX-DeepWiki/Getting-Started-&-CLI-Reference.md), [Deployment](./ParallaX-DeepWiki/Deployment.md) |
| Current product boundary | `product path`, `TCP/TLS`, `experimental [udp].enabled QUIC`, `off by default` | [ParallaX Overview](./ParallaX-DeepWiki/ParallaX-Overview.md), [Transport Layer](./ParallaX-DeepWiki/Transport-Layer.md) |
| Validation evidence | `plx speed`, `plx bench`, `gfw_simulator`, `runtime guard` | [Probing & Benchmarking](<./ParallaX-DeepWiki/Probing-&-Benchmarking.md>) |

The source-level censorship research model lives under `tests/gfw_sim/` and is
documented through [GFW Simulator & QUIC Research](<./ParallaX-DeepWiki/GFW-Simulator-&-QUIC-Research.md>).

---

## Repository layout

```text
src/
  cli.rs                  CLI commands and generated config templates
  config.rs               TOML schema, validation, permission checks
  client/                 SOCKS5 parser and client relay runtime
  handshake/              Client/server handshake and data-session state
  crypto/                 X25519, AEAD, parallel crypto pool, ML-KEM, ML-DSA, replay cache
  tls/                    Safari-shaped TLS camouflage and TLS records
  fingerprint/            HTTP/2 and HTTP/3 Safari façade helpers
  protocol/               Binary commands and encrypted data records
  transport/              TCP helpers plus experimental UDP/QUIC fast plane
  traffic.rs              Padding, timing, and cover-traffic profiles
  probe.rs                Camouflage target probing
  speed.rs                Network speed evidence report
  bench.rs                Fixed benchmark suite

scripts/
  deploy-vps.sh           Local-build, binary-only VPS deployment
  uninstall-vps.sh        Guided and explicit VPS cleanup

tests/
  gfw_simulator.rs        Source-level adversary scenarios
  gfw_sim/                Simulator detectors, fixtures, verdicts
  fixtures/               Safari/TLS/HTTP2 baseline captures

ParallaX-DeepWiki/        Interlinked English technical knowledge base
```

---

## License

[PolyForm Noncommercial License 1.0.0](LICENSE). Noncommercial use only —
read, study, run, fork, modify, and contribute freely; **commercial use of any
kind is not permitted**. Forks and modified versions must stay under this same
license and must state that they are based on ParallaX. See `LICENSE` for the
full terms and `NOTICE` for the attribution and noncommercial conditions.

**No AI/ML training.** This repository may not be used as training, fine-tuning,
or evaluation data, nor distilled, into any machine learning or generative AI
system. Public availability is not consent to such use. See `AI_USAGE.md` for
the full, binding AI/ML usage restrictions.
