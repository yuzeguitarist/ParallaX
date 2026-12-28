<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/logo/svg/parallax-motion-on-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/logo/svg/parallax-motion-on-light.svg" />
  <img alt="ParallaX" src="./assets/logo/svg/parallax-motion-on-light.svg" width="760" />
</picture>

**Look like the web. Move like the web.**

Single-binary Rust censorship-resistance proxy with Safari 27 TLS 1.3 camouflage, ClientHello authentication, transparent origin splicing, and post-quantum rekeying.

<p>
  <a href="https://github.com/yuzeguitarist/ParallaX/actions/workflows/ci-pr.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/yuzeguitarist/ParallaX/ci-pr.yml?branch=main&style=flat-square&label=CI&labelColor=0f1413" /></a>
  <a href="https://github.com/yuzeguitarist/ParallaX/actions/workflows/formal.yml"><img alt="TLA+ and Lean 4" src="https://img.shields.io/github/actions/workflow/status/yuzeguitarist/ParallaX/formal.yml?branch=main&style=flat-square&label=TLA%2B%20%2F%20Lean%204&labelColor=0f1413" /></a>
  <a href="https://github.com/yuzeguitarist/ParallaX/actions/workflows/kani.yml"><img alt="Kani" src="https://img.shields.io/github/actions/workflow/status/yuzeguitarist/ParallaX/kani.yml?branch=main&style=flat-square&label=Kani&labelColor=0f1413" /></a>
  <a href="https://github.com/yuzeguitarist/ParallaX/actions/workflows/proverif.yml"><img alt="ProVerif" src="https://img.shields.io/github/actions/workflow/status/yuzeguitarist/ParallaX/proverif.yml?branch=main&style=flat-square&label=ProVerif&labelColor=0f1413" /></a>
</p>

<p>
  <a href="#build"><img alt="Rust 1.89+" src="https://img.shields.io/badge/Rust-1.89%2B-1f4a39?style=flat-square&labelColor=0f1413" /></a>
  <a href="#post-quantum-modes"><img alt="Post-Quantum" src="https://img.shields.io/badge/PQ-ML--KEM--1024%20%7C%20ML--DSA--87-1f4a39?style=flat-square&labelColor=0f1413" /></a>
  <a href="./EMBEDDING.md"><img alt="Apple Embed API v13" src="https://img.shields.io/badge/Embed-iOS%20%2F%20macOS%20API%20v13-477a64?style=flat-square&labelColor=0f1413" /></a>
  <a href="./LICENSE"><img alt="PolyForm Noncommercial 1.0.0" src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-5f6b65?style=flat-square&labelColor=0f1413" /></a>
  <a href="./AI_USAGE.md"><img alt="No AI or ML training" src="https://img.shields.io/badge/AI%20%2F%20ML%20Training-Prohibited-7f1d1d?style=flat-square&labelColor=0f1413" /></a>
</p>

<p>
  <a href="#architecture">Architecture</a> &middot;
  <a href="#core-capabilities">Capabilities</a> &middot;
  <a href="#quick-start">Quick start</a> &middot;
  <a href="#post-quantum-modes">Post-quantum</a> &middot;
  <a href="#embedding">Embedding</a> &middot;
  <a href="#verification">Verification</a> &middot;
  <a href="#documentation">Documentation</a>
</p>

</div>

---

## Architecture

ParallaX does not try to hide TLS. It hides the difference between a proxy connection and an ordinary browser session.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/logo/svg/parallax-routes-on-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./assets/logo/svg/parallax-routes-on-light.svg" />
  <img alt="One address, two views. Your client's line runs straight through plx serve on port 443 to where you were going. Anyone else's line is bent away to the real website." src="./assets/logo/svg/parallax-routes-on-light.svg" width="100%" />
</picture>

Everyone who calls reaches the same address and the same port. A client that proves itself inside its `ClientHello` goes straight through to its destination. A probe, a scanner or a replay is spliced to the real website and meets that site's own certificate and page.

The production path is deliberately narrow: local SOCKS5 ingress or in-process [`parallax::embed`](./EMBEDDING.md), a clean-room Safari 27 TLS 1.3 transport, PSK and X25519 authentication embedded in `ClientHello`, transparent fallback splicing for unauthenticated probes, and an inner AEAD data plane rekeyed with hybrid post-quantum cryptography.

<details>
<summary><strong>Component diagram</strong></summary>

```mermaid
flowchart LR
    subgraph Client["Client Host"]
        APP["Local App<br/>SOCKS5 :1080"]
        EMB["iOS / macOS / TUN<br/>parallax::embed"]
        CLI["plx client<br/>Safari 27 TLS 1.3<br/>ClientHello Auth"]
        APP --> CLI
        EMB --> CLI
    end

    SRV["plx serve<br/>First-Record Classifier<br/>Replay Cache"]

    TGT["Target Destination<br/>Hybrid PQ AEAD Tunnel<br/>ML-KEM-1024 · ML-DSA-87"]
    ORG["Fallback TLS Origin<br/>e.g. cloudflare.com:443"]

    CLI -- "TLS 1.3" --> SRV
    SRV -- "Valid PSK + SNI" --> TGT
    SRV -. "Probe / Replay · TLS splice" .-> ORG

    classDef primary fill:#1f4a39,stroke:#1fd98a,color:#f3f1e9,stroke-width:1.5px;
    classDef neutral fill:#0f1413,stroke:#6a9c84,color:#f3f1e9,stroke-width:1.2px;
    classDef fallback fill:#5f6b65,stroke:#b9b6a8,color:#f3f1e9,stroke-width:1.2px,stroke-dasharray:4 3;

    class CLI,SRV primary;
    class APP,EMB,TGT neutral;
    class ORG fallback;
```

</details>

> [!NOTE]
> **Experimental UDP/QUIC fast plane (off by default).**
> TCP/TLS is the production transport. Setting `[udp].enabled = true` on both ends (or running `plx init --enable-quic`) activates an opt-in masquerading HTTP/3 QUIC carrier for single-Connect relays, mux-over-QUIC substreams, and `plx speed`. It emits a Safari 27.2 H3-shaped `ClientHello` and authenticates with an exporter-bound probe token; its server certificate acts as camouflage rather than a trust anchor. Keep `[udp].enabled = false` for production censorship-resistant use.

---

## Core capabilities

| Area | Design and current behavior | Primary code |
|---|---|---|
| **TLS 1.3 and H3 camouflage** | Clean-room handwritten Safari 27 TLS 1.3 and Safari 27.2 QUIC/H3 state machines with Safari cipher, group, and extension ordering, GREASE, ALPN, certificate verification, and HTTP/2 and HTTP/3 facades. Zero OpenSSL or production `rustls` dependency. | [`src/tls/`](./src/tls/)<br/>[`src/fingerprint/`](./src/fingerprint/) |
| **ClientHello authentication** | Embeds PSK and X25519 material in `ClientHello.random` and compatibility `SessionID`. A durable replay cache gates admission before any proxy response is sent. | [`src/crypto/auth.rs`](./src/crypto/auth.rs)<br/>[`src/crypto/replay.rs`](./src/crypto/replay.rs) |
| **Probe-safe splicing** | Malformed records, unauthenticated handshakes, unauthorized SNIs, replays, and partial probe prefixes splice directly to `fallback_addr` instead of returning a proxy-shaped rejection. | [`src/handshake/server.rs`](./src/handshake/server.rs) |
| **Post-quantum cryptography** | Transcript-bound X25519 + ML-KEM-1024 + PSK sandwich rekey and hand-rolled FIPS 204 ML-DSA-87 server identity proof (zeroized Keccak sponge, ACVP and AWS-LC differential verified). Optional FrodoKEM-1344-AES and SLH-DSA-SHA2-256f tiers. | [`src/crypto/pq.rs`](./src/crypto/pq.rs)<br/>[`src/crypto/mldsa/`](./src/crypto/mldsa/) |
| **Multiplexed data plane** | Server-negotiated AES-256-GCM or ChaCha20-Poly1305 records inside TLS `ApplicationData` with 96-bit counter nonces, per-direction rekeying, multiplexed TCP streams, UDP datagram associations (`PX1A`), optional padding/timing/cover traffic, and a shared multi-core crypto pool. | [`src/crypto/session.rs`](./src/crypto/session.rs)<br/>[`src/protocol/data.rs`](./src/protocol/data.rs) |
| **Apple and TUN embedding** | In-process library crate API (`parallax::embed`, API v13) for iOS/macOS packet tunnels and desktop TUN engines with `MemoryProfile::Constrained`, `DirectWriter`, `ServerCertVerifier`, and zero process-global side effects. | [`src/embed.rs`](./src/embed.rs)<br/>[`EMBEDDING.md`](./EMBEDDING.md) |
| **Host and secret hardening** | Separated `0600` sidecar secrets by default, host-bound `plx seal` encrypted bundles, `mlock`, `MADV_DONTDUMP`, `PT_DENY_ATTACH`, no-core-dump setup, Linux `seccomp-BPF` syscall denylist, and strict config ownership/mode checks. | [`src/secret_store.rs`](./src/secret_store.rs)<br/>[`src/process_hardening.rs`](./src/process_hardening.rs) |
| **Binary-only deployment** | Local Linux build, binary-only VPS upload, hardened `systemd` service unit, automatic secret sealing, optional TCP BBR + `fq`, and optional Polar Signals / `parca-agent` profiling. | [`scripts/deploy-vps.sh`](./scripts/deploy-vps.sh)<br/>[`DEPLOYMENT.md`](./DEPLOYMENT.md) |

---

## Build

Requirements:

- Stable Rust toolchain **1.89 or newer** (required by the pinned FrodoKEM provider)
- `cargo`
- No `openssl-sys` or system OpenSSL dependency

Build both release binaries (`parallax` and its short alias `plx`):

```bash
cargo build --locked --release
```

Install both binaries from the repository root:

```bash
cargo install --locked --path .
```

---

## Quick start

### 1. Probe a fallback origin

Verify that your camouflage origin speaks TLS 1.3 cleanly and prints a high suitability score:

```bash
plx probe cloudflare.com
```

`plx probe` accepts `domain`, `domain:port`, or `https://domain` and inspects TCP reachability, TLS 1.3 handshake behavior, ALPN, and post-handshake records.

### 2. Generate paired configs

```bash
plx init cloudflare.com --server-addr YOUR_VPS_IP:443
```

By default, `plx init` keeps secret bytes out of the main configs and writes four `0600` files:

- `parallax.server.toml` and `parallax.client.toml` (public parameters plus secret references)
- `parallax.server.secrets.toml` and `parallax.client.secrets.toml` (git-ignored sidecars holding the 32-byte PSK, X25519 key pair, and ML-DSA-87 identity keys)

Pass `--inline-secrets` to embed secrets directly, `--pq-mode fortress` or `--pq-mode absolute` to select a stronger post-quantum profile, or `--enable-quic` to opt into the experimental QUIC plane. Clients may reach every public target through a new server; `--allow-target <RULE>` (repeatable) limits them to the targets you name, and `--data-target <HOST:PORT>` sends every tunnel to one fixed target.

To bind server secrets to the VPS hardware at rest, seal the config under a host-local key (see [Secret handling and config threat model](./SECURITY.md#secret-handling--config-threat-model)):

```bash
plx seal -c parallax.server.toml
```

### 3. Deploy to a VPS

Guided wizard (recommended on first deploy):

```bash
bash scripts/deploy-vps.sh
```

Explicit one-command deploy:

```bash
bash scripts/deploy-vps.sh root@YOUR_VPS_IP cloudflare.com
```

The script builds the Linux `plx` binary locally, uploads only the binary, server config, and hardened `systemd` unit, validates execution and sealing on the VPS before switching the live service, and prints the local path to `parallax.client.toml`. See [`DEPLOYMENT.md`](./DEPLOYMENT.md) for `--reuse-config`, `--no-seal`, `--enable-quic`, firewall rules, and rollback details.

### 4. Run the client

```bash
plx client -c /path/printed/by/deploy/parallax.client.toml
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

<details>
<summary><strong>CLI command reference (13 commands)</strong></summary>

Every command supports `--help`.

```text
plx check [-c parallax.toml] [--require-secrets] [--server-listener]
    Validate config syntax, required sections, key lengths, traffic bounds,
    loopback-only client listen addresses, server SNI allowlist, and Unix
    secret-file permissions. Reports the configured crypto profile, data AEAD
    policy, forwarding policy, and QUIC setting. With --require-secrets, unresolved references
    exit nonzero. With --server-listener, prints only bind address and UDP flag.

plx keygen
    Print a fresh X25519 key pair.

plx import-absolute-key --entropy-file RAW --output PATH
    Import exactly 32 raw binary bytes captured from a trusted external
    physical TRNG into a separate 0600 TOML key package on Unix. Existing
    files are preserved. Alias: keygen-absolute.

plx crypto-self-test
    Derive ephemeral AEAD keys and seal/open a local test payload.

plx serve [-c parallax.toml]
    Run the server handshake, fallback splice, and relay listener.

plx client [-c parallax.toml]
    Run the local loopback SOCKS5 client.

plx speed [-c parallax.toml] [--json]
    Run a one-shot network speed evidence test against the configured server.
    JSON output (parallax.speed.evidence.v2) includes TCP and, when enabled
    and verified, QUIC runs.

plx netmatrix [-c parallax.toml] [--json]
    Run a reproducible controlled-network RTT and bandwidth speed matrix
    against the configured server through an emulated TCP loopback shaper.

plx bench [--quick] [--json]
    Run the fixed-parameter 73-case CPU benchmark suite.

plx config-template [--server-listen ...] [--client-listen ...]
                    [--server-addr ...] [--fallback-addr ...] [--sni ...]
    Print paired server/client TOML templates to stdout.

plx probe [DEST] [-c parallax.toml]
    Probe an explicit fallback destination, or infer one from config.

plx init <DEST> [--server-addr ...] [--server-listen ...]
                [--client-listen ...] [--pq-mode standard|fortress|absolute]
                [--data-target HOST:PORT | --allow-target RULE ...]
                [-o DIR] [--inline-secrets] [--enable-quic]
    Generate paired configs with fresh key material. Writes 0600 sidecar
    secret files by default. --allow-target limits the targets that clients may
    choose; without it, every public target is allowed.

plx seal [-c parallax.toml] [--output BUNDLE] [--host-key PATH]
         [--remove-generated-sidecar]
    Encrypt regular config secrets into a machine-bound sealed bundle
    (default: <config-path>.secrets.enc) under a host-local key and rewrite
    the config to reference it. Retains plaintext sidecars by default.
    The Absolute offline key stays outside the sealed bundle.
    With a custom --host-key, set PARALLAX_HOST_KEY_FILE at runtime.
```

</details>

<details>
<summary><strong>Minimal server and client TOML configuration</strong></summary>

#### Server (`parallax.server.toml`)

```toml
mode = "server"

[crypto]
# Must be CSPRNG-generated (>= 32 bytes). Low-entropy PSKs are rejected.
psk = { file = "parallax.server.secrets.toml#psk" }

[traffic]
min_padding = 0
max_padding = 0
min_delay_ms = 0
max_delay_ms = 0
cover_min_interval_ms = 0
cover_max_interval_ms = 0
max_concurrent_streams = 16

[server]
listen = "0.0.0.0:443"
fallback_addr = "cloudflare.com:443"
# allowed_targets = ["*:80", "*:443"]  # optional; without it, every public target
private_key = { file = "parallax.server.secrets.toml#private_key" }
identity_secret_key = { file = "parallax.server.secrets.toml#identity_secret_key" }
replay_cache_path = "/var/lib/parallax/parallax-replay.cache"
authorized_sni = ["cloudflare.com"]
strict_tls13 = true
```

#### Client (`parallax.client.toml`)

```toml
mode = "client"

[crypto]
psk = { file = "parallax.client.secrets.toml#psk" }

[traffic]
min_padding = 0
max_padding = 0
min_delay_ms = 0
max_delay_ms = 0
cover_min_interval_ms = 0
cover_max_interval_ms = 0
max_concurrent_streams = 16

[client]
listen = "127.0.0.1:1080"
server_addr = "YOUR_VPS_IP:443"
sni = "cloudflare.com"
server_public_key = "base64-x25519-public"
server_identity_public_key = "base64-mldsa87-public"
```

#### Supported secret references

`crypto.psk`, `server.private_key`, and `server.identity_secret_key` accept four forms:

```toml
psk = "base64=="                                                  # inline (file is a credential)
psk = { file = "parallax.secrets.toml#psk" }                      # 0600 sidecar (init default)
psk = { env = "PARALLAX_PSK" }                                    # environment or systemd credential
psk = { sealed = "parallax.toml.secrets.enc#config-<hash>.psk" }  # written by `plx seal`
```

#### Operational notes

- **Limiting targets (optional):** Without `server.allowed_targets`, clients may reach every public address and port. A list such as `["*:80", "*:443"]` limits what somebody who got hold of the client credentials can use the server for. Private and internal addresses stay blocked either way.
- **Upgrade the server first:** `traffic.max_concurrent_streams` now defaults to 16 instead of 4. A client that opens more streams per session than its server accepts has the surplus reset.
- **Durable replay journal:** On Unix, `replay_cache_path` must live on a writable local filesystem that supports syncing both the journal file and its parent directory. Any sync failure rejects the authenticated handshake.
- **Custom NAT64 prefixes:** If your network uses an operator-specific NAT64 prefix (including a more-specific prefix inside `64:ff9b:1::/48`), set `nat64_prefixes = ["2606:4700:1234::/96"]` in `[server]` so embedded IPv4 private/metadata checks apply. Supported prefix lengths are 32, 40, 48, 56, 64, and 96.
- See the complete schema in [`ParallaX-DeepWiki/Configuration-Reference.md`](./ParallaX-DeepWiki/Configuration-Reference.md).

</details>

---

## Post-quantum modes

Set `pq_mode` identically in `[client]` and `[server]`. Mismatched tiers fail the handshake, and the client never downgrades to a weaker profile. Legacy aliases `legacy`, `frodo`, and `high` map to `standard`, `fortress`, and `absolute`.

| Tier (`pq_mode`) | Key establishment | Signatures | Inner TCP AEAD | Handshake overhead |
|---|---|---|---|---|
| **Standard**<br/>`standard` (default) | X25519, ML-KEM-1024, PSK | ML-DSA-87 | AES-256-GCM or<br/>ChaCha20-Poly1305 | Baseline (Safari parity measured) |
| **Fortress**<br/>`fortress` | X25519, ML-KEM-1024,<br/>FrodoKEM-1344-AES, PSK | ML-DSA-87 | AES-256-GCM or<br/>ChaCha20-Poly1305 | +43,217 bytes across existing flights |
| **Absolute**<br/>`absolute` | X25519, ML-KEM-1024,<br/>FrodoKEM-1344-AES, PSK +<br/>offline physical-entropy key | ML-DSA-87 and<br/>SLH-DSA-SHA2-256f | ChaCha20-Poly1305<br/>required | +93,073 bytes (+49,856 B signature) |

Generate paired configs for Fortress or Absolute in an empty directory:

```bash
plx init cloudflare.com --server-addr YOUR_VPS_IP:443 --pq-mode fortress

mkdir -m 0700 "$HOME/parallax-absolute"
plx init cloudflare.com --server-addr YOUR_VPS_IP:443 --pq-mode absolute \
  --output "$HOME/parallax-absolute"
```

> [!IMPORTANT]
> Multiplexed streams reuse a completed handshake, but Fortress and Absolute enlarge initial handshake burst sizes. Current Safari traffic parity captures cover **Standard**; Fortress and Absolute have functional loopback coverage. On Linux ARM64, FrodoKEM modes require the CPU to advertise both SHA-3 and SHA-512 instructions, or neither.

### Absolute offline key

Absolute requires an independent 32-byte key captured offline from a validated external physical true random number generator (TRNG). Write the raw 32 binary bytes (not hex or base64, without software PRNG expansion) to an owner-only file and import it once for the peer pair:

```bash
plx import-absolute-key --entropy-file absolute-trng.bin --output parallax.absolute.secrets.toml
```

Provision the resulting `parallax.absolute.secrets.toml` package to both endpoints over a channel separate from the regular PSK, and verify with `plx check --require-secrets -c <config>`.

<details>
<summary><strong>Absolute offline key requirements and rotation rules</strong></summary>

- `plx init --pq-mode absolute` writes `absolute_key = { file = "parallax.absolute.secrets.toml#absolute_key" }` under `[crypto]`. Relative paths resolve from the config directory; point to a separate read-only mount if preferred.
- On Unix, the package must be a regular file of at most 4 KiB with `0600` mode owned by the ParallaX user. On Linux, it must have a single hard link under real directories owned by root or the process user with group/world write bits cleared (unless sticky).
- The package stores `entropy_source = "physical-trng"` and base64 `absolute_key`. ParallaX rejects identical PSK/offline inputs, unmarked packages, and weak-value patterns. An OS CSPRNG dump cannot substitute for a physical capture.
- `plx seal` intentionally leaves the Absolute key file outside the regular sealed credential bundle.
- Whenever either PSK input rotates, update both peers, point `[server].replay_cache_path` to a fresh journal path, and drain active sessions.

</details>

### Cryptographic resilience

Even if outer camouflage TLS traffic keys are exposed, the inner tunnel derives independent session keys and verifies the server's PQ identity proof. See [`docs/security/crypto-readiness.md`](./docs/security/crypto-readiness.md) for cipher pinning (`data_aead`) and [`SPEC.md` §18.1](./SPEC.md#181-cryptographic-agility-and-recovery) for failure and recovery boundaries.

For zero-downtime key or tier migration, bring up a second server endpoint with a distinct `[server].listen` address, fresh 32-byte PSK, and dedicated `replay_cache_path`, verify a client connection, then drain and retire the old endpoint. ParallaX tracks NIST's code-based HQC KEM ([NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final)) for future algorithm diversity.

---

## Embedding

`parallax::embed` (API v13) runs the same client handshake, multiplexer (`relay_mux_stream`), and wire framing inside an iOS or macOS `NEPacketTunnelProvider`, desktop TUN engine, or test harness, without the CLI's SOCKS5 listener, config files, signal handling, or process-global side effects.

```rust
use parallax::embed::{Client, ClientOptions, ClientProfile, MemoryProfile, Target};

let profile = ClientProfile::from_toml_str(&client_toml)?;
let client = Client::start(
    profile,
    ClientOptions::default()
        .with_memory(MemoryProfile::Constrained)
        .with_cert_verifier(platform_verifier),
)?;

let report = client.relay_tcp(Target::Domain(host, 443), read_half, write_half).await?;
let mut udp = client.open_udp(Target::Ip(dns_server)).await?;

client.network_changed(); // Wi-Fi <-> cellular transition
client.shutdown();
```

- **Host-owned runtime:** Runs cleanly on a single-threaded Tokio runtime; `MemoryProfile::Constrained` avoids spawning the process-wide AEAD thread pool.
- **Zero process-global pollution:** Never installs a `tracing` subscriber, reads config/secret files or `RUST_LOG`, binds listeners, calls `setrlimit`/`seccomp`, or leaks background tasks after `shutdown()`.
- **Contract enforcement:** Verified continuously by [`scripts/check-apple.sh`](./scripts/check-apple.sh) and [`tests/embed_contract.rs`](./tests/embed_contract.rs). Read the full API contract in [`EMBEDDING.md`](./EMBEDDING.md).

---

## Verification

ParallaX treats distinguishability, protocol state transitions, memory safety, and side-channel discipline as continuously tested engineering invariants.

| Verification layer | Coverage | Entry point |
|---|---|---|
| **Rust test suite and loopback** | Unit/integration suites, Safari 27 parity fixtures, serial loopback relays, Apple embed contract | `cargo test --locked --no-fail-fast`<br/>[`scripts/check-apple.sh`](./scripts/check-apple.sh) |
| **GFW simulator and traffic lab** | 2024-2026 censor detectors, 1D-CNN + GBDT distinguishers, JA4 census oracle, Safari 27.2 H3 baselines | `cargo test --locked --test gfw_simulator`<br/>[`ci/gfw-lab/`](./ci/gfw-lab/) |
| **TLA+ state-machine models** | 16 exhaustive TLA+ specs (handshake, PQ rekey, identity chunks, mux, records, splice, replay, QUIC, 0-RTT, BBR) + Rust control-flow correspondence | `python3 formal/plx_formal.py check`<br/>[`formal/README.md`](./formal/README.md) |
| **Lean 4 proofs** | Machine-checked record and policy proofs (`Records.lean`, `Policy.lean`) with witness mutation tests | [`formal/lean/`](./formal/lean/) |
| **ProVerif symbolic proofs** | Hybrid PQ rekey and server identity symbolic security queries and compromise models | [`verification/proverif/README.md`](./verification/proverif/README.md) |
| **Kani bounded model checking** | Nonce injectivity, AEAD budgets, disjoint batch reservations, SHAKE cache wipe contracts | [`.github/workflows/kani.yml`](./.github/workflows/kani.yml) |
| **Fuzzing, UB, concurrency, timing** | 28 libFuzzer targets, Miri, Loom/Shuttle concurrency models, ASan/TSan/LSan, `dudect` inbound-reject timing regression gate | [`fuzz/`](./fuzz/)<br/>[`docs/security/README.md`](./docs/security/README.md) |
| **Protocol contract ledger** | 45 SPEC-mapped verification obligations checked across formal, binary E2E, property, and differential layers in PR CI | [`verification/PROTOCOL.md`](./verification/PROTOCOL.md) |

Run the standard local verification pipeline:

```bash
# Formatting, lints, and core test suite
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked --no-fail-fast

# Serial loopback relay tests and GFW simulator
cargo test --locked -- --ignored --test-threads=1
cargo test --locked --test gfw_simulator

# TLA+ model exhaustion and Rust control-flow correspondence
python3 formal/plx_formal.py check
python3 formal/plx_formal.py correspond
```

> [!NOTE]
> Formal models, Kani harnesses, and finite timing measurements verify scoped invariants within explicit bounds; they do not constitute a proof of every wire byte or hardware side channel. See [`docs/security/threat-model.md`](./docs/security/threat-model.md) and [`formal/COVERAGE.md`](./formal/COVERAGE.md). Strict `cargo-vet` fails until remaining source audits complete; PR and release CI surface missing audits separately.

---

## Benchmarks and speed evidence

### Local CPU suite (`plx bench`)

Runs a fixed, non-configurable **73-case** suite across `handshake.crypto`, `handshake.protocol`, `record.aead`, `record.pipeline`, `traffic`, and `state` (including X25519, ML-KEM-1024, FrodoKEM-1344-AES, ML-DSA-87, SLH-DSA-SHA2-256f, and 256 KiB AEAD pipelines) so numbers remain comparable across releases:

```bash
plx bench
plx bench --quick
plx bench --json
```

### Network speed evidence (`plx speed` and `plx netmatrix`)

`plx speed` connects to a live server, runs a fixed warmup plus three upload/download samples with authenticated byte-count confirmation, and emits a structured `parallax.speed.evidence.v2` report (`runs[]` contains TCP first, plus QUIC when `[udp].enabled = true` and the UDP probe verifies). A runtime guard prevents `plx client` and `plx speed` from contending against the same configured server.

```bash
plx speed -c parallax.client.toml --json
plx netmatrix -c parallax.client.toml --json
```

`plx netmatrix` evaluates a reproducible RTT and bandwidth matrix against your configured server over an emulated TCP loopback shaper.

---

## Documentation

| Document | Scope |
|---|---|
| [`SPEC.md`](./SPEC.md) | Normative wire protocol, cryptographic schedule, framing, and recovery specification |
| [`DEPLOYMENT.md`](./DEPLOYMENT.md) | Local-build VPS rollout, `systemd` hardening, secret sealing, QUIC firewalling, rollback |
| [`EMBEDDING.md`](./EMBEDDING.md) | `parallax::embed` API v13 contract for iOS/macOS packet tunnels and TUN hosts |
| [`SECURITY.md`](./SECURITY.md) | Vulnerability disclosure scope, secret handling, and configuration threat model |
| [`docs/security/threat-model.md`](./docs/security/threat-model.md) | Adversary model, distinguishability boundaries, and residual assumptions |
| [`docs/security/crypto-readiness.md`](./docs/security/crypto-readiness.md) | Cryptographic inventory, cipher pinning, and staged migration guide |
| [`verification/PROTOCOL.md`](./verification/PROTOCOL.md) | 45-obligation verification matrix, commands, replay seeds, and coverage limits |
| [`formal/README.md`](./formal/README.md) | TLA+ models, Lean 4 proofs, and Rust source correspondence rules |
| [`ParallaX-DeepWiki/`](./ParallaX-DeepWiki/README.md) | Interlinked technical knowledge base mapped back to source files |
| [`CONTRIBUTING.md`](./CONTRIBUTING.md) | Contribution workflow, verification gates, and coding conventions |

<details>
<summary><strong>Repository layout and DeepWiki quick search</strong></summary>

```text
src/
  cli.rs                  CLI commands and generated config templates
  config.rs               TOML schema, validation, permission checks
  embed.rs                In-process Apple / TUN embedding API (v13)
  secret_store.rs         Sidecar, env, and host-bound sealed secret resolution
  process_hardening.rs    mlock, MADV_DONTDUMP, PT_DENY_ATTACH, Linux seccomp-BPF
  client/                 SOCKS5 parser, local stream traits, mux relay runtime
  handshake/              Client/server handshake, transcript, per-source admission
  crypto/                 X25519, AEAD, crypto pool, ML-KEM, hand-rolled ML-DSA, FrodoKEM, SLH-DSA, replay cache
  tls/                    Clean-room Safari 27 TLS 1.3 and QUIC TLS state machines
  fingerprint/            Safari HTTP/2 and HTTP/3 facade helpers
  protocol/               Binary control commands and encrypted data records
  transport/              TCP transport plus experimental UDP/QUIC fast plane
  traffic.rs              Padding, timing, and cover-traffic shaping
  probe.rs / speed.rs / netmatrix.rs / bench.rs

formal/                   16 TLA+ models, correspondence checker, and Lean 4 proofs
verification/             45-contract ledger, ProVerif models, Loom/Shuttle concurrency, sanitizers
fuzz/                     28 libFuzzer targets covering parsers, codecs, crypto, and admission
tests/                    Integration tests, GFW simulator, JA4 oracle, ACVP & differential tests
ci/gfw-lab/               End-to-end GFW lab harness
scripts/                  deploy-vps.sh, uninstall-vps.sh, check-apple.sh, traffic_lab, wiki_sync, brand
assets/logo/              Logo, its motion and the README figures, all written by scripts/brand/build.py
docs/security/            Threat model, assurance design, crypto readiness
ParallaX-DeepWiki/        Interlinked English technical knowledge base
```

| Search intent | Start here |
|---|---|
| Source file to documentation owner | [Documentation Metadata and Search Graph](./ParallaX-DeepWiki/Documentation-Metadata-Search-Graph.md) |
| Operator rollout (`plx init`, `deploy-vps`, `systemd`, BBR) | [Getting Started and CLI Reference](./ParallaX-DeepWiki/Getting-Started-&-CLI-Reference.md), [Deployment](./ParallaX-DeepWiki/Deployment.md) |
| Product boundary (TCP/TLS default vs experimental QUIC) | [ParallaX Overview](./ParallaX-DeepWiki/ParallaX-Overview.md), [Transport Layer](./ParallaX-DeepWiki/Transport-Layer.md) |
| Validation evidence (`plx speed`, `plx bench`, `gfw_simulator`) | [Probing and Benchmarking](<./ParallaX-DeepWiki/Probing-&-Benchmarking.md>), [GFW Simulator and QUIC Research](<./ParallaX-DeepWiki/GFW-Simulator-&-QUIC-Research.md>) |

</details>

---

## License

Licensed under the [PolyForm Noncommercial License 1.0.0](./LICENSE). You may read, study, run, fork, modify, and contribute for noncommercial purposes; **commercial use of any kind is not permitted**. Forks and modified versions must remain under this license and state that they are based on ParallaX. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE) for full terms.

> [!CAUTION]
> **No AI/ML training.**
> This repository may not be used as training, fine-tuning, or evaluation data, nor distilled into any machine learning or generative AI system. Public availability is not consent to such use. See [`AI_USAGE.md`](./AI_USAGE.md) for the binding terms.
