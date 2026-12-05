# Getting Started & CLI Reference

> Navigation: [Index](README.md) | [Configuration](Configuration-Reference.md) | [Deployment](Deployment.md)

## Requirements

- A recent stable Rust toolchain with Cargo. `Cargo.toml` declares Rust 1.89 as its minimum.
- A fallback TLS origin that is reachable from the VPS
- A VPS that can listen on the configured TCP port, usually `443`

Build locally:

```bash
cargo build --locked --release
```

Install locally:

```bash
cargo install --locked --path .
```

## Beginner workflow

```bash
# 1. Check a camouflage/fallback origin.
plx probe cloudflare.com

# 2. Generate paired config files in the current directory.
plx init cloudflare.com --server-addr YOUR_VPS_IP:443

# 3. Deploy with the guided wizard.
bash scripts/deploy-vps.sh

# 4. Run the local client and browse through SOCKS5.
plx client -c target/parallax-deploy/<host>/parallax.client.toml
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

By default `plx init` writes `parallax.server.toml` and `parallax.client.toml`
plus their `parallax.server.secrets.toml` / `parallax.client.secrets.toml` 0600
sidecar files, so the secrets stay out of the config files and a leaked config
alone is not a credential. Pass `--inline-secrets` to write the legacy
all-in-one configs instead. All files are created with mode `0600` on Unix and
`init` refuses to overwrite existing files.

## Command summary

| Command | Purpose | Notes |
|---|---|---|
| `plx check [-c FILE] [--require-secrets]` | Validate TOML, traffic bounds, client bind address, server SNI allowlist, file permissions, and available secrets. | `--require-secrets` fails if a secret cannot be resolved. Ordinary output includes `pq_mode`, `data_aead`, and whether experimental QUIC is enabled. On success, `--server-listener` prints only the server bind address and UDP-enabled boolean. |
| `plx keygen` | Print a fresh X25519 key pair. | Useful for manual config work. |
| `plx crypto-self-test` | Run a local AEAD derivation/seal/open sanity check. | Does not contact the network. |
| `plx serve [-c FILE]` | Start the server listener. | Long-lived process hardening runs before config use. |
| `plx client [-c FILE]` | Start the loopback SOCKS5 client. | Uses a runtime guard to avoid conflicts with `plx speed`. |
| `plx speed [-c FILE] [--json]` | Run one network speed evidence test against the configured server. | Fixed warmup + three samples per direction; JSON contains `runs[]` with TCP first and optional QUIC second. |
| `plx netmatrix [-c FILE] [--json]` | Run a reproducible TCP RTT/bandwidth speed matrix against the configured server. | Controls the measured link with a loopback shaper. |
| `plx bench [--quick] [--json]` | Run the fixed CPU benchmark suite. | `--quick` is a smoke profile, not a custom benchmark knob. |
| `plx config-template ...` | Print paired server/client TOML templates to stdout. | Advanced mode; no file writes. |
| `plx probe [DEST] [-c FILE]` | Probe an explicit or config-derived camouflage target. | Accepts `domain`, `domain:port`, or `https://domain`. |
| `plx init <DEST> ...` | Generate paired config files with fresh key material. | Secrets go into 0600 sidecar files by default; `--inline-secrets` writes the legacy all-in-one config. Use `-o DIR` to choose the output directory. |
| `plx seal [-c FILE] [--output BUNDLE] [--host-key PATH]` | Encrypt a config's secrets into a machine-bound sealed bundle and rewrite the config to reference it. | Default bundle `<config-path>.secrets.enc`; entries are scoped to the config, including with a shared `--output`. See [Secret Store & Sealed Configs](Secret-Store-&-Sealed-Configs.md) for re-sealing and migration. |

The UDP/QUIC fast plane is enabled via `[udp].enabled` in the server and client
configs. `plx init --enable-quic` sets this field on both profiles it generates.

## Important options

### `plx init`

```text
plx init <DEST>
  --server-addr <HOST:PORT>      client-visible server address
  --server-listen <ADDR:PORT>    server bind address, default 0.0.0.0:443
  --client-listen <ADDR:PORT>    local SOCKS address, default 127.0.0.1:1080
  -o, --output <DIR>             output directory, default .
  --inline-secrets               write secrets inline (legacy) instead of 0600 sidecars
  --enable-quic                  enable UDP/QUIC in both generated profiles
  --pq-mode <MODE>               standard (default), fortress, or absolute
```

### `plx probe`

```text
plx probe [DEST] -c parallax.toml
```

When `DEST` is omitted, `probe` infers a target from config:

- server mode: `server.fallback_addr` and the first `server.authorized_sni`
- client mode: `client.sni`

### `plx speed`

`plx speed` reads a client config, performs a real ParallaX handshake, and emits
either text or JSON. The JSON schema is `parallax.speed.evidence.v2`. The
`runs[]` array starts with TCP and includes QUIC when `[udp].enabled` is on and
the UDP probe verifies. Upload timing includes the authenticated server
confirmation of the received byte count. With `--json`, diagnostic logs go to
standard error.

## Verification commands

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked --no-fail-fast
cargo test --locked -- --ignored --test-threads=1
cargo test --locked --test gfw_simulator
```

Use [Protocol Benchmarks](Protocol-Benchmarks.md) for local CPU timing and
[Camouflage Target Probe](Camouflage-Target-Probe.md) for fallback-origin
selection details.

The protocol proofs and their Rust correspondence checks run in the `formal`
workflow. See [Formal verification](Cryptographic-Subsystems.md#formal-verification).
