# ParallaX Overview

> Navigation: [Index](README.md) | [Core Architecture](Core-Architecture.md) | [Getting Started](Getting-Started-&-CLI-Reference.md)

## One-sentence summary

ParallaX is a single-binary Rust proxy that accepts local SOCKS5 traffic,
connects to a ParallaX server through a browser-shaped TLS 1.3 flow, hides
authentication inside ClientHello entropy fields, falls back to a real TLS
origin for unauthenticated traffic, and rekeys the encrypted data plane with a
hybrid post-quantum exchange.

## Current product boundary

| In scope on current `main` | Out of scope / research-only |
|---|---|
| TCP/TLS as the one, fingerprint-hardened transport | Further transports |
| Safari-shaped TLS 1.3 camouflage | Generic "random bytes" obfuscation |
| Local unauthenticated SOCKS5 bound to loopback | Public SOCKS5 listener |
| Fallback passthrough for unauthenticated/probe traffic | Dropping scanners with proxy-shaped errors |
| Profile-specific hybrid KEMs and pinned server identity signatures | CA-based server authentication for the ParallaX identity |
| Source-level GFW simulator tests | Claiming the simulator proves universal bypass |

## Main components

| Component | Role | Code |
|---|---|---|
| CLI | User-facing commands, config generation, benchmark/speed entry points. | `src/cli.rs` |
| Config loader | TOML schema, validation, secret-file permission checks, relative replay-cache paths. | `src/config.rs` |
| Client runtime | Loopback SOCKS5, server dial, TLS camouflage, PQ rekey, identity check, relay. | `src/client/runtime.rs` |
| Server runtime | First-record classification, replay check, fallback passthrough, authenticated relay. | `src/handshake/server.rs` |
| TLS camouflage | Handwritten Safari 27 TLS 1.3 state machine with Safari-shaped ClientHello and HTTP/2 preface support. | `src/tls/safari27.rs`, `src/fingerprint/http2.rs` |
| Cryptography | PSK/X25519 auth, configurable data AEAD, profile-specific ML-KEM/FrodoKEM and ML-DSA/SLH-DSA, replay cache. | `src/crypto/` |
| Wire protocol | Binary control commands and encrypted TLS ApplicationData records. | `src/protocol/` |
| Operations | Local-build VPS deploy/uninstall, systemd hardening, BBR/fq setup. | `scripts/` |
| Validation | Unit and integration tests, protocol proofs and correspondence tests, simulator, fixtures, and benchmarks. | `tests/`, `formal/`, `src/bench.rs` |

## Data flow at a glance

```text
SOCKS app
  │
  ▼
plx client
  ├─ accepts loopback SOCKS5 CONNECT
  ├─ starts Safari-shaped TLS camouflage to server_addr
  ├─ sends authenticated ClientHello fields
  ├─ performs the configured profile's hybrid rekey
  ├─ verifies the configured profile's pinned identity proof
  └─ relays encrypted data records
        │
        ▼
plx serve
  ├─ authenticates the first ClientHello record
  ├─ falls back to fallback_addr on probe/unauthorized input
  ├─ resolves fixed or client-requested target
  └─ relays application data over TCP
```

## Design principles

1. **Keep one real Safari-shaped protocol path.** The camouflage path is the
   handwritten Safari 27 TLS 1.3 implementation in `src/tls/safari27.rs`, not
   a configurable set of browser profiles.
2. **Make denial indistinguishable from an ordinary website path.** Probe and
   auth failures are forwarded to the fallback origin.
3. **Keep operational defaults speed-first.** Generated traffic shaping is zero
   padding, zero delay, and zero cover traffic, and multiplexing is on by
   default across up to four concurrent SOCKS streams over one authenticated
   session.
4. **Prefer measured evidence over claims.** `plx probe`, `plx speed`,
   `plx bench`, fixtures, and simulator tests all produce repeatable evidence.

## Where to go next

- Operators: [Getting Started & CLI Reference](Getting-Started-&-CLI-Reference.md)
- Maintainers: [Core Architecture](Core-Architecture.md)
- Security reviewers: [Cryptographic Subsystems](Cryptographic-Subsystems.md)
- Deployment owners: [Deployment](Deployment.md)
