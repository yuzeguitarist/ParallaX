# Transport Layer

> Navigation: [Index](README.md) | [TCP Transport](TCP-Camouflage-Transport.md) | [GFW Simulator](GFW-Simulator.md)

## Transport

ParallaX's one, fingerprint-hardened transport is TCP:

```text
TCP socket → TLS records → ParallaX encrypted data records
```

## Responsibilities

| Layer | Code | Responsibility |
|---|---|---|
| TCP socket helpers | `src/transport/tcp.rs` | `TCP_NODELAY`, cross-platform TCP keepalive (SO_KEEPALIVE), fd-limit derived relay caps, optional post-connect `SO_SNDBUF`/`SO_RCVBUF` overrides (`[transport]` config). |
| TLS record layer | `src/tls/record.rs` | Read/write exact TLS records and parse headers. |
| Data record layer | `src/protocol/data.rs` | AEAD-sealed payloads inside TLS ApplicationData. |
| Client/server relay | `src/client/runtime.rs`, `src/handshake/server.rs` | Bidirectional application relay. |
| Transport leg abstraction | `src/transport/leg.rs` | Record reader/writer traits that hide how a leg buffers its records from the relay and mux loops. |

## Why one transport

The product line favors one carefully shaped path over multiple half-maintained
transports.

## Validation

- TCP relay behavior: regular and ignored Rust tests
- TLS record behavior: unit tests in `src/tls/record.rs`
- data record behavior: unit tests in `src/protocol/data.rs`
- adversary behavior: [GFW Simulator](GFW-Simulator.md)

Related page: [TCP Camouflage Transport](TCP-Camouflage-Transport.md).
