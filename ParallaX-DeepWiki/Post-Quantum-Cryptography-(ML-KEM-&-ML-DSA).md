# Post-Quantum Cryptography (ML-KEM & ML-DSA)

> Navigation: [Index](README.md) | [Cryptographic Subsystems](Cryptographic-Subsystems.md) | [Session AEAD](Session-Key-Derivation-&-AEAD-Transport.md)

## Components

| Component | Algorithm | Code | Role |
|---|---|---|---|
| PQ KEM | ML-KEM-1024 | `src/crypto/pq.rs` | Shared secret for data-plane rekey (`aws-lc-rs` backend). |
| Additional PQ KEM | FrodoKEM-1344-AES | `src/crypto/frodo.rs` | Additional rekey input in Fortress and Absolute. |
| Server identity | ML-DSA-87 | `src/crypto/identity.rs`, `src/crypto/mldsa/` | Pinned server identity proof. The signature primitive is a hand-rolled FIPS 204 implementation — see [Hand-Rolled ML-DSA-87](Hand-Rolled-ML-DSA-87.md). |
| Additional server identity | SLH-DSA-SHA2-256f | `src/crypto/slh.rs` | Second required signature in Absolute. |
| Classical ECDH | X25519 | `src/crypto/session.rs` | Hybrid rekey input. |
| Symmetric input | PSK | `src/config.rs` | Sandwich rekey binding. |

## Security profiles

Set matching `pq_mode` values in `[client]` and `[server]`. A mismatch fails
the handshake. The client never retries with a weaker profile.

| Profile | Key establishment | Required identity signatures | Inner TCP AEAD |
|---|---|---|---|
| Standard (`standard`, default) | X25519, ML-KEM-1024, PSK | ML-DSA-87 | AES-256-GCM or ChaCha20-Poly1305 |
| Fortress (`fortress`) | X25519, ML-KEM-1024, FrodoKEM-1344-AES, PSK | ML-DSA-87 | AES-256-GCM or ChaCha20-Poly1305 |
| Absolute (`absolute`) | X25519, ML-KEM-1024, FrodoKEM-1344-AES, PSK plus an independent physical-entropy key | ML-DSA-87 and SLH-DSA-SHA2-256f | ChaCha20-Poly1305 |

The legacy spellings `legacy`, `frodo`, and `high` select Standard, Fortress,
and Absolute, respectively. `high` requires the same independent key package.
See [Linux runtime policy](Systemd-Service-&-Security-Hardening.md#in-process-hardening)
for the process controls applied alongside these cryptographic profiles.

With `data_aead = "auto"` the server chooses a permitted data suite using CPU
capabilities. Operators can pin `aes-256-gcm` or `chacha20-poly1305` on both ends
for new sessions. The client rejects a different selection before installing
data keys. Absolute always selects ChaCha20-Poly1305. Native QUIC mux substreams
use ChaCha20-Poly1305, so enabling QUIC rejects an explicit AES pin on either
endpoint. Auto and ChaCha20-Poly1305 remain available with QUIC. The camouflage
handshake, epoch-zero cipher and outer QUIC packets use independent policies.

## Standard PQ rekey flow

```text
client
  ├─ generate fresh X25519 key pair
  ├─ generate ML-KEM-1024 key pair
  └─ send PqRekeyRequest

server
  ├─ encapsulate to client ML-KEM public key
  ├─ compute X25519 shared secret
  ├─ derive hybrid sandwich chain secret
  └─ send ServerKeyExchange

client
  ├─ decapsulate ML-KEM ciphertext
  ├─ compute X25519 shared secret
  └─ derive the same chain secret
```

The sandwich KDF input binds:

- old chain secret
- fresh X25519 shared secret
- ML-KEM shared secret
- PSK/symmetric material

## Server identity proof

The server signs an identity message that includes:

- protocol identity label
- epoch
- transcript hash
- server X25519 public key
- PQ rekey binding hash

The PQ rekey binding hashes the request and response, including the selected
cipher tag. In Absolute both pinned signature verifiers must accept the same
message. All profiles currently require ML-KEM-1024 and ML-DSA-87, so switching
profiles adds cryptographic inputs and checks without removing either dependency.

## Absolute key provisioning

Generate a paired configuration in an empty directory with
`plx init <DEST> --server-addr <HOST>:443 --pq-mode absolute`. The CLI generates
both identity keys and writes a placeholder file reference in each config.
Import a separate 32-byte binary capture from a trusted external physical
TRNG on an offline machine.

```bash
plx import-absolute-key --entropy-file absolute-trng.bin --output parallax.absolute.secrets.toml
```

Provision the resulting TOML once per endpoint over a trusted channel separate
from the regular PSK. Keep both PSK inputs independently generated and exactly
32 bytes each. The package's `physical-trng` marker records the operator's
declaration about its source.

```toml
[crypto]
absolute_key = { file = "parallax.absolute.secrets.toml#absolute_key" }
```

Relative references resolve from the config directory. An absolute path can
point at a separate read-only mount. Give the regular file mode `0600`, with
ownership by the running user, and keep it at or below 4 KiB. On Linux, every
directory in the path must be a real directory owned by root or the running
user. The process must be able to traverse those directories. Each directory
must deny group and other writes unless it has the sticky bit. The file must
have one hard link and remain separate from the config and ordinary key files.
Run `plx check --require-secrets -c <config>` as the running account on each endpoint.

The public and private identity configuration fields contain the concatenation
of the ML-DSA and SLH-DSA key bytes, in that order. When either PSK input changes,
update both peers and set the server to a new replay journal with a writable
parent. See the [separate key and rotation instructions](../README.md#absolute-offline-key).

## Operational implications

- Rotating server identity requires distributing the new
  `server_identity_public_key` to clients.
- Identity proof verification failure is a hard client-side failure.

Related pages: [Client Runtime & SOCKS5 Proxy](Client-Runtime-&-SOCKS5-Proxy.md),
[Server Runtime & Probing Resistance](Server-Runtime-&-Probing-Resistance.md), and
[Protocol Commands & Data Records](Protocol-Commands-&-Data-Records.md).
