# Cryptographic Subsystems

> Navigation: [Index](README.md) | [ClientHello Auth](<ClientHello-Authentication-(PSK-+-X25519).md>) | [PQ & Identity](<Post-Quantum-Cryptography-(ML-KEM-&-ML-DSA).md>)

## Map

| Subsystem | Code | Purpose |
|---|---|---|
| ClientHello authentication | `src/crypto/auth.rs` | Hide authentication material in ClientHello entropy fields. |
| X25519/session keys | `src/crypto/session.rs` | Derive initial directional AEAD keys and nonce bases. |
| AEAD transport | `src/crypto/session.rs`, `src/protocol/data.rs` | Seal/open framed data records. |
| Parallel AEAD pool | `src/crypto/parallel.rs` | Process-wide worker pool that fans bulk seal/open across cores. |
| ML-KEM-1024 | `src/crypto/pq.rs` | Post-quantum shared secret for rekeying (`aws-lc-rs` backend). |
| FrodoKEM-1344-AES | `src/crypto/frodo.rs` | Additional KEM contribution in Fortress and Absolute. |
| ML-DSA-87 | `src/crypto/identity.rs`, `src/crypto/mldsa/` | Server identity proof pinned by client config; signature is a hand-rolled FIPS 204 implementation. See [Hand-Rolled ML-DSA-87](Hand-Rolled-ML-DSA-87.md). |
| SLH-DSA-SHA2-256f | `src/crypto/slh.rs` | Second required, hash-based server identity signature in Absolute. |
| Replay cache | `src/crypto/replay.rs` | Reject captured/replayed authenticated handshakes. |
| Secret store | `src/secret_store.rs` | Machine-bound sealing of config secrets. See [Secret Store & Sealed Configs](Secret-Store-&-Sealed-Configs.md). |
| Process hardening | `src/process_hardening.rs` | Best-effort key memory protection and dump suppression. |

## Handshake phases

1. **ClientHello authentication.** PSK and X25519 material are bound into
   `ClientHello.random` and compatibility `SessionID`.
2. **Initial session keys.** The client and server derive matching directional
   AEAD keys from the X25519 shared secret, effective PSK and transcript hash.
3. **PQ rekey.** The client sends ML-KEM public key plus fresh X25519 public
   key. Fortress and Absolute add FrodoKEM. The server encapsulates and both
   sides compute a hybrid sandwich chain secret.
4. **Server identity proof.** The server signs transcript/key material with
   ML-DSA-87 and, in Absolute, SLH-DSA-SHA2-256f. The client verifies the required
   signatures with its pinned keys before it allows relay traffic.
5. **Data relay.** Application bytes are sealed into TLS ApplicationData-shaped
   records with padding/timing behavior from config.

## Design intent

- **No custom visible auth extension.** The public wire shape remains a TLS
  ClientHello and subsequent TLS records.
- **No CA dependency for ParallaX identity.** The TLS fallback path uses WebPKI
  for the camouflage origin. ParallaX server identity uses the separately
  configured signature pins.
- **Replay-aware first record.** Captured authenticated ClientHellos are not
  reusable across restarts when the replay cache persists.
- **Best-effort secret hygiene.** Secrets are zeroized where practical and
  protected with `mlock`/`MADV_DONTDUMP` on supported Unix systems.

## Formal verification

Lean proves nonce uniqueness in a direction and key epoch, disjoint record
reservations, counter and AES-GCM bounds, and the cipher-policy and Absolute
dual-signature acceptance rules for the modeled inputs and assumptions. The
`formal` workflow checks the proofs, regenerates executable witness data, and
compares it with Rust tests that call production functions. A separate source
correspondence check detects drift in the Rust code the proofs depend on.
Mutation tests modify isolated copies and verify that the check rejects the
changed security rules. The proof scope covers these protocol properties.
Cryptographic primitive security, implementation timing, and OS execution
remain separate assumptions or verification targets. [Formal verification](../formal/README.md)

## Related pages

- [ClientHello Authentication (PSK + X25519)](<ClientHello-Authentication-(PSK-+-X25519).md>)
- [Session Key Derivation & AEAD Transport](Session-Key-Derivation-&-AEAD-Transport.md)
- [Post-Quantum Cryptography (ML-KEM & ML-DSA)](<Post-Quantum-Cryptography-(ML-KEM-&-ML-DSA).md>)
- [Hand-Rolled ML-DSA-87](Hand-Rolled-ML-DSA-87.md)
- [Replay Protection](Replay-Protection.md)
- [Secret Store & Sealed Configs](Secret-Store-&-Sealed-Configs.md)
