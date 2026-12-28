# ParallaX Protocol Specification

**Version:** 1 (wire protocol `PX1`)
**Status:** Descriptive specification of the reference implementation (Rust).
**Audience:** Implementers building an interoperable client or server in another language.

---

## 0. About This Document

This document specifies the ParallaX censorship-resistant proxy protocol at the
level of detail required to produce an **independent, interoperable
reimplementation** without reading the reference source. Every constant, label,
size, and byte layout below is taken from the reference implementation; where a
value is security-critical for interoperability it is cited inline with its
source file.

ParallaX is a **circumvention transport**: a client forwards application traffic
(typically SOCKS5) to a server, which relays it to arbitrary destinations. Its
design goal is that, to a passive or active network observer, a ParallaX flow is
**byte-for-byte indistinguishable from a Safari 27/27 connection to a real TLS or
QUIC origin**, while authenticated peers run a fully independent
post-quantum-secure tunnel inside that carrier.

Two transport planes exist and are interoperable peers of the same handshake
secrets:

- **TCP plane** — disguised as Safari 27 **TLS 1.3 over TCP + HTTP/2**.
- **QUIC plane** — disguised as Safari **QUIC v1 + HTTP/3** (wire shape
  recaptured against Safari 27.3 and 27.2; §12).

A conforming implementation MAY implement only one plane. The TCP plane is the
normative baseline; the QUIC plane is an optional accelerated path that reuses
the same identities and command/data framing.

### 0.1 Requirements language

The key words MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, MAY are to be
interpreted as in RFC 2119.

### 0.2 Conventions

- All multi-byte integers on the ParallaX wire are **big-endian (network byte
  order)** unless explicitly stated otherwise.
- `u8`, `u16`, `u32`, `u64` denote unsigned integers of 8/16/32/64 bits.
- `||` denotes byte concatenation.
- `X[a..b]` denotes bytes `a` (inclusive) through `b` (exclusive) of `X`,
  zero-indexed.
- Byte-string literals are written `b"..."` (ASCII) or as hex `0xNN`.
- "Carrier" = the cover protocol (TLS/QUIC record stream) that transports
  ParallaX messages.
- "Inner" = the ParallaX protocol running inside the carrier's encrypted records.

---

## 1. Protocol Overview

```
   Application (browser, curl, ...)
        │  SOCKS5  (CONNECT)
        ▼
   ┌──────────────┐        Carrier: Safari-27 TLS1.3/H2  (TCP)         ┌──────────────┐
   │ ParallaX     │  ════  or Safari-27 QUIC v1/H3       (UDP)  ════►  │ ParallaX     │
   │ Client       │        camouflaged, authenticated                  │ Server       │
   └──────────────┘                                                    └──────┬───────┘
                                                                              │ TCP/UDP
                                                                              ▼
                                                                    Destination (the CONNECT
                                                                    target — not the fallback
                                                                    origin of §13)
```

A ParallaX session proceeds in four phases:

1. **Carrier handshake / authentication (Phase A).** The client opens what
   looks like an ordinary Safari TLS (or QUIC) connection to the server's
   public address. The client's identity and freshness proof are **steganographically
   embedded** in fields a real Safari client randomizes — the TLS
   `ClientHello.random` and `session_id` (TCP plane), or the QUIC
   `Initial`'s `ClientHello.random` (QUIC plane). The server **always** bridges
   the connection to a real fallback origin and relays that origin's genuine
   TLS/QUIC handshake to the client (origin-splice; §7.1, §13); an unauthenticated
   or replayed peer is relayed to the origin indefinitely, so probing reveals
   nothing.

2. **Inner cryptographic handshake (Phase B).** Once the carrier is established
   and the client authenticated, the peers run a post-quantum-hybrid key
   exchange: the server proves possession of a long-term **ML-DSA-87** identity,
   contributes an ephemeral **X25519 + ML-KEM-1024** key share, and both sides
   derive AEAD traffic keys bound to the full transcript and a shared PSK.
   A configured `fortress` or `absolute` profile also uses ephemeral
   **FrodoKEM-1344-AES**. The `absolute` profile additionally requires an
   **SLH-DSA-SHA2-256f** server signature (§5.6) and a separately provisioned
   32-byte physical-entropy key (§5.2.1).

3. **Command (Phase C).** The client sends a `CONNECT` message naming the
   destination host/port (optionally with 0-RTT initial payload).

4. **Data relay / multiplexing (Phase D).** Bidirectional data flows as a
   stream of AEAD-sealed application-data records. A `MUX` framing layer allows
   many logical streams over one carrier connection, plus cover traffic.

All Phase B–D bytes travel **inside** the carrier's encrypted records, so the
ParallaX magic numbers (`PX1...`) are never visible on the wire — they are only
seen by a peer who already holds the session keys.

### 1.1 Design invariants (normative for camouflage)

A conforming implementation MUST preserve these properties; violating any of
them defeats the protocol's purpose:

- **I1 — Indistinguishable bytes.** Every byte a passive observer sees on the
  carrier MUST be a value a real Safari 27 client/server could emit, in the same
  order and with the same record/packet sizing distribution (§11, §12).
  Existing sizing-parity measurements cover Standard. Fortress and Absolute
  retain the outer carrier and record framing, with larger inner handshake
  flights whose aggregate sizes are observable.
- **I2 — No tells on carrier rejection.** Carrier authentication failure,
  malformed carrier input and pending-admission refusal (including a known
  replay) MUST funnel into the real origin serving a non-ParallaX client.
  After valid inner data proof on an admitted session, malformed inner messages,
  policy refusal or failed persistent replay commit instead use graceful close
  (§7.4/§8). These paths MUST NOT emit a ParallaX-specific plaintext error,
  RST timing pattern or externally visible close code.
- **I3 — Fail-closed crypto.** Any AEAD open failure, nonce exhaustion, or
  transcript mismatch MUST terminate the session; partial or ambiguous state MUST
  NOT be exposed.
- **I4 — Forward-secret, PQ-bound keys.** Traffic keys MUST be bound to the
  ephemeral X25519 and configured KEM shares, the PSK, and the exact carrier
  transcript (§5.3–§5.7). The client verifies every server signature required by
  its configured profile (§5.6). Each signature binds the same transcript,
  epoch, and ephemerals.

---

## 2. Terminology

| Term | Definition |
|------|------------|
| **Carrier** | The cover protocol stream (Safari TLS 1.3 record layer over TCP, or QUIC v1/H3 over UDP) that transports ParallaX messages inside its encrypted records. |
| **Inner protocol** | The ParallaX command/data protocol that runs inside the carrier's encrypted records, invisible to observers. |
| **PSK** | Effective ParallaX pre-shared symmetric secret, identical on both peers. Standard and Fortress use the configured PSK. Absolute derives its PSK from two independently provisioned secrets (§5.2.1). |
| **Server static identity (X25519)** | Long-term X25519 keypair. The client knows the server's static public key; used to derive the ClientHello carrier mask and to authenticate the embedded auth tag. |
| **Server signing identity** | Long-term ML-DSA-87 keypair, with an additional SLH-DSA-SHA2-256f keypair in `absolute`, proving server authenticity in Phase B. |
| **Carrier auth** | The steganographic embedding of `{parallax_x25519_public, timestamp, nonce, tag}` in the ClientHello's `random`+`session_id` (TCP) or `random` (QUIC). |
| **Transcript hash** | `SHA-256` over a domain-separated concatenation of the carrier ClientHello and ServerHello records; binds all later keys to the exact handshake bytes. |
| **Chain secret** | The 32-byte master secret derived after Phase B; root of the traffic-key schedule, ratcheted forward on PQ rekey. |
| **Epoch** | A `u64` counter, starting at 0, incremented on each rekey. Bound into every derived key. |
| **Record** | One AEAD-sealed unit on the carrier (a TLS 1.3 application-data record on the TCP plane). |
| **Sequence** | Per-direction `u64` record counter (starts at 0, resets to 0 on rekey) that perturbs the AEAD nonce. |
| **MUX frame** | The inner stream-multiplexing unit (`PX1M`) carrying a stream id, a kind, and a payload. |
| **Origin-splice** | The server's default behavior of transparently bridging the carrier to a real fallback origin so the connection is a genuine TLS/QUIC session to that origin. The server **always** bridges to the origin on every accepted connection; it diverges from this only when an authenticated client sends `PX1Q` (then it takes the connection over). An unauthenticated or replayed peer is therefore relayed to the origin indefinitely. |
| **0-RTT initial payload** | Application bytes the client speculatively attaches to the `CONNECT` so the first request reaches the destination target (not the fallback origin) without an extra round trip. |

---

## 3. IANA-style Registry / Constants

This section is the authoritative registry of all on-wire constants. Other
sections reference these by name.

### 3.1 Inner message magics (4-byte ASCII)

All inner messages begin with a 4-byte ASCII magic. These appear only inside
encrypted records.

| Magic (ASCII) | Hex | Message | Direction | §  |
|---------------|-----|---------|-----------|----|
| `PX1C` | `50 58 31 43` | CONNECT | C→S | 6.1 |
| `PX1Q` | `50 58 31 51` | PQ_REKEY request | C→S | 5.7 |
| `PX1K` | `50 58 31 4B` | SERVER_KEY_EXCHANGE | S→C | 5.7 |
| `PX1S` | `50 58 31 53` | SERVER_IDENTITY (inner proof, carried in `PX1I`) | S→C | 5.6 |
| `PX1I` | `50 58 31 49` | SERVER_IDENTITY_CHUNK | S→C | 5.6 |
| `PX1F` | `50 58 31 46` | FRAMED_CHUNK (generic chunk reassembly) | both | 5.8 |
| `PX1M` | `50 58 31 4D` | MUX_FRAME | both | 7 |
| `PX1A` | `50 58 31 41` | UDP_ASSOCIATE (MUX OPEN payload; status reply) | both | 6.7 |
| `PX1G` | `50 58 31 47` | UDP_REQUEST (negotiate QUIC plane) | C→S | 9.1 |
| `PX1O` | `50 58 31 4F` | UDP_OFFER | S→C | 9.1 |
| `PX1P` | `50 58 31 50` | UDP_PROBE_ACK | C→S | 9.1 |
| `PX1N` | `50 58 31 4E` | UDP_DECLINE | S→C | 9.1 |
| `PX1T` | `50 58 31 54` | SPEED_TEST request | C→S | (diagnostic) |
| `PX1W` | `50 58 31 57` | SPEED warmup-download-done | S↔C | (diagnostic) |
| `PX1V` | `50 58 31 56` | SPEED warmup-upload-done | S↔C | (diagnostic) |
| `PX1D` | `50 58 31 44` | SPEED download-done | S↔C | (diagnostic) |
| `PX1U` | `50 58 31 55` | SPEED upload-done | S↔C | (diagnostic) |

`SPEED_*` messages are an optional, non-essential bandwidth self-test and may be
omitted by a minimal implementation. The reference bounds each speed phase to at
most `MAX_EMPTY_RECORDS_PER_PHASE = 4096` payload-less (padding-only) records in
total — not per consecutive run — and aborts the phase beyond that, so a peer
that pads indefinitely cannot pin the loop.

**Teardown markers (fixed plaintext, not magic-prefixed messages).** Two
fixed-byte markers are sealed as ordinary records to coordinate clean teardown
between the TCP and QUIC planes (used only when both planes are active):

| Marker bytes (ASCII) | Meaning |
|----------------------|---------|
| `b"PX1Z-quic-relay-done"` (20 B) | the QUIC-plane relay finished; signals the TCP side to tear down |
| `b"PX1Z-speed-quic-done"` (20 B) | the QUIC-plane speed test finished |

A TCP-only implementation never emits or sees these. Separately, when a QUIC
relay drains cleanly the connection is closed with QUIC **application close code
`RELAY_IDLE_CLOSE_CODE = 1`** (not 0), distinguishing a normal idle teardown
from an error.

### 3.2 MUX frame kinds (1 byte)

| Value | Kind | Meaning | stream_id rule |
|-------|------|---------|----------------|
| `1` | OPEN | Open a new logical stream; payload is a `CONNECT` message, or a `UDP_ASSOCIATE` message for a datagram stream (§6.7). | non-zero |
| `2` | DATA | Stream payload bytes. | non-zero |
| `3` | FIN | Graceful half-close (no more data this direction). | non-zero |
| `4` | RESET | Abort the stream. | non-zero |
| `5` | COVER | Cover/padding traffic, discarded by receiver. | MUST be 0 |

### 3.3 Cipher-suite negotiation tag (1 byte)

Carried as the trailing byte of `SERVER_KEY_EXCHANGE` (§5.6).

| Value | AEAD |
|-------|------|
| `0x00` | ChaCha20-Poly1305 |
| `0x01` | AES-256-GCM |

### 3.4 TLS carrier record constants

| Name | Value | Meaning |
|------|-------|---------|
| `TLS_HEADER_LEN` | `5` | record header bytes |
| `TLS_LEGACY_VERSION` | `0x03 0x03` | record `legacy_version` field |
| `TLS_CONTENT_HANDSHAKE` | `0x16` | content type: handshake |
| `TLS_CONTENT_APPLICATION_DATA` | `0x17` | content type: application data |
| `TLS_CONTENT_ALERT` | `0x15` | content type: alert |
| `MAX_TLS_RECORD_PAYLOAD` | `16384` | max cleartext record payload (16 KiB) |
| `OUTER_TLS_RECORD_LIMIT` | `16401` | `MAX_TLS_RECORD_PAYLOAD + 17`; max sealed inner record payload (Safari-27-matched) |
| ChangeCipherSpec record | `14 03 03 00 01 01` | emitted for TLS-1.3 middlebox compat |

### 3.5 Cryptographic sizes

| Name | Value (bytes) |
|------|---------------|
| X25519 private / public / shared | 32 / 32 / 32 |
| ML-KEM-1024 public key | 1568 |
| ML-KEM-1024 secret (decapsulation) key | 3168 |
| ML-KEM-1024 ciphertext | 1568 |
| ML-KEM-1024 shared secret | 32 |
| FrodoKEM-1344-AES public key | 21520 |
| FrodoKEM-1344-AES secret (decapsulation) key | 43088 |
| FrodoKEM-1344-AES ciphertext | 21696 |
| FrodoKEM-1344-AES shared secret | 32 |
| ML-DSA-87 public key | 2592 |
| ML-DSA-87 secret key | 4896 |
| ML-DSA-87 signature | 4627 |
| SLH-DSA-SHA2-256f public key | 64 |
| SLH-DSA-SHA2-256f secret key | 128 |
| SLH-DSA-SHA2-256f signature | 49856 |
| AEAD key (`KEY_LEN`) | 32 |
| AEAD nonce (`NONCE_LEN`) | 12 |
| AEAD tag (`AEAD_TAG_LEN`) | 16 |
| HKDF/HMAC hash | SHA-256 (32-byte output) |
| `SESSION_ID_LEN` | 32 |
| `AUTH_TAG_LEN` | 16 |
| `STATEFUL_AUTH_TAIL_LEN` | 16 (= `SESSION_ID_LEN − AUTH_TAG_LEN`) |
| `AUTH_TIMESTAMP_LEN` | 8 |
| `AUTH_NONCE_LEN` | 8 (= tail − timestamp) |

### 3.6 Framing length constants

| Name | Value | Meaning |
|------|-------|---------|
| `MAX_HOST_LEN` | 255 | max CONNECT host length |
| `CONNECT_FIXED_LEN` | 12 | `4(magic)+2(hostlen)+2(port)+4(payloadlen)` |
| `MUX_FRAME_FIXED_LEN` | 13 | `4(magic)+4(stream_id)+1(kind)+4(payload_len)` |
| `DATA_RECORD_WIRE_OVERHEAD` | 18 | `2(pad-len field)+16(AEAD tag)` |
| `PADDING_LEN_FIELD` | 2 | self-describing pad-length trailer size |
| `MAX_PQ_HANDSHAKE_FRAME` | 4096 | `standard` reassembly limit per PQ key-exchange message |
| `fortress` / `absolute` PQ reassembly limits | 23129 / 23305 | complete `PX1Q` / `PX1K` bytes |
| `absolute` identity reassembly limit | 54491 | complete `PX1S` bytes |
| `PQ_HANDSHAKE_CHUNK_MIN_PLAINTEXT` | 256 | min per-chunk plaintext |
| `PQ_HANDSHAKE_CHUNK_MAX_PLAINTEXT` | 1024 | max per-chunk plaintext |
| `PQ_CHUNK_FRAME_HEADER_LEN` | 16 | chunk reassembly header length |
| `MAX_INITIAL_PAYLOAD_CAPTURE` | 4096 | max 0-RTT initial-payload bytes captured at the SOCKS front-end (§15.1) |
| `INITIAL_PAYLOAD_CAPTURE_TIMEOUT` | 2 ms | fixed capture window for the 0-RTT payload (no jitter) |
| `POST_HANDSHAKE_DRAIN_LIMIT` | 4 | max origin post-handshake records the client drains before Phase B (§7.3) |
| `H2_SETTINGS_TIMEOUT` | 1500 ms | per-record wait for the origin's HTTP/2 SETTINGS before Phase B (§7.3) |

### 3.7 Record-size shaping centers

| Name | Values |
|------|--------|
| `CONNECT_RECORD_SIZE_BANDS` | `[286, 339, 469, 519, 569, 713, 735, 1353]` |
| `PQ_FLIGHT_RECORD_TARGETS` | `[286, 339, 469, 519, 569, 713, 735, 1203, 1353, 1440, 1459, 2382, 2911, 3448]` |
| `SHAPED_RECORD_SIZE_JITTER` | `96` |
| `PQ_FLIGHT_RECORD_MIN` | `144` |
| `PQ_FLIGHT_AGGREGATE_PAD_MIN` / `_MAX` | `64` / `512` |

### 3.8 UDP-negotiation constants

| Name | Value |
|------|-------|
| `UDP_NEGOTIATION_VERSION` | 1 |
| `UDP_OFFER_ID_LEN` | 16 |
| `OFFER_DCID_LEN` | 8 (the first-Initial DCID is the first 8 bytes of `offer_id`, §12.5) |
| `SAFARI_INITIAL_CRYPTO_CHUNK` | 999 (max client Initial CRYPTO bytes per packet, §12.5) |
| `UDP_DECLINE_DISABLED` / `_UNSUPPORTED` | 0 / 1 |
| `UDP_CC_BBR` / `UDP_CC_BRUTAL` | 0 / 1 |
| `UDP_FEC_OFF` / `_ADAPTIVE` / `_RS` | 0 / 1 / 2 |

### 3.9 Domain-separation labels (exact ASCII)

These labels are security-critical: an implementation MUST use the exact byte
strings below or it will not interoperate.

**Handshake / transcript / auth:**
- `b"ParallaX v1 handshake transcript"`
- `b"ParallaX v1 HRR handshake transcript"`
- `b"ParallaX v1 ClientHello authentication"`
- `b"ParallaX v4 ClientHello carrier mask key"`
- `b"ParallaX v4 ClientHello.random mask"`
- `b"ParallaX v4 ClientHello session_id tail mask"`
- `b"ParallaX v3 masked stateful rustls ClientHello auth"`

**Traffic-key schedule:**
- `b"ParallaX v1 Absolute PSK combiner"` (HKDF-Extract salt for Absolute)
- `b"ParallaX v2 initial psk+x25519 chain secret"`
- `b"client appdata key"`, `b"server appdata key"`
- `b"client appdata nonce"`, `b"server appdata nonce"`
- `b"ParallaX v1 client appdata"` (AAD, C→S)
- `b"ParallaX v1 server appdata"` (AAD, S→C)

**Substream (mux) keys:**
- `b"ParallaX v1 mux substream client key"`
- `b"ParallaX v1 mux substream server key"`
- `b"ParallaX v1 mux substream client nonce"`
- `b"ParallaX v1 mux substream server nonce"`

**Server identity / PQ rekey:**
- `b"ParallaX v2 ML-DSA-87 server identity"` (ML-DSA signing context)
- `b"ParallaX v2 SLH-DSA-SHA2-256f server identity"` (SLH-DSA signing context)
- `b"ParallaX v2 server identity proof"` (signed message label)
- `b"ParallaX v1 PQ rekey identity binding"`
- `b"ParallaX v1 ML-KEM-1024 + FrodoKEM-1344-AES"` (KEM combiner prefix)
- Hybrid-rekey IKM markers: `b"x25519:"`, `b"|mlkem1024:"`, `b"|psk:"`

**Replay cache:**
- `b"ParallaX v1 replay cache MAC key"`
- `b"ParallaX v1 replay cache journal header MAC"`
- `b"ParallaX v1 replay cache journal entry MAC"`
- `b"parallax-replay-cache-v4"` (current on-disk journal version line; v3 is legacy read/upgrade input)

**QUIC origin-splice marker:**
- `b"ParallaX v1 QUIC marker keystream"`
- `b"ParallaX v1 QUIC marker auth key"`
- `b"ParallaX v1 QUIC marker tag"`

**QUIC-plane exporter-bound auth token (§14.1):**
- `b"ParallaX v1 TUDP auth exporter binding"` (RFC 5705 exporter label)
- `b"ParallaX v1 TUDP auth key"` (HKDF-Expand info)
- `b"ParallaX v1 TUDP auth context"` (exporter-context hash label)

---

## 4. Wire Format

### 4.1 Layering

```
┌─────────────────────────────────────────────────────────────┐
│ Inner message  (PX1C / PX1M / PX1K / ...)                   │  ParallaX
├─────────────────────────────────────────────────────────────┤
│ Padded plaintext = message || padding || pad_len(2 BE)      │  data-record framing (§11)
├─────────────────────────────────────────────────────────────┤
│ AEAD seal (key, nonce=base XOR seq)                         │  crypto (§5)
├─────────────────────────────────────────────────────────────┤
│ TLS-1.3 application-data record (0x17 0x03 0x03 len ...)    │  carrier (§4.2)
├─────────────────────────────────────────────────────────────┤
│ TCP                                                         │
└─────────────────────────────────────────────────────────────┘
```

On the QUIC plane the bottom three layers are replaced by QUIC 1-RTT
stream bytes (§9); the inner-message and data-record-framing layers are
identical.

### 4.2 Carrier TLS record (TCP plane)

A carrier record is exactly a TLS 1.3 record:

```
offset  size  field
0       1     content_type   (0x16 handshake | 0x17 application_data | 0x15 alert)
1       2     legacy_version = 0x03 0x03
3       2     length         (u16 BE, length of the following payload)
5       len   payload
```

- The handshake (`0x16`) records carry the camouflaged ClientHello/ServerHello.
  The client emits a ChangeCipherSpec record — the exact 6 bytes
  `14 03 03 00 01 01` (content type `0x14` = change_cipher_spec, version
  `0x0303`, length 1, body `0x01`) — in its **second flight, after reading the
  ServerHello and immediately before the encrypted Finished** (RFC 8446 §D.4).
  Our ClientHello offers neither `early_data` nor `pre_shared_key`, so it is a
  full handshake whose second flight is the post-ServerHello Finished; the CCS
  belongs there, not after the ClientHello (the after-ClientHello position only
  matches a 0-RTT/early-data handshake). This is REQUIRED for middlebox-compat
  parity: a 32-byte-`session_id` ClientHello that never sends the compat CCS
  matches no BoringSSL/Safari handshake and is a passive distinguisher. The CCS
  is a non-handshake record and is **NOT folded into the transcript hash** (the
  transcript stays `client_hello_record || server_hello_record`, §5.3); the
  server forwards it verbatim.
- After the handshake completes, all ParallaX inner traffic travels in
  application-data records (`0x17`). The `length` field MUST be ≤
  `MAX_TLS_RECORD_PAYLOAD + 256` on parse; a conforming sealer never produces a
  sealed inner payload larger than `OUTER_TLS_RECORD_LIMIT` (16401).

### 4.3 Sealed inner record payload

The payload of a `0x17` record (after the 5-byte TLS header) is a single
AEAD-sealed unit:

```
ciphertext = AEAD_Seal(key, nonce, plaintext, AAD)   // tag appended
plaintext  = inner_message || padding[pad_len] || pad_len(u16 BE)
```

- `pad_len` is a 2-byte big-endian, **self-describing** trailer placed at the
  END of the plaintext: the last two bytes of the decrypted plaintext give the
  number of padding bytes that immediately precede them.
- Single-stream TCP reserves the trailer `0xffff` for authenticated EOF.
  Its plaintext consists only of optional random padding followed by `0xffff`.
  This record ends one direction and delivers no application bytes.
- For ordinary records the receiver decrypts, reads the trailing `pad_len`, strips `pad_len + 2`
  bytes, and is left with `inner_message`.
- `AAD` is the fixed per-direction label (§5.4): `b"ParallaX v1 client appdata"`
  for client→server records, `b"ParallaX v1 server appdata"` for
  server→client records.
- The on-wire overhead of one record is `DATA_RECORD_WIRE_OVERHEAD = 18` bytes
  (`2` pad-length field + `16` AEAD tag), plus the 5-byte TLS header.

### 4.4 Cursor / length-framing conventions

Inner messages use a simple cursor model. Helpers referenced below:

- `u16()` / `u32()` / `u64()` read a big-endian integer and advance.
- `bytes(n)` reads exactly `n` bytes.
- A length-prefixed blob is `len(u16 or u32 BE) || bytes`.
- Variable trailing fields (e.g. an ML-KEM ciphertext) are framed by a `u32 BE`
  length, and the message MUST consume exactly its declared length (no trailing
  bytes) — otherwise it is rejected (`InvalidPayloadLength`).

---

## 5. Cryptographic Specification

### 5.1 Primitives

| Role | Algorithm | Standard |
|------|-----------|----------|
| Hash | SHA-256 | FIPS 180-4 |
| MAC | HMAC-SHA-256 | RFC 2104 |
| KDF | HKDF-SHA-256 (Extract + Expand) | RFC 5869 |
| Classical KEX | X25519 | RFC 7748 |
| PQ KEM | ML-KEM-1024 | FIPS 203 |
| Additional PQ KEM (`fortress` and `absolute`) | FrodoKEM-1344-AES | ISO/IEC 18033-2:2006/Amd 2:2026 |
| PQ Signature | ML-DSA-87 | FIPS 204 |
| Additional PQ signature (`absolute`) | SLH-DSA-SHA2-256f | FIPS 205 |
| AEAD (suite 0) | ChaCha20-Poly1305 | RFC 8439 |
| AEAD (suite 1) | AES-256-GCM | NIST SP 800-38D |

All AEADs use a 32-byte key, 12-byte nonce, 16-byte tag.

**Serialization (no ParallaX-specific wrapping).** All asymmetric values appear
on the wire in their standard serialized form — there is no ParallaX envelope,
length tag, or compression around them beyond the message framing of §6:

- **X25519** keys and shared secrets are the raw 32-byte little-endian
  encodings of RFC 7748 (standard clamping applies inside the X25519 function;
  an implementer should use a conformant X25519 and not reimplement clamping).
- **ML-KEM-1024** keys, ciphertexts, and shared secrets are the FIPS 203
  serialized byte strings: encapsulation key 1568 B, decapsulation key 3168 B,
  ciphertext 1568 B, shared secret 32 B. ParallaX transmits exactly these bytes
  (e.g. in `PX1Q`/`PX1K`, §6.2/§6.3).
- **FrodoKEM-1344-AES** uses the standard salted variant with a 21520-byte
  encapsulation key, 21696-byte ciphertext, and 32-byte shared secret.
  Encapsulation keys and ciphertexts follow the ML-KEM bytes in `PX1Q`
  and `PX1K` (§6.2/§6.3).
- **ML-DSA-87** public keys and signatures are the FIPS 204 serialized byte
  strings: public key 2592 B, signature 4627 B (detached). ParallaX transmits
  exactly these bytes (e.g. in `PX1S`, §6.4).
- **SLH-DSA-SHA2-256f** uses the pure, context-bound FIPS 205 signature
  interface. The 49856-byte detached signature follows the ML-DSA signature
  in `PX1S` (§6.4).

A reimplementation can use conformant libraries for these primitives and
implement the ParallaX-specific derivations (§5.3–§5.8) above them.

### 5.2 X25519 hygiene (MUST)

Every X25519 shared secret MUST be checked, in constant time, against the
all-zero value before use. A zero shared secret (small-order / non-contributory
point) MUST abort the operation (`DegenerateSharedSecret`). This applies to the
initial KEX and to every PQ rekey. The check (and likewise the ClientHello auth
tag comparison, §7.2, and the QUIC marker tag comparison, §12.7) MUST use a
**constant-time** comparison — never `==`/`memcmp` on secret-derived bytes — to
avoid timing oracles (the reference uses `subtle::ConstantTimeEq`).

The zero-check is applied to the **auth slot** — `X25519(parallax_ephemeral,
server_static)` that seeds `auth_key` (§7.2) — as well as to the initial KEX and
every PQ rekey (`AuthError::DegenerateSharedSecret`). It is deliberately **NOT**
applied to the **mask slot** (`mask_ecdh`, §7.2): that value is derived from the
client's raw TLS `key_share`, so it is directly attacker-chosen, and rejecting a
small-order `key_share` would hand a prober a free reject-shape fork (an
otherwise byte-identical ClientHello diverted onto a different splice-timing
path, I2). Nothing is lost: the PSK is the HKDF salt, so a zeroed `mask_ecdh`
still leaves the mask key unknowable without the PSK. A zero `mask_ecdh` is
therefore treated like any other wrong mask — recovery succeeds structurally,
yields garbage, and the tag fails to verify.

### 5.2.1 Effective ParallaX PSK

Standard and Fortress use the configured `crypto.psk` bytes as `psk`. In
Absolute, both the regular `crypto.psk` and the separate `crypto.absolute_key`
MUST be independently generated, distinct 32-byte random inputs. The regular
PSK can use the standard system provider. `absolute_key` MUST come from a
trusted external physical TRNG capture, with no software PRNG expansion.
Use the TRNG's validated, conditioned random output. The peers derive `psk`
before authenticating the carrier.

```
psk = HKDF-Extract(salt = b"ParallaX v1 Absolute PSK combiner",
                   IKM  = regular_psk[32] || absolute_key[32])
```

HKDF uses SHA-256. Its 32-byte PRK is the effective PSK. Every ParallaX
operation that takes `psk` MUST use this same value, including carrier auth
and masking, replay-journal key derivation, epoch 0, the Phase B rekey, and
the optional QUIC marker and exporter authentication. Provisioning adds no
wire field or handshake flight. The `entropy_source` declaration is local
provisioning metadata. The outer TLS resumption PSK is separate.

The reference rejects identical inputs and runs its low-entropy heuristic on
both inputs. The private key package carries the operator declaration
`entropy_source = "physical-trng"`. Its validation checks the declaration,
format, length, and weak-value patterns. These checks cannot authenticate
physical origin or establish uniformity. The protection remains computational
and depends on the HKDF/hash assumptions.

### 5.3 Initial key schedule

The keys below are **ParallaX-internal** and share nothing with the carrier TLS
1.3 secrets; the carrier ServerHello is the **fallback origin's** real ServerHello
(relayed verbatim, §7.1), and ParallaX binds to its raw record bytes only as
transcript material. After the carrier ClientHello/origin-ServerHello are
exchanged and the client is authenticated (§7.2), both peers hold:

- `psk` — the effective ParallaX pre-shared secret (§5.2.1),
- `x25519_shared` — the **initial** X25519 shared secret. This is **NOT** the
  TLS `key_share` ECDH and **NOT** the carrier mask ECDH; it is computed from the
  client's *ParallaX ephemeral* key (the one carried, masked, inside
  `ClientHello.random`, §7.2) and the server's *long-term static* X25519 key:
  - client side: `x25519_shared = X25519(parallax_ephemeral_priv, server_static_pub)`
  - server side: `x25519_shared = X25519(server_static_priv, recovered_parallax_ephemeral_pub)`
  This is the **same** shared secret used to derive the ClientHello `auth_key`
  (§7.2), so an implementation computes it exactly once. (Distinguish three
  X25519 ECDHs in Phase A/B, all sharing the server static key on one side:
  (1) the visible TLS `key_share` ECDH — cosmetic, unused by ParallaX;
  (2) `mask_ecdh = X25519(tls_keyshare_ephemeral, server_static)` — unmasks the
  carrier (§7.2); (3) `x25519_shared = X25519(parallax_ephemeral, server_static)`
  — feeds `auth_key` and this chain secret.)
- `transcript_hash` — `SHA-256(b"ParallaX v1 handshake transcript" || u32_be(len(client_hello_record)) || client_hello_record || u32_be(len(server_hello_record)) || server_hello_record)` (32 bytes), where
  `server_hello_record` is the **fallback origin's** ServerHello record (§7.1).
  Each record is preceded by its own 32-bit big-endian length prefix (the label
  itself has no length prefix); the records are the full TLS record bytes (5-byte
  header included), client hello first. The length prefixes bind the split point
  between the two records into the hash. (Elsewhere this spec writes the inputs
  as `client_hello_record || server_hello_record` for brevity; that shorthand
  names the two participating records and omits the per-record length prefixes
  made explicit here.) When the fallback origin answers `ClientHello1` with a
  single TLS 1.3 `HelloRetryRequest` (§12.3), `transcript_hash` is instead
  `SHA-256(b"ParallaX v1 HRR handshake transcript" || u32_be(len(CH1)) || CH1 || u32_be(len(HRR)) || HRR || u32_be(len(CH2)) || CH2 || u32_be(len(SH2)) || SH2)`,
  binding all four carrier handshake messages in wire order. Each input
  includes the raw TLS records carrying that message, with their headers and
  original fragmentation. Compatibility ChangeCipherSpec records are excluded.

The **initial chain secret** is derived with a standard HKDF
Extract-then-Expand:

```
PRK_init      = HKDF-Extract(salt = psk, IKM = x25519_shared)     // RFC 5869
chain_secret  = HKDF-Expand(PRK_init, info_init, 32)

info_init = u16_be(len(L0)) || L0
          || u64_be(epoch = 0)
          || u16_be(32) || transcript_hash
  where L0 = b"ParallaX v2 initial psk+x25519 chain secret"
```

`chain_secret` is 32 bytes and is the root of the traffic-key schedule.

### 5.4 Per-epoch traffic keys

For a given `epoch` (`u64`, starts at 0) and the current `chain_secret`, derive
four values. **`chain_secret` is used directly as the HKDF pseudo-random key
(PRK); there is NO second HKDF-Extract step.** In RFC 5869 terms the
implementation calls `HKDF-Expand` with `PRK = chain_secret` (the reference uses
`Hkdf::<Sha256>::from_prk(chain_secret)`). Do **not** run
`HKDF-Extract(salt=0, IKM=chain_secret)` first — that produces a different key
and breaks interop.

Each key is then expanded with its label `L`:

```
value = HKDF-Expand(PRK = chain_secret, info, out_len)
info  = u16_be(len(L)) || L
      || u64_be(epoch)
      || u16_be(32) || transcript_hash
```

| Output | Label `L` | `out_len` |
|--------|-----------|-----------|
| client traffic key | `b"client appdata key"` | 32 |
| server traffic key | `b"server appdata key"` | 32 |
| client nonce base | `b"client appdata nonce"` | 12 |
| server nonce base | `b"server appdata nonce"` | 12 |

The client→server direction uses the *client* key+nonce and AAD
`b"ParallaX v1 client appdata"`; the server→client direction uses the *server*
key+nonce and AAD `b"ParallaX v1 server appdata"`. The HKDF-Expand output-length
counter (RFC 5869) is standard: with SHA-256 a 32-byte key is one block `T(1)`,
a 12-byte nonce is the first 12 bytes of `T(1)`.

### 5.4.1 Per-substream keys (MUX / QUIC)

When a session multiplexes streams (§9), each stream derives its **own** four
key/nonce values so no two streams share an AEAD nonce. The derivation is
identical to §5.4 (PRK = `chain_secret`, no extra Extract) except the `info`
adds a `u64_be(stream_id)` field **between** `epoch` and the transcript hash, and
uses distinct labels:

```
value = HKDF-Expand(PRK = chain_secret, info, out_len)
info  = u16_be(len(L)) || L
      || u64_be(epoch)
      || u64_be(stream_id)
      || u16_be(32) || transcript_hash
```

| Output | Label `L` | `out_len` |
|--------|-----------|-----------|
| client substream key | `b"ParallaX v1 mux substream client key"` | 32 |
| server substream key | `b"ParallaX v1 mux substream server key"` | 32 |
| client substream nonce | `b"ParallaX v1 mux substream client nonce"` | 12 |
| server substream nonce | `b"ParallaX v1 mux substream server nonce"` | 12 |

On the QUIC plane `stream_id` is the QUIC wire stream id of the bidi (so both
ends derive the same codec from the id they observe). For TCP-plane `PX1M`
muxing the per-stream id is used identically. The length-prefixed,
fixed-width-integer `info` is injective in `(label, epoch, stream_id,
transcript_hash)`, so distinct streams never collide on a nonce base.

### 5.5 AEAD record sealing and nonce

Each direction maintains an independent `sequence` counter (`u64`, starts at 0).
For the record at sequence `seq`:

```
nonce      = nonce_base XOR ( 0x00000000 || u64_be(seq) )     // 12 bytes
ciphertext = AEAD_Seal(key, nonce, padded_plaintext, AAD)
seq        = seq + 1
```

i.e. the low 8 bytes of the 12-byte `nonce_base` are XORed with the big-endian
sequence number; the high 4 bytes are unchanged. This map is injective in
`seq`, guaranteeing nonce uniqueness per (key, direction). If `seq` would exceed
`u64::MAX` the session MUST abort (`NonceExhausted`); rekeying resets `seq` to 0.

The server selects the post-rekey TCP AEAD and signals it in
`SERVER_KEY_EXCHANGE` (§3.3). In `standard` and `fortress` the server may choose
ChaCha20-Poly1305 or AES-256-GCM. In `absolute` the server MUST send the
ChaCha20-Poly1305 tag (`0x00`) and the client MUST reject any other tag.

Each AES-256-GCM codec limits a direction to `2^23` encrypted records per key,
including cover records. Its bounded padded plaintext plus AAD may occupy at
most `2^12` 16-byte blocks in total. The sender checks a whole batch before
encryption. The AES-GCM receiver rejects inner record payloads above 16401
bytes and checks the same budget before opening each serial record or
dispatching a parallel batch. Exhaustion closes the session.
Subsequent connections use a fresh handshake. ChaCha20-Poly1305 retains the
nonce-exhaustion limit above. [RFC 9001 Appendix B](https://www.rfc-editor.org/rfc/rfc9001.html#appendix-B)

### 5.6 Server identity proof (Phase B authentication)

The server proves it holds the long-term ML-DSA-87 identity the client expects.
It signs, with **ML-DSA-87** under signing context
`b"ParallaX v2 ML-DSA-87 server identity"` (FIPS 204 `ctx`), the message:

```
signed_message = L_id
              || u64_be(epoch)
              || transcript_hash[32]
              || server_static_x25519_public[32]      // client's configured server_public_key pin
              || pq_rekey_binding[32]

  L_id = b"ParallaX v2 server identity proof"

pq_rekey_binding = SHA-256(
        b"ParallaX v1 PQ rekey identity binding"
     || u32_be(len(client_pq_rekey_request)) || client_pq_rekey_request
     || u32_be(len(server_key_exchange))     || server_key_exchange )
```

`client_pq_rekey_request` is the encoded `PX1Q` message bytes; `server_key_exchange`
is the encoded `PX1K` message bytes (see §6). The client verifies the ML-DSA-87
signature against the corresponding bytes in the server's pinned
`server_identity_public_key`. In `absolute`, the server also signs the same
`signed_message` using pure, hedged SLH-DSA-SHA2-256f with FIPS 205 context
`b"ParallaX v2 SLH-DSA-SHA2-256f server identity"`. The client MUST verify
both signatures against the two pinned keys, and any verification failure
aborts the session. The `epoch` is
part of the signed message (`u64_be`, immediately after `L_id`), binding the
proof to the current epoch — a proof minted for one epoch does not verify at
another. Concretely: both server (signing) and client (verifying) use the
**post-rekey epoch** — after the first PQ rekey that is `epoch = 1` — and the
**initial-handshake `transcript_hash`** (the `CH || origin-SH` value of §5.3,
which a rekey does NOT change). The client verifies *after* applying the rekey
(§5.7), so `self.keys.epoch` is already 1 when it verifies. The
`server_static_x25519_public` is the server's long-term X25519 public key,
matching the client's configured `server_public_key`. The fresh server X25519
public key in `PX1K` (§6.3) is bound through `pq_rekey_binding`, together with
the complete client request and selected cipher-suite tag.

The proof is encoded as a complete `PX1S` message and transported in `PX1I`
chunks (§6.4), including the `PX1S` magic and signature-length field. The
reassembled `PX1S` message is 4635 bytes in `standard` and `fortress`, or 54491
bytes in `absolute`. The client requires `PX1I` framing for every identity proof.

> **`pq_rekey_binding` precise input order (§5.6).** The SHA-256 covers, in
> order: the label, then a `u32_be` length followed by the **encoded `PX1Q`
> request bytes** (`client_pq_rekey_request`, magic included), then a `u32_be`
> length followed by the **encoded `PX1K` exchange bytes** (`server_key_exchange`,
> magic + cipher tag included, i.e. the exact wire bytes the server emitted).
> Both peers MUST hash the on-wire encodings, not the decoded structs.

### 5.7 Post-quantum rekey (hybrid ratchet)

ParallaX upgrades the initial X25519 + PSK secret with a PQ-hybrid ratchet.
The client sends `PX1Q` with its ephemeral X25519 and configured KEM public
keys (§6.2). The server encapsulates to each KEM key and sends `PX1K` with
its ephemeral X25519 public key, the KEM ciphertexts, and cipher tag (§6.3).
The client decapsulates each ciphertext using its corresponding ephemeral
private key.

Both peers MUST configure the same `pq_mode` (§22.1). Standard (`standard`) is
the default and preserves the original ML-KEM-1024 handshake. Fortress
(`fortress`) and Absolute (`absolute`) both use ML-KEM-1024 and
FrodoKEM-1344-AES. Absolute also requires the additional server signature in
§5.6 and derives its PSK as in §5.2.1. A profile mismatch MUST fail the
handshake. An implementation MUST NOT retry a weaker profile on handshake
failure. The mode tag in `PX1Q` is covered
by `pq_rekey_binding` and by the server identity proof (§5.6).

```
x25519_shared = X25519(own_eph_priv, peer_eph_pub)         // 32 bytes, zero-checked
mlkem_shared  = ML-KEM-1024 shared secret                  // 32 bytes

// standard
pq_secret = mlkem_shared

// fortress and absolute
frodo_shared = FrodoKEM-1344-AES shared secret             // 32 bytes
pq_secret = HKDF-Extract(salt = pq_rekey_binding,
                         IKM = b"ParallaX v1 ML-KEM-1024 + FrodoKEM-1344-AES"
                            || mlkem_shared[32] || frodo_shared[32])

IKM = b"x25519:"      || x25519_shared[32]
   || b"|mlkem1024:" || pq_secret[32]
   || b"|psk:"       || u32_be(len(psk)) || psk

new_chain_secret = HKDF-Extract(salt = old_chain_secret, IKM = IKM)   // 32-byte PRK used directly
```

The fixed IKM prefix is 91 bytes (`7 + 32 + 11 + 32 + 5 + 4`). Using the old
chain secret as **salt** (not IKM) means a leaked old secret alone cannot derive
the new one without the fresh ephemeral shares. After rekey, `epoch` increments,
`sequence` resets to 0, and new traffic keys are derived per §5.4.
When the optional QUIC plane is negotiated, it uses the resulting authenticated
session keys. The profile does not select the outer TLS or QUIC key share.

### 5.8 Chunked handshake reassembly (`PX1F` / `PX1I`)

Large handshake artifacts — chiefly the `PX1Q` PQ-rekey request body — are split
into size-shaped chunks so each sealed record matches a plausible browser record
size (§11). The generic carrier is `PX1F` (`FramedChunk`):

```
offset  size       field
0       4          magic = "PX1F"
4       4          total_len  (u32 BE, full reassembled payload length)
8       4          offset     (u32 BE, this chunk's byte offset)
12      4          chunk_len  (u32 BE, non-zero)
16      chunk_len  bytes
```

The 16-byte header is `PQ_CHUNK_FRAME_HEADER_LEN = 16` (= `4+4+4+4`). The
receiver reassembles strictly in increasing-offset order (out-of-order →
`OutOfOrder`); a differing `total_len` across chunks → `InconsistentTotal`;
`offset + chunk_len > total_len` → `InvalidOffset`. The receiver MUST reject
`total_len` above its configured profile's limit before allocating the
reassembly buffer. The `PX1F` limit is `MAX_PQ_HANDSHAKE_FRAME = 4096` bytes in
`standard`. In `fortress` and `absolute` the limits are 23129 for `PX1Q` and
23305 for `PX1K`. Production handshake senders use `encode_all_browser_shaped`, which
selects chunk body sizes around
`PQ_FLIGHT_RECORD_TARGETS` with a bias toward smaller centers and downward jitter
of up to `SHAPED_RECORD_SIZE_JITTER = 96` bytes (§11.2). A final remainder is
kept whole; nonfinal chunks and the remaining tail are at least
`PQ_FLIGHT_RECORD_MIN = 144` bytes. The codec's safe record budget caps the
chunk size. The older `encode_all_shaped` helper's `[256, 1024]` range is not
the production handshake distribution. `PX1I` (§6.4) has the identical wire
layout for the server identity proof, with its own configured reassembly limit.

---

## 6. Message Types

All inner messages below are carried in the AEAD-sealed record payload (§4.3),
one or more messages per record after de-padding. Every message starts with its
4-byte magic.

### 6.1 CONNECT (`PX1C`) — client → server

Names the destination the server must dial, with optional 0-RTT payload.

```
offset  size      field
0       4         magic = "PX1C"
4       2         host_len   (u16 BE, 1..=255)
6       host_len  host       (UTF-8; IP literal or domain name)
6+H     2         port       (u16 BE, non-zero)
8+H     4         payload_len (u32 BE)
12+H    payload_len  initial_payload  (0-RTT application bytes, may be empty)
12+H+payload_len  0 or 1    auth_eof_tag (0x01; REQUIRED on single-stream TCP, ABSENT on QUIC single-stream and mux Open)
```

Validation (each maps to a `ConnectRequestError`, §16): empty host → `EmptyHost`; host > 255
→ `HostTooLong`; non-UTF-8 host → `InvalidHost`; port == 0 → `ZeroPort`;
trailing bytes ≠ declared `payload_len` (or single trailing byte ≠ `0x01` where allowed) →
`InvalidPayloadLength`; < 4 bytes → `Truncated`; wrong magic → `BadMagic`.

**Single-stream TCP authenticated-EOF capability trailer & upgrade note.** On
single-stream TCP relays, clients MUST append the 1-byte `auth_eof_tag` (`0x01`)
trailer to `PX1C` and both peers MUST terminate clean uploads/downloads with an
AEAD-authenticated EOF record (`PaddingProfile::EOF_SENTINEL_TRAILER`, sealed by
`seal_eof_into` and opened as `OpenedRecord::Eof`) so a bare TCP `FIN` cannot
be forged to truncate a stream. Servers reject untagged single-stream TCP `PX1C`
requests before dialing any target, and older servers reject tagged requests with
`InvalidPayloadLength` before dialing any target (including when `data_target` is
configured). Single-stream TCP deployments therefore require a coordinated
client/server upgrade; QUIC single-stream relays (which use QUIC's authenticated
stream `FIN`) and multiplexed relays (which use authenticated `MuxFrameKind::Fin`
on `Open` payloads) keep the untagged `PX1C` wire format.

`host` is a textual host (e.g. `"example.com"`, `"93.184.216.34"`,
`"2606:2800:220:1:248:1893:25c8:1946"`), not a typed address — the server
performs name resolution. The `CONNECT` record is size-shaped to one of
`CONNECT_RECORD_SIZE_BANDS` (§11).

**Server target selection.** When `data_target` is unset, the server enforces the
`server.allowed_targets` policy (§22.1). A rule for the requested host name and
`port` admits the target whatever public address the name resolves to. A target that
only address rules can admit needs one for every address it resolves to. The
private/NAT64 SSRF denylist (§13) applies to every resolved address in both cases.
The policy has no built-in default: `plx init` writes `["*:80", "*:443"]`, and a
configuration without `data_target` and rules is refused. Any unauthorized or denied
destination fails closed (`OutboundTargetDenied` on single-stream relays, or a
stream `RESET` on multiplexed relays) with zero external tell (I2) and without
logging the target. If the server is configured with a fixed `data_target`
(§22.1, mutually exclusive with `allowed_targets`, reverse-proxy mode), it
**ignores** the client's `host:port` and dials `data_target` instead — the
message is still parsed and validated identically, only the dialed destination
differs. The `initial_payload` (if any) is forwarded to whichever target is
dialed, before the target's first response.

### 6.2 PQ_REKEY (`PX1Q`) — client → server

Client's ephemeral PQ-hybrid offer.

```
offset  size   field
0       4      magic = "PX1Q"
4       32     client_x25519_public
36      4      public_keys_len  (u32 BE)
40      L      public_keys_body  (L bytes)
```

The total length MUST equal `40 + public_keys_len`. In `standard`, the body
is the 1568-byte ML-KEM-1024 public key. In `fortress` and `absolute`, the body is
the ML-KEM-1024 public key followed by the 21520-byte FrodoKEM-1344-AES public
key and a one-byte mode tag. The tag is `0x01` for `fortress` or `0x02` for
`absolute`. The receiver MUST check the body length and mode against its profile.

### 6.3 SERVER_KEY_EXCHANGE (`PX1K`) — server → client

```
offset  size   field
0       4      magic = "PX1K"
4       32     server_x25519_public
36      4      ciphertexts_len  (u32 BE)
40      C      ciphertexts_body  (C bytes)
40+C    1      cipher_suite_tag   (0x00 ChaCha20-Poly1305 | 0x01 AES-256-GCM)  [with-suite form]
```

The total length MUST equal `41 + ciphertexts_len`. In `standard`, the body is
the 1568-byte ML-KEM-1024 ciphertext. In `fortress` and `absolute`, the body is
the ML-KEM-1024 ciphertext followed by the 21696-byte FrodoKEM-1344-AES
ciphertext. The client's profile determines the expected length.

The encoder supports two forms: a base form ending after the ciphertext, and the
**with-suite** form that appends the 1-byte negotiated cipher tag. **On the wire,
ParallaX always sends the with-suite form**, and the client always reads the
trailing tag and adopts that AEAD for all subsequent records. (The base form
exists only as an internal encoder variant; a conforming implementation emits and
expects the with-suite form.) `cipher_suite_tag` is a ParallaX AEAD selector
(1 byte, §3.3), **not** a 2-byte TLS cipher-suite id.

### 6.4 SERVER_IDENTITY (`PX1S`) and chunk (`PX1I`) — server → client

Carries the server-identity proof (§5.6). The complete encoded `PX1S`
message is always carried inside `PX1I` chunks, reassembled in offset order.
Even a proof carried by a single chunk MUST have the outer `PX1I` header; a
standalone `PX1S` record is not an alternative transport format.

**`PX1S` (ServerIdentityProof), 8-byte header:**

```
offset  size      field
0       4         magic = "PX1S"
4       4         sig_len     (u32 BE)
8       sig_len   signatures  (raw detached signature bytes)
```

Total length MUST equal `8 + sig_len`. In `standard` and `fortress`, `sig_len` is
4627 and the field contains the ML-DSA-87 signature. In `absolute`, `sig_len` is
54483 and the field contains that signature followed by the 49856-byte
SLH-DSA-SHA2-256f signature. Each signature uses the message and context
specified in §5.6.

**`PX1I` (ServerIdentityChunk), 16-byte header — required outer carrier:**

```
offset  size       field
0       4          magic = "PX1I"
4       4          total_len  (u32 BE, full encoded PX1S length, including its header)
8       4          offset     (u32 BE, this chunk's byte offset into encoded PX1S)
12      4          chunk_len  (u32 BE, non-zero, bytes in this chunk)
16      chunk_len  bytes
```

Total record length MUST equal `16 + chunk_len`. Validation: empty chunk →
`EmptyChunk`; `offset + chunk_len > total_len` or `total_len == 0` →
`InvalidOffset`; a chunk arriving with `offset ≠ next_expected` → `OutOfOrder`; a
`total_len` differing between chunks → `InconsistentTotal`. The receiver
concatenates chunk `bytes` strictly in increasing-offset order to recover the
entire `PX1S` message, including its 8-byte header. It then decodes that header,
checks `len == 8 + sig_len`, and verifies the required signatures per §5.6.
The `PX1S` header is required. Before allocating the reassembly buffer, the
client rejects `total_len` above 16384 in `standard` or `fortress` and above 54491
in `absolute`.

For `standard` and `fortress`, `sig_len = 4627 = 0x1213` and every chunk's
`total_len = 4635 = 0x121b`. Thus a first chunk carrying 1024 payload bytes starts
with the following hex bytes, followed by the first 1016 signature bytes:

```
50 58 31 49  00 00 12 1b  00 00 00 00  00 00 04 00  # PX1I header
50 58 31 53  00 00 12 13                            # PX1S header
```

The next chunk's `offset` is 1024, measured from the start of `PX1S`, not from
the start of the signature. Chunk boundaries may split either inner header field.

> **Note on chunk reassembly vs. `PX1F`.** `PX1I` and the generic `PX1F`
> (`FramedChunk`, §5.8) share the identical 16-byte
> `magic||total_len||offset||chunk_len` header layout and in-order semantics;
> they differ only in magic and in what the reassembled payload is (`PX1I` →
> complete encoded `PX1S`; `PX1F` → complete encoded `PX1Q` or `PX1K`).

### 6.5 MUX_FRAME (`PX1M`) — bidirectional

The stream-multiplexing unit (full semantics in §9).

```
offset  size         field
0       4            magic = "PX1M"
4       4            stream_id   (u32 BE)
8       1            kind        (1 OPEN | 2 DATA | 3 FIN | 4 RESET | 5 COVER)
9       4            payload_len (u32 BE)
13      payload_len  payload
```

`MUX_FRAME_FIXED_LEN = 13`. Stream-id rules: `kind ∈ {OPEN,DATA,FIN,RESET}`
requires `stream_id != 0`; `kind == COVER` requires `stream_id == 0`. A
violation is `InvalidStreamId`. `kind` outside 1..=5 is `InvalidKind`. For an
`OPEN` frame, the `payload` is a complete `CONNECT` (`PX1C`) message, or a
complete `UDP_ASSOCIATE` (`PX1A`) message that opens a datagram stream (§6.7).

### 6.7 UDP_ASSOCIATE (`PX1A`) — datagram streams over MUX

A client relays one UDP flow (one local socket to one target) as a TCP-plane
MUX stream. No new frame kind exists: the stream is an ordinary `OPEN` whose
payload is a `PX1A` request, so a peer that predates `PX1A` resets only that
stream (an unknown OPEN payload) and never the session.

**Request (C→S, the OPEN payload, exact length):**

```
offset  size      field
0       4         magic = "PX1A"
4       2         host_len (u16 BE, 1..=255)
6       host_len  host (UTF-8; IPv4 dotted quad, bracketless IPv6, or a name)
6+n     2         port (u16 BE, non-zero)
```

**Status (S→C, the first non-empty DATA payload on the stream, 5 bytes):**
`magic "PX1A" || status(u8)`, `status ∈ {0 accepted, 1 refused}`. A refused
association is followed by `RESET`. Any other byte is `InvalidStatus`.

**Datagrams.** After `accepted`, every non-empty DATA frame carries exactly one
datagram, in either direction; frame boundaries are datagram boundaries. Empty
DATA stays control (the OPEN receipt of §9.1) and is never a datagram, so a
zero-length datagram cannot be carried. A datagram larger than the stream's
maximum DATA payload is dropped (and counted) by its sender. Either side drops
rather than blocks when its queue for the stream is full: a datagram stream never
back-pressures the shared session. `FIN` from the client ends the association;
the server answers with `FIN`. `RESET` aborts it.

**Server behavior.** Target resolution and the egress policy are exactly those
of `CONNECT` (§6.1, §13): the server enforces `server.allowed_targets` in addition
to the mandatory private/NAT64 SSRF
screening before binding or connecting a UDP socket, answering a denied target
with `refused` followed by `RESET` and zero target logging. Otherwise, the
server relays through one connected UDP socket per stream toward the first
permitted address and counts the stream against `max_concurrent_streams`. An
OPEN over that limit receives `refused` followed by `RESET`. An association
ends after 60 s without a datagram in either direction (30 s for
port 53). A server whose `data_target` is set relays only to that operator-fixed
TCP target and answers every `PX1A` OPEN with `RESET` and no status; it never
forwards a `PX1A` payload as raw bytes.

**Client behavior.** A `RESET` before an association status fails that
attempt. Older peers also use a statusless reset when their stream limit is
temporarily reached, so later attempts on the same connection can still
succeed. `PX1A` is not defined on the QUIC plane (§9.2); a QUIC-plane server
resets a substream whose first record is `PX1A`.

### 6.6 UDP negotiation messages (optional, QUIC plane)

Used over the established TCP session to bootstrap the QUIC plane (§9.1). All
lengths are fixed.

**UDP_REQUEST (`PX1G`, C→S, 5 bytes):** `magic || version(u8 = 1)`.

**UDP_OFFER (`PX1O`, S→C, `4 + 16 + 2 + 8 + 1 + 1 + 1 = 33` bytes):**

```
offset  size  field
0       4     magic = "PX1O"
4       16    offer_id            (ties a later PROBE_ACK to this offer)
20      2     udp_port    (u16 BE, non-zero)
22      8     port_hop_seed (u64 BE; seeds optional UDP port hopping)
30      1     cc          (congestion control: 0 BBR, 1 Brutal)
31      1     fec_profile (0 off, 1 adaptive, 2 Reed-Solomon)
32      1     ignore_client_bandwidth (0 or 1; if 1 the server ignores the
                client's advertised bandwidth when pacing)
```

**UDP_PROBE_ACK (`PX1P`, C→S, `4 + 16 + 1 + 4 = 25` bytes):**

```
offset  size  field
0       4     magic = "PX1P"
4       16    offer_id     (echoes the UDP_OFFER it responds to)
20      1     status       (0 Verified, 1 Unreachable, 2 Failed)
21      4     rtt_micros   (u32 BE, measured round-trip time in microseconds)
```

`status` values: `0` = a verified application round-trip succeeded over the UDP
leg; `1` = the UDP leg was unreachable / black-holed; `2` = the probe failed for
another reason. A status byte outside 0..=2 is rejected (`InvalidStatus`).

**UDP_DECLINE (`PX1N`, S→C, 5 bytes):** `magic || reason(u8)`, with
`reason ∈ {0 disabled, 1 unsupported}`.

A minimal TCP-only implementation MAY ignore all `PX1G/O/P/N` messages.

---

## 7. Handshake Specification

This section gives the full ordered exchange for the TCP plane. (QUIC differs
only in the carrier; §9.)

> **The carrier is a real, complete TLS 1.3 handshake completed by the fallback
> origin — the ParallaX server holds no TLS certificate.** This is the single
> most important architectural fact for a reimplementer. Phase A is a genuine
> RFC 8446 TLS 1.3 handshake, but the server side of it is played by the **real
> fallback origin**, not by the ParallaX server:
>
> 1. The client sends its (auth-bearing) ClientHello to the ParallaX server.
> 2. The server checks the embedded auth (§7.2). **Whether auth succeeds or
>    fails, the server opens a TCP connection to `fallback_addr` and forwards the
>    client's ClientHello to that real origin.**
> 3. The server reads the **origin's real ServerHello** and forwards it verbatim
>    to the client. The transcript hash (§5.3) is computed over
>    `client_hello_record || origin_ServerHello_record` — i.e. the ServerHello is
>    the origin's, not synthesized by ParallaX.
> 4. The origin's remaining TLS 1.3 flight — `EncryptedExtensions` (0x08),
>    `Certificate`/`CompressedCertificate` (0x0b/0x19), `CertificateVerify`
>    (0x0f), `Finished` (0x14) — is **transparently relayed** between client and
>    origin (in both directions). The client **verifies the origin's genuine
>    certificate chain against `sni`** and completes the handshake as a browser
>    would.
> 5. **Divergence point.** If auth *failed*, the server simply keeps relaying
>    client↔origin forever (origin-splice, §13) — the connection is an ordinary
>    TLS session to the origin. If auth *succeeded*, the server keeps relaying
>    until the client sends its first ParallaX inner record (`PX1Q`, §7.3) inside
>    the established TLS application-data stream; that record is the client's
>    signal "switch to ParallaX from here." On seeing `PX1Q`, the server stops
>    relaying to the origin and runs the inner protocol itself, using the keys
>    derived in step 3.
>
> Consequences for a reimplementation:
> - The ParallaX **server needs no TLS certificate or key** — it borrows the
>   fallback origin's real handshake. It MUST be able to reach `fallback_addr`.
> - The **client** needs a conformant TLS 1.3 client with real certificate
>   verification against `sni`.
> - ParallaX's own auth (masked `random`/`session_id`, §7.2) and inner key
>   schedule (§5.3) ride **alongside** this real TLS and share nothing with the
>   TLS 1.3 secrets; the TLS key_share ECDH is cosmetic to ParallaX (§5.3).
> - Before `PX1Q`, the server caps how much origin→client traffic it relays
>   (`MAX_PRE_KEY_EXCHANGE_CAMOUFLAGE_RECORDS` = 64 records / ~1 MiB) and bounds
>   the whole pre-`PX1Q` phase by the fallback idle timeout; a client that
>   authenticates MUST send `PX1Q` promptly (within ms).

### 7.1 Sequence

In Phase A the ParallaX SERVER bridges the client to the real FALLBACK ORIGIN,
which plays the TLS 1.3 server role; the ParallaX server only relays until it
sees `PX1Q`.

In the diagram, `===>` is a relay: the ParallaX server forwards the bytes between
client and origin unchanged. Phase A is a real TLS 1.3 handshake whose server
side is the origin.

```
CLIENT                          PARALLAX SERVER                      FALLBACK ORIGIN
  │                                   │                                   │
  │ Phase A — real TLS 1.3, origin plays the TLS server                   │
  │── ClientHello (auth in ──────────►│ recover+verify auth & replay      │
  │   random+session_id)              │ (in parallel, UNCONDITIONALLY):   │
  │                                   │ connect origin, forward CH ======>│
  │                                   │◄═══════════ ServerHello ══════════│ origin's real SH
  │◄═══════════ ServerHello ══════════│transcript = CH || origin SH (§5.3)│
  │◄═══ EncryptedExtensions, Certificate, CertificateVerify, Finished ════│ origin's real
  │       (client verifies ORIGIN cert vs sni)                            │  cert + flight
  │══ ChangeCipherSpec ═══════════════ (client's 2nd flight, before ═════►│
  │══ Finished ═══════════════════════ the encrypted Finished) ══════════►│
  │                                   │                                   │
  │== both derive chain_secret + epoch-0 keys from the ParallaX auth ECDH │
  │   (§5.3/§5.4; independent of the TLS secrets; ServerHello is origin's)│
  │                                   │                                   │
  │  Phase B — PQ hybrid + identity (sealed, inside the established TLS)  │
  │─ PX1Q PqRekeyRequest(PX1F chunks)►│ first valid PX1Q ──► server STOPS │
  │                                   │ relaying, drops origin ───────────╳ (origin closed)
  │                                   │ and answers as ParallaX itself:   │
  │◄── PX1K ServerKeyExchange (+tag) ─│                                  ───
  │◄── PX1I chunks of encoded PX1S ──│  (profile's signature proof)
  │== rekey: epoch=1, seq=0, new keys │  (§5.7)                           
  │ (client verifies required signatures; FAIL ─► abort)
  │                                   │                                    
  │ Phase C — command (sealed)        │                                    
  │──PX1C CONNECT host:port(+0-RTT)──►│ server dials the real target      
  │                                   │                                    
  │ Phase D — data relay (sealed, optionally muxed)                       
  │◄───────── PX1M / record stream ──►│                                   
```

If auth had FAILED at the top, the server would simply keep relaying
client↔origin (`===>`) indefinitely (origin-splice, §13) and never reach
Phase B — byte-identical to the success path up to the point where a valid
`PX1Q` would arrive.

### 7.2 Phase A details (carrier authentication)

The client builds a Safari-27 ClientHello (§12.2) and overwrites two fields with
authenticated, masked ParallaX material. Let:

- `parallax_x25519` = the client's ephemeral ParallaX X25519 keypair used for the
  inner KEX (distinct from the TLS key_share ephemeral),
- `tls_ephemeral` = the X25519 keypair whose public half the client places in the
  ClientHello's **plain X25519 `key_share` entry (group `0x001d`)** — NOT the
  X25519MLKEM768 (`0x11ec`) hybrid entry, which carries an independent throwaway
  key. The server reads `tls_ephemeral_pub` from exactly that `0x001d` key_share.
  (A real Safari ClientHello carries both shares; ParallaX binds the mask to the
  `0x001d` one.)
- `mask_ecdh = X25519(tls_ephemeral_priv, server_static_pub)` — equivalently
  `X25519(server_static_priv, tls_ephemeral_pub)` on the server side,
- `tail = u64_be(unix_seconds) || nonce[8]` (16 bytes; §3.5),
- `auth_key = HKDF(salt=psk, IKM=X25519(parallax_x25519_priv, server_static_pub))`
  expanded with `b"ParallaX v1 ClientHello authentication"` → 32 bytes,
- `mask_key = HKDF(salt=psk, IKM=mask_ecdh)` expanded with
  `b"ParallaX v4 ClientHello carrier mask key"` → 32 bytes.

Then:

```
random_mask  = HMAC-SHA256(mask_key,
                 b"ParallaX v4 ClientHello.random mask"
              || u16_be(len(sni)) || sni
              || u16_be(16) || tail
              || u16_be(0) )[0..32]

encoded_random = parallax_x25519_pub XOR random_mask          // → ClientHello.random (32B)

tail_mask    = HMAC-SHA256(mask_key,
                 b"ParallaX v4 ClientHello session_id tail mask"
              || u16_be(len(sni)) || sni
              || u16_be(32) || encoded_random
              || u16_be(0) )[0..16]

encoded_tail = tail XOR tail_mask                              // 16B

tag = HMAC-SHA256(auth_key,
        b"ParallaX v3 masked stateful rustls ClientHello auth"
     || u16_be(len(sni)) || sni
     || parallax_x25519_pub[32]
     || tail[16]
     || encoded_random[32]
     || encoded_tail[16] )[0..16]

session_id   = tag[16] || encoded_tail[16]                     // → ClientHello.session_id (32B)
```

> **Note on the two masks vs. the tag.** `random_mask` and `tail_mask` are
> produced by the **same** generic masking helper, which always frames its two
> variable inputs as `u16_be(len) || bytes` and **always appends a trailing
> `u16_be(0)`** for an (unused) empty second field. So BOTH mask HMACs carry the
> `|| u16_be(0)` shown above — it is not specific to `random_mask`. The auth
> `tag`, by contrast, is produced by a **different** helper that does NOT append
> that trailer and does NOT length-prefix the fixed-width fields after `sni`
> (the public key, tail, encoded_random, encoded_tail are concatenated raw, as
> shown). Reproduce the two helpers exactly as written or the tag will not
> verify.

**Server side.** The server reads the ClientHello, requires `session_id` to be
exactly 32 bytes and an SNI to be present, recomputes `mask_key` from
`X25519(server_static_priv, tls_ephemeral_pub)`, decodes `encoded_tail` →
`tail`, decodes `encoded_random` → `parallax_x25519_pub`, recomputes `auth_key`
from `X25519(server_static_priv, parallax_x25519_pub)`, recomputes `tag`, and
compares it to `session_id[0..16]` **in constant time**. If it matches and the
replay/freshness check (§7.4) passes, the client is authenticated. Otherwise the
server origin-splices (§13) — no distinguishable failure.

### 7.3 Phase B details

**Client post-handshake drain (REQUIRED).** After the origin-played TLS handshake
completes, the real origin typically emits post-handshake records — chiefly one
or more TLS 1.3 `NewSessionTicket` messages — which the ParallaX server relays to
the client. The client MUST **drain these records to a clean TLS record boundary
before** starting the ParallaX inner protocol; otherwise it would mistake the
origin's TLS app-data (which it cannot decrypt under ParallaX keys) for ParallaX
records and desync. The reference drains at most `POST_HANDSHAKE_DRAIN_LIMIT = 4`
records, only as far as they are already readable: it never waits for a ticket
that has not arrived. A record that has begun must complete (a mid-record stall is
a hard error, to avoid handing a desynced stream to the data phase). With `h2`
negotiated the opening flight (§12.4) is already on the wire before this drain
starts; after it the client waits for the origin's SETTINGS, at most
`H2_SETTINGS_TIMEOUT = 1500 ms` per record and 8 records, and acknowledges them as
a browser would. The wait covers an origin that sends its SETTINGS only after the
client's Finished, and stays below the 2 s that the server allows once such an
origin has closed (§8.2). A reimplemented client needs equivalent draining; the
ParallaX server, having dropped the origin on `PX1Q`, never sends these.

Once that drain reaches a record boundary, the client sends `PX1Q` (its ephemeral
X25519 public key and profile-specific KEM offer). It chunks `PX1Q` into
browser-shaped `PX1F` frames and seals them under the epoch-0 keys (§5.3)
inside the TLS application-data stream. The
**first record an authenticated client seals under the epoch-0 keys MUST be the
first `PX1Q` chunk**: the server feeds every record those keys open into the PX1Q
reassembler, and anything else there tears the session down. Records sent before
it (the HTTP/2 preface, opening request and SETTINGS acknowledgement) belong to
the carrier: they do not open under those keys, and the server forwards them to
the origin. **`PX1Q` is the trigger that ends Phase A
relaying:** up to this point the ParallaX server has been transparently bridging
the client to the fallback origin (§7.1); on decrypting a valid `PX1Q` it drops
the origin connection and answers as the ParallaX server itself. (A client that
authenticated MUST send `PX1Q` promptly — within ms — or the server tears down at
the pre-`PX1Q` deadline.) The server checks the configured profile before
encapsulation and sends `PX1K` followed by the `PX1I`-carried `PX1S`. The server
seals `PX1K` under epoch 0 and the identity proof under epoch 1. Both perform
the hybrid ratchet (§5.7) and reset the record sequence to 0. The client MUST
verify every signature required by its profile before sending any data-plane
command. Verification failure aborts the session.

### 7.4 Replay / freshness check

The replay gate has two stages. Once the carrier auth tag verifies (§7.2), the
server first tries a **pending admission reservation**: freshness, an already
committed nonce or transcript, pending capacity, a busy cache lock, or a copy of a
hello in flight without a free slot can refuse admission. Refused connections
immediately use the ordinary origin splice and do not install epoch-0 keys or enter
the authenticated pre-PQ bridge. The server extracts
`(timestamp, nonce)` from the recovered `tail` plus a transcript fingerprint of
the ClientHello, and consults the replay cache (capacity/semantics §13.1,
on-disk journal §18):

- `timestamp` MUST satisfy `now − window ≤ timestamp ≤ now + 5s` (`window`
  default ≈720 s in the reference: `fallback_idle_floor_secs` default 600 s plus
  the base 120 s replay window; `+5 s` future skew clamp). Outside → `Stale`,
  refuse admission through the origin splice. A provisionally admitted entry
  that becomes stale before commit instead closes after data proof.
- The `(nonce, transcript_fingerprint)` MUST be unseen within the window.
  A previously committed nonce **or** transcript fingerprint refuses admission
  through the origin splice.
- Several connections in flight may carry the same nonce, for a copy of a hello can
  arrive ahead of the original. Which one is the client shows only in its `PX1Q`, and
  only one of them can commit. Every connection but the first to arrive holds a slot
  until then, from the half of the global limit that connections without a session may
  occupy (§13.2). Without a free slot it is refused admission.
- A pending reservation is not a durable journal insertion. Only an admitted
  connection that decrypts and reassembles a valid first `PX1Q` reaches
  **persistent commit**, before the PQ ratchet. Commit rechecks freshness and
  uniqueness: a competing nonce commit, expiry, a full persistent cache/source
  quota or missing cache refuses this session by graceful close. Fresh committed
  entries are not evicted to admit a new one. Cancellation releases pending
  admission without burning a journal entry.

A known replayed ClientHello uses the origin splice, including any subsequent
bytes on that refused connection. A connection admitted provisionally can fail
the later commit; this post-proof refusal uses the existing jittered graceful
close path and does not install epoch-1 keys or dial a target.

### 7.5 Handshake timeout

The reference uses stage-specific deadlines. Origin connection and individual
handshake record operations use `HANDSHAKE_TIMEOUT = 8 s`. The origin-bridged
pre-PQ phase has an absolute deadline derived from `fallback_idle_timeout()`;
the post-rekey wait for the first mode-selection record is also bounded by that
idle budget. The client wraps complete establishment, including identity
reassembly, in `CLIENT_ESTABLISH_TIMEOUT = 15 s`. These are not one common
8-second end-to-end deadline. A record arriving during a phase does not extend
that phase's absolute deadline.

---

## 8. State Machine

### 8.1 Client states

```
   INIT
    │ build ClientHello (carrier auth)               (§7.2)
    ▼
   CARRIER_HANDSHAKE ── recv ServerHello ──► KEYS_DERIVED
    │ (TLS handshake completes)                       (§5.3)
    ▼
   PQ_REKEY_SENT ── send PX1Q ──────────────► await PX1K
    │
    ▼
   IDENTITY_WAIT ── recv PX1K + verify profile proof ──► REKEYED   (§5.6,§5.7)
    │ (signature OK)                                  │ (signature BAD)
    ▼                                                 ▼
   CONNECT_SENT ── send PX1C ──► ESTABLISHED        ABORT (close)
                                    │
                                    ▼
                                 RELAY (data / mux)  ── FIN/RESET/close ──► CLOSED
```

### 8.2 Server states

In all cases the server connects to the fallback origin and relays its real TLS
handshake to the client; the only difference is whether it later takes the
connection over.

```
   ACCEPT ── read ClientHello ──► AUTH_DECIDE
                                    │ connect fallback origin, forward CH,
                                    │ relay origin ServerHello+flight to client
                                    │ (transcript = CH || origin SH; derive keys)
              ┌─────────────────────┴────────────────────────┐
       carrier + pending admitted                   not-auth / malformed / admission refused
              │                                              │
              ▼                                              ▼
        BRIDGE_UNTIL_PX1Q                             ORIGIN_SPLICE  (§13)
         (keep relaying client↔origin;               (relay client↔origin forever;
          await client's first PX1Q)                  indistinguishable from a real origin)
              │ valid PX1Q → persistent commit; refusal → CLOSED
              │ fresh commit → drop origin
              ▼
        SEND_KEX+IDENTITY (PX1K, PX1I carrying PX1S) ──► REKEYED
              │
              ▼
        AWAIT_FIRST_RECORD ── dispatch on magic (§9 mode selection) ──┐
              │ PX1C → single CONNECT   PX1M → MUX   PX1G → QUIC nego │
              ▼                                                       │
        DIAL_TARGET ──► RELAY ──► CLOSED ◄────────────────────────────┘
```

Note `BRIDGE_UNTIL_PX1Q` and `ORIGIN_SPLICE` are byte-identical to an observer
until a valid `PX1Q` arrives — only an authenticated client can produce one. In both,
what one read from the origin returns goes to the client in one write, from the first
byte on; the server takes the ServerHello from a copy.

They also end alike. Once a bridged connection can no longer produce a `PX1Q`, the
server moves it to `ORIGIN_SPLICE` with every client byte the origin has not seen:

- at the client's half-close, so that it still receives the origin's whole reply;
- at a record header that a TLS 1.3 client which carries on does not send after its
  hello, without waiting for the payload it announces: any type but application
  data and the one-byte ChangeCipherSpec, any version but `0x0303`, or an oversized
  length;
- at the origin's close. An RST from the origin reaches the client as an RST, after
  whatever the origin sent before it.

The origin's close can cross the `PX1Q` of a real client. The server therefore
waits for it if the origin has accepted the client: the client's first record came
at least half a round trip after the origin's flight, as a Finished must, and the
origin has sent more than 48 bytes since, the size of two alerts. The wait ends 2 s
after the client's last record, which covers a slow link.

**Fail-closed rule (I3).** In any state ≥ KEYS_DERIVED, an AEAD open failure,
nonce exhaustion, transcript mismatch, malformed inner message, or policy
rejection MUST move the session to CLOSED/ABORT and tear down the carrier
exactly as a normal origin would on connection error. No distinct signal.

---

## 9. Stream Multiplexing

ParallaX supports two relay modes over an authenticated session:

1. **Single-CONNECT mode.** The session carries exactly one tunnel: after Phase
   C the record stream is the raw, bidirectional proxied bytes for that one
   target. Simplest; sufficient for a basic implementation.

2. **MUX mode.** Many logical streams share one carrier, framed by `PX1M`
   (§6.5). This is the default for the client's SOCKS front-end so multiple
   browser connections reuse one camouflaged tunnel.

**Mode selection.** The mode is chosen by the **magic of the first sealed inner
record after the PQ rekey** (§7.3), which the server dispatches on:
- `PX1M` (MuxFrame) → MUX mode for the whole session;
- `PX1C` (ConnectRequest) → single-CONNECT mode;
- `PX1G` (UdpRequest, §6.6) → enter QUIC-plane negotiation;
- `PX1T` (SpeedTest) → the optional bandwidth self-test.

There is no separate mode-select message; a conforming server branches on this
first record's 4-byte magic.

### 9.1 MUX framing and stream lifecycle

Each logical stream is identified by a `u32` `stream_id`.

- **Allocation.** The client allocates stream ids as **odd** values starting at
  1, incrementing by 2 (`next = fetch_add(2) | 1`). `stream_id = 0` is reserved
  for `COVER` frames. (A server-initiated stream scheme is not used in the TCP
  plane; the client always initiates.)
- **OPEN (kind 1).** Carries a complete `CONNECT` (`PX1C`) as its payload,
  telling the server the target for this stream (or a `UDP_ASSOCIATE` (`PX1A`)
  for a datagram stream, §6.7). After OPEN the server dials and
  the stream is established. The first DATA, FIN or RESET implicitly acknowledges
  receipt. Otherwise the TCP-plane server queues one empty DATA receipt by an
  absolute deadline of half the shared 5 s client suspect budget, measured before
  Open registration can wait on the writer. DNS, dial, upload and target reads
  continue concurrently with that deadline. This is a receipt, not target
  connection success; setup failures still send RESET. The delay consumes existing
  network/queue margin and does not guarantee peer delivery before 5 s.
  Implicit confirmation requires a complete authenticated outer record: a large
  first response stalled mid-record can still reach the unchanged client 5/25 s
  watchdog limits, whereas an earlier small receipt would have disarmed it.
- **DATA (kind 2).** Carries stream payload bytes. Multiple DATA frames per
  stream, interleaved with other streams' frames. Empty DATA is legal and
  delivers no bytes to the application, including the OPEN receipt acknowledgement.
- **FIN (kind 3).** Graceful half-close: the sender will send no more DATA on
  this `stream_id`. The reverse direction may keep flowing until its own FIN.
- **RESET (kind 4).** Abortive close of the stream (e.g. target connect failed,
  peer reset). The id is then retired.
- **COVER (kind 5).** Padding/keepalive on `stream_id = 0`; the receiver
  discards the payload. Used for traffic shaping and to keep a warm tunnel
  alive.

A `MuxFrame` is self-delimiting via its `payload_len`; a record may contain one
or more concatenated frames (decode-prefix then continue). Frames from different
streams may be freely interleaved across records.

### 9.2 QUIC-plane multiplexing

On the QUIC plane, each logical stream maps to its **own QUIC bidirectional
stream** (native multiplexing) rather than `PX1M` framing. The per-substream
AEAD record codec is keyed by the QUIC wire stream id (so both ends derive the
matching substream keys; §5 substream labels). The first record on a substream
is the sealed `CONNECT`. Teardown is per-QUIC-stream (clean FIN on success,
`RESET_STREAM` on error). Business streams are opened as HTTP/3 request streams
carrying a `GET` HEADERS frame, with ParallaX records riding inside H3 `DATA`
frames (§12). The first request stream the client opens on a connection is the
cancelled, unused one of §12.6, so the first business stream is the second client
bidi (stream id 4), and a server MUST grant the client at least two bidi streams
(§12.5).

### 9.3 Mux scheduling and liveness (implementation behavior, wire-transparent)

The following uses only ordinary `PX1M` frames, without new frame kinds or
version negotiation, to keep a multiplexed session usable under bulk
transfer and path failure, so a production reimplementation SHOULD match them.

**Server download fairness (TCP-plane mux).** Each substream queues its
target→client frames into its **own** bounded channel (an equal share of a
1024-frame per-connection bound, clamped to 4..16 frames per substream, so
per-connection memory is the same as one shared FIFO but no substream queues behind
another). The single writer serves the queues **round-robin, one frame per
substream per turn**. A client `RESET` (or a server-side shed) **purges** that
substream's queued frames before anything else is written for it, so a cancelled
download stops draining immediately. While batched writes wait ≥ 10 ms for socket
space (the client link is the bottleneck), batches are capped at 64 KiB for the
next second so a newly active substream waits behind at most one small batch;
otherwise full 64-frame batches are kept so the parallel-seal pool can fan out
(§10.1). A single shared FIFO instead lets one bulk stream delay every other
stream's response (an HTML page, a TLS ServerHello) by `backlog / link_rate`.

**Client upload fairness (TCP-plane mux).** Client uploads mirror server
download fairness via `ClientMuxUplink` / `ClientMuxScheduler`: each byte
substream writes into its **own** bounded channel (`8` frames in `Standard`,
`2` frames in `Constrained`, enforcing `MemoryProfile::budget()`; UDP
associations receive at least `8` frames), while the writer scheduler alternates
between `OPEN`/`RESET` control frames and the per-stream queues, which it drains
**round-robin, one frame per substream per turn**. A substream keeps its slot until
its terminal frame has left the queue, so that the `OPEN` of the next one cannot
overtake it and meet a server that is still at its cap. Cancelling a substream
immediately purges its queued `DATA` frames back to the payload pool (eliding any
un-emitted `OPEN`); after a read error of the local application its `RESET` follows
what was read before. When socket writes wait ≥ 10 ms (`CLIENT_MUX_LINK_BOUND_WAIT`),
`Standard` mode caps batches to 64 KiB for 1 s (`CLIENT_MUX_LINK_BOUND_HOLD`) so
a bulk upload cannot head-of-line block interactive requests.

**Server per-stream tasks.** `CONNECT`/dial and target writes run on a per-substream
task, never inline on the shared reader, so one slow target cannot head-of-line
block the carrier. Each substream's client→target upload channel is bounded (32
frames); a full channel gets a short grace (2 s) before that one substream is
reset rather than parking the whole reader. A substream occupies a
`max_concurrent_streams` slot until **both** directions finish (so a FIN-then-OPEN
loop cannot exceed the cap); an `OPEN` beyond the cap is answered with `RESET` and
no outbound dial. An `OPEN` at the cap first waits up to 100 ms for a substream that
the client has already ended to release its slot. The server clamps the configured
cap to at most 256.

**Client session pool.** The client keeps a pool of mux sessions rather than one.
A cold-start burst is single-flighted onto the **first** session (so many
connections share one carrier), after which the pool grows by building up to
`MUX_MAX_CONCURRENT_SESSION_BUILDS = 8` sessions **in parallel** when every
existing session is at `max_concurrent_streams`; building them serially stacks
full ParallaX handshakes back-to-back (a 60-connection browser burst measured
p50 ≈ 4 s serial vs ≈ 0.75 s concurrent over a 68 ms RTT). Idle sessions are reaped
(`MUX_POOL_MAX_IDLE_SESSIONS = 2` kept warm).
A session also counts as full while a slow local application holds up its reader
(§10), because a new substream would wait behind that application's bytes: once the
reader's waits for applications outweigh the rest of its time by 250 ms, and until
at most 3 s after the last of them. The pool passes over as many such sessions with a
free slot as it keeps warm, and uses one of them when no other session can be opened
or none is ready after 3 s.

**Client dead-carrier detection and stall bounds.** A carrier blackholed by the path (firewall,
NAT loss, sleep/roaming) leaves reader and writer tasks parked forever, so
"tasks alive" is not "session usable". Without periodic probes: when a
queued `OPEN` (including an empty initial payload) is unanswered and the carrier
shows no proof of life (no record read, and no write that waited for socket space
and then drained) for `MUX_CARRIER_SUSPECT_AFTER = 5 s`, the session is
**suspect** and accepts no new substreams; after `MUX_CARRIER_DEAD_AFTER = 25 s`
its substreams are reset (so applications retry on a fresh session) and the
carrier is dropped. A first DATA/FIN/RESET disarms this wait; otherwise the server
queues the bounded empty DATA receipt independently of target I/O, so a healthy
target may delay its response beyond 25 s. Client uploads never wait for a receipt.
Existing clients already ignore empty DATA payloads. Updated clients wait for
acknowledgements for **every** OPEN, including an empty initial payload. Deploy
the updated server before this client behavior: against an older server that
sends no receipt acknowledgement, an otherwise healthy server-first stream or
delayed target can be reset after 25 s. Frame-format compatibility does not remove
this server-update requirement.
Mid-record stalls (`!at_record_boundary()`, covering both partial headers and
partial payloads on `Standard` buffered readers and `Constrained` `RecordWindow`
readers) are tracked independently of in-flight writes and C2S liveness under the
same wire-invisible `MUX_CARRIER_SUSPECT_AFTER = 5 s` / `MUX_CARRIER_DEAD_AFTER = 25 s`
bounds, without extra wire probes, and never while the reader is parked at a record
boundary. As for an unanswered `OPEN`, only a complete record is proof of life: the
bound runs from the first byte of the record, so a carrier that needs longer than
that for one record (below about 660 B/s for a full one) counts as dead.
While a client→server write is in flight the `OPEN`-receipt watchdog only
marks suspect and rechecks every 1 s (a slow uplink must not condemn a healthy
carrier). Once a stream is stamped `DownloadOutcome::Reset`, a backpressured
local sink shares a single aggregate `CLIENT_MUX_STALL_RESET_GRACE = 2 s` drain
deadline (clamped by the idle timeout) before aborting (`LocalWriter::abort` /
TCP RST) without duplicating already-written bytes, rather than hanging for the
600–660 s idle backstop; post-error `RESET`/deregister teardown is non-blocking
(`try_send` with a bounded detached fallback holding the stream permit only when
the control channel is full). Both ends apply a wire-invisible post-connect OS
TCP retransmit bound (`TCP_USER_TIMEOUT = 30 s` on Linux; `TCP_RXT_CONNDROPTIME
= 30 s` on Apple, leaving the camouflage SYN unaffected). A batched client mux
write that cannot drain for `CLIENT_MUX_WRITE_STALL_TIMEOUT = 60 s` ends the
client session, and a stalled server mux writer sheds at
`SERVER_MUX_WRITE_STALL_TIMEOUT = 60 s` (clamped by `idle`) across data,
bulk-feedback, and cover writes. Either the reader or the writer ending aborts
the other. The idle backstop is a deadline pushed out only by business-frame
activity in either direction; COVER frames and local stream registration do not
extend it.

---

## 10. Flow Control

ParallaX does **not** define an application-layer credit/window protocol in the
TCP plane. Flow control is delegated:

- **TCP plane.** Backpressure is the underlying TCP socket plus bounded internal
  channels: a reader stops pulling from the carrier when the per-stream writer
  channel is full, which stalls the sealer, which stalls TCP reads, propagating
  the destination's or client's pace end-to-end. There are no `WINDOW_UPDATE`
  frames in the ParallaX inner protocol (the only `WINDOW_UPDATE` on the wire is
  the **camouflage** HTTP/2 one, §12, which is a fixed cosmetic value, not real
  flow control). In v1, TCP `PX1M` defines neither per-stream credit grants nor
  cross-carrier byte-offset replay; applications recover from interrupted
  streams over a fresh carrier (for example via reconnect or HTTP `Range`).
- **QUIC plane.** Native QUIC connection- and stream-level flow control governs
  pacing, using the Safari transport-parameter values (§12.5): connection
  `initial_max_data` 16 MiB, per-stream `initial_max_stream_data_*` 2 MiB,
  `initial_max_streams_uni` 8; the client's `active_connection_id_limit` is 64
  (the server's is the RFC minimum 2). Connection-level credit MUST be released
  for every byte charged to the window, including bytes of a stream that is reset
  (RFC 9000 §4.5: a `RESET_STREAM`'s bytes count as delivered, exactly once —
  a duplicate reset or a post-reset retransmit credits nothing further) and of a
  receive half dropped unread (e.g. a substream rejected at the per-connection cap
  with no `STOP_SENDING`); otherwise a handful of rejected or reset streams can
  fill the 16 MiB connection window with nothing consumed and wedge the session.

Consequently, an interoperable peer needs only to honor carrier-level
backpressure and the QUIC transport parameters; it does not implement a bespoke
windowing scheme.

### 10.1 Record batching and parallel sealing

For throughput, a sender MAY seal multiple records as a batch. Records in a
batch map to consecutive sequence numbers `base..base+n` in order, so the
receiver opens them with the same consecutive sequence numbers. This is purely a
performance optimization and is wire-transparent — each record is an independent
AEAD unit with its own sequence-derived nonce (§5.5).

The sender reserves the entire batch's sequence range before dispatching parallel
encryption. If any worker fails, the codec becomes unusable; reserved sequence
numbers are never rolled back, and rekeying does not revive a failed codec.

---

## 11. Data Record Framing & Record-Size Shaping

This section describes the **TCP plane**. The padded-plaintext + AEAD sealing of
§11.1 applies on both planes (the inner ParallaX record is AEAD-sealed the same
way on QUIC, §9.2), but the TLS record header and the record-size shaping of
§11.2 are TCP/TLS-specific: on the QUIC plane the sealed record rides inside an
H3 `DATA` frame with **no** TLS record header, and packet sizing/camouflage is
handled by the QUIC/H3 layer (§12.5–12.6), not by the §11.2 bands.

### 11.1 Plaintext layout (recap)

```
padded_plaintext = inner_message || padding[pad_len] || u16_be(pad_len)
                 | padding || 0xffff    (single-stream TCP EOF only, §4.3)
sealed_record    = TLS_header(0x17,0x0303,len) || AEAD_Seal(key,nonce,padded_plaintext,AAD)
```

Sealing MUST reject any record whose `padded_plaintext + 16` (tag) would exceed
`OUTER_TLS_RECORD_LIMIT = 16401` (`PayloadTooLarge`); records are never silently
truncated.

### 11.2 Size shaping (camouflage, normative for I1)

To make ParallaX record sizes match Safari's, specific records are padded up to
target sizes drawn from fixed bands:

- **CONNECT record.** The sender computes `raw_wire = encoded_len +
  DATA_RECORD_WIRE_OVERHEAD(18)`, collects every band in
  `CONNECT_RECORD_SIZE_BANDS = [286, 339, 469, 519, 569, 713, 735, 1353]` with
  `band ≥ raw_wire` and `band − raw_wire ≤ max_extra_pad` (where `max_extra_pad`
  is how much pad this record can still take without pushing the sealed record
  past `OUTER_TLS_RECORD_LIMIT`), then chooses a fitting center with a bias toward
  smaller centers: take the smaller of two independently uniform candidate
  indices. It adds upward jitter in `[0, min(96, remaining_pad_budget)]`.
  The jitter chooses an inclusive span of up to 32, 64 or 96 bytes with
  probabilities 70%, 22% and 8%, then samples uniformly in that span. Thus
  records spread around centers instead of exposing a comb of exact lengths.
  The pad rides the self-describing 2-byte trailer (§11.1), so decoding is
  unchanged. If no band fits (large 0-RTT payload) shaping is skipped for that
  record and its size is dominated by the payload.
- **PQ handshake flight (`PX1Q`, `PX1K`, identity).** Chunked and shaped to
  `PQ_FLIGHT_RECORD_TARGETS = [286, 339, 469, 519, 569, 713, 735, 1203, 1353,
  1440, 1459, 2382, 2911, 3448]`, with a minimum chunk body size of `PQ_FLIGHT_RECORD_MIN = 144`
  (no tiny records), and a per-session aggregate pad in
  `[PQ_FLIGHT_AGGREGATE_PAD_MIN, PQ_FLIGHT_AGGREGATE_PAD_MAX] = [64, 512]`
  applied by the seal layer to decorrelate the total flight size. Centers use
  the same smaller-of-two-index weighting; jitter is subtracted downward and
  clamped to preserve the minimum body and remaining tail (§5.8).
  In `absolute`, the reference batches identity records in one write buffer
  without applying the optional timing profile between those records. The
  chunk wire format stays the same.
- **Control frames.** The fixed-length in-band control frames — UDP negotiation
  (`PX1G`/`PX1O`/`PX1P`/`PX1N`) and the `SPEED_*` diagnostics — are **also** padded
  up to a `CONNECT_RECORD_SIZE_BANDS` target, so a tiny fixed-size control record
  does not stand out as a non-browser tell. Same random-band selection as CONNECT.
- **Steady-state data.** Records are filled toward `MAX_TLS_RECORD_PAYLOAD`
  (16384 plaintext) to mirror Safari's bulk-transfer record packing (one app
  write → one record → one TCP segment in steady state; no `1/n−1` split, no
  coalescing across records).

CONNECT/control centers describe the TLS record payload length, already
including the 18-byte data-record overhead; the outer TLS header adds 5 bytes.
PQ-flight centers describe chunk body sizes: their records additionally carry
the 16-byte chunk header, record padding/trailer, AEAD tag and TLS header.

### 11.3 Optional traffic-shaping profiles

Beyond the mandatory record-size shaping of §11.2, ParallaX has three optional,
config-driven shaping profiles (all default to **off**, biasing toward
throughput). They affect only padding and timing — never the wire format or
decoding — so two peers interoperate regardless of each side's settings.

- **PaddingProfile (`min_padding`, `max_padding`; default 0/0).** Adds a random
  number of pad bytes (sampled in `[min, max]`) to each data record, on top of
  the self-describing 2-byte trailer (§11.1). With the default 0/0 a record gets
  no extra profile padding. Padding rides the same trailer, so the receiver
  strips it transparently.
- **TimingProfile (`min_delay_ms`, `max_delay_ms`; default 0/0).** When enabled
  (`max_delay_ms > 0`), delays each flush by a sampled duration: with 60%
  probability it draws from an observed browser inter-write delay distribution
  (clamped to `[min, max]`), otherwise it draws uniformly from `[min, max]`.
  If `min == max > 0`, the delay is fixed. Default 0/0 disables delay.
- **CoverTrafficProfile (`cover_min_interval_ms`, `cover_max_interval_ms`;
  default 0/0).** When enabled (`cover_max_interval_ms > 0`), emits `COVER`
  frames (MUX kind 5 on `stream_id = 0`, §6.5) at random intervals sampled in
  `[min, max]` during idle periods, so an idle tunnel still resembles a live
  browser connection. The receiver discards COVER payloads. Enabling cover
  traffic requires `cover_min_interval_ms >= 50`; it also requires variable
  profile padding (`max_padding > min_padding`) so cover frames do not form a
  distinctive fixed-size beacon.

Because these are local policy, a reimplementation MAY omit all three and remain
interoperable; enabling them only changes this peer's own emitted padding/timing.

This section is normative for invariant I1. The values below are the exact
Safari fingerprint the reference implementation reproduces; deviating from
them in field order or value is a distinguishing tell.

**Capture provenance.** The TCP-plane values (§12.1–12.4) come from Safari 27
captures (2026-06). The QUIC-plane values (§12.5–12.6) were re-captured on
Safari 27.3 and 27.2 (2026-10-27, clean network, real sites plus a keylogged
H2/H3 server): where the two differ (QUIC transport parameters) the reference
follows **27.2**; where they agree (Initial CRYPTO split, first-Initial DCID
length, cancelled H3 request stream) the shape is common to both.

### 12.1 GREASE

A 16-value GREASE table is used:

```
BROWSER_GREASE_VALUES = [
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
  0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa ]
```

Per ClientHello, a 6-byte seed selects: cipher GREASE = `values[seed[0] % 16]`,
first-extension GREASE = `values[seed[1] % 16]`, group GREASE, version GREASE,
and a final-extension GREASE chosen **independently** and forced distinct from
the first via a stride so the first→last delta is uncorrelated with the cipher
GREASE.

### 12.2 TLS 1.3 ClientHello (TCP plane)

**Cipher suites (21, GREASE-led), in order:**

```
[GREASE], 0x1302, 0x1303, 0x1301,            // TLS1.3 AEADs (256-GCM, ChaCha, 128-GCM)
0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8,
0xc00a, 0xc009, 0xc014, 0xc013,
0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a
```

**Extension order (exact):**

```
1.  [GREASE]                    (empty)
2.  server_name        0x0000   (SNI)
3.  extended_master_secret 0x0017 (empty)
4.  renegotiation_info 0xff01   ([0x00])
5.  supported_groups   0x000a
6.  ec_point_formats   0x000b   ([0x01,0x00])
7.  application_layer_protocol_negotiation 0x0010 (ALPN)
8.  status_request     0x0005   ([0x01,0,0,0,0])
9.  signature_algorithms 0x000d
10. signed_certificate_timestamp 0x0012 (empty)
11. key_share          0x0033
12. psk_key_exchange_modes 0x002d ([0x01,0x01])
13. supported_versions 0x002b
14. compress_certificate 0x001b ([0x02,0x00,0x01])  (zlib)
15. [GREASE final]              ([0x00])
```

**signature_algorithms list (exact, includes Apple's intentional duplicate
`0x0805`):**

```
0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
```

**key_share groups:** `[GREASE]`, then **X25519MLKEM768** (`0x11ec`, a
1216-byte client share = 1184-byte ML-KEM-768 encapsulation key + 32-byte
X25519), then **X25519** (`0x001d`, 32 bytes). Note: this PQ group is the
*camouflage* key share (ML-KEM-768); it is independent of the inner KEX which
uses ML-KEM-1024 (§5).

**supported_versions:** contains TLS 1.3 (`0x0304`) plus a version GREASE.
**ALPN:** `h2` and `http/1.1` (TCP plane).

The ParallaX auth material overwrites `ClientHello.random` (32 B) and
`ClientHello.session_id` (32 B) per §7.2. A real Safari client randomizes both,
so the substitution is invisible.

### 12.3 ServerHello (TCP plane)

The ServerHello is the **real fallback origin's** ServerHello, relayed verbatim
by the ParallaX server (§7.1) — ParallaX does not synthesize it. It is a standard
TLS 1.3 ServerHello: `legacy_version = 0x0303`, `cipher_suite ∈ {0x1301, 0x1302,
0x1303}`, `supported_versions` containing `0x0304`, and a `key_share` of either
X25519 (`0x001d`, 32 B) or X25519MLKEM768 (`0x11ec`, 1088-byte ML-KEM-768
ciphertext + 32-byte X25519). (Consequently the fallback origin must itself be a
TLS-1.3 host that mirrors a 32-byte `session_id`; mainstream CDNs/origins like
`cloudflare.com:443` do.)

The ServerHello `session_id` **MUST be exactly 32 bytes and MUST be the verbatim
echo** of the ClientHello `session_id` (a TLS 1.3 middlebox-compat behavior real
origins exhibit). A ServerHello whose echoed `session_id` is not 32 bytes causes
the client to **abort the session** (it closes like any failed TLS handshake — no
distinguishable signal). The echo lets the client recover its own auth material
if needed.

**HelloRetryRequest.** The origin may answer the ClientHello with a
HelloRetryRequest (a ServerHello carrying the RFC 8446 §4.1.3 reserved random).
A real Safari answers it with a second ClientHello, so a client that aborted
instead would be separable from Safari by any server that always replies with an
HRR. The reference client therefore answers **one** HRR exactly as
Safari/BoringSSL does (RFC 8446 §4.1.2 / §4.4.1):

1. The HRR's `selected_group` MUST be a group the client advertised in
   `supported_groups` (not the GREASE group) and MUST NOT be one it already sent
   a `key_share` for; otherwise abort.
2. The transcript hash used for TLS key derivation is collapsed per §4.4.1
   (ClientHello1 replaced by a synthetic `message_hash`, handshake type `0xfe`),
   then the HRR is hashed.
3. The compat ChangeCipherSpec (§4.2) is emitted **now** — the client's second
   flight is ClientHello2 — and is **not** repeated before the Finished: exactly
   one compat CCS per connection.
4. ClientHello2 is produced by **rewriting ClientHello1's bytes**, not by
   rebuilding it: the `key_share` extension is replaced by a single entry for the
   selected group, a `cookie` extension (if the HRR carried one) is inserted
   immediately after `supported_versions`, and every other byte (random,
   `session_id`, cipher list, GREASE placement, all other extensions) is copied
   verbatim, so the retry cannot drift from the validated Safari fingerprint.
5. The next ServerHello MUST NOT be another HRR, MUST keep the cipher suite the
   HRR selected, and its `key_share` group MUST equal the retried group.

**Fatal alerts.** A client that rejects the origin's handshake sends one fatal
alert, with BoringSSL's code for the failure. Until a ServerHello or HRR has
selected TLS 1.3 it is a plaintext record with version `0x0301`. After that it
has version `0x0303`, is encrypted as soon as the handshake keys exist, and
follows the compat ChangeCipherSpec in the same write if that has not been sent.

**Authenticated-proxy binding across HRR.** When the fallback origin answers
`ClientHello1` with a single valid HRR, the ParallaX server (which already
authenticated `ClientHello1` and recovered `x25519_shared`) relays the HRR to
the client, validates and forwards the client's compat `ChangeCipherSpec` +
`ClientHello2` (requiring matching `client_random`, `session_id`, `sni`, and
TLS 1.3 support) to the origin, relays the origin's final `ServerHello` back to
the client (rejecting a second HRR), and both peers derive epoch-0 keys and the
ML-DSA identity binding over the domain-separated four-message transcript
`SHA-256(b"ParallaX v1 HRR handshake transcript" || u32_be(len(CH1)) || CH1 || u32_be(len(HRR)) || HRR || u32_be(len(CH2)) || CH2 || u32_be(len(SH2)) || SH2)`.
Non-HRR connections continue to use `b"ParallaX v1 handshake transcript"` over
`(ClientHello1, ServerHello)` unchanged.

### 12.4 HTTP/2 fingerprint (TCP plane)

After the TLS handshake, the connection looks like Safari's HTTP/2:

- **SETTINGS** (4 settings): `ENABLE_PUSH = 0`, `MAX_CONCURRENT_STREAMS = 100`,
  `INITIAL_WINDOW_SIZE = 2_097_152` (2 MiB), `NO_RFC7540_PRIORITIES (0x09) = 1`.
- **WINDOW_UPDATE**: connection-level increment `+10_420_225` (raising the
  connection window to ~10 MiB). This is cosmetic camouflage, not ParallaX flow
  control (§10).
- The opening client flight is **one** TLS application-data record containing the
  H2 preface + SETTINGS + WINDOW_UPDATE + first HEADERS (H2 frame types 4, 8, 1),
  matching Safari when the request is ready at connect time. The client sends the
  opening request right after its own preface without first waiting for the
  server's SETTINGS (then drains and ACKs the server SETTINGS afterwards); a
  preface-only first record, or a block-on-server-SETTINGS-then-HEADERS pattern,
  is a tell no browser exhibits.
- **Request pseudo-header order:** `:method`, `:scheme`, `:authority`, `:path`
  (m, s, a, p).

When the origin negotiates `h2`, the camouflage handshake sends this opening
under the origin's TLS application keys. Receiving and acknowledging the
origin's SETTINGS is sufficient for handoff, and a late SETTINGS-ACK is
handled within the existing residual-origin budget. This is still origin-bridged
traffic. The first **ParallaX inner**
record is then `PX1Q` (§7.3), and after takeover subsequent ParallaX records use
`DataRecordCodec` directly; they are not wrapped in an ongoing HTTP/2 DATA
stream. HTTP/3 DATA framing on the QUIC plane is a separate, live carrier
(§9.2/§12.6).

### 12.5 QUIC ClientHello (QUIC plane)

> **QUIC-plane architecture differs fundamentally from the TCP plane.** On the
> TCP plane the ParallaX server holds no TLS key and *borrows* the fallback
> origin's real TLS handshake (§7.1). On the QUIC plane the ParallaX server **is
> itself the QUIC/TLS endpoint** (it terminates QUIC with its own, e.g.
> self-signed, certificate) and the client **does not verify that certificate**
> (it accepts any server cert — authentication is the covert marker, not PKI).
> The single process-wide endpoint bound on `:443/UDP`:
> - **marker-terminates** a client whose first Initial carries a valid + fresh +
>   non-replayed covert marker (§12.7) — these are the only connections the
>   server accepts as ParallaX;
> - **splices every other v1 Initial verbatim to the real origin** (no / forged /
>   replayed marker, junk, or non-v1) inside the endpoint, so a prober reaches the
>   true origin and ParallaX emits nothing of its own (the QUIC analogue of TCP
>   origin-splice).
>
> The client sets the first Initial's QUIC **Destination Connection ID to
> `offer_dcid(offer_id)` = the first `OFFER_DCID_LEN = 8` bytes of the session's
> 16-byte `offer_id`** (from `PX1O`, §6.6); the server registers pending sessions
> under that 8-byte prefix and uses the DCID to correlate the incoming QUIC
> connection back to the TCP session that offered the fast plane (it cannot
> predict the client's UDP source port). The DCID is 8 bytes, not 16, because
> Initial packets are decryptable by any on-path observer and Safari's first-Initial
> DCID is 8 bytes on every captured connection; a 16-byte DCID would be a tell.
> (`offer_id` is CSPRNG output, so a prefix collision between two pending sessions
> is negligible.) The full 16-byte `offer_id` is still the `context` of the
> exporter-bound token (§14.1). The QUIC plane reuses the PSK +
> server-static-X25519 trust, not the TCP session's traffic keys; it runs its own
> QUIC handshake and (after it) the exporter-bound auth token of §14.1.

- **QUIC version:** v1 (`0x00000001`) only.
- **Cipher suites (4):** `[GREASE], 0x1302, 0x1303, 0x1301` — pruned to TLS 1.3
  AEADs only (UNLIKE the 21-suite TCP list).
- **Connection IDs:** the client SCID is **zero-length**
  (`initial_source_connection_id` empty), matching Safari; the first-Initial DCID
  is 8 bytes (above).
- **Initial packetization (observable: Initial keys are public).** The
  ClientHello's CRYPTO data is cut `999 + rest`: every client Initial but the last
  carries exactly `SAFARI_INITIAL_CRYPTO_CHUNK = 999` CRYPTO bytes, the datagram
  padded to 1200 with PADDING (RFC 9000 §14.1) — not max-packed. The same padding
  applies to an **ACK-only** client Initial (ACK + PADDING to 1200). The client
  holds its Initial ACK until the server's ServerHello is complete, so a
  ServerHello spanning several Initial datagrams draws **one** padded ACK (as
  Safari does), not one per datagram; a client that still owes an Initial ACK when
  a Handshake packet arrives sends it before discarding the Initial space (RFC 9001
  §4.9.1 lets a client keep Initial keys until its first Handshake packet).
- **key_share:** includes the PQ group X25519MLKEM768 plus X25519, like the TCP
  hello, GREASE-led.
- **ParallaX auth marker:** the 32-byte `ClientHello.random` of the QUIC Initial
  carries `tag(12) || nonce(12) || timestamp(8)`, each XORed with a keystream
  derived from `X25519(client_ephemeral, server_static)` and the PSK (§12.7).

**QUIC transport parameters (client, Safari 27.2).** The client emits exactly
this 8-id set, in **ascending id order rotated to a random start per
connection** — the list is ascending, but the position it begins at is drawn per
connection (e.g. `0x0e, 0x0f, 0x01, 0x04, …`), then wraps. Safari's measured
start distribution is skewed (105 captured connections), so the start is drawn
from that **weighted** distribution, not uniformly (a uniform pick would itself be
a distribution tell):

| start id (position) | `0x01` | `0x04` | `0x05` | `0x06` | `0x07` | `0x09` | `0x0e` | `0x0f` |
|---------------------|--------|--------|--------|--------|--------|--------|--------|--------|
| weight (of 105)     | 16     | 19     | 7      | 6      | 7      | 9      | 35     | 6      |

| id | parameter | value |
|----|-----------|-------|
| `0x01` | `max_idle_timeout` | 300 s (300000 ms) |
| `0x04` | `initial_max_data` | 16 MiB (16777216) |
| `0x05` | `initial_max_stream_data_bidi_local` | 2 MiB (2097152) |
| `0x06` | `initial_max_stream_data_bidi_remote` | 2 MiB |
| `0x07` | `initial_max_stream_data_uni` | 2 MiB |
| `0x09` | `initial_max_streams_uni` | 8 |
| `0x0e` | `active_connection_id_limit` | 64 |
| `0x0f` | `initial_source_connection_id` | zero-length |

`max_idle_timeout` is **wire-only**: the advertised 300 s is what Safari sends,
while the local idle timer stays shorter (30 s) — keep-alive PINGs every 10–20 s
mean it never fires on a live path, so the difference is not observable. There is
**no vendor/GREASE codepoint**: Safari 26.3 appended a trailing vendor id
(`0xff080808`; earlier ParallaX builds emitted `0x17f7586d2cb571`), but 27.2 sends
none, and emitting an id Safari does not send is a tell.
`initial_max_streams_bidi` (id `0x08`) is intentionally **omitted** from the
client parameters (matching Safari, which relies on the peer's grant); omitting a
parameter is not the same as sending value 0. Both omissions are non-negotiable
for camouflage.

**QUIC transport parameters (server).** The server is the origin's role here, so
it is not bound to Safari *client* fingerprinting; it is encoded plainly in
ascending id order, **without** `max_idle_timeout`. Flow control matches the
client's (16 MiB conn data, 2 MiB per stream, uni-streams 8), with two
differences: it sends `initial_max_streams_bidi` (id `0x08`) = **2**, granting the
client two bidirectional streams — the cancelled-unused H3 request stream (§12.6)
and the relay's request stream — and `active_connection_id_limit` is the RFC 9000
minimum **2** (not 64). A server MUST grant at least two bidi streams or the
client's cancelled stream consumes the only one and the relay cannot open.

### 12.6 HTTP/3 fingerprint (QUIC plane)

- **Stream open order (fingerprint).** Safari opens streams in the order:
  **control stream (uni, type 0x00) → request bidi → QPACK encoder stream (uni,
  type 0x02)**, interleaving the request bidi between the two uni opens. Both
  control and encoder uni-streams stay open for the connection's life (RFC 9114
  §6.2.1). Deviating from this open order is detectable.
- **Cancelled request stream (every connection).** Right after the handshake,
  after the control stream and before the real request, Safari opens one
  request bidi stream and cancels it unused: a single packet carrying
  `STOP_SENDING` then `RESET_STREAM` (frame types `0x05`, `0x04`) with error code
  `H3_REQUEST_CANCELLED = 0x10c` and no data (26.3 and 27.2, cold and 0-RTT). The
  relay's real request therefore rides the **next** client bidi stream (QUIC
  stream id 4, not 0). The cancellation never overtakes data already queued on
  other streams — the control-stream SETTINGS goes out first — and on a 0-RTT
  resumption it follows the early request (it is sent under 1-RTT keys). A server
  skips a peer stream that was reset before any byte arrived rather than handing
  it to the application, so the server side needs no special casing beyond granting
  the extra bidi stream (§12.5).
- **Control stream (uni, type 0x00):** a SETTINGS frame with exactly three
  settings, in this on-wire order: `QPACK_MAX_TABLE_CAPACITY = 16383`,
  `QPACK_BLOCKED_STREAMS = 100`, then one per-connection GREASE setting. Safari
  (and therefore ParallaX) does **NOT** send `MAX_FIELD_SECTION_SIZE` (0x06);
  emitting it is a tell. A receiver validates the shape as `[cap(16383),
  blocked(100), grease]` and nothing else.
- **GREASE setting derivation.** The GREASE setting's id is a reserved value of
  the form `0x1f * N + 0x21` (RFC 9114 §7.2.4.1), with `N = u32_be(seed[0..4])`;
  the value is `u32_be(seed[4..8])`. Both id and value vary per connection (a
  fixed GREASE id/value is itself a tell); receivers validate only the *form*
  (`(id − 0x21) mod 0x1f == 0`), not the exact value.
- **QPACK encoder/decoder uni-streams** are opened (encoder type 0x02, decoder
  type 0x03). Although a non-zero table capacity is advertised, ParallaX uses the
  RFC 9204 **static table only** (no dynamic-table inserts; required-insert-count
  0); do not depend on dynamic-table insertions for interop.
- **Business (tunnel) bidi streams.** Each carries a full, browser-plausible H3
  request/response lifecycle:
  - **Client → server:** opens the bidi with a `GET` request HEADERS frame. The
    field order (confirmed against real Safari 27 H3 wire) is the **same** field
    sequence as the H2 main-document request: pseudo-headers `:method`,
    `:scheme`, `:authority`, `:path`, then regular headers `sec-fetch-dest`,
    `user-agent`, `accept`, `sec-fetch-site`, `sec-fetch-mode`,
    `accept-language`, `priority`, `accept-encoding`. (`:method = GET`,
    `:scheme = https`, `:authority` = the camouflage authority, `:path = /`.) The
    server validates the first frame is HEADERS (rejecting any non-HEADERS first
    frame, over-cap, or truncation; HEADERS frame capped at 4096 bytes).
  - **Server → client:** responds with a `:status 200` response HEADERS frame as
    the **first** frame it sends on that bidi.
  - **Both directions:** after their respective HEADERS, ParallaX records ride
    inside H3 `DATA` frames. The first client record on the stream is the sealed
    `CONNECT` (§9.2). H3 frames use QUIC varints for `frame_type` and `length`
    (RFC 9000 §16 / RFC 9114).

### 12.7 QUIC origin-splice marker derivation

```
ecdh    = X25519(server_static_priv, client_ephemeral_pub)   // = X25519(client_eph_priv, server_static_pub)
ks      = HKDF(salt=psk, IKM=ecdh) expand b"ParallaX v1 QUIC marker keystream" → 32
ak      = HKDF(salt=psk, IKM=ecdh) expand b"ParallaX v1 QUIC marker auth key"  → 32
tag     = HMAC-SHA256(ak,
            b"ParallaX v1 QUIC marker tag"
         || u16_be(len(sni)) || sni
         || u16_be(len(dcid)) || dcid       // dcid = first-Initial DCID = offer_id[0..8] (8 B), §12.5
         || nonce[12] || u64_be(timestamp) )[0..12]

// carrier plaintext = tag[12] || nonce[12] || u64_be(timestamp)[8]  (32 B),
// then XORed byte-for-byte with the 32-byte keystream `ks`:
random  = (tag XOR ks[0..12]) || (nonce XOR ks[12..24]) || (u64_be(ts) XOR ks[24..32])   // 32B
```

The `dcid` bound into the tag is the QUIC Destination Connection ID **as it appears
on the wire in the first Initial** — the 8-byte `offer_dcid(offer_id)` prefix
(§12.5), so the HMAC input is `u16_be(8) || dcid[8]`, not the 16-byte `offer_id`;
both peers therefore compute the same tag. The server recomputes `tag`
(constant-time compare) and applies the same freshness window as the TCP replay
check (§7.4). A non-matching/replayed marker triggers QUIC origin-splice (§13).

### 12.8 QUIC 0-RTT resumption (optional)

The QUIC plane optionally supports TLS 1.3 / RFC 9001 session resumption with
0-RTT early data. This is an optional acceleration; a conforming implementation
MAY omit it (always do a full 1-RTT handshake).

- **NewSessionTicket.** After a QUIC handshake the server MAY issue a standard
  `NewSessionTicket` (handshake type `0x04`) whose `early_data` extension body is
  `max_early_data_size = 0xFFFFFFFF` (RFC 9001 §4.6.1 requires this exact value
  for QUIC). Ticket issuance and early-data acceptance require a configured
  server ticket key and an active replay guard.
- **Opaque ticket.** The ticket's `ticket` field is **opaque to the client** — it
  is an AEAD-sealed server-side state (negotiated suite, ALPN, resumption PSK,
  issue time, and lifetime). The server creates the ticket key from OS randomness
  for each running carrier and couples it to that carrier's replay guard. On
  restart or connection to another instance, a ticket from the old key falls
  back to a full handshake. The client stores a ticket in its current runtime
  profile, discards it at expiry, and consumes it on one `pre_shared_key` offer.
  The sealed ticket is padded to a per-ticket random
  length from `MIN_SEALED_TICKET_LEN = 157` through
  `MAX_SEALED_TICKET_LEN = 160` bytes, inclusive, on the wire
  (Safari 27.4's observed resumption-ticket range)
  so the `pre_shared_key` identity length is not a ParallaX tell. Ticket
  `lifetime_secs` is capped at 604800 (7 days) per RFC 8446.
- **Anti-replay.** 0-RTT early data is **single-use**: the server keeps a
  resumption-ticket replay cache and rejects a re-presented ticket, falling back
  to 1-RTT. The server discards its early receive keys on the first authenticated
  and newly accepted 1-RTT packet (RFC 9001 §4.9.3).
- **early_data echo is gated on the accepted PSK.** A client MUST accept an
  `early_data` extension in EncryptedExtensions only if the ServerHello actually
  selected its `pre_shared_key` (RFC 8446 §4.2.10): a server that answers a
  ticket-bearing ClientHello with no `pre_shared_key` has rejected 0-RTT and may
  not echo `early_data`. (The TCP-plane client applies the same strict
  EncryptedExtensions validation.)
- **Early data.** The ParallaX runtime sends H3 control setup and a probe
  challenge as early data. The relay waits for the 1-RTT exporter-based probe
  check and authenticated TCP control authorization. QUIC 0-RTT and 1-RTT packets
  share a packet-number space per RFC 9001.

---

## 13. Origin-Splice (Active-Probing Resistance)

ParallaX's defense against active probing is **origin-splice**: the server always
bridges the connection to a real fallback origin and only "takes it over" if and
when an authenticated client signals so. A prober — or any non-authenticating
peer — therefore sees nothing but an ordinary TLS/QUIC session to that origin.

**TCP plane.** On accept, the server reads the ClientHello and attempts carrier
auth (§7.2) + freshness (§7.4). **In both outcomes it connects to
`fallback_addr` (e.g. `cloudflare.com:443`), forwards the ClientHello, and
relays the origin's handshake back to the client** (§7.1), so the client always
completes a real TLS 1.3 handshake against the origin's genuine certificate for
`sni`.
- **Auth fails** (bad tag, missing SNI, wrong session_id length, stale/replayed):
  the server keeps relaying client↔origin indefinitely. The connection is a
  genuine TLS session to the origin; no ParallaX bytes, timing, or error are
  ever emitted.
- **Silent peer — origin pre-dial.** A peer that connects and then sends nothing
  is a probe signature that closes on a timer. The client-facing wait for the
  first record is `first_record_wait_floor + rand[0, jitter]` (8–15 s, §13.1), but
  the origin's own idle clock — which is what the observed close time keys on —
  must not start 8–15 s late. So once a connection has stayed silent for
  `FIRST_RECORD_PREDIAL_DELAY = 150 ms`, the server speculatively dials the
  fallback origin (the dial runs concurrently with the still-pending read), and
  the later splice **adopts that already-open connection** instead of dialing a
  second one: a silent-then-talkative probe opens exactly one origin connection,
  as a real client would. The silent probe's close then lands at
  `~150 ms + origin_idle` rather than `8–15 s + origin_idle`. A pre-dial failure
  is swallowed (the splice then dials at give-up, the pre-existing behavior); an
  authenticated client normally sends its ClientHello inside the window, so no
  pre-dial is made for it, and a spare pre-dialed connection is torn down
  detached. The pre-dial is shared by every splice entry point, including the
  cap-shed path (§13.2), so the origin-dial schedule cannot differ between a
  healthy splice and a shed one.
- **Auth succeeds:** the server keeps relaying until the client sends `PX1Q`
  (§7.3) inside the established TLS stream, then drops the origin and runs
  ParallaX. A prober never sends a valid `PX1Q` (it lacks the keys), so it can
  never distinguish itself from the auth-failed path before the relay — the two
  paths are byte-identical up to `PX1Q`.

**QUIC plane.** The model is **not** the same as TCP — here the ParallaX server
is the real QUIC/TLS endpoint and the covert **marker IS the authentication**
(there is no `PX1Q` equivalent; §12.5). Decision is made on the **first UDP
datagram**: the server parses the Initial and recovers the marker (§12.7). A
valid + fresh + non-replayed marker → the endpoint **terminates** the connection
as ParallaX. Any other v1 Initial (no / forged / replayed marker), junk, or a
non-v1 datagram → the endpoint **splices it verbatim to the real origin** inside
the endpoint, so a prober reaches the true origin. To avoid a tell from holding
an ambiguous first packet forever, there is a bounded decide delay (≈50 ms): a
stalled/incomplete first flight times out and is spliced, rather than silently
held.

Two further QUIC-plane rules follow from "ParallaX emits nothing the origin would
not":

- **Over-cap datagrams are spliced, not dropped.** The configured
  `max_udp_payload_bytes` receive ceiling bounds only what the server *parses*
  locally (an over-cap datagram never reaches the terminate path or allocates
  connection state). A datagram larger than the ceiling from an unknown 4-tuple —
  including a well-formed v1 Initial padded past it — is relayed **verbatim** to
  the origin, which decides how to answer. Dropping it would leave ParallaX silent
  across `[recv_cap, 64 KiB]` where the fronted origin would respond. (On an
  already-established connection or a held pending Initial the cap simply holds.)
  The splice socket asks the kernel to fragment (`IP_PMTUDISC_DONT` /
  `IPV6_PMTUDISC_DONT` on Linux) so an over-MTU relay is not refused with
  `EMSGSIZE`.
- **No Retry, no address validation.** The server never sends a QUIC `Retry`: the
  fronted origin does not, so one would itself be a distinguisher. A
  source-spoofable Initial therefore costs the server a short-lived pending entry
  (held at most ≈50 ms, §13 above; at most 4 Initials buffered per peer) and, once
  spliced, a flow-table slot (capped at 4096 concurrent splice flows); the
  per-Initial handshake state is not address-validated.

**Normative requirements:**

- The auth path and the splice path MUST be indistinguishable to the peer in
  bytes and timing to the extent achievable; the reference implementation funnels
  unauthenticated carrier and pending-admission failures into the origin-splice
  behavior (I2). Malformed inner data and persistent replay-commit refusal on an
  already admitted connection use graceful close (§7.4/§8); they do not resume
  origin forwarding or install epoch-1 traffic keys.
- The fallback origin's certificate MUST validly chain for `sni`, which is why a
  live deployment requires the fallback host to be reachable.
- A residual, bounded (~50 ms) timing characteristic on the QUIC decide path is
  an accepted design limit and MUST NOT be "fixed" by introducing a new
  observable branch.

### 13.1 Server timing parameters (normative for I2)

These server-side timeouts shape what an observer sees and MUST be honored (with
randomization) by an interoperable server; the values are the reference
defaults:

| Parameter | Default | Semantics |
|-----------|---------|-----------|
| `first_record_wait_floor_ms` | 8000 | After a client authenticates, the server waits up to `floor + rand[0, jitter]` for the first inner record before giving up. A give-up closes like an idle origin. (Floor must be ≤ 300000; a hard minimum applies.) |
| `first_record_wait_jitter_ms` | 7000 | Upward jitter on the above, so the effective first-record deadline is uniform in `[8s, 15s]` per connection. |
| `fallback_idle_floor_ms` | 600000 (10 min) | Idle backstop for a **spliced** (origin) relay. **Resets on every byte**, so it only fires on a genuinely silent connection. Must be ≥ 5000. |
| `fallback_idle_jitter_ms` | 60000 (60 s) | The all-silent close time is spread uniformly into `[floor, floor+jitter]` per connection. This is REQUIRED: a fixed ~600 s close is a synthetic signature no real origin produces — do not emit a round, fixed idle close. |
| `FIRST_RECORD_PREDIAL_DELAY` | 150 ms (constant, not configurable) | How long a fresh connection may stay silent before the server speculatively dials the fallback origin so the origin's idle clock does not start 8–15 s late (§13). Deliberately a fixed constant: a per-deployment value would itself fingerprint the deployment. |
| `max_concurrent_streams` | 16 | Max concurrent logical (mux) streams per authenticated session. |
| `replay_cache_capacity` | 49152 | Replay-cache entry capacity. Entries are retained for the freshness window (≈ fallback idle floor + base replay window + skew). When full the server **fail-CLOSES new handshakes** (`CacheFull`) rather than admitting a possible replay — it never opens a replay hole. Capacity scales with the window; a busy bridge raises it proportionally. |
| `strict_tls13` | true | Require TLS 1.3 on the carrier. |
| handshake timeout | 8 s | Whole authenticated handshake (Phases A–C) backstop; exceeding it closes like an idle origin. |
| replay-close delay | `[0, 60 s]` | When a **replay** is detected post-PQ, the server delays the graceful close by a jittered `[0, 60 s]` (floor 0, jitter 60 s) so a flagged replay's close timing is not a distinct signature. |

The replay freshness window (§7.4) is derived from these (default ≈ 720 s with
the 10-minute idle floor); the `[now−window, now+5s]` timestamp bound and the
single-use `(nonce, transcript_fingerprint)` rule are as in §7.4.

### 13.2 Source admission (server-side, not wire-visible)

To stop one source monopolizing capacity, the reference server applies a local
admission limiter before the handshake. It does **not** affect the wire format —
a rejected source is simply spliced/closed like any other unauthenticated peer —
so a client reimplementation needs nothing here; a server reimplementation
SHOULD apply an equivalent policy:

- A per-source concurrency cap (`max_concurrent_per_source_v4` /
  `max_concurrent_per_source_v6`, both default **256**), keyed by IPv4 `/32` or
  IPv6 masked to `source_ipv6_prefix_len` (default **/64**), with a coarser `/48`
  aggregate rollup ceiling so one routed prefix
  cannot rotate `/64`s to evade the cap.
- A global connection limit as the real backstop. The effective per-source cap
  is also bounded by a quarter of the global limit, but never below
  `min(16, ¾ × global limit)`, so the only user of a small server (a 1 GiB VPS
  has a global limit near 10) can still build the several mux sessions a phone
  needs at once, while one source never holds more than three quarters of the
  pool.
- A connection counts against its source only until its first data-mode record
  opens under the session keys; from then on it is bounded by the global limit
  alone. Fallback splices, replayed hellos, and authenticated handshakes that
  never send data keep their source slot until they end.
- The per-source cap is checked read-only **before** a tracking entry is created,
  so a rejected source leaves no permanent state (a cap of 0, "reject everything",
  therefore cannot grow the table).
- The `/48` rollup cannot tell one abuser rotating `/64`s from several unrelated
  customers sharing a `/48` (e.g. an ISP delegating `/56`s). Its ceiling is
  `4 ×` the per-`/64` cap, so it is tuned via `max_concurrent_per_source_v6`; the
  rollup prefix and fan-out are intentionally not separate knobs, because a
  per-deployment aggregation width is a deployment fingerprint.

**Cap-shed splice.** A connection rejected by the per-source or global cap is
still relayed to the origin (it is never closed with a bare, ServerHello-less FIN
a prober could use to count the cap). It must be indistinguishable from a healthy
splice: it reads its first record with the same pre-dialing reader (§13, so the
origin's idle clock starts on the same schedule), applies the same client-socket
tuning, uses the same idle distribution (`fallback_idle_*`, §13.1), and — when the
read fails — awaits cleanup of its speculative origin dial before releasing its
admission slot. Cap-shed relays draw from a separate pool, reserved before
spawning. It has 64 to 512 slots, as many as fit into a quarter of the host's
memory (256 KiB a relay) without taking descriptors from sessions. When it is full,
the relay idle for longest closes at once, without a drain, and its slot goes to the
new connection, as nginx closes idle connections when it runs out of them. The
accept loop waits for this local hand-over only, never for the network. No relay has
to give way in its first 250 ms, in which the origin answers it: a connection that
finds only such new relays is closed without that answer, as by an origin out of
connections. The server's main connection budget reserves the pool's client/origin
socket pairs plus the one socket being turned away separately from its ordinary
process headroom. Cap-shed relays always use the userspace splice, including on
Linux, so this reservation covers their two sockets without kernel-splice descriptor
clones, pipes or native per-relay threads. An admitted connection that falls back
releases its admission. It is relayed on the kernel splice, which reserves its
descriptors separately (64 relays at most), or else in a pool slot. With neither
free, it keeps the admission it already holds and is relayed all the same. Such
connections and copies of a ClientHello in flight (§7.4) hold at most half of the
global limit, so probes cannot take the other half from clients that authenticate;
past that share the connection takes the slot of an idle relay too, and releases its
admission. TCP teardown on the splice path is FIN-only, with one exception: an RST
the origin itself sent reaches the client as an RST, as on a direct connection.
ParallaX never originates one. A splice direction that cannot make progress while
data is buffered reports a truncation rather than success.

---

## 14. UDP/QUIC Fast-Plane Specification

This section describes ParallaX's experimental QUIC carrier over UDP. It is an
alternate transport for ParallaX's authenticated stream protocol, not SOCKS5 UDP
proxy semantics: the SOCKS5 ingress supports CONNECT only (§15.1), and SOCKS5
UDP ASSOCIATE is rejected.

1. **QUIC transport plane (carrier acceleration).** The QUIC plane (§9.2, §12.5)
   is an alternative carrier for the same `CONNECT`/record protocol; it is
   negotiated over an established TCP session via the `PX1G/O/P/N` messages
   (§6.6), then a real QUIC/H3 connection is brought up. It carries
   single-Connect relays, mux-over-QUIC substreams, and the optional QUIC
   `plx speed` run. This is an optimization, not a separate proxy semantics.

2. **Negotiation handshake (over TCP):**

```
CLIENT                                 SERVER
  │─── PX1G UDP_REQUEST (version=1) ────►│
  │                                      │ (UDP enabled?)
  │◄── PX1O UDP_OFFER (port, cc, fec) ───│ or ◄─── PX1N UDP_DECLINE (reason)
  │─── PX1P UDP_PROBE_ACK ──────────────►│ (path probe result)
  │    ... bring up QUIC plane ...       │
```

The offer advertises a UDP `port`, a congestion-control choice (`cc`: BBR or
Brutal), and a FEC mode (`fec`: off / adaptive / Reed-Solomon). A 16-byte
`offer_id` ties the probe ack to the offer. `UDP_DECLINE` reasons: `0` disabled,
`1` unsupported.

A minimal implementation MAY skip the QUIC plane entirely and serve all supported
SOCKS CONNECT traffic over the TCP carrier.

### 14.1 QUIC-plane auth token (RFC 5705 exporter binding)

The QUIC plane uses **two distinct** authentication mechanisms — do not confuse
them:

1. **Origin-splice marker (§12.7).** Embedded in the QUIC Initial's
   `ClientHello.random`. Decided on the **first datagram**, before the TLS
   handshake completes, to choose authenticate-vs-splice. Replay window 3600 s
   (`MARKER_WINDOW_SECS`), single-use via a marker replay cache.
2. **Exporter-bound auth token (this section).** Computed **after** the QUIC TLS
   handshake completes, binding ParallaX authentication to that specific TLS
   session so a token captured on one session is useless on another.

The auth token is derived as follows. The `context` input is the **16-byte
`offer_id`** from the `UDP_OFFER` (`PX1O`, §6.6) that set up this QUIC plane —
both peers already hold it, so both derive the same token. First fold `context`
into a fixed-size exporter context, then export RFC 5705 keying material from the
live QUIC TLS connection:

```
context         = offer_id[16]                                          // from PX1O
ctx             = SHA-256( b"ParallaX v1 TUDP auth context"
                        || u64_be(len(context)) || context )           // 32 B
exporter_secret = TLS-Exporter( label  = b"ParallaX v1 TUDP auth exporter binding",
                                context = ctx,
                                length = 32 )                          // RFC 5705 / RFC 9001 §4.4
```

Then fold in the PSK (PSK as HKDF salt, exporter as IKM — the "need both"
posture):

```
auth_token = HKDF-Expand( HKDF-Extract(salt = psk, IKM = exporter_secret),
                          info = b"ParallaX v1 TUDP auth key",
                          32 )
```

Both peers compute the same 32-byte `auth_token` over the same connection, PSK,
and `context`; a mismatch fails the QUIC-plane admission (and the connection is
handled like any other unauthenticated peer — no distinguishable signal). Sizes:
`UDP_AUTH_EXPORTER_LEN = UDP_AUTH_TOKEN_LEN = 32`.

---

## 15. Address Format

ParallaX uses **textual** destination addressing in `CONNECT` (§6.1), not the
typed SOCKS5 ATYP scheme. The `host` field is a UTF-8 string that is one of:

- a domain name (e.g. `example.com`), 1–255 bytes;
- an IPv4 literal (e.g. `93.184.216.34`);
- an IPv6 literal (e.g. `2606:2800:220:1:248:1893:25c8:1946`).

The server is responsible for parsing/resolving `host`. `port` is a `u16`
big-endian, non-zero. There is no separate address-type tag on the ParallaX
wire; the textual form is self-describing.

### 15.1 SOCKS5 front-end (client-facing)

The client exposes a SOCKS5 listener (RFC 1928) to local applications:

- **Version:** `0x05`. Greeting offers/accepts only method `0x00` (no auth).
- **Command:** only `CONNECT` (`0x01`) is supported; `BIND`/`UDP ASSOCIATE` are
  not.
- **ATYP mapping → ParallaX `host`:**
  - `0x01` IPv4 (4 bytes) → dotted-quad string,
  - `0x03` domain (1-byte len + name, validated) → name string,
  - `0x04` IPv6 (16 bytes) → bracketless IPv6 string.
- **Port:** 2 bytes big-endian, must be non-zero.

The SOCKS request is translated into a `CONNECT` (`PX1C`); the client may also
capture a brief slice of the application's first bytes (a fixed **2 ms** window,
`INITIAL_PAYLOAD_CAPTURE_TIMEOUT = Duration::from_millis(2)`, no jitter) to
attach as the `initial_payload` 0-RTT data so the first request reaches the
origin without an extra round trip. If no bytes arrive within the window the
`CONNECT` is sent with an empty payload.

---

## 16. Error Codes

ParallaX has **no on-wire error codes** for peers — by invariant I2 all failures
present as ordinary connection behavior or origin-splice. The enumerations below
are the implementation's internal result types; they are specified so a
reimplementation handles the same conditions and maps them to the same
fail-closed / splice behavior. None of these names appear on the wire.

### 16.1 Inner-framing errors

`ConnectRequestError`: `Truncated`, `BadMagic`, `EmptyHost`, `HostTooLong`,
`InvalidHost` (non-UTF-8), `ZeroPort`, `InvalidPayloadLength`.

`MuxFrameError`: `Truncated`, `BadMagic`, `InvalidKind` (kind ∉ 1..=5),
`InvalidStreamId` (COVER uses a nonzero id, or another kind uses zero), `PayloadTooLong`,
`InvalidPayloadLength`.

`PqRekeyError` / `ServerKeyExchangeError`: `Truncated`, `BadMagic`,
`EmptyPublicKey` / `EmptyCiphertext`, `InvalidPublicKeyLength` /
`InvalidCiphertextLength`.

`FramedChunkError` / `ServerIdentityChunkError` (the `PX1F`/`PX1I` reassembly,
§5.8/§6.4): `Truncated`, `BadMagic`, `EmptyChunk`, `InvalidChunkLength`,
`InvalidOffset`, `TooLarge`, `InconsistentTotal` (total_len differs across
chunks), `OutOfOrder` (offset ≠ next expected). `ServerIdentityProofError`:
`Truncated`, `BadMagic`, `EmptySignature`, `InvalidSignatureLength`.

`UdpOfferError` / `UdpProbeAckError` / `UdpRequestError` / `UdpDeclineError`
(the `PX1O`/`PX1P`/`PX1G`/`PX1N` messages, §6.6): `Truncated`, `BadMagic`,
`InvalidLength`, and for the offer `ZeroPort`, for the probe ack
`InvalidStatus` (status byte ∉ 0..=2).

### 16.2 Crypto errors

`SessionError`: `Hkdf`, `Aead` (open/seal failure → fail-closed),
`NonceExhausted` (sequence would overflow `u64`), `DegenerateSharedSecret`
(all-zero X25519), `EmptyPsk`.

`AuthError`: `EmptyPsk`, `ClientHello` (parse failure), `InvalidSessionIdLen`
(≠ 32), `Hkdf`, `DegenerateSharedSecret` (all-zero auth-slot X25519, §5.2),
`Clock` (system time before epoch).

`ReplayCacheError`: `Io`, `MalformedLine`, `MalformedHex`, `MacMismatch`
(journal tamper), `Clock`.

`PqError` (ML-KEM, §5.7): `InvalidPublicKey`, `InvalidSecretKey`,
`InvalidCiphertext`, `DegenerateSharedSecret` (all-zero X25519 in the rekey).
`UdpAuthError` (QUIC auth token, §14.1): `EmptyPsk`, `Exporter` (keying-material
export failed), `Derive`.

### 16.3 Server handshake errors

`HandshakeServerError` covers: `Config`, `MissingServer`, `WrongMode`, `Io`,
`Auth`, `ServerHello`, `Timeout` (handshake), `OutboundConnectTimeout`,
`Tls13Required`, `Session`, `DataRecord`, `Traffic`, `ConnectRequest`,
`SpeedTestRequest`, `MuxFrame`, `PqRekey`, `FramedChunk`, `ServerKeyExchange`,
`Pq`, `ServerIdentityProof`, `ServerIdentityChunk`, `Identity`, `ReplayCache`,
`MissingConnectTarget`, `OutboundTargetDenied`, `BlockingTask`. Every one of
these terminates or splices indistinguishably. `OutboundTargetDenied` covers
both private/NAT64 SSRF denylist blocks and `server.allowed_targets` policy
rejections post-auth with zero external tell (I2); at startup, server
configuration fails closed with `ConfigError::EmptyForwardingPolicy` (neither
`data_target` nor non-empty `allowed_targets` set) or
`ConfigError::ConflictingForwardingPolicy` (both set).

---

## 17. ML-DSA-87 Parameters (for an independent signature implementation)

The reference implements ML-DSA-87 (FIPS 204) directly. An interoperable peer
only needs to **verify** the server's signature, but the parameters are pinned
here for completeness:

| Parameter | Value |
|-----------|-------|
| Ring degree `N` | 256 |
| Modulus `Q` | 8 380 417 (`2²³ − 2¹³ + 1`) |
| Dropped bits `D` | 13 |
| `(K, L)` (matrix dims) | (8, 7) |
| `ETA` | 2 |
| `TAU` (challenge weight) | 60 |
| `BETA` (= TAU·ETA) | 120 |
| `GAMMA1` | 2¹⁹ = 524 288 |
| `GAMMA2` | (Q−1)/32 = 261 888 |
| `OMEGA` (hint bound) | 75 |
| `CTILDEBYTES` (challenge hash) | 64 |
| Public key bytes | 2592 (= 32 + 8·320) |
| Secret key bytes | 4896 |
| Signature bytes | 4627 (= 64 + 7·640 + (75+8)) |
| Hash/XOF | SHAKE-128/256 (FIPS 202) per FIPS 204 |

Signing context for ParallaX identity: `b"ParallaX v2 ML-DSA-87 server
identity"`; the signed message is per §5.6. Verification is FIPS 204
`ML-DSA.Verify(pk, M, sig, ctx)`.

---

## 18. Security Considerations

- **Two-secret binding.** Both the carrier masks and the auth tag require *both*
  the PSK and an X25519 shared secret. A leaked server static private key alone
  does not let an attacker forge carrier auth or recover the masks, and a leaked
  PSK alone does not either. Do not swap the HKDF salt/IKM roles (PSK is always
  the salt for these derivations).
- **PSK is mandatory.** The regular PSK MUST decode to 32–4096 bytes.
  Absolute requires exactly 32 bytes for each input (§5.2.1). The reference
  also rejects obviously low-entropy PSKs by three independent structural checks,
  chosen so that CSPRNG output essentially never trips them (a false positive would
  lock an operator out of a good key; 10 000 random 32-byte keys are pinned to
  zero false positives): (1) fewer than 16 distinct byte values; (2) a repeating
  period `p ≤ len/2` (a short block tiled to length — `0123456789abcdef` twice has
  16 distinct bytes yet only 16 bytes of material); (3) a constant-stride
  arithmetic progression, wrapping (`0,1,2,…,31`, or descending). Server mode
  hard-fails (`LowEntropyPsk`). Standard and Fortress clients warn, and
  Absolute rejects a weak input on either endpoint. `plx check` reports the
  regular PSK verdict. These are structural checks. A
  dictionary passphrase with enough byte diversity and no periodic structure still
  passes — the real defense is generated material (`plx init`,
  `openssl rand -base64 32`). With a zero/all-zero HKDF salt the PSK binding
  silently vanishes.
- **Forward secrecy + PQ.** Traffic keys derive from ephemeral X25519 and
  ML-KEM-1024, plus ephemeral FrodoKEM-1344-AES in `fortress` and `absolute`.
  The additional KEM diversifies the assumptions protecting future access to
  recorded sessions (§18.1).
- **Replay.** The carrier auth carries a timestamp + nonce; the server enforces
  a freshness window (effective default ≈720 s: `fallback_idle_floor_secs`
  default 600 s plus the base 120 s replay window, with +5 s future skew) and
  single-use nonce/transcript caching. The current on-disk replay journal is
  HMAC-chained (`parallax-replay-cache-v4`; v3 is legacy read/upgrade input):
  a version header line whose MAC chains the last entry's MAC, then one
  HMAC-chained line per entry of `timestamp || nonce || transcript_fingerprint`
  so any tampering or truncation is detected
  (`MacMismatch`) and the journal rejected. **This on-disk format is
  implementation-private**: two independent ParallaX implementations interoperate
  without sharing a replay file — each maintains its own cache. A reimplementation
  only needs the *semantics* (single-use within the freshness window, tamper-evident
  persistence), not byte-compatibility with this journal layout.
- **Nonce reuse.** Per-direction sequence counters make AEAD nonces unique;
  exhaustion aborts. Substreams derive independent keys (distinct HKDF info
  containing the stream id), so two streams never share a nonce base.
- **Active probing.** Origin-splice (§13) forwards unauthenticated carriers and
  ClientHellos refused by pending admission to the fallback origin, including
  already committed replays. For an admitted session, a later persistent commit
  refusal after valid inner proof closes before rekey (§7.4). The
  unauthenticated auth-failure paths MUST converge on origin forwarding (I2).
- **Traffic analysis.** Record-size shaping (§11.2), the Safari fingerprint
  (§12), and cover frames (§9.1) defend against passive size/timing
  classification. An implementer MUST NOT introduce records, settings, or timing
  that a real Safari client would not produce.
- **Memory hygiene.** The reference zeroizes derived keys and excludes plaintext
  buffers from core dumps; a port SHOULD apply equivalent secret-handling
  discipline. On Linux the server additionally arms a seccomp **denylist** against
  same-user memory scraping (`ptrace`, `process_vm_readv`/`writev`), installed
  once the long-lived keys are loaded and **before** anything ingests untrusted
  input — in particular before the UDP carrier binds, since that immediately
  spawns a driver parsing attacker-controlled QUIC Initials. It is skipped when
  `PARALLAX_DISABLE_SECCOMP` is truthy (logged, never silent). It is a denylist, not
  an allowlist: `open`+`pread` on `/proc/<pid>/mem` is not blocked, so hosts should
  also set `kernel.yama.ptrace_scope >= 1`. ML-KEM decapsulation returns its secret
  in a self-scrubbing wrapper. ML-DSA uses branchless arithmetic for `make_hint`.
  The signer also uses rejection sampling and returns early from coefficient
  norm checks, so timing assurance for the complete signing path remains open.
  The runtime state directory
  (`/tmp/parallax-<euid>/…`) is validated component-wise: the leaf AND its parent
  must be euid-owned directories opened `O_NOFOLLOW|O_DIRECTORY`, so a co-tenant
  cannot pre-create the predictable parent.
- **Constant time.** Auth-tag and marker comparisons, and the X25519 zero-check,
  MUST be constant-time.
- **Fail-closed egress target authorization.** Because a listener shares its
  static authentication credentials across clients (§18.1), server configs fail
  closed at startup unless either fixed `data_target` or a non-empty
  `allowed_targets` policy is configured. The
  server enforces `allowed_targets` uniformly across single-stream TCP
  `CONNECT`, TCP mux `OPEN`, QUIC mux substreams, and UDP `PX1A` associations
  (§6.1, canonicalizing IPv4-mapped IPv6 so IPv6-only CIDRs never match
  `::ffff:<ipv4>`), limiting shared-PSK forward-proxy
  blast radius without weakening mandatory private/NAT64 SSRF screening (even
  when `"*:*"` is configured) and without producing external tells (I2) or target
  logs.

### 18.1 Cryptographic agility and recovery

ParallaX uses independently provisioned credentials and explicit profiles so
operators can migrate before a primitive becomes unusable. Staged deployment
supports the broader objective of preserving security and operations during
algorithm changes. [NIST CSWP 39 Update 1](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)

All current profiles retain the 256-bit generated PSK, ML-KEM-1024 and
ML-DSA-87. Absolute derives its effective PSK using an independent 32-byte
physical-source secret. The peers keep the PSK inputs and private keys secret
and authenticate the distribution of public pins.
The Phase A key schedule uses the carrier transcript defined in §5.3,
dedicated ParallaX X25519 material, and the PSK. It takes no input from the TLS
traffic keys or origin certificate keys. Phase B adds the configured KEMs and
verifies the pinned server proof, then the inner AEAD protects commands and
application data. The optional QUIC plane still depends on a working TCP
bootstrap and its own outer QUIC/TLS connection.

The table treats each named failure as practical cryptanalysis of that
primitive, assuming trusted endpoints, secure remaining primitives, a secret
high-entropy PSK, and a functioning carrier unless the row says otherwise.
Ordinary computational progress and smaller asymptotic bounds do not by
themselves establish these failures. CIRG's initial assessment places known
attacks on deployed ML-KEM and ML-DSA parameters ahead of the announced method.
[CIRG initial assessment](https://cirg.org/statements/1/)

| Failure | Effect and recovery |
|---|---|
| RSA signature forgery or RSA private-key recovery | Can undermine an RSA-authenticated origin certificate. The ParallaX key schedule and identity proof use no RSA keys. Restore the origin's certificate trust with an unaffected outer signature scheme. |
| X25519 shared-secret recovery | Removes the X25519 contribution to carrier authentication and traffic-key secrecy. The PSK still binds epoch 0 and the configured KEM secrets still contribute to epoch 1. `fortress` and `absolute` add the independent FrodoKEM contribution. |
| Outer TLS traffic-key disclosure | Exposes outer camouflage traffic. Inner tunnel keys and signatures have separate inputs and still protect inner traffic under the stated assumptions. Carrier metadata and availability are outside that protection. |
| Outer TLS unavailable | Phase A cannot complete when no usable TLS carrier remains. Switching to another usable origin can recover from an origin-specific failure. Complete loss of the TLS carrier requires a new bootstrap transport, which the current implementation does not supply. |
| ML-KEM-1024 shared-secret recovery | `standard` loses its sole post-quantum KEM contribution. `fortress` and `absolute` bind a separate unstructured-LWE KEM secret into the rekey. Migrate new sessions before decommissioning Standard listeners. |
| ML-DSA-87 signature forgery | `standard` and `fortress` lose their independent server signature assurance. `absolute` also verifies the pinned hash-based SLH-DSA-SHA2-256f signature before allowing commands. A trusted profile update supplies the additional pin. |
| AES-256 or AES-256-GCM break | Affected sessions that selected AES-256-GCM lose the guarantee of their inner record protection. `absolute` requires ChaCha20-Poly1305 for the inner TCP data, and QUIC substream inner codecs already use ChaCha20-Poly1305. If the origin cannot complete outer TLS with a viable cipher, the separate carrier failure applies. |
| RSA, X25519, outer TLS confidentiality, ML-KEM-1024, ML-DSA-87, and AES-256 all fail | For a new, usable `absolute` session, the remaining ingredients are the combined PSK, FrodoKEM-1344-AES, SLH-DSA-SHA2-256f, ChaCha20-Poly1305 and the hash/KDF assumptions. Loss of the carrier itself prevents setup. A later policy change cannot retroactively protect recorded traffic, which depends on what that session used and what failed. |
| PSK disclosure | A party holding the effective PSK can attempt new client authentication using that credential. In Absolute, exposing one independently provisioned input leaves derivation dependent on the other input under the HKDF assumption. Scope the incident by affected profiles, replace the exposed credentials through a trusted channel, and close sessions on the revoked endpoint. |
| Break in a shared hash or KDF assumption | All profiles share SHA-256 for transcript binding, HMAC, and HKDF. A break that defeats a property these uses require can cut across profiles. Recovery requires a new profile with an unaffected binding and key schedule. |

FrodoKEM-1344-AES expands a **public** matrix seed with AES-128. A break
specific to AES-256 or GCM is a different hypothesis from a break of AES as a
family that also undermines FrodoKEM's matrix generation assumptions. The
combined-failure row assumes the FrodoKEM construction still holds.
[FrodoKEM algorithm specification](https://frodokem.org/)

NIST's guidance considers known general quantum search compatible with
continued AES-256 use. [NIST PQC FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs)

**Authenticated migration.** Deploy the new policy and keys on a parallel
endpoint with its own listen address, replay journal bound to its effective PSK, and a
matching client server address. The replay journal needs a writable parent
directory. Deliver the matched profile, fresh per-pair PSK and signature pins
out of band over a trusted channel. Provision the Absolute key separately.
Changing either PSK input requires a new replay journal. Confirm a fresh
handshake at the new endpoint, then retire the previous endpoint and close its
remaining sessions.
An endpoint enforces exactly its configured profile. The encrypted `PX1Q`
offer and the signed `PX1Q`/`PX1K` binding cover the selected profile, with
no automatic profile retry. A profile change applies to new sessions. All
current modes still execute X25519, ML-KEM-1024, and ML-DSA-87. If a provider
disables one of those APIs or the implementation cannot run, handshake setup
fails in every current mode. Recovery from that operational failure requires a
new protocol profile that can omit the unavailable operation.

**Inner TCP data AEAD policy.** Set `data_aead` in `[client]` and `[server]`
to `auto` (the default), `aes-256-gcm`, or `chacha20-poly1305`. `auto` allows
the server to choose an existing suite based on its profile and CPU. A server
pin selects that suite and a client pin rejects a different suite in the
authenticated `PX1K` response before installing data keys. Absolute allows
ChaCha20-Poly1305. The policy controls the post-rekey session record cipher.
The explicit AES pin requires experimental QUIC to be disabled because native
QUIC mux substreams use ChaCha20-Poly1305. The camouflage handshake, epoch-zero
record cipher and outer QUIC packet cipher have independent policies.
AES-GCM record codecs enforce `2^23` records per key in each direction for
sending and receiving. A deployment that changes the pin should validate both
ends before retiring existing sessions.

**Credential isolation and future profiles.** One running server profile uses
one PSK. To rotate or revoke one client independently today, give it a unique
PSK and a dedicated endpoint, rotate that pair through the trusted channel,
and close the revoked endpoint's active sessions. Give each endpoint its own
replay journal. Independent credential slots
and revocation on a shared listener are future work. So are replacement policies
for the bootstrap and outer carrier, a bootstrap independent of TLS, and support for the
code-based HQC KEM following NIST standardization. The table describes the
design's intended separation of assumptions. The Standard-profile symbolic models do
not establish compositional security for the new profiles or simultaneous
cryptanalytic failures. [NIST IR 8545 on HQC](https://csrc.nist.gov/pubs/ir/8545/final)

---

## 19. Performance Considerations

- **0-RTT initial payload.** Attaching the application's first bytes to
  `CONNECT` removes one client→server→origin round trip for the first request.
- **Record packing.** In steady-state bulk transfer, fill records toward 16384
  plaintext (one app write → one record → one segment) to match Safari and
  minimize per-record overhead.
- **Parallel/batch AEAD.** Sealing/opening consecutive records as a batch
  (mapping to consecutive sequence numbers) amortizes setup; the reference
  fans out only above thresholds (≈3 records / ≈48 KiB) — below that, inline
  sealing is faster.
- **Transport racing.** A client MAY race TCP and QUIC and use the faster plane;
  both share the same identities and secrets.
- **Socket tuning.** Send/receive buffer sizes are tunable (`[transport]`
  `SO_SNDBUF`/`SO_RCVBUF`); on constrained uplinks the dominant limiter is
  usually the operator path, not the proxy.
- **Warm tunnel.** During active-use windows the client keeps a warm muxed
  tunnel alive (cover frames) so a new SOCKS connection reuses an established
  carrier instead of paying a fresh handshake.
- **Profile handshake cost.** `fortress` adds 43217 bytes of unframed handshake
  data across both directions. `absolute` adds a further 49856-byte signature.
  Both use the same application-level handshake flights. TCP flow control,
  congestion windows, bandwidth, and additional cryptography can still
  increase time to the first application byte.
- **Concurrent session growth and bidirectional fair scheduling.** A browser
  opens dozens of connections at once; with a default `max_concurrent_streams`
  of 16 (cutting cold-start handshake waves and per-session overhead), the
  client grows its mux-session pool by building several sessions in parallel,
  and both client uploads (`ClientMuxUplink`/`ClientMuxScheduler`) and server
  downloads drain substreams round-robin with immediate cancel purge and
  link-bound 64 KiB fair batching so bulk transfers in either direction cannot
  starve small interactive requests (§9.3).

---

## 20. Test Vectors

The reference ships executable conformance tests rather than static vectors in
this document; an implementer should reproduce these checks:

- **AEAD KAT (cross-library).** For a fixed `(key, nonce, plaintext, aad)`,
  AES-256-GCM and ChaCha20-Poly1305 outputs MUST match an independent
  implementation byte-for-byte. (`crypto-self-test` CLI performs a round-trip
  seal/open with AAD `b"self-test"` on plaintext `b"parallax"`.)
- **ML-DSA-87 ACVP.** The signing/verification path is validated against NIST
  ACVP vectors (`tests/mldsa_acvp.rs`) and differential-tested against a
  reference ML-DSA implementation (`tests/mldsa_differential.rs`). A port's
  verifier MUST accept all ACVP `VALID` signatures and reject `INVALID` ones.
- **Nonce injectivity.** For all `seq₁ ≠ seq₂`, `nonce(base, seq₁) ≠
  nonce(base, seq₂)` (formally verified in the reference; reproduce as a
  property test).
- **Auth round-trip.** `build_masked_stateful_*` then
  `recover_stateful_auth_material` + `verify_*` MUST recover the exact
  `parallax_x25519_public`, `timestamp`, `nonce`, and validate the tag; with any
  wrong `mask_ecdh` the recovered timestamp MUST NOT equal the real one (no
  offline PSK-guessing oracle).
- **Frame round-trip.** Every `CONNECT`, `MuxFrame` (all 5 kinds), `PqRekey`,
  `ServerKeyExchange` encode/decode MUST be a perfect round-trip; the `kind`
  byte 0 and 6 MUST be rejected (`InvalidKind`).
- **Safari fingerprint baselines.** The TCP ClientHello, H2 settings, and the H3
  ClientHello/SETTINGS are pinned against captured Safari 27 wire bytes
  (`tests/safari_*_baseline.rs`); the QUIC transport-parameter set, Initial CRYPTO
  split, first-Initial DCID length and cancelled H3 request stream follow the
  26.3/27.2 recapture (§12) and are guarded by `tests/gfw_simulator.rs`. A port
  SHOULD diff its emitted bytes against the same captures.

### 20.1 Worked size constants (sanity checks)

- `OUTER_TLS_RECORD_LIMIT = 16384 + 17 = 16401`.
- One CONNECT for `host="example.com"` (11 bytes), no 0-RTT:
  `encoded_len = 12 + 11 + 0 = 23`, so `raw_wire = 23 + 18 = 41`; every band
  ≥ 41 fits (all of them here), and the sender uses the weighted center plus
  upward jitter (e.g. a length within 286–382 or 1353–1449) (§11.2).
- `PqRekeyRequest` with ML-KEM-1024 public key: `40 + 1568 = 1608` bytes
  (then chunked/shaped across `PQ_FLIGHT_RECORD_TARGETS`).
- `ServerKeyExchange` (with suite): `40 + 1568 + 1 = 1609` bytes.
- In `fortress` and `absolute`, the `PX1Q` message is `40 + 1568 + 21520 + 1 = 23129` bytes.
- In `fortress` and `absolute`, the `PX1K` message is `40 + 1568 + 21696 + 1 = 23305` bytes.
- In `absolute`, the `PX1S` message is `8 + 4627 + 49856 = 54491` bytes.

---

## 21. Interoperability Tests

A second implementation claiming interoperability with the reference SHOULD pass:

1. **Carrier auth interop.** Reference server accepts the new client's
   ClientHello (auth tag verifies, freshness passes) and vice-versa.
2. **Fingerprint parity.** The new client's TLS ClientHello, H2 SETTINGS +
   WINDOW_UPDATE, and (if QUIC) the QUIC ClientHello + transport parameters are
   byte-identical to the reference's for the same SNI/seed inputs (modulo the
   randomized GREASE/key-share/random fields and, on QUIC, the per-connection
   rotation start of the transport-parameter list, §12.5).
3. **Full tunnel.** New client ↔ reference server: complete Phase A–D, fetch a
   known resource through the tunnel, compare bytes.
4. **PQ rekey.** Epoch advances to 1 and both sides derive identical traffic
   keys. For each implemented profile, a mismatch or tampering with any
   required signature is rejected before application commands. In `absolute`,
   an AES-256-GCM selection also aborts the exchange.
5. **MUX.** Open ≥2 concurrent streams over one carrier; interleaved DATA/FIN
   reassembles correctly; a COVER frame on a non-zero stream id is rejected.
6. **Origin-splice.** A connection with a wrong PSK is transparently relayed to
   the fallback origin and completes a valid TLS session to it; the prober
   observes nothing ParallaX-specific.
7. **Replay rejection.** Re-sending a previously committed ClientHello is
   refused by pending admission and its complete response is the real origin's.
   Separately, an admitted session whose persistent commit is refused after a
   valid `PX1Q` closes before rekey and creates no target connection (§7.4).
8. **Post-handshake drain.** Against a fallback origin that emits a
   `NewSessionTicket` after the TLS handshake, the new client drains it to a
   record boundary and still sends a well-formed first `PX1Q` (§7.3) — it does
   not mistake the ticket for a ParallaX record.
9. **Origin-bridged handshake.** The new client completes Phase A against the
   real origin's certificate (verifying it for `sni`) before any `PX1Q`, and the
   reference server holds no TLS cert of its own (§7.1).

---

## 22. Reference Implementation Notes

- **Language/architecture.** The reference is a single Rust binary (`parallax`,
  alias `plx`) with no external services. The live visible TLS/QUIC state
  machines are hand-written and quinn-free so every carrier byte is controlled;
  rustls/webpki/pki helper crates may still appear for certificate
  parsing/verification support and tests.
- **AEAD/KEM backends.** AES-GCM/ChaCha and ML-KEM use vetted libraries
  (`aws-lc-rs`, RustCrypto); ML-DSA-87 is implemented in-tree and validated
  against ACVP + a reference oracle.
- **Endianness.** Every ParallaX integer on the wire is big-endian (the AEAD
  nonce XOR uses big-endian sequence bytes in the low 8 bytes). The sole
  exception is X25519 key/scalar material, which is the little-endian encoding of
  RFC 7748 (§5.1); ML-KEM/ML-DSA byte strings are FIPS-defined and used verbatim.
- **Determinism caveats.** The GREASE/key-share/`random`/`nonce`/`timestamp`
  fields are randomized per connection; everything else in the fingerprint is
  fixed. A port MUST randomize exactly those fields and fix the rest.
- **Config secrets.** Keys are base64 (STANDARD alphabet). Config files MUST be
  mode `0600` (enforced by `plx check`). Regular secrets may be supplied inline,
  via file, via env, or sealed. On disk, `crypto.absolute_key` requires a
  reference to a separate mode `0600` TOML package. An embedder supplies the
  same package as in-memory TOML through the
  [embedding API](./EMBEDDING.md).
- **Failure discipline.** Treat every parse/crypto error as fatal to the session
  and route to the same teardown/splice path; never emit a distinguishing
  response.

### 22.1 Config schema (essentials)

```toml
mode = "client" | "server"

[crypto]
psk = "<base64>"              # mandatory. Exactly 32 decoded bytes in absolute, at least 32 otherwise.
# For absolute only, reference a physical-TRNG key package.
# absolute_key = { file = "parallax.absolute.secrets.toml#absolute_key" }

# Client:
[client]
listen = "127.0.0.1:1080"            # local SOCKS5 listener
server_addr = "host:443"             # ParallaX server public address
sni = "cloudflare.com"               # camouflage SNI (must match fallback origin)
pq_mode = "standard"                 # standard (default), fortress, or absolute. Must match server
server_public_key = "<base64>"        # server static X25519 public
server_identity_public_key = "<base64>"  # ML-DSA-87 public, followed by SLH-DSA public in absolute
accept_language = "en-US,en;q=0.9"   # optional; overrides the H2/H3 camouflage request header

# Server:
[server]
listen = "0.0.0.0:443"
fallback_addr = "cloudflare.com:443"  # origin-splice target; MUST be reachable & serve a cert valid for `sni`
pq_mode = "standard"                 # standard (default), fortress, or absolute. Must match client
data_target = "host:port"             # OPTIONAL (mutually exclusive with `allowed_targets`). If set, every
                                      #   authenticated TCP tunnel is relayed to THIS fixed target and client
                                      #   CONNECT targets are ignored (reverse-proxy mode; UDP PX1A is refused).
allowed_targets = ["*:80", "*:443"]   # REQUIRED (non-empty) when `data_target` is unset (fail-closed). Rules
                                      #   use `<host-pattern>:<port-spec>` (`example.com:443`, `*.example.com:8000-8443`,
                                      #   `203.0.113.0/24:443`, `[2001:db8::/32]:*`, `*:443`, `*:*`). Enforced on
                                      #   TCP CONNECT, TCP/QUIC mux, and UDP PX1A; never weakens the SSRF denylist.
private_key = "<base64>"              # ParallaX server static X25519 secret — used for auth unmask + ParallaX KEX,
                                      #   NOT a TLS key (pairs with client.server_public_key)
identity_secret_key = "<base64>"      # ML-DSA-87 secret, followed by SLH-DSA secret in absolute
replay_cache_path = "/var/lib/parallax/parallax-replay.cache"   # default
replay_cache_capacity = 49152         # default
authorized_sni = ["..."]              # REQUIRED, non-empty allowlist of SNIs that may authenticate; an empty array fails config validation at startup
strict_tls13 = true                   # default; require TLS 1.3 on the carrier
first_record_wait_floor_ms = 8000     # default (see §13.1)
first_record_wait_jitter_ms = 7000    # default
fallback_idle_floor_ms = 600000       # default 10 min, resets per byte (see §13.1)
fallback_idle_jitter_ms = 60000       # default 60 s
max_concurrent_per_source_v4 = 256    # default; per-source concurrency cap, IPv4 /32 (§13.2)
max_concurrent_per_source_v6 = 256    # default; per-source concurrency cap, IPv6 masked to source_ipv6_prefix_len (§13.2)
source_ipv6_prefix_len = 64           # default IPv6 source aggregation prefix
tcp_congestion = "bbr"                # optional

[traffic]   # all default toward speed (0 / off)
min_padding / max_padding / min_delay_ms / max_delay_ms / cover_min_interval_ms / cover_max_interval_ms
max_concurrent_streams = 16           # default; mux streams per session

[transport]
tcp_send_buffer_bytes = <bytes>       # OPTIONAL. SO_SNDBUF for relay sockets; unset = kernel autotuning. Wire-invisible.
tcp_recv_buffer_bytes = <bytes>       # OPTIONAL. SO_RCVBUF for relay sockets; unset = kernel autotuning. Affects advertised TCP window (server data-sink side only).

[udp]       # optional QUIC plane; LIVE: enabled, probe_timeout_ms, max_udp_payload_bytes,
            # send_buffer_bytes, recv_buffer_bytes. RESERVED (parsed, not honored):
            # cc, brutal_up_mbps, brutal_down_mbps, ignore_client_bandwidth, fec_profile,
            # port_hop, masque_front, ech.
enabled = false                      # default; generated configs omit the table entirely
probe_timeout_ms = 1000              # default; clamp 6x observed control RTT to [this, 1.75x this]
max_udp_payload_bytes = 2048         # optional; unset uses this conservative effective default
send_buffer_bytes = <bytes>           # OPTIONAL. SO_SNDBUF for the UDP carrier socket; unset = autotuning. Wire-invisible.
recv_buffer_bytes = <bytes>           # OPTIONAL. SO_RCVBUF for the UDP carrier socket; unset = autotuning. Wire-invisible.
```

### 22.2 CLI (reference)

`plx init <domain>` generates a paired client+server config with matching keys
(0600) and defaults `server.allowed_targets` to `["*:80", "*:443"]` unless
customized via mutually exclusive `--data-target <HOST:PORT>` or repeatable
`--allow-target <RULE>` flags. `--pq-mode fortress` or `--pq-mode absolute` selects the same upgraded
profile on both sides. The `absolute` public and secret identity fields
respectively encode 2592 + 64 and 4896 + 128 concatenated raw key bytes in base64.
The reference CLI and TOML parser accept `legacy`, `frodo`, and `high` as
aliases for `standard`, `fortress`, and `absolute`, respectively. The generated
configs use the canonical lowercase values when they write `pq_mode`.
`plx init` writes the Absolute file reference. On a trusted offline machine,
`plx import-absolute-key --entropy-file RAW --output PATH` imports exactly
32 binary bytes captured from a trusted external physical TRNG. `RAW` must
be an owner-only regular file containing the bytes themselves. The command
writes a separate TOML package with
`entropy_source = "physical-trng"` and the standard-base64 `absolute_key`
entry. The `keygen-absolute` command is an alias for the importer and also
requires `--entropy-file`. Deploy the same package separately to both peers.
`plx seal` keeps that package and its reference outside the regular credential
bundle. Packages without the declaration are rejected. Replace an earlier
unmarked key with a fresh physical capture on both peers, and use a new server
replay journal. The `high` alias uses the same provisioning and combiner as
`absolute`.
`plx check -c <config>` validates a config (default `parallax.toml`) and
enforces 0600. A referenced secret sidecar (file/env/sealed) that exists but has
insecure permissions or a foreign owner makes `plx check` **fail** (it is never
downgraded to "secret unavailable on this host", which would print `ok` while
saying nothing about the exposed file), and the check prints the low-entropy-PSK
verdict (§18), validates the server forwarding policy (`data_target` vs
non-empty `allowed_targets`), reports the active policy, and warns when an
unrestricted wildcard rule (`"*:*"` or an equivalent all-hosts/all-ports CIDR
rule) is configured. Other subcommands: `serve`, `client`, `keygen`, `crypto-self-test`, `speed`,
`netmatrix`, `bench`, `config-template`, `probe`, `seal`.

---

## 23. Examples

### 23.1 End-to-end (TCP plane), `curl` through the client

```
# server                         # client
plx init example.com \           # generates paired configs (0600), matching keys
  --server-addr 1.2.3.4:8443
plx serve -c parallax.server.toml  plx client -c parallax.client.toml   # SOCKS5 at 127.0.0.1:1080

curl --socks5-hostname 127.0.0.1:1080 https://example.org/
```

On the wire, the client→server connection is a Safari-27 TLS 1.3 + HTTP/2
session to `example.com` (the SNI). Inside it: ClientHello carrier auth →
ServerHello → `PX1Q`/`PX1K`/`PX1S` PQ handshake → `PX1C` CONNECT(`example.org`,
443) → relayed HTTPS bytes.

### 23.2 CONNECT message bytes (illustrative)

`CONNECT host="ab", port=443, no payload`:

```
50 58 31 43   "PX1C"
00 02         host_len = 2
61 62         "ab"
01 BB         port = 443
00 00 00 00   payload_len = 0
```

(12 + 2 = 14 bytes pre-shaping; `raw_wire = 14 + 18 = 32`, so inside the sealed
record it is padded up to one randomly chosen `CONNECT_RECORD_SIZE_BANDS` value
≥ 32 — e.g. 286 — per §11.2, not deterministically the smallest.)

### 23.3 MUX OPEN frame (illustrative)

`MUX OPEN stream_id=1, payload = the CONNECT above (14 bytes)`:

```
50 58 31 4D   "PX1M"
00 00 00 01   stream_id = 1
01            kind = OPEN
00 00 00 0E   payload_len = 14
50 58 31 43 00 02 61 62 01 BB 00 00 00 00   <CONNECT "ab":443>
```

### 23.4 Negotiating the QUIC plane (illustrative)

```
client → server :  50 58 31 47 01                 "PX1G" version=1
server → client :  50 58 31 4F <id[16]> <port> .. "PX1O" offer (cc, fec)
client → server :  50 58 31 50 <id[16]> <st> ..   "PX1P" probe ack
   ... client brings up Safari QUIC v1 / H3 with the marker in the Initial,
       first-Initial DCID = offer_id[0..8] (8 B), ClientHello cut 999 + rest ...
```

---

## 24. Conformance Summary

A minimal interoperable implementation MUST implement: §4 (carrier records), §5
(crypto schedule, AEAD, server identity verify, PQ rekey), §6.1–6.5 (CONNECT,
PQ_REKEY, SERVER_KEY_EXCHANGE, SERVER_IDENTITY, MUX), §7 (handshake, including the
origin-bridged Phase A model of §7.1), §11 (record framing + shaping), §12.1–12.4
(TLS/H2 fingerprint), §15 (addressing + SOCKS5). It MAY additionally implement
§9.2/§12.5–12.7/§14 (QUIC plane), §6.6 (UDP negotiation), and the `fortress` and
`absolute` additions to the Phase B handshake (§5.6–§5.8 and §6.2–§6.4). It MUST
preserve invariants I1–I4 throughout.

Role-specific obligations:
- A conforming **client** MUST be a real TLS 1.3 client that verifies the
  origin's certificate against `sni` (§7.1), embeds the carrier auth (§7.2), and
  sends `PX1Q` promptly after the handshake to claim the session.
- A conforming **server** MUST implement origin-splice (§13): connect to
  `fallback_addr`, relay the origin's real TLS handshake to the client, and take
  the connection over only on a valid `PX1Q`, and MUST enforce fail-closed
  outbound target authorization (a fixed `data_target`, which the operator may
  point at a private address, or else `allowed_targets` plus mandatory
  private/NAT64 SSRF screening of the client's target, §6.1/§6.7/§22.1) with no
  external rejection tell (I2). It needs **no** TLS certificate of
  its own, but DOES hold the ParallaX X25519 static key and ML-DSA-87 identity
  key (§22.1). `fallback_addr` MUST be reachable and serve a valid cert for `sni`.
