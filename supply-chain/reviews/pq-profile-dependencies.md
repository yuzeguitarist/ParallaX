# Fortress and Absolute dependency review

The change under review is `c8d5f3acd6e713e1b78c65944aa13c2ccf53b1f2`. The
incremental baseline is `49d5da9fa53ead39fd154e6b0bb4ce427962fb1b` on
`origin/main`. This is an AI-assisted review of locked source, reachable
code, and test evidence. Cargo-vet credit comes from the attributed external
statements listed below. The remaining review scope includes independent
source approval, native execution across targets, and compiled-code leakage.

## Provenance and audit coverage

All 19 newly introduced registry archives matched their SHA-256 values in both
lockfiles. The 359 regular files in the archives were compared against the
unpacked sources used for inspection. For both crypto providers, the archived
Rust source and original manifests also matched the Git tree identified in
the package metadata. Resolved features and target-dependent dependencies
were checked in the root and fuzz graphs.

| Exact release | Enabled features or target limit | Evidence in the two audit stores |
| --- | --- | --- |
| `aes 0.9.4` | None | Required criteria open |
| `block-buffer 0.12.1` | `zeroize` in Cargo metadata, absent from the queried all-features and all-targets dependency trees | Public review excludes `zeroize` |
| `cipher 0.5.2` | None | Required criteria open |
| `cmov 0.5.4` | None | Public review exists. Its reasoning about restricted-value types still needs confirmation |
| `cpubits 0.1.1` | None | Inherited exact ACDP statement |
| `cpufeatures 0.3.1` | No Cargo features. Architecture-specific backends | Inherited exact Mozilla statement, with an ACDP source worksheet |
| `crypto-common 0.2.2` | `rand_core` | Inherited exact ACDP statement covers the enabled feature |
| `ctutils 0.4.8` | None | Reviewed ACDP series ends at 0.4.5 |
| `digest 0.11.3` | `alloc`, `zeroize` | Public exact-version review excludes `zeroize` |
| `fips205 0.5.0` | `slh-dsa-sha2-256f` | Required criteria open |
| `frodo-kem-rs 0.10.0` | `frodo1344aes` | Required criteria open |
| `hybrid-array 0.4.15` | `extra-sizes` | Public 0.4.14 review excludes `extra-sizes`. The 0.4.15 source adds `U513` |
| `inout 0.2.6` | None | Required criteria open |
| `keccak 0.2.2` | None | Required criteria open |
| `kem 0.3.0` | None | Required criteria open |
| `rand_core 0.10.1` | None | Inherited exact ACDP statement |
| `sha2-asm 0.6.4` | Apple ARM64, through `sha2/asm` | Required criteria open |
| `shake 0.1.0` | `alloc`, `default`, `zeroize` | Required criteria open |
| `sponge-cursor 0.1.0` | `zeroize` | Required criteria open |

The four inherited decisions keep their original reviewers and the built-in
`safe-to-deploy` criterion, which implies `safe-to-run`. The local entries
pin the reviewed archives and source statements. The ACDP worksheets describe
Claude assistance and their scope. The Mozilla record concerns the exact
`cpufeatures` release, and the separate ACDP worksheet records the matching
archive checksum and the architecture-specific code reviewed.
[ACDP's pinned audit store](https://github.com/agentcontextdistributionprotocol/acdp-rs/blob/3bd347870362dd40fb94871ff4458ca42cae1477/supply-chain/audits.toml),
[Mozilla's pinned audit store](https://github.com/mozilla/supply-chain/blob/0b0f88f7f35f158a650c0d8f1891a75e8c4f26eb/audits.toml),
[cargo-vet criteria](https://mozilla.github.io/cargo-vet/built-in-criteria.html).

## Provider source and reference vectors

- **FrodoKEM.** The active implementation is the salted, standard
  FrodoKEM-1344-AES parameter set with SHAKE256 and a 64-byte salt. The
  inspection followed length-checked key and ciphertext conversion, public
  matrix expansion, key generation, encapsulation, and full re-encryption
  during implicit rejection. It covered the four compiled unsafe casts,
  which operate on initialized storage of the corresponding size and
  alignment. Owned secret buffers have explicit clearing paths. Unwind,
  stack and register copies, and constant-time machine code remain outside
  this evidence. The locked release build passed Microsoft case 0 for
  key generation, encapsulation, and the shared secret. The ParallaX
  implicit-rejection test also passed.
  [Provider source](https://github.com/mikelodder7/frodoKem/tree/7030b48468cca90854078fc3c3f6710eabec82f0),
  [Microsoft reference vectors](https://github.com/microsoft/PQCrypto-LWEKE/blob/e1edeb3af1fae0d5727683bd2f5465280ec2437a/FrodoKEM/KAT/PQCkemKAT_43088.rsp).
- **SLH-DSA.** The active crate enables only SHA2-256f and forbids unsafe code
  in its own Rust source. Its 64-byte public key, 128-byte private key,
  49,856-byte signature, and SHA-2 parameter choices agree with FIPS 205.
  The inspection covered fixed-width parsing, private-key root recomputation,
  context binding, and the FORS and XMSS/WOTS+ verification path. The
  ParallaX ACVP key-generation test passed for group 11, case 101, as did
  context and tamper tests and Absolute's dual-signature test. The exact
  upstream archive also passed the 10-record SLotH sign/verify test under
  the packaged developer lock. The by-value private-key import buffer and
  several WOTS buffers have no explicit wipe. The FORS stack overlay is
  best-effort. The destruction of all sensitive intermediate copies under
  FIPS 205 section 3.1 remains unverified.
  [Provider source](https://github.com/integritychain/fips205/tree/9199add82e2b647c908e416c4c7ece2c92112ae2),
  [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final),
  [NIST ACVP vector](https://github.com/usnistgov/ACVP-Server/blob/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json),
  [SLotH vector manifest](https://github.com/slh-dsa/sloth/blob/c41de2ae113cd90790b0004c58f813c898b62f7a/kat/kat10-sha256.txt).

## Remaining source and platform questions

- The `cmov` review assumes that the remainder code can temporarily write
  a restricted-value representation through an integer view. ParallaX's
  reached path uses fixed-size byte slices. The complete release decision
  needs independent review of the unsafe invariant for the generic types.
  [Pinned source](https://github.com/RustCrypto/utils/tree/5c7e4f9bb31af81bf766360e836b6d633b84dbff/cmov).
- The x86 AES dispatcher checks VAES before its AES-NI fallback check.
  Initialization of its union uses the AES-NI result. A virtual CPU with
  inconsistent feature masking would violate the assumed relationship.
  This source check established the assumption. Execution on such a host
  remains unverified. Frodo's AES key in this path is the public matrix seed.
  [AES dispatcher](https://docs.rs/crate/aes/0.9.4/source/src/lib.rs#254).
- Apple ARM64 feature detection asserts that both queried SHA capability
  sysctls return a 4-byte value. Both queries succeeded on the test Mac.
  Availability on real iOS devices and under their sandbox remains
  unverified. The `sha2/asm` feature builds the `sha2-asm` archive for each
  Apple ARM64 target and changes the shared SHA-2 dispatch. The test Mac
  binary contained the Rust ARM64 SHA-2 backend and lacked the standalone
  assembly compression symbol. The repository HKDF/HMAC known-answer tests
  passed on that binary's build configuration.
  [Feature detection](https://docs.rs/crate/cpufeatures/0.3.1/source/src/aarch64.rs#123),
  [Assembly build entry](https://docs.rs/crate/sha2-asm/0.6.4/source/build.rs).
- The SHAKE and cursor implementation wipes owned sponge state and cursor
  storage. Keccak permutation copies and inactive big-endian cursor scratch
  remain outside the observed wipe coverage. The KEM trait crate supplies
  generic types and interfaces. Frodo's ParallaX adapter draws seeds from
  the existing operating-system RNG and calls the provider's seeded API.
  The Absolute offline factor is separately imported from physical entropy.
  The package review and vector runs provide no device measurements for it.

## Reproduce the repository checks

```sh
cargo test --locked --release --lib crypto::frodo::tests
cargo test --locked --lib crypto::slh::tests
cargo test --locked --lib crypto::identity::tests
python3 scripts/security/dependencies.py policy --base 49d5da9fa53ead39fd154e6b0bb4ce427962fb1b
python3 .github/scripts/test_dependency_policy.py
python3 scripts/security/dependencies.py check-delta --base 49d5da9fa53ead39fd154e6b0bb4ce427962fb1b
```

With the four inherited records, the original profile change accounts for
15 newly missing package versions. The separate advisory remediation adds
three versions to the comparison with the same base: `x25519-dalek 3.0.0`,
`curve25519-dalek 5.1.0`, and `fiat-crypto 0.3.0`. The current delta is
18 unique versions in each of the root and fuzz graphs. The X25519 public
key and shared secret still match the RFC 7748 vectors. Both updated
lockfiles pass the independent `cargo-deny` check without an advisory
exception. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620).

The strict command above exits nonzero on this comparison. The delivery
workflow uses `--allow-missing-audits` to report the gaps while allowing
delivery to continue. The full frozen checker reports both existing and
new missing criteria. See the [dependency assurance policy](../README.md)
for the delivery and strict audit modes.
