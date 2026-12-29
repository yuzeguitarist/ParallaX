# Protocol state machines

Exhaustive check of the control-state machines that are easy to get wrong:
the TCP session (handshake, PQ rekey, replay, identity, reconnect), the
replay-insert decision, and the inbound auth gates.
The record-batch and framed-command models add bounded checks of nonce
reservation/failure and repeated PX1F reassembly.
The TCP MUX model checks admission and independent substream lifetimes; a
separate PX1I caller model checks bounded metadata through identity verification
and the CONNECT barrier, including establishment failures. One operational
admission model extends the same method outside the handshake core: per-source
IPv4/IPv6 concurrency accounting.

This is a model of control state, not a byte-level proof of X25519, ML-KEM, or
AEAD. A step such as `AuthOk` stands in for a check the Rust code already
performs. The correspondence check below fails CI if that Rust control flow
moves. [`COVERAGE.md`](COVERAGE.md) lists every `src/**/*.rs` file and says
which slice is exhaustive and which is not. A new Rust file fails `check`
until it is classified there. Whole-program proof of every character is not
what this directory does.

## Run

From the repository root:

```bash
python3 formal/plx_formal.py check        # exhaust the model; prove the never-events
python3 formal/plx_formal.py correspond   # Rust call order still matches the model
python3 formal/plx_formal.py emit         # regenerate formal/*.tla and *.cfg
python3 formal/plx_formal.py tlc --jar /path/to/tla2tools.jar
```

`check` explores every reachable state of the tables in `formal/plx_formal.py`
and fails if a safety formula is false, if a required outcome never happens, or
if a dead end is not an intentional terminal. It also fails when the committed
TLA+ files drift from those tables. Edit the tables, run `emit`, and commit
both.

TLC (TLA+ tools 1.7.4) checks the same formulas with a separate engine. The
`formal` GitHub Actions workflow runs `check`, `correspond`, and TLC. Pull
requests also run the Python tests from the main CI lint job, without Java.

## Lean 4 proofs and Rust correspondence

From the repository root with Elan and stable Rust installed:

```bash
python3 -B formal/lean/check_correspondence.py
python3 -B -m unittest discover -s formal -p 'test_lean_correspondence.py' -v
python3 -B formal/lean/check_witnesses.py --mutations
```

[Records](lean/Records.lean) proves fixed-base nonce injectivity over 64-bit
sequences, nonreuse over arbitrary-length reservation traces, overflow and
sticky poisoning properties, and AES-GCM record bounds. [Policy](lean/Policy.lean)
proves that selected ciphers satisfy the configured profile and pin, that opposed
pins and unknown suite tags cannot authorize a session, and that Absolute's
common-message dual-signature check implies authorization under either explicit
verifier-soundness assumption.

The [source map](lean/source_contracts.json) identifies the Rust regions that
implement each proved rule. A changed region fails CI and names the obligation
that needs review. The verified Lean models also emit test vectors. The Rust
tests run those inputs through production functions and compare the results
against the Lean outputs. They exercise the installed send and receive codecs
against references initialized with the expected cipher. Mutations check that
the source and behavioral gates report deliberately introduced divergences.
Kani and other existing checks
cover additional Rust implementation details and interleavings. Changing a
source digest after review still requires the behavioral tests to pass.

## What must never happen

Each name is an invariant. Both the Python checker and TLC prove it over every
reachable state.

### TCP session (`ParallaXSession`)

Auth failure, a missing SNI, and an unauthorized SNI splice to the camouflage
origin and install no keys. After auth/SNI pass, replay handling has two gates:

1. **Early pending admission:** `handle_connection_inner` calls
   `reserve_pending` before `accept_authenticated_with_origin`. The cache first
   prunes expired entries and checks pending capacity, then checks timestamp
   freshness and committed nonce/transcript. A copy of a hello in flight also
   needs a free slot, or it is refused (`duplicate_pending` in the model).
   Refusal, including a busy cache lock, returns `relay_admitted_fallback` and
   installs no epoch-0 keys. Success reserves an in-flight nonce only; it
   does not commit a durable journal entry. An absent optional cache skips this
   reservation and proceeds to the later fail-closed gate.
2. **Late data-proof commit:** only a valid PX1Q reaches
   `commit_pending_replay_entry`. A previously admitted hello can lose a race,
   become stale, hit committed-journal capacity/source quota, or have no cache.
   That refusal takes the jittered close path before `apply_server_pq_rekey`:
   epoch-0 keys already exist, but epoch 1 and the identity binding do not.

Between the gates, `derive_keys_from_shared` rejects a degenerate all-zero
X25519 secret without splicing or installing keys. The same reject in
`hybrid_sandwich_rekey` fails after the late commit without advancing the
epoch. `FallbackReason::Replay` is not constructed; early replay refusal uses
the direct admitted-fallback branch, while late commit refusal closes.

| Invariant | Unreachable situation |
| --- | --- |
| `AppOnlyAfterIdentity` | Application data before identity, or at any epoch other than 1, or with dead keys |
| `VerifiedImpliesBinding` | `verified` / `app` without a PQ identity binding and live epoch-1 keys |
| `RekeyedImpliesFreshCommit` | A rekeyed session whose replay cache insert was not fresh |
| `ReplayClosesBeforeRekey` | A late replay/stale/full/source-quota/missing-cache refusal splices or promotes the session past epoch 0 |
| `PendingRefusalSplicesWithoutKeys` | An early pending refusal installs epoch-0 keys or takes the later close branch |
| `EpochZeroRequiresAdmission` | Session keys exist without passing the early pending gate or its optional-cache-missing branch |
| `AdmittedStillHasNoKeys` | Pending admission itself installs keys before the shared-secret check |
| `IdleAndReconnectAreFresh` | A reconnect that keeps the previous epoch, binding, keys, or failure class |
| `AuthedHasNoKeys` | Authentication that has already installed epoch-0 keys |
| `PostAuthDegenerateDoesNotSplice` | An all-zero shared secret after auth that splices or installs keys |
| `RekeyDegenerateStaysAtEpochZero` | An all-zero rekey ephemeral that advances the epoch or splices |
| `SpliceIsTheInboundReject` | An auth/SNI or early pending fallback splice after keys exist |
| `TerminalDropsUsableKeys` | Sealing or sending application data after reject, close, or failure |
| `UsableKeysImplyAuth` | Usable keys with no successful auth, including back in `idle` |
| `EpochIsZeroOrOne` | An epoch outside `{0, 1}` (rekey steps by exactly one) |
| `RejectedOnlyAfterReplay` | The rejected phase from anything other than a replay-cache refusal |
| `BindingMeansRekeyedEpoch` | An identity binding at epoch 0, or without a fresh replay insert |
| `AttemptInBounds` | A reconnect past the bounded third attempt |

Both cipher directions rekey in one action. The Rust side of that assumption
is the pair of `rekey_with_suite` calls inside `apply_pq_rekey_shared` and
`apply_server_pq_rekey`, which the correspondence check requires to stay
together and ahead of the identity binding.

### Replay insert (`ParallaXReplay`)

One slot, or protection off (capacity 0). Two abstract handshakes. The model
stops after two decisions. It is the order in `stage_insert` after prune:
stale, then nonce, then transcript rollback, then capacity rollback. Expiry
deletes the slot. A past-window timestamp and a timestamp more than 5 seconds
in the future are Stale, not Replayed. The window edge and a +5 second skew
are fresh. A transcript clash is Replayed, not CacheFull. It is not the
journal MAC and not every nonce.

| Invariant | Unreachable situation |
| --- | --- |
| `OffStoresNothing` | Protection off occupying the slot |
| `SlotIsPaired` | A slot that is not empty, `a/ta`, or `b/tb` |
| `InsertRecordsTheCandidate` | An insert that does not write the candidate |
| `StaleIsNotAReplay` | A stale candidate reported as a replay, including when its nonce is already stored |
| `StaleCannotTakeReplay` | A past-window or future-skewed timestamp classified as Replayed |
| `PastAndFutureAreStale` | A decided past-window or +6s timestamp that is not Stale |
| `EdgeAndSkewAreFresh` | A window-edge or +5s timestamp classified as anything but Replayed when the nonce is stored |
| `ReplayDoesNotRecord` | A replay that writes the slot |
| `ClashIsNotFull` | A transcript clash labeled CacheFull |
| `FullDoesNotEvict` | CacheFull replacing the fresh occupant or storing the candidate |
| `ProtectionOffIsInsert` | Protection off returning stale, replay, or full |
| `ExpireClearsTheSlot` | Time passing that keeps an expired entry in the slot |

### Inbound gates (`ParallaXInbound`)

Auth, then SNI presence, then authorization. Replay is not a result of this
decision function; its surrounding early pending-admission gate is part of
`ParallaXSession`. The constant-time DH ballast is not a state.

| Invariant | Unreachable situation |
| --- | --- |
| `MissingSniOnlyAfterAuth` | Missing SNI reported for a record that did not authenticate |
| `UnauthorizedOnlyAfterSni` | An unauthorized-name result without a present name after auth |
| `AuthenticatedClearsEveryGate` | The authenticated branch with a failed gate |
| `AuthFailIsNotASniDecision` | An auth failure that is really a SNI decision |

## Speed

Formulas are compiled once per check. TLC still checks every invariant, with
`-deadlock`, one worker per spec, and one JVM per spec started together.
`-XX:TieredStopAtLevel=1` and a 256 MB heap cut startup only; they do not
change the spec.

The operational admission model is deliberately larger than the small control
machines: `ParallaXSources` explores 96,022 reachable states. Wall time is
machine-dependent; as a current sanity measurement on an Apple M5 Pro
(Python 3.14), `check` took about 1.4s and `correspond` about 0.04s. These are
cost measurements, not proof claims.

## Correspondence

`correspond` reads the Rust and checks the order the model depends on, including:

- client establish: session keys, then PQ rekey, then key exchange, then identity; `CONNECT` only after that returns
- server: early `reserve_pending` refusal returns the origin splice before authenticated establishment; a busy replay-cache lock refuses admission
- pending reservation checks capacity, freshness, committed replay, then the slot of a copy in flight; valid PX1Q precedes the late commit, whose refusal returns before `apply_server_pq_rekey`
- the identity flight is written before the server data-mode read
- both directions of a rekey update together, and the epoch steps by one
- identity verification refuses a missing PQ binding
- `stage_insert` order, and capacity 0 returning Inserted before `insert_new_outcome` or the shared journal commit stages anything
- record batches reserve before dispatch, poison before returning a worker failure, and publish only after successful collection; fresh-key rekey preserves poison
- PX1F reassembly checks total/offset before append and resets the total latch and buffer before emitting a complete frame
- TCP MUX admission prunes completed tasks, rejects duplicates/capacity before spawn, keeps the supervisor on FIN and cancellation, and joins both relay directions
- the PX1I caller authenticates, checks capacity/total/offset, then appends and returns only a whole payload; one outer establishment deadline includes reading and verification
- source admission clamps caps against the global share, checks aggregate/per-source occupancy before mutation, and releases both counts on permit drop

A reorder that removes one of those anchors fails `correspond` even though the TLA+ model itself still checks.

## Bounded record batches (`ParallaXRecords`)

The added record model follows `RecordSequence` and
`DataRecordCodec::seal_records_into_parallel`: a batch consumes its complete
sequence range before workers run; a worker failure permanently poisons the
codec; ciphertext is published after all workers succeed. It explores batches
of one or two records in a three-sequence window, across two key epochs.
`FreshKeyRekey` assumes a new independent key/nonce namespace. The actual u64
arithmetic and AES-GCM key-usage limit remain separate Kani properties.
An independent per-epoch reservation history survives rekey and detects rollback
even if all mutable counter copies are restored together. The positive
`FreshKeyCanReuseSequence` witness permits sequence reuse only under a fresh key.
This model does not prove AEAD security, worker scheduling, serial opening,
or the freshness of derived key bytes.

| Invariant | Unreachable situation |
| --- | --- |
| `ReservedRangesNeverOverlap` | A new batch starts inside an earlier reservation in the same key epoch |
| `ReservationIsNeverRolledBack` | Failure restores a consumed sequence range |
| `FailedBatchPoisonsPermanently` | A worker failure loses its poison, including through rekey |
| `PoisonedCannotDispatch` | A poisoned codec reserves or publishes another batch |
| `PublishOnlyWholeSuccess` | A partial or failed batch publishes ciphertext |
| `RecordWindowIsBounded` | The model leaves its three-sequence, two-epoch bounds |

## Bounded framed commands (`ParallaXFragments`)

The PX1F model follows `FramedReassembler::push` and enumerates every positive
chunk partition of total lengths 1, 2, and 3, followed by a second frame through
the same reassembler. Decode errors, excess capacity, changed totals, and wrong
offsets are abstract reject classes: their concrete byte parser is covered by
Rust tests, not enumerated by this model. The model assumes that the caller
aborts on a rejected chunk; it does not claim that `push` itself becomes
permanently poisoned. PX1I shares the offset-chunk wire decoder but has separate
caller reassembly, which this model does not prove.

| Invariant | Unreachable situation |
| --- | --- |
| `FragmentsStayWithinTotal` | Partial accumulation exceeds its latched total |
| `EmitOnlyCompleteFrame` | A partial frame is returned as a complete payload |
| `CompletionClearsLatch` | A completed frame leaves its old total or buffer for the next frame |
| `RejectedChunkEmitsNothing` | A rejected call returns a frame |
| `PartialChunkEmitsNothing` | A partial call returns a frame |
| `FrameCountIsBounded` | The model exceeds two completed frames |

These two models are checked by both the Python explorer and the generated
TLA+/TLC specs through the existing `formal` workflow. Counterexample self-tests
exercise nonce rollback, poison removal, early emission, and stale completion
state. They check the checker and its contracts; they are not attacks on a
running proxy or a whole-implementation proof.

## TCP MUX lifecycle (`ParallaXMux`)

This model follows `process_server_mux_frame`, `ServerMuxStreams`, and
`server_mux_upstream_task`. It has two stream IDs and explores capacity one
and two. Each stream records its supervisor phase (`none`, `connecting`,
`relaying`, `cancelling`), upload routing, both relay halves, and its charged
slot. Pre-step snapshots check that each local event preserves its sibling.
The event-parity bit permits repeated ignored DATA/FIN/RESET and Cover frames;
there is no trace-length cutoff, so all reachable cycles are explored.

OPEN creates a connecting supervisor only after duplicate and capacity checks.
New DATA is enqueued only while upload routing exists. FIN removes that routing;
queued upload completion and target EOF occur independently. Both halves must
finish before natural slot release. RESET or a stalled/failed target requests
cancellation, and the slot stays charged until a separate task-exit action.
Resolution, connect, socket tuning, and initial-write failures affect only that
stream while the shared carrier is healthy. A stream idle-watchdog exit also
releases that stream's halves and slot. Cover leaves both streams intact.
Carrier teardown enters a closing phase, requests aborts, and reaches closed
only after all supervisors exit; it does not assume immediate abort completion.
Task completion and the next admission's `prune_finished` are combined into
one admission-visible transition, rather than modeling stale map entries.

| Invariant | Unreachable situation |
| --- | --- |
| `MuxCapacityCountsBothHalves` | Two unfinished supervisors occupy a one-slot carrier |
| `MuxLocalEventsPreserveSibling` | A stream-local event changes another stream's phase, route, halves, or slot |
| `MuxRejectedOpenAndCoverAreInert` | Rejected OPEN or Cover changes either stream |
| `MuxTeardownReleasesAllSlots` | Completed carrier teardown leaves an owned slot or target half |
| `MuxOwnership0`, `MuxOwnership1` | Supervisor ownership and slot accounting disagree |
| `MuxLiveHalfKeepsSlot0`, `MuxLiveHalfKeepsSlot1` | Either live relay half has an uncharged slot |
| `MuxFinIsHalfClose0`, `MuxFinIsHalfClose1` | FIN prematurely destroys a supervisor or target half |
| `MuxDataRequiresUploadRoute0`, `MuxDataRequiresUploadRoute1` | New DATA is enqueued after upload FIN/RESET |
| `MuxResetKeepsSlotUntilExit0`, `MuxResetKeepsSlotUntilExit1` | An abort request releases its slot before task exit |

This proves safety of the stated finite abstraction. It does not prove eventual
task cancellation, OS fd closure, byte/queue ordering, scheduler fairness,
arbitrary stream counts, or client download dispatch. A shared
downlink/control-queue failure may end the whole carrier; that failure is
represented by `CarrierTeardown`, rather than by a stream-local isolation claim.
Source anchors detect selected changes in production control order; they are not
a semantic equivalence proof between Rust and the model.

## PX1I caller (`ParallaXIdentityChunks`)

Unlike the PX1F helper, `read_server_identity_payload` performs its own PX1I
accumulation. This model enumerates external metadata with total 0..4, offset
0..3, and chunk length 0..4: all 100 candidate combinations, including invalid
ones, are selected before validation. The capacity is scaled to three bytes.
Each candidate then passes through AEAD outcome, structural metadata checks,
capacity, latched total, offset continuity, append, and completeness. An append
snapshot retains the previous cursor, so a gap/overlap bypass violates an
assertion rather than disappearing inside a valid-input assumption.

A complete payload still requires the PQ binding and successful identity
verification before CONNECT. EOF, I/O, AEAD, inconsistent metadata, missing
binding, and signature/identity-payload failure all terminate establishment.
The outer absolute establishment deadline can interrupt any pre-CONNECT
stage, including partial accumulation and the verification await.

| Invariant | Unreachable situation |
| --- | --- |
| `IdentityBufferNeverExceedsCap` | Accepted metadata grows the caller buffer past the bounded capacity |
| `IdentityAppendRequiresValidatedMetadata` | Append accepts mismatched total, a gap/overlap, or an out-of-range end |
| `IdentityPartialCannotVerify` | Partial accumulation reaches the assembled, verified, or CONNECT phase |
| `IdentityVerificationNeedsWholeBoundPayload` | Identity succeeds without a complete payload or PQ binding |
| `IdentityFailureBlocksConnect` | An establishment failure sends CONNECT |
| `IdentityConnectWaitsForVerification` | CONNECT bypasses complete accumulation or identity verification |

AEAD and signature outcomes are opaque pass/fail events, not proofs of the
cryptographic primitives. Arbitrary byte strings, u32-size inputs, allocator
behavior, partial TCP-record parser internals, and clock/scheduler behavior are
outside this bounded model. EOF/deadline are events; no real-time termination
bound is proved. Existing Rust tests and the full-session model cover adjacent
layers independently.

Additional counterexample self-tests remove capacity/offset checks, free slots
on FIN/abort, cancel a sibling, deliver DATA after FIN, emit partial identity,
and bypass failed identity/deadline gates. The operational model also gains
deliberate bypasses: an over-cap IPv4 permit, /64 rotation past the /48 ceiling,
and negative aggregate accounting. These checks must fail with a named
invariant; source-contract tests separately remove the real task-retention and
PX1I offset anchors from temporary source copies.

## Per-source admission (`ParallaXSources`)

This model follows `SourceLimiter::new`, `try_admit`, and `SourcePermit::drop`.
It uses bounded concrete permits for one IPv4 /32, one IPv6 /64, rotating /64s
inside one /48, and a control source outside that /48. Caps one and two cover
strict and multi-permit configurations; the /48 ceiling follows the fanout in
the implementation. Timed eviction is outside the model because it can remove
only zero-active entries and therefore cannot make an active permit exceed a
cap.

| Invariant | Unreachable situation |
| --- | --- |
| `V4SourceNeverExceedsCap` | One IPv4 /32 owns more concurrent permits than its cap |
| `V6SourceNeverExceedsCap` | One IPv6 source prefix owns more concurrent permits than its cap |
| `V6AggregateNeverExceedsCeiling` | /64 rotation inside one /48 bypasses the aggregate ceiling |
| `AggregateCountStaysInBounds` | IPv6 aggregate accounting goes negative or outside the scaled model domain |
| `PerSourceRejectRequiresFullSource` | A source is rejected before its own cap is full |
| `AggregateRejectRequiresFullAggregate` | An aggregate rejection happens before the /48 ceiling is full |
| `AggregateDoesNotCountOutsideSource` | An outside-/48 source is counted by the full aggregate |

The positive witnesses cover release-and-readmission, aggregate rejection under
/64 rotation in both the cap-four and cap-eight regimes, admission from a
different /48 while one /48 is full, and IPv4/IPv6 independence. Hash-map
representation, idle-log pruning, wall-clock eviction, and OS concurrency are
not part of the finite proof.
