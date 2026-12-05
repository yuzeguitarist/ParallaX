import Std

set_option warningAsError true

namespace ParallaX.Records

/-! A model of one TCP record codec in one key epoch. The shared counter and
    per-record nonce come from `src/crypto/session.rs`. `src/protocol/data.rs`
    assigns each batch worker a distinct index in a reserved range. -/

def maxSequence : Nat := 2 ^ 64 - 1

-- Big-endian interpretation of the nonce bytes, with the sequence zero-extended
-- so that only the low eight bytes of the base are toggled.
def recordNonce (base : BitVec 96) (sequence : BitVec 64) : BitVec 96 :=
  base ^^^ sequence.setWidth 96

-- Big-endian bytes are indexed from 0. Extracting a byte beyond the sequence
-- width yields zero, so indices 0 through 3 leave the base byte untouched.
theorem recordNonce_byte {base : BitVec 96} {sequence : BitVec 64} {index : Nat}
    (inBounds : index < 12) :
    (recordNonce base sequence).extractLsb' ((11 - index) * 8) 8 =
      (base.extractLsb' ((11 - index) * 8) 8) ^^^
        (sequence.extractLsb' ((11 - index) * 8) 8) := by
  rw [recordNonce, BitVec.extractLsb'_xor, BitVec.extractLsb'_setWidth_of_le (by omega)]

theorem recordNonce_prefix (base : BitVec 96) (sequence : BitVec 64) :
    (recordNonce base sequence).extractLsb' 64 32 = base.extractLsb' 64 32 := by
  rw [recordNonce, BitVec.extractLsb'_xor,
    BitVec.extractLsb'_setWidth_of_le (by decide : 64 + 32 ≤ 96)]
  have zeroPrefix : sequence.extractLsb' 64 32 = 0 := by
    ext index inBounds
    simp
  simp [zeroPrefix]

theorem recordNonce_injective {base : BitVec 96} {left right : BitVec 64}
    (equal : recordNonce base left = recordNonce base right) : left = right := by
  have widened := congrArg (fun nonce => base ^^^ nonce) equal
  simp only [recordNonce, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor] at widened
  have numeric := congrArg BitVec.toNat widened
  simpa only [BitVec.toNat_setWidth_of_le (by decide : 64 ≤ 96), BitVec.toNat_inj] using numeric

structure Counter where
  next : Nat
  poisoned : Bool

structure Reservation where
  start : Nat
  stop : Nat

def poison (counter : Counter) : Counter := { counter with poisoned := true }

def rekey (counter : Counter) : Counter := { counter with next := 0 }

-- `RecordSequence::reserve` leaves the state intact on either failure.
def reserve (counter : Counter) (count : Nat) : Option Reservation × Counter :=
  if counter.poisoned = false ∧ counter.next + count ≤ maxSequence then
    (some ⟨counter.next, counter.next + count⟩, { counter with next := counter.next + count })
  else
    (none, counter)

-- `RecordSequence::advance` additionally poisons the codec on failure.
def advance (counter : Counter) (count : Nat) : Counter :=
  let (result, updated) := reserve counter count
  if result.isNone then poison updated else updated

theorem reserve_success {counter updated : Counter} {range : Reservation} {count : Nat}
    (accepted : reserve counter count = (some range, updated)) :
    counter.poisoned = false ∧ range.start = counter.next ∧ range.stop = counter.next + count ∧
      range.stop = updated.next ∧ range.stop ≤ maxSequence := by
  unfold reserve at accepted
  split at accepted
  next allowed =>
    cases accepted
    exact ⟨allowed.1, rfl, rfl, rfl, allowed.2⟩
  next => cases accepted

theorem overflow_preserves_counter (counter : Counter) (count : Nat)
    (overflow : maxSequence < counter.next + count) :
    reserve counter count = (none, counter) ∧ advance counter count = poison counter := by
  have failure : reserve counter count = (none, counter) := by
    simp [reserve, Nat.not_le_of_lt overflow]
  exact ⟨failure, by simp [advance, failure]⟩

theorem poison_survives_rekey (counter : Counter) (count : Nat) :
    reserve (rekey (poison counter)) count = (none, rekey (poison counter)) := by
  simp [reserve, rekey, poison]

-- Rekey starts a new epoch. It cannot appear inside a trace with a fixed key
-- and base. A caller may poison after a failed batch, without releasing it.
inductive EpochReservations : Counter → List Reservation → Prop where
  | done : EpochReservations counter []
  | accepted : reserve counter count = (some range, updated) →
      EpochReservations updated rest → EpochReservations counter (range :: rest)
  | rejected : reserve counter count = (none, counter) →
      EpochReservations counter rest → EpochReservations counter rest
  | poisoned : EpochReservations (poison counter) rest → EpochReservations counter rest

theorem ordered_ranges {counter : Counter} {ranges : List Reservation}
    (trace : EpochReservations counter ranges) :
    (∀ range ∈ ranges, counter.next ≤ range.start ∧ range.stop ≤ maxSequence) ∧
      ranges.Pairwise (fun left right => left.stop ≤ right.start) := by
  induction trace with
  | done => simp
  | accepted accepted _ previous =>
    obtain ⟨_, start, stop, next, bound⟩ := reserve_success accepted
    obtain ⟨bounds, ordered⟩ := previous
    refine ⟨?_, List.pairwise_cons.mpr ⟨?_, ordered⟩⟩
    · intro range member
      rcases List.mem_cons.mp member with rfl | member
      · exact ⟨by omega, bound⟩
      · obtain ⟨lower, upper⟩ := bounds range member
        exact ⟨by omega, upper⟩
    · intro later member
      exact next ▸ (bounds later member).1
  | rejected _ _ previous => exact previous
  | poisoned _ previous => exact previous

def nonceAt (base : BitVec 96) (sequence : Nat) : BitVec 96 :=
  recordNonce base (BitVec.ofNat 64 sequence)

private theorem nonceAt_injective {base : BitVec 96} {i j : Nat}
    (iBound : i < maxSequence) (jBound : j < maxSequence)
    (equal : nonceAt base i = nonceAt base j) : i = j := by
  have equalBits := recordNonce_injective equal
  have iFits : i < 2 ^ 64 := by unfold maxSequence at iBound; omega
  have jFits : j < 2 ^ 64 := by unfold maxSequence at jBound; omega
  simpa only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt iFits, Nat.mod_eq_of_lt jFits] using
    congrArg BitVec.toNat equalBits

def Reservation.contains (range : Reservation) (sequence : Nat) : Prop :=
  range.start ≤ sequence ∧ sequence < range.stop

/-- Distinct indices within any accepted reservation cannot produce equal nonces. -/
theorem no_nonce_reuse_within_range {counter : Counter} {ranges : List Reservation}
    (trace : EpochReservations counter ranges) (base : BitVec 96) {range : Reservation}
    (member : range ∈ ranges) {i j : Nat} (left : range.contains i) (right : range.contains j)
    (distinct : i ≠ j) : nonceAt base i ≠ nonceAt base j := by
  have bound := ((ordered_ranges trace).1 range member).2
  exact fun equal => distinct (nonceAt_injective
    (Nat.lt_of_lt_of_le left.2 bound) (Nat.lt_of_lt_of_le right.2 bound) equal)

/-- Any two records reserved by different successful calls in a trace have
    different nonces, for arbitrary trace length and both serial and batch use. -/
theorem no_nonce_reuse_across_ranges {counter : Counter} {ranges : List Reservation}
    (trace : EpochReservations counter ranges) (base : BitVec 96) :
    ranges.Pairwise (fun left right => ∀ i j, left.contains i → right.contains j →
      nonceAt base i ≠ nonceAt base j) := by
  obtain ⟨bounds, ordered⟩ := ordered_ranges trace
  apply ordered.imp_of_mem
  intro left right leftMem rightMem before i j iInside jInside equal
  have iBound := Nat.lt_of_lt_of_le iInside.2 (bounds left leftMem).2
  have jBound := Nat.lt_of_lt_of_le jInside.2 (bounds right rightMem).2
  have increasing := Nat.lt_of_lt_of_le iInside.2 (Nat.le_trans before jInside.1)
  exact Nat.ne_of_lt increasing (nonceAt_injective iBound jBound equal)

def aesRecordLimit : Nat := 2 ^ 23
def aesAuthBlockLimit : Nat := 2 ^ 12

-- `authBlocks` represents the checked sum of padded record and AAD blocks in
-- `checked_seal_end`. A missing value represents an overflowing block count.
def checkedAesEnd (counter : Counter) (count : Nat) (authBlocks : Option Nat) : Option Nat :=
  if counter.poisoned then none
  else if count = 0 then some counter.next
  else
    match authBlocks with
    | some blocks =>
      if counter.next + count ≤ maxSequence ∧ counter.next + count ≤ aesRecordLimit ∧
          blocks ≤ aesAuthBlockLimit then some (counter.next + count) else none
    | none => none

theorem nonempty_aes_preflight_bounds {counter : Counter} {count endValue : Nat}
    {authBlocks : Option Nat} (nonempty : count ≠ 0)
    (accepted : checkedAesEnd counter count authBlocks = some endValue) :
    counter.poisoned = false ∧ endValue = counter.next + count ∧ endValue ≤ maxSequence ∧
      endValue ≤ aesRecordLimit ∧ ∃ blocks, authBlocks = some blocks ∧ blocks ≤ aesAuthBlockLimit := by
  cases h : counter.poisoned with
  | true => simp [checkedAesEnd, h] at accepted
  | false =>
    cases authBlocks with
    | none => simp [checkedAesEnd, h, nonempty] at accepted
    | some blocks =>
      simp only [checkedAesEnd, h, Bool.false_eq_true, ite_false, nonempty] at accepted
      split at accepted
      next allowed =>
        cases accepted
        exact ⟨rfl, rfl, allowed.1, allowed.2.1, blocks, rfl, allowed.2.2⟩
      next => cases accepted

theorem nonempty_aes_preflight_reserves {counter : Counter} {count endValue : Nat}
    {authBlocks : Option Nat} (nonempty : count ≠ 0)
    (accepted : checkedAesEnd counter count authBlocks = some endValue) :
    reserve counter count = (some ⟨counter.next, endValue⟩, { counter with next := endValue }) ∧
      ∀ index < count, counter.next + index < aesRecordLimit := by
  obtain ⟨usable, rfl, width, budget, _⟩ := nonempty_aes_preflight_bounds nonempty accepted
  refine ⟨by simp [reserve, usable, width], ?_⟩
  intro index inside
  exact Nat.lt_of_lt_of_le (Nat.add_lt_add_left inside counter.next) budget

#print axioms recordNonce_byte
#print axioms recordNonce_prefix
#print axioms recordNonce_injective
#print axioms overflow_preserves_counter
#print axioms poison_survives_rekey
#print axioms no_nonce_reuse_within_range
#print axioms no_nonce_reuse_across_ranges
#print axioms nonempty_aes_preflight_bounds
#print axioms nonempty_aes_preflight_reserves

end ParallaX.Records

open ParallaX.Records

private def showResult (value : Option Nat) : String :=
  value.map toString |>.getD "-"

-- Emit inputs and their modeled outcomes for the Rust correspondence tests.
def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "usage: lean --run Records.lean OUTPUT")
  let mut lines := #[]
  for base in ([0, 0x123456789abcdef001234567, 0xff00ff000080041002f080ee] : List (BitVec 96)) do
    for sequence in ([0, 1, 255, 256, 2^32, 2^63, 0x0123456789abcdef, 2^64 - 1] : List (BitVec 64)) do
      lines := lines.push s!"nonce\t{base.toHex}\t{sequence.toNat}\t{(recordNonce base sequence).toHex}"
  for (next, count, poisoned) in
      [(0, 0, false), (0, 1, false), (15, 5, false), (maxSequence - 1, 1, false),
       (maxSequence - 1, 2, false), (maxSequence, 0, false), (maxSequence, 1, false),
       (1, maxSequence, false), (0, 0, true), (15, 1, true)] do
    let counter : Counter := ⟨next, poisoned⟩
    let (reserved, afterReserve) := reserve counter count
    let start := showResult (reserved.map (·.start))
    let afterAdvance := advance counter count
    lines := lines.push s!"reserve\t{next}\t{count}\t{poisoned}\t{start}\t{afterReserve.next}\t{afterReserve.poisoned}"
    lines := lines.push s!"advance\t{next}\t{count}\t{poisoned}\t{afterAdvance.next}\t{afterAdvance.poisoned}"
  for (next, poisoned) in [(0, false), (32, false), (maxSequence, false), (32, true)] do
    let afterRekey := rekey (⟨next, poisoned⟩ : Counter)
    lines := lines.push s!"rekey\t{next}\t{poisoned}\t{afterRekey.next}\t{afterRekey.poisoned}"
  -- The 16,401-byte outer TLS payload limit includes the 16-byte AEAD tag.
  let recordBlocks := (16401 - 16 + 15) / 16
  let maxAad := 16 * (aesAuthBlockLimit - recordBlocks)
  for (next, count, aad, poisoned) in
      [(0, 1, 0, false), (0, 1, 17, false), (0, 1, maxAad - 1, false),
       (0, 1, maxAad, false), (0, 1, maxAad + 1, false),
       (aesRecordLimit - 1, 1, 0, false), (aesRecordLimit - 1, 2, 0, false),
       (aesRecordLimit, 1, 0, false), (aesRecordLimit, 0, maxAad + 1, false),
       (maxSequence, 0, 0, false), (maxSequence, 1, 0, false),
       (0, 0, 0, true), (0, 1, 0, true)] do
    let blocks := recordBlocks + (aad + 15) / 16
    let result := showResult (checkedAesEnd ⟨next, poisoned⟩ count (some blocks))
    lines := lines.push s!"aes\t{next}\t{count}\t{aad}\t{poisoned}\t{result}"
  IO.FS.writeFile path (String.intercalate "\n" lines.toList ++ "\n")
