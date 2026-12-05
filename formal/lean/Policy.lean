import Std

set_option warningAsError true

namespace ParallaX.Policy

inductive Cipher where
  | chacha | aes
  deriving DecidableEq

inductive Profile where
  | standard | fortress | absolute
  deriving DecidableEq

inductive Pin where
  | auto | chacha | aes
  deriving DecidableEq

def Pin.suite : Pin → Option Cipher
  | .auto => none
  | .chacha => some .chacha
  | .aes => some .aes

-- `CipherSuite::from_wire` and `ServerKeyExchange::decode_ref_with_suite`.
def decode (tag : UInt8) : Option Cipher :=
  if tag = 0 then some .chacha else if tag = 1 then some .aes else none

-- `PqMode::check_data_cipher_suite` followed by the configured client pin.
def permits (profile : Profile) (pin : Pin) (cipher : Cipher) : Prop :=
  (profile = .absolute → cipher = .chacha) ∧
    (∀ required, pin.suite = some required → cipher = required)

-- `server_data_cipher_suite`. `preferAes` represents runtime CPU detection.
def select (profile : Profile) (pin : Pin) (preferAes : Bool) : Option Cipher :=
  match pin, profile with
  | .aes, .absolute => none
  | .aes, _ => some .aes
  | .chacha, _ | .auto, .absolute => some .chacha
  | .auto, _ => some (if preferAes then .aes else .chacha)

theorem selected_is_permitted {profile : Profile} {pin : Pin} {preferAes : Bool} {cipher : Cipher}
    (selected : select profile pin preferAes = some cipher) : permits profile pin cipher := by
  cases profile <;> cases pin <;> cases preferAes <;>
    simp_all [select, permits, Pin.suite]

-- Opening epoch 0 and checking the identity proof are external checks on the
-- same exchange. This predicate expresses their composition with the policy.
def ready (profile : Profile) (pin : Pin) (tag : UInt8) (cipher : Cipher)
    (aeadVerified identityVerified : Prop) : Prop :=
  aeadVerified ∧ decode tag = some cipher ∧ permits profile pin cipher ∧ identityVerified

theorem unknown_tag_rejected {tag : UInt8} (notChacha : tag ≠ 0) (notAes : tag ≠ 1)
    {profile : Profile} {pin : Pin} {cipher : Cipher} {aeadVerified identityVerified : Prop} :
    ¬ready profile pin tag cipher aeadVerified identityVerified := by
  intro authorized
  have decoded := authorized.2.1
  simp [decode, notChacha, notAes] at decoded

theorem incompatible_pins_rejected {profile : Profile} {serverPin clientPin : Pin}
    {preferAes : Bool} {cipher serverRequired clientRequired : Cipher}
    {tag : UInt8} {aeadVerified identityVerified : Prop}
    (serverPinned : serverPin.suite = some serverRequired)
    (clientPinned : clientPin.suite = some clientRequired)
    (different : serverRequired ≠ clientRequired)
    (selected : select profile serverPin preferAes = some cipher) :
    ¬ready profile clientPin tag cipher aeadVerified identityVerified := by
  intro authorized
  exact different (((selected_is_permitted selected).2 _ serverPinned).symm.trans
    (authorized.2.2.1.2 _ clientPinned))

theorem absolute_requires_chacha {pin : Pin} {tag : UInt8} {cipher : Cipher}
    {aeadVerified identityVerified : Prop}
    (authorized : ready .absolute pin tag cipher aeadVerified identityVerified) :
    cipher = .chacha :=
  authorized.2.2.1.1 rfl

theorem ready_requires_authenticated_exchange_and_identity
    {profile : Profile} {pin : Pin} {tag : UInt8} {cipher : Cipher}
    {aeadVerified identityVerified : Prop}
    (authorized : ready profile pin tag cipher aeadVerified identityVerified) :
    aeadVerified ∧ identityVerified :=
  ⟨authorized.1, authorized.2.2.2⟩

-- `verify_server_identity_for` passes the same message to both verifiers.
-- Each implication is an explicit assumption about the matching pinned key
-- and message. This establishes the acceptance rule, not signature hardness.
theorem absolute_identity_from_either_sound_verifier {Context : Type} {message : Context}
    {mldsaAccepts slhAccepts authorized : Context → Prop}
    (accepted : mldsaAccepts message ∧ slhAccepts message)
    (sound : (mldsaAccepts message → authorized message) ∨
      (slhAccepts message → authorized message)) : authorized message :=
  sound.elim (fun h => h accepted.1) (fun h => h accepted.2)

#print axioms selected_is_permitted
#print axioms unknown_tag_rejected
#print axioms incompatible_pins_rejected
#print axioms absolute_requires_chacha
#print axioms ready_requires_authenticated_exchange_and_identity
#print axioms absolute_identity_from_either_sound_verifier

private def suiteCode : Option Cipher → String
  | some .chacha => "0"
  | some .aes => "1"
  | none => "-"

private def permitDecision (profile : Profile) (pin : Pin) (cipher : Cipher) : Bool :=
  decide ((profile ≠ .absolute ∨ cipher = .chacha) ∧
    (pin.suite = none ∨ pin.suite = some cipher))

theorem permitDecision_iff (profile : Profile) (pin : Pin) (cipher : Cipher) :
    permitDecision profile pin cipher = true ↔ permits profile pin cipher := by
  cases profile <;> cases pin <;> cases cipher <;> simp [permitDecision, permits, Pin.suite]

#print axioms permitDecision_iff

def witness : String := Id.run do
  let wire := String.join ((List.range 256).map fun tag => suiteCode (decode (UInt8.ofNat tag)))
  let mut rows := [s!"wire\t{wire}"]
  for (profile, profileName) in [(.standard, "standard"), (.fortress, "fortress"),
      (.absolute, "absolute")] do
    for (pin, pinName) in [(.auto, "auto"), (.chacha, "chacha20-poly1305"),
        (.aes, "aes-256-gcm")] do
      let noAes := suiteCode (select profile pin false)
      let withAes := suiteCode (select profile pin true)
      let permitsChacha := permitDecision profile pin .chacha
      let permitsAes := permitDecision profile pin .aes
      rows := rows ++ [s!"{profileName}\t{pinName}\t{noAes}\t{withAes}\t{permitsChacha}\t{permitsAes}"]
  return String.intercalate "\n" (rows ++ [""])

end ParallaX.Policy

def main (args : List String) : IO Unit := do
  let [output] := args | throw (IO.userError "usage: lean --run Policy.lean OUTPUT")
  IO.FS.writeFile output ParallaX.Policy.witness
