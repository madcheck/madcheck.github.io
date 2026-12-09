/-
  MAD PROOF LANE — kernel-checked model of the MAD gate core + watcher R1.
  Build #5 proof lane, 2026-12-09. Lean 4, no Mathlib, no incomplete proofs,
  no axioms beyond Lean's standard three (see `#print axioms` at the end).

  WHAT THIS IS: a formal model mirroring `~/workspace/mad-gate/mad_gate/gate.py`
  `Gate.verify` decision logic and `~/workspace/mad-watch/arb_early_warning.py`
  R1 mint rule, with machine-checked theorems about the MODEL.

  WHAT THIS IS NOT: a proof of the Python code. There is no extraction and no
  refinement proof linking this file to gate.py/pq.py. Signature validity is an
  explicit boolean INPUT (`ecdsaValid` / `mlDsaValid`, the named assumption
  `SigLegsAssumption` below): the cryptography itself (ECDSA-secp256k1,
  ML-DSA-65/87 FIPS 204, canonical-JSON hashing, key pinning) is NOT modeled
  or proven here. See README.md for the model↔code mapping table and gaps.
-/

namespace MadGate

/-! ## Decision and status (gate.py `verify` return: decision + status) -/

inductive Decision where
  | allow
  | deny
deriving DecidableEq, Repr

inductive Status where
  | valid             -- gate.py "valid"            -> ALLOW
  | malformed         -- gate.py "malformed"        -> DENY
  | epochMismatch     -- gate.py "epoch-mismatch"   -> DENY
  | keyMismatch       -- gate.py "key-mismatch"     -> DENY
  | revoked           -- gate.py "revoked"          -> DENY
  | unavailable       -- gate.py "unavailable"      -> DENY (signer-unavailable)
  | tampered          -- gate.py "tampered"         -> DENY (either leg fails)
  | stale             -- gate.py "stale"            -> DENY (now >= expires_at)
  | bindingMismatch   -- gate.py "binding-mismatch" -> DENY
deriving DecidableEq, Repr

/-- gate.py `out`: ALLOW iff status is exactly "valid", else DENY. -/
def decisionOf : Status → Decision
  | .valid => .allow
  | _      => .deny

/-! ## Stamp and gate context

Field-by-field mirror of the stamp dict `Gate.stamp` issues and the inputs
`Gate.verify(stamp, expected_payee, expected_amount, expected_chain, now)`
reads, plus the gate's trusted key identity and revocation sets
(`Gate.__init__`: `key_id`, `key_epoch`, `revoked`, `revoked_keys`). -/

structure Stamp where
  /-- stamp["stamp_id"] -/
  stampId : String
  /-- stamp["payee"] -/
  payee : String
  /-- stamp["amount"], modeled as Nat minor units. gate.py stores a
      normalized Decimal string (`_amount_str`); normalization, positivity
      and decimal parsing are NOT modeled (named gap). Equality is exact,
      matching gate.py's exact-amount-only comparison after normalization. -/
  amount : Nat
  /-- stamp["chain"] -/
  chain : String
  /-- stamp["expires_at"] as epoch seconds. gate.py: issued_at + 90 days. -/
  expiresAt : Nat
  /-- stamp["key_id"] -/
  keyId : String
  /-- stamp["key_epoch"] -/
  keyEpoch : Nat
  /-- `isinstance(stamp, dict) and isinstance(stamp.get("signatures"), dict)` -/
  wellFormed : Bool
  /-- `expires_at` parses as ISO-8601 (`_parse_iso` does not raise).
      Checked in gate.py AFTER the signature legs; modeled in that order. -/
  expiresParseable : Bool
  /-- Signer libraries importable. gate.py fails closed with
      "unavailable" (`pq.SignerUnavailable`) instead of any fallback. -/
  signerAvailable : Bool
  /-- ASSUMPTION INPUT (SigLegsAssumption): result of the ECDSA-secp256k1
      leg of `pq.dual_verify` over the canonical payload (stamp minus
      signatures), against the pinned key, incl. embedded-key fingerprint
      check. The cryptography is not modeled. -/
  ecdsaValid : Bool
  /-- ASSUMPTION INPUT (SigLegsAssumption): result of the ML-DSA leg of
      `pq.dual_verify`, same terms as `ecdsaValid`. -/
  mlDsaValid : Bool
deriving DecidableEq, Repr

structure GateCtx where
  /-- `Gate.key_id` — the only key identity this gate trusts. -/
  trustedKeyId : String
  /-- `Gate.key_epoch` — the only epoch this gate trusts. -/
  trustedEpoch : Nat
  /-- `Gate.revoked` — revoked stamp ids (in-memory set in gate.py). -/
  revokedStampIds : List String
  /-- `Gate.revoked_keys` — revoked key ids (whole epoch/param). -/
  revokedKeyIds : List String
  /-- `_now(now)` as epoch seconds. -/
  now : Nat
  /-- `expected_payee`; `none` = caller did not pin it (gate.py: unchecked). -/
  expectedPayee : Option String
  /-- `expected_amount` after `_amount_str` normalization, as Nat minor
      units; `none` = unchecked. An unparseable expected amount normalizes
      to `none` in gate.py's `_amount_str` and then mismatches any stamp
      amount — that path is NOT modeled (named gap). -/
  expectedAmount : Option Nat
  /-- `expected_chain`; `none` = unchecked. -/
  expectedChain : Option String
deriving DecidableEq, Repr

/-- The named signature assumption: `ecdsaValid`/`mlDsaValid` are taken as
    given booleans standing for `pq.dual_verify`'s per-leg verdicts over the
    canonical payload. Every theorem below is conditional on those inputs
    meaning what gate.py computes; no theorem here says anything about
    ECDSA, ML-DSA, hashing, or key custody. -/
def SigLegsAssumption (s : Stamp) : Prop :=
  (s.ecdsaValid = true ∨ s.ecdsaValid = false) ∧
  (s.mlDsaValid = true ∨ s.mlDsaValid = false)

/-- Binding check, gate.py's final step: every pinned expectation must equal
    the stamp's bound field exactly; unpinned (`none`) fields are unchecked. -/
def bindingOk (ctx : GateCtx) (s : Stamp) : Prop :=
  (∀ p, ctx.expectedPayee = some p → p = s.payee) ∧
  (∀ a, ctx.expectedAmount = some a → a = s.amount) ∧
  (∀ c, ctx.expectedChain = some c → c = s.chain)

/-- Boolean form of `bindingOk`, used inside `verify` so the decision
    procedure is computable exactly as gate.py's comparisons are. -/
def bindingOkB (ctx : GateCtx) (s : Stamp) : Bool :=
  (match ctx.expectedPayee with
   | none => true
   | some p => decide (p = s.payee)) &&
  (match ctx.expectedAmount with
   | none => true
   | some a => decide (a = s.amount)) &&
  (match ctx.expectedChain with
   | none => true
   | some c => decide (c = s.chain))

theorem bindingOkB_eq_true_iff (ctx : GateCtx) (s : Stamp) :
    bindingOkB ctx s = true ↔ bindingOk ctx s := by
  cases h1 : ctx.expectedPayee <;>
  cases h2 : ctx.expectedAmount <;>
  cases h3 : ctx.expectedChain <;>
  simp [bindingOkB, bindingOk, h1, h2, h3, and_assoc]

/-- `Gate.verify`, decision-relevant logic, in gate.py's exact check order:
    malformed → epoch-mismatch → key-mismatch → revoked → unavailable →
    tampered (BOTH legs required) → malformed expires_at → stale
    (`now >= expires_at`) → binding-mismatch → valid. -/
def verify (ctx : GateCtx) (s : Stamp) : Status :=
  if s.wellFormed ≠ true then .malformed
  else if s.keyEpoch ≠ ctx.trustedEpoch then .epochMismatch
  else if s.keyId ≠ ctx.trustedKeyId then .keyMismatch
  else if s.stampId ∈ ctx.revokedStampIds ∨ s.keyId ∈ ctx.revokedKeyIds then .revoked
  else if s.signerAvailable ≠ true then .unavailable
  else if ¬ (s.ecdsaValid = true ∧ s.mlDsaValid = true) then .tampered
  else if s.expiresParseable ≠ true then .malformed
  else if ctx.now ≥ s.expiresAt then .stale
  else if bindingOkB ctx s ≠ true then .bindingMismatch
  else .valid

/-- The gate decision: ALLOW only on a fully valid stamp. -/
def verifyDecision (ctx : GateCtx) (s : Stamp) : Decision :=
  decisionOf (verify ctx s)

/-- The full ALLOW condition, named once so every theorem states it the
    same way: well-formed, trusted epoch+key, unrevoked (stamp and key),
    signer available, BOTH signature legs valid, parseable expiry, fresh
    (`now < expiresAt`), and binding matches every pinned expectation. -/
def AllowConditions (ctx : GateCtx) (s : Stamp) : Prop :=
  s.wellFormed = true ∧
  s.keyEpoch = ctx.trustedEpoch ∧
  s.keyId = ctx.trustedKeyId ∧
  s.stampId ∉ ctx.revokedStampIds ∧
  s.keyId ∉ ctx.revokedKeyIds ∧
  s.signerAvailable = true ∧
  s.ecdsaValid = true ∧
  s.mlDsaValid = true ∧
  s.expiresParseable = true ∧
  ctx.now < s.expiresAt ∧
  bindingOk ctx s

/-! ## Main characterization: sound AND complete -/

/-- **Soundness + completeness of the model.** `verify` returns `valid`
    if and only if every ALLOW condition holds. No condition can be
    dropped and none is redundant decoration: each one is load-bearing. -/
theorem verify_eq_valid_iff (ctx : GateCtx) (s : Stamp) :
    verify ctx s = .valid ↔ AllowConditions ctx s := by
  constructor
  · intro h
    unfold verify at h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    -- Only the all-checks-pass branch remains; hypotheses are the
    -- negations of every refusal condition, in gate.py order.
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;>
      simp_all [bindingOkB_eq_true_iff] <;> omega
  · intro h
    obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, h9, h10, h11⟩ := h
    unfold verify
    rw [if_neg (by simp [h1]),
        if_neg (by simp [h2]),
        if_neg (by simp [h3]),
        if_neg (by simp [h4, h5]),
        if_neg (by simp [h6]),
        if_neg (by simp [h7, h8]),
        if_neg (by simp [h9]),
        if_neg (show ¬ ctx.now ≥ s.expiresAt by omega),
        if_neg (by simp [(bindingOkB_eq_true_iff ctx s).mpr h11])]

/-- ALLOW decision iff all conditions (decision-level form). -/
theorem allow_iff (ctx : GateCtx) (s : Stamp) :
    verifyDecision ctx s = .allow ↔ AllowConditions ctx s := by
  constructor
  · intro h
    have hv : verify ctx s = .valid := by
      cases hv : verify ctx s <;> simp_all [verifyDecision, decisionOf]
    exact (verify_eq_valid_iff ctx s).mp hv
  · intro h
    have hv := (verify_eq_valid_iff ctx s).mpr h
    simp [verifyDecision, decisionOf, hv]

/-- **(a) ALLOW ⇒ binding + fresh + unrevoked + both legs** (and the rest:
    well-formed, trusted epoch/key, signer available, parseable expiry).
    This is the founder's gate law: ALLOW + exact amount only, stale
    stamps void, both legs or DENY. -/
theorem allow_implies_all (ctx : GateCtx) (s : Stamp)
    (h : verifyDecision ctx s = .allow) :
    s.wellFormed = true ∧
    s.keyEpoch = ctx.trustedEpoch ∧
    s.keyId = ctx.trustedKeyId ∧
    s.stampId ∉ ctx.revokedStampIds ∧
    s.keyId ∉ ctx.revokedKeyIds ∧
    s.signerAvailable = true ∧
    s.ecdsaValid = true ∧
    s.mlDsaValid = true ∧
    s.expiresParseable = true ∧
    ctx.now < s.expiresAt ∧
    bindingOk ctx s :=
  (allow_iff ctx s).mp h

/-- Completeness direction, stated alone: if every condition holds the
    gate ALLOWs — the model never refuses a fully valid stamp. -/
theorem all_conditions_allow (ctx : GateCtx) (s : Stamp)
    (h : AllowConditions ctx s) :
    verifyDecision ctx s = .allow :=
  (allow_iff ctx s).mpr h

/-- DENY is the only alternative: every non-ALLOW is a DENY, never a
    third silent state. -/
theorem deny_iff_not_allow (ctx : GateCtx) (s : Stamp) :
    verifyDecision ctx s = .deny ↔ ¬ AllowConditions ctx s := by
  constructor
  · intro h hc
    rw [all_conditions_allow ctx s hc] at h
    exact Decision.noConfusion h
  · intro h
    cases hd : verifyDecision ctx s with
    | allow => exact absurd ((allow_iff ctx s).mp hd) h
    | deny => rfl

/-! ## (b) Tampering ⇒ DENY

Two distinct tamper paths in gate.py, both proven:
1. Altering any signed field after issue breaks a signature leg
   (`dual_verify` over the canonical payload) — modeled as a leg input
   being `false`. One good leg is still a DENY.
2. Presenting the stamp for a different payee/amount/chain than it was
   bound to fails the binding check. -/

theorem ecdsa_leg_false_denies (ctx : GateCtx) (s : Stamp)
    (h : s.ecdsaValid ≠ true) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact h hc.2.2.2.2.2.2.1

theorem ml_dsa_leg_false_denies (ctx : GateCtx) (s : Stamp)
    (h : s.mlDsaValid ≠ true) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact h hc.2.2.2.2.2.2.2.1

/-- Tampered / substituted payee: expected payee ≠ bound payee ⇒ DENY. -/
theorem payee_mismatch_denies (ctx : GateCtx) (s : Stamp) (p : String)
    (hp : ctx.expectedPayee = some p) (hne : p ≠ s.payee) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact hne (hc.2.2.2.2.2.2.2.2.2.2.1 p hp)

/-- Tampered amount: expected amount ≠ bound amount ⇒ DENY.
    Exact amount only — off-by-one minor unit is a DENY, no tolerance. -/
theorem amount_mismatch_denies (ctx : GateCtx) (s : Stamp) (a : Nat)
    (ha : ctx.expectedAmount = some a) (hne : a ≠ s.amount) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact hne (hc.2.2.2.2.2.2.2.2.2.2.2.1 a ha)

/-- Tampered / substituted chain: expected chain ≠ bound chain ⇒ DENY. -/
theorem chain_mismatch_denies (ctx : GateCtx) (s : Stamp) (c : String)
    (hc' : ctx.expectedChain = some c) (hne : c ≠ s.chain) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact hne (hc.2.2.2.2.2.2.2.2.2.2.2.2 c hc')

/-! ## (c) Expired / revoked ⇒ DENY (and every other refusal) -/

/-- Expired: `now >= expiresAt` ⇒ DENY. Boundary is exact: at the expiry
    second itself the stamp is already void (gate.py `>=`). -/
theorem expired_denies (ctx : GateCtx) (s : Stamp)
    (h : ctx.now ≥ s.expiresAt) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  have hlt := hc.2.2.2.2.2.2.2.2.2.1
  omega

theorem revoked_stamp_denies (ctx : GateCtx) (s : Stamp)
    (h : s.stampId ∈ ctx.revokedStampIds) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact hc.2.2.2.1 h

theorem revoked_key_denies (ctx : GateCtx) (s : Stamp)
    (h : s.keyId ∈ ctx.revokedKeyIds) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact hc.2.2.2.2.1 h

theorem malformed_denies (ctx : GateCtx) (s : Stamp)
    (h : s.wellFormed ≠ true) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact h hc.1

theorem epoch_mismatch_denies (ctx : GateCtx) (s : Stamp)
    (h : s.keyEpoch ≠ ctx.trustedEpoch) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact h hc.2.1

theorem key_mismatch_denies (ctx : GateCtx) (s : Stamp)
    (h : s.keyId ≠ ctx.trustedKeyId) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact h hc.2.2.1

/-- Fail-closed: signer unavailable ⇒ DENY, never a fallback ALLOW. -/
theorem signer_unavailable_denies (ctx : GateCtx) (s : Stamp)
    (h : s.signerAvailable ≠ true) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact h hc.2.2.2.2.2.1

theorem unparseable_expiry_denies (ctx : GateCtx) (s : Stamp)
    (h : s.expiresParseable ≠ true) :
    verifyDecision ctx s = .deny := by
  rw [deny_iff_not_allow]
  intro hc
  exact h hc.2.2.2.2.2.2.2.2.1

/-! ## 90-day TTL (gate.py `STAMP_TTL_DAYS = 90`) -/

/-- 90 days in seconds: 90 * 24 * 60 * 60. -/
def ttlSeconds : Nat := 90 * 24 * 60 * 60

/-- A stamp issued at `issuedAt` expires at `issuedAt + ttlSeconds`
    (gate.py `expires_at = issued_at + timedelta(days=90)`). -/
def expiryOf (issuedAt : Nat) : Nat := issuedAt + ttlSeconds

theorem ttl_is_90_days : ttlSeconds = 7776000 := by decide

/-- Freshness window: strictly before expiry the stamp is not stale;
    at expiry it is stale. No grace period exists in the model or code. -/
theorem fresh_iff_before_expiry (issuedAt now : Nat) :
    now < expiryOf issuedAt ↔ now < issuedAt + 7776000 := by
  unfold expiryOf ttlSeconds
  omega

/-! ## Grade check (gate.py `Gate.check`, single-claim path)

Scope note: this models the exact-claim path only. The author-history
aggregation (mixed history → REVIEW, all-FAIL → DENY) is NOT modeled
(named gap). -/

inductive GradeVerdict where
  | vPass
  | vConfirmed
  | vFail
  | vPartial
  | vInconclusive
  | vReview
deriving DecidableEq, Repr

/-- `check` on an exact claim: unknown subject (`none`) → DENY
    (no grade = no sign); PASS/CONFIRMED → ALLOW; FAIL → DENY;
    anything else → REVIEW, modeled here as DENY-at-the-gate
    (a stamp is issued only on ALLOW, so REVIEW never settles). -/
def checkDecision : Option GradeVerdict → Decision
  | some .vPass      => .allow
  | some .vConfirmed => .allow
  | _               => .deny

theorem check_allow_iff_pass_or_confirmed (v : Option GradeVerdict) :
    checkDecision v = .allow ↔ v = some .vPass ∨ v = some .vConfirmed := by
  cases v with
  | none => simp [checkDecision]
  | some verdict => cases verdict <;> simp [checkDecision]

theorem check_unknown_denies : checkDecision none = .deny := rfl

theorem check_fail_denies : checkDecision (some .vFail) = .deny := rfl

/-! ## Concrete worked examples (kernel `decide` only) -/

def exampleStamp : Stamp where
  stampId := "stamp_test_example"
  payee := "0xpayee"
  amount := 500
  chain := "arbitrum"
  expiresAt := 2000000000
  keyId := "TEST-NOT-PRODUCTION-ecdsa-secp256k1+ml-dsa-65-epoch-0"
  keyEpoch := 0
  wellFormed := true
  expiresParseable := true
  signerAvailable := true
  ecdsaValid := true
  mlDsaValid := true

def exampleCtx : GateCtx where
  trustedKeyId := "TEST-NOT-PRODUCTION-ecdsa-secp256k1+ml-dsa-65-epoch-0"
  trustedEpoch := 0
  revokedStampIds := []
  revokedKeyIds := []
  now := 1000000000
  expectedPayee := some "0xpayee"
  expectedAmount := some 500
  expectedChain := some "arbitrum"

theorem example_allows : verifyDecision exampleCtx exampleStamp = .allow := by
  decide

theorem example_tampered_amount_denies :
    verifyDecision { exampleCtx with expectedAmount := some 501 } exampleStamp
      = .deny := by
  decide

theorem example_expired_denies :
    verifyDecision { exampleCtx with now := 2000000000 } exampleStamp
      = .deny := by
  decide

theorem example_one_leg_denies :
    verifyDecision exampleCtx { exampleStamp with mlDsaValid := false }
      = .deny := by
  decide

end MadGate

/-! ## Watcher R1 MINT rule

Task spec: flag iff supply at least doubles (`newSupply ≥ 2 * oldSupply`,
old = 0 handled explicitly) or mint ≥ 1,000,000.

Actual code (`arb_early_warning.py`, read 2026-12-09): per mint event,
`ratio = val / prior ≥ 1.0` (i.e. mint ≥ prior supply) AND
`prior_whole ≥ MINT_PRIOR_FLOOR = 10_000`, OR `whole ≥ MINT_ABS_TOKENS
= 1_000_000`; quantities are float whole tokens (`val / 10**dec`),
`prior = totalSupply - sum(mint events this tick)`.

Both are modeled. They agree exactly when the prior-supply floor is met
and `new = old + mint`; below the floor the spec flags doublings the
code deliberately ignores (first-mint noise). Float/decimal scaling and
event aggregation are NOT modeled (named gaps). -/

namespace MadWatcher

/-- Founder/task spec for R1, in whole tokens. The `0 < oldSupply` guard
    is the explicit old = 0 edge: a genesis mint never flags on the
    doubling leg (with old = 0, `new ≥ 2*0` would trivially always hold);
    it can still flag on the ≥ 1,000,000 absolute leg. -/
def r1Spec (oldSupply newSupply mint : Nat) : Prop :=
  (0 < oldSupply ∧ 2 * oldSupply ≤ newSupply) ∨ 1000000 ≤ mint

instance (oldSupply newSupply mint : Nat) :
    Decidable (r1Spec oldSupply newSupply mint) := by
  unfold r1Spec
  infer_instance

/-- Decision procedure for the spec. -/
def r1Flag (oldSupply newSupply mint : Nat) : Bool :=
  decide (r1Spec oldSupply newSupply mint)

/-- **R1 sound + complete vs spec:** the flag fires iff the spec holds. -/
theorem r1_iff (oldSupply newSupply mint : Nat) :
    r1Flag oldSupply newSupply mint = true ↔
      r1Spec oldSupply newSupply mint := by
  simp [r1Flag]

theorem r1_sound (oldSupply newSupply mint : Nat)
    (h : r1Flag oldSupply newSupply mint = true) :
    (0 < oldSupply ∧ 2 * oldSupply ≤ newSupply) ∨ 1000000 ≤ mint :=
  (r1_iff oldSupply newSupply mint).mp h

theorem r1_complete (oldSupply newSupply mint : Nat)
    (h : (0 < oldSupply ∧ 2 * oldSupply ≤ newSupply) ∨ 1000000 ≤ mint) :
    r1Flag oldSupply newSupply mint = true :=
  (r1_iff oldSupply newSupply mint).mpr h

/-- old = 0 edge, explicit: genesis mint below 1,000,000 never flags,
    no matter how large `newSupply` claims to be. -/
theorem r1_genesis_small_no_flag (newSupply mint : Nat)
    (h : mint < 1000000) :
    r1Flag 0 newSupply mint = false := by
  rw [Bool.eq_false_iff]
  intro hf
  rcases r1_sound 0 newSupply mint hf with ⟨h0, -⟩ | h1
  · exact Nat.lt_irrefl 0 h0
  · omega

/-- old = 0 edge, other side: genesis mint ≥ 1,000,000 flags. -/
theorem r1_genesis_big_flags (newSupply mint : Nat)
    (h : 1000000 ≤ mint) :
    r1Flag 0 newSupply mint = true :=
  r1_complete 0 newSupply mint (Or.inr h)

/-- Exact doubling boundary flags; one unit below does not (absent the
    absolute leg). -/
theorem r1_exact_double_flags (oldSupply mint : Nat) (h : 0 < oldSupply) :
    r1Flag oldSupply (2 * oldSupply) mint = true :=
  r1_complete oldSupply (2 * oldSupply) mint (Or.inl ⟨h, Nat.le_refl _⟩)

theorem r1_just_below_double_no_flag (oldSupply mint : Nat)
    (h : 0 < oldSupply) (hm : mint < 1000000) :
    r1Flag oldSupply (2 * oldSupply - 1) mint = false := by
  rw [Bool.eq_false_iff]
  intro hf
  rcases r1_sound oldSupply (2 * oldSupply - 1) mint hf with ⟨-, h2⟩ | h1
  · omega
  · omega

/-- Absolute-leg boundary: 999,999 does not flag on its own;
    1,000,000 does. -/
theorem r1_abs_boundary (oldSupply newSupply : Nat)
    (h : ¬ (0 < oldSupply ∧ 2 * oldSupply ≤ newSupply)) :
    r1Flag oldSupply newSupply 999999 = false ∧
    r1Flag oldSupply newSupply 1000000 = true := by
  constructor
  · rw [Bool.eq_false_iff]
    intro hf
    rcases r1_sound oldSupply newSupply 999999 hf with h2 | h1
    · exact h h2
    · omega
  · exact r1_complete oldSupply newSupply 1000000 (Or.inr (Nat.le_refl _))

/-- Code-mirroring R1 (`arb_early_warning.py`): mint ≥ prior supply
    (ratio ≥ 1.0) with prior-supply floor 10,000 whole tokens, or
    mint ≥ 1,000,000 whole tokens. Nat whole tokens; the code's float
    division and `10**dec` scaling are not modeled. -/
def r1CodeSpec (priorSupply mint : Nat) : Prop :=
  (10000 ≤ priorSupply ∧ priorSupply ≤ mint) ∨ 1000000 ≤ mint

instance (priorSupply mint : Nat) :
    Decidable (r1CodeSpec priorSupply mint) := by
  unfold r1CodeSpec
  infer_instance

def r1CodeFlag (priorSupply mint : Nat) : Bool :=
  decide (r1CodeSpec priorSupply mint)

theorem r1_code_iff (priorSupply mint : Nat) :
    r1CodeFlag priorSupply mint = true ↔ r1CodeSpec priorSupply mint := by
  simp [r1CodeFlag]

/-- Where spec and code agree: at/above the 10,000 prior floor, with
    `newSupply = oldSupply + mint`, code flag = spec flag.
    (`mint ≥ old` ⟺ `old + mint ≥ 2*old`.) -/
theorem r1_code_eq_spec_above_floor (oldSupply mint : Nat)
    (hfloor : 10000 ≤ oldSupply) :
    r1CodeFlag oldSupply mint = r1Flag oldSupply (oldSupply + mint) mint := by
  have hiff : r1CodeSpec oldSupply mint ↔
      r1Spec oldSupply (oldSupply + mint) mint := by
    unfold r1CodeSpec r1Spec
    omega
  simp [r1CodeFlag, r1Flag, hiff]

/-- Where they diverge, on purpose: below the floor a doubling flags
    under the spec but not under the code (first-mint noise gate).
    Concrete witness, kernel-checked. -/
theorem r1_below_floor_diverges :
    r1Flag 5000 20000 15000 = true ∧ r1CodeFlag 5000 15000 = false := by
  decide

/-- Genesis under the code rule: prior 0 is below the floor, so only
    the absolute leg can flag — same old = 0 behavior as the spec. -/
theorem r1_code_genesis (mint : Nat) :
    r1CodeFlag 0 mint = true ↔ 1000000 ≤ mint := by
  simp [r1CodeFlag, r1CodeSpec]

end MadWatcher

/-! ## Axiom audit — must show only the standard three
    (`propext`, `Classical.choice`, `Quot.sound`) or none.
    Any `sorryAx` here fails the lane. -/

#print axioms MadGate.verify_eq_valid_iff
#print axioms MadGate.allow_iff
#print axioms MadGate.allow_implies_all
#print axioms MadGate.all_conditions_allow
#print axioms MadGate.deny_iff_not_allow
#print axioms MadGate.ecdsa_leg_false_denies
#print axioms MadGate.ml_dsa_leg_false_denies
#print axioms MadGate.payee_mismatch_denies
#print axioms MadGate.amount_mismatch_denies
#print axioms MadGate.chain_mismatch_denies
#print axioms MadGate.expired_denies
#print axioms MadGate.revoked_stamp_denies
#print axioms MadGate.revoked_key_denies
#print axioms MadGate.malformed_denies
#print axioms MadGate.epoch_mismatch_denies
#print axioms MadGate.key_mismatch_denies
#print axioms MadGate.signer_unavailable_denies
#print axioms MadGate.unparseable_expiry_denies
#print axioms MadGate.check_allow_iff_pass_or_confirmed
#print axioms MadGate.example_allows
#print axioms MadWatcher.r1_iff
#print axioms MadWatcher.r1_sound
#print axioms MadWatcher.r1_complete
#print axioms MadWatcher.r1_genesis_small_no_flag
#print axioms MadWatcher.r1_code_eq_spec_above_floor
#print axioms MadWatcher.r1_below_floor_diverges
