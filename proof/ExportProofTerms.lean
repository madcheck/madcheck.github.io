/-
  Regenerates artifacts/proof-terms.txt: the kernel proof term of every
  theorem in MadProof.lean, printed by Lean itself (`#print`).
  Run via ./verify.sh, or manually after `lake build`:
    LEAN_PATH=.lake/build/lib lean ExportProofTerms.lean
  The output is a human/machine-readable export for inspection and diffing.
  It is NOT trusted on its own: verify.sh rebuilds from source and requires
  the regenerated export to match the shipped one byte for byte.
-/
import MadProof

#print MadGate.bindingOkB_eq_true_iff
#print MadGate.verify_eq_valid_iff
#print MadGate.allow_iff
#print MadGate.allow_implies_all
#print MadGate.all_conditions_allow
#print MadGate.deny_iff_not_allow
#print MadGate.ecdsa_leg_false_denies
#print MadGate.ml_dsa_leg_false_denies
#print MadGate.payee_mismatch_denies
#print MadGate.amount_mismatch_denies
#print MadGate.chain_mismatch_denies
#print MadGate.expired_denies
#print MadGate.revoked_stamp_denies
#print MadGate.revoked_key_denies
#print MadGate.malformed_denies
#print MadGate.epoch_mismatch_denies
#print MadGate.key_mismatch_denies
#print MadGate.signer_unavailable_denies
#print MadGate.unparseable_expiry_denies
#print MadGate.ttl_is_90_days
#print MadGate.fresh_iff_before_expiry
#print MadGate.check_allow_iff_pass_or_confirmed
#print MadGate.check_unknown_denies
#print MadGate.check_fail_denies
#print MadGate.example_allows
#print MadGate.example_tampered_amount_denies
#print MadGate.example_expired_denies
#print MadGate.example_one_leg_denies
#print MadWatcher.r1_iff
#print MadWatcher.r1_sound
#print MadWatcher.r1_complete
#print MadWatcher.r1_genesis_small_no_flag
#print MadWatcher.r1_genesis_big_flags
#print MadWatcher.r1_exact_double_flags
#print MadWatcher.r1_just_below_double_no_flag
#print MadWatcher.r1_abs_boundary
#print MadWatcher.r1_code_iff
#print MadWatcher.r1_code_eq_spec_above_floor
#print MadWatcher.r1_below_floor_diverges
#print MadWatcher.r1_code_genesis
