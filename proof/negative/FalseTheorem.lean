/-
  NEGATIVE CONTROL — this file MUST FAIL to compile.
  If `lean negative/FalseTheorem.lean` ever exits 0, the kernel check
  in this lane is broken and no theorem in MadProof.lean means anything.
  It is deliberately NOT part of the Lake build.
-/

theorem trivially_true : 1 + 1 = 2 := by decide

theorem false_theorem : 1 + 1 = 3 := by decide

theorem false_gate_claim : False := by
  exact absurd rfl (by decide)
