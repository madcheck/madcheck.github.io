/-- Positive control: trivial theorem kernel-checks. -/
theorem trivially_true : 1 + 1 = 2 := by decide

theorem trivial_implication (p : Prop) : p → p := fun h => h

#print axioms trivially_true
