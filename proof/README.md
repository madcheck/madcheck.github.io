# MAD proof terms — published, kernel-checked, re-checkable in one command

The proof terms are in this package. Not a claim about proofs, not a
screenshot of a green check: the Lean source, the compiled `.olean`
artifacts, and a plain-text export of every theorem's kernel proof term,
hash-bound by `SHA256SUMS`, with a checker that rebuilds everything from
source and fails if one byte was tampered with.

```bash
./verify.sh    # exit 0 = ALL CHECKS PASS
```

Only prerequisite: the pinned Lean toolchain
(`leanprover/lean4:v4.15.0`, see `lean-toolchain`). If it is missing,
`verify.sh` prints the one install command and exits 2 — that toolchain
fetch is the only network step; verification itself needs no network and
no dependencies (core Lean only, no Mathlib, `lake-manifest.json` has
zero packages).

## What is proven (40 theorems, `MadProof.lean`)

A formal model of the MAD gate's stamp-verification decision and the
watcher R1 mint rule, kernel-checked by Lean 4.15.0. Headline results:

- **Sound + complete ALLOW characterization** (`MadGate.allow_iff`,
  `verify_eq_valid_iff`): the gate ALLOWs **iff** the stamp is
  well-formed, key epoch and key id are the trusted ones, stamp and key
  are unrevoked, the signer is available, **both** signature legs are
  valid, expiry is parseable and in the future (`now < expiresAt`), and
  binding matches every pinned payee/amount/chain. No condition is
  droppable and none is missing.
- **Every refusal path denies**: one bad signature leg
  (`ecdsa_leg_false_denies`, `ml_dsa_leg_false_denies`), payee / amount /
  chain mismatch (exact amount — off by one minor unit denies), expired
  (boundary exact: at the expiry second the stamp is already void),
  revoked stamp, revoked key, malformed, epoch/key mismatch, signer
  unavailable (fail-closed), unparseable expiry. DENY is the only
  alternative to ALLOW (`deny_iff_not_allow`) — no third silent state.
- **90-day TTL** (`ttl_is_90_days` = 7,776,000 s,
  `fresh_iff_before_expiry`) and the grade-check rule
  (`check_allow_iff_pass_or_confirmed`; unknown or FAIL denies).
- **Watcher R1** (`MadWatcher.r1_iff` / `r1_sound` / `r1_complete`):
  flag iff supply at least doubles (genesis `old = 0` handled
  explicitly) or mint ≥ 1,000,000, including exact-boundary theorems and
  a kernel-checked witness of where the deployed code rule deliberately
  diverges below its 10,000 prior-supply floor
  (`r1_below_floor_diverges`).
- Concrete `decide`-checked examples: valid stamp ALLOWs; tampered
  amount, expiry instant, and single-leg variants DENY.

Axiom audit (printed at build, `artifacts/axioms.txt`): every audited
theorem depends only on Lean's standard three axioms — `propext`,
`Classical.choice`, `Quot.sound` — or a subset, or none. No `sorryAx`;
no `sorry` / `admit` / `native_decide` anywhere in the sources
(`verify.sh` greps for them).

## What is assumed — honest scope

Read this before citing the proofs. The theorems are about the **model**
in `MadProof.lean`. Specifically:

1. **Cryptography is assumed, not proven.** `ecdsaValid` / `mlDsaValid`
   are boolean *inputs* (the named `SigLegsAssumption` in source)
   standing for the real verifier's per-leg verdicts. Nothing here
   proves ECDSA-secp256k1, ML-DSA (FIPS 204), canonical-JSON hashing,
   key pinning/fingerprints, or key custody. The proven statement is:
   *if* both leg verdicts are what the verifier computes, *then* ALLOW
   means exactly the condition list above.
2. **The Python implementation is conformance-tested, not proven.**
   `Main.lean` compiles the proven `MadGate.verify` to a native
   `gate-decider` executable (I/O only; no decision logic outside the
   model). Agreement between that extracted decider and the Python gate
   was tested on 13,028 cases (seed 20261209): 11,000 real-crypto cases
   and 2,000 abstract-boundary cases with zero divergence, plus 28 edge
   probes with 11 named divergences at the model boundary (amount
   Decimal normalization/sub-cent, datetime/type-coercion quirks).
   Record: `examples/EXTRACTION-CONFORMANCE.md`,
   `receipts/conformance-summary.json`. That is testing evidence, not a
   refinement proof; if the Python drifts from the model, the theorems
   still hold about the model and say nothing about the drifted code.
3. **Not modeled:** amount Decimal normalization and positivity,
   ISO-8601 parsing/timezones/clock trust, author-history aggregation
   in the grade check (exact-claim path only), payment, anchoring,
   revocation-list publication, watcher float/decimal scaling and
   per-tick event aggregation, RPC trust.
4. **Trusted base:** the Lean 4.15.0 kernel and the correctness of the
   theorem *statements* as a model of the intended policy. A kernel
   proof of the wrong statement proves nothing — read the statements.
   The negative control (`negative/FalseTheorem.lean`, `1 + 1 = 3`,
   must be rejected) and the axiom whitelist bound this risk; they do
   not eliminate it.
5. **Artifacts are caches, never trusted.** `artifacts/*.olean` and
   `artifacts/proof-terms.txt` are published so anyone can inspect the
   actual proof terms; `verify.sh` deletes the build directory,
   rebuilds from source, and requires the regenerated proof-term export
   to match byte for byte. (On the reference platform the rebuilt
   `MadProof.olean` is also byte-identical to the shipped one; the
   checker reports this and warns rather than fails on other platforms,
   where build variance is possible — the source hash is the binding.)
6. **The example stamp is a TEST stamp.** `examples/
   proof-object-worked-example.json` is bound to a stamp dual-signed
   with public TEST keys (`TEST-NOT-PRODUCTION…`), forgeable by design.
   It proves the proof-object binding format and wiring, not production
   issuance. Its `extraction.binary_sha256` records the historical
   decider binary from the conformance run; rebuilds need not be
   bit-identical and that binary is not shipped — source hashes are the
   binding. Format spec: `examples/proof-stamp-format.md`.

## Package contents

| path | what |
|---|---|
| `MadProof.lean` | the proof: model + 40 theorems (657 lines) |
| `Main.lean` | extracted `gate-decider` I/O shell (no decision logic) |
| `ExportProofTerms.lean` | regenerates the proof-term export (`#print` × 40) |
| `artifacts/proof-terms.txt` | exported kernel proof term of every theorem |
| `artifacts/MadProof.olean`, `artifacts/Main.olean` | compiled artifacts (caches; rebuild, don't trust) |
| `artifacts/axioms.txt` | `#print axioms` output from the reference build |
| `lean-toolchain`, `lakefile.toml`, `lake-manifest.json` | toolchain pin (`leanprover/lean4:v4.15.0`), build def, zero dependencies |
| `verify.sh` | one-command checker (manifest, controls, clean rebuild, axioms, proof-term regeneration, proof-object hashes) |
| `negative/Trivial.lean`, `negative/FalseTheorem.lean` | positive / negative controls |
| `examples/proof-object-worked-example.json` | `mad-proof-object-v1` bound to a TEST stamp |
| `examples/proof-stamp-format.md` | proof-object format and binding rules |
| `examples/EXTRACTION-CONFORMANCE.md`, `receipts/conformance-summary.json` | extraction + 13,028-case conformance record |
| `SHA256SUMS` | sha256 of every file above (itself excluded — get its hash from wherever you got this package; a manifest cannot vouch for itself) |
| `LICENSE` | Apache-2.0 terms for this package |

## License

Apache License 2.0 — use, reproduce, and distribute under the terms in
`LICENSE`; no warranty. The Lean toolchain is a separate Apache-2.0 work
and is not included.

fix it take it down or stand behind it — the terms are published, run
the checker.
