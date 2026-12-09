# Proof-carrying stamp — `mad-proof-object-v1` (design, staged 2026-12-09)

A proof object that rides **beside** the 2050 Stamp v3 `proof` field, so any
reader can re-check MAD's gate theorem in **one read**: fetch the source,
hash it, run the kernel, compare axioms. No trust in MAD's say-so — the
kernel decides, the sha256 binds which source was decided about.

## Where it sits

2050 Stamp v3 stamp object (gate.py `Gate.stamp`) gains one sibling field.
Existing fields unchanged; old verifiers ignore it, new verifiers require it
for the PRESENTATION rung:

```json
{
  "stamp_id": "stamp_…",
  "subject": "…", "grade": { "…": "…" },
  "payee": "0x…", "amount": "5", "chain": "arbitrum",
  "issued_at": "…Z", "expires_at": "…Z", "ttl_days": 90,
  "key_id": "…", "key_epoch": 0,
  "algorithms": { "classical": "ECDSA-secp256k1 …", "pq": "ML-DSA-65 …" },
  "anchor": { "chain": "arbitrum", "block": null },
  "revocation": { "status": "not-revoked" },
  "proof": { "type": "mad-stamp-proof-v1-dual-sign-test",
             "canonical_sha256": "…", "bound_fields": ["…"] },
  "proof_object": { "type": "mad-proof-object-v1", "…": "this document" },
  "signatures": { "ecdsa": { "…": "…" }, "ml_dsa": { "…": "…" } }
}
```

**Binding rule:** `signatures` are computed over the canonical JSON of the
stamp **including** `proof_object` (gate.py already signs everything except
`signatures` itself), so swapping the proof object after issue breaks both
legs — the same tamper path proven in `MadGate.ecdsa_leg_false_denies` /
`ml_dsa_leg_false_denies`. The proof object additionally names the stamp's
`proof.canonical_sha256` it was issued beside, so a proof object lifted
from another stamp is detectable even before signature checks.

## Format

| field | meaning |
|---|---|
| `type` | `"mad-proof-object-v1"` |
| `theorem.name` | fully-qualified Lean name, e.g. `MadGate.allow_implies_all` |
| `theorem.statement_lean` | exact statement text as in source (human-auditable) |
| `theorem.statement_plain` | one-sentence plain-language claim |
| `theorem.covers` | stamp/gate fields the theorem speaks about |
| `theorem.does_not_cover` | named assumptions/gaps (e.g. `SigLegsAssumption`) |
| `proof.source_file` | file name of the `.lean` source |
| `proof.source_sha256` | sha256 of the exact source bytes — the binding |
| `proof.source_lines` | line count (sanity, not security) |
| `proof.proof_term` | where the proof lives: in-source tactic proof, kernel-checked at build; `.olean` is a cache, never trusted — always rebuild from source |
| `proof.axioms` | exact `#print axioms` output list; whitelist = `propext`, `Classical.choice`, `Quot.sound`, or empty. Anything else (esp. `sorryAx`) = DENY |
| `proof.incomplete_proofs` | must be `false`; checker greps source for the banned tokens |
| `kernel.name` / `kernel.version` / `kernel.commit` | `Lean 4` / `4.15.0` / `11651562caae` |
| `kernel.toolchain` | elan pin, e.g. `leanprover/lean4:v4.15.0` |
| `kernel.license` | `Apache-2.0` |
| `checker.command` | one-read re-check command (below) |
| `checker.negative_control` | false-theorem file that MUST fail; if it compiles, the checker is broken and the proof object is void |
| `checker.expected` | exit 0, axioms subset of whitelist, negative control rejected |
| `binding.stamp_canonical_sha256` | `proof.canonical_sha256` of the stamp this rides beside (`null` only in the staged example, which has no live stamp) |
| `binding.key_id` / `binding.key_epoch` | must equal the stamp's; mismatch = DENY (same rule as `MadGate.key_mismatch_denies`) |
| `issued_at` / `expires_at` | proof object dies with its stamp (90-day clock); a kernel-version revocation (soundness bug in pinned Lean) voids it early via the revocation list beside `agent.json` |

## One-read re-check (what the reader runs)

```bash
# 1. source must hash to the bound value — else stop, DENY
sha256sum MadProof.lean        # == proof.source_sha256
# 2. pinned kernel re-checks every theorem + prints axioms,
#    trivial theorem passes, false theorem is REJECTED
./check.sh                     # exit 0 + "ALL CHECKS PASS" required
# 3. read theorem.statement_lean with human eyes:
#    a kernel proof of the WRONG statement proves nothing.
```

Trust model, named: the **kernel + statement** are the trusted base.
sha256 binds the source; the pinned toolchain binds the kernel version;
the axiom whitelist binds the logic; the dual signatures bind the proof
object to this stamp/payee/amount/chain. What is NOT trusted: MAD, the
`.olean`, the build machine, this document.

## Worked example

`proof-stamp-example.json` — real sha256 of the lane-2 source
(`MadProof.lean`, 657 lines, 40 theorems), real kernel pin, real axiom
list from the 2026-12-09 build. `binding.stamp_canonical_sha256` is
`null` because the example is staged beside no live stamp; production
issuance fills it and dual-signs the whole stamp including this object.
