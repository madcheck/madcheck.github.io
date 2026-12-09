# MAD PROOF — extraction + conformance (Build #6 lane 3, 2026-12-09)

Closes the Build #5 "model-only" gap as far as honestly possible:
the Lean gate kernel now **runs** as a native executable, and it was
conformance-tested against the real Python `Gate.verify` on **13,028
cases**. In-domain: **zero divergence**. Out-of-domain: **11 named
divergences**, each with a minimal repro (below). TEST KEYS ONLY
throughout; production PQ secret never read; no spends/sends/posts.

## 1. Extraction path

- `MadProof.lean` is **unchanged**: sha256
  `ac2f1311f164d94ff0490b9683a64442587d3030121a30e117393fdef75019f4`
  (40 theorems; `./check.sh` re-run after this lane: ALL CHECKS PASS,
  axioms ⊆ {propext, Classical.choice, Quot.sound}, no sorryAx).
- `Main.lean` (sha256 `422fb4c4…a48854932`) adds **I/O only**: parse a
  20-field TSV line into `MadGate.Stamp`/`MadGate.GateCtx`, print
  `status<TAB>decision` from `MadGate.verify`/`verifyDecision`.
  No decision logic lives outside the proven model.
- `lakefile.toml` gained a `[[lean_exe]] gate-decider` target.
  Build: `lake build gate-decider` (Lean → C → native exe, log shows
  `Built Main:c.o`), then `cp .lake/build/bin/gate-decider ./gate-decider`.
- Binary: `gate-decider`, 7,085,520 bytes, sha256
  `e648df96cda0b9c77605901377200175f0a977d055c434dcababd0291df876eb`.
  Rebuilds need not be bit-identical; the **source** hashes are the binding.
- Speed: 11,000 cases in 0.28s (batch stdin). `--example` → `valid ALLOW`.
- Protocol fields (in order): wellFormed, keyEpoch, trustedEpoch, keyId,
  trustedKeyId, stampId, revokedStampIds (csv|-), revokedKeyIds (csv|-),
  signerAvailable, ecdsaValid, mlDsaValid, expiresParseable, now,
  expiresAt, payee, amount (Nat minor units), chain, expectedPayee|-,
  expectedAmount|-, expectedChain|-. Status strings are gate.py's exact
  strings. String fields must be tab-free, csv fields comma-free
  (harness asserts its alphabet).

## 2. Conformance corpus (seed 20261209, `conformance.py`)

Receipts: `receipts/conformance-summary.json` (sha256 `09aefd74…`),
`receipts/conformance-run.log`, `receipts/conformance-divergences.jsonl`
(11 lines, all corpus C). Re-run:
`~/workspace/mad-watch/venv/bin/python conformance.py --n-real 11000 --n-abstract 2000`
(~5–6 min wall under load; Python real-crypto leg dominates. Note: a
re-run rewrites the summary — new pool stamp ids/timings — so regenerate
the proof example after it, §3.)

### Corpus A — real crypto, 11,000 cases, ZERO divergence
Pool of 18 stamps really dual-signed by `Gate.stamp` (16 epoch-0 +
2 epoch-1; varied payee/amount/chain/issued), mutated per case, 35%
stacked with a second independent insult (precedence testing).
`Gate.verify` runs **unstubbed**: real ECDSA-secp256k1 + ML-DSA-65
verification on every case reaching it (313.2s wall, 4 workers).
Lean leg inputs are **predicted from construction** (unmutated = both
true; payload mutation = both false; one-leg corruption = that leg
false), never copied from Python's answer; predicted legs also checked
against Python's reported legs: **0 leg divergences**.

Primary categories: valid 1157, tamper-payload 1375, tamper-ecdsa-sig
580, tamper-mldsa-sig 542, tamper-both-sig 324, sig-fingerprint 346,
sig-alg-or-delete 320, sig-noeffect 354 (e.g. embedded public_key edit
— Python checks only the fingerprint field, Lean agrees),
binding-payee 535 / amount 568 / chain 433 / multi 357, malformed 791,
epoch-mismatch 570, key-mismatch 542, revoked-stamp 539, revoked-key
469, stale-boundary 770, fresh-boundary 428.
Status counts identical both sides: valid 1522, tampered 3325,
binding-mismatch 1397, revoked 1466, epoch-mismatch 954,
key-mismatch 828, malformed 791, stale 717.

### Corpus B — abstract boundary, 2,000 cases, ZERO divergence
`pq.dual_verify` stubbed at the model's named `SigLegsAssumption`
boundary (both/ecdsa-only/ml-only/neither/unavailable =
699/320/297/409/275), everything else random. Covers what A cannot
reach without forging: signer-unavailable precedence (132 cases),
unparseable-expiry with valid legs. **Proves nothing about crypto**;
labeled as such everywhere. Statuses identical both sides
(valid 72, tampered 459, unavailable 132, revoked 313,
epoch-mismatch 372, key-mismatch 232, malformed 200, stale 152,
binding-mismatch 68).

### Corpus C — edge probes, 28 cases, 11 divergences (the named boundary)
Deterministic probes at/just outside the modeled domain; several forged
with the TEST keys so signatures are genuinely valid over the weird
payload. 17 agree (incl. amount `"5.00"`/`"5e0"`/`" 5 "` expected
normalization, garbage expiry → malformed, offset expiry, string epoch,
int payee coercion, leg-not-dict, empty signatures, chain case,
missing/None amount unpinned, now==expires → stale, expires−1s →
valid, epoch-before-revoked precedence, bytes key_id).
The 11 divergences, minimal repro = probe in `conformance.py:gen_probes`
+ its line in `receipts/conformance-divergences.jsonl`:

| probe | Python | Lean | root cause |
|---|---|---|---|
| C01 expected_amount `"abc"` | binding-mismatch | valid | `_amount_str`→None mismatches any stamp amount; model `none`=unchecked |
| C02 expected_amount `"0"` | binding-mismatch | valid | non-positive → None, same path |
| C03 expected_amount `"-5"` | binding-mismatch | valid | same |
| C28 expected_amount `"nan"` | **CRASH** InvalidOperation | valid | `Decimal('nan') <= 0` raises inside `_amount_str`, uncaught in verify |
| C07 forged stamp amount `"5.00"`, expected `"5"` | binding-mismatch | valid | verify compares raw stamp string; normalization is an issuer invariant verify does not enforce; model compares Nat equality |
| C27 forged amount `"5.004"`, expected `"5.005"` | binding-mismatch | valid | cents abstraction collapses sub-cent amounts; model Nat minor units have a fixed scale, Decimal does not |
| C09 forged naive `expires_at` (no tz) | **CRASH** TypeError | valid | parse succeeds, aware `now >=` naive `expires` raises, uncaught |
| C14 forged `stamp_id` = list | **CRASH** TypeError | valid | unhashable id in revocation-set lookup |
| C16 `now` naive datetime | **CRASH** TypeError | valid | caller-input domain; model `now` is epoch Nat |
| C17 `now` string | **CRASH** TypeError | valid | same |
| C12 forged `key_epoch` 0.0 | valid | epoch-mismatch | Python `0.0 == 0` passes epoch check (sigs genuinely valid); int-only abstraction maps float to sentinel |

Direction of risk, stated plainly: C01–C03/C07/C27 Python DENYs where
the model ALLOWs (model is the permissive side — a caller relying on
the theorem alone would over-allow unparseable/zero/negative expected
amounts and non-normalized stamp amounts). C12 is the reverse (Python
ALLOWs a float-epoch stamp the model rejects). C09/C14/C16/C17/C28 are
Python crashes (fail-closed by accident, but a crash, not a DENY
verdict — callers must not treat exception as ALLOW; the HTTP layer's
behavior on these is outside this lane).

## 3. Proof-object v1 worked example (real TEST stamp)

`proof-object-worked-example.json` (20,872 bytes, sha256 `2cb4e1b9…`),
built by `make_proof_example.py`, checked by `check_proof_example.py`
(**ALL CHECKS PASS**, 17 checks):

- Real stamp from `Gate.stamp`: subject `upoch-settle-fix`,
  stamp_id `stamp_test_71be5dd27bac6fed`, payee `0xpayee`, amount `5`,
  chain `arbitrum`, mock payment, TEST keys.
- `proof_object` inserted as sibling field, then the whole stamp minus
  signatures **re-dual-signed** (TEST keys) — swapping the proof object
  breaks both legs: checker proves tampered-theorem-name → `tampered`
  (legs false/false), intact stamp → `valid` (legs true/true),
  wrong amount → `binding-mismatch`, Lean decider → `valid/ALLOW`.
- Hashes recomputed by the checker, all match:
  binding.stamp_canonical_sha256 =
  `f74699a29868415e22d9da11443d50dd5192fe763aaec05569fdf5491c9cfd56`
  (= stamp.proof.canonical_sha256, itself recomputed from the pre-proof
  payload); canonical stamp-minus-signatures sha256 =
  `eb546309a513f4133642ca135c8c86d940c83b847aba36fce03be3dd80f304fa`;
  MadProof.lean `ac2f1311…`, Main.lean `422fb4c4…`, binary `e648df96…`,
  conformance summary `09aefd74…` (cited inside the proof object with
  A/B/C counts). Checker command:
  `cd ~/workspace/mad-proof && ~/workspace/mad-watch/venv/bin/python check_proof_example.py`
  plus `./check.sh` for the kernel re-check.

## 4. What remains unproven — exactly

1. **Cryptography** (`SigLegsAssumption`): ECDSA-secp256k1, ML-DSA-65/87
   (FIPS 204), keccak/canonical-JSON hashing, key pinning/fingerprints,
   and the libraries implementing them (dilithium-py, eth-keys) are
   assumed, not proven. Corpus A shows the wiring behaves as predicted
   on 11,000 cases; that is testing, not proof. TEST keys are public —
   forgeable by design; no production authenticity is claimed anywhere.
2. **Extraction trust**: Lean→C compiler, C compiler/linker, and the
   Lean runtime are trusted, not verified. The theorems are about
   `MadGate.verify` as a Lean function; that the compiled binary
   computes the same function is supported by 13,000 conformance cases
   and the kernel check, not by a compiler-correctness proof. `Main.lean`
   I/O parsing is unproven code (a parser bug could misread inputs;
   the TSV alphabet restriction is a harness assertion, not a proof).
3. **Python runtime/code**: `gate.py`/`pq.py` are not proven and not
   generated from the model. Agreement is empirical (corpora A+B) inside
   the modeled domain (string fields, integer epochs, cent-exact
   normalized amounts, tz-aware times, hashable ids). Outside it, the
   11 corpus-C divergences are the known boundary; there may be more
   unprobed Python quirks (e.g. other Decimal/datetime coercions,
   duplicate-key JSON at the HTTP layer, corpus/grade aggregation in
   `check`, which the model covers only on the exact-claim path).
4. **Abstraction mapping**: Python-case → Lean-input translation
   (cents scaling, epoch seconds, sentinel values, leg prediction) is
   hand-written in `conformance.py` and trusted; a mapping bug could
   mask a real divergence. Mitigations: leg inputs predicted, not
   copied; status strings compared exactly; probes deliberately break
   the mapping's assumptions and are reported, not hidden.
5. **Kernel/statement TCB**: Lean 4.15.0 kernel + the statements meaning
   what a reader thinks they mean. Negative control + axiom whitelist +
   sha256 pins bound this; they do not eliminate it.
6. **Not modeled at all** (unchanged from Build #5): payment, anchor,
   revocation-list publication, clock trust, author-history aggregation,
   watcher float/scaling/RPC trust (R1 theorems are model-vs-spec/code-rule,
   no extraction/conformance for the watcher in this lane).

Net position vs Build #5: "model only, no extraction" is closed for the
gate decision function — the proven function now runs, and Python agrees
with it on every in-domain case thrown at it, with the out-of-domain
boundary enumerated instead of assumed. What would close the rest:
generate `gate.py`'s decision logic from the model (or verify the Python),
prove the canonical-payload binding (field tamper ⇒ leg false) over a
hash abstraction, and fix-or-model the corpus-C crashes/coercions in
gate.py (naive-datetime, unhashable id, NaN amount, float epoch,
non-normalized stamp amount) — those are gate.py bugs/gaps this lane
found, named here, not fixed here (lane scope: proof, not gate edits).
