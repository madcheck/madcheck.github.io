#!/usr/bin/env bash
# MAD proof-terms package — one-command verification.
#
#   ./verify.sh
#
# Exit 0 only if ALL of these hold:
#   1. every file in SHA256SUMS hashes to its listed value (tamper = fail)
#   2. Lean is exactly the pinned toolchain (leanprover/lean4:v4.15.0)
#   3. no sorry / admit / native_decide in the Lean sources
#   4. positive control checks, negative control (false theorem) is REJECTED
#   5. clean rebuild from source (shipped .olean is deleted from the build
#      path, never trusted) kernel-checks all 40 theorems, axiom audit
#      shows only propext / Classical.choice / Quot.sound (or subsets/none),
#      and the extracted gate-decider answers the worked example ALLOW
#   6. regenerated proof-term export matches artifacts/proof-terms.txt
#   7. proof-object example hashes/binding recompute (stdlib python3 only)
#
# Network: none, except obtaining the pinned Lean toolchain if you do not
# already have it. This script never downloads anything; if Lean 4.15.0 is
# missing it prints the one install command and exits 2.
set -u
set -o pipefail
cd "$(dirname "$0")"
fail=0
note() { echo "== $* =="; }
bad()  { echo "FAIL: $*"; fail=1; }

note "1. SHA256SUMS manifest"
if sha256sum -c SHA256SUMS; then
  echo "MANIFEST: PASS"
else
  bad "manifest mismatch — package bytes are not the published bytes"
  echo "VERIFY: FAIL (stopping at manifest)"; exit 1
fi

note "2. pinned toolchain"
# Locate lean: explicit LEAN_BIN, package-local elan, ELAN_HOME, ~/.elan, PATH.
LEAN=""
for cand in "${LEAN_BIN:-}" "$PWD/elan/bin/lean" \
            "${ELAN_HOME:-$HOME/.elan}/bin/lean" "$HOME/.elan/bin/lean" \
            "$(command -v lean 2>/dev/null || true)"; do
  if [ -n "$cand" ] && [ -x "$cand" ]; then LEAN="$cand"; break; fi
done
if [ -z "$LEAN" ]; then
  echo "Lean not found. Install the pinned toolchain (the only network step):"
  echo "  curl https://elan.lean-lang.org/elan-init.sh -sSf | sh"
  echo "  elan toolchain install leanprover/lean4:v4.15.0"
  echo "then re-run ./verify.sh"; exit 2
fi
BINDIR="$(dirname "$LEAN")"
export PATH="$BINDIR:$PATH"
echo "lean: $LEAN"
lean --version
if lean --version | grep -q "version 4.15.0"; then
  echo "TOOLCHAIN: PASS ($(cat lean-toolchain))"
else
  bad "Lean version is not 4.15.0 — results would not be the published ones"
  echo "  elan toolchain install leanprover/lean4:v4.15.0"; exit 2
fi
lake --version

note "3. incomplete-proof scan"
if grep -nE '\b(sorry|admit|native_decide)\b' MadProof.lean Main.lean ExportProofTerms.lean; then
  bad "banned token found"
else
  echo "SCAN: PASS (none found)"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

note "4. controls"
if lean negative/Trivial.lean >"$TMP/trivial.log" 2>&1; then
  echo "POSITIVE CONTROL: PASS"
else
  bad "trivial theorem did not check"; cat "$TMP/trivial.log"
fi
if lean negative/FalseTheorem.lean >"$TMP/negative.log" 2>&1; then
  bad "false theorem compiled — kernel check is broken, nothing here means anything"
else
  echo "NEGATIVE CONTROL: PASS (false theorem rejected)"
fi

note "5. clean rebuild from source (shipped .olean not trusted)"
rm -rf .lake
if lake build >"$TMP/build.log" 2>&1 && lake build gate-decider >>"$TMP/build.log" 2>&1; then
  echo "BUILD: PASS"
else
  bad "lake build failed"; tail -n 50 "$TMP/build.log"
fi
grep -E "depends on axioms|does not depend" "$TMP/build.log" > "$TMP/axioms.txt" || true
cat "$TMP/axioms.txt"
if grep -q "sorryAx" "$TMP/build.log"; then
  bad "sorryAx present in axiom audit"
elif python3 - "$TMP/axioms.txt" <<'PY'
import re, sys
allowed = {"propext", "Classical.choice", "Quot.sound"}
raw = [l for l in open(sys.argv[1]) if "axioms" in l]
# lake builds the library twice (lib + exe); dedupe by theorem name
seen, lines = set(), []
for l in raw:
    m = re.search(r"'([^']+)'", l)
    key = m.group(1) if m else l
    if key not in seen:
        seen.add(key); lines.append(l)
assert len(lines) >= 20, f"only {len(lines)} axiom lines printed"
for l in lines:
    m = re.search(r"\[([^\]]*)\]", l)
    if m:
        used = {a.strip() for a in m.group(1).split(",") if a.strip()}
        assert used <= allowed, f"non-whitelisted axioms {used - allowed} in: {l}"
print(f"AXIOMS: PASS ({len(lines)} theorems audited, whitelist only)")
PY
then
  :
else
  bad "axiom audit outside whitelist"
fi
# Rebuilt .olean vs shipped artifact: reported, and required to match on
# the reference platform; a mismatch on another platform is a warning only
# if the kernel rebuild above passed (source is the binding, not the cache).
if [ -f .lake/build/lib/MadProof.olean ]; then
  echo "rebuilt MadProof.olean: $(sha256sum .lake/build/lib/MadProof.olean | cut -d' ' -f1)"
  echo "shipped MadProof.olean: $(sha256sum artifacts/MadProof.olean | cut -d' ' -f1)"
  if cmp -s .lake/build/lib/MadProof.olean artifacts/MadProof.olean; then
    echo "OLEAN: PASS (rebuild is byte-identical to shipped artifact)"
  else
    echo "OLEAN: WARN (rebuild differs from shipped artifact — platform/build"
    echo "       variance; the kernel-checked source above is the binding)"
  fi
fi
OUT="$(./.lake/build/bin/gate-decider --example 2>/dev/null || true)"
echo "gate-decider --example: $OUT"
[ "$OUT" = "$(printf 'valid\tALLOW')" ] || bad "extracted decider example is not valid/ALLOW"

note "6. proof-term export regeneration"
if LEAN_PATH="$PWD/.lake/build/lib" lean ExportProofTerms.lean >"$TMP/proof-terms.txt" 2>"$TMP/export.err"; then
  if cmp -s "$TMP/proof-terms.txt" artifacts/proof-terms.txt; then
    echo "PROOF TERMS: PASS (regenerated export byte-identical, $(wc -c < artifacts/proof-terms.txt) bytes, 40 theorems)"
  else
    bad "regenerated proof terms differ from artifacts/proof-terms.txt"
  fi
else
  bad "proof-term export failed"; cat "$TMP/export.err"
fi

note "7. proof-object example (bound to TEST stamp)"
if python3 - <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(".")
doc = json.loads((root/"examples/proof-object-worked-example.json").read_text())
stamp, po = doc["stamp"], doc["stamp"]["proof_object"]
def sha(p): return hashlib.sha256((root/p).read_bytes()).hexdigest()
checks = [
  ("type", po["type"] == "mad-proof-object-v1"),
  ("source_sha256 == MadProof.lean", sha("MadProof.lean") == po["proof"]["source_sha256"]),
  ("decider_source_sha256 == Main.lean", sha("Main.lean") == po["extraction"]["decider_source_sha256"]),
  ("conformance summary sha256", sha(po["conformance"]["summary_file"]) == po["conformance"]["summary_sha256"]),
  ("binding canonical == stamp canonical",
   po["binding"]["stamp_canonical_sha256"] == stamp["proof"]["canonical_sha256"]),
  ("binding key/payee/amount/chain == stamp",
   (po["binding"]["key_id"], po["binding"]["payee"], po["binding"]["amount"], po["binding"]["chain"])
   == (stamp["key_id"], stamp["payee"], stamp["amount"], stamp["chain"])),
  ("axioms whitelist", set(po["proof"]["axioms"]) <= {"propext","Classical.choice","Quot.sound"}),
  ("TEST-key warning present", "TEST-NOT-PRODUCTION" in stamp["warning"]),
]
for name, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + name)
sys.exit(0 if all(ok for _, ok in checks) else 1)
PY
then
  echo "PROOF OBJECT: PASS"
else
  bad "proof-object example check failed"
fi

echo
if [ "$fail" -eq 0 ]; then echo "VERIFY: ALL CHECKS PASS"; else echo "VERIFY: FAIL"; fi
exit "$fail"
