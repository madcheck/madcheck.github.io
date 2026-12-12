#!/usr/bin/env python3
"""2050 Twin Seal — PUBLIC verifier. Self-contained, no MAD code needed.

Run it from anywhere, against the LIVE doors, with nothing but Python
and two pip packages. It proves, from first principles, that the Twin
Seal stamp at https://madcheck.xyz/stamp/twin-seal.json is ACTIVE:

  1. The stamp body is exactly the 11-key v1 schema, in its validity window.
  2. The body's sha256 matches the body's own body_sha256 field AND the
     canonical bytes both legs signed (recomputed here, not trusted).
  3. BOTH legs verify over those exact canonical bytes:
       Verdict: ML-DSA-87 (lattice, CNSA 2.0 leg), key verdict-pq-87-1
       MAD:     SLH-DSA-SHAKE-256s (hash-based backup), key mad-slh-1
     The public keys are PINNED below, by sha256 — they come from THIS
     script, not from the document being verified. A document that pins
     its own keys proves nothing.
  4. The LIVE revocation door (madcheck.xyz/stamp/revocation.json) is
     fetched fresh on EVERY run (Cache-Control: no-cache, no local cache,
     no fallback copy) and is clean for this stamp, epoch, and both keys.
     Unreadable revocation = NOT ACTIVE, fail closed.
  5. (Optional, on by default) the Verdict door's copy of the stamp has
     the same body_sha256. A disagreement is FAIL, never silently ignored.

Usage:
    pip install dilithium-py pyspx
    python3 twin-seal-verify-public.py
    python3 twin-seal-verify-public.py --stamp-file ./twin-seal.json
    python3 twin-seal-verify-public.py --no-verdict-door --json

Exit codes: 0 = ACTIVE, 1 = INVALID / FAIL, 2 = UNKNOWN (a read failed
or a key is unpinned — the check did not complete, never a pass).

Dependencies: dilithium-py (ML-DSA-87), pyspx (SLH-DSA-SHAKE-256s).
Python 3.10+. No network access except the two door fetches below.
No secrets, no wallet, no signing — verification only.
"""
import argparse, hashlib, json, math, re, sys, threading, urllib.request
from datetime import datetime, timezone

# ---------------------------------------------------------------- pins
# Pinned OUTSIDE the document. Verdict pin cross-checked against
# DEADLINE M-001174 and Verdict's own door (verdict.agentshield.win);
# MAD pin cross-checked against madcheck.xyz/stamp/public-key-87.json
# lineage and the genesis build record. If either pin ever changes,
# the seal is a NEW seal and this script must be re-issued, not edited
# in place by a stranger.
PINNED = {
    "verdict": {"key_id": "verdict-pq-87-1",
                "pk_sha256": "32e55dbd4f6b634a5a5a0aeb429c12c1d80a569da9ba381723a8dd9a0db031e5", "pk_sha384": "c7f27c9a783b5de4d73a44c5e892b909c7da0bab8f22ee0ebfe3a69c951baf6f2c9855c3b52e0379bccbca5deb4b0f48"},
    "mad": {"key_id": "mad-slh-1",
            "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b", "pk_sha384": "0bcb15fbb449fac2da7bb840f252bbb60a1a9b12d82aef86d27dd149bfed6c69eb35d9f025598fdf38ff497ab0cd7176"},
}
LEGS = {
    "verdict": {"alg": "ML-DSA-87", "pk_bytes": 2592, "sig_bytes": 4627},
    "mad": {"alg": "SLH-DSA-SHAKE-256s", "pk_bytes": 64, "sig_bytes": 29792},
}
BODY_KEYS = {"type", "version", "stamp_id", "subject", "chain_id",
             "anchor_contract", "merkle_root", "blind_read_hash",
             "epoch", "issued_at", "expires_at"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
STAMP_URL = "https://madcheck.xyz/stamp/twin-seal.json"
REVOCATION_URL = "https://madcheck.xyz/stamp/revocation.json"
VERDICT_DOOR_URL = "https://verdict.agentshield.win/stamp/twin-seal.json"
EXPECTED_BODY_SHA256 = "1b07dc90648a044d364d7007fd003f3beff992c02fcf1f01cfb8808e64a2bf18"

try:
    from dilithium_py.ml_dsa import ML_DSA_87
    from pyspx import shake_256s as _slh
except Exception:
    ML_DSA_87 = None
    _slh = None

# Round 7: dilithium_py ML-DSA-87 verify is not thread-safe (16
# concurrent valid verifies -> 1/16 True in the checker). Serialize
# per algorithm so embedding this verifier in a threaded host is safe.
_ML_PQ_LOCK = threading.Lock()
_SLH_PQ_LOCK = threading.Lock()


def canonical(obj):
    """Canonical bytes both legs sign: sorted keys, no whitespace, UTF-8."""
    def walk(o):
        if isinstance(o, float):
            raise ValueError("float in canonical body")
        if isinstance(o, dict):
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _ts(s):
    if not isinstance(s,str): raise ValueError("ts not str")
    dt=datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None: raise ValueError("naive timestamp denied")
    return dt.timestamp()

def strict_loads(text):
    def nd(pairs):
        o={}
        for k,v in pairs:
            if k in o: raise ValueError(f"duplicate JSON key {k}")
            o[k]=v
        return o
    def nc(c):
        raise ValueError(f"non-finite JSON constant: {c}")
    return json.loads(text, object_pairs_hook=nd, parse_constant=nc)


def fetch_json(url, timeout=30):
    """One live fetch. No-cache request headers, no local cache, no
    fallback copy: a stale or cached revocation must never pass as live.
    Returns (doc, headers_dict). Raises on any failure (fail closed)."""
    req = urllib.request.Request(url, headers={
        "Cache-Control": "no-cache", "Pragma": "no-cache",
        "User-Agent": "twin-seal-verify-public/1.0 (+https://madcheck.xyz)"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return strict_loads(r.read().decode("utf-8")), dict(r.headers.items())


def _verify_leg(name, leg, pin, msg, reasons):
    spec = LEGS[name]
    if not isinstance(leg, dict):
        reasons.append(f"{name}_leg_missing")
        return
    if leg.get("alg") != spec["alg"]:
        reasons.append(f"{name}_alg_mismatch:{leg.get('alg')}")
        return
    if not pin or leg.get("key_id") != pin.get("key_id"):
        reasons.append(f"{name}_key_unpinned")
        return
    try:
        pk = bytes.fromhex(leg["public_key_hex"])
        sig = bytes.fromhex(leg["signature_hex"])
    except Exception:
        reasons.append(f"{name}_leg_unreadable")
        return
    if len(pk) != spec["pk_bytes"] or len(sig) != spec["sig_bytes"]:
        reasons.append(f"{name}_leg_wrong_size")
        return
    if hashlib.sha256(pk).hexdigest() != pin.get("pk_sha256"):
        reasons.append(f"{name}_pk_pin_mismatch")
        return
    if pin.get("pk_sha384") and hashlib.sha384(pk).hexdigest()!=pin["pk_sha384"]:
        reasons.append(f"{name}_pk_sha384_pin_mismatch")
        return
    try:
        with (_ML_PQ_LOCK if name == "verdict" else _SLH_PQ_LOCK):
            if name == "verdict":
                ok = ML_DSA_87 is not None and ML_DSA_87.verify(pk, msg, sig)
            else:
                ok = _slh is not None and _slh.verify(msg, sig, pk)
    except Exception:
        ok = False
    if not ok:
        reasons.append(f"{name}_signature_invalid")


def verify_stamp(doc, revocation, now=None):
    """Return (active, reasons). Empty reasons == ACTIVE. Fail closed."""
    reasons = []
    if now is not None and (isinstance(now, bool)
                            or not isinstance(now, (int, float))
                            or not math.isfinite(now)):
        return False, ["now_not_finite_fail_closed"]
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    if ML_DSA_87 is None or _slh is None:
        return False, ["crypto_library_missing_fail_closed"]
    if revocation is None:
        return False, ["revocation_unreadable_fail_closed"]
    # Round5: same revocation shape as canonical verifier — empty/
    # stripped/expired revocation is NOT clean, it is fail-closed.
    _re=revocation.get("revocation_epoch") if isinstance(revocation,dict) else None
    if isinstance(_re,bool) or not isinstance(_re,int) or _re<2:
        return False,["revocation_epoch_regression_fail_closed"]
    try:
        if _ts(revocation["expires_at"])<=now: return False,["revocation_expired_fail_closed"]
        if _ts(revocation["issued_at"])>now+300: return False,["revocation_issued_in_future_fail_closed"]
    except Exception:
        return False,["revocation_issued_expires_missing_fail_closed"]
    for _k in ("revoked_stamp_ids","revoked_epochs","revoked_key_ids","revoked_delegation_ids"):
        _v=revocation.get(_k)
        if not isinstance(_v,list) or any(isinstance(x,bool) or not isinstance(x,(str,int)) for x in _v):
            return False,[f"revocation_{_k}_malformed_fail_closed"]
    body = doc.get("body") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or set(body) != BODY_KEYS:
        return False, ["body_schema_mismatch"]
    if body["type"] != "2050-twin-seal-stamp" or body["version"] != 1:
        reasons.append("body_type_version_mismatch")
    # Genesis context pinned (cross-context ACTIVE denied)
    if body.get("stamp_id")!="twin-seal-genesis-1" or body.get("chain_id")!=43114 or body.get("epoch")!=1 or str(body.get("anchor_contract","")).lower()!="0x5a9cd9c7c6decc411ed3629e8a3de37b875dcd37" or body.get("subject")!={"name":"2050 Twin Seal","id":"mad+verdict"}:
        reasons.append("genesis_context_mismatch")
    if not HEX64.match(str(body["blind_read_hash"])):
        reasons.append("blind_read_hash_malformed")
    if not HEX64.match(str(body["merkle_root"]).removeprefix("0x")):
        reasons.append("merkle_root_malformed")
    if not ADDR.match(str(body["anchor_contract"])):
        reasons.append("anchor_contract_malformed")
    try:
        if _ts(body["issued_at"]) > now:
            reasons.append("stamp_not_yet_valid")
        if _ts(body["expires_at"]) <= now:
            reasons.append("stamp_expired")
    except Exception:
        reasons.append("stamp_time_unreadable")
    if body["stamp_id"] in revocation.get("revoked_stamp_ids", []):
        reasons.append("stamp_revoked")
    if body["epoch"] in revocation.get("revoked_epochs", []):
        reasons.append("epoch_revoked")
    legs = doc.get("legs") if isinstance(doc.get("legs"), dict) else {}
    for name, leg in legs.items():
        if isinstance(leg, dict) and leg.get("key_id") in revocation.get("revoked_key_ids", []):
            reasons.append(f"{name}_key_revoked")
    try:
        msg = canonical(body)
    except Exception:
        return False, reasons + ["body_not_canonicalizable"]
    if hashlib.sha256(msg).hexdigest() != doc.get("body_sha256"):
        reasons.append("body_sha256_mismatch")
    legs_doc = doc.get("legs") if isinstance(doc, dict) else None
    if not isinstance(legs_doc, dict) or set(legs_doc) != set(LEGS):
        reasons.append("legs_not_exactly_two")
        legs_doc = legs_doc if isinstance(legs_doc, dict) else {}
    # Round 7: already denied (expired/revoked/context) => no PQ CPU;
    # leg 1 failed => leg 2 never verifies (inter-leg short-circuit).
    if not reasons:
        for name in LEGS:
            if reasons:
                break
            _verify_leg(name, legs_doc.get(name), PINNED.get(name), msg, reasons)
    return (not reasons), reasons


def main():
    ap = argparse.ArgumentParser(description="Verify the 2050 Twin Seal (public, self-contained).")
    ap.add_argument("--stamp-url", default=STAMP_URL)
    ap.add_argument("--stamp-file", default=None,
                    help="verify a local stamp file instead of fetching (revocation is still fetched LIVE)")
    ap.add_argument("--revocation-url", default=REVOCATION_URL)
    ap.add_argument("--verdict-door", default=VERDICT_DOOR_URL,
                    help="cross-check door; empty string disables")
    ap.add_argument("--no-verdict-door", action="store_true")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args()
    out, rev_headers = {}, {}
    try:
        if a.stamp_file:
            doc = strict_loads(open(a.stamp_file).read())
            out["stamp_source"] = f"file:{a.stamp_file}"
        else:
            doc, _ = fetch_json(a.stamp_url)
            out["stamp_source"] = a.stamp_url
    except Exception as e:
        print(f"UNKNOWN: stamp unreadable: {e}")
        return 2
    try:
        rev_raw, rev_headers = fetch_json(a.revocation_url)
        rev = rev_raw  # Round5: whole door, no defaults inventing clean lists
        out["revocation_source"] = a.revocation_url
        out["revocation_headers"] = {k: rev_headers.get(k) for k in
                                     ("Cache-Control", "Age", "Date", "ETag", "Last-Modified")
                                     if rev_headers.get(k)}
        out["revocation_epoch"] = rev.get("revocation_epoch")
        out["revocation_counts"] = {k: len(rev.get(k) or []) for k in
                                    ("revoked_stamp_ids", "revoked_epochs",
                                     "revoked_key_ids", "revoked_delegation_ids")}
    except Exception as e:
        print(f"UNKNOWN: revocation unreadable (fail closed): {e}")
        return 2
    active, reasons = verify_stamp(doc, rev)
    out["stamp_id"] = (doc.get("body") or {}).get("stamp_id")
    out["body_sha256"] = doc.get("body_sha256")
    out["body_sha256_expected"] = EXPECTED_BODY_SHA256
    out["body_sha256_matches_genesis"] = doc.get("body_sha256") == EXPECTED_BODY_SHA256
    verdict_door = None if a.no_verdict_door else (a.verdict_door or None)
    if verdict_door:
        try:
            vdoc, _ = fetch_json(verdict_door)
            out["verdict_door"] = verdict_door
            out["verdict_door_body_sha256"] = vdoc.get("body_sha256")
            if vdoc.get("body_sha256") != doc.get("body_sha256"):
                active = False
                reasons.append("verdict_door_body_mismatch")
        except Exception as e:
            out["verdict_door"] = f"{verdict_door} (UNREACHABLE: {e} — decision rests on madcheck.xyz only)"
    out["active"] = active
    out["reasons"] = reasons
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"stamp {out['stamp_id']} body_sha256 {out['body_sha256']}")
        print(f"revocation: LIVE fetch {a.revocation_url} "
              f"(Cache-Control: {rev_headers.get('Cache-Control')}, "
              f"Age: {rev_headers.get('Age')}, Date: {rev_headers.get('Date')})")
        print(f"revocation: revocation_epoch {rev.get('revocation_epoch')}, expires {rev.get('expires_at')}, revoked counts {out['revocation_counts']}")
        if verdict_door:
            print(f"verdict door: {out.get('verdict_door_body_sha256', out['verdict_door'])}")
        if active:
            print("TWIN SEAL ACTIVE — both legs verify, revocation clean")
            return 0
        print("NOT ACTIVE:", ", ".join(reasons))
    if active:
        return 0
    return 2 if any("missing" in r or "unpinned" in r for r in reasons) else 1


if __name__ == "__main__":
    sys.exit(main())
