"""2050 Twin Seal verifier + trader gate pass. Fail closed, always.

ACTIVE only when BOTH legs verify over the same canonical body:
  Verdict leg: ML-DSA-87 (lattice, CNSA 2.0 leg)
  MAD leg:     SLH-DSA-SHAKE-256s (hash-based backup; CNSA 2.0 lists
               LMS/XMSS for hash-based, not SLH-DSA — stated exactly)
Pinned keys come from OUTSIDE the document. A document that pins its own
keys proves nothing. Any unreadable check => not active, no trade.
"""
import hashlib, json, re
from datetime import datetime, timezone

try:
    from dilithium_py.ml_dsa import ML_DSA_87
    from pyspx import shake_256s as _slh
except Exception:  # missing crypto = fail closed, never fail open
    ML_DSA_87 = None
    _slh = None

LEGS = {
    "verdict": {"alg": "ML-DSA-87", "pk_bytes": 2592, "sig_bytes": 4627},
    "mad": {"alg": "SLH-DSA-SHAKE-256s", "pk_bytes": 64, "sig_bytes": 29792},
}
BODY_KEYS = {"type", "version", "stamp_id", "subject", "chain_id",
             "anchor_contract", "merkle_root", "blind_read_hash",
             "epoch", "issued_at", "expires_at"}
PASS_KEYS = {"type", "version", "wallet", "chain_id", "max_trade_usd",
             "max_daily_usd", "issued_at", "expires_at", "session_nonce",
             "stamp_id", "blind_read_hash", "merkle_root", "epoch"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


def canonical(obj):
    """Canonical bytes both legs sign: sorted keys, no whitespace, UTF-8.
    Floats rejected — money and time are ints/strings, never float drift."""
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
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _verify_leg(name, leg, pin, msg, reasons):
    spec = LEGS[name]
    if not isinstance(leg, dict):
        reasons.append(f"{name}_leg_missing")
        return
    if leg.get("alg") != spec["alg"]:  # exact alg, no downgrade, no default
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
    try:
        if name == "verdict":
            ok = ML_DSA_87 is not None and ML_DSA_87.verify(pk, msg, sig)
        else:
            ok = _slh is not None and _slh.verify(msg, sig, pk)
    except Exception:
        ok = False
    if not ok:
        reasons.append(f"{name}_signature_invalid")


def _check_legs(doc, pinned, msg, reasons):
    legs = doc.get("legs") if isinstance(doc, dict) else None
    if not isinstance(legs, dict) or set(legs) != set(LEGS):
        reasons.append("legs_not_exactly_two")
        legs = legs if isinstance(legs, dict) else {}
    for name in LEGS:
        _verify_leg(name, legs.get(name), (pinned or {}).get(name), msg, reasons)


def verify_stamp(doc, pinned, revocation, now=None):
    """Return (active: bool, reasons: list). Empty reasons == ACTIVE."""
    reasons = []
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    if revocation is None:
        return False, ["revocation_unreadable_fail_closed"]
    body = doc.get("body") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or set(body) != BODY_KEYS:
        return False, ["body_schema_mismatch"]
    if body["type"] != "2050-twin-seal-stamp" or body["version"] != 1:
        reasons.append("body_type_version_mismatch")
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
    legs = doc.get("legs") or {}
    for name, leg in legs.items():
        if isinstance(leg, dict) and leg.get("key_id") in revocation.get("revoked_key_ids", []):
            reasons.append(f"{name}_key_revoked")
    try:
        msg = canonical(body)
    except Exception:
        return False, reasons + ["body_not_canonicalizable"]
    _check_legs(doc, pinned, msg, reasons)
    return (not reasons), reasons


def check_gate_pass(doc, pinned, revocation, wallet, chain_id, amount_usd,
                    merkle_root, now=None, spent=None):
    """Per-trade check. Return (allow: bool, reasons). Any doubt => no trade.

    spent (optional, set of pass body_sha256 hex): when supplied, a pass
    whose hash is already spent is denied with pass_already_used_replay.
    Without it the checker is stateless and the same pass authorizes
    unlimited trades inside its 15-minute window — see gate_controls.py.
    """
    reasons = []
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    if revocation is None:
        return False, ["revocation_unreadable_fail_closed"]
    body = doc.get("body") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or set(body) != PASS_KEYS:
        return False, ["pass_schema_mismatch"]
    if body["type"] != "2050-twin-seal-gate-pass" or body["version"] != 1:
        reasons.append("pass_type_version_mismatch")
    try:
        issued, expires = _ts(body["issued_at"]), _ts(body["expires_at"])
        if expires - issued > 900:
            reasons.append("pass_lifetime_over_15min")
        if issued > now:
            reasons.append("pass_not_yet_valid")
        if expires <= now:
            reasons.append("pass_expired")
    except Exception:
        reasons.append("pass_time_unreadable")
    if str(body["wallet"]).lower() != str(wallet).lower():
        reasons.append("wallet_mismatch")
    if body["chain_id"] != chain_id:
        reasons.append("chain_mismatch_cross_chain_replay")
    if not isinstance(amount_usd, int) or amount_usd <= 0:
        reasons.append("amount_malformed")
    elif amount_usd > body["max_trade_usd"]:
        reasons.append("over_max_trade_limit")
    if str(body["merkle_root"]).lower() != str(merkle_root).lower():
        reasons.append("merkle_root_mismatch")
    if body["epoch"] != revocation.get("epoch"):
        reasons.append("revocation_epoch_changed_reverify")
    if body["stamp_id"] in revocation.get("revoked_stamp_ids", []):
        reasons.append("stamp_revoked_cached_pass_void")
    if spent is not None and doc.get("body_sha256") in spent:
        reasons.append("pass_already_used_replay")
    try:
        msg = canonical(body)
    except Exception:
        return False, reasons + ["pass_not_canonicalizable"]
    _check_legs(doc, pinned, msg, reasons)
    return (not reasons), reasons
