#!/usr/bin/env python3
"""Delegated issuance for Twin Seal gate passes (spec: delegated-issuance-spec.md).

Problem it fixes: spec v1 needs Verdict live to sign EVERY pass's unique
bytes inside its 15-minute window. Passes 1-2 died unsigned; Pass 3 only
landed because Verdict was watching. A sellable gate cannot depend on the
other desk being at the keyboard.

Design: Verdict signs ONE delegation certificate with ML-DSA-87 key
verdict-pq-87-1 (24-HOUR validity, tight scope). Each pass then carries
MAD's fresh SLH-DSA signature over its exact body (unchanged) PLUS the
delegation certificate. The checker verifies the MAD leg fresh, the
delegation signature against the pinned Verdict key, the delegation
window, the delegation revocation list, the pass inside the delegation's
scope, and the 15-minute pass window still enforced.

WINDOW — 24h, not 7d. Evaluated explicitly in the spec: the window is
the only HARD bound on a compromised MAD issuer, because the $1,000/day
cap is enforced by MAD's issuance accounting, not by the stateless
checker — a compromised issuer would not enforce it on itself. So
exposure scales with window length: 24h bounds it to one day of
issuance; 7d multiplies it by seven for the same daily chore saved.
Verdict signed Pass 3 within ~3 minutes of the request and is in the
room daily, so a once-a-day signature is realistic. A missed day halts
issuance (fail closed) rather than opening exposure. 24h is the cap;
any longer needs a spec change both desks agree to.

HONEST TRADEOFF — read the spec before using this: per-pass dual
attestation is NOT preserved. In v1 every pass carries a fresh ML-DSA-87
signature from Verdict over that pass's exact bytes, so a compromised
MAD key alone could never mint a valid pass. Under delegation, Verdict
attests once per 24 hours to a scope, and each pass carries only MAD's
fresh signature. A compromised MAD SLH key inside the delegation window
could mint passes up to the scope limits ($100/trade, one named wallet,
Avalanche only) until the delegation is revoked — the $1,000/day cap is
accounting, not cryptography, so the 24h window is the real bound.
That is why the scope is tight, the validity is 24 hours, and
revocation rides the existing revocation door. The delegation JSON alone
is useless without MAD's secret — it authorizes only passes signed by
mad-slh-1. The stronger end-state is a Verdict-run signing service
(spec section 6): per-pass fresh dual signatures, no delegation, no new
trust object. Delegation is the bridge until that service exists.

Revocation rides the EXISTING revocation door (madcheck.xyz/stamp/
revocation.json, same fetch, same epoch discipline). The door today has
no field that can express a delegation revocation — revoking a key or an
epoch would kill the whole stamp, not one delegation. Minimal extension
(one additive line, backward compatible): "revoked_delegation_ids": [].
Until the door carries that field, the checker FAILS CLOSED on delegated
passes with delegation_revocation_unreadable. The door update is a
deployment prerequisite, not part of this code.
"""
import hashlib, json, os
from datetime import datetime, timedelta, timezone

from twin_seal import canonical, LEGS

DELEGATION_TYPE = "2050-twin-seal-delegation"
DELEGATION_VERSION = 1
DELEGATION_DAYS = 1  # 24 hours — see module docstring for the evaluation
DELEGATION_MAX_DAYS = 1
DELEGATOR_KEY_ID = "verdict-pq-87-1"
DELEGATE_KEY_ID = "mad-slh-1"

SCOPE_KEYS = {"wallets", "chain_id", "max_trade_usd", "max_daily_usd",
              "stamp_id"}
DELEGATION_KEYS = {"type", "version", "delegation_id", "delegator_key_id",
                   "delegate_key_id", "scope", "issued_at", "expires_at",
                   "nonce"}
# Delegated pass body = the v1 pass body PLUS the delegation it is bound to.
DELEGATED_PASS_KEYS = {"type", "version", "wallet", "chain_id",
                       "max_trade_usd", "max_daily_usd", "issued_at",
                       "expires_at", "session_nonce", "stamp_id",
                       "blind_read_hash", "merkle_root", "epoch",
                       "delegation_id"}
HEX16 = "0123456789abcdef"


def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def delegation_id_for(body):
    """Tamper-evident id: sha256 of the canonical body WITHOUT the id
    field, first 16 hex, prefixed 'del-'. The checker recomputes it."""
    stripped = {k: v for k, v in body.items() if k != "delegation_id"}
    return "del-" + hashlib.sha256(canonical(stripped)).hexdigest()[:16]


def build_delegation_body(wallets, chain_id=43114, max_trade_usd=100,
                          max_daily_usd=1000,
                          stamp_id="twin-seal-genesis-1", days=DELEGATION_DAYS,
                          now=None, nonce=None,
                          delegator_key_id=DELEGATOR_KEY_ID,
                          delegate_key_id=DELEGATE_KEY_ID):
    """Build the delegation body (unsigned). Scope is the tightest
    workable set — see the spec for the justification of each field."""
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    if days > DELEGATION_MAX_DAYS:
        raise ValueError("delegation validity over 24h — see the spec")
    nonce = nonce or hashlib.sha256(os.urandom(32)).hexdigest()[:16]
    if not wallets or not all(isinstance(w, str) and w.startswith("0x")
                              and len(w) == 42 for w in wallets):
        raise ValueError("scope wallets must be a non-empty list of 0x addresses")
    if not isinstance(max_trade_usd, int) or not isinstance(max_daily_usd, int):
        raise ValueError("scope limits must be ints (no float drift)")
    body = {"type": DELEGATION_TYPE, "version": DELEGATION_VERSION,
            "delegation_id": "pending",
            "delegator_key_id": delegator_key_id,
            "delegate_key_id": delegate_key_id,
            "scope": {"wallets": sorted(w.lower() for w in wallets),
                      "chain_id": chain_id,
                      "max_trade_usd": max_trade_usd,
                      "max_daily_usd": max_daily_usd,
                      "stamp_id": stamp_id},
            "issued_at": _fmt(now),
            "expires_at": _fmt(now + timedelta(days=days)),
            "nonce": nonce}
    body["delegation_id"] = delegation_id_for(body)
    return body


def sign_delegation(body, sk, pk_hex):
    """Sign a delegation body with the delegator's ML-DSA-87 secret key.
    Returns the full delegation doc. Verifies the signature before
    returning — a bad signature never ships."""
    from dilithium_py.ml_dsa import ML_DSA_87
    if set(body) != DELEGATION_KEYS:
        raise ValueError("delegation body schema mismatch — will not sign")
    if body["delegation_id"] != delegation_id_for(body):
        raise ValueError("delegation_id does not match body — will not sign")
    msg = canonical(body)
    sig = ML_DSA_87.sign(sk, msg)
    if len(sig) != 4627:
        raise ValueError(f"sig {len(sig)} != 4627 — wrong parameter set")
    pk = bytes.fromhex(pk_hex)
    if len(pk) != 2592 or not ML_DSA_87.verify(pk, msg, sig):
        raise ValueError("delegation self-verify failed — will not ship")
    return {"body": body, "body_sha256": hashlib.sha256(msg).hexdigest(),
            "legs": {"verdict": {"alg": "ML-DSA-87",
                                 "key_id": body["delegator_key_id"],
                                 "public_key_hex": pk_hex,
                                 "signature_hex": sig.hex()}}}


def verify_delegation(delegation, verdict_pin, now=None):
    """Verify a delegation certificate. Returns (ok, reasons).
    Checks schema, tamper-evident id, time window, and the Verdict leg
    against the PINNED key — never a key the document pins itself."""
    reasons = []
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    body = delegation.get("body") if isinstance(delegation, dict) else None
    if not isinstance(body, dict) or set(body) != DELEGATION_KEYS:
        return False, ["delegation_schema_mismatch"]
    if body["type"] != DELEGATION_TYPE or body["version"] != DELEGATION_VERSION:
        reasons.append("delegation_type_version_mismatch")
    if body["delegation_id"] != delegation_id_for(body):
        reasons.append("delegation_id_mismatch_tampered")
    if not isinstance(body["scope"], dict) or set(body["scope"]) != SCOPE_KEYS:
        reasons.append("delegation_scope_schema_mismatch")
    try:
        issued, expires = _ts(body["issued_at"]), _ts(body["expires_at"])
        if issued > now:
            reasons.append("delegation_not_yet_valid")
        if expires <= now:
            reasons.append("delegation_expired")
        if expires - issued > 86400 + 60:
            reasons.append("delegation_lifetime_over_24h")
    except Exception:
        reasons.append("delegation_time_unreadable")
    legs = delegation.get("legs") if isinstance(delegation, dict) else None
    if not isinstance(legs, dict) or set(legs) != {"verdict"}:
        reasons.append("delegation_legs_not_exactly_verdict")
        return False, reasons
    leg = legs["verdict"]
    spec = LEGS["verdict"]
    if leg.get("alg") != spec["alg"]:
        reasons.append(f"delegation_alg_mismatch:{leg.get('alg')}")
        return False, reasons
    if not verdict_pin or leg.get("key_id") != verdict_pin.get("key_id"):
        reasons.append("delegation_key_unpinned")
        return False, reasons
    try:
        pk = bytes.fromhex(leg["public_key_hex"])
        sig = bytes.fromhex(leg["signature_hex"])
    except Exception:
        return False, reasons + ["delegation_leg_unreadable"]
    if len(pk) != spec["pk_bytes"] or len(sig) != spec["sig_bytes"]:
        return False, reasons + ["delegation_leg_wrong_size"]
    if hashlib.sha256(pk).hexdigest() != verdict_pin.get("pk_sha256"):
        return False, reasons + ["delegation_pk_pin_mismatch"]
    try:
        from dilithium_py.ml_dsa import ML_DSA_87
        msg = canonical(body)
        if hashlib.sha256(msg).hexdigest() != delegation.get("body_sha256"):
            return False, reasons + ["delegation_body_hash_mismatch"]
        if not ML_DSA_87.verify(pk, msg, sig):
            reasons.append("delegation_signature_invalid")
    except Exception:
        reasons.append("delegation_signature_invalid")
    return (not reasons), reasons


def _verify_mad_leg(doc, mad_pin, msg, reasons):
    """Verify the single in-pass leg (MAD SLH-DSA) over the pass body."""
    legs = doc.get("legs") if isinstance(doc, dict) else None
    if not isinstance(legs, dict) or set(legs) != {"mad"}:
        reasons.append("delegated_pass_legs_not_exactly_mad")
        return
    leg = legs["mad"]
    spec = LEGS["mad"]
    if leg.get("alg") != spec["alg"]:
        reasons.append(f"mad_alg_mismatch:{leg.get('alg')}")
        return
    if not mad_pin or leg.get("key_id") != mad_pin.get("key_id"):
        reasons.append("mad_key_unpinned")
        return
    try:
        pk = bytes.fromhex(leg["public_key_hex"])
        sig = bytes.fromhex(leg["signature_hex"])
    except Exception:
        reasons.append("mad_leg_unreadable")
        return
    if len(pk) != spec["pk_bytes"] or len(sig) != spec["sig_bytes"]:
        reasons.append("mad_leg_wrong_size")
        return
    if hashlib.sha256(pk).hexdigest() != mad_pin.get("pk_sha256"):
        reasons.append("mad_pk_pin_mismatch")
        return
    try:
        from pyspx import shake_256s as slh
        if not slh.verify(msg, sig, pk):
            reasons.append("mad_signature_invalid")
    except Exception:
        reasons.append("mad_signature_invalid")


def check_delegated_gate_pass(doc, pinned, revocation, wallet, chain_id,
                              amount_usd, merkle_root, now=None):
    """Per-trade check for a DELEGATED pass. Returns (allow, reasons).
    Any doubt => no trade. Same fail-closed discipline as v1.

    Order of checks: revocation readability first (a pass must never
    validate while its revocation list is unreadable), then the pass
    body, then the delegation certificate, then the scope binding,
    then the fresh MAD leg.
    """
    reasons = []
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    if revocation is None:
        return False, ["revocation_unreadable_fail_closed"]
    # The door MUST carry the delegation revocation list. The live door
    # today does not — until the one-line extension lands, delegated
    # passes fail closed here, by design, never by accident.
    revoked_dels = revocation.get("revoked_delegation_ids")
    if not isinstance(revoked_dels, list):
        return False, ["delegation_revocation_unreadable"]
    body = doc.get("body") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or set(body) != DELEGATED_PASS_KEYS:
        return False, ["delegated_pass_schema_mismatch"]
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

    # --- Delegation certificate: present, bound to this pass, valid. ---
    delegation = doc.get("delegation")
    if not isinstance(delegation, dict):
        reasons.append("delegation_missing")
        return False, reasons
    d_ok, d_reasons = verify_delegation(
        delegation, (pinned or {}).get("verdict"), now=now)
    reasons.extend(d_reasons)
    if d_ok:
        dbody = delegation["body"]
        if body["delegation_id"] != dbody["delegation_id"]:
            reasons.append("delegation_binding_mismatch_rotated")
        else:
            # The delegation must have been live when the pass was issued.
            try:
                if _ts(dbody["issued_at"]) > _ts(body["issued_at"]):
                    reasons.append("pass_issued_before_delegation")
                if _ts(dbody["expires_at"]) <= _ts(body["issued_at"]):
                    reasons.append("pass_issued_after_delegation_expired")
            except Exception:
                reasons.append("delegation_pass_time_unreadable")
            # Scope binding: the pass may not exceed its delegation.
            scope = dbody["scope"]
            if str(body["wallet"]).lower() not in scope["wallets"]:
                reasons.append("wallet_out_of_delegation_scope")
            if body["chain_id"] != scope["chain_id"]:
                reasons.append("chain_out_of_delegation_scope")
            if body["max_trade_usd"] > scope["max_trade_usd"]:
                reasons.append("trade_limit_out_of_delegation_scope")
            if body["max_daily_usd"] > scope["max_daily_usd"]:
                reasons.append("daily_limit_out_of_delegation_scope")
            if body["stamp_id"] != scope["stamp_id"]:
                reasons.append("stamp_out_of_delegation_scope")
            if dbody["delegation_id"] in revoked_dels:
                reasons.append("delegation_revoked")
            if dbody["delegate_key_id"] != (pinned or {}).get("mad", {}).get("key_id"):
                reasons.append("delegation_delegate_not_pinned_mad_key")
    try:
        msg = canonical(body)
    except Exception:
        return False, reasons + ["pass_not_canonicalizable"]
    if hashlib.sha256(msg).hexdigest() != doc.get("body_sha256"):
        reasons.append("pass_body_hash_mismatch")
    _verify_mad_leg(doc, (pinned or {}).get("mad"), msg, reasons)
    return (not reasons), reasons
