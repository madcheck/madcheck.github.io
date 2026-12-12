#!/usr/bin/env python3
"""Delegated issuance for Twin Seal gate passes — ULTIMATE LOCK (hardened).

Drop-in hardened copy of the published delegation.py (orig/ keeps the
published original untouched). Same delegation design, same 24-hour window,
same scope discipline — plus the lock changes below, each marked LOCK.

LOCK changes vs published delegation.py:
  [L4] check_delegated_gate_pass now REQUIRES a GateState (spent set +
       daily accumulator). No state -> gate_state_missing_fail_closed.
       The published checker was stateless: a legitimately issued $100
       pass replayed 11x ($1,100) with no daily-limit reason ever
       appearing (pre-open break test, Hole 2). The check AND the record
       happen under one GateState transaction lock, so two concurrent
       presentations of the same pass cannot both allow (anti-race).
  [L5] Daily cap enforced inside the checker: authorized spend per
       (wallet, UTC day) is accumulated in GateState; used + amount >
       scope max_daily_usd -> over_daily_limit. The $1,000/day cap is
       accounting no longer — it is enforced at the gate, from the
       delegation scope, at authorization time.
  [L3] The spent key is the RECOMPUTED sha256 of the canonical pass
       body. (The delegated path already verified the doc's body_sha256
       field against the recomputed hash; the lock keeps that check and
       additionally never lets the field BE the key.)

The v1 hole (spent check trusting an unverified doc field) does not
exist in this path — the delegated checker always verified the field —
but the key derivation is now recomputed-hash-only as a belt under
the braces.

No new secrets, no new trusted parties, no private keys.
"""
import copy, re
import hashlib, json, os
from datetime import datetime, timedelta, timezone

from twin_seal import (canonical, LEGS, _ML_PQ_LOCK, _SLH_PQ_LOCK,
                       _finite_now, _dry_budget_take)

try:
    from gate_state import GateStateError, GateVerdict
except Exception:
    class GateStateError(Exception):
        pass
    GateVerdict = None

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
    if not isinstance(s,str): raise ValueError("timestamp not str")
    dt=datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None: raise ValueError("naive timestamp denied")
    return dt.timestamp()


def _fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_day(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")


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
    with _ML_PQ_LOCK:  # ML lib not thread-safe (round 6/7 per-alg)
        sig = ML_DSA_87.sign(sk, msg)
    if len(sig) != 4627:
        raise ValueError(f"sig {len(sig)} != 4627 — wrong parameter set")
    pk = bytes.fromhex(pk_hex)
    with _ML_PQ_LOCK:
        _self_ok = len(pk) == 2592 and ML_DSA_87.verify(pk, msg, sig)
    if not _self_ok:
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
    if not _finite_now(now):
        return False, ["now_not_finite_fail_closed"]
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
    else:
        sc = body["scope"]
        if not isinstance(sc["wallets"], list) or not sc["wallets"] or any(
                not isinstance(w, str) or not re.fullmatch(
                    r"0x[0-9a-fA-F]{40}", w) for w in sc["wallets"]):
            reasons.append("delegation_scope_wallets_malformed")
        for k in ("max_trade_usd", "max_daily_usd", "chain_id"):
            if isinstance(sc[k], bool) or not isinstance(sc[k], int) or sc[k] <= 0 or sc[k] > 10**9:
                reasons.append(f"delegation_scope_{k}_malformed")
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
    if not isinstance(leg, dict):
        return False, reasons + ["delegation_leg_missing"]
    spec = LEGS["verdict"]
    if leg.get("alg") != spec["alg"]:
        reasons.append(f"delegation_alg_mismatch:{leg.get('alg')}")
        return False, reasons
    if not verdict_pin or leg.get("key_id") != verdict_pin.get("key_id"):
        reasons.append("delegation_key_unpinned")
        return False, reasons
    if not re.fullmatch(r"[0-9a-f]+", str(leg.get("public_key_hex",""))) or not re.fullmatch(r"[0-9a-f]+", str(leg.get("signature_hex",""))):
        return False, reasons + ["delegation_leg_hex_not_strict_lowercase"]
    try:
        pk = bytes.fromhex(leg["public_key_hex"])
        sig = bytes.fromhex(leg["signature_hex"])
    except Exception:
        return False, reasons + ["delegation_leg_unreadable"]
    if len(pk) != spec["pk_bytes"] or len(sig) != spec["sig_bytes"]:
        return False, reasons + ["delegation_leg_wrong_size"]
    if hashlib.sha256(pk).hexdigest() != verdict_pin.get("pk_sha256"):
        return False, reasons + ["delegation_pk_pin_mismatch"]
    if verdict_pin.get("pk_sha384") and hashlib.sha384(pk).hexdigest()!=verdict_pin["pk_sha384"]:
        return False, reasons + ["delegation_pk_sha384_pin_mismatch"]
    if reasons:
        return False, reasons  # round 6: expired/malformed deny pre-PQ
    try:
        from dilithium_py.ml_dsa import ML_DSA_87
        msg = canonical(body)
        if hashlib.sha256(msg).hexdigest() != delegation.get("body_sha256"):
            return False, reasons + ["delegation_body_hash_mismatch"]
        with _ML_PQ_LOCK:
            _ok = ML_DSA_87.verify(pk, msg, sig)
        if not _ok:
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
    if not isinstance(leg, dict):
        reasons.append("mad_leg_missing")
        return
    spec = LEGS["mad"]
    if leg.get("alg") != spec["alg"]:
        reasons.append(f"mad_alg_mismatch:{leg.get('alg')}")
        return
    if not mad_pin or leg.get("key_id") != mad_pin.get("key_id"):
        reasons.append("mad_key_unpinned")
        return
    if not re.fullmatch(r"[0-9a-f]+", str(leg.get("public_key_hex",""))) or not re.fullmatch(r"[0-9a-f]+", str(leg.get("signature_hex",""))):
        reasons.append("mad_leg_hex_not_strict_lowercase"); return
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
    if mad_pin.get("pk_sha384") and hashlib.sha384(pk).hexdigest()!=mad_pin["pk_sha384"]:
        reasons.append("mad_pk_sha384_pin_mismatch")
        return
    try:
        from pyspx import shake_256s as slh
        with _SLH_PQ_LOCK:
            _ok = slh.verify(msg, sig, pk)
        if not _ok:
            reasons.append("mad_signature_invalid")
    except Exception:
        reasons.append("mad_signature_invalid")


def _check_delegated_inner(doc, pinned, revocation, wallet, chain_id,
                           amount_usd, merkle_root, now, tx):
    """Inner delegated per-trade check. Returns (allow, reasons,
    snapshot). Round 7: doc deep-copied at entry; snapshot freezes
    pass_hash, scope cap, and pass+delegation windows at verify time.
    Outer layers record from the snapshot ONLY — mutating
    session_nonce/scope during PQ verify cannot change the spent key
    or the cap charged (round-7 replay break).
    """
    doc = copy.deepcopy(doc)
    reasons = []
    if revocation is None:
        return False, ["revocation_unreadable_fail_closed"], None
    # The door MUST carry the delegation revocation list.
    revoked_dels = revocation.get("revoked_delegation_ids")
    if not isinstance(revoked_dels, list):
        return False, ["delegation_revocation_unreadable"], None
    body = doc.get("body") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or set(body) != DELEGATED_PASS_KEYS:
        return False, ["delegated_pass_schema_mismatch"], None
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
    if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
        reasons.append("amount_malformed")
    elif isinstance(body.get("max_trade_usd"), bool) or not isinstance(
            body.get("max_trade_usd"), int) or amount_usd > body["max_trade_usd"]:
        reasons.append("over_max_trade_limit")
    if isinstance(body.get("max_daily_usd"), bool) or not isinstance(
            body.get("max_daily_usd"), int) or body["max_daily_usd"] <= 0 \
            or body["max_daily_usd"] > 10**9:
        reasons.append("max_daily_usd_malformed")
    if not merkle_root or str(body["merkle_root"]).lower() != str(merkle_root).lower():
        reasons.append("merkle_root_mismatch")
    if body["epoch"] != revocation.get("epoch"):
        reasons.append("revocation_epoch_changed_reverify")
    if body["stamp_id"] in revocation.get("revoked_stamp_ids", []):
        reasons.append("stamp_revoked_cached_pass_void")
    if body["epoch"] in revocation.get("revoked_epochs", []):
        reasons.append("epoch_revoked_cached_pass_void")
    _rk=set(revocation.get("revoked_key_ids",[]))
    _legs=doc.get("legs") if isinstance(doc,dict) else {}
    for _ln,_leg in (_legs.items() if isinstance(_legs,dict) else []):
        if isinstance(_leg,dict) and _leg.get("key_id") in _rk:
            reasons.append(f"{_ln}_key_revoked_cached_pass_void")

    # Round 6: expired/revoked/malformed pass denies before any PQ CPU.
    if reasons:
        return False, reasons, None
    # --- Delegation certificate: present, bound to this pass, valid. ---
    delegation = doc.get("delegation")
    scope = None
    if not isinstance(delegation, dict):
        reasons.append("delegation_missing")
        return False, reasons, None
    d_ok, d_reasons = verify_delegation(
        delegation, (pinned or {}).get("verdict"), now=now)
    reasons.extend(d_reasons)
    if d_ok:
        dbody = delegation["body"]
        scope = dbody["scope"]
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
            if str(body["wallet"]).lower() not in scope["wallets"]:
                reasons.append("wallet_out_of_delegation_scope")
            if body["chain_id"] != scope["chain_id"]:
                reasons.append("chain_out_of_delegation_scope")
            if not isinstance(body.get("max_trade_usd"), int) or body["max_trade_usd"] > scope["max_trade_usd"]:
                reasons.append("trade_limit_out_of_delegation_scope")
            if not isinstance(body.get("max_daily_usd"), int) or body["max_daily_usd"] > scope["max_daily_usd"]:
                reasons.append("daily_limit_out_of_delegation_scope")
            if body["stamp_id"] != scope["stamp_id"]:
                reasons.append("stamp_out_of_delegation_scope")
            if dbody["delegation_id"] in revoked_dels:
                reasons.append("delegation_revoked")
            if dbody.get("delegator_key_id") in _rk or dbody.get("delegate_key_id") in _rk:
                reasons.append("delegation_key_revoked_cached_pass_void")
            if dbody["delegate_key_id"] != (pinned or {}).get("mad", {}).get("key_id"):
                reasons.append("delegation_delegate_not_pinned_mad_key")
    try:
        msg = canonical(body)
    except Exception:
        return False, reasons + ["pass_not_canonicalizable"], None
    # LOCK [L3]: field verified against the recomputed hash, and the
    # spent key IS the recomputed hash — the field is never the key.
    pass_hash = hashlib.sha256(msg).hexdigest()
    if pass_hash != doc.get("body_sha256"):
        reasons.append("pass_body_hash_mismatch")
    if not reasons:
        _verify_mad_leg(doc, (pinned or {}).get("mad"), msg, reasons)
    snapshot = {"pass_hash": pass_hash, "wallet": wallet,
                "amount_usd": amount_usd, "chain_id": chain_id,
                "max_daily_usd": scope["max_daily_usd"] if scope else None,
                "issued_at": body.get("issued_at"),
                "expires_at": body.get("expires_at"),
                "delegation_issued_at": (delegation["body"].get("issued_at")
                                         if isinstance(delegation, dict)
                                         and isinstance(delegation.get("body"), dict)
                                         else None),
                "delegation_expires_at": (delegation["body"].get("expires_at")
                                          if isinstance(delegation, dict)
                                          and isinstance(delegation.get("body"), dict)
                                          else None),
                "delegation_id": body.get("delegation_id"),
                "stamp_id": body.get("stamp_id")}
    if reasons:
        return False, reasons, snapshot
    # LOCK [L4/L5]: single-use + daily cap, enforced atomically under
    # the transaction lock held by the caller. Only reached when the
    # pass otherwise allows. Scope is present here (d_ok was True).
    if scope is None:
        return False, ["delegation_scope_unreadable"], snapshot
    if tx is None:
        return True, [], snapshot
    try:
        ok, reason = tx.try_record(pass_hash, wallet, amount_usd,
                                   snapshot["max_daily_usd"], _utc_day(now))
    except (GateStateError, ValueError, TypeError):
        return False, ["gate_state_unreadable_fail_closed"], snapshot
    if not ok.allowed:
        return False, [reason], snapshot
    return True, [], snapshot


def check_delegated_gate_pass(doc, pinned, revocation, wallet, chain_id,
                              amount_usd, merkle_root, now=None, state=None,
                              *, dry_run=False):
    """Per-trade check for a DELEGATED pass. Returns (GateVerdict,
    reasons). Any doubt => deny. bool(verdict) is True ONLY for
    allow_real; dry allow is allow_dry with bool() False (round 7
    tri-state — bool-only callers fail safe on pre-flight).

    LOCK [L4]: state (GateState) is REQUIRED. A stateless delegated
    gate check was the replay hole — the lock refuses to run one.
    The record happens under one transaction lock, from the verified
    snapshot only — the mutable doc is never re-read after PQ verify.

    dry_run=True (keyword-only, exact bool): full verification +
    spent/daily PEEK under the lock, NO record. Reasons carry the
    dry_run_pass_not_consumed marker; verdict/marker are in-process
    only, unsigned and unbound, NOT a receipt. Dry checks draw from
    the per-process rate budget; real checks never do.
    """
    deny = GateVerdict.deny
    if type(dry_run) is not bool:
        return deny(), ["dry_run_not_exact_bool_fail_closed"]
    if not _finite_now(now):
        return deny(), ["now_not_finite_fail_closed"]
    wall = datetime.now(timezone.utc).timestamp()
    if now is not None and now > wall + 60:
        return deny(), ["caller_now_in_future_fail_closed"]
    now = wall if now is None else now
    if revocation is None:
        return deny(), ["revocation_unreadable_fail_closed"]
    from twin_seal import validate_revocation
    bad = validate_revocation(revocation, require_delegation=True)
    if bad:
        return deny(), bad
    if state is None:
        return deny(), ["gate_state_missing_fail_closed"]
    if dry_run and not _dry_budget_take():
        return deny(), ["dry_rate_limited_fail_closed"]
    allow, reasons, snap = _check_delegated_inner(
        doc, pinned, revocation, wallet, chain_id, amount_usd,
        merkle_root, now, None)
    if not allow:
        return deny(snap), reasons
    try:
        with state.transaction() as tx:
            eff = datetime.now(timezone.utc).timestamp()  # wall only
            bad = validate_revocation(revocation, require_delegation=True)
            if bad:
                return deny(snap), bad
            # Round 7: issued AND expiry re-judged in-lock vs wall,
            # from the snapshot (v1 always did; delegated only checked
            # expiry — now=NaN/+59s spent tomorrow's delegation today).
            try:
                if _ts(snap["expires_at"]) <= eff:
                    return deny(snap), ["pass_expired_recheck_in_lock"]
                if _ts(snap["issued_at"]) > eff:
                    return deny(snap), ["pass_not_yet_valid_recheck_in_lock"]
                if _ts(snap["delegation_expires_at"]) <= eff:
                    return deny(snap), ["delegation_expired_recheck_in_lock"]
                if _ts(snap["delegation_issued_at"]) > eff:
                    return deny(snap), ["delegation_not_yet_valid_recheck_in_lock"]
            except Exception:
                return deny(snap), ["pass_time_unreadable_recheck_in_lock"]
            try:
                if dry_run:
                    ok, reason = tx.peek(snap["pass_hash"], wallet,
                                         amount_usd, snap["max_daily_usd"],
                                         _utc_day(eff))
                    if ok.allowed:
                        return (GateVerdict.dry(snap),
                                ["dry_run_pass_not_consumed"])
                    return deny(snap), [reason]
                ok, reason = tx.try_record(snap["pass_hash"], wallet,
                                           amount_usd,
                                           snap["max_daily_usd"],
                                           _utc_day(eff))
            except (ValueError, TypeError):
                return deny(snap), ["gate_state_validation_fail_closed"]
            if ok.allowed:
                return GateVerdict.real(snap), []
            return deny(snap), [reason]
    except GateStateError as exc:
        reason = str(exc) if "fail_closed" in str(exc) \
            else "gate_state_unreadable_fail_closed"
        return deny(snap), [reason]
