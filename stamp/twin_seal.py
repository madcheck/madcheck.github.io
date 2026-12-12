"""2050 Twin Seal verifier + trader gate pass — ULTIMATE LOCK (hardened).

Drop-in hardened copy of the published twin_seal.py (orig/ keeps the
published original untouched). Same function names, same fail-closed
discipline, same canonical bytes — plus the lock changes below, each
marked LOCK. The original file is NOT modified; deploy this file in its
place (or import it as twin_seal) after review.

LOCK changes vs published twin_seal.py:
  [L1] verify_stamp now REQUIRES an anchor reader: ACTIVE means the
       merkle root is LIVE on TwinSealAnchor (Avalanche). No anchor
       reader -> anchor_not_checked. Reader error -> fail closed.
       (Closes the audit's weakest link: ACTIVE proved signatures,
       not anchoring.)
  [L2] verify_stamp enforces the 90-day validity span (the v5 rule the
       shared verifier lacked): expires-issued over 90d+60s ->
       stamp_validity_over_90d. Live genesis is exactly 90 days.
  [L3] check_gate_pass (v1): the spent check no longer trusts the
       document's body_sha256 field at all. The field is verified
       against the recomputed hash (pass_body_hash_mismatch if it
       differs) and the spent key is the RECOMPUTED hash. (Closes the
       v1 hole: spoofing one unverified field dodged the replay gate.)
  [L4] Both gate checkers now REQUIRE a GateState (spent set + daily
       accumulator). No state -> gate_state_missing_fail_closed.
       Stateless gate checks were the replay hole. The check AND the
       record happen under one GateState transaction lock, so two
       concurrent replays cannot both pass (anti-race).
  [L5] Daily cap enforced inside the checker: authorized spend per
       (wallet, UTC day) is accumulated in GateState; used + amount >
       scope max_daily_usd -> over_daily_limit. The cap is accounting
       no longer — it is enforced at the gate.

No new secrets, no new trusted parties, no private keys. Stdlib only
besides the signature libraries (dilithium_py, pyspx) already used.
"""
import copy, hashlib, json, math, re, threading, time
from datetime import datetime, timezone

# Round 6 fix: dilithium_py ML-DSA-87 verify is NOT thread-safe
# (16 concurrent valid verifies -> 1/16 True, receipted). Serialize
# PQ operations. Round 7 split by algorithm: ML-DSA-87 (dilithium_py)
# and SLH-DSA (pyspx) are different libraries with no shared state,
# so each gets its own lock — an SLH sign (~6s) no longer stalls ML
# verifies, and vice versa. Within one algorithm sign+verify stay
# serialized (shared lib state not proven safe to interleave).
_ML_PQ_LOCK = threading.Lock()
_SLH_PQ_LOCK = threading.Lock()
_PQ_VERIFY_LOCK = _ML_PQ_LOCK  # compat alias; new code uses per-alg locks

# Round 7 dry-run rate budget: a hosted dry check is a PQ CPU furnace
# (forged shape-valid pass ~55ms forever, 16-18 calls/s saturates a
# core, real trade 1,516ms under an 8-thread forged flood). Dry checks
# draw from a per-process token bucket; real checks NEVER draw from
# it. Tunable: set_dry_rate_limit(burst, refill_per_minute).
DRY_BUDGET_BURST = 20
DRY_BUDGET_REFILL_PER_MINUTE = 20
_dry_budget = {"tokens": float(DRY_BUDGET_BURST), "last": time.monotonic(),
               "burst": DRY_BUDGET_BURST,
               "refill": DRY_BUDGET_REFILL_PER_MINUTE}
_dry_budget_lock = threading.Lock()


def set_dry_rate_limit(burst, refill_per_minute):
    """Tune the dry-run PQ budget (per process). burst = max dry
    checks back-to-back; refill_per_minute = sustained dry rate."""
    with _dry_budget_lock:
        _dry_budget["burst"] = burst
        _dry_budget["refill"] = refill_per_minute
        _dry_budget["tokens"] = min(_dry_budget["tokens"], float(burst))
        _dry_budget["last"] = time.monotonic()


def _dry_budget_take():
    with _dry_budget_lock:
        now_m = time.monotonic()
        _dry_budget["tokens"] = min(
            float(_dry_budget["burst"]),
            _dry_budget["tokens"]
            + (now_m - _dry_budget["last"]) * _dry_budget["refill"] / 60.0)
        _dry_budget["last"] = now_m
        if _dry_budget["tokens"] < 1.0:
            return False
        _dry_budget["tokens"] -= 1.0
        return True


def _finite_now(now):
    """Round 7: now=NaN made every issued/expires comparison False —
    tomorrow's delegation spent today, expired stamp/delegation
    verified ACTIVE standalone. Non-finite/non-numeric now denies."""
    return now is None or (not isinstance(now, bool)
                           and isinstance(now, (int, float))
                           and math.isfinite(now))

try:
    from dilithium_py.ml_dsa import ML_DSA_87
    from pyspx import shake_256s as _slh
except Exception:  # missing crypto = fail closed, never fail open
    ML_DSA_87 = None
    _slh = None

try:
    from anchor import AnchorError
except Exception:  # anchor module missing = anchor reads fail closed
    class AnchorError(Exception):
        pass

try:
    from gate_state import GateStateError, GateVerdict
except Exception:
    class GateStateError(Exception):
        pass
    GateVerdict = None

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

def strict_json_loads(text):
    """Parse JSON rejecting duplicate keys (parser-differential hole:
    last-wins vs first-wins readers disagree on revoked lists)."""
    def no_dup(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k}")
            obj[k] = v
        return obj
    def no_const(c):
        # Round 7: bare NaN/Infinity in a doc must not parse into
        # floats that slip comparisons (json.loads accepts them).
        raise ValueError(f"non-finite JSON constant: {c}")
    return json.loads(text, object_pairs_hook=no_dup,
                      parse_constant=no_const)

# Revocation high-water floor: docs older than this revocation_epoch
# are stale by construction (pre-fix-round-4 docs carry none = 0).
MIN_REVOCATION_EPOCH = 2
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
MAX_STAMP_VALIDITY_SECONDS = 90 * 86400 + 60  # LOCK [L2]: 90 days + 60s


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
    # Round5: naive timestamps DENY (TZ-shift hole). Explicit offset/Z required.
    if not isinstance(s,str): raise ValueError("timestamp not str")
    dt=datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None: raise ValueError("naive timestamp denied")
    return dt.timestamp()


def _utc_day(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d")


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
    if not re.fullmatch(r"[0-9a-f]+", str(leg.get("public_key_hex",""))) or \
            not re.fullmatch(r"[0-9a-f]+", str(leg.get("signature_hex",""))):
        reasons.append(f"{name}_leg_hex_not_strict_lowercase"); return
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
    if pin.get("pk_sha384") and hashlib.sha384(pk).hexdigest() != pin["pk_sha384"]:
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


def _check_legs(doc, pinned, msg, reasons):
    legs = doc.get("legs") if isinstance(doc, dict) else None
    if not isinstance(legs, dict) or set(legs) != set(LEGS):
        reasons.append("legs_not_exactly_two")
        legs = legs if isinstance(legs, dict) else {}
    for name in LEGS:
        # Round 7 inter-leg short-circuit: leg 1 failed => leg 2 never
        # burns PQ CPU. A forged pass costs one leg, not both.
        if reasons:
            break
        _verify_leg(name, legs.get(name), (pinned or {}).get(name), msg, reasons)


def validate_revocation(revocation, require_delegation=False):
    """Shape-check a revocation doc. Empty/malformed/wrong-type = deny.
    Returns [] if well-formed, else reasons. Epoch must be int>=1
    (bool rejected); every list present and list-typed with str/int
    members (bool rejected)."""
    if not isinstance(revocation, dict):
        return ["revocation_unreadable_fail_closed"]
    ep = revocation.get("epoch")
    if isinstance(ep, bool) or not isinstance(ep, int) or ep < 1:
        return ["revocation_epoch_malformed_fail_closed"]
    keys = ["revoked_stamp_ids", "revoked_epochs", "revoked_key_ids"]
    if require_delegation:
        keys.append("revoked_delegation_ids")
    # issued_at/expires_at REQUIRED (fix round 4): a revocation doc
    # without them is stale-or-stripped — fail closed. Unsigned until
    # the desk signer service lands (blocked on Verdict, labeled in
    # gate-pass-spec); expiry + revocation_epoch high-water bound the
    # cache-variant window in the meantime.
    repoch = revocation.get("revocation_epoch")
    if isinstance(repoch, bool) or not isinstance(repoch, int) \
            or repoch < MIN_REVOCATION_EPOCH:
        return ["revocation_epoch_regression_fail_closed"]
    try:
        issued_r = _ts(revocation["issued_at"])
        expires_r = _ts(revocation["expires_at"])
    except Exception:
        return ["revocation_issued_expires_missing_fail_closed"]
    now_r = datetime.now(timezone.utc).timestamp()
    if issued_r > now_r + 300:
        return ["revocation_issued_in_future_fail_closed"]
    if expires_r <= now_r:
        return ["revocation_expired_fail_closed"]
    for k in keys:
        v = revocation.get(k)
        if not isinstance(v, list) or any(
                isinstance(x, bool) or not isinstance(x, (str, int))
                for x in v):
            return [f"revocation_{k}_malformed_fail_closed"]
    return []


GENESIS_CONTEXT = {"stamp_id": "twin-seal-genesis-1",
                   "subject": {"name": "2050 Twin Seal", "id": "mad+verdict"},
                   "chain_id": 43114,
                   "anchor_contract": "0x5a9cd9C7c6decc411ED3629e8a3de37b875Dcd37",
                   "epoch": 1}


def verify_stamp(doc, pinned, revocation, now=None, anchor=None,
                 expected=None, min_revocation_epoch=None):
    """Return (active: bool, reasons: list). Empty reasons == ACTIVE.

    LOCK [L1]: anchor is REQUIRED — an object with
    is_root_active(root_hex) -> bool raising AnchorError when unreadable.
    Pass an AvalancheAnchorReader for live checks or a StubAnchorReader
    in tests. ACTIVE now means: both signatures verify AND the root is
    live on-chain. No anchor reader, unreadable anchor, or inactive
    root all fail closed.
    """
    reasons = []
    if not _finite_now(now):
        return False, ["now_not_finite_fail_closed"]
    now = datetime.now(timezone.utc).timestamp() if now is None else now
    if revocation is None:
        return False, ["revocation_unreadable_fail_closed"]
    bad = validate_revocation(revocation)
    if bad:
        return False, bad
    body = doc.get("body") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or set(body) != BODY_KEYS:
        return False, ["body_schema_mismatch"]
    if body["type"] != "2050-twin-seal-stamp" or body["version"] != 1:
        reasons.append("body_type_version_mismatch")
    # Context pinning (red-team fix): ACTIVE is only for the expected
    # context. No expected context -> never ACTIVE (boolean callers safe).
    REQUIRED_CONTEXT = {"stamp_id", "subject", "chain_id",
                        "anchor_contract", "epoch"}
    if not isinstance(expected, dict) or set(expected) != REQUIRED_CONTEXT:
        reasons.append("context_not_pinned")
    else:
        for k, v in expected.items():
            got = body.get(k)
            same = (str(got).lower() == str(v).lower()
                    if k == "anchor_contract" else got == v)
            if not same:
                reasons.append(f"context_mismatch:{k}")
    if body.get("epoch") != revocation.get("epoch"):
        reasons.append("revocation_epoch_mismatch")
    _min_re = MIN_REVOCATION_EPOCH if min_revocation_epoch is None \
        else max(min_revocation_epoch, MIN_REVOCATION_EPOCH)
    if revocation.get("revocation_epoch", 0) < _min_re:
        reasons.append("revocation_epoch_regression_fail_closed")
    if type(body.get("version")) is not int or type(body.get("epoch")) is not int or type(body.get("chain_id")) is not int:
        reasons.append("body_type_not_exact_int")
    for _f in ("blind_read_hash", "merkle_root", "anchor_contract",
               "stamp_id", "issued_at", "expires_at"):
        if not isinstance(body.get(_f), str):
            reasons.append(f"body_field_not_str:{_f}")
    if isinstance(body.get("blind_read_hash"), str) and \
            not HEX64.match(body["blind_read_hash"]):
        reasons.append("blind_read_hash_malformed")
    if isinstance(body.get("merkle_root"), str) and \
            not HEX64.match(body["merkle_root"].removeprefix("0x")):
        reasons.append("merkle_root_malformed")
    if isinstance(body.get("anchor_contract"), str) and \
            not ADDR.match(body["anchor_contract"]):
        reasons.append("anchor_contract_malformed")
    try:
        issued, expires = _ts(body["issued_at"]), _ts(body["expires_at"])
        if issued > now:
            reasons.append("stamp_not_yet_valid")
        if expires <= now:
            reasons.append("stamp_expired")
        # LOCK [L2]: validity span bound (v5 rule the shared verifier lacked).
        if expires - issued > MAX_STAMP_VALIDITY_SECONDS:
            reasons.append("stamp_validity_over_90d")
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
    # Round 6: already denied (expired/revoked/context) -> skip the PQ
    # verifies. Deny stands; no CPU furnace, no oracle staging.
    if not reasons:
        _check_legs(doc, pinned, msg, reasons)
    # LOCK [L1]: anchor liveness is part of ACTIVE, not a separate
    # check. Round 7: already denied => no anchor RPC spent on a dead
    # doc (deny stands; reason list may omit anchor state).
    if reasons:
        return False, reasons
    if anchor is None:
        reasons.append("anchor_not_checked")
    else:
        try:
            if not isinstance(body.get("merkle_root"), str) or \
                    not anchor.is_root_active(body["merkle_root"]):
                reasons.append("anchor_root_not_live")
        except AnchorError:
            reasons.append("anchor_unreadable_fail_closed")
        except Exception:
            reasons.append("anchor_unreadable_fail_closed")
    return (not reasons), reasons


def _check_gate_pass_inner(doc, pinned, revocation, wallet, chain_id,
                           amount_usd, merkle_root, now, tx, state):
    """Inner v1 per-trade check. Returns (allow, reasons, snapshot).

    Round 7 verified snapshot: the doc is deep-copied at entry and
    every judged value (pass_hash = recomputed sha256 of canonical
    body, LOCK [L3]; cap; wallet; window) is frozen into the snapshot
    at verify time. Outer layers record/charge from the snapshot
    ONLY — mutating the caller's doc during PQ verify (session_nonce,
    max_daily_usd) cannot change what gets spent or charged.
    """
    doc = copy.deepcopy(doc)
    reasons = []
    body = doc.get("body") if isinstance(doc, dict) else None
    if not isinstance(body, dict) or set(body) != PASS_KEYS:
        return False, ["pass_schema_mismatch"], None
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
    if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) \
            or amount_usd <= 0:
        reasons.append("amount_malformed")
    elif isinstance(body.get("max_trade_usd"), bool) or not isinstance(
            body.get("max_trade_usd"), int) or amount_usd > body["max_trade_usd"]:
        reasons.append("over_max_trade_limit")
    # Round 6: max_daily_usd exact-int, bounded — '1000' crashed with an
    # uncaught TypeError, 10**30 voided the cap.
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
    _legs=doc.get("legs") if isinstance(doc,dict) else {}
    for _ln,_leg in (_legs.items() if isinstance(_legs,dict) else []):
        if isinstance(_leg,dict) and _leg.get("key_id") in revocation.get("revoked_key_ids",[]):
            reasons.append(f"{_ln}_key_revoked_cached_pass_void")
    try:
        msg = canonical(body)
    except Exception:
        return False, reasons + ["pass_not_canonicalizable"], None
    # LOCK [L3]: the doc field is verified, never trusted; the spent
    # key is the recomputed hash.
    pass_hash = hashlib.sha256(msg).hexdigest()
    if doc.get("body_sha256") != pass_hash:
        reasons.append("pass_body_hash_mismatch")
    if not reasons:  # round 6: expired/revoked/etc deny before PQ CPU
        _check_legs(doc, pinned, msg, reasons)
    snapshot = {"pass_hash": pass_hash, "wallet": wallet,
                "amount_usd": amount_usd, "chain_id": chain_id,
                "max_daily_usd": body.get("max_daily_usd"),
                "issued_at": body.get("issued_at"),
                "expires_at": body.get("expires_at"),
                "stamp_id": body.get("stamp_id")}
    if reasons:
        return False, reasons, snapshot
    # LOCK [L4/L5]: single-use + daily cap, enforced atomically under
    # the transaction lock held by the caller. Only reached when the
    # pass otherwise allows.
    if tx is None:
        return True, [], snapshot
    try:
        ok, reason = tx.try_record(pass_hash, wallet, amount_usd,
                                   snapshot["max_daily_usd"], _utc_day(now))
    except (GateStateError, ValueError, TypeError):
        return False, reasons + ["gate_state_unreadable_fail_closed"], snapshot
    if not ok.allowed:
        return False, reasons + [reason], snapshot
    return True, [], snapshot


def check_gate_pass(doc, pinned, revocation, wallet, chain_id, amount_usd,
                    merkle_root, now=None, state=None, *, dry_run=False):
    """Per-trade check (v1). Return (GateVerdict, reasons). Any doubt
    => deny. bool(verdict) is True ONLY for allow_real (pass
    consumed); a dry allow is allow_dry with bool() False, so a
    bool-only caller (`if allow: trade()`) fails safe on pre-flight
    instead of trading unconsumed (round 7 tri-state). Pre-flight
    callers check verdict.status / verdict.allowed explicitly, or
    use gated_trade(dry_run=True).

    LOCK [L4]: state (GateState) is REQUIRED. A stateless gate check
    was the replay hole — the lock refuses to run one.
    The record happens under one transaction lock, so two concurrent
    presentations of the same pass cannot both allow. Recording uses
    the verified snapshot only — the mutable doc is never re-read
    after PQ verify (round 7).
    dry_run=True (keyword-only, exact bool): peek only, no record,
    reasons carry the dry_run_pass_not_consumed marker. Verdict and
    marker are in-process only, unsigned and unbound — NOT a receipt,
    never log/sign them as one. Dry checks draw from a per-process
    rate budget (set_dry_rate_limit); real checks never do.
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
    bad = validate_revocation(revocation)
    if bad:
        return deny(), bad
    if state is None:
        return deny(), ["gate_state_missing_fail_closed"]
    if dry_run and not _dry_budget_take():
        return deny(), ["dry_rate_limited_fail_closed"]
    # PQ verify OUTSIDE lock (DoS fix); lock only re-checks spent/cap.
    allow, reasons, snap = _check_gate_pass_inner(
        doc, pinned, revocation, wallet, chain_id, amount_usd,
        merkle_root, now, None, state)
    if not allow:
        return deny(snap), reasons
    try:
        with state.transaction() as tx:
            # Round5 TOCTOU: re-judge time INSIDE lock vs wall clock;
            # caller now= can only make the check stricter, never looser.
            # Round 6: cap day + expiry recheck from WALL clock only.
            # Round 7: window/cap/hash from the verified snapshot,
            # never re-read from the mutable doc.
            eff = datetime.now(timezone.utc).timestamp()
            bad = validate_revocation(revocation)
            if bad:
                return deny(snap), bad
            try:
                if _ts(snap["expires_at"]) <= eff:
                    return deny(snap), ["pass_expired_recheck_in_lock"]
                if _ts(snap["issued_at"]) > eff:
                    return deny(snap), ["pass_not_yet_valid_recheck_in_lock"]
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
