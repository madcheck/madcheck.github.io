#!/usr/bin/env python3
"""Twin Seal gate-pass checker — VERIFY-ONLY published copy (fix round 4).

This published copy contains NO issuer: no signing functions, no secret
paths, no __main__ issuance. Running it only verifies the live stamp.
The desk issuer is not published. Per-trade check = pass signatures +
expiry + wallet + limit + revocation + GateState single-use/daily cap.
Any check unreadable => FAIL CLOSED, no trade.
"""
import hashlib, json, os, sys, urllib.request
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from twin_seal import (canonical, verify_stamp, check_gate_pass,
                       GENESIS_CONTEXT, validate_revocation,
                       strict_json_loads, MIN_REVOCATION_EPOCH,
                       _finite_now)
from delegation import check_delegated_gate_pass
from gate_controls import load_spent, mark_spent
from gate_state import GateState
from anchor import AvalancheAnchorReader

GATE_STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "gate-state.json")
_state = None
_anchor = None
HERE = os.path.dirname(os.path.abspath(__file__))
MAD_PIN = {"key_id": "mad-slh-1",
           "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b",
           "pk_sha384": "0bcb15fbb449fac2da7bb840f252bbb60a1a9b12d82aef86d27dd149bfed6c69eb35d9f025598fdf38ff497ab0cd7176"}
VERDICT_PIN = {"key_id": "verdict-pq-87-1",
               "pk_sha256": "32e55dbd4f6b634a5a5a0aeb429c12c1d80a569da9ba381723a8dd9a0db031e5",
               "pk_sha384": "c7f27c9a783b5de4d73a44c5e892b909c7da0bab8f22ee0ebfe3a69c951baf6f2c9855c3b52e0379bccbca5deb4b0f48"}
PINNED = {"mad": MAD_PIN, "verdict": VERDICT_PIN}
STAMP_URL = "https://madcheck.xyz/stamp/twin-seal.json"
REVOCATION_URL = "https://madcheck.xyz/stamp/revocation.json"
EXPECTED_STAMP_SHA256 = "1b07dc90648a044d364d7007fd003f3beff992c02fcf1f01cfb8808e64a2bf18"

def _default_state():
    global _state
    if _state is None:
        _state = GateState(GATE_STATE_PATH)
    return _state


def _default_anchor():
    global _anchor
    if _anchor is None:
        _anchor = AvalancheAnchorReader()
    return _anchor


def fetch_live():
    """Fetch the live stamp + LIVE revocation. Revocation is fetched fresh
    on every call (Cache-Control: no-cache) and NEVER falls back to a
    saved copy: a stale revocation could admit a revoked stamp, key, or
    delegation, so a revocation read failure FAILS CLOSED (raises).
    The stamp is static (genesis, expires 2027-03-10), so it alone may
    fall back to the saved copy from the last successful live fetch —
    but only if that copy's body_sha256 is the known genesis hash, and
    only alongside a LIVE revocation read. No silent staleness: the
    fallback prints a WARN naming the file it came from."""
    import subprocess
    UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

    def get(url):
        for attempt in range(3):
            p = subprocess.run(["curl", "-s", "-m", "20", "-A", UA,
                                "-H", "Cache-Control: no-cache",
                                "-H", "Pragma: no-cache", url],
                               capture_output=True, text=True)
            try:
                return strict_json_loads(p.stdout)
            except Exception:
                if attempt == 2:
                    raise RuntimeError(f"fetch failed: {url}")
    stamp = get(STAMP_URL)
    if stamp.get("body_sha256") != EXPECTED_STAMP_SHA256:
        raise RuntimeError("live stamp hash is not the genesis stamp")
    try:
        rev = get(REVOCATION_URL)
    except Exception as e:
        # GAP CLOSED 2026-12-11 (workstream 4A): the old code fell back to
        # a saved revocation copy here, so an outage could have a trade
        # checked against a days-old revocation list. No fallback anymore.
        raise RuntimeError(f"live revocation unreadable — fail closed: {e}")
    # Preserve EVERY revocation field incl. revoked_delegation_ids;
    # shape-validate fail-closed (no defaults inventing a clean list).
    bad = validate_revocation(rev, require_delegation=True)
    if bad:
        raise RuntimeError(f"live revocation malformed — fail closed: {bad}")
    return stamp, rev


def verify_live_stamp(stamp, rev):
    return verify_stamp(stamp, PINNED, rev, anchor=_default_anchor(),
                        expected=GENESIS_CONTEXT,
                        min_revocation_epoch=MIN_REVOCATION_EPOCH)


GENESIS_BINDING = {"stamp_id": "twin-seal-genesis-1", "epoch": 1,
                   "merkle_root": "0xe46c67782e424cbf6ac5ebed8fec659ae3d9ebce24635be9330719fbf7995a32",
                   "blind_read_hash": "cc34c532a684695035de2edad62a6a1cef41e95b596c3ba4da9acd94febf68f5"}
def _live_stamp_body(stamp_body=None, rev=None):
    """Round5: trade path binds a VERIFIED stamp, never a caller dict.
    A supplied stamp_body is accepted only if its binding fields match
    the pinned genesis exactly; otherwise fetch live and verify both
    legs + revocation + anchor before trusting its body."""
    if stamp_body:
        for k, v in GENESIS_BINDING.items():
            if str(stamp_body.get(k)).lower() != str(v).lower():
                raise ValueError(f"stamp_body_not_verified_genesis:{k}")
        return stamp_body
    stamp, live_rev = fetch_live()
    active, reasons = verify_live_stamp(stamp, rev if rev is not None else live_rev)
    if not active:
        raise ValueError(f"live_stamp_not_active:{reasons}")
    return stamp["body"]


def _bind_to_stamp(pass_doc, stamp_body):
    b = pass_doc.get("body", {})
    for k in ("stamp_id", "blind_read_hash", "merkle_root", "epoch"):
        if str(b.get(k)).lower() != str(stamp_body.get(k)).lower():
            return [f"pass_not_bound_to_live_stamp:{k}"]
    return []


def _now_ts(now):
    """datetime -> epoch; finite number passes; anything else (NaN,
    inf, str) returns the value itself so the checker denies it
    now_not_finite_fail_closed instead of crashing here."""
    if now is None:
        return None
    if isinstance(now, datetime):
        return now.timestamp()
    return now


def per_trade_check(pass_doc, rev, wallet, chain_id, amount_usd, now=None,
                    spent=None, state=None, stamp_body=None,
                    merkle_root=None, *, dry_run=False):
    """Run the spec's per-trade check. dry_run=True peeks, never burns the pass. Returns (GateVerdict, reasons); bool(verdict) True only for allow_real, dry allow bool() False (round 7 tri-state).
    ULTIMATE LOCK: single-use + daily cap are enforced by the shared
    GateState (state=, default the module state file). The old `spent`
    set is accepted for caller compat but no longer enforced — the state
    file owns spent passes now. dry_run keyword-only exact bool;
    dry marker in-process only, never a receipt."""
    if type(dry_run) is not bool:
        return False, ["dry_run_not_exact_bool_fail_closed"]
    try:
        sb = _live_stamp_body(stamp_body, rev)
    except Exception as e:
        return False, [f"stamp_unverified_fail_closed:{e}"]
    bad = _bind_to_stamp(pass_doc, sb)
    if bad:
        return False, bad
    root = merkle_root or sb["merkle_root"]
    return check_gate_pass(pass_doc, PINNED, rev, wallet, chain_id,
                           amount_usd, root,
                           now=_now_ts(now),
                           state=state or _default_state(), dry_run=dry_run)


def per_trade_check_delegated(pass_doc, rev, wallet, chain_id, amount_usd,
                              now=None, pinned=None, ledger_records=None,
                              spent=None, state=None, stamp_body=None,
                              merkle_root=None, *, dry_run=False):
    """Per-trade check for a delegated pass. dry_run=True peeks, never burns the pass. Returns (GateVerdict, reasons); bool(verdict) True only for allow_real, dry allow bool() False (round 7 tri-state).
    ULTIMATE LOCK: the $1,000/day cap + single-use are enforced inside
    the checker from the shared GateState (state=, default the module
    state file). ledger_records/spent are accepted for caller compat but
    no longer enforced — the state file owns both now. dry_run
    keyword-only exact bool; marker in-process only, never a receipt."""
    if type(dry_run) is not bool:
        return False, ["dry_run_not_exact_bool_fail_closed"]
    try:
        sb = _live_stamp_body(stamp_body, rev)
    except Exception as e:
        return False, [f"stamp_unverified_fail_closed:{e}"]
    bad = _bind_to_stamp(pass_doc, sb)
    if bad:
        return False, bad
    root = merkle_root or sb["merkle_root"]
    return check_delegated_gate_pass(pass_doc, pinned or PINNED, rev, wallet,
                                     chain_id, amount_usd, root,
                                     now=_now_ts(now),
                                     state=state or _default_state(), dry_run=dry_run)


def gated_trade(pass_doc, rev, wallet, chain_id, amount_usd, action, now=None,
                delegated=False, spent=None, spent_path=None,
                ledger_records=None, pinned=None, state=None, stamp_body=None, merkle_root=None,
                *, dry_run=False):
    """Execute `action()` ONLY if the per-trade check allows it.

    action() takes no args and returns a dict describing what executed
    (e.g. tx hash). Returns a receipt dict either way — ALLOW + action
    result, or DENY + reasons. Nothing executes on DENY.
    delegated=True routes the check through the delegated-pass checker.
    ULTIMATE LOCK: single-use + the $1,000/day cap are enforced by the
    shared GateState (state=, default the module state file) inside the
    checker, under one transaction lock. The spent/spent_path bookkeeping
    below is the caller's local record only — enforcement lives in the
    state file. ledger_records is accepted for caller compat; the daily
    cap it used to enforce now lives in the GateState.
    pinned (delegated only) lets the battery run against test keys;
    production callers omit it.
    dry_run=True (keyword-only, exact bool): full check, action NOT
    executed, pass NOT consumed; receipt allow=False,
    verdict="allow_dry", executed=False, dry_run=True (round 7
    tri-state). Safe pre-flight; dummy-action simulation burns.
    Receipt is unsigned.
    """
    wall = datetime.now(timezone.utc)
    if type(dry_run) is not bool:
        return {"allow": False, "verdict": "deny", "executed": False,
                "dry_run": dry_run,
                "check_reasons": ["dry_run_not_exact_bool_fail_closed"],
                "wallet": wallet, "chain_id": chain_id,
                "amount_usd": amount_usd}
    if now is not None and not isinstance(now, datetime) \
            and not _finite_now(now):
        return {"allow": False, "verdict": "deny", "executed": False,
                "dry_run": dry_run,
                "check_reasons": ["now_not_finite_fail_closed"],
                "wallet": wallet, "chain_id": chain_id,
                "amount_usd": amount_usd}
    now_dt = max(now, wall) if isinstance(now, datetime) else wall
    spent_set = set(spent) if spent is not None else set()
    if spent_path is not None:
        spent_set |= load_spent(spent_path, now_dt.timestamp())
    checker = per_trade_check_delegated if delegated else per_trade_check
    kw = {"state": state or _default_state(), "stamp_body": stamp_body,
          "merkle_root": merkle_root, "dry_run": dry_run}
    if delegated:
        kw["pinned"] = pinned
    verdict, reasons = checker(pass_doc, rev, wallet, chain_id,
                               amount_usd, now=now_dt, **kw)
    # Round 7 tri-state: receipt "allow" True ONLY for allow_real.
    # Dry allow prints allow=False, verdict="allow_dry",
    # executed=False. Receipt remains UNSIGNED (in-process record).
    snap = getattr(verdict, "snapshot", None) or {}
    receipt = {"pass_body_sha256": snap.get("pass_hash")
               or hashlib.sha256(canonical(pass_doc["body"])).hexdigest(),
               "wallet": wallet, "chain_id": chain_id,
               "amount_usd": amount_usd,
               "allow": verdict.status == "allow_real",
               "verdict": verdict.status,
               "check_reasons": reasons,
               "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "assurance": "delegated-one-fresh-SLH-leg+24h-ML-scope" if delegated else "twin-both-legs-fresh",
               "dry_run": dry_run}
    if verdict.status != "allow_real":
        receipt["executed"] = False
        return receipt
    result = action()
    receipt["executed"] = True
    receipt["execution"] = result
    spent_hash = snap.get("pass_hash") or pass_doc["body_sha256"]
    spent_set.add(spent_hash)
    if spent is not None:
        spent.update(spent_set)
    if spent_path is not None:
        mark_spent(spent_path, spent_hash,
                   snap.get("expires_at") or pass_doc["body"]["expires_at"],
                   used_at=now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return receipt


if __name__ == "__main__":
    stamp, rev = fetch_live()
    active, reasons = verify_live_stamp(stamp, rev)
    print("live stamp:", "ACTIVE" if active else f"NOT ACTIVE {reasons}")
    print("body_sha256:", stamp["body_sha256"])
    print("verify-only copy: no issuer in this file")
