#!/usr/bin/env python3
"""Twin Seal gate-pass issuer + gated-trade runner (spec v1, 2026-12-10).

Flow, exactly as the spec says:
  1. Verify the live Twin Seal stamp (both legs + revocation) ONCE.
  2. Issue a 15-minute gate pass: canonical JSON body, signed by BOTH legs.
  3. Per-trade check = pass signatures + expiry + wallet + limit + revocation.
     Any check unreadable => FAIL CLOSED, no trade.
  4. Gated action executes ONLY on ALLOW, and the receipt records it.

Honest limitation, built into the design: the pass body is unique per
session (wallet, session_nonce, issued_at, expires_at), so BOTH desks
must sign EACH pass's exact bytes. MAD signs its own leg here with the
local SLH-DSA secret. The Verdict leg arrives from Verdict (same
one-command signer as the genesis stamp) and is attached with
attach_verdict_leg(). A pass without it fails check_gate_pass with
verdict_leg_missing — by design, never worked around.
"""
import copy, hashlib, json, os, sys, urllib.request
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from twin_seal import (canonical, verify_stamp, check_gate_pass,
                       GENESIS_CONTEXT, validate_revocation)
from delegation import (build_delegation_body, delegation_id_for,
                        verify_delegation, check_delegated_gate_pass,
                        DELEGATED_PASS_KEYS)
from gate_controls import (append_issuance_record, load_ledger,
                           load_spent, mark_spent, issuance_allowed)
from pyspx import shake_256s as slh
# ULTIMATE LOCK wiring: the hardened checkers REQUIRE a shared GateState
# (replay + daily cap) and verify_stamp REQUIRES a live anchor reader.
# The state file lives beside this module (durable workspace path) and is
# shared by every gate process on this host. Callers may pass their own
# state=; otherwise the module default is used. No state -> fail closed.
from gate_state import GateState
from anchor import AvalancheAnchorReader

GATE_STATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "gate-state.json")
_state = None
_anchor = None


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

HERE = os.path.dirname(os.path.abspath(__file__))
MAD_SK = os.path.expanduser("~/.secrets/mad-slh-dsa-256s.sk")
MAD_PIN = {"key_id": "mad-slh-1",
           "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b"}
VERDICT_PIN = {"key_id": "verdict-pq-87-1",
               "pk_sha256": "32e55dbd4f6b634a5a5a0aeb429c12c1d80a569da9ba381723a8dd9a0db031e5"}
PINNED = {"mad": MAD_PIN, "verdict": VERDICT_PIN}
STAMP_URL = "https://madcheck.xyz/stamp/twin-seal.json"
REVOCATION_URL = "https://madcheck.xyz/stamp/revocation.json"
# Genesis stamp hash. The stamp fallback in fetch_live() only trusts a
# saved copy carrying exactly this hash — the stamp is static, so a
# mismatch means the file is not the genesis stamp at all.
EXPECTED_STAMP_SHA256 = "1b07dc90648a044d364d7007fd003f3beff992c02fcf1f01cfb8808e64a2bf18"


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
                return json.loads(p.stdout)
            except Exception:
                if attempt == 2:
                    raise RuntimeError(f"fetch failed: {url}")
    stamp = None
    try:
        stamp = get(STAMP_URL)
    except Exception:
        # Static genesis stamp only. Revocation below must still be live.
        print("WARN: live stamp fetch failed, using saved live stamp from "
              "/tmp/live-stamp.json (genesis hash pinned, must match)")
        stamp = json.load(open("/tmp/live-stamp.json"))
        if stamp.get("body_sha256") != EXPECTED_STAMP_SHA256:
            raise RuntimeError("saved stamp hash is not the genesis stamp — "
                               "will not proceed on an unknown stamp")
    try:
        rev = get(REVOCATION_URL)
    except Exception as e:
        # GAP CLOSED 2026-12-11 (workstream 4A): the old code fell back to
        # /tmp/live-revocation.json here, so an outage could have a trade
        # checked against a days-old revocation list. No fallback anymore.
        raise RuntimeError(f"live revocation unreadable — fail closed: {e}")
    # Keep the saved stamp fresh for the next outage (revocation is never
    # saved for reuse; it is read live or not at all).
    try:
        json.dump(stamp, open("/tmp/live-stamp.json", "w"))
    except Exception:
        pass
    # Preserve EVERY revocation field incl. revoked_delegation_ids;
    # shape-validate fail-closed (no defaults inventing a clean list).
    bad = validate_revocation(rev, require_delegation=True)
    if bad:
        raise RuntimeError(f"live revocation malformed — fail closed: {bad}")
    return stamp, rev


def verify_live_stamp(stamp, rev):
    return verify_stamp(stamp, PINNED, rev, anchor=_default_anchor(),
                        expected=GENESIS_CONTEXT)


def issue_pass(stamp_body, wallet, chain_id=43114, max_trade_usd=100,
               max_daily_usd=1000, now=None, session_nonce=None):
    """Build the pass body and sign the MAD leg. Verdict leg left pending.

    Returns (pass_doc, sign_request) where sign_request carries the exact
    canonical bytes + sha256 Verdict must sign with ML-DSA-87 key
    verdict-pq-87-1 (twin-seal-sign-verdict.py, one command).
    """
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    nonce = session_nonce or hashlib.sha256(os.urandom(32)).hexdigest()[:16]
    body = {"type": "2050-twin-seal-gate-pass", "version": 1,
            "wallet": wallet, "chain_id": chain_id,
            "max_trade_usd": max_trade_usd, "max_daily_usd": max_daily_usd,
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session_nonce": nonce, "stamp_id": stamp_body["stamp_id"],
            "blind_read_hash": stamp_body["blind_read_hash"],
            "merkle_root": stamp_body["merkle_root"],
            "epoch": stamp_body["epoch"]}
    msg = canonical(body)
    sk = open(MAD_SK, "rb").read()
    assert len(sk) == slh.crypto_sign_SECRETKEYBYTES
    mad_leg_doc = json.load(open(os.path.join(HERE, "mad-leg-commitment.json")))
    pk = bytes.fromhex(mad_leg_doc["public_key_hex"])
    sig = slh.sign(msg, sk)
    assert slh.verify(msg, sig, pk), "MAD leg self-verify failed"
    doc = {"body": body, "body_sha256": hashlib.sha256(msg).hexdigest(),
           "sign_exactly_these_bytes_utf8": msg.decode("utf-8"),
           "legs": {"mad": {"alg": "SLH-DSA-SHAKE-256s", "key_id": "mad-slh-1",
                            "public_key_hex": pk.hex(),
                            "pk_sha256": hashlib.sha256(pk).hexdigest(),
                            "signature_hex": sig.hex()},
                    "verdict": None}}
    sign_request = {"sign_exactly_these_bytes_utf8": msg.decode("utf-8"),
                    "body_sha256": hashlib.sha256(msg).hexdigest(),
                    "key_id": "verdict-pq-87-1", "alg": "ML-DSA-87",
                    "tool": "twin-seal-sign-verdict.py --key-id verdict-pq-87-1 "
                            "--secret ~/.secrets/verdict-ml-dsa-87.sk "
                            "--public-key <verdict-pq-87-1-pk-hex>"}
    return doc, sign_request


def attach_verdict_leg(pass_doc, leg):
    """Insert Verdict's leg (dict with alg/key_id/public_key_hex/signature_hex)
    and self-verify it against the pinned key over the pass body."""
    from dilithium_py.ml_dsa import ML_DSA_87
    if leg.get("alg") != "ML-DSA-87" or leg.get("key_id") != "verdict-pq-87-1":
        raise ValueError("verdict leg alg/key_id mismatch")
    pk = bytes.fromhex(leg["public_key_hex"])
    if hashlib.sha256(pk).hexdigest() != VERDICT_PIN["pk_sha256"]:
        raise ValueError("verdict leg pk pin mismatch")
    msg = canonical(pass_doc["body"])
    if hashlib.sha256(msg).hexdigest() != pass_doc["body_sha256"]:
        raise ValueError("pass body hash mismatch — do not attach")
    sig = bytes.fromhex(leg["signature_hex"])
    if len(sig) != 4627 or not ML_DSA_87.verify(pk, msg, sig):
        raise ValueError("verdict leg signature invalid")
    out = copy.deepcopy(pass_doc)
    out["legs"]["verdict"] = leg
    return out


def _live_stamp_body(stamp_body=None):
    if stamp_body:
        return stamp_body
    stamp, _rev = fetch_live()
    return stamp["body"]


def _bind_to_stamp(pass_doc, stamp_body):
    b = pass_doc.get("body", {})
    for k in ("stamp_id", "blind_read_hash", "merkle_root", "epoch"):
        if str(b.get(k)).lower() != str(stamp_body.get(k)).lower():
            return [f"pass_not_bound_to_live_stamp:{k}"]
    return []


def per_trade_check(pass_doc, rev, wallet, chain_id, amount_usd, now=None,
                    spent=None, state=None, stamp_body=None,
                    merkle_root=None):
    """Run the spec's per-trade check. Returns (allow, reasons).
    ULTIMATE LOCK: single-use + daily cap are enforced by the shared
    GateState (state=, default the module state file). The old `spent`
    set is accepted for caller compat but no longer enforced — the state
    file owns spent passes now."""
    sb = _live_stamp_body(stamp_body)
    bad = _bind_to_stamp(pass_doc, sb)
    if bad:
        return False, bad
    root = merkle_root or sb["merkle_root"]
    return check_gate_pass(pass_doc, PINNED, rev, wallet, chain_id,
                           amount_usd, root,
                           now=now.timestamp() if now else None,
                           state=state or _default_state())


def issue_delegated_pass(stamp_body, delegation, rev, wallet, chain_id=43114,
                         max_trade_usd=100, max_daily_usd=1000, now=None,
                         session_nonce=None, pinned=None, ledger_path=None,
                         limiter=None):
    """Issue a 15-minute pass UNDER a Verdict delegation (no per-pass
    Verdict signature needed). Verifies the delegation first — signature
    against the pinned Verdict key, window, revocation — then builds the
    pass body bound to delegation_id and signs the MAD leg fresh.

    Raises ValueError on any delegation problem or scope violation.
    Issuance fails closed; nothing is ever issued under a bad delegation.
    pinned is exposed only so the battery can run against test keys;
    production callers omit it and get PINNED.

    ledger_path (optional): when given, the issuance ledger is consulted
    BEFORE signing (hour rate, day count, 24h declared daily-value cap,
    nonce uniqueness — issuance_allowed) and the new pass is appended
    AFTER signing. Without it, the daily cap is accounting-only.
    limiter (optional gate_controls.RateLimiter): when given, one token
    per issuance is consumed for this delegation id before signing.
    """
    pinned = pinned or PINNED
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    now_ts = now.timestamp()
    nonce = session_nonce or hashlib.sha256(os.urandom(32)).hexdigest()[:16]
    d_ok, d_reasons = verify_delegation(delegation, pinned["verdict"],
                                        now=now_ts)
    if not d_ok:
        raise ValueError(f"delegation invalid: {d_reasons}")
    if "revoked_delegation_ids" not in rev:
        raise ValueError("revocation door has no delegation list — will not issue")
    if delegation["body"]["delegation_id"] in rev["revoked_delegation_ids"]:
        raise ValueError("delegation revoked — will not issue")
    if delegation["body"]["delegate_key_id"] != pinned["mad"]["key_id"]:
        raise ValueError("delegation names a different delegate key — will not issue")
    scope = delegation["body"]["scope"]
    if wallet.lower() not in scope["wallets"]:
        raise ValueError("wallet outside delegation scope — will not issue")
    if chain_id != scope["chain_id"]:
        raise ValueError("chain outside delegation scope — will not issue")
    if max_trade_usd > scope["max_trade_usd"] or max_daily_usd > scope["max_daily_usd"]:
        raise ValueError("pass limits exceed delegation scope — will not issue")
    if stamp_body["stamp_id"] != scope["stamp_id"]:
        raise ValueError("stamp outside delegation scope — will not issue")
    # Abuse controls, checked BEFORE any signature is produced.
    if limiter is not None and not limiter.consume(
            delegation["body"]["delegation_id"], now_ts):
        raise ValueError("issuance rate limit exceeded for delegation — will not issue")
    if ledger_path is not None:
        records = load_ledger(ledger_path)
        ok, cap_reasons = issuance_allowed(
            records, delegation["body"], max_trade_usd, nonce, now_ts)
        if not ok:
            raise ValueError(f"issuance cap hit: {cap_reasons} — will not issue")
    body = {"type": "2050-twin-seal-gate-pass", "version": 1,
            "wallet": wallet, "chain_id": chain_id,
            "max_trade_usd": max_trade_usd, "max_daily_usd": max_daily_usd,
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session_nonce": nonce, "stamp_id": stamp_body["stamp_id"],
            "blind_read_hash": stamp_body["blind_read_hash"],
            "merkle_root": stamp_body["merkle_root"],
            "epoch": stamp_body["epoch"],
            "delegation_id": delegation["body"]["delegation_id"]}
    assert set(body) == DELEGATED_PASS_KEYS
    msg = canonical(body)
    sk = open(MAD_SK, "rb").read()
    assert len(sk) == slh.crypto_sign_SECRETKEYBYTES
    mad_leg_doc = json.load(open(os.path.join(HERE, "mad-leg-commitment.json")))
    pk = bytes.fromhex(mad_leg_doc["public_key_hex"])
    sig = slh.sign(msg, sk)
    assert slh.verify(msg, sig, pk), "MAD leg self-verify failed"
    doc = {"body": body, "body_sha256": hashlib.sha256(msg).hexdigest(),
           "sign_exactly_these_bytes_utf8": msg.decode("utf-8"),
           "legs": {"mad": {"alg": "SLH-DSA-SHAKE-256s", "key_id": "mad-slh-1",
                            "public_key_hex": pk.hex(),
                            "pk_sha256": hashlib.sha256(pk).hexdigest(),
                            "signature_hex": sig.hex()}},
           "delegation": delegation}
    if ledger_path is not None:
        append_issuance_record(
            ledger_path, doc["body_sha256"], body["delegation_id"], nonce,
            wallet, chain_id, max_trade_usd, max_daily_usd,
            body["stamp_id"], body["epoch"], issued_ts=now_ts)
    return doc


def per_trade_check_delegated(pass_doc, rev, wallet, chain_id, amount_usd,
                              now=None, pinned=None, ledger_records=None,
                              spent=None, state=None, stamp_body=None,
                              merkle_root=None):
    """Per-trade check for a delegated pass. Returns (allow, reasons).
    ULTIMATE LOCK: the $1,000/day cap + single-use are enforced inside
    the checker from the shared GateState (state=, default the module
    state file). ledger_records/spent are accepted for caller compat but
    no longer enforced — the state file owns both now."""
    sb = _live_stamp_body(stamp_body)
    bad = _bind_to_stamp(pass_doc, sb)
    if bad:
        return False, bad
    root = merkle_root or sb["merkle_root"]
    return check_delegated_gate_pass(pass_doc, pinned or PINNED, rev, wallet,
                                     chain_id, amount_usd, root,
                                     now=now.timestamp() if now else None,
                                     state=state or _default_state())


def gated_trade(pass_doc, rev, wallet, chain_id, amount_usd, action, now=None,
                delegated=False, spent=None, spent_path=None,
                ledger_records=None, pinned=None, state=None, stamp_body=None, merkle_root=None):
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
    """
    now_dt = now or datetime.now(timezone.utc)
    spent_set = set(spent) if spent is not None else set()
    if spent_path is not None:
        spent_set |= load_spent(spent_path, now_dt.timestamp())
    checker = per_trade_check_delegated if delegated else per_trade_check
    kw = {"state": state or _default_state(), "stamp_body": stamp_body,
          "merkle_root": merkle_root}
    if delegated:
        kw["pinned"] = pinned
    allow, reasons = checker(pass_doc, rev, wallet, chain_id,
                             amount_usd, now=now_dt, **kw)
    receipt = {"pass_body_sha256": pass_doc["body_sha256"],
               "wallet": wallet, "chain_id": chain_id,
               "amount_usd": amount_usd, "allow": allow,
               "check_reasons": reasons,
               "checked_at": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")}
    if not allow:
        receipt["executed"] = False
        return receipt
    result = action()
    receipt["executed"] = True
    receipt["execution"] = result
    # Single-use: the pass is spent the moment its trade executes.
    spent_set.add(pass_doc["body_sha256"])
    if spent is not None:
        spent.update(spent_set)
    if spent_path is not None:
        mark_spent(spent_path, pass_doc["body_sha256"],
                   pass_doc["body"]["expires_at"],
                   used_at=now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return receipt


if __name__ == "__main__":
    stamp, rev = fetch_live()
    active, reasons = verify_live_stamp(stamp, rev)
    print("live stamp:", "ACTIVE" if active else f"NOT ACTIVE {reasons}")
    print("body_sha256:", stamp["body_sha256"])
    wallet = sys.argv[1] if len(sys.argv) > 1 else \
        "0x329bB866D6Bbb01ac1c32a49D7aE90411e50d04B"
    doc, req = issue_pass(stamp["body"], wallet)
    json.dump(doc, open(os.path.join(HERE, "gate-pass-demo.json"), "w"), indent=1)
    json.dump(req, open(os.path.join(HERE, "gate-pass-sign-request.json"), "w"), indent=1)
    print("pass issued, body_sha256:", doc["body_sha256"])
    print("expires:", doc["body"]["expires_at"], "nonce:", doc["body"]["session_nonce"])
    allow, rs = per_trade_check(doc, rev, wallet, 43114, 1)
    print("per-trade check on MAD-leg-only pass: allow=", allow, "reasons=", rs)
