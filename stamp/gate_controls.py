#!/usr/bin/env python3
"""Gate abuse controls for Twin Seal delegated issuance (workstream 4B).

Three enforceable pieces the stateless v1 checker did NOT have:

  1. ISSUANCE LEDGER — an append-only, hash-chained JSONL log of every
     pass issued under a delegation (pass hash, delegation id, timestamp,
     wallet, chain, limits, session nonce). The checker can consult it
     (pass `ledger_records=` to check_delegated_gate_pass) and then the
     $1,000/day cap stops being accounting-only: the checker refuses a
     pass when the delegation's 24h DECLARED value (sum of max_trade_usd
     of passes issued under it) plus this pass would exceed the scope's
     max_daily_usd. Declared value, not settled value — a pass issued
     with max_trade_usd=100 consumes $100 of budget even if the trade
     settles for $1. That errs fail-closed, which is the right direction.

  2. SINGLE-USE PASSES — a spent-pass store. A pass body is valid for
     15 minutes and the v1 checker is stateless, so without this the
     SAME pass authorizes an UNLIMITED number of $100 trades inside its
     window (replay by the named wallet, or by anyone who observed the
     pass — the wallet check binds the trade to the wallet, not to the
     presenter). Pass `spent=` (a set of body_sha256 hex) to either
     checker and a replayed pass is denied with pass_already_used_replay.
     gated_trade() marks the pass spent on ALLOW. File-backed store
     helpers (load_spent / mark_spent) persist it across runs.

  3. RATE LIMITS — in-memory token buckets. Issuance: burst 4, refill
     12/hour per delegation (a legit pass lasts 15 minutes, so sustained
     issuance above ~4/hour is already suspicious; burst covers retries).
     Per-trade checks: burst 10, refill 30/minute per wallet.

HONEST LIMITS — read before trusting these controls:
  * The ledger is tamper-EVIDENT, not tamper-PROOF against the issuer.
    Each record chains to the previous record's hash, so silent edits
    are detectable by verify_ledger() — but a compromised issuer holds
    nothing secret here and could rewrite the whole chain from scratch.
    The daily-value check is therefore only as honest as the ledger
    copy the CHECKER reads. If issuer and checker share one file on
    one host, a compromised issuer defeats it. The control becomes a
    real bound only when the checker reads a ledger the issuer cannot
    rewrite (append-only store, separate host, or an on-chain anchor).
    That separation is future work, not in this file.
  * The spent set is per-checker-instance unless persisted to a shared
    store. Two checkers that do not share a spent store will each allow
    the same pass once. Same separation caveat as the ledger.
  * Rate limits are in-process memory. They bound one process, not a
    distributed fleet. A restart resets the buckets (fail-open on that
    axis only — the ledger caps still bind).
  * All three controls are OPT-IN at the call site (ledger_records= /
    spent= / ledger_path=). A caller that does not pass them gets the
    old behavior. The battery proves the enforced path; the unenforced
    path is documented, not hidden.
"""
import hashlib
import json
import os
from datetime import datetime, timezone

from twin_seal import canonical

# --- Tunable caps (founder-visible; changing them is a scope decision) ---
MAX_PASSES_PER_DELEGATION_PER_HOUR = 12
MAX_PASSES_PER_DELEGATION_PER_DAY = 40  # count backstop; the $ value cap binds first
ISSUANCE_BURST = 4                      # token-bucket burst per delegation
ISSUANCE_REFILL_PER_HOUR = 12           # sustained issuance rate per delegation
CHECKS_BURST_PER_WALLET = 10
CHECKS_REFILL_PER_MINUTE = 30

LEDGER_GENESIS_PREV = "0" * 64


def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _fmt(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- ledger ---

def record_hash_for(record):
    """sha256 of the canonical record WITHOUT its record_hash field."""
    stripped = {k: v for k, v in record.items() if k != "record_hash"}
    return hashlib.sha256(canonical(stripped)).hexdigest()


def append_issuance_record(path, pass_body_sha256, delegation_id,
                           session_nonce, wallet, chain_id, max_trade_usd,
                           max_daily_usd, stamp_id, epoch, issued_ts=None):
    """Append one issuance record to the hash-chained JSONL ledger.

    Single-writer assumption: concurrent issuers appending to the same
    file need an external lock (not implemented — see module docstring).
    Returns the record dict. The file is created with its parent dir.
    """
    issued_ts = int(issued_ts if issued_ts is not None
                    else datetime.now(timezone.utc).timestamp())
    # int epoch seconds: canonical() rejects floats, and second
    # precision is all the ledger needs.
    records = load_ledger(path)
    prev = records[-1]["record_hash"] if records else LEDGER_GENESIS_PREV
    record = {"seq": len(records) + 1,
              "prev_hash": prev,
              "issued_at": _fmt(issued_ts),
              "issued_ts": issued_ts,
              "pass_body_sha256": pass_body_sha256,
              "delegation_id": delegation_id,
              "session_nonce": session_nonce,
              "wallet": wallet.lower(),
              "chain_id": chain_id,
              "max_trade_usd": max_trade_usd,
              "max_daily_usd": max_daily_usd,
              "stamp_id": stamp_id,
              "epoch": epoch}
    record["record_hash"] = record_hash_for(record)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return record


def load_ledger(path):
    """Load the ledger file. Missing file == empty ledger, not an error
    (a fresh issuer has issued nothing yet). Corrupt lines raise."""
    if not os.path.exists(path):
        return []
    records = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def verify_ledger(records):
    """Verify seq, prev-hash chain, and every record hash. Returns
    (ok, reasons). Detects silent edits and truncations; does NOT
    detect a full-chain rewrite by someone who recomputes every hash
    (see module docstring — tamper-evident, not tamper-proof)."""
    reasons = []
    prev = LEDGER_GENESIS_PREV
    for i, r in enumerate(records):
        if r.get("seq") != i + 1:
            reasons.append(f"ledger_seq_break_at_{i + 1}")
        if r.get("prev_hash") != prev:
            reasons.append(f"ledger_chain_break_at_seq_{r.get('seq')}")
        if r.get("record_hash") != record_hash_for(r):
            reasons.append(f"ledger_record_hash_mismatch_seq_{r.get('seq')}")
        prev = r.get("record_hash", prev)
    return (not reasons), reasons


def delegation_totals(records, delegation_id, since_ts):
    """(count, declared_usd) for passes issued under delegation_id at or
    after since_ts. declared_usd sums max_trade_usd — the worst case the
    delegation authorized, not what settled."""
    sel = [r for r in records
           if r.get("delegation_id") == delegation_id
           and r.get("issued_ts", 0) >= since_ts]
    return len(sel), sum(r.get("max_trade_usd", 0) for r in sel)


def issuance_allowed(records, delegation_body, candidate_max_trade_usd,
                     candidate_nonce, now_ts=None):
    """Would issuing one more pass under this delegation be allowed?
    Enforces the hour rate, the day count backstop, the 24h DECLARED
    daily-value cap, and session-nonce uniqueness under the delegation.
    Returns (ok, reasons). The caller (issue_delegated_pass) refuses on
    any reason; the checker (check_delegated_gate_pass) denies on them.
    """
    now_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    reasons = []
    scope = delegation_body["scope"]
    del_id = delegation_body["delegation_id"]
    hour_count, _ = delegation_totals(records, del_id, now_ts - 3600)
    if hour_count >= MAX_PASSES_PER_DELEGATION_PER_HOUR:
        reasons.append("issuance_rate_hour_exceeded")
    day_count, day_value = delegation_totals(records, del_id, now_ts - 86400)
    if day_count >= MAX_PASSES_PER_DELEGATION_PER_DAY:
        reasons.append("issuance_count_day_exceeded")
    if day_value + candidate_max_trade_usd > scope["max_daily_usd"]:
        reasons.append("delegation_daily_value_exceeded")
    if any(r.get("delegation_id") == del_id
           and r.get("session_nonce") == candidate_nonce for r in records):
        reasons.append("pass_nonce_reused")
    return (not reasons), reasons


# ------------------------------------------------------------ spent store ---

def load_spent(path, now_ts=None):
    """Load the spent-pass store file. Returns a set of pass body_sha256
    hex values still inside their pass window (expired entries are
    dead passes anyway and are pruned, not returned). Missing file ==
    empty set."""
    now_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    if not os.path.exists(path):
        return set()
    try:
        doc = json.load(open(path, encoding="utf-8"))
    except Exception:
        return set()
    out = set()
    for h, entry in (doc.get("passes") or {}).items():
        try:
            if _ts(entry["expires_at"]) > now_ts:
                out.add(h)
        except Exception:
            continue
    return out


def mark_spent(path, pass_body_sha256, expires_at, used_at=None):
    """Record a pass hash as spent. Prunes entries whose pass window has
    closed. Returns the set of live spent hashes after the write."""
    now_ts = datetime.now(timezone.utc).timestamp()
    used_at = used_at or _fmt(now_ts)
    doc = {"version": 1, "passes": {}}
    if os.path.exists(path):
        try:
            doc = json.load(open(path, encoding="utf-8"))
            doc.setdefault("passes", {})
        except Exception:
            doc = {"version": 1, "passes": {}}
    doc["passes"] = {h: e for h, e in doc["passes"].items()
                     if _ts(e.get("expires_at", "1970-01-01T00:00:00Z")) > now_ts}
    doc["passes"][pass_body_sha256] = {"used_at": used_at,
                                       "expires_at": expires_at}
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return set(doc["passes"])


# ------------------------------------------------------------ rate limiter ---

class RateLimiter:
    """In-memory token bucket, keyed (per delegation id, per wallet...).
    Bounds ONE process; a restart resets the buckets (fail-open on this
    axis only — the ledger caps still bind). Not a distributed limiter.
    """

    def __init__(self, capacity, refill_per_sec):
        self.capacity = float(capacity)
        self.refill_per_sec = float(refill_per_sec)
        self._state = {}  # key -> (tokens, last_ts)

    def consume(self, key, now_ts=None, tokens=1):
        """True if the tokens were available (and are now spent)."""
        now_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
        have, last = self._state.get(key, (self.capacity, now_ts))
        have = min(self.capacity, have + (now_ts - last) * self.refill_per_sec)
        if have < tokens:
            self._state[key] = (have, now_ts)
            return False
        self._state[key] = (have - tokens, now_ts)
        return True

    def available(self, key, now_ts=None):
        now_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
        have, last = self._state.get(key, (self.capacity, now_ts))
        return min(self.capacity, have + (now_ts - last) * self.refill_per_sec)


def issuance_limiter():
    """Burst 4, refill 12/hour, per delegation id."""
    return RateLimiter(ISSUANCE_BURST, ISSUANCE_REFILL_PER_HOUR / 3600.0)


def check_limiter():
    """Burst 10, refill 30/minute, per wallet."""
    return RateLimiter(CHECKS_BURST_PER_WALLET, CHECKS_REFILL_PER_MINUTE / 60.0)
