"""GateState — persistent single-use + daily-cap state for the Twin Seal gate.

ULTIMATE LOCK change (new module, Dec 11 2026). The published checkers were
stateless: a legitimately issued $100 delegated pass replayed 11x ($1,100) with
no daily-limit reason ever appearing (pre-open break test, Hole 2). This
module closes that hole.

Design:
  - One JSON file holds the spent set and the per-wallet UTC-day accumulator.
  - Every read-modify-write happens under an exclusive flock on a lock file
    in the same directory, so two concurrent trade-gate processes cannot
    both pass the same pass or both slip under the daily cap (anti-race).
  - Writes are atomic: write temp file in the same directory, fsync, then
    os.replace. A crash mid-write leaves the old file intact.
  - Unreadable / corrupt / unwritable state is an ERROR, never an empty
    store: the checker fails CLOSED (gate_state_unreadable_fail_closed).
    A missing file is created empty on first use ONLY if the directory is
    writable; if creation fails, that is also an error.
  - Spent keys are the RECOMPUTED sha256 of the canonical pass body —
    never the document's body_sha256 field (the v1 hole: the field was
    unverified and spoofable). Callers pass the recomputed hash in.
  - Daily accounting is keyed (wallet-lowercased, UTC date). The cap is
    taken from the delegation scope at call time, so a re-issued delegation
    with a tighter cap applies immediately. Amounts are ints (no floats).
  - Recording happens at AUTHORIZATION time (the checker allowed the trade).
    Settlement-time accounting, if the venue needs it, is a live-path
    concern and must be added where the trade settles — flag, don't assume.

No secrets, no network, no private keys. Stdlib only.
"""
import fcntl
import json
import os
import re
import tempfile
import threading
import time
from datetime import date, datetime, timedelta, timezone


class GateStateError(Exception):
    """State unreadable, corrupt, or unwritable — caller must fail closed."""


class GateVerdict:
    """Tri-state gate verdict (fix round 7).

    status is one of "allow_real" (pass consumed/recorded — the ONLY
    executable verdict), "allow_dry" (dry-run peek: would allow, pass
    NOT consumed), or "deny".

    __bool__ is True ONLY for allow_real. A bool-only integrator
    (`if allow: trade()`, `if result[0]: trade()`) therefore fails
    SAFE on a dry result instead of trading unconsumed (round 6/7
    break: 5 dry allows moved $500 with $0 recorded against the cap).
    Callers that mean pre-flight must check `.status == "allow_dry"`
    or `.allowed` explicitly. Equality with True holds only for
    allow_real; equality with the status string also works.

    A verdict is UNSIGNED and unbound: it is an in-process return
    value, never a receipt. Nothing signs it (the PQ legs sign the
    pass, not the verdict); logging/ledgering it as evidence is
    forgeable by typing. `snapshot` carries the verified fields the
    checker actually judged (pass_hash, cap, window) for in-process
    use by the outer layers — same unsigned status.
    """

    __slots__ = ("status", "snapshot")

    def __init__(self, status, snapshot=None):
        if status not in ("allow_real", "allow_dry", "deny"):
            raise ValueError(f"bad verdict status {status!r}")
        self.status = status
        self.snapshot = snapshot

    @classmethod
    def real(cls, snapshot=None):
        return cls("allow_real", snapshot)

    @classmethod
    def dry(cls, snapshot=None):
        return cls("allow_dry", snapshot)

    @classmethod
    def deny(cls, snapshot=None):
        return cls("deny", snapshot)

    @property
    def allowed(self):
        """Would-allow in either mode (real consumed, or dry peek)."""
        return self.status in ("allow_real", "allow_dry")

    @property
    def executable(self):
        """True only when the pass was actually consumed/recorded."""
        return self.status == "allow_real"

    def __bool__(self):
        return self.executable

    def __eq__(self, other):
        if isinstance(other, bool):
            return self.executable is other
        if isinstance(other, str):
            return self.status == other
        if isinstance(other, GateVerdict):
            return self.status == other.status
        return NotImplemented

    def __hash__(self):
        return hash(self.status)

    def __repr__(self):
        return f"GateVerdict({self.status!r})"


# Round 7: flock must never hang forever. A wedged/corrupt holder
# denies the gate (fail closed) instead of queueing trades behind it.
LOCK_TIMEOUT_SECONDS = 5.0

_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_day(day):
    """Strict YYYY-MM-DD real calendar date, else None. Round 7:
    distinct malformed day strings were distinct daily buckets
    (6 fake days = $6,000 under a $1,000 cap via the public API)."""
    if not isinstance(day, str) or not _DAY_RE.match(day):
        return None
    try:
        return date.fromisoformat(day)
    except ValueError:
        return None


def _validate_day(day):
    """Day must be a real date within wall-2d..wall+1d. A future-day
    record (2999-01-01) pruned every spent/daily entry and reset
    replay+cap same-day (round 7). Returns the date or raises."""
    parsed = _parse_day(day)
    if parsed is None:
        raise ValueError("day_malformed_fail_closed")
    wall_day = datetime.now(timezone.utc).date()
    if parsed < wall_day - timedelta(days=2) \
            or parsed > wall_day + timedelta(days=1):
        raise ValueError("day_out_of_range_fail_closed")
    return parsed


class GateState:
    """Persistent spent set + daily accumulator, JSON-backed, flock-guarded."""

    def __init__(self, path):
        # Round 6 fix: realpath so a symlink-aliased state path cannot
        # split the lock from the file it guards.
        self.path = os.path.realpath(path)
        self.lock_path = self.path + ".lock"
        directory = os.path.dirname(self.path)
        try:
            os.makedirs(directory, exist_ok=True)
        except Exception as exc:
            raise GateStateError(f"cannot create state dir {directory}: {exc}")
        # The lock file must exist to flock it; creating it is safe.
        try:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
        except Exception as exc:
            raise GateStateError(f"cannot create lock file {self.lock_path}: {exc}")

    # -- low-level, must be called with the lock held -------------------
    def _load_locked(self):
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            if os.path.exists(self.path + ".created"):
                raise GateStateError(
                    "state file missing after creation — fail closed "
                    "(deletion resets replay/cap; restore from backup)")
            return {"version": 1, "spent": {}, "daily": {}}
        except Exception as exc:
            raise GateStateError(f"state file unreadable/corrupt {self.path}: {exc}")
        if not isinstance(data, dict) or data.get("version") != 1:
            raise GateStateError(f"state file wrong version/shape {self.path}")
        spent = data.get("spent")
        daily = data.get("daily")
        if not isinstance(spent, dict) or not isinstance(daily, dict):
            raise GateStateError(f"state file wrong shape {self.path}")
        for k, v in daily.items():
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise GateStateError(f"daily accumulator corrupt for {k}")
            # Round 7: bucket day must be a real date — a malformed
            # bucket is cap-multiplier state, not housekeeping.
            if _parse_day(str(k).rsplit("|", 1)[-1]) is None:
                raise GateStateError(f"daily bucket day corrupt for {k}")
        for k, v in spent.items():
            if not isinstance(v, dict) or isinstance(
                    v.get("amount_usd"), bool) or not isinstance(
                    v.get("amount_usd"), int) or v["amount_usd"] <= 0:
                raise GateStateError(f"spent record corrupt for {k}")
            if _parse_day(v.get("day")) is None:
                raise GateStateError(f"spent record day corrupt for {k}")
        # Round 7 high-water mark: the latest trade day ever recorded.
        # Records for an earlier day deny (clock rollback cannot
        # resurrect a pruned bucket). Pre-round-7 state has no field;
        # derive it from the buckets present.
        hw = data.get("high_water_day")
        if hw is not None and _parse_day(hw) is None:
            raise GateStateError("high_water_day corrupt")
        if hw is None:
            days = [str(k).rsplit("|", 1)[-1] for k in daily]
            days += [v["day"] for v in spent.values()]
            data["high_water_day"] = max(days) if days else None
        return data

    def _save_locked(self, data):
        directory = os.path.dirname(self.path)
        try:
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=".gate-state-")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, sort_keys=True, separators=(",", ":"))
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
            fd2 = os.open(self.path + ".created", os.O_CREAT | os.O_WRONLY, 0o600)
            os.close(fd2)
        except Exception as exc:
            try:
                os.unlink(tmp)
            except Exception:
                pass
            raise GateStateError(f"cannot write state file {self.path}: {exc}")

    # -- public API ------------------------------------------------------
    def transaction(self):
        """Context manager: hold the exclusive lock for one check-and-record.

        Usage: with state.transaction() as tx: tx.try_record(...).
        The lock serializes concurrent gate processes; holding it across
        the check AND the record is what closes the race.
        """
        return _Transaction(self)

    def try_record(self, pass_hash, wallet, amount_usd, max_daily_usd, day):
        """Atomic check-and-record. Call ONLY after the pass otherwise
        allows (all signature/scope/time checks passed).

        pass_hash: recomputed sha256 hex of the canonical pass body.
        wallet: trade wallet (any case; lowercased internally).
        amount_usd: int trade amount. max_daily_usd: int cap from scope.
        day: UTC date string "YYYY-MM-DD" for the trade.

        Returns (verdict, reason): GateVerdict allow_real + reason
        None means recorded (bool(verdict) is True only then).
        GateVerdict deny + a named reason means NOT recorded.
        day must be a real YYYY-MM-DD within wall-2d..wall+1d and not
        before the state's high-water day (round 7).
        Raises GateStateError on unreadable/corrupt state (fail closed).
        """
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
            raise ValueError("amount_usd must be a positive int")
        if isinstance(max_daily_usd, bool) or not isinstance(max_daily_usd, int) or max_daily_usd <= 0:
            raise ValueError("max_daily_usd must be a positive int")
        with self.transaction() as tx:
            return tx.try_record(pass_hash, wallet, amount_usd,
                                 max_daily_usd, day)

    def daily_spent(self, wallet, day):
        """Read-only: USD already authorized for (wallet, UTC day)."""
        with self.transaction() as tx:
            return tx.daily_spent(wallet, day)

    def is_spent(self, pass_hash):
        """Read-only: True if this pass hash was already recorded."""
        with self.transaction() as tx:
            return tx.is_spent(pass_hash)

    def peek(self, pass_hash, wallet, amount_usd, max_daily_usd, day):
        """Read-only dry-run of try_record: same verdict, NO record.
        Round 6 (2026-12-12): a pre-flight check must not burn the pass.
        Validation is identical to try_record; an allow is a
        GateVerdict allow_dry (bool() False — bool-only callers fail
        safe) carrying the dry_run_pass_not_consumed marker. The
        verdict/marker are in-process only, unsigned and unbound —
        never a signed/logged receipt."""
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
            raise ValueError("amount_usd must be a positive int")
        if isinstance(max_daily_usd, bool) or not isinstance(max_daily_usd, int) or max_daily_usd <= 0:
            raise ValueError("max_daily_usd must be a positive int")
        with self.transaction() as tx:
            return tx.peek(pass_hash, wallet, amount_usd, max_daily_usd, day)


class _Transaction:
    # Round 7: locks held by THIS thread, by lock path. A nested
    # transaction on the same state self-deadlocked on flock (per-fd)
    # with no timeout; it now fails fast with a named error.
    _held = threading.local()

    def __init__(self, state):
        self.state = state
        self._lock_fh = None
        self._data = None
        self._dirty = False

    def _release(self):
        held = getattr(self._held, "paths", None)
        if held is not None:
            held.discard(self.state.lock_path)
        if self._lock_fh is not None:
            try:
                fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                self._lock_fh.close()
            except Exception:
                pass
            self._lock_fh = None

    def __enter__(self):
        held = getattr(self._held, "paths", None)
        if held is None:
            held = self._held.paths = set()
        if self.state.lock_path in held:
            raise GateStateError(
                "gate_state_nested_transaction_fail_closed")
        self._lock_fh = open(self.state.lock_path, "r+", encoding="utf-8")
        try:
            # Round 7: bounded flock — non-blocking retry to a deadline,
            # then fail closed. Never hang behind a wedged holder.
            deadline = time.monotonic() + LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    fcntl.flock(self._lock_fh.fileno(),
                                fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise GateStateError(
                            "gate_state_lock_timeout_fail_closed")
                    time.sleep(0.02)
            # Round 6 fix: if the lock file was unlinked/recreated while
            # we waited, our flock guards a dead inode and another
            # process can hold the live one — fail closed.
            live = os.stat(self.state.lock_path)
            held_st = os.fstat(self._lock_fh.fileno())
            if (live.st_ino, live.st_dev) != (held_st.st_ino, held_st.st_dev):
                raise GateStateError(
                    "lock file replaced under flock — fail closed")
            held.add(self.state.lock_path)
            # Round 7: load failure must unlock+close. Before, __exit__
            # never ran on a corrupt-state raise and the caller (or its
            # traceback) held LOCK_EX forever, wedging every later gate.
            self._data = self.state._load_locked()
        except BaseException:
            self._release()
            raise
        return self

    def __exit__(self, *exc):
        try:
            # Round 6 fix (dirty-flag): read/peek transactions NEVER
            # save and never bootstrap the state file. Only a recorded
            # spend writes. An exception rolls back (no save).
            if self._dirty and self._data is not None and exc[0] is None:
                self.state._save_locked(self._data)
        finally:
            self._release()
        return False

    def _check_day(self, day):
        """Validate day + high-water. Returns deny reason or None.
        Raises ValueError on malformed/out-of-range day (round 7)."""
        _validate_day(day)
        hw = self._data.get("high_water_day")
        if hw is not None and day < hw:
            return "day_before_high_water_mark_fail_closed"
        return None

    def try_record(self, pass_hash, wallet, amount_usd, max_daily_usd, day):
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
            raise ValueError("amount_usd must be a positive int")
        if isinstance(max_daily_usd, bool) or not isinstance(max_daily_usd, int) or max_daily_usd <= 0:
            raise ValueError("max_daily_usd must be a positive int")
        deny = self._check_day(day)
        if deny:
            return GateVerdict.deny(), deny
        wallet = str(wallet).lower()
        spent = self._data["spent"]
        daily = self._data["daily"]
        if pass_hash in spent:
            return GateVerdict.deny(), "pass_already_used_replay"
        key = f"{wallet}|{day}"
        used = daily.get(key, 0)
        if isinstance(used, bool) or not isinstance(used, int) or used < 0:
            raise GateStateError(f"daily accumulator corrupt for {key}")
        if used + amount_usd > max_daily_usd:
            return GateVerdict.deny(), "over_daily_limit"
        spent[pass_hash] = {"wallet": wallet, "amount_usd": amount_usd,
                            "day": day}
        daily[key] = used + amount_usd
        # Round 7 high-water: monotonic, persisted with the record.
        hw = self._data.get("high_water_day")
        self._data["high_water_day"] = day if hw is None else max(hw, day)
        # Prune (round 6, hardened round 7): passes live 15 minutes,
        # so entries >2 days before the high-water day belong to
        # long-expired passes. Cutoff derives from the VALIDATED
        # high-water day only — never from an unvalidated record day
        # (a future-day record once pruned everything).
        cutoff = (date.fromisoformat(self._data["high_water_day"])
                  - timedelta(days=2)).isoformat()
        for h in [h for h, r in spent.items() if r["day"] < cutoff]:
            del spent[h]
        for k in [k for k in daily if k.rsplit("|", 1)[-1] < cutoff]:
            del daily[k]
        self._dirty = True
        return GateVerdict.real(), None

    def peek(self, pass_hash, wallet, amount_usd, max_daily_usd, day):
        """try_record's verdict without the record. Never mutates,
        never saves (dirty-flag), same validation as try_record.
        Allow is GateVerdict allow_dry: bool() is False, so a
        bool-only caller cannot execute on it (round 7)."""
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
            raise ValueError("amount_usd must be a positive int")
        if isinstance(max_daily_usd, bool) or not isinstance(max_daily_usd, int) or max_daily_usd <= 0:
            raise ValueError("max_daily_usd must be a positive int")
        deny = self._check_day(day)
        if deny:
            return GateVerdict.deny(), deny
        wallet = str(wallet).lower()
        if pass_hash in self._data["spent"]:
            return GateVerdict.deny(), "pass_already_used_replay"
        used = self._data["daily"].get(f"{wallet}|{day}", 0)
        if isinstance(used, bool) or not isinstance(used, int) or used < 0:
            raise GateStateError(f"daily accumulator corrupt for {wallet}|{day}")
        if used + amount_usd > max_daily_usd:
            return GateVerdict.deny(), "over_daily_limit"
        return GateVerdict.dry(), "dry_run_pass_not_consumed"

    def daily_spent(self, wallet, day):
        return self._data["daily"].get(f"{str(wallet).lower()}|{day}", 0)

    def is_spent(self, pass_hash):
        return pass_hash in self._data["spent"]
