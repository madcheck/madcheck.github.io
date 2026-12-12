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
import tempfile
from datetime import date, timedelta


class GateStateError(Exception):
    """State unreadable, corrupt, or unwritable — caller must fail closed."""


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
        for k, v in spent.items():
            if not isinstance(v, dict) or isinstance(
                    v.get("amount_usd"), bool) or not isinstance(
                    v.get("amount_usd"), int) or v["amount_usd"] <= 0:
                raise GateStateError(f"spent record corrupt for {k}")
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

        Returns (ok, reason): ok True + reason None means recorded.
        ok False + reason "pass_already_used_replay" or
        "over_daily_limit" means NOT recorded and the trade must be denied.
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
        Validation is identical to try_record; an allow carries the
        dry_run_pass_not_consumed marker at this layer too. The marker
        is in-process only — never a signed/logged receipt field."""
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
            raise ValueError("amount_usd must be a positive int")
        if isinstance(max_daily_usd, bool) or not isinstance(max_daily_usd, int) or max_daily_usd <= 0:
            raise ValueError("max_daily_usd must be a positive int")
        with self.transaction() as tx:
            return tx.peek(pass_hash, wallet, amount_usd, max_daily_usd, day)


class _Transaction:
    def __init__(self, state):
        self.state = state
        self._lock_fh = None
        self._data = None
        self._dirty = False

    def __enter__(self):
        self._lock_fh = open(self.state.lock_path, "r+", encoding="utf-8")
        fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_EX)
        # Round 6 fix: if the lock file was unlinked/recreated while we
        # waited, our flock guards a dead inode and another process can
        # hold the live one — fail closed instead of racing.
        try:
            live = os.stat(self.state.lock_path)
            held = os.fstat(self._lock_fh.fileno())
            if (live.st_ino, live.st_dev) != (held.st_ino, held.st_dev):
                raise GateStateError(
                    "lock file replaced under flock — fail closed")
        except GateStateError:
            fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
            self._lock_fh.close()
            raise
        except Exception as exc:
            fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
            self._lock_fh.close()
            raise GateStateError(f"lock inode check failed: {exc}")
        self._data = self.state._load_locked()
        return self

    def __exit__(self, *exc):
        try:
            # Round 6 fix (dirty-flag): read/peek transactions NEVER
            # save and never bootstrap the state file. Only a recorded
            # spend writes. An exception rolls back (no save).
            if self._dirty and self._data is not None and exc[0] is None:
                self.state._save_locked(self._data)
        finally:
            try:
                fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_fh.close()
        return False

    def try_record(self, pass_hash, wallet, amount_usd, max_daily_usd, day):
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
            raise ValueError("amount_usd must be a positive int")
        if isinstance(max_daily_usd, bool) or not isinstance(max_daily_usd, int) or max_daily_usd <= 0:
            raise ValueError("max_daily_usd must be a positive int")
        wallet = str(wallet).lower()
        spent = self._data["spent"]
        daily = self._data["daily"]
        if pass_hash in spent:
            return False, "pass_already_used_replay"
        key = f"{wallet}|{day}"
        used = daily.get(key, 0)
        if isinstance(used, bool) or not isinstance(used, int) or used < 0:
            raise GateStateError(f"daily accumulator corrupt for {key}")
        if used + amount_usd > max_daily_usd:
            return False, "over_daily_limit"
        spent[pass_hash] = {"wallet": wallet, "amount_usd": amount_usd,
                            "day": day}
        daily[key] = used + amount_usd
        # Prune (round 6): passes live 15 minutes, so a spent entry
        # whose trade day is >2 days before this record's day belongs
        # to a long-expired pass — the expiry check denies its replay
        # before the spent set is consulted. Same for daily buckets.
        try:
            cutoff = (date.fromisoformat(str(day))
                      - timedelta(days=2)).isoformat()
            for h in [h for h, r in spent.items()
                      if isinstance(r, dict) and str(r.get("day", "")) < cutoff]:
                del spent[h]
            for k in [k for k in daily if k.rsplit("|", 1)[-1] < cutoff]:
                del daily[k]
        except Exception:
            pass  # prune is housekeeping; never block a record on it
        self._dirty = True
        return True, None

    def peek(self, pass_hash, wallet, amount_usd, max_daily_usd, day):
        """try_record's verdict without the record. Never mutates,
        never saves (dirty-flag), same validation as try_record."""
        if isinstance(amount_usd, bool) or not isinstance(amount_usd, int) or amount_usd <= 0:
            raise ValueError("amount_usd must be a positive int")
        if isinstance(max_daily_usd, bool) or not isinstance(max_daily_usd, int) or max_daily_usd <= 0:
            raise ValueError("max_daily_usd must be a positive int")
        wallet = str(wallet).lower()
        if pass_hash in self._data["spent"]:
            return False, "pass_already_used_replay"
        used = self._data["daily"].get(f"{wallet}|{day}", 0)
        if isinstance(used, bool) or not isinstance(used, int) or used < 0:
            raise GateStateError(f"daily accumulator corrupt for {wallet}|{day}")
        if used + amount_usd > max_daily_usd:
            return False, "over_daily_limit"
        return True, "dry_run_pass_not_consumed"

    def daily_spent(self, wallet, day):
        return self._data["daily"].get(f"{str(wallet).lower()}|{day}", 0)

    def is_spent(self, pass_hash):
        return pass_hash in self._data["spent"]
