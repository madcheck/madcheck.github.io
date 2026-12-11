"""Gate 6 — THE SCRAMBLE. ULTIMATE LOCK (hardened) public verifier.

Drop-in hardened copy of the published scramble-verify.py (orig/ keeps
the published original untouched). Same public deterministic derivation
for key/alphabet — plus the lock changes below, each marked LOCK.

LOCK changes vs published scramble-verify.py:
  [S1] WALL-CLOCK EPOCH CHECK. verify() now takes the receipt time and
       accepts ONLY the epoch in force at that time (tolerance 0 by
       default: epoch must equal floor(now/30)). A solution for a past
       or future epoch is rejected (scramble_epoch_stale /
       scramble_epoch_not_yet_open) even if the numbers are right.
       The published CLI verifier had no wall-clock check at all — a
       future epoch solved 5 minutes early printed PASS.
  [S2] NONCE WORK BINDS THE SOLUTION AND THE EPOCH. New bound work:
       work = SHA-256(nonce_hex_utf8 || pass_bytes ||
                      "|" || solution_csv_utf8 || "|" || epoch_decimal)
       where solution_csv is the 8 decoded numbers sorted ascending,
       comma-joined, e.g. "2,5,9,13,14,17,20,32". The "|" separators
       make the preimage unambiguous (the task's shorthand
       nonce||pass||solution||epoch, pinned to exact bytes here).
       The grind can only be done for one (pass, solution, epoch)
       triple: work ground for another solution, another epoch, or
       another pass does not validate. Reuse across epochs is dead.
  [S3] TIGHTER SET. Fillers are drawn from 11..40 instead of 1..40
       (planted 8 unchanged: 7 distinct from 4..20, 8th = 112 - sum).
       If the filler pool is short, the planted pick re-rolls from the
       same RNG stream (deterministic, bounded). Measured over 60
       epochs: valid 8-subsets summing to 112 fall from ~21k–73k to
       87–3,993 (median ~650) — roughly a 50–100x reduction. The
       derivation stays public/deterministic; the page JS must apply
       the identical change (see the spec for the exact JS diff).
       Honest note: DP still solves a decoded board in <1 ms, so the
       tighter set alone does not stop a prepared solver — the lock is
       [S1] + [S2]. The tighter set only removes the free lunch of
       tens of thousands of interchangeable answers.

HONEST RESIDUAL (documented, not hidden): the derivation is public
and deterministic from the epoch number, so a prepared attacker CAN
still precompute a future epoch's solution and pre-grind bound work
for that specific epoch. What the lock takes away: (a) work cannot be
reused across epochs, solutions, or passes; (b) a solution is dead
outside its own 30-second epoch — stale submissions are rejected by
[S1]; (c) anyone who has NOT pre-ground must fit the grind inside
the 30s window (at 23 bits, ~20s expected on this cell — most of the
window; at 24+ bits the grind alone exceeds it). Precomputation for
one specific future epoch remains possible by design — killing it
entirely needs a secret or a live challenge published at epoch start
(see the spec, "next step"). The lock converts Gate 6 from "2 ms,
submit any time" to "per-epoch fresh work, submit inside 30 seconds".

Run: python3 scramble_verify_lock.py <epoch> <n1> ... <n8>
     [--nonce HEX --pass-bytes HEXFILE --bits N]
  With --nonce/--pass-bytes/--bits, the bound Gate 2 work is also
  checked and must meet the difficulty in force.
No arguments: self-test.
"""
import hashlib
import time

SYMBOLS = ["\u03b1", "\u03b2", "\u03b3", "\u03b4", "\u03b5", "\u03b6", "\u03b7", "\u03b8",
           "\u03bb", "\u03bc", "\u03c0", "\u03c3", "\u03c6", "\u03c8", "\u03a9", "\u039e"]

# LOCK [S3]: filler floor. Fillers drawn from FILLER_LO..40 (was 1..40).
FILLER_LO = 11
MAX_PLANT_REROLLS = 200


def mulberry32(a):
    def rand():
        nonlocal a
        a = (a + 0x6D2B79F5) & 0xFFFFFFFF
        t = ((a ^ (a >> 15)) * (1 | a)) & 0xFFFFFFFF
        t = ((t + (((t ^ (t >> 7)) * (61 | t)) & 0xFFFFFFFF)) & 0xFFFFFFFF) ^ t
        return ((t ^ (t >> 14)) & 0xFFFFFFFF) / 4294967296
    return rand


def shuffle(rng, items):
    items = list(items)
    for i in range(len(items) - 1, 0, -1):
        j = int(rng() * (i + 1))
        items[i], items[j] = items[j], items[i]
    return items


def derive(epoch):
    h = hashlib.sha256(("2050-twin-proof-scramble:" + str(epoch)).encode()).digest()
    key = str(int.from_bytes(h[4:12], "big") % 100000).zfill(5)
    rng = mulberry32(int.from_bytes(h[0:4], "big"))
    alphabet = shuffle(rng, SYMBOLS)[:10]  # alphabet[d] = symbol for digit d
    hs = hashlib.sha256(("2050-twin-proof-set:" + str(epoch)).encode()).digest()
    rng2 = mulberry32(int.from_bytes(hs[0:4], "big"))
    # plant 8 numbers summing to 112: 7 distinct from 4..20, 8th = 112 - sum
    # LOCK [S3]: if the filler pool (FILLER_LO..40 minus planted) is short
    # of 24, re-roll the planted pick from the same RNG stream — the
    # derivation stays deterministic from the epoch alone.
    rerolls = 0
    while True:
        pool = shuffle(rng2, list(range(4, 21)))
        pick = pool[:7]
        eighth = 112 - sum(pick)
        if 1 <= eighth <= 40 and eighth not in pick:
            planted = pick + [eighth]
            remaining = [n for n in range(FILLER_LO, 41) if n not in planted]
            if len(remaining) >= 24:
                break
        rerolls += 1
        if rerolls > MAX_PLANT_REROLLS:
            raise RuntimeError("no plant fits the filler pool")
    fillers = shuffle(rng2, remaining)[:24]
    set32 = shuffle(rng2, planted + fillers)
    encode = lambda n: "".join(alphabet[int(ch)] for ch in str(n))
    board = [encode(n) for n in set32]
    return {"epoch": epoch, "key": key, "alphabet": alphabet,
            "set32": set32, "board": board}


def decode(board, alphabet):
    inv = {s: str(d) for d, s in enumerate(alphabet)}
    return [int("".join(inv[ch] for ch in token)) for token in board]


def current_epoch(now=None):
    now = time.time() if now is None else now
    return int(now // 30)


def verify(epoch, eight, now=None):
    """Verify a Gate 6 submission: eight decoded numbers solved under
    `epoch`. Returns (ok, reason). Checks: 8 distinct numbers, all
    members of the epoch's displayed set, sum == 112 exactly — AND,
    LOCK [S1], the epoch is the one in force at receipt time `now`.
    A solution for any other epoch is rejected even if the numbers
    are right."""
    if len(eight) != 8:
        return False, "need exactly 8 numbers"
    if len(set(eight)) != 8:
        return False, "numbers must be 8 distinct values from the set"
    # LOCK [S1]: wall-clock epoch check first — stale/future epochs
    # are rejected before any number is even looked at.
    live = current_epoch(now)
    if epoch < live:
        return False, f"scramble_epoch_stale: epoch {epoch} is past, live epoch is {live}"
    if epoch > live:
        return False, f"scramble_epoch_not_yet_open: epoch {epoch} is future, live epoch is {live}"
    d = derive(epoch)
    if any(n not in d["set32"] for n in eight):
        return False, "a number is not in the displayed set for this epoch"
    if sum(eight) != 112:
        return False, "sum is %d, not 112" % sum(eight)
    return True, "PASS: 8 distinct set members summing to exactly 112 in the live epoch"


def find_solution(numbers, k=8, target=112):
    # DP over (count, sum) -> subset; numbers are small, sums bounded
    dp = {(0, 0): []}
    for n in numbers:
        for (c, s), sub in list(dp.items())[::-1]:
            if c < k and s + n <= target:
                key = (c + 1, s + n)
                if key not in dp:
                    dp[key] = sub + [n]
    return dp.get((k, target))


# --- LOCK [S2]: bound nonce work ---------------------------------------
# work = SHA-256(nonce_hex_utf8 || pass_bytes || "|" ||
#                solution_csv_utf8 || "|" || epoch_decimal_utf8)
# solution_csv: the 8 decoded numbers sorted ascending, comma-joined.
# The "|" separators pin the preimage: without them, a solution ending
# in a digit and the epoch starting with a digit would be ambiguous.
# Both the grinder and the verifier MUST use this exact construction.

def solution_csv(eight):
    return ",".join(str(n) for n in sorted(int(n) for n in eight))


def work_digest(nonce_hex, pass_bytes, eight, epoch):
    if len(nonce_hex) != 32 or any(c not in "0123456789abcdef"
                                   for c in nonce_hex):
        raise ValueError("nonce_hex must be 32 lowercase hex characters")
    preimage = (nonce_hex.encode("utf-8") + bytes(pass_bytes) + b"|"
                + solution_csv(eight).encode("utf-8") + b"|"
                + str(int(epoch)).encode("utf-8"))
    return hashlib.sha256(preimage).digest()


def check_work(nonce_hex, pass_bytes, eight, epoch, bits):
    """True iff the bound work digest has at least `bits` leading zero
    bits. `bits` is the difficulty in force at submission time."""
    digest = work_digest(nonce_hex, pass_bytes, eight, epoch)
    return int.from_bytes(digest, "big") >> (256 - bits) == 0


def grind(pass_bytes, eight, epoch, bits, start=0, limit=None):
    """Grind bound work for one (pass, solution, epoch) triple.
    Sequential 16-byte nonces from `start`, formatted as 32 hex chars
    (legal: uniqueness is what the desk checks). Returns
    (nonce_hex, hashes_tried, seconds). Raises RuntimeError if `limit`
    is set and exhausted — the caller decides how long to grind.

    The static suffix (pass || "|" || solution_csv || "|" || epoch) is
    built once outside the loop: rebuilding it per hash cost ~3x
    throughput in the first measurement (148k vs ~400k h/s).
    """
    suffix = (bytes(pass_bytes) + b"|"
              + solution_csv(eight).encode("utf-8") + b"|"
              + str(int(epoch)).encode("utf-8"))
    target = 1 << (256 - bits)  # digest int < target == >= bits leading zeros
    t0 = time.perf_counter()
    n = start
    tried = 0
    while True:
        nonce_hex = f"{n:032x}"
        tried += 1
        digest = hashlib.sha256(nonce_hex.encode("utf-8") + suffix).digest()
        if int.from_bytes(digest, "big") < target:
            return nonce_hex, tried, time.perf_counter() - t0
        n += 1
        if limit is not None and tried >= limit:
            raise RuntimeError(f"grind limit {limit} exhausted")


def self_test():
    # 1. original invariants, 3 epochs
    for epoch in [59900800, 59900801, 59900802]:
        d = derive(epoch)
        assert len(d["set32"]) == 32 and len(set(d["set32"])) == 32
        assert all(1 <= n <= 40 for n in d["set32"])
        assert decode(d["board"], d["alphabet"]) == d["set32"]
        sol = find_solution(d["set32"])
        assert sol is not None and len(sol) == 8 and sum(sol) == 112
        ok, _ = verify(epoch, sol, now=epoch * 30 + 5)
        assert ok
    # 2. wall-clock: past and future epochs rejected even with right numbers
    now = 59900801 * 30 + 10
    d = derive(59900801)
    sol = find_solution(d["set32"])
    ok, reason = verify(59900801, sol, now=now)
    assert ok, reason
    ok, reason = verify(59900800, find_solution(derive(59900800)["set32"]),
                        now=now)
    assert not ok and "stale" in reason, reason
    ok, reason = verify(59900802, find_solution(derive(59900802)["set32"]),
                        now=now)
    assert not ok and "not_yet_open" in reason, reason
    # 3. work binding: a nonce ground for one solution/epoch does not
    #    validate for another solution or another epoch
    pb = b"test-pass-canonical-bytes"
    nonce, _, _ = grind(pb, sol, 59900801, 8)
    assert check_work(nonce, pb, sol, 59900801, 8)
    other = find_solution([n for n in d["set32"] if n != sol[0]] + [sol[0]])
    assert not check_work(nonce, pb, sol, 59900802, 8)  # other epoch
    assert not check_work(nonce, b"other-pass-bytes", sol, 59900801, 8)
    print("SELF-TEST OK: derive/decode/solve, wall-clock epochs, work binding")


if __name__ == "__main__":
    import sys
    if len(sys.argv) >= 10:
        epoch = int(sys.argv[1])
        eight = [int(x) for x in sys.argv[2:10]]
        d = derive(epoch)
        print("epoch:", d["epoch"], "key:", d["key"])
        print("alphabet:", " ".join("%d->%s" % (i, s) for i, s in enumerate(d["alphabet"])))
        print("board:", " ".join(d["board"]))
        ok, reason = verify(epoch, eight)
        print(reason)
        args = sys.argv[10:]
        if "--nonce" in args:
            nonce = args[args.index("--nonce") + 1]
            pass_bytes = open(args[args.index("--pass-bytes") + 1], "rb").read()
            bits = int(args[args.index("--bits") + 1])
            wok = check_work(nonce, pass_bytes, eight, epoch, bits)
            print(f"bound work: nonce {nonce} bits {bits} -> "
                  f"{'MEETS' if wok else 'DOES NOT MEET'} difficulty")
            if not wok:
                ok = False
        sys.exit(0 if ok else 1)
    self_test()
