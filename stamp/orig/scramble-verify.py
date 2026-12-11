"""Gate 6 — THE SCRAMBLE. Public verifier (Python).
Run: python3 scramble-verify.py <epoch> <n1> <n2> <n3> <n4> <n5> <n6> <n7> <n8>
Prints the derived key / alphabet / set / board for the epoch and PASS/FAIL.
Reference implementation (Python).
Derives, for a 30-second epoch:
  - key: 5-digit numeric seed string
  - alphabet: digit 0-9 -> symbol substitution (seeded shuffle of a 16-symbol pool)
  - set32: 32 distinct numbers in 1..40, containing a planted 8-subset summing to 112
  - encoded board: the 32 numbers encoded through the alphabet
The page's JavaScript must produce byte-identical output for the same epoch.
Cross-checked with node before deploy.
"""
import hashlib

SYMBOLS = ["\u03b1", "\u03b2", "\u03b3", "\u03b4", "\u03b5", "\u03b6", "\u03b7", "\u03b8",
           "\u03bb", "\u03bc", "\u03c0", "\u03c3", "\u03c6", "\u03c8", "\u03a9", "\u039e"]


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
    while True:
        pool = shuffle(rng2, list(range(4, 21)))
        pick = pool[:7]
        eighth = 112 - sum(pick)
        if 1 <= eighth <= 40 and eighth not in pick:
            planted = pick + [eighth]
            break
    remaining = [n for n in range(1, 41) if n not in planted]
    fillers = shuffle(rng2, remaining)[:24]
    set32 = shuffle(rng2, planted + fillers)
    encode = lambda n: "".join(alphabet[int(ch)] for ch in str(n))
    board = [encode(n) for n in set32]
    return {"epoch": epoch, "key": key, "alphabet": alphabet,
            "set32": set32, "board": board}


def decode(board, alphabet):
    inv = {s: str(d) for d, s in enumerate(alphabet)}
    return [int("".join(inv[ch] for ch in token)) for token in board]


def verify(epoch, eight):
    """Verify a Gate 6 submission: eight decoded numbers solved under `epoch`.
    Returns (ok, reason). Checks: 8 distinct numbers, all members of the
    epoch's displayed set, sum == 112 exactly."""
    d = derive(epoch)
    if len(eight) != 8:
        return False, "need exactly 8 numbers"
    if len(set(eight)) != 8:
        return False, "numbers must be 8 distinct values from the set"
    if any(n not in d["set32"] for n in eight):
        return False, "a number is not in the displayed set for this epoch"
    if sum(eight) != 112:
        return False, "sum is %d, not 112" % sum(eight)
    return True, "PASS: 8 distinct set members summing to exactly 112"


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


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 10:
        epoch = int(sys.argv[1])
        eight = [int(x) for x in sys.argv[2:]]
        d = derive(epoch)
        print("epoch:", d["epoch"], "key:", d["key"])
        print("alphabet:", " ".join("%d->%s" % (i, s) for i, s in enumerate(d["alphabet"])))
        print("board:", " ".join(d["board"]))
        ok, reason = verify(epoch, eight)
        print(reason)
        sys.exit(0 if ok else 1)
    # self-test: 3 epochs, board decodes back, a solution exists and verifies
    for epoch in [59900800, 59900801, 59900802]:
        d = derive(epoch)
        assert len(d["set32"]) == 32 and len(set(d["set32"])) == 32
        assert all(1 <= n <= 40 for n in d["set32"])
        assert decode(d["board"], d["alphabet"]) == d["set32"]
        sol = find_solution(d["set32"])
        assert sol is not None and len(sol) == 8 and sum(sol) == 112
        ok, _ = verify(epoch, sol)
        assert ok
    print("SELF-TEST OK: 3 epochs, board decodes, solutions verify")
