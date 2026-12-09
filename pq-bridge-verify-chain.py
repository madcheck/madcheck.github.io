#!/usr/bin/env python3
"""Recompute the epoch-1 witness chain and check it ends at the
PQ Bridge head. This is the ECDSA half pq-bridge-verify.py cannot do.

Usage:
  pip install eth-account
  python3 pq-bridge-verify-chain.py <ledger.jsonl> [bridge.json-url-or-path] [upto_seq]

Each ledger line: seq, ts, receipt_sha256, prev_hash, entry_hash,
signature, signer. Recomputes entry_hash = sha256(prev_hash +
receipt_sha256 + ts), checks prev_hash linkage from genesis, and
recovers every ECDSA signature (EIP-191 over entry_hash) against
the epoch-1 signer 0x329bB866D6Bbb01ac1c32a49D7aE90411e50d04B.
Default upto_seq=1962; head must equal the bridge head dad6599c...
Exit 0 = PASS, 1 = FAIL. No asserts: checks survive python -O.
"""
import hashlib
import json
import sys

from eth_account import Account
from eth_account.messages import encode_defunct

# Join, not constants: signer/head/seq are read from the anchored
# bridge file, whose sha256 must equal the four-chain anchor.
ANCHORED_SHA256 = "9b3fda89564793c07397232272fafc69aff83f6088165c11fa8a87c857a3db2b"  # revision 2; prior revision 1: 3a8dbf39a36bb6e29c027cad6e0390fab75ecac0cf509598dd03800055898540
bridge_src = sys.argv[2] if len(sys.argv) > 2 else \
    "https://raw.githubusercontent.com/madcheck/madcheck.github.io/main/pq-bridge.json"
if bridge_src.startswith("http"):
    import urllib.request
    req = urllib.request.Request(bridge_src, headers={"User-Agent": "Mozilla/5.0"})
    bridge_raw = urllib.request.urlopen(req, timeout=30).read()
else:
    bridge_raw = open(bridge_src, "rb").read()
if hashlib.sha256(bridge_raw).hexdigest() != ANCHORED_SHA256:
    raise SystemExit("FAIL bridge file sha256 != anchored hash")
bridge = json.loads(bridge_raw)
SIGNER = bridge["ecdsa_epoch1"]["address"].lower()
BRIDGE_SEQ = bridge["seq"]
BRIDGE_HEAD = bridge["head_hash"]
signed_msg = bridge["pq_dual_sign"]["message"]
if BRIDGE_HEAD not in signed_msg or f"seq={BRIDGE_SEQ}" not in signed_msg:
    raise SystemExit("FAIL PQ-signed message does not bind seq/head")
print("signer from anchored file", SIGNER)
print("bridge seq/head from anchored file", BRIDGE_SEQ, BRIDGE_HEAD)

path = sys.argv[1]
upto = int(sys.argv[3]) if len(sys.argv) > 3 else BRIDGE_SEQ
rows = [json.loads(l) for l in open(path) if l.strip()]
rows = [r for r in rows if r["seq"] <= upto]
rows.sort(key=lambda r: r["seq"])

prev = "0" * 64
for i, r in enumerate(rows, 1):
    if r["seq"] != i:
        raise SystemExit(f"FAIL seq gap at {i}, got {r['seq']}")
    if r["prev_hash"] != prev:
        raise SystemExit(f"FAIL prev_hash break at seq {i}")
    eh = hashlib.sha256(
        (r["prev_hash"] + r["receipt_sha256"] + r["ts"]).encode()
    ).hexdigest()
    if eh != r["entry_hash"]:
        raise SystemExit(f"FAIL entry_hash mismatch at seq {i}")
    if not r.get("signature"):
        raise SystemExit(f"FAIL empty signature at seq {i}")
    rec = Account.recover_message(
        encode_defunct(text=r["entry_hash"]), signature=r["signature"])
    if rec.lower() != SIGNER:
        raise SystemExit(f"FAIL signer mismatch at seq {i}: {rec}")
    prev = r["entry_hash"]

print("entries verified", len(rows))
print("head", prev)
if upto >= BRIDGE_SEQ:
    # Head check unconditional whenever ledger covers bridge seq:
    # recompute prefix head at BRIDGE_SEQ, not just final head.
    prefix_head = rows[BRIDGE_SEQ - 1]["entry_hash"]
    if prefix_head != BRIDGE_HEAD:
        raise SystemExit("FAIL head at bridge seq != PQ Bridge head")
    print("PASS")
else:
    print("PARTIAL, head not checked (ledger ends before bridge seq)")
    sys.exit(2)
