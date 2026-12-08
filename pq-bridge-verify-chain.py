#!/usr/bin/env python3
"""Recompute the epoch-1 witness chain and check it ends at the
PQ Bridge head. This is the ECDSA half pq-bridge-verify.py cannot do.

Usage:
  pip install eth-account
  python3 pq-bridge-verify-chain.py <ledger.jsonl> [upto_seq]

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

SIGNER = "0x329bb866d6bbb01ac1c32a49d7ae90411e50d04b"
BRIDGE_SEQ = 1962
BRIDGE_HEAD = "dad6599c080110fcdb999488bb4bd888cc53b61227eee9497e34ffd9497a597d"

path = sys.argv[1]
upto = int(sys.argv[2]) if len(sys.argv) > 2 else BRIDGE_SEQ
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
if upto == BRIDGE_SEQ and prev != BRIDGE_HEAD:
    raise SystemExit("FAIL head does not equal PQ Bridge head")
print("PASS")
