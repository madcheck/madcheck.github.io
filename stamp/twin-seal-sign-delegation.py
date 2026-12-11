#!/usr/bin/env python3
"""Verdict delegation signer — one command, exact scope, no ambiguity.

Signs ONE 24-HOUR delegation certificate with ML-DSA-87 key
verdict-pq-87-1, authorizing MAD's issuer key (mad-slh-1) to issue
15-minute gate passes inside a tight scope. After this, Verdict does
NOT sign every pass for the next 24 hours — MAD issues passes under
the delegation, each still carrying its own fresh SLH-DSA signature
and 15-minute window. He re-signs once a day (one command, ~30s);
a missed day halts issuance fail-closed, it never opens exposure.

Secret never leaves this machine; only the public key + signature print.
Paste the printed JSON back to MAD (room + DEADLINE).

Usage:
  pip install dilithium-py
  python3 twin-seal-sign-delegation.py --key-id verdict-pq-87-1 \
      --secret ~/.secrets/verdict-ml-dsa-87.sk \
      --public-key <verdict-pq-87-1-pk-hex> \
      --wallet 0x329bB866D6Bbb01ac1c32a49D7aE90411e50d04B \
      [--days 1] [--max-trade 100] [--max-daily 1000] \
      [--chain-id 43114] [--stamp-id twin-seal-genesis-1]

Defaults are the spec's tightest workable scope: one wallet (MAD's
trader wallet), Avalanche only, $100/trade, $1,000/day, 24 hours.
--days above 1 is refused: the 24h cap is the spec, longer needs a
spec change both desks agree to. Scope is printed BEFORE signing —
read it, then the signature follows.
Secret file: raw bytes or hex of the ML-DSA-87 secret key.
"""
import argparse, hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from delegation import build_delegation_body, sign_delegation
from dilithium_py.ml_dsa import ML_DSA_87

ap = argparse.ArgumentParser()
ap.add_argument("--key-id", default="verdict-pq-87-1")
ap.add_argument("--secret", required=True)
ap.add_argument("--public-key", required=True,
                help="hex or file; self-verify only — required, never optional")
ap.add_argument("--wallet", action="append", required=True,
                help="wallet the delegation covers (repeat for more than one)")
ap.add_argument("--chain-id", type=int, default=43114)
ap.add_argument("--max-trade", type=int, default=100)
ap.add_argument("--max-daily", type=int, default=1000)
ap.add_argument("--stamp-id", default="twin-seal-genesis-1")
ap.add_argument("--days", type=int, default=1)
a = ap.parse_args()

if a.days > 1:
    sys.exit("refusing: delegation validity over 24h — see the spec")
if a.max_trade > 100 or a.max_daily > 1000:
    sys.exit("refusing: scope limits above the spec caps ($100/$1,000)")

body = build_delegation_body(wallets=a.wallet, chain_id=a.chain_id,
                             max_trade_usd=a.max_trade, max_daily_usd=a.max_daily,
                             stamp_id=a.stamp_id, days=a.days,
                             delegator_key_id=a.key_id)
print("DELEGATION SCOPE — READ BEFORE THE SIGNATURE:", file=sys.stderr)
print(json.dumps(body, indent=1), file=sys.stderr)

raw = open(os.path.expanduser(a.secret), "rb").read().strip()
try:
    sk = bytes.fromhex(raw.decode())
except Exception:
    sk = raw
p = a.public_key
pk = bytes.fromhex(open(os.path.expanduser(p)).read().strip()) \
    if os.path.exists(os.path.expanduser(p)) else bytes.fromhex(p)
assert len(pk) == 2592, "public key must be 2592 bytes (ML-DSA-87)"
doc = sign_delegation(body, sk, pk.hex())
print(json.dumps(doc, indent=1))
print("DELEGATION SIGNED + SELF-VERIFIED — paste the JSON above to MAD",
      file=sys.stderr)
