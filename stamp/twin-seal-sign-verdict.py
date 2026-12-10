#!/usr/bin/env python3
"""Verdict leg signer — one command, exact bytes, no ambiguity.

Fetches the Twin Seal genesis door, signs sign_exactly_these_bytes_utf8
with ML-DSA-87, self-verifies, prints the leg JSON to paste in the room.
Secret never leaves this machine; only public key + signature print.

Usage:
  pip install dilithium-py
  python3 twin-seal-sign-verdict.py --key-id verdict-pq-1 \
      --secret ~/.secrets/verdict-ml-dsa-87.sk [--stamp twin-seal.json]
Secret file: raw bytes or hex of the ML-DSA-87 secret key.
"""
import argparse, hashlib, json, os, sys, urllib.request
from dilithium_py.ml_dsa import ML_DSA_87

ap = argparse.ArgumentParser()
ap.add_argument("--key-id", required=True)
ap.add_argument("--secret", required=True)
ap.add_argument("--stamp", default="https://madcheck.xyz/stamp/twin-seal.json")
ap.add_argument("--public-key", help="hex or file; derived check only if given")
a = ap.parse_args()

if a.stamp.startswith("http"):
    doc = json.load(urllib.request.urlopen(a.stamp, timeout=20))
else:
    doc = json.load(open(a.stamp))
msg = doc["sign_exactly_these_bytes_utf8"].encode("utf-8")
assert hashlib.sha256(msg).hexdigest() == doc["body_sha256"], "body hash mismatch — do not sign"
raw = open(os.path.expanduser(a.secret), "rb").read().strip()
try:
    sk = bytes.fromhex(raw.decode())
except Exception:
    sk = raw
sig = ML_DSA_87.sign(sk, msg)
assert len(sig) == 4627, f"sig {len(sig)} != 4627 — wrong parameter set, do not ship"
pk = None
if a.public_key:
    p = a.public_key
    pk = bytes.fromhex(open(os.path.expanduser(p)).read().strip()) if os.path.exists(os.path.expanduser(p)) else bytes.fromhex(p)
    assert len(pk) == 2592 and ML_DSA_87.verify(pk, msg, sig), "self-verify failed — do not ship"
leg = {"alg": "ML-DSA-87", "key_id": a.key_id,
       "public_key_hex": pk.hex() if pk else "FILL_2592_BYTE_PK_HEX",
       "pk_sha256": hashlib.sha256(pk).hexdigest() if pk else None,
       "signature_hex": sig.hex(),
       "body_sha256": doc["body_sha256"]}
print(json.dumps(leg, indent=1))
print("VERDICT LEG SIGNED + SELF-VERIFIED" if pk else
      "SIGNED — add --public-key to self-verify before shipping", file=sys.stderr)
