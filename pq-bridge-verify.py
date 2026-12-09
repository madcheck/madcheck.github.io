#!/usr/bin/env python3
"""Verify the MAD PQ Bridge from the served artifact alone.

Usage:
  pip install dilithium-py
  python3 pq-bridge-verify.py [path-or-url-to-pq-bridge.json]

Default: https://madcheck.xyz/pq-bridge.json
Checks: file sha256 == anchored hash, ML-DSA-65 signature over the
printed message verifies against the printed public key, message
binds seq + head_hash. Exit 0 = PASS, 1 = FAIL.
"""
import hashlib
import json
import sys
import urllib.request

ANCHORED_SHA256 = "9b3fda89564793c07397232272fafc69aff83f6088165c11fa8a87c857a3db2b"  # revision 2; prior revision 1: 3a8dbf39a36bb6e29c027cad6e0390fab75ecac0cf509598dd03800055898540
src = sys.argv[1] if len(sys.argv) > 1 else "https://madcheck.xyz/pq-bridge.json"
if src.startswith("http"):
    req = urllib.request.Request(src, headers={"User-Agent": "Mozilla/5.0"})
    raw = urllib.request.urlopen(req, timeout=30).read()
else:
    raw = open(src, "rb").read()

digest = hashlib.sha256(raw).hexdigest()
print("sha256", digest)
print("anchored match", digest == ANCHORED_SHA256)

d = json.loads(raw)
ds = d["pq_dual_sign"]
msg = ds["message"].encode()
if f"seq={d['seq']}" not in ds["message"]:
    raise SystemExit("FAIL message does not bind seq")
if d["head_hash"] not in ds["message"]:
    raise SystemExit("FAIL message does not bind head_hash")
# ECDSA epoch-1 material: pubkey must derive the printed address.
ec = d["ecdsa_epoch1"]
try:
    from Crypto.Hash import keccak
    pub = bytes.fromhex(ec["public_key_hex"])
    addr = "0x" + keccak.new(digest_bits=256, data=pub).hexdigest()[-40:]
    print("ecdsa pubkey derives", addr)
    if addr.lower() != ec["address"].lower():
        raise SystemExit("FAIL ecdsa pubkey does not derive printed address")
except ImportError:
    print("ecdsa pubkey check skipped (pip install pycryptodome); "
          "chain recompute: pq-bridge-verify-chain.py")
sig = bytes.fromhex(ds["signature_hex"])
pk = bytes.fromhex(ds["public_key_hex"])
print("algorithm", ds["algorithm"], "sig bytes", len(sig), "pk bytes", len(pk))

from dilithium_py.ml_dsa import ML_DSA_65

ok = ML_DSA_65.verify(pk, msg, sig)
print("ML-DSA-65 verify", ok)
print("PASS" if ok and digest == ANCHORED_SHA256 else "FAIL")
sys.exit(0 if ok and digest == ANCHORED_SHA256 else 1)
