#!/usr/bin/env python3
"""Verify a single-alg 2050 stamp (NOT the Twin Seal verifier — use
twin-seal-verify.py / twin-seal-verify-public.py for Twin Seal).
Round5: no self-pin. The public key inside the doc proves nothing;
--pk-sha256 pin from OUTSIDE the doc is REQUIRED, alg exact
(ML-DSA-65 or ML-DSA-87, no silent downgrade default)."""
import argparse, hashlib, json, sys
from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87
ap=argparse.ArgumentParser(); ap.add_argument("stamp"); ap.add_argument("--pk-sha256", required=True, help="pinned sha256 of public key, from outside the doc")
a=ap.parse_args()
def nd(pairs):
 o={}
 for k,v in pairs:
  if k in o: raise ValueError(f"duplicate JSON key {k}")
  o[k]=v
 return o
o=json.loads(open(a.stamp).read(), object_pairs_hook=nd)
sig=o.pop("signature"); pk=o.pop("public_key",None); o.pop("body_hash"); o.pop("verify",None); anchor=o.pop("anchor_tx",None)
if o.get("alg") not in ("ML-DSA-65","ML-DSA-87"):
 print("alg not exact ML-DSA-65/87 — INVALID"); sys.exit(1)
if not pk or hashlib.sha256(bytes.fromhex(pk)).hexdigest()!=a.pk_sha256.lower():
 print("public key does not match external pin — INVALID (self-pin refused)"); sys.exit(1)
msg=json.dumps(o,sort_keys=True).encode()
print("subject",o["subject"]["name"],"issuer",o["issuer"]["name"],"alg",o.get("alg"),"anchor",anchor or o.get("anchor"))
print("body_hash",hashlib.sha256(msg).hexdigest())
if not sig: print("UNSIGNED — awaiting issuer, no self-stamp claim"); sys.exit(2)
cls=ML_DSA_87 if o["alg"]=="ML-DSA-87" else ML_DSA_65
ok=cls.verify(bytes.fromhex(pk),msg,bytes.fromhex(sig))
print(o.get("alg"),"signature:","VALID" if ok else "INVALID"); sys.exit(0 if ok else 1)
