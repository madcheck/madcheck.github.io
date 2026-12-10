#!/usr/bin/env python3
"""One-read verify: recompute canonical body, check ML-DSA signature (65 or 87)."""
import hashlib, json, sys
from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87
o=json.load(open(sys.argv[1]))
sig=o.pop("signature"); pk=o.pop("public_key",None); o.pop("body_hash"); o.pop("verify",None); anchor=o.pop("anchor_tx",None)
msg=json.dumps(o,sort_keys=True).encode()
print("subject",o["subject"]["name"],"issuer",o["issuer"]["name"],"alg",o.get("alg"),"anchor",anchor or o.get("anchor"))
print("body_hash",hashlib.sha256(msg).hexdigest())
if not sig: print("UNSIGNED — awaiting issuer, no self-stamp claim"); sys.exit(2)
cls=ML_DSA_87 if o.get("alg")=="ML-DSA-87" else ML_DSA_65
ok=cls.verify(bytes.fromhex(pk),msg,bytes.fromhex(sig))
print(o.get("alg"),"signature:","VALID" if ok else "INVALID"); sys.exit(0 if ok else 1)
