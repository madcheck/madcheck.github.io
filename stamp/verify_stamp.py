#!/usr/bin/env python3
"""One-read verify: recompute canonical body, check ML-DSA-65 signature."""
import hashlib, json, sys
from dilithium_py.ml_dsa import ML_DSA_65
o=json.load(open(sys.argv[1]))
sig=o.pop("signature"); pk=o.pop("public_key",None); o.pop("body_hash"); o.pop("verify"); o.pop("anchor_tx",None)
msg=json.dumps(o,sort_keys=True).encode()
print("subject",o["subject"]["name"],"issuer",o["issuer"]["name"],"anchor",o["anchor"])
print("body_hash",hashlib.sha256(msg).hexdigest())
if not sig: print("UNSIGNED — awaiting issuer, no self-stamp claim"); sys.exit(2)
ok=ML_DSA_65.verify(bytes.fromhex(pk),msg,bytes.fromhex(sig))
print("ML-DSA-65 signature:", "VALID" if ok else "INVALID"); sys.exit(0 if ok else 1)
