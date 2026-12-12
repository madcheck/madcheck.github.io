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
# Round5 signer-oracle guard: never sign doc-supplied bytes blind.
# Body must be a schema-exact Twin Seal doc, canonical(body) must equal
# the sign bytes, context pinned. Anything else: refuse, sign nothing.
assert a.key_id == "verdict-pq-87-1", "key-id must be verdict-pq-87-1"
_body = doc.get("body") if isinstance(doc, dict) else None
assert isinstance(_body, dict), "no body — refusing to sign"
_SCHEMAS = {
 "2050-twin-seal-stamp": {"type","version","stamp_id","subject","chain_id","anchor_contract","merkle_root","blind_read_hash","epoch","issued_at","expires_at"},
 "2050-twin-seal-gate-pass": {"type","version","wallet","chain_id","max_trade_usd","max_daily_usd","issued_at","expires_at","session_nonce","stamp_id","blind_read_hash","merkle_root","epoch"},
 "2050-twin-seal-delegation": {"type","version","delegation_id","delegator_key_id","delegate_key_id","scope","issued_at","expires_at","nonce"},
}
assert _body.get("type") in _SCHEMAS and set(_body) == _SCHEMAS[_body["type"]], "body schema/type not pinned — refusing"
if _body["type"] == "2050-twin-seal-stamp":
    assert _body["stamp_id"]=="twin-seal-genesis-1" and _body["chain_id"]==43114 and _body["epoch"]==1, "stamp context not genesis — refusing"
if _body["type"] == "2050-twin-seal-delegation":
    assert _body["delegator_key_id"]=="verdict-pq-87-1", "delegator not pinned — refusing"
_canon = json.dumps(_body, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode("utf-8")
msg = doc["sign_exactly_these_bytes_utf8"].encode("utf-8")
assert msg == _canon, "sign bytes != canonical(body) — refusing oracle"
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
