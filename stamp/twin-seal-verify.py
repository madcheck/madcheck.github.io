#!/usr/bin/env python3
"""Verify a 2050 Twin Seal stamp. Fail closed.
Usage: twin-seal-verify.py <stamp.json> --verdict-key-id <id> --verdict-pk-sha256 <hex>
MAD pin fixed; Verdict pin from OUTSIDE the doc. Context pinned to
genesis (stamp/subject/chain/anchor/epoch) unless --expected-* given.
Anchor liveness checked live on Avalanche (--no-anchor prints honest
PENDING-anchor, never ACTIVE). Exit 0 ACTIVE, 2 PENDING/UNPINNED, 1 INVALID.
Requires dilithium-py pyspx; twin_seal.py + anchor.py beside this file."""
import argparse, json, os, sys, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from twin_seal import verify_stamp, GENESIS_CONTEXT, strict_json_loads, strict_json_loads, MIN_REVOCATION_EPOCH
MAD_PIN = {"key_id": "mad-slh-1", "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b", "pk_sha384": "0bcb15fbb449fac2da7bb840f252bbb60a1a9b12d82aef86d27dd149bfed6c69eb35d9f025598fdf38ff497ab0cd7176"}
ap = argparse.ArgumentParser(); ap.add_argument("stamp")
ap.add_argument("--verdict-key-id"); ap.add_argument("--verdict-pk-sha256")
ap.add_argument("--revocation", default="https://madcheck.xyz/stamp/revocation.json")
ap.add_argument("--no-anchor", action="store_true")
a = ap.parse_args(); doc = strict_json_loads(open(a.stamp).read())
try:
    req = urllib.request.Request(a.revocation, headers={"Cache-Control":"no-cache","Pragma":"no-cache","User-Agent":"twin-seal-verify/1.1 (+https://madcheck.xyz)"})
    rev = strict_json_loads(urllib.request.urlopen(req, timeout=15).read().decode())  # no defaults: shape validated in verify_stamp
except Exception:
    rev = None
pinned = {"mad": MAD_PIN}
if a.verdict_key_id and a.verdict_pk_sha256:
    pinned["verdict"] = {"key_id": a.verdict_key_id, "pk_sha256": a.verdict_pk_sha256.lower()}
anchor = None
if not a.no_anchor:
    try:
        from anchor import AvalancheAnchorReader
        anchor = AvalancheAnchorReader(contract=GENESIS_CONTEXT["anchor_contract"])
    except Exception:
        anchor = None
active, reasons = verify_stamp(doc, pinned, rev, anchor=anchor, expected=GENESIS_CONTEXT, min_revocation_epoch=MIN_REVOCATION_EPOCH)
print("stamp", doc.get("body",{}).get("stamp_id"), "body_sha256", doc.get("body_sha256"))
if active:
    print("TWIN SEAL ACTIVE — both legs verify, revocation clean, anchor root live"); sys.exit(0)
print("NOT ACTIVE:", ", ".join(reasons))
sys.exit(2 if any("missing" in r or "unpinned" in r or "not_checked" in r or "not_pinned" in r for r in reasons) else 1)
