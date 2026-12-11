#!/usr/bin/env python3
"""Verify a 2050 Twin Seal stamp. Fail closed.

Usage: twin-seal-verify.py <stamp.json> --verdict-key-id <id> --verdict-pk-sha256 <hex>
MAD leg pin is fixed below. Verdict pin must come from OUTSIDE the stamp
document (his published door / room record) — a document pinning its own
keys proves nothing. Exit 0 ACTIVE, 2 PENDING/UNPINNED, 1 INVALID.
Requires: pip install dilithium-py pyspx ; twin_seal.py beside this file
(https://madcheck.xyz/stamp/twin_seal.py).
"""
import argparse, json, os, sys, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from twin_seal import verify_stamp

MAD_PIN = {"key_id": "mad-slh-1",
           "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b"}

ap = argparse.ArgumentParser()
ap.add_argument("stamp")
ap.add_argument("--verdict-key-id")
ap.add_argument("--verdict-pk-sha256")
ap.add_argument("--revocation", default="https://madcheck.xyz/stamp/revocation.json")
a = ap.parse_args()
doc = json.load(open(a.stamp))
try:
    # No-cache request: the revocation door is served with
    # Cache-Control: max-age=600 by GitHub Pages; a plain fetch could
    # read a 10-minute-old edge copy. No local cache, no fallback copy.
    req = urllib.request.Request(a.revocation, headers={
        "Cache-Control": "no-cache", "Pragma": "no-cache",
        "User-Agent": "twin-seal-verify/1.0 (+https://madcheck.xyz)"})
    rev = json.load(urllib.request.urlopen(req, timeout=15))
    rev = {"epoch": rev.get("epoch", 1),
           "revoked_stamp_ids": rev.get("revoked_stamp_ids", []),
           "revoked_epochs": rev.get("revoked_epochs", []),
           "revoked_key_ids": rev.get("revoked_key_ids", [])}
except Exception:
    rev = None  # unreadable revocation = fail closed
pinned = {"mad": MAD_PIN}
if a.verdict_key_id and a.verdict_pk_sha256:
    pinned["verdict"] = {"key_id": a.verdict_key_id,
                         "pk_sha256": a.verdict_pk_sha256.lower()}
active, reasons = verify_stamp(doc, pinned, rev)
print("stamp", doc.get("body", {}).get("stamp_id"), "body_sha256", doc.get("body_sha256"))
if active:
    print("TWIN SEAL ACTIVE — both legs verify, revocation clean")
    sys.exit(0)
print("NOT ACTIVE:", ", ".join(reasons))
sys.exit(2 if any("missing" in r or "unpinned" in r for r in reasons) else 1)
