#!/usr/bin/env python3
"""Verify a 2050 Twin Seal stamp — ULTIMATE LOCK CLI.

Usage: twin-seal-verify-lock.py <stamp.json>
         --verdict-key-id <id> --verdict-pk-sha256 <hex>
         [--revocation <url-or-path>] [--rpc <avax-rpc-url>]
         [--anchor-contract <0x...>]
MAD leg pin is fixed below. Verdict pin must come from OUTSIDE the stamp
document. Exit 0 ACTIVE, 2 PENDING/UNPINNED, 1 INVALID.

LOCK vs the published twin-seal-verify.py: the anchor is REQUIRED.
ACTIVE now means both legs verify AND the merkle root is live on
TwinSealAnchor (Avalanche). No anchor reader, unreadable anchor, or
inactive root all fail closed. Requires twin_seal_lock.py and anchor.py
beside this file, plus dilithium-py and pyspx in the venv.
"""
import argparse, json, os, sys, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from twin_seal import verify_stamp
from anchor import AvalancheAnchorReader, AnchorError

MAD_PIN = {"key_id": "mad-slh-1",
           "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b"}

ap = argparse.ArgumentParser()
ap.add_argument("stamp")
ap.add_argument("--verdict-key-id")
ap.add_argument("--verdict-pk-sha256")
ap.add_argument("--revocation", default="https://madcheck.xyz/stamp/revocation.json")
ap.add_argument("--rpc", default="https://api.avax.network/ext/bc/C/rpc")
ap.add_argument("--anchor-contract", default="0x5a9cd9C7c6decc411ED3629e8a3de37b875Dcd37")
a = ap.parse_args()
doc = json.load(open(a.stamp))
try:
    if a.revocation.startswith("http"):
        req = urllib.request.Request(a.revocation, headers={
            "Cache-Control": "no-cache", "Pragma": "no-cache",
            "User-Agent": "twin-seal-verify-lock/1.0 (+https://madcheck.xyz)"})
        rev = json.load(urllib.request.urlopen(req, timeout=15))
    else:
        rev = json.load(open(a.revocation))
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
anchor = AvalancheAnchorReader(rpc_url=a.rpc, contract=a.anchor_contract)
active, reasons = verify_stamp(doc, pinned, rev, anchor=anchor)
print("stamp", doc.get("body", {}).get("stamp_id"), "body_sha256", doc.get("body_sha256"))
if active:
    try:
        root = doc["body"]["merkle_root"]
        print(f"anchor: root {root} LIVE on TwinSealAnchor "
              f"({a.anchor_contract}, rootCount={anchor.root_count()})")
    except AnchorError as exc:
        print(f"anchor: re-read failed after ACTIVE ({exc}) — treat as NOT ACTIVE")
        sys.exit(1)
    print("TWIN SEAL ACTIVE — both legs verify, revocation clean, root anchored live")
    sys.exit(0)
print("NOT ACTIVE:", ", ".join(reasons))
sys.exit(2 if any("missing" in r or "unpinned" in r for r in reasons) else 1)
