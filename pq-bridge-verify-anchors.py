#!/usr/bin/env python3
"""Verify the 6h cadence anchors against the ledger.

pq-bridge.json is FROZEN at epoch-1 seq 1962; its pinned hash is a
stable root, never rewritten by the cadence. Each cadence anchor is
its own Base tx (calldata: mad-witness-anchor seq=<n> head=<hash>),
listed in anchors.jsonl. This script reads each anchor tx from Base,
decodes seq/head from calldata, and checks the ledger entry at that
seq carries that head. Exit 0 = PASS.

Usage: python3 pq-bridge-verify-anchors.py <ledger.jsonl> [anchors.jsonl]
"""
import json
import sys
import urllib.request

ledger_path = sys.argv[1]
anchors_path = sys.argv[2] if len(sys.argv) > 2 else "anchors.jsonl"
rows = {json.loads(l)["seq"]: json.loads(l)
        for l in open(ledger_path) if l.strip()}
anchors = [json.loads(l) for l in open(anchors_path) if l.strip()]
RPCS = ["https://base-rpc.publicnode.com", "https://mainnet.base.org"]


def rpc(method, params):
    err = None
    for url in RPCS * 4:
        try:
            req = urllib.request.Request(
                url, data=json.dumps({"jsonrpc": "2.0", "id": 1,
                                      "method": method,
                                      "params": params}).encode(),
                headers={"Content-Type": "application/json",
                         "User-Agent": "Mozilla/5.0"})
            return json.load(urllib.request.urlopen(req, timeout=25))["result"]
        except Exception as e:
            err = e
    raise SystemExit(f"FAIL rpc unreachable: {err}")


prev_tx = "genesis"
for a in anchors:
    tx = rpc("eth_getTransactionByHash", [a["tx"]])
    if not tx:
        raise SystemExit(f"FAIL anchor tx not found {a['tx']}")
    calldata = bytes.fromhex(tx["input"][2:]).decode()
    expect = f"mad-witness-anchor seq={a['seq']} head={a['head']}"
    # Anchors from seq1968 onward carry prev=<prior anchor tx>:
    # dropping one breaks the next. First anchor predates linkage.
    if " prev=" in calldata:
        if calldata != expect + f" prev={prev_tx}":
            raise SystemExit(f"FAIL prev linkage broken {a['tx']}: {calldata}")
    elif prev_tx != "genesis":
        raise SystemExit(f"FAIL anchor missing prev linkage {a['tx']}")
    elif calldata != expect:
        raise SystemExit(f"FAIL calldata mismatch {a['tx']}: {calldata}")
    prev_tx = a["tx"]
    row = rows.get(a["seq"])
    if not row or row["entry_hash"] != a["head"]:
        raise SystemExit(f"FAIL ledger head mismatch at seq {a['seq']}")
    print("anchor ok seq", a["seq"], "block", int(tx["blockNumber"], 16))
print("anchors verified", len(anchors))
print("PASS")
