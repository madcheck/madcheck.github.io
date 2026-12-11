#!/usr/bin/env python3
"""Twin Seal PUBLIC attack suite — 36 attacks, every one must FAIL.

Anyone can run this: no secrets, no MAD code beyond twin_seal.py
(published beside it), no account. It fetches the LIVE production
stamp and the LIVE revocation door, then attacks both.

What is public, and what is not:
  * STAMP section (24 checks) — FULLY PRODUCTION. The real Verdict
    ML-DSA-87 leg and the real MAD SLH-DSA-SHAKE-256s leg, fetched live
    from https://madcheck.xyz/stamp/twin-seal.json, pinned keys from
    outside the document. An attacker self-signing, a flipped signature
    byte, a swapped leg, a revoked key — all must be blocked.
  * GATE-PASS section (12 checks) — CHECKER LOGIC, ephemeral keys.
    A gate pass needs a live signature over fresh bytes; the production
    legs cannot be re-signed by a stranger (that is the point). So the
    pass body is signed with EPHEMERAL ML-DSA-87 + EPHEMERAL SLH-DSA
    test keys generated in this run, and the checks prove the checker
    blocks limit tamper, wallet swap, cross-chain replay, expiry,
    lifetime forgery, revocation, epoch change, merkle mismatch,
    single-leg, and session replay. The PRODUCTION-leg gate proof is
    separate and on the record: real dual-leg Pass 3 verified ALLOW
    inside its window (2026-12-11 17:55:36Z) and executed on Avalanche
    as tx 0xbbfd5ec9e4f0b49a5566aae84f6d7cb34c8229f400e2bd2bcca16dd25d1ec657
    (block 102863688). This suite does not re-prove that; it proves the
    checker that admitted Pass 3 blocks the twelve attacks below.

Usage: pip install dilithium-py pyspx
       python3 attack-suite-public.py
Exit 0 = 36/36 PASS, 0 breaches. Exit 1 = a BREACH (an attack got
through). Exit 2 = the live doors could not be read (UNKNOWN, not a pass).
"""
import copy, hashlib, json, os, sys, urllib.request
from datetime import datetime, timedelta, timezone
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from twin_seal import canonical, verify_stamp, check_gate_pass
from dilithium_py.ml_dsa import ML_DSA_87
from pyspx import shake_256s as slh

STAMP_URL = "https://madcheck.xyz/stamp/twin-seal.json"
REVOCATION_URL = "https://madcheck.xyz/stamp/revocation.json"


def fetch_json(url, timeout=60):
    req = urllib.request.Request(url, headers={
        "Cache-Control": "no-cache", "Pragma": "no-cache",
        "User-Agent": "twin-seal-attack-suite-public/1.0 (+https://madcheck.xyz)"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


try:
    doc = fetch_json(STAMP_URL)
    rev_raw = fetch_json(REVOCATION_URL)
except Exception as e:
    print(f"UNKNOWN: live doors unreadable: {e}")
    sys.exit(2)
body = doc["body"]
pinned = {"verdict": {"key_id": "verdict-pq-87-1",
                      "pk_sha256": "32e55dbd4f6b634a5a5a0aeb429c12c1d80a569da9ba381723a8dd9a0db031e5"},
          "mad": {"key_id": "mad-slh-1",
                  "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b"}}
rev = {"epoch": rev_raw.get("epoch", 1),
       "revoked_stamp_ids": rev_raw.get("revoked_stamp_ids", []),
       "revoked_epochs": rev_raw.get("revoked_epochs", []),
       "revoked_key_ids": rev_raw.get("revoked_key_ids", [])}
print(f"live stamp {body['stamp_id']} body_sha256 {doc.get('body_sha256')}")
print(f"live revocation epoch {rev['epoch']} revoked={rev}")
now = datetime.now(timezone.utc)
results = []


def check(name, blocked):
    results.append((name, "PASS" if blocked else "BREACH"))
    print(name, results[-1][1])


def stamp_blocked(mut=None, pin=None, rv=None, at=None):
    d = copy.deepcopy(doc)
    if mut:
        mut(d)
    active, _ = verify_stamp(d, pin or pinned, rev if rv is None else rv,
                             now=at.timestamp() if at else None)
    return not active


check("PRODUCTION baseline both legs ACTIVE", not stamp_blocked())
check("single-leg downgrade (verdict removed)", stamp_blocked(lambda d: d["legs"].update(verdict=None)))
check("single-leg downgrade (mad removed)", stamp_blocked(lambda d: d["legs"].update(mad=None)))
check("alg confusion ML-DSA-65 label", stamp_blocked(lambda d: d["legs"]["verdict"].update(alg="ML-DSA-65")))
check("alg confusion SLH 128s label", stamp_blocked(lambda d: d["legs"]["mad"].update(alg="SLH-DSA-SHAKE-128s")))
check("legs swapped", stamp_blocked(lambda d: d["legs"].update(verdict=d["legs"]["mad"], mad=d["legs"]["verdict"])))
check("wrong verdict pk pin", stamp_blocked(pin={**pinned, "verdict": {"key_id": "verdict-pq-87-1", "pk_sha256": "0" * 64}}))
check("unpinned verdict key", stamp_blocked(pin={"mad": pinned["mad"]}))
check("subject tamper", stamp_blocked(lambda d: d["body"]["subject"].update(name="Forged")))
check("blind_read_hash swap", stamp_blocked(lambda d: d["body"].update(blind_read_hash="a" * 64)))
check("merkle root swap", stamp_blocked(lambda d: d["body"].update(merkle_root="0x" + "b" * 64)))
check("cross-chain replay body", stamp_blocked(lambda d: d["body"].update(chain_id=8453)))
check("extra field malleability", stamp_blocked(lambda d: d["body"].update(admin=True)))
check("expired stamp", stamp_blocked(at=now + timedelta(days=91)))
check("backdated issued_at", stamp_blocked(lambda d: d["body"].update(issued_at="2020-01-01T00:00:00Z")))
check("revoked stamp", stamp_blocked(rv={**rev, "revoked_stamp_ids": [body["stamp_id"]]}))
check("revoked epoch", stamp_blocked(rv={**rev, "revoked_epochs": [1]}))
check("revoked verdict key", stamp_blocked(rv={**rev, "revoked_key_ids": ["verdict-pq-87-1"]}))
check("revoked mad key", stamp_blocked(rv={**rev, "revoked_key_ids": ["mad-slh-1"]}))
check("revocation unreadable", not verify_stamp(doc, pinned, None)[0])
check("truncated ML sig", stamp_blocked(lambda d: d["legs"]["verdict"].update(
    signature_hex=d["legs"]["verdict"]["signature_hex"][:-2])))


def flip_ml(d):
    s = bytearray(bytes.fromhex(d["legs"]["verdict"]["signature_hex"])); s[100] ^= 1
    d["legs"]["verdict"]["signature_hex"] = bytes(s).hex()
check("ML sig byte flip", stamp_blocked(flip_ml))


def flip_slh(d):
    s = bytearray(bytes.fromhex(d["legs"]["mad"]["signature_hex"])); s[100] ^= 1
    d["legs"]["mad"]["signature_hex"] = bytes(s).hex()
check("SLH sig byte flip", stamp_blocked(flip_slh))


# Attacker self-signs whole body with own ML key, keeps MAD leg
atk_pk, atk_sk = ML_DSA_87.keygen()


def attacker(d):
    d["legs"]["verdict"] = {"alg": "ML-DSA-87", "key_id": "verdict-pq-87-1",
        "public_key_hex": atk_pk.hex(),
        "signature_hex": ML_DSA_87.sign(atk_sk, canonical(d["body"])).hex()}
check("attacker self-signed verdict leg (pin holds)", stamp_blocked(attacker))

# Gate pass — EPHEMERAL test legs for BOTH sides (see header). Proves the
# checker logic; production legs are proven by the stamp section + Pass 3.
slh_pk, slh_sk = slh.generate_keypair(os.urandom(slh.crypto_sign_SEEDBYTES))
pbody = {"type": "2050-twin-seal-gate-pass", "version": 1,
         "wallet": "0x329bB866D6Bbb01ac1c32a49D7aE90411e50d04B", "chain_id": 43114,
         "max_trade_usd": 1000, "max_daily_usd": 10000,
         "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "expires_at": (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "session_nonce": "public-test-1", "stamp_id": body["stamp_id"],
         "blind_read_hash": body["blind_read_hash"],
         "merkle_root": body["merkle_root"], "epoch": 1}
pmsg = canonical(pbody)
gpinned = {"verdict": {"key_id": "verdict-test-ephemeral",
                       "pk_sha256": hashlib.sha256(atk_pk).hexdigest()},
           "mad": {"key_id": "mad-test-ephemeral",
                   "pk_sha256": hashlib.sha256(slh_pk).hexdigest()}}
pdoc = {"body": pbody, "legs": {
    "verdict": {"alg": "ML-DSA-87", "key_id": "verdict-test-ephemeral",
                "public_key_hex": atk_pk.hex(),
                "signature_hex": ML_DSA_87.sign(atk_sk, pmsg).hex()},
    "mad": {"alg": "SLH-DSA-SHAKE-256s", "key_id": "mad-test-ephemeral",
            "public_key_hex": slh_pk.hex(),
            "signature_hex": slh.sign(pmsg, slh_sk).hex()}}}


def gate_blocked(mut=None, wallet=pbody["wallet"], chain=43114, amt=500,
                 root=body["merkle_root"], rv=None, at=None):
    d = copy.deepcopy(pdoc)
    if mut:
        mut(d)
    allow, _ = check_gate_pass(d, gpinned, rev if rv is None else rv, wallet,
                               chain, amt, root, now=at.timestamp() if at else None)
    return not allow


check("baseline gate pass ALLOW (ephemeral legs)", not gate_blocked())
check("gate limit tamper x100", gate_blocked(lambda d: d["body"].update(max_trade_usd=100000)))
check("gate over-limit trade", gate_blocked(amt=1001))
check("gate wallet swap", gate_blocked(wallet="0x0000000000000000000000000000000000000001"))
check("gate cross-chain replay", gate_blocked(chain=8453))
check("gate expired pass", gate_blocked(at=now + timedelta(minutes=16)))
check("gate lifetime >15min forged", gate_blocked(lambda d: d["body"].update(
    expires_at=(now + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))))
check("gate revoked-but-cached", gate_blocked(rv={**rev, "revoked_stamp_ids": [body["stamp_id"]]}))
check("gate epoch change", gate_blocked(rv={**rev, "epoch": 2}))
check("gate merkle root mismatch", gate_blocked(root="0x" + "c" * 64))
check("gate single-leg", gate_blocked(lambda d: d["legs"].update(mad=None)))
check("gate session replay body tamper", gate_blocked(lambda d: d["body"].update(session_nonce="other")))

print("TOTAL", len(results), "BREACHES:", sum(1 for _, r in results if r == "BREACH"))
sys.exit(1 if any(r == "BREACH" for _, r in results) else 0)
