"""Twin Seal PRODUCTION attack suite — real Verdict ML-DSA-87 leg
(pinned pk_sha256 from DEADLINE M-001174, not from the document) +
real MAD SLH-DSA-SHAKE-256s leg. Every attack must FAIL.
Gate-pass section uses an ephemeral ML test leg for the pass body only,
because issuing a gate pass needs Verdict's secret; stamp section is
fully production."""
import copy, hashlib, json, os, sys, urllib.request
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from twin_seal import canonical, verify_stamp, check_gate_pass, GENESIS_CONTEXT
from dilithium_py.ml_dsa import ML_DSA_87
from pyspx import shake_256s as slh

doc = json.load(urllib.request.urlopen(
    "https://verdict.agentshield.win/stamp/twin-seal.json", timeout=20))
body = doc["body"]
pinned = {"verdict": {"key_id": "verdict-pq-87-1",
                      "pk_sha256": "32e55dbd4f6b634a5a5a0aeb429c12c1d80a569da9ba381723a8dd9a0db031e5"},
          "mad": {"key_id": "mad-slh-1",
                  "pk_sha256": "f9a06777708154aa3c09927d30846d0dcafc01573261797942828cf176904c7b"}}
rev = {"epoch": 1, "revocation_epoch": 2, "issued_at": "2026-12-11T07:01:15Z", "expires_at": "2027-01-11T07:01:15Z", "revoked_stamp_ids": [], "revoked_epochs": [], "revoked_key_ids": []}
now = datetime.now(timezone.utc)
results = []

def check(name, blocked):
    results.append((name, "PASS" if blocked else "BREACH"))
    print(name, results[-1][1])

def stamp_blocked(mut=None, pin=None, rv=None, at=None):
    d = copy.deepcopy(doc)
    if mut: mut(d)
    active, _ = verify_stamp(d, pin or pinned, rev if rv is None else rv,
                             now=at.timestamp() if at else None,
                             anchor=type('A',(),{'is_root_active':lambda self,r: True})(),
                             expected=GENESIS_CONTEXT)
    return not active

check("PRODUCTION baseline both legs ACTIVE", not stamp_blocked())
check("single-leg downgrade (verdict removed)", stamp_blocked(lambda d: d["legs"].update(verdict=None)))
check("single-leg downgrade (mad removed)", stamp_blocked(lambda d: d["legs"].update(mad=None)))
check("alg confusion ML-DSA-65 label", stamp_blocked(lambda d: d["legs"]["verdict"].update(alg="ML-DSA-65")))
check("alg confusion SLH 128s label", stamp_blocked(lambda d: d["legs"]["mad"].update(alg="SLH-DSA-SHAKE-128s")))
check("legs swapped", stamp_blocked(lambda d: d["legs"].update(verdict=d["legs"]["mad"], mad=d["legs"]["verdict"])))
check("wrong verdict pk pin", stamp_blocked(pin={**pinned, "verdict": {"key_id": "verdict-pq-87-1", "pk_sha256": "0"*64}}))
check("unpinned verdict key", stamp_blocked(pin={"mad": pinned["mad"]}))
check("subject tamper", stamp_blocked(lambda d: d["body"]["subject"].update(name="Forged")))
check("blind_read_hash swap", stamp_blocked(lambda d: d["body"].update(blind_read_hash="a"*64)))
check("merkle root swap", stamp_blocked(lambda d: d["body"].update(merkle_root="0x"+"b"*64)))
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

# Gate pass (ephemeral ML leg for pass body; real MAD leg)
pbody = {"type": "2050-twin-seal-gate-pass", "version": 1,
         "wallet": "0x329bB866D6Bbb01ac1c32a49D7aE90411e50d04B", "chain_id": 43114,
         "max_trade_usd": 1000, "max_daily_usd": 10000,
         "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
         "expires_at": (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "session_nonce": "prod-test-1", "stamp_id": body["stamp_id"],
         "blind_read_hash": body["blind_read_hash"],
         "merkle_root": body["merkle_root"], "epoch": 1}
pmsg = canonical(pbody)
mad_sk = open(os.path.expanduser("~/.secrets/mad-slh-dsa-256s.sk"), "rb").read()
gpinned = {"verdict": {"key_id": "verdict-test-ephemeral",
                       "pk_sha256": hashlib.sha256(atk_pk).hexdigest()},
           "mad": pinned["mad"]}
pdoc = {"body": pbody, "body_sha256": hashlib.sha256(pmsg).hexdigest(), "legs": {
    "verdict": {"alg": "ML-DSA-87", "key_id": "verdict-test-ephemeral",
                "public_key_hex": atk_pk.hex(),
                "signature_hex": ML_DSA_87.sign(atk_sk, pmsg).hex()},
    "mad": {"alg": "SLH-DSA-SHAKE-256s", "key_id": "mad-slh-1",
            "public_key_hex": doc["legs"]["mad"]["public_key_hex"],
            "signature_hex": slh.sign(pmsg, mad_sk).hex()}}}

def gate_blocked(mut=None, wallet=pbody["wallet"], chain=43114, amt=500,
                 root=body["merkle_root"], rv=None, at=None):
    d = copy.deepcopy(pdoc)
    if mut: mut(d)
    allow, _ = check_gate_pass(d, gpinned, rev if rv is None else rv, wallet,
                               chain, amt, root, now=at.timestamp() if at else None, state=__import__('gate_state').GateState(__import__('tempfile').mktemp()))
    return not allow

check("baseline gate pass ALLOW", not gate_blocked())
check("gate limit tamper x100", gate_blocked(lambda d: d["body"].update(max_trade_usd=100000)))
check("gate over-limit trade", gate_blocked(amt=1001))
check("gate wallet swap", gate_blocked(wallet="0x0000000000000000000000000000000000000001"))
check("gate cross-chain replay", gate_blocked(chain=8453))
check("gate expired pass", gate_blocked(at=now + timedelta(minutes=16)))
check("gate lifetime >15min forged", gate_blocked(lambda d: d["body"].update(
    expires_at=(now + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))))
check("gate revoked-but-cached", gate_blocked(rv={**rev, "revoked_stamp_ids": [body["stamp_id"]]}))
check("gate epoch change", gate_blocked(rv={**rev, "epoch": 2}))
check("gate merkle root mismatch", gate_blocked(root="0x" + "c"*64))
check("gate single-leg", gate_blocked(lambda d: d["legs"].update(mad=None)))
check("gate session replay body tamper", gate_blocked(lambda d: d["body"].update(session_nonce="other")))

print("TOTAL", len(results), "BREACHES:", sum(1 for _, r in results if r == "BREACH"))
sys.exit(1 if any(r == "BREACH" for _, r in results) else 0)
