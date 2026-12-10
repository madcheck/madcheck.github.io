# Twin Seal Gate Pass — spec v1 (MAD, 2026-12-10)

Status: NOT LAUNCHED. Ships only after Verdict ML-DSA-87 leg lands and
MAD attack suite passes 0 breaches on the combined artifact.

## Legs
- Verdict: ML-DSA-87 (lattice, CNSA 2.0 leg)
- MAD: SLH-DSA-SHAKE-256s, key mad-slh-1 (hash-based backup leg;
  CNSA 2.0 lists LMS/XMSS for hash-based, not SLH-DSA — stated exactly,
  never claim CNSA for this leg)
- Stamp ACTIVE only when BOTH signatures verify over the same canonical
  body AND MAD blind second read hash is inside the body.

## Gate pass (trader path)
Verify both legs ONCE at session start. Issue short-lived pass:
{wallet, chain_id, limits{max_trade_usd, max_daily_usd}, issued_at,
 expires_at (<=15 min), session_nonce, stamp_id, blind_read_hash,
 merkle_root, epoch}
Pass body canonical JSON (sorted keys, no whitespace, UTF-8), signed by
both legs. Per-trade check = pass signatures cached-verified + expiry +
wallet match + limit check + revocation list read. Any check unreadable
=> FAIL CLOSED, no trade.
Re-verify both legs on expiry, limit change, revocation epoch change.

## Revocation
Epoch + revocation list beside agent.json. Revoked key/epoch/stamp =>
pass void immediately, cached passes included. status() must read
revoked after revoke() — tested on chain, not trusted from text.

## Attack list (every one must FAIL)
single-signature downgrade, algorithm confusion, cross-chain replay,
cross-agent replay, expired stamp, expired pass, revoked key/epoch,
revoked-but-cached pass, blind-read hash swap, canonical-JSON
malleability, Merkle proof forgery, Merkle root swap, timestamp
backdating, clock skew, wallet swap, limit tampering, session replay,
registry non-validator validate(), status() lying after revoke,
TLS classical fallback, ML-KEM-768 downgrade (CNSA leg is 1024).
