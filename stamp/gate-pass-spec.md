# Twin Seal Gate Pass — spec v1 (MAD, 2026-12-10)

Status: LAUNCHED 2026-12-11 (founder order "Finish it"). Verdict ML-DSA-87 leg live (Pass 3, DEADLINE M-001206; delegation 1 del-7fc01c062b51d689), attack suite 36/36 PASS 0 breaches, first live delegated pass executed end to end — proof tx 0x5c35a658df9c07f98fd3ea6e2c4566c0f1b2b1d17ccf973e9a09e6dfffa3d2f0, Avalanche block 102870812, status 1, gas only 0.00016134 AVAX. Bounty: Dec 11 window CLOSED (BOUNTY_CLOSED, standing gate 40 bits +1/hour, DO NOT STAKE — no pay-to published while closed).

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

## Red-team fixes 2026-12-12 + v2 notes
- Revocation (canonical door stamp/revocation.json; pq-revocations.json is epoch-1 witness keys only): shape-validated fail-closed; issued_at/expires_at REQUIRED, revocation_epoch>=2 high-water wired as default in verify_stamp/fetch path; missing/expired/regressed = deny. Cache: GitHub Pages max-age=600, per-file cache headers cannot be set on GH Pages — fetch canonical URL no-cache; expiry+high-water bound staleness. Signed expiring revocation (120s) needs a desk signer service re-signing the door — BLOCKED on Verdict, not faked.
- verify_stamp requires expected context (genesis pinned by default in CLI/gate) + live anchor; no context = never ACTIVE.
- Wrapper binds pass stamp_id/blind_read_hash/merkle_root/epoch to live stamp; root never from pass.
- GateState: value validation, missing-after-creation fail-closed (sentinel), PQ verify outside lock.
- Twin Seal as a system is not CNSA 2.0 compliant — SLH-DSA unlisted, SHA-256 body/pin floor below SHA-384 (additive SHA-384 pins published round 5), Avalanche anchor tx ECDSA-secp256k1 classical; only the Verdict leg's ML-DSA-87 parameter set matches CNSA 2.0.
- Avalanche anchor is classical-left: anchor txs are ECDSA-secp256k1-signed; the PQ legs protect the stamp body, not the anchor chain's tx signatures.
- Additive SHA-384 pins published round 5 (mad-slh-1 0bcb15fbb449fac2da7bb840f252bbb60a1a9b12d82aef86d27dd149bfed6c69eb35d9f025598fdf38ff497ab0cd7176; verdict-pq-87-1 c7f27c9a783b5de4d73a44c5e892b909c7da0bab8f22ee0ebfe3a69c951baf6f2c9855c3b52e0379bccbca5deb4b0f48) and enforced when present in pin; body hash stays SHA-256 until v2 re-sign.
- Delegated pass is NOT unqualified "twin": one fresh MAD leg under a 24h Verdict scope attestation. Label it delegated.
- v2 (next stamp, needs both desks re-sign): FIPS ctx/domain prefix per type, SHA-384 pins/body hash (SHA-256 = 128-bit Grover floor), strict lowercase hex + exact-int types (done in v1 checker), duplicate-JSON-key rejection at parse sites (strict_json_loads, landed fix round 4).
- Standing bounty gate: 40 bits opening, +1/hour; Dec 11 window CLOSED.
- Fix round 4: scramble v4 same-range 15..140 sum775+squares+cubes, MITM measured 1.6-3.4s/board C, multiplicity 1, defense-in-depth; published gate_pass.py is verify-only (no issuer/secret paths); context required-key set exact; huge-int body fields type-guarded.

## Dry-run pre-flight + tri-state verdict (fix rounds 6-7, 2026-12-12)
- `dry_run=True` (keyword-only, exact bool; anything else denies
  `dry_run_not_exact_bool_fail_closed`): full PQ verification +
  spent/daily PEEK, pass NOT consumed, action never executes in
  `gated_trade(dry_run=True)`. Never simulate with a dummy action —
  a real check consumes the pass atomically on ALLOW.
- Verdicts are tri-state `GateVerdict`: `allow_real` (consumed, the
  only executable verdict), `allow_dry` (would allow, not consumed),
  `deny`. `bool(verdict)` is True ONLY for `allow_real`, so a
  bool-only integrator (`if allow: trade()`) fails safe on a dry
  result. Pre-flight callers check `verdict.status`/`verdict.allowed`.
  `gated_trade` receipts print `allow=True` only for `allow_real`;
  dry prints `allow=False, verdict="allow_dry", executed=False`.
- Verdicts, markers (`dry_run_pass_not_consumed`), and receipts are
  UNSIGNED and unbound — in-process return values, never receipts or
  evidence. The PQ legs sign the pass, nothing signs the verdict;
  a logged verdict is forgeable by typing. If a dry verdict is ever
  signed/logged as evidence it needs v2 domain separation first.
- Dry checks draw from a per-process rate budget (default burst 20,
  refill 20/min, `set_dry_rate_limit`); exhausted budget denies
  `dry_rate_limited_fail_closed`. Real checks never draw from it.
  Hosted dry endpoints still need their own auth/rate layer.
- Round 7 hardening: verified snapshot (outer layers never re-read
  the mutable doc after PQ verify; doc deep-copied at entry);
  `now=NaN/inf` denies `now_not_finite_fail_closed` everywhere,
  bare NaN/Infinity JSON constants rejected at parse; inter-leg
  short-circuit (leg 1 fail = leg 2 never verifies); GateState flock
  timeout 5s fail-closed, unlock on load failure, nested transaction
  fail-fast; strict day validation (real YYYY-MM-DD, wall-2d..wall+1d)
  + persisted high-water day (backdated records deny); per-algorithm
  PQ locks (SLH sign no longer stalls ML verify; within-algorithm
  sign+verify stay serialized); public verifier carries the same PQ
  locks + NaN guard. Known residuals, stated: quota oracle (dry
  probes reveal remaining daily cap exactly when remaining < max
  trade, ~6-7 calls; GateState direct reads unauthenticated — do not
  expose), calendar-UTC midnight straddle (2x cap across midnight
  when the issuance ledger is unwired), peek O(state) under LOCK_EX.
