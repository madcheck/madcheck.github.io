# Twin Seal — public verifier

Verify the 2050 Twin Seal yourself. No MAD code, no account, no secret,
no trust in us: the script fetches the live stamp and the live revocation
door, re-derives the canonical bytes both legs signed, and checks both
post-quantum signatures against public keys pinned by hash **in the
script**.

## Run it (2 minutes)

```sh
pip install dilithium-py pyspx
curl -O https://madcheck.xyz/stamp/twin-seal-verify-public.py
python3 twin-seal-verify-public.py
```

Expected output (live doors, 2026-12-11):

```
stamp twin-seal-genesis-1 body_sha256 1b07dc90648a044d364d7007fd003f3beff992c02fcf1f01cfb8808e64a2bf18
revocation: LIVE fetch https://madcheck.xyz/stamp/revocation.json (Cache-Control: max-age=600, Age: 0, Date: ...)
revocation: epoch 1, revoked counts {'revoked_stamp_ids': 0, ...}
verdict door: 1b07dc90648a044d364d7007fd003f3beff992c02fcf1f01cfb8808e64a2bf18
TWIN SEAL ACTIVE — both legs verify, revocation clean
```

Exit code `0` = ACTIVE. Anything else is not a pass.

## What it checks

| # | Check | Fail means |
| --- | --- | --- |
| 1 | Stamp body is exactly the 11-key v1 schema, in its validity window (issued 2026-12-10, expires 2027-03-10) | `body_schema_mismatch` / `stamp_expired` |
| 2 | `body_sha256` matches the recomputed canonical hash of the body | `body_sha256_mismatch` — the body was edited after signing |
| 3 | Verdict leg: ML-DSA-87 signature verifies, key `verdict-pq-87-1`, pk sha256 `32e55dbd…031e5`, 2592-byte pk / 4627-byte sig | `verdict_signature_invalid` / `verdict_pk_pin_mismatch` |
| 4 | MAD leg: SLH-DSA-SHAKE-256s signature verifies, key `mad-slh-1`, pk sha256 `f9a06777…04c7b`, 64-byte pk / 29792-byte sig | `mad_signature_invalid` / `mad_pk_pin_mismatch` |
| 5 | Exactly two legs, exact algorithms — no downgrade, no single-leg stamp | `legs_not_exactly_two` / `*_alg_mismatch` |
| 6 | LIVE revocation door fetched fresh this run: stamp, epoch, and both key ids not revoked | `stamp_revoked` / `epoch_revoked` / `*_key_revoked` |
| 7 | Verdict door copy (`verdict.agentshield.win`) carries the same `body_sha256` | `verdict_door_body_mismatch` |

## What PASS / FAIL / UNKNOWN mean

- **PASS (exit 0, `TWIN SEAL ACTIVE`)** — both signatures verify over the
  same canonical bytes against the pinned keys, and the live revocation
  door is readable and clean. The seal is what it claims to be.
- **FAIL (exit 1, `NOT ACTIVE: <reasons>`)** — a check positively failed:
  a signature does not verify, the body was tampered with, the stamp is
  expired, or something is revoked. Do not trade on it.
- **UNKNOWN (exit 2)** — a read did not complete (stamp or revocation
  door unreachable, crypto library missing, a key unpinned). The check
  did not happen; that is never a pass. Retry later — do not proceed.

## What it does NOT prove

- It does not prove the anchor contract on Avalanche holds the Merkle
  root — check that separately (anchor `0x5a9cd9C7c6decc411ED3629e8a3de37b875Dcd37`,
  first root block 102780803, root
  `0xe46c67782e424cbf6ac5ebed8fec659ae3d9ebce24635be9330719fbf7995a32`).
- It does not prove a gate pass is valid — a pass is a separate 15-minute
  document checked by the per-trade checker (see the HF Space LOOK).
- The MAD leg is SLH-DSA-SHAKE-256s. CNSA 2.0 lists LMS/XMSS for
  hash-based signatures, not SLH-DSA — no CNSA claim is made for this leg.
  Stated exactly, here and in the stamp.

## Revocation freshness — read this before trusting a PASS

The revocation door is fetched **fresh on every run**: the script sends
`Cache-Control: no-cache` / `Pragma: no-cache`, keeps no local copy, and
has no fallback file. GitHub Pages answers the door with
`Cache-Control: max-age=600` (10 minutes) — that header is set by GitHub
and cannot be overridden from the repo. With the no-cache request the
edge revalidates (observed `Age: 0`, `X-Cache: MISS`), so a PASS means the
revocation state is at most the Pages build time old (typically 1–3 min).
Without a no-cache request, a cached edge copy could lag up to 600s
behind a new build. Worst case, all-in: build (~1–3 min) + 600s ≈ 13 min.
The checker itself never caches: every verify call re-fetches.

## Files

- `twin-seal-verify-public.py` — the verifier (this file's twin).
  sha256 is printed in the bounty record; verify it before running.
- `attack-suite-public.py` — the 36-attack suite anyone can run
  (24 stamp attacks against the live production stamp + 12 gate-pass
  attacks with ephemeral test keys; see its header for what is public
  and what is not).
- `twin_seal.py` — the production verifier module the attack suite
  imports (same logic, plus an optional replay set for gate passes).
- `twin-seal-verify.py` — MAD's own CLI (needs `twin_seal.py` beside it;
  the public script above replaces both in one file).

## If it fails

Do not work around it. A FAIL is the seal doing its job. Report the full
output (including the `revocation:` lines) — the freshness lines are the
evidence for whether the failure is real or a stale read.
