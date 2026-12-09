# MAD PQ Bridge — verification

Files: `pq-bridge.json` (anchored statement), `pq-bridge-verify.py`
(ML-DSA-65 half), `pq-bridge-verify-chain.py` (ECDSA chain half),
`witness-ledger-epoch1.jsonl` (epoch-1 ledger, seq 1-1962).

## The one manual trust step — say it out loud

The anchor hash `9b3fda89564793c07397232272fafc69aff83f6088165c11fa8a87c857a3db2b`
(bridge revision 2, 2026-12-09) hardcoded in both scripts is the only
trust root. It is NOT trustworthy because it is in this repo. Before
granting it, compare it once, by hand, against the hash anchored
on-chain — Arbitrum tx
`0xa2afda209253300f4a69887f50ab419cad2f35a26465030d18b5faa4f8a2e1a6`
(block 531748694) and Solana sig
`2kyD8DtybmDirprPyb4k7bwg69hA8rCt9A7YCyHGEEMuxemzwGhMpmuZcfAEbAtrPx1QaAtA6M3eohWN4Qb8pNSW`
(slot 479428965), payload `pq-bridge sha256 9b3fda89…3db2b`. The
Robinhood leg was not broadcast: the wallet balance was below the
0.0001 ETH runway floor at send time. Revision 2 adds the revocation
pointer (pq-revocations.json) and the ML-DSA-65 + ML-DSA-87 key story
inside the anchored bytes; the epoch-1 witness statement is unchanged.
Prior revision 1 hash
`3a8dbf39a36bb6e29c027cad6e0390fab75ecac0cf509598dd03800055898540`
(Base tx `0xf95a993672f7a1b86faf909c441d081a17052ba5066db301faf9e6875219bdb5`,
also Arbitrum, Robinhood Chain, Solana slot 479090733) remains
referenced inside revision 2. The scripts cannot check the chain for
themselves; that last comparison is a person's, done once. Everything
after it is recomputed, nothing granted.

## Run

    pip install dilithium-py pycryptodome eth-account
    python3 pq-bridge-verify.py
    python3 pq-bridge-verify-chain.py witness-ledger-epoch1.jsonl

Signer, seq and head are read from the anchored bridge file, never
hardcoded. Checks are explicit raises and survive `python -O`.

## Anchor cadence

Witness head anchored on Base every 6 hours (calldata `mad-witness-anchor
seq=<n> head=<hash>`), so signer-chosen timestamps are provably inside a
6-hour window and cannot be backdated past the previous anchor.

## Epoch rotation

Rotation gets its own bridge statement, dual-signed by the old ECDSA key
and the new ML-DSA key, anchored on four chains, epoch-1 window printed
and closed — the same bridge again, not a fresh trust root.
