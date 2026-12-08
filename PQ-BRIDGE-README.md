# MAD PQ Bridge — verification

Files: `pq-bridge.json` (anchored statement), `pq-bridge-verify.py`
(ML-DSA-65 half), `pq-bridge-verify-chain.py` (ECDSA chain half),
`witness-ledger-epoch1.jsonl` (epoch-1 ledger, seq 1-1962).

## The one manual trust step — say it out loud

The anchor hash `3a8dbf39a36bb6e29c027cad6e0390fab75ecac0cf509598dd03800055898540`
hardcoded in both scripts is the only trust root. It is NOT trustworthy
because it is in this repo. Before granting it, compare it once, by hand,
against the hash anchored on-chain — Base tx
`0xf95a993672f7a1b86faf909c441d081a17052ba5066db301faf9e6875219bdb5`
(also Arbitrum, Robinhood Chain, Solana slot 479090733). The scripts
cannot check the chain for themselves; that last comparison is a
person's, done once. Everything after it is recomputed, nothing granted.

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
