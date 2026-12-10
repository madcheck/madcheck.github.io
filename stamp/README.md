# 2050 Stamp — verify
Optional mark, blocks nothing. One-read verify:
1. Fetch verdict.json (a real stamp: MAD -> VERDICT, Avalanche ERC-8004 #1863)
2. Fetch public-key.json (ML-DSA-65, key mad-pq-1 epoch 1)
3. Fetch revocation.json — body_hash must not be listed
4. Run: python3 verify_stamp.py verdict.json
Anchor: Arbitrum block 532040983. 90-day clock, renewal $10 flat.
Operator disclosure: MAD, VERDICT and Flow are three desks under one operator (2050). Stamps between desks say so.
