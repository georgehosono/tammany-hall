# payout-contracts

Foundry project for the vote-selling demo's on-chain half:

- **`src/HonkVerifier.sol`** — the UltraHonk verifier, generated from the
  `ballot-circuit` verification key by `circuit-toolchain`'s `pnpm gen-verifier`.
  Do not edit by hand.
- **`src/BallotPayout.sol`** — a per-candidate payout contract. It pins one
  candidate's `message` plus the DBB and election public keys at construction,
  checks a submitted proof's public inputs against them, calls the verifier, and
  pays a fixed amount to the address carried in the proof — once per nullifier.

```bash
forge build
forge test        # runs against the real proof fixture in test/fixtures/
```

Deployment is driven by `circuit-toolchain`'s `pnpm deploy-contract` (viem
against a local anvil node), not a Forge script. See the repo
[`README.md`](../README.md).
