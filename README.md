# vote-insecure

A research demo of a **ballot-selling attack** against digital elections.

A voter casts a real, cryptographically signed ballot through a normal
digital-ballot-box flow. They then prove — in zero knowledge, without revealing
which candidate they voted for or any other secret — that their ballot encodes a
specific candidate's vote. A per-candidate on-chain contract pays out against
that proof, letting a vote buyer verify compliance without the voter ever
disclosing their vote directly.

**This system is intentionally insecure.** It exists to demonstrate the attack
for education and research. Do not use any of it in a real election.

The demo is a five-step walkthrough, each step run by a different party:

| Step | Route | Party |
|------|-------|-------|
| 1. Cast a ballot | `/voting-app` | Election Authority |
| 2. Browse the bulletin board | `/bulletins` | Election Authority |
| 3. Check a ballot | `/ballot-check` | Independent ballot-check authority |
| 4. Deploy the payout contract | `/deploy-contract` | Vote buyer |
| 5. Sell your vote | `/sell-vote` | Vote buyer |

---

## Prerequisites

Install these before building:

| Tool | Version used | Install |
|------|--------------|---------|
| **Node.js** | 22.x | <https://nodejs.org> |
| **pnpm** | 11.x | `corepack enable` (or <https://pnpm.io/installation>) |
| **Rust** | pinned nightly (`rust-toolchain.toml`) | <https://rustup.rs> — `rustup` installs the pinned toolchain automatically on first `cargo` run |
| **Foundry** (`forge`, `anvil`) | 1.8.0 | `curl -L https://foundry.paradigm.xyz \| bash && foundryup` |
| **Noir** (`nargo`) | `1.0.0-beta.26` | `curl -L https://raw.githubusercontent.com/noir-lang/noirup/main/install \| bash && noirup --version 1.0.0-beta.26` |

`nargo`'s version must match `@noir-lang/noir_js` in
[`circuit-toolchain/package.json`](circuit-toolchain/package.json) — a mismatch
produces an incompatible circuit artifact.

`wasm-pack` is **not** a separate install; it ships as a dev dependency and runs
via `pnpm`.

### Git over SSH to GitHub

The vendored VoteSecure protocol library
([`rust/vendor/`](rust/vendor/votesecure-protocol-library)) still resolves three
sibling crates (`cryptography`, `vser_derive`, `custom_warning_macro`) over
`ssh://git@github.com/FreeAndFair/VoteSecure.git`. `cargo build` needs a working
SSH key registered with GitHub. (`.cargo/config.toml` already sets
`git-fetch-with-cli = true`.)

---

## First-time build

`pnpm dev` compiles the Rust→WASM crate for you, but it does **not** run `nargo`
or `forge`. Two build artifacts are imported by the frontend, are gitignored,
and must be generated once on a fresh clone:

```bash
pnpm install
(cd circuit-toolchain && pnpm install)

# ballot-circuit/target/ballot_cast.json  — the compiled Noir circuit
(cd ballot-circuit && nargo compile)

# payout-contracts/out/**  — the Solidity ABIs + bytecode
(cd payout-contracts && forge build)
```

If you skip these, `pnpm dev`'s Vite build fails on the missing JSON imports.

---

## Run the demo

```bash
pnpm dev
```

This starts three processes via `concurrently`:

- **anvil** — local EVM chain on `127.0.0.1:8545`
- **react-router dev** — the frontend on <http://localhost:5173>
- **services** — the Axum backend on `127.0.0.1:3001` (Election Authority +
  Authentication Service + Digital Ballot Box, bundled into one binary for the
  demo)

Then open <http://localhost:5173> and walk the five steps. What you copy between
pages:

- **Step 1 → Step 3:** the ballot tracker
- **Step 1 → Step 5:** the cast tracker and the ballot randomizer
- **Step 4 → Step 5:** the deployed `BallotPayoutHonk` contract address

The burner wallet used in steps 4–5 is auto-funded from anvil's default
accounts.

---

## Regenerating the circuit verifier

Only needed after changing the circuit or
[`rust/services/config/election.json`](rust/services/config/election.json):

```bash
cd circuit-toolchain
pnpm gen-witness    # -> ballot-circuit/Prover.toml (real demo ballot bundle)
pnpm prove-cli      # compile + prove + self-verify; -> payout-contracts/test/fixtures/noir_calldata.json
pnpm gen-verifier   # -> payout-contracts/src/HonkVerifier.sol
```

`gen-witness` drives the real WASM bindings in
[`rust/votesecure-js/src/demo_bindings.rs`](rust/votesecure-js/src/demo_bindings.rs),
so run `pnpm dev` (or `wasm-pack build ./rust/votesecure-js --target web`) at
least once first.

---

## Tests

```bash
cargo test --manifest-path rust/Cargo.toml   # Rust workspace (needs GitHub SSH)
(cd ballot-circuit && nargo test)            # Noir circuit
(cd payout-contracts && forge test)          # Solidity verifier + payout contract
```

---

## Layout

| Path | What |
|------|------|
| `app/` | React Router 7 (SSR) frontend — the five-step walkthrough |
| `rust/votesecure-js/` | Rust→WASM: browser-side crypto (ballot decode, point math, Noir input shaping) + demo-only bindings |
| `rust/services/` | Axum backend: Election Authority + Authentication Service + Digital Ballot Box |
| `rust/common/` | Wire-format types shared by `services` and `votesecure-js` |
| `rust/vendor/votesecure-protocol-library/` | Vendored VoteSecure `protocol` crate (tag `v1_4`); see its `PATCHES.md` |
| `ballot-circuit/` | The Noir/UltraHonk zero-knowledge circuit (`ballot_cast`) |
| `circuit-toolchain/` | Dev-time TS pipeline: compile / prove / generate the verifier and the demo witness |
| `payout-contracts/` | Foundry: generated `HonkVerifier.sol` + the per-candidate `BallotPayoutHonk.sol` |

See [`CLAUDE.md`](CLAUDE.md) for a deeper architecture tour.

## License

GPL-3.0-or-later. See [`LICENSE`](LICENSE).
