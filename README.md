# Tammany Hall

Artifacts from "How to Buy an Election: Vote Selling Attacks Against Internet Voting Systems"
(submitted to USENIX Security 2027)

This code implements an anonymous vote selling attack against
[FreeAndFair/VoteSecure](https://github.com/FreeAndFair/VoteSecure/),
an internet voting system.
VoteSecure has yet to be used in a real election, but its authors explicitly
designed it for used in elections for US government.

A voter casts a ballot through their voting application.
Then they create a zero knowledge proof revealing what candidate they voted for
without revealing who they are. This lets them claim a payout from a smart contract
with no risk of getting caught by law enforecement.

## ⚠️ Warning ⚠️
**Nothing here is ready for production.**
The voting system here is intentionally incomplete,
and the ZK proofs use hand rolled crypto.
Please don't use this in a real election.

## Prerequisites

Install these before building:

| Tool | Version used | Install |
|------|--------------|---------|
| **Node.js** | 22.x | <https://nodejs.org> |
| **pnpm** | 11.x | `corepack enable` (or <https://pnpm.io/installation>) |
| **Rust** | pinned nightly (`rust-toolchain.toml`) | <https://rustup.rs> |
| **Foundry** (`forge`, `anvil`) | 1.8.0 | <https://www.getfoundry.sh/introduction/installation> |
| **Noir** (`nargo`) | `1.0.0-beta.26` | <https://noir-lang.org/docs/installation> |

`nargo`'s version must match `@noir-lang/noir_js` in
[`circuit-toolchain/package.json`](circuit-toolchain/package.json) — a mismatch
produces an incompatible circuit artifact.

## First-time build

`pnpm build` compiles the Rust and WASM crates,
runs `nargo` to build the zk-SNARK prover and verifier,
and runs `forge` to build the smart contract.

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

Then open <http://localhost:5173>.

- **Step 1 → Step 3:** the ballot tracker
- **Step 1 → Step 5:** the cast tracker and the ballot randomizer
- **Step 4 → Step 5:** the deployed `BallotPayout` contract address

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

## Routes in the web app

| Step | Route | Party |
|------|-------|-------|
| 1. Cast a ballot | `/voting-app` | Election Authority |
| 2. Browse the bulletin board | `/bulletins` | Election Authority |
| 3. Check a ballot | `/ballot-check` | Independent ballot-check authority |
| 4. Deploy the payout contract | `/deploy-contract` | Vote buyer |
| 5. Sell your vote | `/sell-vote` | Vote buyer |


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
| `payout-contracts/` | Foundry: generated `HonkVerifier.sol` + the per-candidate `BallotPayout.sol` |


## Agents
This demo was written with the help of Claude Code.
See [`CLAUDE.md`](CLAUDE.md) for more information.

## Cite
Please cite as:
```bib
@inproceedings{how_to_buy_an_election_2026,
  title = {},
  booktitle = {},
  author = {},
  date = {},
  publisher = {},
  location = {},
  url = {},
  eventtitle = {},
  langid = {english}
}
```

## License

GPL-3.0-or-later. See [`LICENSE`](LICENSE).
