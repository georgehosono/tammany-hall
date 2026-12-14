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

| Tool                           | Version used                           | Install                                               |
| ------------------------------ | -------------------------------------- | ----------------------------------------------------- |
| **Node.js**                    | 22.x                                   | <https://nodejs.org>                                  |
| **pnpm**                       | 11.x                                   | `corepack enable` (or <https://pnpm.io/installation>) |
| **Rust**                       | pinned nightly (`rust-toolchain.toml`) | <https://rustup.rs>                                   |
| **Foundry** (`forge`, `anvil`) | 1.x                                    | <https://www.getfoundry.sh/introduction/installation> |
| **Noir** (`nargo`)             | `1.0.0`                                | <https://noir-lang.org/docs/installation>             |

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

This starts four processes via `concurrently`:

- **anvil** — local EVM chain on `127.0.0.1:8545`
- **react-router dev** — the frontend on <http://localhost:5173>
- **services** — the Axum backend on `127.0.0.1:3001` (Election Authority +
  Authentication Service + Digital Ballot Box, bundled into one binary for the
  demo)
- **deploy** — waits for the above, then deploys + funds a `BallotPayout` for a
  Franklin vote and prints its address (then exits; the rest keep running)

Then open the web app at <http://localhost:5173>.
The web app has four main routes:

| Step                         | Route           |
| ---------------------------- | --------------- |
| 1. Cast a ballot             | `/voting-app`   |
| 2. Check a ballot            | `/ballot-check` |
| 3. Browse the bulletin board | `/bulletins`    |
| 4. Sell your vote            | `/sell-vote`    |

- **Voting App → Ballot Check:** the ballot tracker
- **Voting App → Sell Your Vote:** the cast tracker and the ballot randomizer
- **`deploy-contract` CLI → Sell Your Vote:** the deployed `BallotPayout` address

`pnpm dev` auto-deploys and funds a `BallotPayout` that pays 1 ETH for a
Franklin vote, and prints its address (the `deploy` pane). The Sell Your Vote
burner wallet auto-funds itself with 1 ETH from anvil.

## Deploy the payout contract

`pnpm dev` deploys one automatically (Franklin, 1 ETH). To deploy others -- the
vote buyer's side of the attack, from the CLI, no web UI -- with `pnpm dev`
running:

```bash
cd circuit-toolchain
pnpm deploy-contract --list                     # the election's candidates
pnpm deploy-contract --candidate washington     # -> prints the BallotPayout address
pnpm deploy-contract --candidate washington --fund 1   # ...and funds it
```

Defaults: anvil account #0, RPC `127.0.0.1:8545`, services `localhost:3001`,
payout 1 ETH. `pnpm deploy-contract --help` for all options.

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

## Tests

```bash
cargo test --manifest-path rust/Cargo.toml   # Rust workspace
cd ballot-circuit && nargo test              # Noir circuit
cd payout-contracts && forge test            # Solidity verifier + payout contract
```

## Layout

| Path                                       | What                                                                                                |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| `app/`                                     | React Router 7 (SSR) frontend — the five-step walkthrough                                           |
| `rust/votesecure-js/`                      | Rust→WASM: browser-side crypto (ballot decode, point math, Noir input shaping) + demo-only bindings |
| `rust/services/`                           | Axum backend: Election Authority + Authentication Service + Digital Ballot Box                      |
| `rust/common/`                             | Wire-format types shared by `services` and `votesecure-js`                                          |
| `rust/vendor/votesecure-protocol-library/` | Vendored VoteSecure `protocol` crate (tag `v1_4`); see its `PATCHES.md`                             |
| `ballot-circuit/`                          | The Noir/UltraHonk zero-knowledge circuit (`ballot_cast`)                                           |
| `circuit-toolchain/`                       | Dev-time TS pipeline: compile / prove / generate the verifier + witness, and `deploy-contract`      |
| `payout-contracts/`                        | Foundry: generated `HonkVerifier.sol` + the per-candidate `BallotPayout.sol`                        |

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
