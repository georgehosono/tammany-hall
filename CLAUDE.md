# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Development (builds the votesecure-js WASM crate, then starts anvil + react-router dev + the services backend)
pnpm dev

# Production build (builds WASM, then react-router build)
pnpm build

# Start production server
pnpm start

# Type checking
pnpm typecheck

# Lint (Biome for JS/TS + Cargo Clippy for Rust)
pnpm lint

# Format (Biome for JS/TS + cargo fmt for Rust)
pnpm format

# Run Rust tests (workspace: common, votesecure-js, services)
cargo test --manifest-path rust/Cargo.toml

# Run the Noir circuit's own tests
cd circuits/ballot_cast && nargo test

# Run the Solidity contract tests
cd contracts && forge test

# Compile/prove/generate the Solidity verifier for the Noir circuit (separate pnpm package, own lockfile)
cd noir-prover && pnpm prove-cli
cd noir-prover && pnpm gen-verifier
```

This repo uses **pnpm** throughout (root, `noir-prover/`) — not npm/npx. Use `pnpm`/`pnpm exec`, never `npm`/`npx`.

Note: `pnpm dev` and `pnpm build` both run `wasm-pack build ./rust/votesecure-js --target web` before the React Router step. If the Rust code hasn't changed, the wasm build still runs but is fast.

## Architecture

This is a research platform demonstrating digital election security vulnerabilities. It is **intentionally insecure** for educational/research purposes.

The system models a ballot-selling attack: a voter casts a real, signed ballot through the normal digital-ballot-box flow, then proves — in zero knowledge, without revealing which candidate they voted for or any other secret — that their ballot contains a specific candidate's encrypted vote. A per-candidate on-chain contract pays out against that proof, letting a vote-buyer verify compliance without the voter ever disclosing their vote directly.

### Tech Stack

- **React Router 7** with SSR enabled — full-stack framework (routes handle both server and client rendering)
- **React 19 + TypeScript** — strict mode, path alias `~/*` maps to `./app/*`
- **Vite 7** — bundler with plugins for React Router, TailwindCSS 4, WASM, and tsconfigPaths
- **Rust → WebAssembly**: `rust/votesecure-js` compiled via `wasm-pack`, integrated via `vite-plugin-wasm-pack` — the browser-side cryptography (ballot encoding/decoding, ristretto/ed25519 point math, Noir circuit-input shaping)
- **Rust backend**: `rust/services` (Axum) — an in-process demo digital ballot box + election authority, run locally alongside the frontend by `pnpm dev`
- **Noir / UltraHonk** (`circuits/ballot_cast`): the zero-knowledge circuit proving a cast ballot's EdDSA signature and ElGamal ciphertext encode a specific candidate's `message`, without revealing the ballot randomizer. Proved **client-side, in-browser** via `@aztec/bb.js` + `@noir-lang/noir_js` (`app/lib/noir-prove.ts`) — no server-side proving path.
- **Foundry** (`contracts/`) — Solidity: `HonkVerifier.sol` (generated from the circuit's verification key, transparent setup, no trusted ceremony) and `BallotPayoutHonk.sol` (per-candidate payout contract, checks the proof's public inputs against its constructor-pinned candidate `message`), deployed to a local `anvil` chain
- **viem** — burner-wallet contract deployment/interaction from the frontend (`app/lib/ballot-payout.ts`)
- **shadcn/ui** (New York style) on Radix UI — component library in `app/components/ui/`
- **Biome** — linting and formatting (tabs, double quotes for JS/TS)

### Circuit tooling (dev-only, not part of the deployed app)

**`noir-prover/`** (TypeScript, standalone `pnpm` package at repo root — not part of the root workspace, since `@aztec/bb.js`/`@noir-lang/noir_js` are JS-only) drives the circuit's whole dev-time pipeline:

1. `gen_witness.ts` derives a real demo ballot-cast bundle (real ed25519 signature, real Ristretto ElGamal ciphertext) and writes `circuits/ballot_cast/src/constants.nr` (compile-time constants) and `circuits/ballot_cast/Prover.toml` (witness). It does this by calling `rust/votesecure-js`'s WASM bindings (`demo_bindings.rs`) directly from Node — the same crate that shapes Noir inputs for real cast ballots in the browser — rather than duplicating the VoteSecure protocol's signing/encryption/serialization in TypeScript; `gen_witness.ts` itself only decides *which* demo values to use (reading the DBB/EAS keys and election secret scalar from `rust/services/config/election.json`, which they must match exactly) and in what order to call them. Run after changing that config.
2. `prove_cli.ts` compiles/executes/proves the circuit against that witness and self-verifies.
3. `gen_verifier.ts` regenerates `contracts/src/HonkVerifier.sol` from the circuit's verification key.

`votesecure-js`'s production `--target web` build (the one `pnpm dev`/`pnpm build` ship to the browser) includes these demo-only bindings unconditionally — no separate build/feature-gate — so it's slightly larger than the strict browser-facing surface needs, in exchange for one build of the crate.

### Key Structural Points

**Routes** (`app/routes/`) use React Router 7's file-based routing defined in `app/routes.ts`: `home`, `election`, `bulletins`, `ballot-check`, `deploy-contract`, `sell-vote`. Each route file exports a default component and optionally `meta`, `loader`, and `action` functions.

**WASM integration**: `rust/votesecure-js` builds to `rust/votesecure-js/pkg/` and is imported by route components/libs (e.g. `app/lib/noir-prove.ts`, `app/lib/ballot-payout.ts`) for cryptography that must run in the browser (ballot decoding, candidate-message point computation, Noir input formatting).

**In-browser proving**: `app/lib/noir-prove.ts` loads the compiled `circuits/ballot_cast` circuit and drives `@noir-lang/noir_js`/`@aztec/bb.js` directly in the browser to produce a real UltraHonk proof — the same proving path `noir-prover/`'s CLI tools use for dev-time verifier generation and test fixtures, just running client-side instead of under Node.

**SSR is enabled** in `react-router.config.ts`. Loaders run on the server; client-side WASM and bb.js/noir_js imports must be handled carefully (dynamic imports or client-only guards) to avoid SSR issues.

**No JS test framework** is configured. Rust has `cargo test`, the circuit has `nargo test`, and the contracts have `forge test`.
