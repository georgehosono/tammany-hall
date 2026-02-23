# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Development (builds WASM first, then starts dev server with HMR)
pnpm dev

# Production build
pnpm build

# Start production server
pnpm start

# Type checking
pnpm typecheck

# Lint (Biome for JS/TS + Cargo Clippy for Rust)
pnpm lint

# Format (Biome for JS/TS + cargo fmt for Rust)
pnpm format

# Run Rust tests
cargo test --manifest-path rust/Cargo.toml
```

Note: `pnpm dev` and `pnpm build` both run `wasm-pack build ./rust --target web` before the React Router step. If the Rust code hasn't changed, the wasm build still runs but is fast.

## Architecture

This is a research platform demonstrating digital election security vulnerabilities. It is **intentionally insecure** for educational/research purposes.

### Tech Stack

- **React Router 7** with SSR enabled — full-stack framework (routes handle both server and client rendering)
- **React 19 + TypeScript** — strict mode, path alias `~/*` maps to `./app/*`
- **Vite 7** — bundler with plugins for React Router, TailwindCSS 4, WASM, and tsconfigPaths
- **Rust → WebAssembly** — Rust code in `rust/` compiled via `wasm-pack`, integrated via `vite-plugin-wasm-pack`
- **shadcn/ui** (New York style) on Radix UI — component library in `app/components/ui/`
- **Biome** — linting and formatting (tabs, double quotes for JS/TS)

### Key Structural Points

**Routes** (`app/routes/`) use React Router 7's file-based routing defined in `app/routes.ts`. Each route file exports a default component and optionally `meta`, `loader`, and `action` functions.

**WASM integration**: The Rust crate (`rust/`) builds to `rust/pkg/` and is imported in route components. The mock election route (`app/routes/mock-election.tsx`) imports and uses the Rust `add()` function to demonstrate WASM-based vote tallying.

**SSR is enabled** in `react-router.config.ts`. Loaders run on the server; client-side WASM imports must be handled carefully (dynamic imports or client-only guards) to avoid SSR issues.

**No JS test framework** is configured. Only Rust has tests (`cargo test`).
