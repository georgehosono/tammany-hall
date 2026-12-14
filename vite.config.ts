import { reactRouter } from "@react-router/dev/vite";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";
import wasm from "vite-plugin-wasm";
import wasmPack from "vite-plugin-wasm-pack";

export default defineConfig({
	plugins: [
		tailwindcss(),
		reactRouter(),
		wasm(),
		wasmPack("./rust/votesecure-js"),
	],
	build: {
		target: "esnext",
	},
	resolve: {
		// Vite's native tsconfig `paths` resolution -- this is what makes the
		// `~/*` -> `./app/*` alias work in the dev SSR module runner.
		tsconfigPaths: true,
		// Force a single React instance. Without this, a CJS-interop'd dep can
		// end up with its own React copy under rolldown-vite and every hook it
		// calls throws "resolveDispatcher() is null".
		dedupe: ["react", "react-dom"],
	},
	optimizeDeps: {
		// Pre-bundle these at dev-server startup instead of discovering them on
		// first page load. They're reached only through nested dynamic imports
		// (route -> app/lib/* -> import(...)), so Vite's initial scan misses
		// them; without this, the first visit triggers a re-optimize + full
		// reload that briefly flashes a hydration error before recovering.
		include: [
			"react",
			"react-dom",
			"react-dom/client",
			"react-router",
			"@noir-lang/noir_js",
			"@aztec/bb.js",
			"viem",
			"viem/accounts",
			"viem/chains",
			"@noble/curves/ed25519",
			"lucide-react",
		],
	},
	server: {
		// Pages are cross-origin isolated to enable multithreading.
		// See `headers` in app/root.tsx.
		headers: {
			"Cross-Origin-Opener-Policy": "same-origin",
			"Cross-Origin-Embedder-Policy": "require-corp",
		},
		// Transform the client entry + route modules at startup so the first
		// request is served with a settled dependency graph.
		warmup: {
			clientFiles: ["./app/root.tsx", "./app/routes/**/*.tsx"],
		},
		watch: {
			// rust/target holds build artifacts, not source. Without this, Vite
			// treats cargo build churn as source changes and force-reloads the
			// whole SSR module graph mid-request.
			ignored: ["**/rust/target/**"],
		},
	},
});
