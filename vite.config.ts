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
	server: {
		watch: {
			// rust/target holds build artifacts, not source. Without this, Vite
			// treats cargo build churn as source changes and force-reloads the
			// whole SSR module graph mid-request.
			ignored: ["**/rust/target/**"],
		},
	},
});
