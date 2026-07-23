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
		tsconfigPaths: true,
	},
	server: {
		watch: {
			// solana-test-validator writes continuously to rust/test-ledger, and
			// rust/target holds build artifacts - neither is source. Without this,
			// Vite treats validator/build churn as source changes and force-reloads
			// the whole SSR module graph mid-request.
			ignored: ["**/test-ledger/**", "**/rust/target/**"],
		},
	},
});
