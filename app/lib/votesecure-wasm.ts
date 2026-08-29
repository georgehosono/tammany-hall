// Loads and initializes the `votesecure-js` WASM module once. No-op during
// SSR. `await wasmReady` before calling into the bindings.
export const wasmReady: Promise<unknown> =
	typeof window !== "undefined"
		? import("votesecure-js").then(({ default: init }) => init())
		: Promise.resolve();
