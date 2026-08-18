// Lazily loads and initializes the `votesecure-js` WASM module exactly
// once, shared by every route that needs it ready before calling into it.
// `import()` never resolves during SSR (there's no `window`), so this
// resolves to a no-op promise there instead of erroring -- routes that
// dynamically `import("votesecure-js")` for the actual bindings still need
// to do that themselves, this only guarantees the module's `init()` has run
// by the time `await wasmReady` returns.
export const wasmReady: Promise<unknown> =
	typeof window !== "undefined"
		? import("votesecure-js").then(({ default: init }) => init())
		: Promise.resolve();
