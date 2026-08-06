// Client-side Noir/UltraHonk proving -- this is the entire point of the
// Noir/Barretenberg backend (see circuits/ballot_cast's design notes): the
// browser generates the proof itself, so the one real secret in this
// relation (the ballot randomizer `w`) never leaves it. `@aztec/bb.js`'s
// browser build bundles its own WASM inline (no CDN fetch) and falls back
// to single-threaded execution when cross-origin isolation isn't available,
// so this works with no special server configuration -- just slower without
// it. Dynamically imported (not a static top-level import) so these
// browser-only packages never load during SSR.

import type { Hex } from "viem";

// Matches `sell_vote::noir_bridge::NoirPublicFields`'s JSON shape --
// everything `Noir.execute` needs except `w`, fetched from
// `PROVER_URL/noir-blob/{cast_tracker}` (see that route's docs on why only
// the public fields are served).
export type NoirPublicFields = {
	sig_point_x: [string, string, string];
	sig_point_y: [string, string, string];
	sig_scalar: string;
	blob: number[];
};

export type NoirClaimData = {
	nullifier: Hex;
	proof: Hex;
	publicInputs: Hex[];
};

function bytesToHex(bytes: Uint8Array): Hex {
	return `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function base64ToBytes(b64: string): Uint8Array {
	const binary = atob(b64);
	return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

/// `noir-bignum`'s 3x120-bit little-endian limb layout, computed with plain
/// `BigInt` arithmetic -- no cryptography, so this is safe (and correct) to
/// do directly in the browser on the randomizer's raw bytes.
function limbs120(bytesLe: Uint8Array): [string, string, string] {
	let n = 0n;
	for (let i = bytesLe.length - 1; i >= 0; i--) {
		n = (n << 8n) | BigInt(bytesLe[i]);
	}
	const mask = (1n << 120n) - 1n;
	const limb = (shift: bigint) => `0x${((n >> shift) & mask).toString(16)}`;
	return [limb(0n), limb(120n), limb(240n)];
}

/** Path Vite resolves and code-splits at build time -- `nargo compile` must
 * have been run at least once (see circuits/ballot_cast/README-equivalent
 * docs); this is a gitignored build artifact, not source. */
async function loadCircuit() {
	const mod = await import("../../circuits/ballot_cast/target/ballot_cast.json");
	return mod.default as { bytecode: string; abi: unknown };
}

/**
 * Proves the ballot-cast relation entirely in the browser: combines the
 * cast ballot's public fields (fetched server-side only because decoding
 * VoteSecure's binary bulletin format has no JS/TS implementation, see
 * `noir_bridge.rs`) with the caller's own randomizer (never sent anywhere)
 * to execute the circuit and generate a real UltraHonk proof.
 */
export async function proveBallotCast(publicFields: NoirPublicFields, randomizerB64: string): Promise<NoirClaimData> {
	const [{ Noir }, { Barretenberg, UltraHonkBackend }, circuit] = await Promise.all([
		import("@noir-lang/noir_js"),
		import("@aztec/bb.js"),
		loadCircuit(),
	]);

	const w = limbs120(base64ToBytes(randomizerB64));

	const inputs = {
		sig_point_x: publicFields.sig_point_x,
		sig_point_y: publicFields.sig_point_y,
		sig_scalar: publicFields.sig_scalar,
		blob: publicFields.blob.map(String),
		w,
	};

	// biome-ignore lint/suspicious/noExplicitAny: `CompiledCircuit`'s `abi` type is deliberately opaque here -- the JSON asset is trusted, not user input.
	const noir = new Noir(circuit as any);
	const { witness } = await noir.execute(inputs);

	// `srsSize` must be given explicitly for the browser WASM backend --
	// unlike Node (which auto-negotiates CRS/SRS size against the circuit
	// at proving time), the browser backend errors ("trying to get too many
	// points") against its smaller default. 2^20, matching this circuit's
	// size (`HonkVerifier.sol`'s own `N` constant).
	const api = await Barretenberg.new({ srsSize: 1 << 20 });
	try {
		const backend = new UltraHonkBackend(circuit.bytecode, api);
		const proofData = await backend.generateProof(witness, { verifierTarget: "evm" });
		return {
			nullifier: proofData.publicInputs[0] as Hex,
			proof: bytesToHex(proofData.proof),
			publicInputs: proofData.publicInputs as Hex[],
		};
	} finally {
		await api.destroy();
	}
}
