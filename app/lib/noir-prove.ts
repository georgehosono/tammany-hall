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

// Everything `Noir.execute` needs except `w` (the ballot randomizer, the
// one genuinely secret value in this relation -- it never leaves this
// page). Produced by `fetchAndDecodePublicFields` below.
export type NoirPublicFields = {
	sig_point_x: [string, string, string];
	sig_point_y: [string, string, string];
	sig_scalar: string;
	blob: number[];
};

/** The Noir circuit's `message_x`/`message_y` public inputs -- `noir-bignum`'s
 * 3x120-bit limbs, as `0x`-hex strings. Computed by `votesecure-js`'s
 * `candidate_message_point` (deploy-contract) or read straight off a
 * deployed `BallotPayoutHonk`'s `messageX0..2`/`messageY0..2` getters
 * (sell-vote) -- either way, the same shape the circuit expects. */
export type NoirMessageLimbs = {
	x: [string, string, string];
	y: [string, string, string];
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

/**
 * Fetches a real cast ballot's *public* fields (blob bytes, DBB signature)
 * from `services`' plain, generic bulletin-board read
 * (`GET /ballotbox/bulletin/{tracker}` -- nothing vote-selling-specific
 * about it, `services` never knows this is for selling a vote) and decodes
 * them into the Noir circuit's input shape entirely client-side, via
 * `votesecure-js` (see its `noir_bridge` module) -- no server anywhere does
 * Noir-specific work. Never touches the randomizer.
 */
export async function fetchAndDecodePublicFields(
	servicesUrl: string,
	castTracker: string,
): Promise<NoirPublicFields> {
	const res = await fetch(
		`${servicesUrl}/ballotbox/bulletin/${encodeURIComponent(castTracker)}`,
	);
	if (!res.ok) {
		const body = await res.json().catch(() => ({}));
		throw new Error(body.error ?? `HTTP ${res.status}`);
	}
	// `BulletinResponse` is a serde newtype wrapper around the base64 blob,
	// so it serializes transparently as a plain JSON string, not an object.
	const b64: string = await res.json();

	const { default: init, decode_ballot_cast_noir_fields } = await import(
		"votesecure-js"
	);
	await init();
	const fields = decode_ballot_cast_noir_fields(b64);
	return {
		sig_point_x: fields.sig_point_x as [string, string, string],
		sig_point_y: fields.sig_point_y as [string, string, string],
		sig_scalar: fields.sig_scalar,
		blob: Array.from(fields.blob),
	};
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
	const mod = await import(
		"../../circuits/ballot_cast/target/ballot_cast.json"
	);
	return mod.default as { bytecode: string; abi: unknown };
}

/**
 * Proves the ballot-cast relation entirely in the browser: combines the
 * cast ballot's public fields (fetched server-side only because decoding
 * VoteSecure's binary bulletin format has no JS/TS implementation, see
 * `noir_bridge.rs`) with the caller's own randomizer (never sent anywhere),
 * the candidate this claim is for (`message`), the DBB/election keys this
 * claim's `BallotPayoutHonk` deployment expects (`dbbPubkey`/
 * `electionPubkey` -- real circuit public inputs now, not compile-time
 * constants, see `main.nr`'s docs), and the wallet address the payout
 * should be bound to (`claimerAddress`) to execute the circuit and generate
 * a real UltraHonk proof.
 */
export async function proveBallotCast(
	publicFields: NoirPublicFields,
	randomizerB64: string,
	message: NoirMessageLimbs,
	dbbPubkey: NoirMessageLimbs,
	electionPubkey: NoirMessageLimbs,
	claimerAddress: Hex,
): Promise<NoirClaimData> {
	const [{ Noir }, { Barretenberg, UltraHonkBackend }, circuit] =
		await Promise.all([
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
		message_x: message.x,
		message_y: message.y,
		// A 160-bit Ethereum address fits losslessly in a native `Field`
		// (BN254, ~254 bits) -- passed straight through as a hex string, the
		// same way `sig_scalar` already is; no limb-splitting needed. See
		// `main.nr`'s docs for why this doesn't need to be constrained
		// inside the circuit to still bind the payout to this address.
		claimer_address: claimerAddress,
		dbb_pubkey_x: dbbPubkey.x,
		dbb_pubkey_y: dbbPubkey.y,
		election_pubkey_x: electionPubkey.x,
		election_pubkey_y: electionPubkey.y,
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
		const proofData = await backend.generateProof(witness, {
			verifierTarget: "evm",
		});
		// `main.nr`'s public inputs are ordered by declaration
		// (`message_x[0..3]`, `message_y[0..3]`, `claimer_address`,
		// `dbb_pubkey_x[0..3]`, `dbb_pubkey_y[0..3]`,
		// `election_pubkey_x[0..3]`, `election_pubkey_y[0..3]`), then the
		// return value (the nullifier) appended last -- not index 0. See
		// `BallotPayoutHonk.sol`'s docs.
		const nullifier = proofData.publicInputs[proofData.publicInputs.length - 1];
		return {
			nullifier: nullifier as Hex,
			proof: bytesToHex(proofData.proof),
			publicInputs: proofData.publicInputs as Hex[],
		};
	} finally {
		await api.destroy();
	}
}
