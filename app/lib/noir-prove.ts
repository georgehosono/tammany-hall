// Client-side Noir/UltraHonk proving: the browser generates the proof, so the
// ballot randomizer `w` never leaves the page. bb.js's browser build inlines
// its WASM and runs multi-threaded with cross-origin isolation. Everything
// here is dynamically imported so it never loads during SSR.

import type { Hex } from "viem";

// Everything `Noir.execute` needs except `w`. From `fetchAndDecodePublicFields`.
export type NoirPublicFields = {
	sig_point_x: [string, string, string];
	sig_point_y: [string, string, string];
	sig_scalar: string;
	blob: number[];
};

/** A curve point as the circuit's `x`/`y` public inputs: noir-bignum 3x120-bit
 * limbs, `0x`-hex. */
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

/** Fetches a cast ballot's public fields (blob, DBB signature) from the
 * generic bulletin read `GET /ballotbox/bulletin/{tracker}` and decodes them
 * into the circuit's input shape client-side via `votesecure-js`. */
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
	// `BulletinResponse` is a serde newtype, so it's a plain JSON string.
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

// noir-bignum 3x120-bit LE limbs via plain BigInt (no cryptography).
function limbs120(bytesLe: Uint8Array): [string, string, string] {
	let n = 0n;
	for (let i = bytesLe.length - 1; i >= 0; i--) {
		n = (n << 8n) | BigInt(bytesLe[i]);
	}
	const mask = (1n << 120n) - 1n;
	const limb = (shift: bigint) => `0x${((n >> shift) & mask).toString(16)}`;
	return [limb(0n), limb(120n), limb(240n)];
}

/** Gitignored build artifact -- run `nargo compile` in `ballot-circuit/` first
 * (see the README). */
async function loadCircuit() {
	const mod = await import("../../ballot-circuit/target/ballot_cast.json");
	return mod.default as { bytecode: string; abi: unknown };
}

export interface ProveCastData {
	publicFields: NoirPublicFields;
	randomizerB64: string;
	message: NoirMessageLimbs;
	dbbPubkey: NoirMessageLimbs;
	electionPubkey: NoirMessageLimbs;
	claimerAddress: Hex;
}

/** Proves the ballot-cast relation in the browser: the ballot's public fields
 * + the caller's randomizer + `message` (candidate) + `dbbPubkey`/`electionPubkey`
 * + `claimerAddress` -> a real UltraHonk proof. */
export async function proveBallotCast({
	publicFields,
	randomizerB64,
	message,
	dbbPubkey,
	electionPubkey,
	claimerAddress,
}: ProveCastData): Promise<NoirClaimData> {
	console.time("the whole function");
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
		// A 160-bit address fits in a Field; passed straight through like
		// `sig_scalar`, no limb-splitting.
		claimer_address: claimerAddress,
		dbb_pubkey_x: dbbPubkey.x,
		dbb_pubkey_y: dbbPubkey.y,
		election_pubkey_x: electionPubkey.x,
		election_pubkey_y: electionPubkey.y,
	};

	// biome-ignore lint/suspicious/noExplicitAny: trusted JSON asset, opaque abi type.
	const noir = new Noir(circuit as any);
	console.time("witnessing");
	const { witness } = await noir.execute(inputs);
	console.timeEnd("witnessing");

	// The browser backend needs an explicit srsSize (Node auto-negotiates).
	// 2^20 matches this circuit's size (`HonkVerifier.sol`'s `N`).
	const api = await Barretenberg.new({ srsSize: 1 << 20 });
	try {
		const backend = new UltraHonkBackend(circuit.bytecode, api);
		console.time("proving");
		const proofData = await backend.generateProof(witness, {
			verifierTarget: "evm",
		});
		console.timeEnd("proving");
		// The nullifier is the circuit's return value -- last, not index 0.
		const nullifier = proofData.publicInputs[proofData.publicInputs.length - 1];
		return {
			nullifier: nullifier as Hex,
			proof: bytesToHex(proofData.proof),
			publicInputs: proofData.publicInputs as Hex[],
		};
	} finally {
		console.timeEnd("the whole function");
		await api.destroy();
	}
}
