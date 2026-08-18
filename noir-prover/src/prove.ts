// Shared Noir/UltraHonk proving library: loads a compiled circuit, executes
// it against a witness, and produces/verifies a real proof via bb.js. The
// TypeScript-side counterpart to `rust/noir-witness-dump`, which derives the
// witness data (`Prover.toml`) this module consumes -- see that crate for
// where the real ed25519/ristretto values come from.
//
// UltraHonk's "setup" (deriving a verification key from the compiled
// circuit) is transparent -- no toxic waste, no per-circuit trusted
// ceremony -- so there's no persisted-proving-key dance to manage;
// `getVerificationKey` is cheap and deterministic given the compiled
// circuit alone.

import { readFileSync } from "node:fs";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import type { CompiledCircuit, InputMap } from "@noir-lang/noir_js";
import { Noir } from "@noir-lang/noir_js";

// Always proving for on-chain (Solidity/EVM) verification -- see
// `@aztec/bb.js`'s `VerifierTarget` docs: this selects the keccak-based
// transcript the generated Solidity verifier expects, not the
// Poseidon-based one used for e.g. recursive in-Noir verification.
const VERIFIER_TARGET = "evm" as const;

export function loadCircuit(path: string): CompiledCircuit {
	return JSON.parse(readFileSync(path, "utf8"));
}

export type BallotCastProof = {
	/** Raw proof bytes, ready to hex-encode as `HonkVerifier.verify`'s `bytes proof` argument. */
	proof: Uint8Array;
	/**
	 * `0x`-prefixed 32-byte hex strings, ready to pass as `bytes32[] publicInputs`.
	 * Ordered by `main.nr`'s public inputs: `message_x[0..3]`, `message_y[0..3]`,
	 * then the return value (the nullifier) last, at index `length - 1`.
	 */
	publicInputs: string[];
};

/** Executes the circuit against `inputs` to get a witness, then generates a real UltraHonk proof. */
export async function prove(
	circuit: CompiledCircuit,
	inputs: InputMap,
): Promise<BallotCastProof> {
	const noir = new Noir(circuit);
	const { witness } = await noir.execute(inputs);

	const api = await Barretenberg.new();
	try {
		const backend = new UltraHonkBackend(circuit.bytecode, api);
		const proof = await backend.generateProof(witness, {
			verifierTarget: VERIFIER_TARGET,
		});
		return { proof: proof.proof, publicInputs: proof.publicInputs };
	} finally {
		await api.destroy();
	}
}

/** Self-verifies a proof in-process, catching a witness that doesn't satisfy the relation before it ever reaches the chain. */
export async function verify(
	circuit: CompiledCircuit,
	proofData: BallotCastProof,
): Promise<boolean> {
	const api = await Barretenberg.new();
	try {
		const backend = new UltraHonkBackend(circuit.bytecode, api);
		return await backend.verifyProof(
			{ proof: proofData.proof, publicInputs: proofData.publicInputs },
			{ verifierTarget: VERIFIER_TARGET },
		);
	} finally {
		await api.destroy();
	}
}

export async function getVerificationKey(
	circuit: CompiledCircuit,
): Promise<Uint8Array> {
	const api = await Barretenberg.new();
	try {
		const backend = new UltraHonkBackend(circuit.bytecode, api);
		return await backend.getVerificationKey({
			verifierTarget: VERIFIER_TARGET,
		});
	} finally {
		await api.destroy();
	}
}

export async function getSolidityVerifier(
	circuit: CompiledCircuit,
	vk: Uint8Array,
): Promise<string> {
	const api = await Barretenberg.new();
	try {
		const backend = new UltraHonkBackend(circuit.bytecode, api);
		return await backend.getSolidityVerifier(vk, {
			verifierTarget: VERIFIER_TARGET,
		});
	} finally {
		await api.destroy();
	}
}
