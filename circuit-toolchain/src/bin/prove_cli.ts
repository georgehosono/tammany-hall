// Proves the circuit against the checked-in `Prover.toml` and writes the JSON
// proof fixture the Forge tests load.
//
// Run with: pnpm prove-cli [outputPath]

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { InputMap } from "@noir-lang/noir_js";
import { parse as parseToml } from "smol-toml";
import { loadCircuit, prove, verify } from "../prove.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const REPO_ROOT = `${HERE}../../../`;
const CIRCUIT_DIR = `${REPO_ROOT}ballot-circuit`;

function toInputMap(toml: Record<string, unknown>): InputMap {
	// noirc_abi wants byte-array fields as decimal strings, everything else
	// (hex-string limbs, hex-string Fields) passes through unchanged.
	const blob = toml.blob as number[];
	return { ...toml, blob: blob.map((n) => String(n)) } as InputMap;
}

async function main() {
	const circuit = loadCircuit(`${CIRCUIT_DIR}/target/ballot_cast.json`);
	const toml = parseToml(readFileSync(`${CIRCUIT_DIR}/Prover.toml`, "utf8"));
	const inputs = toInputMap(toml);

	console.log("Executing circuit and generating a real UltraHonk proof...");
	const t0 = Date.now();
	const proofData = await prove(circuit, inputs);
	console.log(`Proved in ${((Date.now() - t0) / 1000).toFixed(1)}s`);

	console.log("Self-verifying...");
	const valid = await verify(circuit, proofData);
	if (!valid) {
		throw new Error(
			"freshly generated proof failed self-verification -- broken circuit or witness",
		);
	}

	const output = {
		// The nullifier is the circuit's return value -- last, not index 0.
		nullifier: proofData.publicInputs[proofData.publicInputs.length - 1],
		proof: `0x${Buffer.from(proofData.proof).toString("hex")}`,
		publicInputs: proofData.publicInputs,
	};

	const outputPath =
		process.argv[2] ??
		`${REPO_ROOT}payout-contracts/test/fixtures/noir_calldata.json`;
	writeFileSync(outputPath, JSON.stringify(output, null, 2));
	console.log(`Wrote ${outputPath}`);
}

main().catch((e) => {
	console.error(e);
	process.exit(1);
});
