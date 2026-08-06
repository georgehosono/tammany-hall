// Generates `contracts/src/HonkVerifier.sol` from the ballot_cast circuit's
// real verification key -- the Noir counterpart of `sell-vote`'s
// `bin/gen_groth16_verifier`. Unlike that binary, there's no expensive
// per-circuit trusted setup to run first: UltraHonk's verification key is
// deterministic given the compiled circuit alone (transparent setup), so
// this just loads the circuit and asks bb.js for its VK and matching
// Solidity source.
//
// Run with: pnpm gen-verifier

import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { getSolidityVerifier, getVerificationKey, loadCircuit } from "../prove.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const CIRCUIT_PATH = `${HERE}../../../circuits/ballot_cast/target/ballot_cast.json`;
const SOL_PATH = `${HERE}../../../contracts/src/HonkVerifier.sol`;

async function main() {
	const circuit = loadCircuit(CIRCUIT_PATH);

	console.log("Deriving verification key (transparent -- no trusted setup)...");
	const vk = await getVerificationKey(circuit);

	console.log("Generating verifier Solidity source...");
	const sol = await getSolidityVerifier(circuit, vk);
	writeFileSync(SOL_PATH, sol);
	console.log(`Wrote ${SOL_PATH} (${sol.length} chars)`);
}

main().catch((e) => {
	console.error(e);
	process.exit(1);
});
