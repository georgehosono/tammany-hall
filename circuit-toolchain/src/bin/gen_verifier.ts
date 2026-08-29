// Regenerates `payout-contracts/src/HonkVerifier.sol` from the circuit's VK
// (deterministic, transparent setup -- no trusted ceremony).
//
// Run with: pnpm gen-verifier

import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
	getSolidityVerifier,
	getVerificationKey,
	loadCircuit,
} from "../prove.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const REPO_ROOT = `${HERE}../../../`;
const CIRCUIT_PATH = `${REPO_ROOT}ballot-circuit/target/ballot_cast.json`;
const SOL_PATH = `${REPO_ROOT}payout-contracts/src/HonkVerifier.sol`;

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
