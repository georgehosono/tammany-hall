// Builds a real demo ballot-cast bundle (real ed25519 signature, real
// Ristretto ElGamal ciphertext) and writes `ballot-circuit/Prover.toml`.
//
// All crypto/serialization happens in `rust/votesecure-js`'s `demo_bindings.rs`
// (the same crate the browser uses); this script just picks which demo values
// to use and in what order to call it. Keys and the election secret scalar are
// read from `rust/services/config/election.json` so the fixture matches the
// live backend, though the circuit takes them as public inputs so it needn't.
//
// Run with: pnpm gen-witness

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type {
	BallotHandle,
	CastReqHandle,
	ElectionHashHandle,
	ElectionPublicKeyHandle,
	EncryptedBallotHandle,
	SignedBallotHandle,
	SigningKeypairHandle,
	VoterAuthorizationHandle,
} from "../../../rust/votesecure-js/pkg/votesecure_js.js";
import * as vs from "../../../rust/votesecure-js/pkg/votesecure_js.js";
import { initSync } from "../../../rust/votesecure-js/pkg/votesecure_js.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const REPO_ROOT = `${HERE}../../../`;
const CIRCUIT_DIR = `${REPO_ROOT}ballot-circuit`;
const ELECTION_CONFIG_PATH = `${REPO_ROOT}rust/services/config/election.json`;
const WASM_PATH = `${REPO_ROOT}rust/votesecure-js/pkg/votesecure_js_bg.wasm`;

// `main.nr`'s `claimer_address`. Must equal `BallotPayout.t.sol`'s
// `address(0xC1A1D)` so the fixture and the Solidity test agree.
const DEMO_CLAIMER_ADDRESS_HEX = "0xc1a1d";

// Demo values with no live counterpart -- only need to be self-consistent.
// The pseudonym's *length* matters: it goes into `blob`, whose size and
// ciphertext offset are `main.nr`'s `BLOB_LEN`/`V_B_OFFSET`. `session_<uuid>`
// is 44 chars; change that and those globals must change.
const DEMO_VOTER_PSEUDONYM = `session_${crypto.randomUUID()}`;
const DEMO_BALLOT_STYLE = 1;
const DEMO_BALLOT_SEED = 1n;
const DEMO_TIMESTAMP = 1_700_000_000n;
const DEMO_BALLOT_TRACKER = "11".repeat(32);
const DEMO_PREVIOUS_BB_MSG_HASH = "22".repeat(32);

interface ElectionConfig {
	election_id: string;
	dbb_signing_key_hex: string;
	eas_signing_key_hex: string;
	election_secret_scalar_hex: string;
}

function hexToBytes(hex: string): Uint8Array {
	return new Uint8Array(Buffer.from(hex, "hex"));
}

function limbArray(limbs: string[]): string {
	return `["${limbs[0]}", "${limbs[1]}", "${limbs[2]}"]`;
}

function main() {
	initSync({ module: readFileSync(WASM_PATH) });

	const electionConfig: ElectionConfig = JSON.parse(
		readFileSync(ELECTION_CONFIG_PATH, "utf8"),
	);

	// ---- Assemble the demo bundle (mirrors rust/services' election setup). ----

	const electionHash: ElectionHashHandle = vs.election_hash_from_string(
		electionConfig.election_id,
	);
	const dbbKey: SigningKeypairHandle = vs.signing_keypair_from_seed(
		hexToBytes(electionConfig.dbb_signing_key_hex),
	);
	const easKey: SigningKeypairHandle = vs.signing_keypair_from_seed(
		hexToBytes(electionConfig.eas_signing_key_hex),
	);
	const electionPublicKey: ElectionPublicKeyHandle =
		vs.derive_election_public_key(
			hexToBytes(electionConfig.election_secret_scalar_hex),
			electionHash,
		);

	const voterKey: SigningKeypairHandle = vs.generate_signing_keypair();
	const ballot: BallotHandle = vs.test_ballot(DEMO_BALLOT_SEED);
	const messageBytes = vs.encode_ballot_message(ballot);
	const encrypted: EncryptedBallotHandle = vs.encrypt_ballot_js(
		ballot,
		electionPublicKey,
		electionHash,
		DEMO_VOTER_PSEUDONYM,
	);

	const voterAuthorization: VoterAuthorizationHandle =
		vs.build_voter_authorization(
			electionHash,
			DEMO_VOTER_PSEUDONYM,
			DEMO_BALLOT_STYLE,
			voterKey.verifying_key_bytes,
			easKey,
			DEMO_TIMESTAMP,
		);
	const signedBallot: SignedBallotHandle = vs.sign_signed_ballot(
		voterAuthorization,
		encrypted,
		voterKey,
	);
	const castIntent: CastReqHandle = vs.sign_cast_req(
		electionHash,
		voterAuthorization,
		DEMO_BALLOT_TRACKER,
		voterKey,
	);

	const blob = vs.build_ballot_cast_blob(
		electionHash,
		signedBallot,
		castIntent,
		DEMO_TIMESTAMP,
		DEMO_PREVIOUS_BB_MSG_HASH,
	);
	const dbbSignature = vs.sign(blob, dbbKey);
	const rBytes = dbbSignature.slice(0, 32);
	const sBytes = dbbSignature.slice(32, 64);

	// ---- Shape everything into the circuit's exact input formats. ----

	const dbbPubkey = vs.edwards_point_limbs(dbbKey.verifying_key_bytes);
	const electionPubkey = vs.ristretto_point_limbs(electionPublicKey.pk_b_bytes);
	const sigPoint = vs.edwards_point_limbs(rBytes);
	const sigScalarHex = vs.scalar_field_hex(sBytes);
	const message = vs.ristretto_point_limbs(messageBytes);
	const wLimbs = vs.scalar_limbs_120(encrypted.randomizer_bytes);

	const proverToml =
		`sig_point_x = ${limbArray(sigPoint.x)}\n` +
		`sig_point_y = ${limbArray(sigPoint.y)}\n` +
		`sig_scalar = "${sigScalarHex}"\n` +
		`w = ${limbArray(wLimbs)}\n` +
		`message_x = ${limbArray(message.x)}\n` +
		`message_y = ${limbArray(message.y)}\n` +
		`claimer_address = "${DEMO_CLAIMER_ADDRESS_HEX}"\n` +
		`dbb_pubkey_x = ${limbArray(dbbPubkey.x)}\n` +
		`dbb_pubkey_y = ${limbArray(dbbPubkey.y)}\n` +
		`election_pubkey_x = ${limbArray(electionPubkey.x)}\n` +
		`election_pubkey_y = ${limbArray(electionPubkey.y)}\n` +
		`blob = [${Array.from(blob).join(", ")}]\n`;
	const proverPath = `${CIRCUIT_DIR}/Prover.toml`;
	writeFileSync(proverPath, proverToml);
	console.log(`Wrote ${proverPath}`);
}

main();
