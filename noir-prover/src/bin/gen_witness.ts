// Derives a real demo ballot-cast bundle (real ed25519 signature, real
// Ristretto ElGamal ciphertext) and writes `circuits/ballot_cast/Prover.toml`
// (witness), derived from that bundle.
//
// Formerly `rust/noir-witness-dump`, a native Rust binary that duplicated
// its own copy of the `votesecure`/`vs-cryptography` dependency to do this;
// now this script drives the real library functions directly, exported from
// `rust/votesecure-js`'s `demo_bindings.rs` (the same crate that shapes
// Noir inputs for real cast ballots in the browser). Every actual
// cryptographic/protocol-serialization operation happens in that Rust/WASM
// module -- this script only decides *which* demo values to use and in what
// order to call them, then formats the output file.
//
// The DBB/EAS signing keys and the election's secret scalar are **not**
// picked here: they're read from `rust/services/config/election.json`, the
// same config the live `services` backend loads at startup. `dbb_pubkey`/
// `election_pubkey` are `main.nr` public inputs (not compile-time circuit
// constants -- see `relation.nr`'s docs), so nothing here *needs* to match
// the live deployment for this fixture to prove; it still does, so that this
// generated `Prover.toml` stays representative of a ballot the real running
// app would actually produce, and so `BallotPayoutHonk.t.sol`'s pinned
// values have something real to check against.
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
const CIRCUIT_DIR = `${REPO_ROOT}circuits/ballot_cast`;
const ELECTION_CONFIG_PATH = `${REPO_ROOT}rust/services/config/election.json`;
const WASM_PATH = `${REPO_ROOT}rust/votesecure-js/pkg/votesecure_js_bg.wasm`;

// Fixed demo claimer address for `main.nr`'s `claimer_address` public
// input -- not election-specific, so unlike the DBB/EAS/election keys
// there's nothing to load, just a constant. Must match
// `contracts/test/BallotPayoutHonk.t.sol`'s `address(0xC1A1D)` exactly, so
// the fixture `prove-cli` produces bakes in the same address that Solidity
// test claims the payout against.
const DEMO_CLAIMER_ADDRESS_HEX = "0xc1a1d";

// Fixed demo values with no live-deployment counterpart to match -- unlike
// the DBB/EAS/election keys above, these only need to be internally
// consistent, not equal to anything `rust/services` picked. The pseudonym's
// *length* still matters, though: it's serialized (twice -- once per
// `VoterAuthorization` copy, in both the ballot and the cast intent) into
// `blob`, whose total length and internal ciphertext offset are pinned as
// `main.nr`'s compile-time `BLOB_LEN`/`V_B_OFFSET` globals. `session_<uuid>`
// matches the old `noir-witness-dump` demo's own pseudonym scheme
// (8 + 36 = 44 chars) exactly, so those globals don't need to change.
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

	// ---- Assemble the demo bundle, mirroring rust/services' own election
	// setup for the keys that must match a live deployment exactly. ----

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
