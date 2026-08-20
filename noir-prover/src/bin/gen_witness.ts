// Derives a real demo ballot-cast bundle (real ed25519 signature, real
// Ristretto ElGamal ciphertext) and writes `circuits/ballot_cast/src/
// constants.nr` (compile-time circuit constants) and
// `circuits/ballot_cast/Prover.toml` (witness) -- both derived from that
// same bundle.
//
// Formerly `rust/noir-witness-dump`, a native Rust binary that duplicated
// its own copy of the `votesecure`/`vs-cryptography` dependency to do this;
// now this script drives the real library functions directly, exported from
// `rust/votesecure-js`'s `demo_bindings.rs` (the same crate that shapes
// Noir inputs for real cast ballots in the browser). Every actual
// cryptographic/protocol-serialization operation happens in that Rust/WASM
// module -- this script only decides *which* demo values to use and in what
// order to call them, then formats the two output files.
//
// The DBB/EAS signing keys and the election's secret scalar are **not**
// picked here: they're read from `rust/services/config/election.json`, the
// same config the live `services` backend loads at startup. They must match
// exactly -- `constants.nr`'s `hardcoded_dbb_pubkey`/`hardcoded_q` are
// compile-time circuit constants, so a ballot signed/encrypted under any
// other keys would silently fail to prove for the *real* app too, not just
// this fixture.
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
	PointLimbs,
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

function pointToNr(name: string, point: PointLimbs): string {
	const [x0, x1, x2] = point.x;
	const [y0, y1, y2] = point.y;
	return (
		`pub fn ${name}() -> Ed25519 {\n` +
		`    Ed25519::from((\n` +
		`        Fq::from_limbs([${x0}, ${x1}, ${x2}]),\n` +
		`        Fq::from_limbs([${y0}, ${y1}, ${y2}]),\n` +
		`    ))\n` +
		`}\n`
	);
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

	const constantsNr =
		"//! Per-election circuit constants: the DBB (election authority) ed25519\n" +
		"//! verifying key, and the Ristretto `election_pubkey` point the ElGamal\n" +
		"//! relation's scalar multiplication uses. Both are baked in at compile\n" +
		"//! time, never prover-supplied witnesses -- see the module-level docs this\n" +
		"//! file previously carried (`git log` this file) for why.\n" +
		"//!\n" +
		"//! `message` (the per-candidate ElGamal plaintext) deliberately does *not*\n" +
		"//! live here -- see `main.nr`'s `message_x`/`message_y` public inputs and\n" +
		"//! this file's own docs for why.\n" +
		"//!\n" +
		"//! Generated by `noir-prover/src/bin/gen_witness.ts` from\n" +
		"//! `rust/services/config/election.json` via `rust/votesecure-js`'s real\n" +
		"//! `demo_bindings.rs`. Re-run (`pnpm gen-witness`) after changing that\n" +
		"//! config.\n\n" +
		"use bignum::ED25519_Fq as Fq;\n" +
		"use bignum::bignum::BigNum;\n" +
		"use edwards_bignum::ed25519::Ed25519;\n\n" +
		`${pointToNr("hardcoded_dbb_pubkey", dbbPubkey)}\n${pointToNr("hardcoded_q", electionPubkey)}`;
	const constantsPath = `${CIRCUIT_DIR}/src/constants.nr`;
	writeFileSync(constantsPath, constantsNr);
	console.log(`Wrote ${constantsPath}`);

	const proverToml =
		`sig_point_x = ${limbArray(sigPoint.x)}\n` +
		`sig_point_y = ${limbArray(sigPoint.y)}\n` +
		`sig_scalar = "${sigScalarHex}"\n` +
		`w = ${limbArray(wLimbs)}\n` +
		`message_x = ${limbArray(message.x)}\n` +
		`message_y = ${limbArray(message.y)}\n` +
		`claimer_address = "${DEMO_CLAIMER_ADDRESS_HEX}"\n` +
		`blob = [${Array.from(blob).join(", ")}]\n`;
	const proverPath = `${CIRCUIT_DIR}/Prover.toml`;
	writeFileSync(proverPath, proverToml);
	console.log(`Wrote ${proverPath}`);
}

main();
