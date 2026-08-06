import type { Hex } from "viem";
import { generatePrivateKey } from "viem/accounts";
import ballotPayoutArtifact from "../../contracts/out/BallotPayout.sol/BallotPayout.json";
import groth16VerifierArtifact from "../../contracts/out/Groth16Verifier.sol/Groth16Verifier.json";

// Shared between `routes/deploy-contract` (writes these) and
// `routes/sell-vote` (reads them) -- both pages act on the same burner
// wallet and the same deployed contract, so they have to agree on where
// that state lives.
export const ballotPayoutAbi = ballotPayoutArtifact.abi;
export const ballotPayoutBytecode = ballotPayoutArtifact.bytecode.object as Hex;

// `BallotPayout` now holds a `Groth16Verifier` by composition (see that
// contract's docs) rather than inheriting a halo2-generated verifier, so
// deploying it is a two-step process: deploy this first, then pass its
// address as `BallotPayout`'s first constructor argument.
export const groth16VerifierAbi = groth16VerifierArtifact.abi;
export const groth16VerifierBytecode = groth16VerifierArtifact.bytecode
	.object as Hex;

export const PRIVATE_KEY_STORAGE_KEY = "vote-insecure-demo-key";
export const CONTRACT_ADDRESS_STORAGE_KEY = "ballot-payout-contract-address";
// Also stored so the Sell Vote page knows which candidate the deployed
// contract was set up for without needing an extra round trip on every
// load (still resolved server-side via /candidate-for-message too, this is
// just the value written back by the Deploy Contract page's own /setup call).
export const CANDIDATE_ID_STORAGE_KEY = "ballot-payout-candidate-id";
export const DEFAULT_RPC_URL = "http://127.0.0.1:8545";
// services/src/main.rs -- VoteSecure's own authority/ballotbox/authentication
// server.
export const SERVICES_URL = "http://localhost:3001";
// sell-vote/src/bin/prover_server.rs -- a standalone server, separate from
// `services`, since proving is unrelated CPU-bound circuit work.
export const PROVER_URL = "http://localhost:3002";

export function loadOrCreatePrivateKey(): Hex {
	const stored = localStorage.getItem(PRIVATE_KEY_STORAGE_KEY);
	if (stored && /^0x[0-9a-fA-F]{64}$/.test(stored)) {
		return stored as Hex;
	}
	const key = generatePrivateKey();
	localStorage.setItem(PRIVATE_KEY_STORAGE_KEY, key);
	return key;
}

export function loadContractAddress(): Hex | null {
	const stored = localStorage.getItem(CONTRACT_ADDRESS_STORAGE_KEY);
	return stored && /^0x[0-9a-fA-F]{40}$/.test(stored) ? (stored as Hex) : null;
}

export function saveContractAddress(address: Hex) {
	localStorage.setItem(CONTRACT_ADDRESS_STORAGE_KEY, address);
}

export function loadCandidateId(): string | null {
	return localStorage.getItem(CANDIDATE_ID_STORAGE_KEY);
}

export function saveCandidateId(candidateId: string) {
	localStorage.setItem(CANDIDATE_ID_STORAGE_KEY, candidateId);
}

// Matches `common::election::{Election, Candidate}`'s JSON shape, as
// returned by `services`' `GET /authority/election`.
export type Candidate = {
	id: string;
	name: string;
	description: string;
};

export type ElectionSpec = {
	id: string;
	title: string;
	description: string;
	candidates: Candidate[];
};

// Matches `prover_server`'s `POST /setup` JSON response
// (`sell_vote::bin::prover_server::SetupResponse`) -- `vk`'s fields are
// `0x`-prefixed hex strings on the wire (uint256s printed as hex), named to
// match `Groth16Verifier.VerifyingKey`'s Solidity struct fields exactly.
// `hexVkToArgs` below converts them to the `bigint`s viem's contract calls
// need.
export type SetupResponse = {
	candidate_id: string;
	candidate_name: string;
	message_hex: Hex;
	dbb_verifying_key_hex: Hex;
	election_hash_hex: Hex;
	vk: Record<
		| "alphaX"
		| "alphaY"
		| "betaX1"
		| "betaX0"
		| "betaY1"
		| "betaY0"
		| "gammaX1"
		| "gammaX0"
		| "gammaY1"
		| "gammaY0"
		| "deltaX1"
		| "deltaX0"
		| "deltaY1"
		| "deltaY0"
		| "ic0X"
		| "ic0Y"
		| "ic1X"
		| "ic1Y",
		Hex
	>;
};

/// Converts `SetupResponse.vk`'s hex-string fields into the `bigint`s
/// `Groth16Verifier`'s constructor (a `VerifyingKey` tuple arg) expects.
export function hexVkToArgs(vk: SetupResponse["vk"]) {
	return Object.fromEntries(
		Object.entries(vk).map(([k, v]) => [k, BigInt(v)]),
	) as Record<keyof SetupResponse["vk"], bigint>;
}

// viem's `BaseError` decodes reverted custom errors (`AlreadyClaimed`,
// `InvalidProof`, `InsufficientBalance`, `PayoutFailed`) into a readable
// `shortMessage` automatically, given the ABI -- surfacing that beats a
// generic "execution reverted".
export function describeError(e: unknown): string {
	if (e && typeof e === "object" && "shortMessage" in e) {
		return String((e as { shortMessage: unknown }).shortMessage);
	}
	return String(e);
}

export const codeBlockClass =
	"p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs break-all";
