import type { Address, Hex, PublicClient } from "viem";
import { generatePrivateKey } from "viem/accounts";
import ballotPayoutArtifact from "../../payout-contracts/out/BallotPayout.sol/BallotPayout.json";
import type { NoirMessageLimbs } from "./noir-prove";

// The payout contract's ABI. Deployment lives in `circuit-toolchain`'s
// `pnpm deploy-contract`; the app only reads state and claims.
export const ballotPayoutAbi = ballotPayoutArtifact.abi;

/** A contract `uint256` getter -> the `0x`-hex limb form `votesecure-js` uses. */
function uint256ToLimb(v: bigint): string {
	return `0x${v.toString(16)}`;
}

export type BallotPayoutView = {
	payoutAmount: bigint;
	dbbPubkey: NoirMessageLimbs;
	electionPubkey: NoirMessageLimbs;
	message: NoirMessageLimbs;
	electionHash: Hex;
};

/** Reads a deployed `BallotPayout`'s state for proving/claiming. Named getters,
 * not a positional array -- a drift between the two orderings would silently
 * assign the wrong limb to the wrong coordinate. */
export async function readBallotPayoutView(
	publicClient: PublicClient,
	address: Address,
): Promise<BallotPayoutView> {
	const read = <T>(functionName: string) =>
		publicClient.readContract({
			address,
			abi: ballotPayoutAbi,
			functionName,
		}) as Promise<T>;

	const [
		payoutAmount,
		electionHash,
		dbbX0,
		dbbX1,
		dbbX2,
		dbbY0,
		dbbY1,
		dbbY2,
		electionX0,
		electionX1,
		electionX2,
		electionY0,
		electionY1,
		electionY2,
		messageX0,
		messageX1,
		messageX2,
		messageY0,
		messageY1,
		messageY2,
	] = await Promise.all([
		read<bigint>("payoutAmount"),
		read<Hex>("electionHash"),
		read<bigint>("dbbPubkeyX0"),
		read<bigint>("dbbPubkeyX1"),
		read<bigint>("dbbPubkeyX2"),
		read<bigint>("dbbPubkeyY0"),
		read<bigint>("dbbPubkeyY1"),
		read<bigint>("dbbPubkeyY2"),
		read<bigint>("electionPubkeyX0"),
		read<bigint>("electionPubkeyX1"),
		read<bigint>("electionPubkeyX2"),
		read<bigint>("electionPubkeyY0"),
		read<bigint>("electionPubkeyY1"),
		read<bigint>("electionPubkeyY2"),
		read<bigint>("messageX0"),
		read<bigint>("messageX1"),
		read<bigint>("messageX2"),
		read<bigint>("messageY0"),
		read<bigint>("messageY1"),
		read<bigint>("messageY2"),
	]);

	return {
		payoutAmount,
		electionHash,
		dbbPubkey: {
			x: [uint256ToLimb(dbbX0), uint256ToLimb(dbbX1), uint256ToLimb(dbbX2)],
			y: [uint256ToLimb(dbbY0), uint256ToLimb(dbbY1), uint256ToLimb(dbbY2)],
		},
		electionPubkey: {
			x: [
				uint256ToLimb(electionX0),
				uint256ToLimb(electionX1),
				uint256ToLimb(electionX2),
			],
			y: [
				uint256ToLimb(electionY0),
				uint256ToLimb(electionY1),
				uint256ToLimb(electionY2),
			],
		},
		message: {
			x: [
				uint256ToLimb(messageX0),
				uint256ToLimb(messageX1),
				uint256ToLimb(messageX2),
			],
			y: [
				uint256ToLimb(messageY0),
				uint256ToLimb(messageY1),
				uint256ToLimb(messageY2),
			],
		},
	};
}

export const DEFAULT_RPC_URL = "http://127.0.0.1:8545";
// The `services` backend (authority / ballotbox / authentication).
export const SERVICES_URL = "http://localhost:3001";

/** Loads or creates a burner key under `storageKey`. */
export function loadOrCreatePrivateKey(storageKey: string): Hex {
	const stored = localStorage.getItem(storageKey);
	if (stored && /^0x[0-9a-fA-F]{64}$/.test(stored)) {
		return stored as Hex;
	}
	const key = generatePrivateKey();
	localStorage.setItem(storageKey, key);
	return key;
}

/** Loads a previously-saved address under `storageKey`, if any. */
export function loadAddress(storageKey: string): Hex | null {
	const stored = localStorage.getItem(storageKey);
	return stored && /^0x[0-9a-fA-F]{40}$/.test(stored) ? (stored as Hex) : null;
}

export function saveAddress(storageKey: string, address: Hex) {
	localStorage.setItem(storageKey, address);
}

// viem decodes reverted custom errors into a readable `shortMessage` given
// the ABI; surface that instead of a generic "execution reverted".
export function describeError(e: unknown): string {
	if (e && typeof e === "object" && "shortMessage" in e) {
		return String((e as { shortMessage: unknown }).shortMessage);
	}
	return String(e);
}

/** Token-driven block for a verbatim value (address, hash, ciphertext). */
export const codeBlockClass =
	"rounded-md bg-muted p-3 font-mono text-xs break-all text-foreground";
