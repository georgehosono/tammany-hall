import type { Address, Hex, PublicClient } from "viem";
import { generatePrivateKey } from "viem/accounts";
import ballotPayoutHonkArtifact from "../../contracts/out/BallotPayoutHonk.sol/BallotPayoutHonk.json";
import honkVerifierArtifact from "../../contracts/out/HonkVerifier.sol/HonkVerifier.json";
import relationsLibArtifact from "../../contracts/out/HonkVerifier.sol/RelationsLib.json";
import zkTranscriptLibArtifact from "../../contracts/out/HonkVerifier.sol/ZKTranscriptLib.json";
import type { NoirMessageLimbs } from "./noir-prove";

// Noir/UltraHonk path (circuits/ballot_cast) -- the sole proving system in
// this repo (an earlier halo2-based path and an arkworks/Groth16 path both
// proved the same relation and were removed once this one covered the
// same ground, see `git log`). Exported as plain ABI/bytecode constants,
// not bundled with any shared "where does the deployed address live"
// state -- each page that deploys or claims against a contract owns that
// decision itself (see `loadOrCreatePrivateKey`/`loadAddress`'s docs).
//
// `HonkVerifier` calls into two external libraries (`RelationsLib`,
// `ZKTranscriptLib`, deployed separately per `forge build --sizes` -- this
// is what keeps `HonkVerifier` itself under the EIP-170 size limit), so
// its bytecode ships with unlinked placeholder addresses that
// `linkHonkVerifierBytecode` fills in after those two libraries are
// deployed.
export const ballotPayoutHonkAbi = ballotPayoutHonkArtifact.abi;
export const ballotPayoutHonkBytecode = ballotPayoutHonkArtifact.bytecode
	.object as Hex;
export const honkVerifierAbi = honkVerifierArtifact.abi;
export const relationsLibAbi = relationsLibArtifact.abi;
export const relationsLibBytecode = relationsLibArtifact.bytecode.object as Hex;
export const zkTranscriptLibAbi = zkTranscriptLibArtifact.abi;
export const zkTranscriptLibBytecode = zkTranscriptLibArtifact.bytecode
	.object as Hex;

/** Patches `RelationsLib`/`ZKTranscriptLib`'s deployed addresses into
 * `HonkVerifier`'s unlinked creation bytecode, standard Solidity external
 * library linking -- `forge`/`hardhat` do this automatically, but deploying
 * raw bytecode from the browser means doing it by hand using the exact
 * byte offsets solc recorded in `bytecode.linkReferences`. */
export function linkHonkVerifierBytecode(
	relationsLibAddress: Address,
	zkTranscriptLibAddress: Address,
): Hex {
	const linkReferences = (
		honkVerifierArtifact.bytecode as {
			linkReferences: Record<
				string,
				Record<string, { start: number; length: number }[]>
			>;
		}
	).linkReferences;
	const refs = linkReferences["src/HonkVerifier.sol"];

	let code = (honkVerifierArtifact.bytecode.object as Hex).slice(2);
	const patch = (
		positions: { start: number; length: number }[],
		address: Address,
	) => {
		const addressHex = address.slice(2).toLowerCase();
		for (const { start, length } of positions) {
			const from = start * 2;
			const to = from + length * 2;
			code = code.slice(0, from) + addressHex + code.slice(to);
		}
	};
	patch(refs.RelationsLib, relationsLibAddress);
	patch(refs.ZKTranscriptLib, zkTranscriptLibAddress);

	return `0x${code}` as Hex;
}

/** `noir-bignum`'s 3x120-bit limb layout, formatted the same
 * `0x`-hex-per-limb way `votesecure-js` produces, from a contract's plain
 * `uint256` view-getter return value. */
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

/** Reads a deployed `BallotPayoutHonk`'s state needed to prove/claim
 * against it. Named `readContract` calls rather than one array of field
 * names destructured positionally: the two orderings drifting independently
 * (e.g. adding a field to one but not the other) used to be a silent
 * wrong-limb-assigned-to-wrong-coordinate bug rather than a type error. */
export async function readBallotPayoutView(
	publicClient: PublicClient,
	address: Address,
): Promise<BallotPayoutView> {
	const read = <T>(functionName: string) =>
		publicClient.readContract({
			address,
			abi: ballotPayoutHonkAbi,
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

// `services`' real `election_hash` (`string_to_election_hash("general-2026")`)
// is 64 bytes (SHA3-512), which doesn't fit a `bytes32` constructor arg --
// these are its two 32-byte halves. `NOIR_ELECTION_HASH` is `keccak256` of
// their concatenation: a deterministic fingerprint of the real value, not
// the value itself -- informational only either way, see
// `BallotPayoutHonk.sol`'s docs on `electionHash`.
export const NOIR_ELECTION_HASH_HI: Hex =
	"0x100d5a1546a59366b480fbe8a5afb977f53398992cf3f385dda7c50dacfbf48e";
export const NOIR_ELECTION_HASH_LO: Hex =
	"0xa15e0e7fe78c41b2a83d0017198f9cca4c807c21c02ece30ec3eceafbfe2457e";

export const DEFAULT_RPC_URL = "http://127.0.0.1:8545";
// services/src/main.rs -- VoteSecure's own authority/ballotbox/authentication
// server.
export const SERVICES_URL = "http://localhost:3001";

/** Loads (or creates and persists) a burner private key under `storageKey`.
 * Deliberately takes the key as a parameter rather than using one fixed
 * constant: each page that needs a signer owns its own storage key, so
 * e.g. Deploy Contract and Sell Vote never share a wallet -- there's no
 * reason a vote-seller should be the same identity as whoever deployed the
 * contract they're claiming from. */
export function loadOrCreatePrivateKey(storageKey: string): Hex {
	const stored = localStorage.getItem(storageKey);
	if (stored && /^0x[0-9a-fA-F]{64}$/.test(stored)) {
		return stored as Hex;
	}
	const key = generatePrivateKey();
	localStorage.setItem(storageKey, key);
	return key;
}

/** Loads a previously-saved address under `storageKey`, if any. Like
 * `loadOrCreatePrivateKey`, deliberately generic rather than one shared
 * constant -- a page may remember its own last-used address for
 * convenience, but must never read another page's. */
export function loadAddress(storageKey: string): Hex | null {
	const stored = localStorage.getItem(storageKey);
	return stored && /^0x[0-9a-fA-F]{40}$/.test(stored) ? (stored as Hex) : null;
}

export function saveAddress(storageKey: string, address: Hex) {
	localStorage.setItem(storageKey, address);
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

/** Inline style for the occasional block that wants a monospace-serif feel
 * (tracker/key displays) rather than `codeBlockClass`'s sans-serif mono. */
export const monoSerif: React.CSSProperties = {
	fontFamily: '"Courier New", Courier, monospace',
};
