import type { Address, Hex } from "viem";
import { generatePrivateKey } from "viem/accounts";
import ballotPayoutArtifact from "../../contracts/out/BallotPayout.sol/BallotPayout.json";
import ballotPayoutHonkArtifact from "../../contracts/out/BallotPayoutHonk.sol/BallotPayoutHonk.json";
import groth16VerifierArtifact from "../../contracts/out/Groth16Verifier.sol/Groth16Verifier.json";
import honkVerifierArtifact from "../../contracts/out/HonkVerifier.sol/HonkVerifier.json";
import relationsLibArtifact from "../../contracts/out/HonkVerifier.sol/RelationsLib.json";
import zkTranscriptLibArtifact from "../../contracts/out/HonkVerifier.sol/ZKTranscriptLib.json";

// arkworks/Groth16 path -- currently unused by any route (both
// deploy-contract and sell-vote use the Noir/Honk path below instead), kept
// for reference/future use. Exported as plain ABI/bytecode constants, not
// bundled with any shared "where does the deployed address live" state --
// each page that deploys or claims against a contract owns that decision
// itself (see `loadOrCreatePrivateKey`/`loadAddress`'s docs).
export const ballotPayoutAbi = ballotPayoutArtifact.abi;
export const ballotPayoutBytecode = ballotPayoutArtifact.bytecode.object as Hex;

// `BallotPayout` now holds a `Groth16Verifier` by composition (see that
// contract's docs) rather than inheriting a halo2-generated verifier, so
// deploying it is a two-step process: deploy this first, then pass its
// address as `BallotPayout`'s first constructor argument.
export const groth16VerifierAbi = groth16VerifierArtifact.abi;
export const groth16VerifierBytecode = groth16VerifierArtifact.bytecode
	.object as Hex;

// Noir/UltraHonk path (circuits/ballot_cast) -- an additional proving
// system alongside the arkworks/Groth16 one above, not a replacement (see
// that circuit's design notes). `HonkVerifier` calls into two external
// libraries (`RelationsLib`, `ZKTranscriptLib`, deployed separately per
// `forge build --sizes` -- this is what keeps `HonkVerifier` itself under
// the EIP-170 size limit), so its bytecode ships with unlinked placeholder
// addresses that `linkHonkVerifierBytecode` fills in after those two
// libraries are deployed.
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

// `election_pubkey`/`dbb_pubkey` are circuit *constants* (one compiled
// circuit per election, not per candidate -- see
// `circuits/ballot_cast/src/constants.nr`'s docs), still pinned to this
// demo election's fixed values (matching `demo_witness::demo_election_params()`,
// printed by `rust/noir-witness-dump`, already validated in
// `contracts/test/BallotPayoutHonk.t.sol`). `message` is *not* a constant
// (see that same file) -- it's real, per-candidate, and computed on demand
// by `votesecure-js`'s `candidate_message_point`, not exported here.
export const NOIR_DBB_VERIFYING_KEY: Hex =
	"0x2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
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
