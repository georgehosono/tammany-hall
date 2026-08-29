// Deploys a per-candidate `BallotPayout` (plus its `HonkVerifier` and the two
// verifier libraries) to a local anvil node -- the vote buyer's side of the
// attack, with no web UI.
//
//   pnpm deploy-contract --candidate <id> [options]
//   pnpm deploy-contract --list
//
// Options:
//   --candidate <id>     candidate this contract pays out for (see --list)
//   --list               print the election's candidates and exit
//   --rpc <url>          anvil RPC        (default http://127.0.0.1:8545)
//   --services <url>     services backend (default http://localhost:3001)
//   --private-key <hex>  deployer key     (default anvil account #0)
//   --payout <eth>       payout amount    (default 1)
//   --fund <eth>         also send this much to the contract after deploy
//   --wait               poll until anvil + services are up before deploying
//                        (used by `pnpm dev`)
//
// `services` must be running (`pnpm dev`) so the election's real keys and
// candidates can be fetched from `GET /authority/election`.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
	type Address,
	createPublicClient,
	createWalletClient,
	encodePacked,
	type Hex,
	http,
	keccak256,
	parseEther,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import * as vs from "../../../rust/votesecure-js/pkg/votesecure_js.js";
import { initSync } from "../../../rust/votesecure-js/pkg/votesecure_js.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const REPO_ROOT = `${HERE}../../../`;
const OUT = `${REPO_ROOT}payout-contracts/out`;
const WASM_PATH = `${REPO_ROOT}rust/votesecure-js/pkg/votesecure_js_bg.wasm`;

// anvil's first default account -- the same key `pnpm dev` unlocks.
const ANVIL_KEY_0 =
	"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

type Args = {
	candidate?: string;
	list: boolean;
	wait: boolean;
	rpc: string;
	services: string;
	privateKey: Hex;
	payout: string;
	fund?: string;
};

function parseArgs(argv: string[]): Args {
	const args: Args = {
		list: false,
		wait: false,
		rpc: "http://127.0.0.1:8545",
		services: "http://localhost:3001",
		privateKey: ANVIL_KEY_0,
		payout: "1",
	};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		const next = () => {
			const v = argv[++i];
			if (v === undefined) fail(`${a} needs a value`);
			return v;
		};
		if (a === "--help" || a === "-h") printHelpAndExit();
		else if (a === "--list") args.list = true;
		else if (a === "--wait") args.wait = true;
		else if (a === "--candidate") args.candidate = next();
		else if (a === "--rpc") args.rpc = next();
		else if (a === "--services") args.services = next();
		else if (a === "--private-key") args.privateKey = next() as Hex;
		else if (a === "--payout") args.payout = next();
		else if (a === "--fund") args.fund = next();
		else fail(`unknown argument: ${a}`);
	}
	return args;
}

function printHelpAndExit(): never {
	// The banner comment at the top of this file is the help text.
	const lines: string[] = [];
	for (const line of readFileSync(fileURLToPath(import.meta.url), "utf8").split(
		"\n",
	)) {
		if (!line.startsWith("//")) break;
		lines.push(line.replace(/^\/\/ ?/, ""));
	}
	console.log(lines.join("\n"));
	process.exit(0);
}

function fail(msg: string): never {
	console.error(`error: ${msg}`);
	process.exit(1);
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Poll anvil + services until both respond, or give up after ~3 min. */
async function waitForReady(rpc: string, services: string) {
	const rpcUp = async () => {
		try {
			const r = await fetch(rpc, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}',
			});
			return r.ok;
		} catch {
			return false;
		}
	};
	const servicesUp = async () => {
		try {
			return (await fetch(`${services}/authority/election`)).ok;
		} catch {
			return false;
		}
	};
	process.stdout.write("waiting for anvil + services… ");
	for (let i = 0; i < 180; i++) {
		if ((await rpcUp()) && (await servicesUp())) {
			console.log("ready");
			return;
		}
		await sleep(1000);
	}
	fail("anvil/services did not come up within 3 min");
}

function artifact(path: string): {
	abi: unknown[];
	bytecode: { object: Hex; linkReferences?: LinkReferences };
} {
	return JSON.parse(readFileSync(`${OUT}/${path}`, "utf8"));
}

type LinkReferences = Record<
	string,
	Record<string, { start: number; length: number }[]>
>;

// Solidity library linking by hand: patch the two libraries' addresses into
// `HonkVerifier`'s bytecode at solc's recorded offsets.
function linkHonkVerifier(
	bytecode: Hex,
	refs: LinkReferences,
	relationsLib: Address,
	zkTranscriptLib: Address,
): Hex {
	let code = bytecode.slice(2);
	const patch = (
		positions: { start: number; length: number }[],
		address: Address,
	) => {
		const hex = address.slice(2).toLowerCase();
		for (const { start, length } of positions) {
			const from = start * 2;
			code = code.slice(0, from) + hex + code.slice(from + length * 2);
		}
	};
	const r = refs["src/HonkVerifier.sol"];
	patch(r.RelationsLib, relationsLib);
	patch(r.ZKTranscriptLib, zkTranscriptLib);
	return `0x${code}`;
}

/** The election's `election_hash` (64-byte SHA3-512) as the `bytes32`
 * fingerprint the contract records -- informational only, matches the
 * frontend's old hardcoded value. */
function electionHash(hashBytes: number[]): Hex {
	const hex = (bs: number[]) =>
		`0x${bs.map((b) => b.toString(16).padStart(2, "0")).join("")}` as Hex;
	return keccak256(
		encodePacked(
			["bytes32", "bytes32"],
			[hex(hashBytes.slice(0, 32)), hex(hashBytes.slice(32, 64))],
		),
	);
}

type Election = {
	candidates: { id: string; name: string; description: string }[];
	election_hash: number[];
};

async function main() {
	const args = parseArgs(process.argv.slice(2));

	if (args.wait) await waitForReady(args.rpc, args.services);

	const res = await fetch(`${args.services}/authority/election`);
	if (!res.ok)
		fail(`GET ${args.services}/authority/election -> HTTP ${res.status}`);
	const electionJson = await res.text();
	const election: Election = JSON.parse(electionJson);

	if (args.list) {
		console.log("Candidates:");
		for (const c of election.candidates) {
			console.log(`  ${c.id.padEnd(12)} ${c.name} -- ${c.description}`);
		}
		return;
	}

	const candidate = election.candidates.find((c) => c.id === args.candidate);
	if (!candidate) {
		fail(
			args.candidate
				? `no candidate "${args.candidate}" (try --list)`
				: "--candidate <id> is required (try --list)",
		);
	}

	initSync({ module: readFileSync(WASM_PATH) });
	const point = vs.candidate_message_point(electionJson, candidate.id);
	const limbs = vs.election_crypto_point_limbs(electionJson);
	const triple = (a: string[]) => a.map(BigInt) as [bigint, bigint, bigint];

	const account = privateKeyToAccount(args.privateKey);
	const transport = http(args.rpc);
	const wallet = createWalletClient({ account, chain: foundry, transport });
	const pub = createPublicClient({ chain: foundry, transport });

	const deploy = async (
		label: string,
		abi: unknown[],
		bytecode: Hex,
		deployArgs: readonly unknown[] = [],
	): Promise<Address> => {
		process.stdout.write(`  deploying ${label}… `);
		const hash = await wallet.deployContract({
			// biome-ignore lint/suspicious/noExplicitAny: abi/bytecode from build artifacts
			abi: abi as any,
			bytecode,
			// biome-ignore lint/suspicious/noExplicitAny: constructor args are typed above
			args: deployArgs as any,
		});
		const receipt = await pub.waitForTransactionReceipt({ hash });
		if (!receipt.contractAddress)
			fail(`${label}: no contractAddress in receipt`);
		console.log(receipt.contractAddress);
		return receipt.contractAddress;
	};

	console.log(
		`Deploying a BallotPayout for "${candidate.name}" to ${args.rpc}`,
	);
	const relationsLib = artifact("HonkVerifier.sol/RelationsLib.json");
	const zkTranscriptLib = artifact("HonkVerifier.sol/ZKTranscriptLib.json");
	const honkVerifier = artifact("HonkVerifier.sol/HonkVerifier.json");
	const ballotPayout = artifact("BallotPayout.sol/BallotPayout.json");

	const relationsLibAddr = await deploy(
		"RelationsLib",
		relationsLib.abi,
		relationsLib.bytecode.object,
	);
	const zkTranscriptLibAddr = await deploy(
		"ZKTranscriptLib",
		zkTranscriptLib.abi,
		zkTranscriptLib.bytecode.object,
	);
	const verifierAddr = await deploy(
		"HonkVerifier",
		honkVerifier.abi,
		linkHonkVerifier(
			honkVerifier.bytecode.object,
			honkVerifier.bytecode.linkReferences as LinkReferences,
			relationsLibAddr,
			zkTranscriptLibAddr,
		),
	);
	const payoutAddr = await deploy(
		"BallotPayout",
		ballotPayout.abi,
		ballotPayout.bytecode.object,
		[
			verifierAddr,
			parseEther(args.payout),
			triple(limbs.dbb_pubkey_x),
			triple(limbs.dbb_pubkey_y),
			triple(limbs.election_pubkey_x),
			triple(limbs.election_pubkey_y),
			triple(point.x),
			triple(point.y),
			electionHash(election.election_hash),
		],
	);

	if (args.fund) {
		process.stdout.write(`  funding contract with ${args.fund} ETH… `);
		const hash = await wallet.sendTransaction({
			to: payoutAddr,
			value: parseEther(args.fund),
		});
		await pub.waitForTransactionReceipt({ hash });
		console.log("done");
	}

	console.log();
	console.log(`  BallotPayout   ${payoutAddr}`);
	console.log(`  pays out for   ${candidate.name}  (${args.payout} ETH)`);
	console.log();
	console.log("Paste that address into the Sell Your Vote page.");
}

main().catch((e) => {
	console.error(e);
	process.exit(1);
});
