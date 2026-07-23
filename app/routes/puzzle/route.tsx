import {
	Connection,
	Keypair,
	LAMPORTS_PER_SOL,
	PublicKey,
	type Transaction,
	VersionedTransaction,
} from "@solana/web3.js";
import { Buffer } from "buffer";
import { Loader2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";

// @anchor-lang/core's browser bundle references the bare global `Buffer`
// (assuming a Node-like environment) rather than importing it, so it has to
// be installed on `window` ourselves before any Anchor code runs.
if (typeof window !== "undefined" && !window.Buffer) {
	window.Buffer = Buffer;
}

import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import idl from "../../../rust/target/idl/smart_contract.json";
import type { SmartContract } from "../../../rust/target/types/smart_contract";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Discrete Log Puzzle | Vote Insecure Research" },
		{
			name: "description",
			content:
				"Generate and submit a Schnorr proof of knowledge of a discrete log to the on-chain puzzle contract.",
		},
	];
}

const KEYPAIR_STORAGE_KEY = "puzzle-demo-keypair";
const DEFAULT_RPC_URL = "http://127.0.0.1:8899";

const wasmReady =
	typeof window !== "undefined"
		? import("votesecure-js").then(({ default: init }) => init())
		: Promise.resolve();

function bytesToHex(bytes: Uint8Array): string {
	return Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

function hexToBytes(hex: string): Uint8Array {
	const clean = hex.trim();
	if (clean.length !== 64 || !/^[0-9a-fA-F]+$/.test(clean)) {
		throw new Error("expected 64 hex characters (32 bytes)");
	}
	const out = new Uint8Array(32);
	for (let i = 0; i < 32; i++) {
		out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
	}
	return out;
}

function loadOrCreateKeypair(): Keypair {
	const stored = localStorage.getItem(KEYPAIR_STORAGE_KEY);
	if (stored) {
		try {
			return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(stored)));
		} catch {
			// fall through and mint a new one
		}
	}
	const kp = Keypair.generate();
	localStorage.setItem(
		KEYPAIR_STORAGE_KEY,
		JSON.stringify(Array.from(kp.secretKey)),
	);
	return kp;
}

// @anchor-lang/core's browser build strips its Wallet/NodeWallet class
// entirely (it shells out to Node's fs to read keypair files from disk), so
// AnchorProvider needs a minimal Wallet-shaped object built by hand instead.
function makeWallet(keypair: Keypair) {
	return {
		publicKey: keypair.publicKey,
		async signTransaction<T extends Transaction | VersionedTransaction>(
			tx: T,
		): Promise<T> {
			if (tx instanceof VersionedTransaction) {
				tx.sign([keypair]);
			} else {
				tx.partialSign(keypair);
			}
			return tx;
		},
		async signAllTransactions<T extends Transaction | VersionedTransaction>(
			txs: T[],
		): Promise<T[]> {
			for (const tx of txs) {
				if (tx instanceof VersionedTransaction) {
					tx.sign([keypair]);
				} else {
					tx.partialSign(keypair);
				}
			}
			return txs;
		},
	};
}

const inputClass =
	"w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm text-slate-900 dark:text-slate-100";
const codeBlockClass =
	"p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs break-all";

// @anchor-lang/core has Node-native packaging that breaks Vite's SSR module
// graph if statically imported (unlike @solana/web3.js, which is browser-safe).
// Load it dynamically, client-only, same pattern as the votesecure-js wasm module.
type AnchorModule = typeof import("@anchor-lang/core");

export default function PuzzlePage() {
	const [keypair, setKeypair] = useState<Keypair | null>(null);
	const [anchorMod, setAnchorMod] = useState<AnchorModule | null>(null);
	const [rpcUrl, setRpcUrl] = useState(DEFAULT_RPC_URL);
	const [balanceLamports, setBalanceLamports] = useState<number | null>(null);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);

	const [secretHex, setSecretHex] = useState<string | null>(null);
	const [targetHex, setTargetHex] = useState<string | null>(null);
	const [rewardSol, setRewardSol] = useState("1");
	const [puzzlePubkey, setPuzzlePubkey] = useState<string | null>(null);
	const [creating, setCreating] = useState(false);

	const [claimPuzzleAddress, setClaimPuzzleAddress] = useState("");
	const [claimSecretHex, setClaimSecretHex] = useState("");
	const [claiming, setClaiming] = useState(false);

	useEffect(() => {
		setKeypair(loadOrCreateKeypair());
		import("@anchor-lang/core").then(setAnchorMod);
	}, []);

	const connection = useMemo(
		() => new Connection(rpcUrl, "confirmed"),
		[rpcUrl],
	);

	const program = useMemo(() => {
		if (!keypair || !anchorMod) return null;
		const { AnchorProvider, Program } = anchorMod;
		const provider = new AnchorProvider(connection, makeWallet(keypair), {});
		return new Program<SmartContract>(idl as SmartContract, provider);
	}, [connection, keypair, anchorMod]);

	const refreshBalance = useCallback(async () => {
		if (!keypair) return;
		const lamports = await connection.getBalance(keypair.publicKey);
		setBalanceLamports(lamports);
	}, [connection, keypair]);

	useEffect(() => {
		refreshBalance();
	}, [refreshBalance]);

	const requestAirdrop = async () => {
		if (!keypair) return;
		setStatusMessage("Requesting airdrop…");
		try {
			const sig = await connection.requestAirdrop(
				keypair.publicKey,
				2 * LAMPORTS_PER_SOL,
			);
			const latestBlockhash = await connection.getLatestBlockhash();
			await connection.confirmTransaction(
				{ signature: sig, ...latestBlockhash },
				"confirmed",
			);
			await refreshBalance();
			setStatusMessage("Airdrop confirmed.");
		} catch (e) {
			setStatusMessage(`Airdrop failed: ${String(e)}`);
		}
	};

	const generateSecret = async () => {
		const { DLogPuzzle } = await import("votesecure-js");
		await wasmReady;
		const dlog = new DLogPuzzle();
		setSecretHex(bytesToHex(dlog.witness));
		setTargetHex(bytesToHex(dlog.statement));
		setPuzzlePubkey(null);
	};

	const initializePuzzle = async () => {
		if (!program || !keypair || !anchorMod || !secretHex || !targetHex) return;
		setCreating(true);
		setStatusMessage(null);
		try {
			const target = hexToBytes(targetHex);
			const rewardLamports = new anchorMod.BN(
				Math.round(Number.parseFloat(rewardSol) * LAMPORTS_PER_SOL),
			);
			const puzzleKeypair = Keypair.generate();

			await program.methods
				.initialize(Array.from(target), rewardLamports)
				.accounts({
					payer: keypair.publicKey,
					puzzle: puzzleKeypair.publicKey,
				})
				.signers([puzzleKeypair])
				.rpc();

			setPuzzlePubkey(puzzleKeypair.publicKey.toBase58());
			setClaimPuzzleAddress(puzzleKeypair.publicKey.toBase58());
			setClaimSecretHex(secretHex);
			setStatusMessage("Puzzle initialized on-chain.");
			await refreshBalance();
		} catch (e) {
			setStatusMessage(`Initialize failed: ${String(e)}`);
		} finally {
			setCreating(false);
		}
	};

	const claimPuzzle = async () => {
		if (!program || !keypair) return;
		setClaiming(true);
		setStatusMessage(null);
		try {
			const puzzleAddress = new PublicKey(claimPuzzleAddress.trim());
			const secret = hexToBytes(claimSecretHex);

			const account =
				await program.account.discreteLogPuzzle.fetch(puzzleAddress);
			const target = Uint8Array.from(account.statement);

			const { puzzle_prove } = await import("votesecure-js");
			await wasmReady;
			const proof = puzzle_prove(secret, target, keypair.publicKey.toBytes());

			await program.methods
				.claim(Array.from(proof.commitment), Array.from(proof.response))
				.accounts({
					puzzle: puzzleAddress,
					claimant: keypair.publicKey,
				})
				.rpc();

			setStatusMessage("Claim succeeded - reward transferred, puzzle closed.");
			await refreshBalance();
		} catch (e) {
			setStatusMessage(`Claim failed: ${String(e)}`);
		} finally {
			setClaiming(false);
		}
	};

	return (
		<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex flex-col px-6 py-10">
			<div className="w-full max-w-2xl mx-auto space-y-6">
				<header className="text-center">
					<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
						Discrete Log Puzzle
					</h1>
					<p className="text-slate-600 dark:text-slate-400">
						Seed a contract with a Ristretto point <code>target = x·G</code>,
						then prove knowledge of <code>x</code> with a Schnorr proof
						generated in Rust/WASM to claim the reward.
					</p>
				</header>

				<Card>
					<CardHeader>
						<CardTitle>Local Signer</CardTitle>
						<CardDescription>
							A keypair generated and stored in this browser - not a real
							wallet. Fund it via airdrop on a localnet/devnet cluster.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<div>
							<label
								htmlFor="rpc-url"
								className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400"
							>
								RPC URL
							</label>
							<input
								id="rpc-url"
								className={inputClass}
								value={rpcUrl}
								onChange={(e) => setRpcUrl(e.target.value)}
							/>
						</div>
						{keypair && (
							<div className={codeBlockClass}>
								{keypair.publicKey.toBase58()}
							</div>
						)}
						<div className="flex items-center gap-3">
							<Button variant="outline" onClick={requestAirdrop}>
								Airdrop 2 SOL
							</Button>
							<span className="text-sm text-slate-500 dark:text-slate-400">
								Balance:{" "}
								{balanceLamports === null
									? "…"
									: `${(balanceLamports / LAMPORTS_PER_SOL).toFixed(4)} SOL`}
							</span>
						</div>
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle>1. Create a Puzzle</CardTitle>
						<CardDescription>
							Generates a random secret <code>x</code> and public{" "}
							<code>target = x·G</code> in Rust/WASM, then funds a contract
							account with the reward.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<Button variant="outline" onClick={generateSecret}>
							Generate secret
						</Button>
						{secretHex && targetHex && (
							<div className="space-y-2">
								<div>
									<p className="text-xs uppercase tracking-wide text-amber-600 dark:text-amber-400 mb-1">
										Secret x (keep private - shown for this demo)
									</p>
									<div className={codeBlockClass}>{secretHex}</div>
								</div>
								<div>
									<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
										Target x·G (public)
									</p>
									<div className={codeBlockClass}>{targetHex}</div>
								</div>
							</div>
						)}
						<div>
							<label
								htmlFor="reward-sol"
								className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400"
							>
								Reward (SOL)
							</label>
							<input
								id="reward-sol"
								className={inputClass}
								value={rewardSol}
								onChange={(e) => setRewardSol(e.target.value)}
							/>
						</div>
						<Button
							onClick={initializePuzzle}
							disabled={!secretHex || !targetHex || creating}
							className="w-full"
						>
							{creating && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
							Initialize on-chain
						</Button>
						{puzzlePubkey && (
							<div>
								<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
									Puzzle account
								</p>
								<div className={codeBlockClass}>{puzzlePubkey}</div>
							</div>
						)}
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle>2. Claim a Puzzle</CardTitle>
						<CardDescription>
							Proves knowledge of the secret for a puzzle account and submits
							the claim - the proof is bound to this browser's keypair, so it
							can't be replayed by anyone else.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<div>
							<label
								htmlFor="claim-puzzle"
								className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400"
							>
								Puzzle account
							</label>
							<input
								id="claim-puzzle"
								className={inputClass}
								value={claimPuzzleAddress}
								onChange={(e) => setClaimPuzzleAddress(e.target.value)}
							/>
						</div>
						<div>
							<label
								htmlFor="claim-secret"
								className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400"
							>
								Secret x (hex)
							</label>
							<input
								id="claim-secret"
								className={inputClass}
								value={claimSecretHex}
								onChange={(e) => setClaimSecretHex(e.target.value)}
							/>
						</div>
						<Button
							onClick={claimPuzzle}
							disabled={!claimPuzzleAddress || !claimSecretHex || claiming}
							className="w-full"
						>
							{claiming && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
							Prove &amp; Claim
						</Button>
					</CardContent>
				</Card>

				{statusMessage && (
					<p className="text-sm text-center text-slate-600 dark:text-slate-400 break-all">
						{statusMessage}
					</p>
				)}
			</div>
		</main>
	);
}
