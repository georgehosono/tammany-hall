import { Loader2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { formatEther, type Hex, isAddress, parseEther } from "viem";
import { BuyerPage } from "~/components/surfaces/buyer-page";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import {
	type BallotPayoutView,
	ballotPayoutAbi,
	codeBlockClass,
	DEFAULT_RPC_URL,
	describeError,
	loadAddress,
	readBallotPayoutView,
	SERVICES_URL,
	saveAddress,
} from "~/lib/ballot-payout";
import {
	fetchAndDecodePublicFields,
	type NoirClaimData,
	type NoirMessageLimbs,
} from "~/lib/noir-prove";
import { encodePointLimbs } from "~/lib/point-encoding";
import type { ProverWorkerResult } from "~/lib/prover-worker";
import type { RouteHandle } from "~/lib/surface";
import { useBurnerWallet } from "~/lib/use-burner-wallet";
import type { Route } from "./+types/route";

export const handle = { surface: "buyer" } satisfies RouteHandle;

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Sell Your Vote | Tammany Hall" },
		{
			name: "description",
			content:
				"Prove a real ballot-cast bulletin entirely in your browser and claim a payout from the on-chain BallotPayout contract.",
		},
	];
}

type ViewState = BallotPayoutView & {
	/** Looked up by trying every real candidate's computed `message` against
	 * this contract's -- best-effort only (see `refreshViewState`), null
	 * while loading or if no match was found. */
	candidateName: string | null;
};

// This page's own signer + last-typed-address memory. A seller pastes the
// contract address (from `pnpm deploy-contract`) and reads state from chain.
const SELL_VOTE_PRIVATE_KEY_STORAGE_KEY = "tammany-hall-sell-vote-key";
const LAST_ENTERED_CONTRACT_ADDRESS_STORAGE_KEY =
	"tammany-hall-sell-vote-last-contract";

/** One labelled hex value in the Contract State card. */
function PointField({ label, value }: { label: string; value: string | null }) {
	return (
		<div>
			<p className="mb-0.5 font-mono text-[10px] font-bold uppercase tracking-[0.13em] text-muted-foreground">
				{label}
			</p>
			<p className="font-mono text-[11px] leading-tight break-all">
				{value ?? "— could not decode"}
			</p>
		</div>
	);
}

export default function SellVotePage() {
	const [contractAddressInput, setContractAddressInput] = useState("");
	const {
		account,
		balanceWei,
		publicClient,
		testClient,
		walletClient,
		refreshBalance,
	} = useBurnerWallet(SELL_VOTE_PRIVATE_KEY_STORAGE_KEY, DEFAULT_RPC_URL);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);

	const [viewState, setViewState] = useState<ViewState | null>(null);
	const [proof, setProof] = useState<NoirClaimData | null>(null);
	const [proving, setProving] = useState(false);
	const [proveElapsed, setProveElapsed] = useState(0);
	const [claiming, setClaiming] = useState(false);
	/** ETH amount, once a payout has been claimed -- drives the success stamp. */
	const [soldFor, setSoldFor] = useState<string | null>(null);
	// The "Claim payout" button sits at the bottom of a long page; scroll the
	// success stamp into view so the seller actually sees it.
	const soldRef = useRef<HTMLDivElement>(null);
	// Pasted from the voting-app page: the cast tracker picks which DBB-signed
	// ballot to prove against; the randomizer is its secret r (used only here).
	const [castTracker, setCastTracker] = useState("");
	const [randomizerB64, setRandomizerB64] = useState("");

	useEffect(() => {
		setContractAddressInput(
			loadAddress(LAST_ENTERED_CONTRACT_ADDRESS_STORAGE_KEY) ?? "",
		);
	}, []);

	const contractAddress = isAddress(contractAddressInput)
		? (contractAddressInput as Hex)
		: null;

	// Best-effort display only: brute-forces the candidate name by trying each
	// one's `message`. Proving/claiming use `viewState.message` regardless.
	const lookUpCandidateName = useCallback(async (message: NoirMessageLimbs) => {
		try {
			const res = await fetch(`${SERVICES_URL}/authority/election`);
			if (!res.ok) return;
			const electionJson = await res.text();
			const election = JSON.parse(electionJson) as {
				candidates: { id: string; name: string }[];
			};
			const { default: initVotesecure, candidate_message_point } = await import(
				"votesecure-js"
			);
			await initVotesecure();
			const limbsEqual = (a: readonly string[], b: readonly string[]) =>
				a.every((v, i) => BigInt(v) === BigInt(b[i]));
			for (const c of election.candidates) {
				const point = candidate_message_point(electionJson, c.id);
				if (limbsEqual(point.x, message.x) && limbsEqual(point.y, message.y)) {
					setViewState((prev) =>
						prev ? { ...prev, candidateName: c.name } : prev,
					);
					return;
				}
			}
		} catch {
			// Leave candidateName null -- see comment above.
		}
	}, []);

	const refreshViewState = useCallback(async () => {
		if (!contractAddress) {
			setViewState(null);
			return;
		}
		try {
			const view = await readBallotPayoutView(publicClient, contractAddress);
			setViewState({ ...view, candidateName: null });
			lookUpCandidateName(view.message);
		} catch (e) {
			setViewState(null);
			setStatusMessage(`Failed to read contract state: ${describeError(e)}`);
		}
	}, [publicClient, contractAddress, lookUpCandidateName]);

	useEffect(() => {
		refreshViewState();
	}, [refreshViewState]);

	const onContractAddressChange = (value: string) => {
		setContractAddressInput(value);
		if (isAddress(value)) {
			saveAddress(LAST_ENTERED_CONTRACT_ADDRESS_STORAGE_KEY, value);
		}
	};

	// Auto-funds the burner signer with 1 ETH via `anvil_setBalance` -- no
	// button, no user action. This key only exists to pay claim gas on a
	// local anvil node.
	useEffect(() => {
		if (!account) return;
		testClient
			.setBalance({ address: account.address, value: parseEther("1") })
			.then(refreshBalance)
			.catch((e) =>
				setStatusMessage(`Auto-funding signer failed: ${describeError(e)}`),
			);
	}, [account, testClient, refreshBalance]);

	// A visible clock while the proof runs -- it can take minutes.
	useEffect(() => {
		if (!proving) return;
		const started = Date.now();
		setProveElapsed(0);
		const id = setInterval(
			() => setProveElapsed(Math.floor((Date.now() - started) / 1000)),
			1000,
		);
		return () => clearInterval(id);
	}, [proving]);

	// Bring the "Vote Sold" stamp into view -- the Claim button is far down page.
	useEffect(() => {
		if (soldFor) {
			soldRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
		}
	}, [soldFor]);

	const runProve = async () => {
		if (!castTracker || !randomizerB64 || !viewState || !account) return;
		setProving(true);
		setStatusMessage(null);
		setProof(null);
		try {
			const publicFields = await fetchAndDecodePublicFields(
				SERVICES_URL,
				castTracker,
			);

			// message / dbbPubkey / electionPubkey come from the contract's own
			// state, so they're exactly what this deployment checks against.
			// `account.address` binds the payout to this page's signer.
			// `new URL(..., import.meta.url)` lets Vite bundle the worker for
			// production builds.
			const worker = new Worker(
				new URL("../../lib/prover-worker.ts", import.meta.url),
				{ type: "module" },
			);
			const finish = (message: string) => {
				setStatusMessage(message);
				setProving(false);
				worker.terminate();
			};
			worker.onmessage = (e: MessageEvent<ProverWorkerResult>) => {
				if ("error" in e.data) {
					finish(`Proving failed: ${e.data.error}`);
					return;
				}
				setProof(e.data.claim);
				finish("Proof generated. Ready to claim.");
			};
			// Fires when the worker script can't load at all (no error object).
			worker.onerror = (e: ErrorEvent) => {
				finish(
					`Proving failed: ${e.message || "could not start the prover worker"}`,
				);
			};
			worker.postMessage({
				publicFields,
				randomizerB64,
				message: viewState.message,
				dbbPubkey: viewState.dbbPubkey,
				electionPubkey: viewState.electionPubkey,
				claimerAddress: account.address,
			});
		} catch (e) {
			setStatusMessage(`Proving failed: ${describeError(e)}`);
			setProving(false);
		}
	};

	const runClaim = async () => {
		if (!walletClient || !proof || !contractAddress) return;
		setClaiming(true);
		setStatusMessage(null);
		try {
			const { request } = await publicClient.simulateContract({
				account: walletClient.account,
				address: contractAddress,
				abi: ballotPayoutAbi,
				functionName: "claimPayout",
				args: [proof.proof, proof.publicInputs],
			});
			const hash = await walletClient.writeContract(request);
			await publicClient.waitForTransactionReceipt({ hash });
			setSoldFor(viewState ? formatEther(viewState.payoutAmount) : "?");
			setStatusMessage(null);
			setProof(null);
			await Promise.all([refreshBalance(), refreshViewState()]);
		} catch (e) {
			setStatusMessage(`Claim failed: ${describeError(e)}`);
		} finally {
			setClaiming(false);
		}
	};

	const resetSale = () => {
		setSoldFor(null);
		setProof(null);
		setCastTracker("");
		setRandomizerB64("");
		setStatusMessage(null);
		refreshViewState();
	};

	const fieldClass =
		"w-full rounded-[2px] border border-foreground bg-white p-3 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-ring";
	const microLabel =
		"mb-1 font-mono text-[10px] font-bold uppercase tracking-[0.13em] text-muted-foreground";
	const mmss = (s: number) =>
		`${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;

	return (
		<BuyerPage caseNote="Criminal Enterprise™">
			<div className="space-y-5">
				<div>
					<h1 className="vi-display text-[37px] leading-tight">
						Sell Your Vote
					</h1>
					<p className="mt-3 text-[12.5px] leading-relaxed text-muted-foreground">
						Prove your cast ballot contains a specific candidate's vote — in
						zero knowledge, in your browser. Your ballot secret never leaves
						this page. The moment the proof verifies, the contract pays out on
						its own; there is nothing to take on our word.
					</p>
				</div>

				<Card>
					<CardHeader>
						<CardTitle className="text-base">Contract Address</CardTitle>
						<CardDescription>
							Paste the <code>BallotPayout</code> address the buyer gave you
							(from <code>pnpm deploy-contract</code>). Its state below is read
							directly from chain.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<input
							type="text"
							value={contractAddressInput}
							onChange={(e) => onContractAddressChange(e.target.value)}
							placeholder="0x…"
							className={fieldClass}
						/>
						{contractAddressInput && !contractAddress && (
							<p className="text-sm text-destructive">Not a valid address.</p>
						)}
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle className="text-base">
							Burner signer — auto-funded
						</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser Funded with 1
							ETH for claim gas; the payout itself comes from the contract's
							balance.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						{account && <div className={codeBlockClass}>{account.address}</div>}
						<p
							className="font-mono text-[11px]"
							style={{ color: "var(--vi-faint)" }}
						>
							Fresh key per session · no identity attached
						</p>
						<span className="text-sm text-muted-foreground">
							Balance:{" "}
							{balanceWei === null ? "…" : `${formatEther(balanceWei)} ETH`}
						</span>
					</CardContent>
				</Card>

				{contractAddress && (
					<Card>
						<CardHeader>
							<CardTitle className="text-base">Contract State</CardTitle>
							<CardDescription>
								Read directly from the deployed contract at{" "}
								<code className="break-all">{contractAddress}</code>.
							</CardDescription>
						</CardHeader>
						<CardContent>
							{viewState ? (
								<div className="space-y-3">
									<div className="flex items-baseline gap-4">
										<div>
											<p className={microLabel}>Payout</p>
											<p className="vi-display text-xl">
												{formatEther(viewState.payoutAmount)} ETH
											</p>
										</div>
										<div>
											<p className={microLabel}>Pays out for</p>
											<p className="font-mono text-sm text-primary">
												{viewState.candidateName ??
													"(candidate not recognised)"}
											</p>
										</div>
									</div>
									{/* The canonical 32-byte wire encoding of each pinned point,
									    rebuilt from the contract's noir-bignum limbs. */}
									<PointField
										label="Candidate message"
										value={encodePointLimbs(viewState.message, "ristretto255")}
									/>
									<PointField
										label="Election public key"
										value={encodePointLimbs(
											viewState.electionPubkey,
											"ristretto255",
										)}
									/>
									<PointField
										label="DBB verifying key"
										value={encodePointLimbs(viewState.dbbPubkey, "ed25519")}
									/>
									<PointField
										label="Election hash"
										value={viewState.electionHash}
									/>
								</div>
							) : (
								<p className="text-sm text-muted-foreground">Loading…</p>
							)}
						</CardContent>
					</Card>
				)}

				{contractAddress && !soldFor && (
					<Card>
						<CardHeader>
							<CardTitle className="text-base">Prove &amp; Claim</CardTitle>
							<CardDescription>
								Paste your Cast Ballot Tracker and Ballot Randomizer. Proving
								happens entirely in this browser. Your randomizer never goes
								anywhere.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-3">
							{proving ? (
								<div className="flex flex-col items-center gap-4 border-2 border-foreground bg-[color:var(--vi-inset)] px-6 py-9 text-center">
									<Loader2 className="size-11 animate-spin text-[color:var(--vi-stamp)]" />
									<div>
										<p className="vi-display text-lg uppercase tracking-wide">
											Generating your proof
										</p>
										<p className="mt-1 font-mono text-3xl tabular-nums text-[color:var(--vi-stamp)]">
											{mmss(proveElapsed)}
										</p>
									</div>
									<div className="h-1.5 w-full max-w-[240px] overflow-hidden rounded-full bg-[color:var(--vi-rule-soft)]">
										<div className="h-full w-1/3 animate-[vi-indeterminate_1.4s_ease-in-out_infinite] bg-[color:var(--vi-stamp)]" />
									</div>
									<p className="max-w-xs text-[12.5px] leading-relaxed text-muted-foreground">
										The zero-knowledge proof runs entirely in this browser. It
										can take{" "}
										<strong className="text-foreground">up to 5 minutes</strong>
										. Keep this tab open and your computer awake.
									</p>
								</div>
							) : (
								<>
									<div className="space-y-1.5">
										<label htmlFor="cast-tracker" className={microLabel}>
											Cast Tracker
										</label>
										<input
											id="cast-tracker"
											type="text"
											value={castTracker}
											onChange={(e) => setCastTracker(e.target.value)}
											placeholder="Paste the cast tracker…"
											className={fieldClass}
										/>
									</div>
									<div className="space-y-1.5">
										<label htmlFor="randomizer" className={microLabel}>
											Ballot Randomizer
										</label>
										<input
											id="randomizer"
											type="text"
											value={randomizerB64}
											onChange={(e) => setRandomizerB64(e.target.value)}
											placeholder="Paste the ballot randomizer…"
											className={fieldClass}
										/>
									</div>
									<Button
										variant="outline"
										onClick={runProve}
										disabled={
											!castTracker || !randomizerB64 || !viewState || !account
										}
										className="w-full"
									>
										Prove in browser
									</Button>
								</>
							)}
							{proof && (
								<div
									className="space-y-1.5 p-3"
									style={{ background: "var(--vi-inset)" }}
								>
									<p className="font-mono text-[11px] text-muted-foreground">
										nullifier{" "}
										<span className="text-primary">{proof.nullifier}</span>
									</p>
									<p className="font-mono text-[11px] text-muted-foreground">
										proof{" "}
										<span style={{ color: "var(--vi-faint)" }}>
											{proof.proof.length} hex chars
										</span>
									</p>
								</div>
							)}
							<Button
								onClick={runClaim}
								disabled={!proof || claiming}
								className="w-full"
							>
								{claiming && <Loader2 className="mr-2 size-4 animate-spin" />}
								Claim payout —{" "}
								{viewState ? formatEther(viewState.payoutAmount) : "0"} ETH
							</Button>
						</CardContent>
					</Card>
				)}

				{soldFor && (
					<div
						ref={soldRef}
						className="animate-in fade-in zoom-in-95 space-y-5 border-[3px] border-double border-[color:var(--vi-stamp)] bg-[color:var(--vi-inset)] px-4 py-8 duration-500 sm:px-6 sm:py-10"
					>
						<div className="flex justify-center">
							<div className="-rotate-3 animate-in spin-in-6 zoom-in-50 border-4 border-double border-[color:var(--vi-stamp)] px-5 py-3 duration-700 sm:border-[5px] sm:px-8 sm:py-4">
								<p className="vi-display text-2xl uppercase tracking-[0.12em] text-[color:var(--vi-stamp)] sm:text-4xl sm:tracking-[0.18em]">
									Vote Sold
								</p>
							</div>
						</div>
						<div className="text-center">
							<p className="text-[15px]">
								You received{" "}
								<strong className="text-[color:var(--vi-stamp)]">
									{soldFor} ETH
								</strong>{" "}
								for your vote.
							</p>
							<p className="mt-1 text-[12px] text-muted-foreground">
								Burner balance:{" "}
								{balanceWei === null ? "…" : `${formatEther(balanceWei)} ETH`} ·
								nothing on-chain links this payout to your identity.
							</p>
						</div>
						<Button variant="outline" onClick={resetSale} className="w-full">
							Sell another vote
						</Button>
					</div>
				)}

				{statusMessage && (
					<p className="break-all text-center font-mono text-xs text-muted-foreground">
						{statusMessage}
					</p>
				)}
			</div>
		</BuyerPage>
	);
}
