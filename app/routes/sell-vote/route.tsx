import { Loader2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
	createPublicClient,
	createTestClient,
	createWalletClient,
	formatEther,
	type Hex,
	http,
	isAddress,
	parseEther,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import {
	ballotPayoutHonkAbi,
	codeBlockClass,
	DEFAULT_RPC_URL,
	describeError,
	loadAddress,
	loadOrCreatePrivateKey,
	SERVICES_URL,
	saveAddress,
} from "~/lib/ballot-payout";
import {
	fetchAndDecodePublicFields,
	type NoirClaimData,
	type NoirMessageLimbs,
	proveBallotCast,
} from "~/lib/noir-prove";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Sell Your Vote | Vote Insecure Research" },
		{
			name: "description",
			content:
				"Prove a real ballot-cast bulletin entirely in your browser and claim a payout from the on-chain BallotPayoutHonk contract.",
		},
	];
}

type ViewState = {
	payoutAmount: bigint;
	dbbVerifyingKey: Hex;
	message: NoirMessageLimbs;
	electionHash: Hex;
	/** Looked up by trying every real candidate's computed `message` against
	 * this contract's -- best-effort only (see `refreshViewState`), null
	 * while loading or if no match was found. */
	candidateName: string | null;
};

/** `noir-bignum`'s 3x120-bit limb layout, formatted the same
 * `0x`-hex-per-limb way `votesecure-js`/`noir-witness-dump` produce, from a
 * contract's plain `uint256` view-getter return values. */
function uint256ToLimb(v: bigint): string {
	return `0x${v.toString(16)}`;
}

// This page's own signer and "last address I typed in" memory --
// deliberately not the same key as Deploy Contract's. This page must work
// for someone who never visited that one: they paste in whatever
// BallotPayoutHonk address they were given and read its state directly
// from chain, they don't inherit anything from another page's storage.
const SELL_VOTE_PRIVATE_KEY_STORAGE_KEY = "vote-insecure-sell-vote-key";
const LAST_ENTERED_CONTRACT_ADDRESS_STORAGE_KEY =
	"vote-insecure-sell-vote-last-contract";

export default function SellVotePage() {
	const [contractAddressInput, setContractAddressInput] = useState("");
	const [account, setAccount] = useState<ReturnType<
		typeof privateKeyToAccount
	> | null>(null);
	const [rpcUrl] = useState(DEFAULT_RPC_URL);
	const [balanceWei, setBalanceWei] = useState<bigint | null>(null);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);

	const [viewState, setViewState] = useState<ViewState | null>(null);
	const [proof, setProof] = useState<NoirClaimData | null>(null);
	const [proving, setProving] = useState(false);
	const [claiming, setClaiming] = useState(false);
	// Pasted from the Election page's "Sell Your Vote" card, shown after
	// casting a real ballot: the cast tracker identifies *which* real,
	// DBB-signed ballot to prove against, and the randomizer is that
	// ballot's secret r_s -- used only locally, in the browser, to prove.
	const [castTracker, setCastTracker] = useState("");
	const [randomizerB64, setRandomizerB64] = useState("");

	useEffect(() => {
		setAccount(
			privateKeyToAccount(
				loadOrCreatePrivateKey(SELL_VOTE_PRIVATE_KEY_STORAGE_KEY),
			),
		);
		setContractAddressInput(
			loadAddress(LAST_ENTERED_CONTRACT_ADDRESS_STORAGE_KEY) ?? "",
		);
	}, []);

	const contractAddress = isAddress(contractAddressInput)
		? (contractAddressInput as Hex)
		: null;

	const publicClient = useMemo(
		() => createPublicClient({ chain: foundry, transport: http(rpcUrl) }),
		[rpcUrl],
	);

	const testClient = useMemo(
		() =>
			createTestClient({
				chain: foundry,
				mode: "anvil",
				transport: http(rpcUrl),
			}),
		[rpcUrl],
	);

	const walletClient = useMemo(() => {
		if (!account) return null;
		return createWalletClient({
			account,
			chain: foundry,
			transport: http(rpcUrl),
		});
	}, [account, rpcUrl]);

	const refreshBalance = useCallback(async () => {
		if (!account) return;
		const wei = await publicClient.getBalance({ address: account.address });
		setBalanceWei(wei);
	}, [publicClient, account]);

	useEffect(() => {
		refreshBalance();
	}, [refreshBalance]);

	// Best-effort only: tries every real candidate's computed `message`
	// against the contract's, purely for a friendlier display -- proving
	// and claiming below never depend on this succeeding, only on
	// `viewState.message` read directly from the contract.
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
			const messageFields = [
				"messageX0",
				"messageX1",
				"messageX2",
				"messageY0",
				"messageY1",
				"messageY2",
			] as const;
			const [payoutAmount, dbbVerifyingKey, electionHash, ...messageLimbs] =
				await Promise.all([
					publicClient.readContract({
						address: contractAddress,
						abi: ballotPayoutHonkAbi,
						functionName: "payoutAmount",
					}),
					publicClient.readContract({
						address: contractAddress,
						abi: ballotPayoutHonkAbi,
						functionName: "dbbVerifyingKey",
					}),
					publicClient.readContract({
						address: contractAddress,
						abi: ballotPayoutHonkAbi,
						functionName: "electionHash",
					}),
					...messageFields.map((functionName) =>
						publicClient.readContract({
							address: contractAddress,
							abi: ballotPayoutHonkAbi,
							functionName,
						}),
					),
				]);
			const [x0, x1, x2, y0, y1, y2] = messageLimbs as bigint[];
			const message: NoirMessageLimbs = {
				x: [uint256ToLimb(x0), uint256ToLimb(x1), uint256ToLimb(x2)],
				y: [uint256ToLimb(y0), uint256ToLimb(y1), uint256ToLimb(y2)],
			};
			setViewState({
				payoutAmount: payoutAmount as bigint,
				dbbVerifyingKey: dbbVerifyingKey as Hex,
				message,
				electionHash: electionHash as Hex,
				candidateName: null,
			});
			lookUpCandidateName(message);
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

	const fundAccount = async () => {
		if (!account) return;
		setStatusMessage("Funding burner account via anvil_setBalance…");
		try {
			await testClient.setBalance({
				address: account.address,
				value: parseEther("1"),
			});
			await refreshBalance();
			setStatusMessage("Funded with 1 ETH.");
		} catch (e) {
			setStatusMessage(`Funding failed: ${describeError(e)}`);
		}
	};

	const runProve = async () => {
		if (!castTracker || !randomizerB64 || !viewState) return;
		setProving(true);
		setStatusMessage("Fetching the cast ballot's public fields…");
		setProof(null);
		try {
			const publicFields = await fetchAndDecodePublicFields(
				SERVICES_URL,
				castTracker,
			);

			setStatusMessage("Proving in your browser (nothing is sent anywhere)…");
			// `message` comes straight from the contract's own state (read in
			// `refreshViewState`), not recomputed here -- this is the exact
			// candidate this specific deployment pays for, whatever it is.
			const claimData = await proveBallotCast(
				publicFields,
				randomizerB64,
				viewState.message,
			);
			setProof(claimData);
			setStatusMessage("Proof generated. Ready to claim.");
		} catch (e) {
			setStatusMessage(`Proving failed: ${describeError(e)}`);
		} finally {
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
				abi: ballotPayoutHonkAbi,
				functionName: "claimPayout",
				args: [proof.proof, proof.publicInputs],
			});
			const hash = await walletClient.writeContract(request);
			await publicClient.waitForTransactionReceipt({ hash });
			setStatusMessage("Claim succeeded - payout sent.");
			setProof(null);
			await Promise.all([refreshBalance(), refreshViewState()]);
		} catch (e) {
			setStatusMessage(`Claim failed: ${describeError(e)}`);
		} finally {
			setClaiming(false);
		}
	};

	return (
		<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex flex-col px-6 py-10">
			<div className="w-full max-w-2xl mx-auto space-y-6">
				<header className="text-center">
					<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
						Sell Your Vote
					</h1>
					<p className="text-slate-600 dark:text-slate-400">
						Prove a real ballot-cast bulletin entirely in your browser with a
						Noir/UltraHonk circuit -- your randomizer never leaves this page --
						then claim a payout from <code>BallotPayoutHonk</code> using the
						resulting proof and nullifier. Works for any deployed
						<code> BallotPayoutHonk</code> address -- you don't need to have
						deployed it yourself.
					</p>
				</header>

				<Card>
					<CardHeader>
						<CardTitle>Contract Address</CardTitle>
						<CardDescription>
							Paste the <code>BallotPayoutHonk</code> address you were given
							(e.g. from whoever ran Deploy Contract). Its state below is read
							directly from chain.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<input
							type="text"
							value={contractAddressInput}
							onChange={(e) => onContractAddressChange(e.target.value)}
							placeholder="0x…"
							className="w-full p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
						/>
						{contractAddressInput && !contractAddress && (
							<p className="text-sm text-red-600 dark:text-red-400">
								Not a valid address.
							</p>
						)}
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle>Local Signer</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser - not a real
							wallet, and separate from any signer used on other pages. Fund it
							against a local anvil node before claiming (gas only; the payout
							itself comes from the contract's own balance).
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						{account && <div className={codeBlockClass}>{account.address}</div>}
						<div className="flex items-center gap-3">
							<Button variant="outline" onClick={fundAccount}>
								Fund 1 ETH (anvil_setBalance)
							</Button>
							<span className="text-sm text-slate-500 dark:text-slate-400">
								Balance:{" "}
								{balanceWei === null ? "…" : `${formatEther(balanceWei)} ETH`}
							</span>
						</div>
					</CardContent>
				</Card>

				{contractAddress && (
					<Card>
						<CardHeader>
							<CardTitle>Contract State</CardTitle>
							<CardDescription>
								Read directly from the deployed <code>BallotPayoutHonk</code> at{" "}
								<code>{contractAddress}</code>.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-3">
							{viewState ? (
								<div className="space-y-2">
									<div>
										<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
											Payout amount
										</p>
										<div className={codeBlockClass}>
											{formatEther(viewState.payoutAmount)} ETH
										</div>
									</div>
									<div>
										<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
											DBB verifying key
										</p>
										<div className={codeBlockClass}>
											{viewState.dbbVerifyingKey}
										</div>
									</div>
									<div>
										<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
											Pays out for
										</p>
										<div className={codeBlockClass}>
											{viewState.candidateName ??
												"(candidate lookup failed -- see message limbs below)"}
										</div>
									</div>
									<div>
										<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
											Accepted message (x, y limbs)
										</p>
										<div className={codeBlockClass}>
											x: {viewState.message.x.join(", ")}
											<br />
											y: {viewState.message.y.join(", ")}
										</div>
									</div>
									<div>
										<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
											Election hash (informational only)
										</p>
										<div className={codeBlockClass}>
											{viewState.electionHash}
										</div>
									</div>
								</div>
							) : (
								<p className="text-sm text-slate-500 dark:text-slate-400">
									Loading…
								</p>
							)}
						</CardContent>
					</Card>
				)}

				{contractAddress && (
					<Card>
						<CardHeader>
							<CardTitle>Prove &amp; Claim</CardTitle>
							<CardDescription>
								Paste the Cast Tracker and Ballot Randomizer r_s from the{" "}
								<a href="/election" className="underline">
									Election page
								</a>
								's "Sell Your Vote" card (shown after casting a real ballot).
								Fetches that ballot's public fields, then proves entirely in
								this browser -- your randomizer is never sent anywhere -- before
								submitting the proof to <code>claimPayout</code>.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-3">
							<div className="space-y-1">
								<label
									htmlFor="cast-tracker"
									className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400"
								>
									Cast Tracker
								</label>
								<input
									id="cast-tracker"
									type="text"
									value={castTracker}
									onChange={(e) => setCastTracker(e.target.value)}
									placeholder="Paste the cast tracker…"
									className="w-full p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
								/>
							</div>
							<div className="space-y-1">
								<label
									htmlFor="randomizer"
									className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400"
								>
									Ballot Randomizer r_s
								</label>
								<input
									id="randomizer"
									type="text"
									value={randomizerB64}
									onChange={(e) => setRandomizerB64(e.target.value)}
									placeholder="Paste the ballot randomizer…"
									className="w-full p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
								/>
							</div>
							<Button
								variant="outline"
								onClick={runProve}
								disabled={
									proving || !castTracker || !randomizerB64 || !viewState
								}
								className="w-full"
							>
								{proving && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
								Prove
							</Button>
							{proof && (
								<div className="space-y-2">
									<div>
										<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
											Nullifier
										</p>
										<div className={codeBlockClass}>{proof.nullifier}</div>
									</div>
									<div>
										<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
											Proof
										</p>
										<div className={codeBlockClass}>
											{proof.proof.length} hex chars
										</div>
									</div>
								</div>
							)}
							<Button
								onClick={runClaim}
								disabled={!proof || claiming}
								className="w-full"
							>
								{claiming && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
								Claim payout
							</Button>
						</CardContent>
					</Card>
				)}

				{statusMessage && (
					<p className="text-sm text-center text-slate-600 dark:text-slate-400 break-all">
						{statusMessage}
					</p>
				)}
			</div>
		</main>
	);
}
