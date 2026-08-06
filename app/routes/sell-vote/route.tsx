import { Loader2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
	createPublicClient,
	createTestClient,
	createWalletClient,
	formatEther,
	type Hex,
	http,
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
	ballotPayoutAbi,
	codeBlockClass,
	DEFAULT_RPC_URL,
	describeError,
	loadContractAddress,
	loadOrCreatePrivateKey,
	PROVER_URL,
} from "~/lib/ballot-payout";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Sell Your Vote | Vote Insecure Research" },
		{
			name: "description",
			content:
				"Prove a real ballot-cast bulletin server-side and claim a payout from the on-chain BallotPayout contract.",
		},
	];
}

type ViewState = {
	payoutAmount: bigint;
	dbbVerifyingKey: Hex;
	acceptedMessage: Hex;
	electionHash: Hex;
};

// Matches `prover_server`'s `GET /candidate-for-message` response.
type CandidateInfo = {
	candidate_id: string;
	candidate_name: string;
};

// Matches `sell_vote::arkworks_prove::ProveOutput` and
// `BallotPayout.claimPayout`'s four arguments directly -- a structured
// proof, not an opaque blob (see the migration plan on why).
type Proof = {
	nullifier: bigint;
	a: readonly [bigint, bigint];
	b: readonly [readonly [bigint, bigint], readonly [bigint, bigint]];
	c: readonly [bigint, bigint];
};

export default function SellVotePage() {
	const [contractAddress, setContractAddress] = useState<Hex | null>(null);
	const [account, setAccount] = useState<ReturnType<
		typeof privateKeyToAccount
	> | null>(null);
	const [rpcUrl] = useState(DEFAULT_RPC_URL);
	const [balanceWei, setBalanceWei] = useState<bigint | null>(null);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);

	const [viewState, setViewState] = useState<ViewState | null>(null);
	const [candidateInfo, setCandidateInfo] = useState<CandidateInfo | null>(
		null,
	);
	const [candidateError, setCandidateError] = useState<string | null>(null);
	const [proof, setProof] = useState<Proof | null>(null);
	const [proving, setProving] = useState(false);
	const [claiming, setClaiming] = useState(false);
	// Pasted from the Election page's "Sell Your Vote" card, shown after
	// casting a real ballot: the cast tracker identifies *which* real,
	// DBB-signed ballot to prove against, and the randomizer is that
	// ballot's secret r_s.
	const [castTracker, setCastTracker] = useState("");
	const [randomizerB64, setRandomizerB64] = useState("");

	useEffect(() => {
		setAccount(privateKeyToAccount(loadOrCreatePrivateKey()));
		setContractAddress(loadContractAddress());
	}, []);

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

	const refreshViewState = useCallback(async () => {
		if (!contractAddress) return;
		try {
			const [payoutAmount, dbbVerifyingKey, acceptedMessage, electionHash] =
				await Promise.all([
					publicClient.readContract({
						address: contractAddress,
						abi: ballotPayoutAbi,
						functionName: "payoutAmount",
					}),
					publicClient.readContract({
						address: contractAddress,
						abi: ballotPayoutAbi,
						functionName: "dbbVerifyingKey",
					}),
					publicClient.readContract({
						address: contractAddress,
						abi: ballotPayoutAbi,
						functionName: "acceptedMessage",
					}),
					publicClient.readContract({
						address: contractAddress,
						abi: ballotPayoutAbi,
						functionName: "electionHash",
					}),
				]);
			setViewState({
				payoutAmount: payoutAmount as bigint,
				dbbVerifyingKey: dbbVerifyingKey as Hex,
				acceptedMessage: acceptedMessage as Hex,
				electionHash: electionHash as Hex,
			});
		} catch (e) {
			setStatusMessage(`Failed to read contract state: ${describeError(e)}`);
		}
	}, [publicClient, contractAddress]);

	useEffect(() => {
		refreshViewState();
	}, [refreshViewState]);

	// Resolves the contract's on-chain `acceptedMessage` to a human candidate
	// name by asking the prover server to recompute every real candidate's
	// message point and find the match -- no separate off-chain state to
	// keep in sync, just the same deterministic encoding `/setup` used.
	useEffect(() => {
		if (!viewState) return;
		setCandidateInfo(null);
		setCandidateError(null);
		fetch(
			`${PROVER_URL}/candidate-for-message?message_hex=${viewState.acceptedMessage}`,
		)
			.then(async (res) => {
				if (!res.ok) {
					const body = await res.json().catch(() => ({}));
					throw new Error(body.error ?? `HTTP ${res.status}`);
				}
				return res.json() as Promise<CandidateInfo>;
			})
			.then(setCandidateInfo)
			.catch((e) => setCandidateError(describeError(e)));
	}, [viewState]);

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
		if (!castTracker || !randomizerB64 || !candidateInfo) return;
		setProving(true);
		setStatusMessage(
			"Proving server-side against your real cast ballot (~1 min)…",
		);
		setProof(null);
		try {
			const res = await fetch(`${PROVER_URL}/prove`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({
					cast_tracker: castTracker,
					randomizer_b64: randomizerB64,
					candidate_id: candidateInfo.candidate_id,
				}),
			});
			if (!res.ok) {
				const body = await res.json().catch(() => ({}));
				throw new Error(body.error ?? `HTTP ${res.status}`);
			}
			const body: {
				nullifier: Hex;
				a: [Hex, Hex];
				b: [[Hex, Hex], [Hex, Hex]];
				c: [Hex, Hex];
			} = await res.json();
			setProof({
				nullifier: BigInt(body.nullifier),
				a: [BigInt(body.a[0]), BigInt(body.a[1])],
				b: [
					[BigInt(body.b[0][0]), BigInt(body.b[0][1])],
					[BigInt(body.b[1][0]), BigInt(body.b[1][1])],
				],
				c: [BigInt(body.c[0]), BigInt(body.c[1])],
			});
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
				abi: ballotPayoutAbi,
				functionName: "claimPayout",
				args: [proof.nullifier, proof.a, proof.b, proof.c],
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

	if (!contractAddress) {
		return (
			<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex flex-col px-6 py-10">
				<div className="w-full max-w-2xl mx-auto space-y-6">
					<header className="text-center">
						<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
							Sell Your Vote
						</h1>
					</header>
					<Card>
						<CardContent className="py-10 text-center space-y-4">
							<p className="text-slate-600 dark:text-slate-400">
								No contract deployed yet in this browser.
							</p>
							<Button asChild>
								<a href="/deploy-contract">Go to Deploy Contract</a>
							</Button>
						</CardContent>
					</Card>
				</div>
			</main>
		);
	}

	return (
		<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex flex-col px-6 py-10">
			<div className="w-full max-w-2xl mx-auto space-y-6">
				<header className="text-center">
					<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
						Sell Your Vote
					</h1>
					<p className="text-slate-600 dark:text-slate-400">
						Prove a real ballot-cast bulletin server-side with an
						arkworks/Groth16 circuit, then claim a payout from{" "}
						<code>BallotPayout</code> using the resulting proof and nullifier.
					</p>
					{candidateInfo && (
						<p className="mt-3 text-lg font-semibold text-slate-900 dark:text-slate-50">
							You get paid for: {candidateInfo.candidate_name}
						</p>
					)}
					{candidateError && (
						<p className="mt-3 text-sm text-red-600 dark:text-red-400">
							Could not determine which candidate this contract pays out for:{" "}
							{candidateError}
						</p>
					)}
				</header>

				<Card>
					<CardHeader>
						<CardTitle>Local Signer</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser - not a real
							wallet. Fund it against a local anvil node before claiming (gas
							only; the payout itself comes from the contract's own balance).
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

				<Card>
					<CardHeader>
						<CardTitle>Contract State</CardTitle>
						<CardDescription>
							Read directly from the deployed <code>BallotPayout</code> at{" "}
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
										Pays out for
									</p>
									<div className={codeBlockClass}>
										{candidateInfo?.candidate_name ??
											(candidateError ? "unknown candidate" : "Resolving…")}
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
										Accepted message
									</p>
									<div className={codeBlockClass}>
										{viewState.acceptedMessage}
									</div>
								</div>
								<div>
									<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
										Election hash (informational only)
									</p>
									<div className={codeBlockClass}>{viewState.electionHash}</div>
								</div>
							</div>
						) : (
							<p className="text-sm text-slate-500 dark:text-slate-400">
								Loading…
							</p>
						)}
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle>Prove &amp; Claim</CardTitle>
						<CardDescription>
							Paste the Cast Tracker and Ballot Randomizer r_s from the{" "}
							<a href="/election" className="underline">
								Election page
							</a>
							's "Sell Your Vote" card (shown after casting a real ballot).
							Requests a real proof against that specific ballot from the
							standalone prover server, then submits it to{" "}
							<code>claimPayout</code>.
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
								proving || !castTracker || !randomizerB64 || !candidateInfo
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
									<div className={codeBlockClass}>
										{proof.nullifier.toString()}
									</div>
								</div>
								<div>
									<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
										Proof (Groth16 A, B, C)
									</p>
									<div className={codeBlockClass}>
										a = [{proof.a[0].toString()}, {proof.a[1].toString()}]
										<br />b = [[{proof.b[0][0].toString()},{" "}
										{proof.b[0][1].toString()}], [{proof.b[1][0].toString()},{" "}
										{proof.b[1][1].toString()}]]
										<br />c = [{proof.c[0].toString()}, {proof.c[1].toString()}]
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

				{statusMessage && (
					<p className="text-sm text-center text-slate-600 dark:text-slate-400 break-all">
						{statusMessage}
					</p>
				)}
			</div>
		</main>
	);
}
