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
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";

import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import ballotPayoutArtifact from "../../../contracts/out/BallotPayout.sol/BallotPayout.json";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Ballot Payout | Vote Insecure Research" },
		{
			name: "description",
			content:
				"Prove a real ballot-cast bulletin server-side and claim a payout from the on-chain BallotPayout contract.",
		},
	];
}

const ballotPayoutAbi = ballotPayoutArtifact.abi;

const PRIVATE_KEY_STORAGE_KEY = "ballot-payout-demo-key";
const DEFAULT_RPC_URL = "http://127.0.0.1:8545";
const SERVICES_URL = "http://localhost:3001";
// anvil account[0]'s first CREATE -- deterministic given a fresh chain and
// `forge script script/Deploy.s.sol --broadcast` as the very first
// transaction against it. Needs updating by hand if the deploy
// sequence/account changes; not worth a discovery mechanism for a
// local-anvil-only demo.
const CONTRACT_ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3" as const;

function loadOrCreatePrivateKey(): Hex {
	const stored = localStorage.getItem(PRIVATE_KEY_STORAGE_KEY);
	if (stored && /^0x[0-9a-fA-F]{64}$/.test(stored)) {
		return stored as Hex;
	}
	const key = generatePrivateKey();
	localStorage.setItem(PRIVATE_KEY_STORAGE_KEY, key);
	return key;
}

// viem's `BaseError` decodes reverted custom errors (`AlreadyClaimed`,
// `InvalidProof`, `InsufficientBalance`, `PayoutFailed`) into a readable
// `shortMessage` automatically, given the ABI -- surfacing that beats a
// generic "execution reverted".
function describeError(e: unknown): string {
	if (e && typeof e === "object" && "shortMessage" in e) {
		return String((e as { shortMessage: unknown }).shortMessage);
	}
	return String(e);
}

const codeBlockClass =
	"p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs break-all";

type ViewState = {
	payoutAmount: bigint;
	dbbVerifyingKey: Hex;
	acceptedMessage: Hex;
	electionHash: Hex;
};

type Proof = { nullifier: bigint; calldata: Hex };

export default function BallotPayoutPage() {
	const [account, setAccount] = useState<ReturnType<
		typeof privateKeyToAccount
	> | null>(null);
	const [rpcUrl] = useState(DEFAULT_RPC_URL);
	const [balanceWei, setBalanceWei] = useState<bigint | null>(null);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);

	const [viewState, setViewState] = useState<ViewState | null>(null);
	const [proof, setProof] = useState<Proof | null>(null);
	const [proving, setProving] = useState(false);
	const [claiming, setClaiming] = useState(false);

	useEffect(() => {
		setAccount(privateKeyToAccount(loadOrCreatePrivateKey()));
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
		try {
			const [payoutAmount, dbbVerifyingKey, acceptedMessage, electionHash] =
				await Promise.all([
					publicClient.readContract({
						address: CONTRACT_ADDRESS,
						abi: ballotPayoutAbi,
						functionName: "payoutAmount",
					}),
					publicClient.readContract({
						address: CONTRACT_ADDRESS,
						abi: ballotPayoutAbi,
						functionName: "dbbVerifyingKey",
					}),
					publicClient.readContract({
						address: CONTRACT_ADDRESS,
						abi: ballotPayoutAbi,
						functionName: "acceptedMessage",
					}),
					publicClient.readContract({
						address: CONTRACT_ADDRESS,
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
	}, [publicClient]);

	useEffect(() => {
		refreshViewState();
	}, [refreshViewState]);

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
		setProving(true);
		setStatusMessage("Proving server-side (real halo2 proof, ~65-70s)…");
		setProof(null);
		try {
			const res = await fetch(`${SERVICES_URL}/prove`, { method: "POST" });
			if (!res.ok) {
				const body = await res.json().catch(() => ({}));
				throw new Error(body.error ?? `HTTP ${res.status}`);
			}
			const body: { nullifier: Hex; calldata: Hex } = await res.json();
			setProof({ nullifier: BigInt(body.nullifier), calldata: body.calldata });
			setStatusMessage("Proof generated. Ready to claim.");
		} catch (e) {
			setStatusMessage(`Proving failed: ${describeError(e)}`);
		} finally {
			setProving(false);
		}
	};

	const runClaim = async () => {
		if (!walletClient || !proof) return;
		setClaiming(true);
		setStatusMessage(null);
		try {
			const { request } = await publicClient.simulateContract({
				account: walletClient.account,
				address: CONTRACT_ADDRESS,
				abi: ballotPayoutAbi,
				functionName: "claimPayout",
				args: [proof.nullifier, proof.calldata],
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
						Ballot Payout
					</h1>
					<p className="text-slate-600 dark:text-slate-400">
						Prove a real ballot-cast bulletin server-side with a halo2 circuit,
						then claim a payout from <code>BallotPayout</code> using the
						resulting proof and nullifier.
					</p>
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
							<code>{CONTRACT_ADDRESS}</code>.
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
							Requests a real proof from <code>services</code>' server-side
							prover (a freshly synthesized-but-real demo ballot-cast bundle
							each time, so repeated runs get distinct nullifiers), then submits
							it to <code>claimPayout</code>.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<Button
							variant="outline"
							onClick={runProve}
							disabled={proving}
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
										Calldata
									</p>
									<div className={codeBlockClass}>{proof.calldata}</div>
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
