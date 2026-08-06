import { Loader2 } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
	createPublicClient,
	createTestClient,
	createWalletClient,
	encodePacked,
	formatEther,
	type Hex,
	http,
	keccak256,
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
	ballotPayoutBytecode,
	type Candidate,
	codeBlockClass,
	DEFAULT_RPC_URL,
	describeError,
	type ElectionSpec,
	groth16VerifierAbi,
	groth16VerifierBytecode,
	hexVkToArgs,
	loadContractAddress,
	loadOrCreatePrivateKey,
	PROVER_URL,
	saveCandidateId,
	saveContractAddress,
	SERVICES_URL,
	type SetupResponse,
} from "~/lib/ballot-payout";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Deploy Contract | Vote Insecure Research" },
		{
			name: "description",
			content: "Deploy the BallotPayout contract to a local anvil node.",
		},
	];
}

const PAYOUT_AMOUNT = parseEther("0.01");

export default function DeployContractPage() {
	const [account, setAccount] = useState<ReturnType<
		typeof privateKeyToAccount
	> | null>(null);
	const [rpcUrl] = useState(DEFAULT_RPC_URL);
	const [balanceWei, setBalanceWei] = useState<bigint | null>(null);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);
	const [deployedAddress, setDeployedAddress] = useState<Hex | null>(null);
	const [deploying, setDeploying] = useState(false);

	const [candidates, setCandidates] = useState<Candidate[] | null>(null);
	const [candidatesError, setCandidatesError] = useState<string | null>(null);
	const [selectedCandidateId, setSelectedCandidateId] = useState<string>("");

	useEffect(() => {
		setAccount(privateKeyToAccount(loadOrCreatePrivateKey()));
		setDeployedAddress(loadContractAddress());
	}, []);

	useEffect(() => {
		fetch(`${SERVICES_URL}/authority/election`)
			.then((res) => {
				if (!res.ok) throw new Error(`HTTP ${res.status}`);
				return res.json() as Promise<ElectionSpec>;
			})
			.then((election) => {
				setCandidates(election.candidates);
				if (election.candidates.length > 0) {
					setSelectedCandidateId(election.candidates[0].id);
				}
			})
			.catch((e) => setCandidatesError(describeError(e)));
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

	// Auto-funds the burner signer via `anvil_setBalance` -- no button, no
	// user action needed. This key only ever exists to pay gas and fund the
	// contract on a local anvil node, so there's no reason to gate topping
	// it up behind a click: a fixed 1 ETH balance (the previous manual
	// button's amount) wasn't enough to both deploy two contracts *and*
	// fund BallotPayout with 1 ETH out of the same balance, which is what
	// caused "total cost exceeds balance" errors funding the contract.
	useEffect(() => {
		if (!account) return;
		testClient
			.setBalance({ address: account.address, value: parseEther("10") })
			.then(refreshBalance)
			.catch((e) => setStatusMessage(`Auto-funding signer failed: ${describeError(e)}`));
	}, [account, testClient, refreshBalance]);

	const runDeploy = async () => {
		if (!walletClient || !selectedCandidateId) return;
		setDeploying(true);
		try {
			setStatusMessage(
				"Preparing circuit for this candidate (real Groth16 setup, ~1-2 min the first time)…",
			);
			const setupRes = await fetch(`${PROVER_URL}/setup`, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ candidate_id: selectedCandidateId }),
			});
			if (!setupRes.ok) {
				const body = await setupRes.json().catch(() => ({}));
				throw new Error(body.error ?? `HTTP ${setupRes.status}`);
			}
			const setup: SetupResponse = await setupRes.json();

			setStatusMessage("Deploying Groth16Verifier…");
			const verifierHash = await walletClient.deployContract({
				abi: groth16VerifierAbi,
				bytecode: groth16VerifierBytecode,
				args: [hexVkToArgs(setup.vk)],
			});
			const verifierReceipt = await publicClient.waitForTransactionReceipt({
				hash: verifierHash,
			});
			if (!verifierReceipt.contractAddress) {
				throw new Error("Groth16Verifier receipt had no contractAddress");
			}

			// `election_hash_hex` is 64 bytes (SHA3-512), which doesn't fit a
			// `bytes32` constructor arg directly -- compress it the same way
			// the old fixed-demo-constant flow did: `keccak256` of the raw
			// bytes. Informational only either way (see BallotPayout.sol).
			const electionHash = keccak256(
				encodePacked(["bytes"], [setup.election_hash_hex]),
			);

			setStatusMessage("Deploying BallotPayout…");
			const hash = await walletClient.deployContract({
				abi: ballotPayoutAbi,
				bytecode: ballotPayoutBytecode,
				args: [
					verifierReceipt.contractAddress,
					PAYOUT_AMOUNT,
					setup.dbb_verifying_key_hex,
					setup.message_hex,
					electionHash,
				],
			});
			const receipt = await publicClient.waitForTransactionReceipt({ hash });
			if (!receipt.contractAddress) {
				throw new Error("BallotPayout receipt had no contractAddress");
			}
			saveContractAddress(receipt.contractAddress);
			saveCandidateId(selectedCandidateId);
			setDeployedAddress(receipt.contractAddress);
			setStatusMessage(
				`Deployed, paying out for ${setup.candidate_name}. Fund it, then go to Sell Vote to claim a payout.`,
			);
			await refreshBalance();
		} catch (e) {
			setStatusMessage(`Deploy failed: ${describeError(e)}`);
		} finally {
			setDeploying(false);
		}
	};

	const addFundsToContract = async () => {
		if (!walletClient || !deployedAddress) return;
		setStatusMessage("Adding 1 ETH to the contract…");
		try {
			const hash = await walletClient.sendTransaction({
				to: deployedAddress,
				value: parseEther("1"),
			});
			await publicClient.waitForTransactionReceipt({ hash });
			setStatusMessage("Added 1 ETH to the contract.");
			await refreshBalance();
		} catch (e) {
			setStatusMessage(`Adding funds to the contract failed: ${describeError(e)}`);
		}
	};

	return (
		<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex flex-col px-6 py-10">
			<div className="w-full max-w-2xl mx-auto space-y-6">
				<header className="text-center">
					<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
						Deploy Contract
					</h1>
					<p className="text-slate-600 dark:text-slate-400">
						Deploys a fresh <code>Groth16Verifier</code> (set up for the
						candidate you choose below) and a <code>BallotPayout</code>{" "}
						contract referencing it, to a local anvil node.
					</p>
				</header>

				<Card>
					<CardHeader>
						<CardTitle>Local Signer</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser - not a real
							wallet. Automatically funded via <code>anvil_setBalance</code> on
							a local anvil node, no action needed.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						{account && <div className={codeBlockClass}>{account.address}</div>}
						<span className="text-sm text-slate-500 dark:text-slate-400">
							Balance:{" "}
							{balanceWei === null ? "…" : `${formatEther(balanceWei)} ETH`}
						</span>
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle>Preferred Candidate</CardTitle>
						<CardDescription>
							Fetched from the real election spec (
							<code>{SERVICES_URL}/authority/election</code>). The deployed
							contract pays out only for whichever candidate you pick here --
							choosing one triggers a real, candidate-specific Groth16 setup
							server-side.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						{candidatesError && (
							<p className="text-sm text-red-600 dark:text-red-400">
								Failed to load candidates: {candidatesError}
							</p>
						)}
						{!candidates && !candidatesError && (
							<p className="text-sm text-slate-500 dark:text-slate-400">
								Loading candidates…
							</p>
						)}
						{candidates && (
							<select
								value={selectedCandidateId}
								onChange={(e) => setSelectedCandidateId(e.target.value)}
								className="w-full p-3 bg-slate-100 dark:bg-slate-800 rounded-lg text-sm border border-slate-200 dark:border-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
							>
								{candidates.map((c) => (
									<option key={c.id} value={c.id}>
										{c.name}
									</option>
								))}
							</select>
						)}
						{candidates &&
							candidates.find((c) => c.id === selectedCandidateId) && (
								<p className="text-sm text-slate-500 dark:text-slate-400">
									{
										candidates.find((c) => c.id === selectedCandidateId)
											?.description
									}
								</p>
							)}
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle>Deploy</CardTitle>
						<CardDescription>
							Deploys with <code>payoutAmount = 0.01 ETH</code>. Deploying
							again overwrites the address the Sell Vote page uses.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<Button
							onClick={runDeploy}
							disabled={deploying || !selectedCandidateId}
							className="w-full"
						>
							{deploying && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
							Deploy BallotPayout
						</Button>
						{deployedAddress && (
							<div className="space-y-2">
								<div>
									<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
										Deployed address
									</p>
									<div className={codeBlockClass}>{deployedAddress}</div>
								</div>
								<Button
									variant="outline"
									onClick={addFundsToContract}
									className="w-full"
								>
									Add 1 ETH to contract
								</Button>
							</div>
						)}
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
