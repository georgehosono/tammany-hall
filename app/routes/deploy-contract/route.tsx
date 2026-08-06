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
	ballotPayoutHonkAbi,
	ballotPayoutHonkBytecode,
	codeBlockClass,
	DEFAULT_RPC_URL,
	describeError,
	honkVerifierAbi,
	linkHonkVerifierBytecode,
	loadContractAddress,
	loadOrCreatePrivateKey,
	NOIR_ACCEPTED_MESSAGE,
	NOIR_DBB_VERIFYING_KEY,
	NOIR_ELECTION_HASH_HI,
	NOIR_ELECTION_HASH_LO,
	relationsLibAbi,
	relationsLibBytecode,
	saveContractAddress,
	zkTranscriptLibAbi,
	zkTranscriptLibBytecode,
} from "~/lib/ballot-payout";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Deploy Contract | Vote Insecure Research" },
		{
			name: "description",
			content: "Deploy the BallotPayoutHonk contract to a local anvil node.",
		},
	];
}

const PAYOUT_AMOUNT = parseEther("0.01");
const ELECTION_HASH = keccak256(
	encodePacked(
		["bytes32", "bytes32"],
		[NOIR_ELECTION_HASH_HI, NOIR_ELECTION_HASH_LO],
	),
);

export default function DeployContractPage() {
	const [account, setAccount] = useState<ReturnType<
		typeof privateKeyToAccount
	> | null>(null);
	const [rpcUrl] = useState(DEFAULT_RPC_URL);
	const [balanceWei, setBalanceWei] = useState<bigint | null>(null);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);
	const [deployedAddress, setDeployedAddress] = useState<Hex | null>(null);
	const [deploying, setDeploying] = useState(false);

	useEffect(() => {
		setAccount(privateKeyToAccount(loadOrCreatePrivateKey()));
		setDeployedAddress(loadContractAddress());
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

	// Auto-funds the burner signer via `anvil_setBalance` -- no button, no
	// user action needed. This key only ever exists to pay gas and fund the
	// contract on a local anvil node.
	useEffect(() => {
		if (!account) return;
		testClient
			.setBalance({ address: account.address, value: parseEther("10") })
			.then(refreshBalance)
			.catch((e) =>
				setStatusMessage(`Auto-funding signer failed: ${describeError(e)}`),
			);
	}, [account, testClient, refreshBalance]);

	const deployContract = async (
		abi: unknown[],
		bytecode: Hex,
		args: readonly unknown[] = [],
	) => {
		if (!walletClient) throw new Error("no wallet client");
		// biome-ignore lint/suspicious/noExplicitAny: bytecode/abi pairs are read from build artifacts, not user input.
		const hash = await walletClient.deployContract({
			abi: abi as any,
			bytecode,
			args: args as any,
		});
		const receipt = await publicClient.waitForTransactionReceipt({ hash });
		if (!receipt.contractAddress) {
			throw new Error("deployment receipt had no contractAddress");
		}
		return receipt.contractAddress;
	};

	const runDeploy = async () => {
		if (!walletClient) return;
		setDeploying(true);
		try {
			// `HonkVerifier` calls into two external libraries -- deploy them
			// first, then link their addresses into its bytecode (see
			// `linkHonkVerifierBytecode`'s docs).
			setStatusMessage("Deploying RelationsLib…");
			const relationsLibAddress = await deployContract(
				relationsLibAbi,
				relationsLibBytecode,
			);

			setStatusMessage("Deploying ZKTranscriptLib…");
			const zkTranscriptLibAddress = await deployContract(
				zkTranscriptLibAbi,
				zkTranscriptLibBytecode,
			);

			setStatusMessage("Deploying HonkVerifier…");
			const verifierAddress = await deployContract(
				honkVerifierAbi,
				linkHonkVerifierBytecode(relationsLibAddress, zkTranscriptLibAddress),
			);

			setStatusMessage("Deploying BallotPayoutHonk…");
			const payoutAddress = await deployContract(
				ballotPayoutHonkAbi,
				ballotPayoutHonkBytecode,
				[
					verifierAddress,
					PAYOUT_AMOUNT,
					NOIR_DBB_VERIFYING_KEY,
					NOIR_ACCEPTED_MESSAGE,
					ELECTION_HASH,
				],
			);

			saveContractAddress(payoutAddress);
			setDeployedAddress(payoutAddress);
			setStatusMessage(
				"Deployed. Fund it, then go to Sell Vote to claim a payout.",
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
						Deploys a fresh <code>HonkVerifier</code> (Noir/UltraHonk) and a{" "}
						<code>BallotPayoutHonk</code> contract referencing it, to a local
						anvil node. Proving happens entirely in your browser -- see the
						Sell Vote page.
					</p>
				</header>

				<Card>
					<CardHeader>
						<CardTitle>Local Signer</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser - not a real
							wallet. Automatically funded via <code>anvil_setBalance</code>{" "}
							on a local anvil node, no action needed.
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
						<CardTitle>Deploy</CardTitle>
						<CardDescription>
							Deploys with <code>payoutAmount = 0.01 ETH</code> against this
							demo's fixed election constants (the Noir circuit doesn't yet
							support per-candidate setup the way the arkworks/Groth16 path
							does). Deploying again overwrites the address the Sell Vote page
							uses.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<Button onClick={runDeploy} disabled={deploying} className="w-full">
							{deploying && <Loader2 className="w-4 h-4 mr-2 animate-spin" />}
							Deploy BallotPayoutHonk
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
