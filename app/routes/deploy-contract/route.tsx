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
	codeBlockClass,
	DEFAULT_RPC_URL,
	describeError,
	groth16VerifierAbi,
	groth16VerifierBytecode,
	loadContractAddress,
	loadOrCreatePrivateKey,
	saveContractAddress,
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

// Must match `sell_vote::demo_witness::demo_election_params()`'s actual
// values exactly (real, circuit-enforced constants baked into
// `Groth16Verifier`'s bytecode by `bin/gen_groth16_verifier`) -- same
// constants `contracts/script/Deploy.s.sol` uses, printed by that binary
// each run for exactly this purpose. These are demo values, not pulled from
// any real election-authority key management.
const PAYOUT_AMOUNT = parseEther("0.01");
const DBB_VERIFYING_KEY: Hex =
	"0x2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
const ACCEPTED_MESSAGE: Hex =
	"0x6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919";
// `services`' real `election_hash` (`string_to_election_hash("general-2026")`)
// is 64 bytes (SHA3-512), which doesn't fit a `bytes32` constructor arg --
// these are its two 32-byte halves (also printed by `bin/gen_verifier`).
// `ELECTION_HASH` is `keccak256` of their concatenation: a deterministic
// fingerprint of the real value, not the value itself -- informational
// only either way, see `BallotPayout.sol`'s docs on `electionHash`.
const ELECTION_HASH_HI: Hex =
	"0x100d5a1546a59366b480fbe8a5afb977f53398992cf3f385dda7c50dacfbf48e";
const ELECTION_HASH_LO: Hex =
	"0xa15e0e7fe78c41b2a83d0017198f9cca4c807c21c02ece30ec3eceafbfe2457e";
const ELECTION_HASH = keccak256(
	encodePacked(["bytes32", "bytes32"], [ELECTION_HASH_HI, ELECTION_HASH_LO]),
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

	const runDeploy = async () => {
		if (!walletClient) return;
		setDeploying(true);
		try {
			setStatusMessage("Deploying Groth16Verifier…");
			const verifierHash = await walletClient.deployContract({
				abi: groth16VerifierAbi,
				bytecode: groth16VerifierBytecode,
				args: [],
			});
			const verifierReceipt = await publicClient.waitForTransactionReceipt({
				hash: verifierHash,
			});
			if (!verifierReceipt.contractAddress) {
				throw new Error("Groth16Verifier receipt had no contractAddress");
			}

			setStatusMessage("Deploying BallotPayout…");
			const hash = await walletClient.deployContract({
				abi: ballotPayoutAbi,
				bytecode: ballotPayoutBytecode,
				args: [
					verifierReceipt.contractAddress,
					PAYOUT_AMOUNT,
					DBB_VERIFYING_KEY,
					ACCEPTED_MESSAGE,
					ELECTION_HASH,
				],
			});
			const receipt = await publicClient.waitForTransactionReceipt({ hash });
			if (!receipt.contractAddress) {
				throw new Error("BallotPayout receipt had no contractAddress");
			}
			saveContractAddress(receipt.contractAddress);
			setDeployedAddress(receipt.contractAddress);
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

	const fundContract = async () => {
		if (!walletClient || !deployedAddress) return;
		setStatusMessage("Funding contract with 1 ETH…");
		try {
			const hash = await walletClient.sendTransaction({
				to: deployedAddress,
				value: parseEther("1"),
			});
			await publicClient.waitForTransactionReceipt({ hash });
			setStatusMessage("Contract funded with 1 ETH.");
			await refreshBalance();
		} catch (e) {
			setStatusMessage(`Funding contract failed: ${describeError(e)}`);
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
						Deploys a fresh <code>Groth16Verifier</code> (baked with this demo's
						real verifying key) and a <code>BallotPayout</code> contract
						referencing it, to a local anvil node.
					</p>
				</header>

				<Card>
					<CardHeader>
						<CardTitle>Local Signer</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser - not a real
							wallet. Fund it against a local anvil node before deploying (gas
							only).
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
						<CardTitle>Deploy</CardTitle>
						<CardDescription>
							Deploys with <code>payoutAmount = 0.01 ETH</code> and this demo's
							fixed DBB/election constants. Deploying again overwrites the
							address the Sell Vote page uses.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<Button onClick={runDeploy} disabled={deploying} className="w-full">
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
									onClick={fundContract}
									className="w-full"
								>
									Fund contract with 1 ETH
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
