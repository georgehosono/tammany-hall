import { Loader2 } from "lucide-react";
import { useEffect, useState } from "react";
import {
	encodePacked,
	formatEther,
	type Hex,
	keccak256,
	parseEther,
} from "viem";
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
	ballotPayoutHonkAbi,
	ballotPayoutHonkBytecode,
	codeBlockClass,
	DEFAULT_RPC_URL,
	describeError,
	honkVerifierAbi,
	linkHonkVerifierBytecode,
	loadAddress,
	NOIR_ELECTION_HASH_HI,
	NOIR_ELECTION_HASH_LO,
	relationsLibAbi,
	relationsLibBytecode,
	SERVICES_URL,
	saveAddress,
	zkTranscriptLibAbi,
	zkTranscriptLibBytecode,
} from "~/lib/ballot-payout";
import type { RouteHandle } from "~/lib/surface";
import { useBurnerWallet } from "~/lib/use-burner-wallet";
import type { Route } from "./+types/route";

export const handle = { surface: "buyer" } satisfies RouteHandle;

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Deploy Contract | Vote Insecure Research" },
		{
			name: "description",
			content: "Deploy the BallotPayoutHonk contract to a local anvil node.",
		},
	];
}

// This page's own "last address I deployed" memory, and the storage key for
// its burner signer (see `useBurnerWallet`'s docs for why each page keeps
// its own, separate from Sell Vote's).
const DEPLOYER_PRIVATE_KEY_STORAGE_KEY = "vote-insecure-deployer-key";
const LAST_DEPLOYED_ADDRESS_STORAGE_KEY = "vote-insecure-last-deployed-address";

const PAYOUT_AMOUNT = parseEther("0.01");
const ELECTION_HASH = keccak256(
	encodePacked(
		["bytes32", "bytes32"],
		[NOIR_ELECTION_HASH_HI, NOIR_ELECTION_HASH_LO],
	),
);

type Candidate = { id: string; name: string; description: string };

export default function DeployContractPage() {
	const {
		account,
		balanceWei,
		publicClient,
		testClient,
		walletClient,
		refreshBalance,
	} = useBurnerWallet(DEPLOYER_PRIVATE_KEY_STORAGE_KEY, DEFAULT_RPC_URL);
	const [statusMessage, setStatusMessage] = useState<string | null>(null);
	const [deployedAddress, setDeployedAddress] = useState<Hex | null>(null);
	const [deploying, setDeploying] = useState(false);

	// The real election's candidates, fetched from `services` for the
	// picker below -- `message` (see `runDeploy`) is a deterministic
	// function of the election and chosen candidate alone, computed
	// entirely client-side by `votesecure-js`, no server round-trip needed.
	const [electionJson, setElectionJson] = useState<string | null>(null);
	const [candidates, setCandidates] = useState<Candidate[]>([]);
	const [selectedCandidateId, setSelectedCandidateId] = useState("");
	const [deployedCandidateName, setDeployedCandidateName] = useState<
		string | null
	>(null);

	useEffect(() => {
		setDeployedAddress(loadAddress(LAST_DEPLOYED_ADDRESS_STORAGE_KEY));
	}, []);

	useEffect(() => {
		fetch(`${SERVICES_URL}/authority/election`)
			.then((r) => r.text())
			.then((text) => {
				setElectionJson(text);
				const election = JSON.parse(text) as { candidates: Candidate[] };
				setCandidates(election.candidates);
				setSelectedCandidateId(
					(prev) => prev || election.candidates[0]?.id || "",
				);
			})
			.catch((e) =>
				setStatusMessage(`Failed to fetch the election: ${describeError(e)}`),
			);
	}, []);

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
		const hash = await walletClient.deployContract({
			// biome-ignore lint/suspicious/noExplicitAny: bytecode/abi pairs are read from build artifacts, not user input.
			abi: abi as any,
			bytecode,
			// biome-ignore lint/suspicious/noExplicitAny: bytecode/abi pairs are read from build artifacts, not user input.
			args: args as any,
		});
		const receipt = await publicClient.waitForTransactionReceipt({ hash });
		if (!receipt.contractAddress) {
			throw new Error("deployment receipt had no contractAddress");
		}
		return receipt.contractAddress;
	};

	const runDeploy = async () => {
		if (!walletClient || !electionJson || !selectedCandidateId) return;
		setDeploying(true);
		setDeployedCandidateName(null);
		try {
			// The circuit's `message` public input, real and per-candidate --
			// a deterministic function of the election and chosen candidate
			// alone (see `votesecure-js`'s `candidate_message_point`), computed
			// entirely client-side, no server round-trip needed. `dbb_pubkey`/
			// `election_pubkey` (also real circuit public inputs now, not
			// compile-time constants -- see `main.nr`'s docs) come from this
			// same election JSON via `election_crypto_point_limbs`: `services`
			// already publishes its real `dbb_verifying_key`/
			// `election_public_key` here, so there's nothing to hardcode.
			setStatusMessage("Computing the candidate's message point…");
			const {
				default: initVotesecure,
				candidate_message_point,
				election_crypto_point_limbs,
			} = await import("votesecure-js");
			await initVotesecure();
			const point = candidate_message_point(electionJson, selectedCandidateId);
			const messageX = point.x.map(BigInt) as [bigint, bigint, bigint];
			const messageY = point.y.map(BigInt) as [bigint, bigint, bigint];
			const cryptoLimbs = election_crypto_point_limbs(electionJson);
			const dbbPubkeyX = cryptoLimbs.dbb_pubkey_x.map(BigInt) as [
				bigint,
				bigint,
				bigint,
			];
			const dbbPubkeyY = cryptoLimbs.dbb_pubkey_y.map(BigInt) as [
				bigint,
				bigint,
				bigint,
			];
			const electionPubkeyX = cryptoLimbs.election_pubkey_x.map(BigInt) as [
				bigint,
				bigint,
				bigint,
			];
			const electionPubkeyY = cryptoLimbs.election_pubkey_y.map(BigInt) as [
				bigint,
				bigint,
				bigint,
			];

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
					dbbPubkeyX,
					dbbPubkeyY,
					electionPubkeyX,
					electionPubkeyY,
					messageX,
					messageY,
					ELECTION_HASH,
				],
			);

			saveAddress(LAST_DEPLOYED_ADDRESS_STORAGE_KEY, payoutAddress);
			setDeployedAddress(payoutAddress);
			setDeployedCandidateName(
				candidates.find((c) => c.id === selectedCandidateId)?.name ??
					selectedCandidateId,
			);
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
			setStatusMessage(
				`Adding funds to the contract failed: ${describeError(e)}`,
			);
		}
	};

	return (
		<BuyerPage caseNote="Contract shop">
			<div className="space-y-5">
				<div>
					<h1 className="vi-display text-4xl leading-tight">Deploy Contract</h1>
					<p className="mt-3 text-[13px] leading-relaxed text-muted-foreground">
						One payout address per candidate. Deploys a fresh{" "}
						<code>HonkVerifier</code> and a <code>BallotPayoutHonk</code> pinned
						to the candidate you pick, on a local anvil node. Fund it, hand the
						address to your sellers.
					</p>
				</div>

				<Card>
					<CardHeader>
						<CardTitle className="text-base">
							Burner signer — auto-funded
						</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser — not a real
							wallet. Funded via <code>anvil_setBalance</code>, no action
							needed.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						{account && <div className={codeBlockClass}>{account.address}</div>}
						<span className="text-sm text-muted-foreground">
							Balance:{" "}
							{balanceWei === null ? "…" : `${formatEther(balanceWei)} ETH`}
						</span>
					</CardContent>
				</Card>

				<Card>
					<CardHeader>
						<CardTitle className="text-base">Deploy</CardTitle>
						<CardDescription>
							<code>payoutAmount = 0.01 ETH</code>, paying out for whichever
							candidate you pick. Copy the deployed address into Sell Your Vote
							yourself.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3">
						<div className="space-y-1.5">
							<label
								htmlFor="candidate"
								className="font-mono text-[10px] font-bold uppercase tracking-[0.13em] text-muted-foreground"
							>
								Candidate
							</label>
							<select
								id="candidate"
								value={selectedCandidateId}
								onChange={(e) => setSelectedCandidateId(e.target.value)}
								disabled={candidates.length === 0}
								className="w-full rounded-[2px] border border-foreground bg-white p-3 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
							>
								{candidates.length === 0 && <option>Loading…</option>}
								{candidates.map((c) => (
									<option key={c.id} value={c.id}>
										{c.name}
									</option>
								))}
							</select>
						</div>
						<Button
							onClick={runDeploy}
							disabled={deploying || !electionJson || !selectedCandidateId}
							className="w-full"
						>
							{deploying && <Loader2 className="mr-2 size-4 animate-spin" />}
							Deploy BallotPayoutHonk
						</Button>
						{deployedAddress && (
							<div
								className="space-y-2 p-3"
								style={{ background: "var(--vi-inset)" }}
							>
								{deployedCandidateName && (
									<div>
										<p className="mb-1 font-mono text-[10px] font-bold uppercase tracking-[0.13em] text-muted-foreground">
											Pays out for
										</p>
										<p className="font-mono text-xs text-primary">
											{deployedCandidateName}
										</p>
									</div>
								)}
								<div>
									<p className="mb-1 font-mono text-[10px] font-bold uppercase tracking-[0.13em] text-muted-foreground">
										Deployed address
									</p>
									<p className="font-mono text-[11px] break-all text-muted-foreground">
										{deployedAddress}
									</p>
								</div>
							</div>
						)}
						{deployedAddress && (
							<Button
								variant="outline"
								onClick={addFundsToContract}
								className="w-full"
							>
								Add 1 ETH to contract
							</Button>
						)}
					</CardContent>
				</Card>

				{statusMessage && (
					<p className="break-all text-center font-mono text-xs text-muted-foreground">
						{statusMessage}
					</p>
				)}
			</div>
		</BuyerPage>
	);
}
