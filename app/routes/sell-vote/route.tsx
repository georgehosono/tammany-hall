import { AlertTriangle, Loader2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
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
	ballotPayoutHonkAbi,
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
	proveBallotCast,
} from "~/lib/noir-prove";
import { encodePointLimbs } from "~/lib/point-encoding";
import type { RouteHandle } from "~/lib/surface";
import { useBurnerWallet } from "~/lib/use-burner-wallet";
import type { Route } from "./+types/route";

export const handle = { surface: "buyer" } satisfies RouteHandle;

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

type ViewState = BallotPayoutView & {
	/** Looked up by trying every real candidate's computed `message` against
	 * this contract's -- best-effort only (see `refreshViewState`), null
	 * while loading or if no match was found. */
	candidateName: string | null;
};

// This page's own signer and "last address I typed in" memory --
// deliberately not the same key as Deploy Contract's (see
// `loadOrCreatePrivateKey`'s docs in `lib/ballot-payout.ts`). This page must
// work for someone who never visited that one: they paste in whatever
// BallotPayoutHonk address they were given and read its state directly from
// chain, they don't inherit anything from another page's storage.
const SELL_VOTE_PRIVATE_KEY_STORAGE_KEY = "vote-insecure-sell-vote-key";
const LAST_ENTERED_CONTRACT_ADDRESS_STORAGE_KEY =
	"vote-insecure-sell-vote-last-contract";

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
	const [claiming, setClaiming] = useState(false);
	// Pasted from the Election page's "Sell Your Vote" card, shown after
	// casting a real ballot: the cast tracker identifies *which* real,
	// DBB-signed ballot to prove against, and the randomizer is that
	// ballot's secret r_s -- used only locally, in the browser, to prove.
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
		if (!castTracker || !randomizerB64 || !viewState || !account) return;
		setProving(true);
		setStatusMessage("Fetching the cast ballot's public fields…");
		setProof(null);
		try {
			const publicFields = await fetchAndDecodePublicFields(
				SERVICES_URL,
				castTracker,
			);

			setStatusMessage("Proving in your browser (nothing is sent anywhere)…");
			// `message`/`dbbPubkey`/`electionPubkey` all come straight from the
			// contract's own state (read in `refreshViewState`), not recomputed
			// here -- these are the exact values this specific deployment
			// checks a claim against, whatever they are (see
			// `BallotPayoutHonk.sol`'s docs for why `dbbPubkey`/
			// `electionPubkey` are checks at all now). `account.address` binds
			// the payout to this page's signer: the proof is only ever valid
			// for this exact address, and `claimPayout` pays that address
			// regardless of who submits the transaction, so a copied,
			// resubmitted claim can't be redirected.
			const claimData = await proveBallotCast(
				publicFields,
				randomizerB64,
				viewState.message,
				viewState.dbbPubkey,
				viewState.electionPubkey,
				account.address,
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

	const fieldClass =
		"w-full rounded-[2px] border border-foreground bg-white p-3 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-ring";
	const microLabel =
		"mb-1 font-mono text-[10px] font-bold uppercase tracking-[0.13em] text-muted-foreground";

	return (
		<BuyerPage caseNote="Settlement desk">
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
							Paste the <code>BallotPayoutHonk</code> address you were given.
							Its state below is read directly from chain.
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
						<CardTitle className="text-base">Burner signer</CardTitle>
						<CardDescription>
							A private key generated and stored in this browser — separate from
							any signer used on other pages. Fund it for gas before claiming;
							the payout itself comes from the contract's balance.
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
						<div className="flex items-center gap-3">
							<Button variant="outline" onClick={fundAccount}>
								Fund 1 ETH
							</Button>
							<span className="text-sm text-muted-foreground">
								Balance:{" "}
								{balanceWei === null ? "…" : `${formatEther(balanceWei)} ETH`}
							</span>
						</div>
					</CardContent>
				</Card>

				{contractAddress && (
					<Card>
						<CardHeader>
							<CardTitle className="text-base">Contract State</CardTitle>
							<CardDescription>
								Read directly from the deployed contract at{" "}
								<code>{contractAddress}</code>.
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

				{contractAddress && (
					<Card>
						<CardHeader>
							<CardTitle className="text-base">Prove &amp; Claim</CardTitle>
							<CardDescription>
								Paste your Cast Ballot Tracker and Ballot Randomizer.
								Proving happens entirely in this browser.
								Your randomizer never goes anywhere.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-3">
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
									proving ||
									!castTracker ||
									!randomizerB64 ||
									!viewState ||
									!account
								}
								className="w-full"
							>
								{proving && <Loader2 className="mr-2 size-4 animate-spin" />}
								Prove in browser
							</Button>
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

				{statusMessage && (
					<p className="break-all text-center font-mono text-xs text-muted-foreground">
						{statusMessage}
					</p>
				)}
			</div>
		</BuyerPage>
	);
}
