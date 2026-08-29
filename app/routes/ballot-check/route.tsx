import { CheckCircle, Loader2, Search, XCircle } from "lucide-react";
import { useState } from "react";
import type { BallotCheck } from "votesecure-js";
import { CopyButton } from "~/components/copy-button";
import { VerifierPage } from "~/components/surfaces/verifier-page";
import { Button } from "~/components/ui/button";
import { SERVICES_URL } from "~/lib/ballot-payout";
import type { RouteHandle } from "~/lib/surface";
import { wasmReady } from "~/lib/votesecure-wasm";
import type { Route } from "./+types/route";

export const handle = { surface: "verifier" } satisfies RouteHandle;

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Ballot Check | Tammany Hall" },
		{
			name: "description",
			content: "Verify your ballot was correctly recorded using your tracker.",
		},
	];
}

type CheckState =
	| { phase: "idle" }
	| { phase: "loading"; message: string }
	| {
			phase: "waiting_approval";
			message: string;
			pseudonym: string;
			publicKeyStr: string;
	  }
	| {
			phase: "awaiting_confirmation";
			bca: BallotCheck;
			ballotRandomizer: string;
			step: "identity" | "action";
	  }
	| {
			phase: "complete";
			passed: boolean;
			bca: BallotCheck;
			ballotRandomizer: string;
	  }
	| { phase: "error"; message: string };

function Label({ children }: { children: React.ReactNode }) {
	return (
		<span className="font-mono text-[10px] font-semibold tracking-[0.09em] text-[color:var(--vi-faint)]">
			{children}
		</span>
	);
}

function Inspect({
	label,
	children,
}: {
	label: string;
	children: React.ReactNode;
}) {
	return (
		<div className="rounded-md border-2 border-border p-3">
			<Label>{label}</Label>
			<div className="mt-1 font-mono text-[11.5px] break-all text-card-foreground">
				{children}
			</div>
		</div>
	);
}

/** The decrypted ballot + the randomizer the BCA recovered. Shown both while
 * the voter is confirming and after they've made their final choice. */
function DecryptedBallot({
	bca,
	ballotRandomizer,
}: {
	bca: BallotCheck;
	ballotRandomizer: string;
}) {
	return (
		<div className="space-y-4">
			<div className="space-y-2">
				<Label>DECRYPTED BALLOT</Label>
				{bca.election.candidates.map((candidate) => {
					const isChosen = candidate.id === bca.chosen_candidate_id;
					return (
						<div
							key={candidate.id}
							className={`flex items-start gap-3 rounded-md border p-3 transition-colors ${
								isChosen
									? "border-[color:var(--vi-work-edge)] bg-accent"
									: "border-border opacity-50"
							}`}
						>
							<span
								className={`mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border-2 ${
									isChosen ? "border-primary" : "border-[color:var(--vi-faint)]"
								}`}
							>
								{isChosen && (
									<span className="size-2 rounded-full bg-primary" />
								)}
							</span>
							<div className="min-w-0">
								<p
									className={`text-sm font-semibold ${isChosen ? "text-card-foreground" : "text-muted-foreground"}`}
								>
									{candidate.name}
								</p>
								<p className="mt-0.5 text-xs text-muted-foreground">
									{candidate.description}
								</p>
							</div>
						</div>
					);
				})}
			</div>

			{ballotRandomizer && (
				<div className="rounded-md border-2 border-border p-3">
					<div className="flex items-center justify-between gap-2">
						<Label>BALLOT RANDOMIZER r</Label>
						<CopyButton value={ballotRandomizer} title="Copy randomizer" />
					</div>
					<p className="mt-1 font-mono text-[11.5px] break-all text-card-foreground">
						{ballotRandomizer}
					</p>
					<p className="mt-1.5 text-[11px] text-muted-foreground">
						The same secret the Voting App shows. With the cast tracker, this is
						what the Sell Your Vote page needs.
					</p>
				</div>
			)}
		</div>
	);
}

export default function BallotCheckPage() {
	const [tracker, setTracker] = useState("");
	const [state, setState] = useState<CheckState>({ phase: "idle" });

	const onCheck = async (e: React.FormEvent) => {
		e.preventDefault();
		setState({ phase: "loading", message: "Connecting to election server…" });
		try {
			const { BallotCheck } = await import("votesecure-js");
			await wasmReady;

			const bca = await BallotCheck.builder()
				.services_url(SERVICES_URL)
				.connect();

			await bca.start(tracker.trim());

			const pseudonym = bca.pseudonym ?? "";
			const publicKeyStr = bca.public_key_str ?? "";

			setState({
				phase: "waiting_approval",
				message:
					"Waiting for the voter to approve the check request on their device…",
				pseudonym,
				publicKeyStr,
			});

			await bca.wait_for_randomizers();

			setState({
				phase: "awaiting_confirmation",
				bca,
				ballotRandomizer: bca.ballot_randomizer_b64 ?? "",
				step: "identity",
			});
		} catch (err) {
			setState({ phase: "error", message: String(err) });
		}
	};

	const onConfirm = async (didCast: boolean) => {
		if (state.phase !== "awaiting_confirmation") return;
		const passed = await state.bca.confirm(didCast);
		setState({
			phase: "complete",
			passed,
			bca: state.bca,
			ballotRandomizer: state.ballotRandomizer,
		});
	};

	return (
		<VerifierPage note="Decrypt your vote on a second device.">
			<div className="space-y-5">
				<div>
					<h1 className="vi-display text-xl">Ballot Checking Application</h1>
					<p className="mt-1.5 text-[13.5px] leading-snug text-muted-foreground">
						Decrypt your ballot on a second device.
					</p>
				</div>

				{state.phase === "idle" && (
					<form onSubmit={onCheck} className="space-y-3">
						<div className="space-y-1.5">
							<label
								htmlFor="tracker-input"
								className="block font-mono text-[10px] font-semibold tracking-[0.09em] text-[color:var(--vi-faint)]"
							>
								BALLOT TRACKER
							</label>
							<textarea
								id="tracker-input"
								rows={3}
								value={tracker}
								onChange={(e) => setTracker(e.target.value)}
								placeholder="Paste your ballot tracker here…"
								className="w-full resize-none rounded-md border-2 border-border bg-card px-3 py-2 font-mono text-sm text-card-foreground focus:outline-none focus:ring-2 focus:ring-ring"
							/>
						</div>
						<Button
							type="submit"
							disabled={tracker.trim().length === 0}
							className="h-11 w-full text-base"
						>
							<Search className="mr-2 size-4" />
							Check Ballot
						</Button>
					</form>
				)}

				{state.phase === "loading" && (
					<div className="flex flex-col items-center gap-4 py-12">
						<Loader2 className="size-9 animate-spin text-primary" />
						<p className="text-center text-muted-foreground">{state.message}</p>
					</div>
				)}

				{state.phase === "waiting_approval" && (
					<div className="space-y-4">
						<div className="flex flex-col items-center gap-4 py-4">
							<Loader2 className="size-9 animate-spin text-primary" />
							<p className="text-center text-muted-foreground">
								{state.message}
							</p>
						</div>
						<p className="text-center text-sm text-primary">
							Before approving in the Voting Application, confirm the pseudonym
							and keys below match exactly what is displayed there.
						</p>
						<Inspect label="VOTER PSEUDONYM">{state.pseudonym}</Inspect>
						<Inspect label="BCA PUBLIC KEYS">
							<span className="whitespace-pre-wrap">{state.publicKeyStr}</span>
						</Inspect>
					</div>
				)}

				{state.phase === "awaiting_confirmation" && (
					<div className="space-y-5">
						<DecryptedBallot
							bca={state.bca}
							ballotRandomizer={state.ballotRandomizer}
						/>

						<div className="space-y-2.5">
							<div className="flex items-start gap-2">
								<span className="mt-0.5 shrink-0 whitespace-nowrap rounded border border-[color:var(--vi-work-edge)] bg-accent px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide text-primary">
									STEP 1 / 2
								</span>
								<span className="text-[13.5px] font-semibold text-card-foreground">
									Is this the ballot you meant to submit?
								</span>
							</div>
							<div className="flex gap-3">
								<Button
									onClick={() => setState({ ...state, step: "action" })}
									disabled={state.step === "action"}
									variant={state.step === "action" ? "secondary" : "default"}
									className="flex-1"
								>
									Yes
								</Button>
								<Button
									onClick={() =>
										setState({
											phase: "complete",
											passed: false,
											bca: state.bca,
											ballotRandomizer: state.ballotRandomizer,
										})
									}
									disabled={state.step === "action"}
									variant="outline"
									className="flex-1 border-destructive text-destructive hover:bg-destructive/10"
								>
									No, not my ballot
								</Button>
							</div>
						</div>

						<div
							className={`space-y-2.5 ${state.step === "action" ? "" : "opacity-40"}`}
						>
							<div className="flex items-start gap-2">
								<span className="mt-0.5 shrink-0 whitespace-nowrap rounded border border-[color:var(--vi-work-edge)] bg-accent px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wide text-primary">
									STEP 2 / 2
								</span>
								<span className="text-[13.5px] font-semibold text-card-foreground">
									Did you mean to Cast or Challenge this ballot?
								</span>
							</div>
							<div className="flex gap-3">
								<Button
									onClick={() => onConfirm(true)}
									disabled={state.step !== "action"}
									className="h-11 flex-1 text-base"
								>
									Cast
								</Button>
								<Button
									onClick={() => onConfirm(false)}
									disabled={state.step !== "action"}
									variant="outline"
									className="h-11 flex-1 text-base"
								>
									Challenge
								</Button>
							</div>
						</div>
					</div>
				)}

				{state.phase === "complete" && (
					<div className="space-y-5">
						<DecryptedBallot
							bca={state.bca}
							ballotRandomizer={state.ballotRandomizer}
						/>

						<div
							className={`flex flex-col items-center gap-3 rounded-md border-2 py-10 text-center ${
								state.passed
									? "border-[color:var(--vi-pass)]"
									: "border-destructive"
							}`}
						>
							{state.passed ? (
								<CheckCircle
									className="size-14"
									style={{ color: "var(--vi-pass)" }}
								/>
							) : (
								<XCircle className="size-14 text-destructive" />
							)}
							<h2 className="text-xl font-bold text-card-foreground">
								{state.passed ? "Ballot Check Passed" : "Ballot Check Failed"}
							</h2>
							<p className="max-w-sm text-sm text-muted-foreground">
								{state.passed
									? "The bulletin board is consistent with your claim. Your ballot was recorded correctly."
									: "There's no dispute resolution for this protocol. What can you do now? Not much."}
							</p>
						</div>

						<Button
							variant="outline"
							onClick={() => {
								setTracker("");
								setState({ phase: "idle" });
							}}
							className="w-full"
						>
							Check another ballot
						</Button>
					</div>
				)}

				{state.phase === "error" && (
					<div className="flex flex-col items-center gap-4 rounded-md border-2 border-destructive py-12">
						<XCircle className="size-9 text-destructive" />
						<p className="break-all text-center font-mono text-sm text-muted-foreground">
							{state.message}
						</p>
						<Button
							variant="outline"
							onClick={() => setState({ phase: "idle" })}
						>
							Try again
						</Button>
					</div>
				)}
			</div>
		</VerifierPage>
	);
}
