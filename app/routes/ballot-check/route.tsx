import {
	CheckCircle,
	Loader2,
	Search,
	ShieldAlert,
	XCircle,
} from "lucide-react";
import { useState } from "react";
import type { BallotCheck } from "votesecure-js";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Ballot Check | Vote Insecure Research" },
		{
			name: "description",
			content: "Verify your ballot was correctly recorded using your tracker.",
		},
	];
}

const SERVICES_URL = "http://localhost:3001";

const wasmReady =
	typeof window !== "undefined"
		? import("votesecure-js").then(({ default: init }) => init())
		: Promise.resolve();

const monoSerif: React.CSSProperties = {
	fontFamily: '"Courier New", Courier, monospace',
};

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
			step: "identity" | "action";
	  }
	| { phase: "complete"; passed: boolean }
	| { phase: "error"; message: string };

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

			// Read getters now, before wait_for_randomizers() takes a &mut self borrow.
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
				step: "identity",
			});
		} catch (err) {
			setState({ phase: "error", message: String(err) });
		}
	};

	const onConfirm = async (didCast: boolean) => {
		if (state.phase !== "awaiting_confirmation") return;
		const passed = await state.bca.confirm(didCast);
		setState({ phase: "complete", passed });
	};

	return (
		<main className="flex-1 bg-zinc-200 dark:bg-zinc-950 flex items-center justify-center px-6">
			<div className="w-full max-w-2xl">
				<header className="mb-8 text-center">
					<div className="flex justify-center mb-4">
						<div className="p-3 bg-amber-100 dark:bg-amber-900/30 rounded-full">
							<ShieldAlert className="w-10 h-10 text-amber-600 dark:text-amber-400" />
						</div>
					</div>
					<h1 className="text-4xl font-bold text-zinc-900 dark:text-zinc-50 mb-2">
						Ballot Checking Application
					</h1>
					<p className="text-zinc-600 dark:text-zinc-400">
						Paste your ballot tracker below to verify your vote was recorded
						correctly — without revealing how you voted.
					</p>
				</header>

				{state.phase === "idle" && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
						<CardHeader>
							<CardTitle className="text-zinc-900 dark:text-zinc-100">
								Enter Ballot Tracker
							</CardTitle>
							<CardDescription className="text-zinc-500 dark:text-zinc-400">
								Your tracker was provided after submitting your ballot. It is a
								unique identifier that lets you verify your vote on the public
								bulletin board.
							</CardDescription>
						</CardHeader>
						<CardContent>
							<form id="check-form" onSubmit={onCheck}>
								<label
									htmlFor="tracker-input"
									className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-2"
								>
									Ballot Tracker
								</label>
								<textarea
									id="tracker-input"
									rows={3}
									value={tracker}
									onChange={(e) => setTracker(e.target.value)}
									placeholder="Paste your ballot tracker here…"
									className="w-full font-mono text-sm px-3 py-2 rounded-lg border border-zinc-300 dark:border-zinc-600 bg-zinc-50 dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 dark:placeholder-zinc-500 focus:outline-none focus:ring-2 focus:ring-amber-500 focus:border-transparent resize-none"
								/>
							</form>
						</CardContent>
						<div className="px-6 pb-6">
							<Button
								type="submit"
								form="check-form"
								disabled={tracker.trim().length === 0}
								className="w-full h-12 text-base font-semibold bg-amber-600 hover:bg-amber-700 dark:bg-amber-500 dark:hover:bg-amber-600 text-white"
							>
								<Search className="w-4 h-4 mr-2" />
								Check Ballot
							</Button>
						</div>
					</Card>
				)}

				{state.phase === "loading" && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
						<CardContent className="flex flex-col items-center justify-center py-16 gap-4">
							<Loader2 className="w-10 h-10 text-amber-500 animate-spin" />
							<p className="text-zinc-600 dark:text-zinc-400 text-center">
								{state.message}
							</p>
						</CardContent>
					</Card>
				)}

				{state.phase === "waiting_approval" && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
						<CardContent className="flex flex-col items-center py-10 gap-5">
							<Loader2 className="w-10 h-10 text-amber-500 animate-spin" />
							<p className="text-zinc-600 dark:text-zinc-400 text-center">
								{state.message}
							</p>
							<div className="w-full space-y-4">
								<p className="text-sm text-amber-700 dark:text-amber-400 text-center">
									Before approving in the Voting Application, confirm that the
									pseudonym and keys below match exactly what is displayed
									there.
								</p>
								<div className="rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 p-4">
									<p className="text-xs font-semibold uppercase tracking-widest text-zinc-500 dark:text-zinc-400 mb-2">
										Voter Pseudonym
									</p>
									<p
										className="text-sm text-zinc-900 dark:text-zinc-100 break-all"
										style={monoSerif}
									>
										{state.pseudonym}
									</p>
								</div>
								<div className="rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 p-4">
									<p className="text-xs font-semibold uppercase tracking-widest text-zinc-500 dark:text-zinc-400 mb-2">
										BCA Public Keys
									</p>
									<p
										className="text-xs text-zinc-900 dark:text-zinc-100 break-all whitespace-pre-wrap"
										style={monoSerif}
									>
										{state.publicKeyStr}
									</p>
								</div>
							</div>
						</CardContent>
					</Card>
				)}

				{state.phase === "awaiting_confirmation" && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
						<CardHeader>
							<CardTitle className="text-zinc-900 dark:text-zinc-100">
								Verify Your Ballot
							</CardTitle>
							<CardDescription className="text-zinc-500 dark:text-zinc-400">
								The ballot associated with your tracker has been decrypted.
								Answer both questions below to complete verification.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-6">
							{/* Decrypted ballot — candidate list */}
							<div>
								<p className="text-xs font-semibold uppercase tracking-widest text-zinc-500 dark:text-zinc-400 mb-3">
									Decrypted Ballot
								</p>
								<div className="space-y-2">
									{state.bca.election.candidates.map((candidate) => {
										const isChosen =
											candidate.id === state.bca.chosen_candidate_id;
										return (
											<div
												key={candidate.id}
												className={`flex items-start gap-3 p-3 rounded-lg border transition-colors ${
													isChosen
														? "border-amber-400 dark:border-amber-500 bg-amber-50 dark:bg-amber-900/20"
														: "border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800 opacity-50"
												}`}
											>
												<div
													className={`mt-0.5 w-4 h-4 rounded-full border-2 flex-shrink-0 flex items-center justify-center ${
														isChosen
															? "border-amber-500 dark:border-amber-400"
															: "border-zinc-300 dark:border-zinc-600"
													}`}
												>
													{isChosen && (
														<div className="w-2 h-2 rounded-full bg-amber-500 dark:bg-amber-400" />
													)}
												</div>
												<div className="min-w-0">
													<p
														className={`text-sm font-semibold ${isChosen ? "text-zinc-900 dark:text-zinc-100" : "text-zinc-500 dark:text-zinc-500"}`}
													>
														{candidate.name}
													</p>
													<p
														className={`text-xs mt-0.5 ${isChosen ? "text-zinc-600 dark:text-zinc-400" : "text-zinc-400 dark:text-zinc-600"}`}
													>
														{candidate.description}
													</p>
												</div>
											</div>
										);
									})}
								</div>
							</div>

							{/* Question 1: Identity check */}
							<div className="space-y-3">
								<p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">
									1. Is this the ballot you meant to submit?
								</p>
								<div className="flex gap-3">
									<Button
										onClick={() => setState({ ...state, step: "action" })}
										disabled={state.step === "action"}
										variant={state.step === "action" ? "default" : "outline"}
										className={`flex-1 ${state.step === "action" ? "bg-zinc-800 dark:bg-zinc-100 text-white dark:text-zinc-900" : "border-zinc-300 dark:border-zinc-600"}`}
									>
										Yes
									</Button>
									<Button
										onClick={() =>
											setState({ phase: "complete", passed: false })
										}
										disabled={state.step === "action"}
										variant="outline"
										className="flex-1 border-red-300 dark:border-red-700 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-900/20 disabled:opacity-40"
									>
										No, this is not my ballot
									</Button>
								</div>
							</div>

							{/* Question 2: Cast or Challenge — only enabled after q1 */}
							<div className="space-y-3">
								<p
									className={`text-sm font-medium ${state.step === "action" ? "text-zinc-700 dark:text-zinc-300" : "text-zinc-400 dark:text-zinc-600"}`}
								>
									2. Did you mean to Cast or Challenge this ballot?
								</p>
								<div className="flex gap-3">
									<Button
										onClick={() => onConfirm(true)}
										disabled={state.step !== "action"}
										className="flex-1 h-12 text-base font-semibold bg-amber-600 hover:bg-amber-700 dark:bg-amber-500 dark:hover:bg-amber-600 text-white disabled:opacity-40"
									>
										Cast
									</Button>
									<Button
										onClick={() => onConfirm(false)}
										disabled={state.step !== "action"}
										variant="outline"
										className="flex-1 h-12 text-base font-semibold border-zinc-300 dark:border-zinc-600 disabled:opacity-40"
									>
										Challenge
									</Button>
								</div>
							</div>
						</CardContent>
					</Card>
				)}

				{state.phase === "complete" && (
					<Card
						className={`bg-white dark:bg-zinc-900 shadow-md border-2 ${
							state.passed
								? "border-green-400 dark:border-green-600"
								: "border-red-400 dark:border-red-600"
						}`}
					>
						<CardContent className="flex flex-col items-center justify-center py-16 gap-4">
							{state.passed ? (
								<>
									<CheckCircle className="w-16 h-16 text-green-500" />
									<h2 className="text-2xl font-bold text-zinc-900 dark:text-zinc-50">
										Ballot Check Passed
									</h2>
									<p className="text-zinc-600 dark:text-zinc-400 text-center max-w-sm">
										The bulletin board is consistent with your claim. Your
										ballot was recorded correctly.
									</p>
								</>
							) : (
								<>
									<XCircle className="w-16 h-16 text-red-500" />
									<h2 className="text-2xl font-bold text-zinc-900 dark:text-zinc-50">
										Ballot Check Failed
									</h2>
									<p className="text-zinc-600 dark:text-zinc-400 text-center max-w-sm">
										Ballot Check Failed.
									</p>
									<p className="text-zinc-600 dark:text-zinc-400 text-center max-w-sm">
										What can you do now? Not much. There's no dispute resolution
										for this protocol.
									</p>
								</>
							)}
						</CardContent>
					</Card>
				)}

				{state.phase === "error" && (
					<Card className="bg-white dark:bg-zinc-900 border-red-300 dark:border-red-700 shadow-md">
						<CardContent className="flex flex-col items-center justify-center py-16 gap-4">
							<XCircle className="w-10 h-10 text-red-500" />
							<p className="text-zinc-600 dark:text-zinc-400 text-center font-mono text-sm break-all">
								{state.message}
							</p>
							<Button
								variant="outline"
								onClick={() => setState({ phase: "idle" })}
							>
								Try again
							</Button>
						</CardContent>
					</Card>
				)}
			</div>
		</main>
	);
}
