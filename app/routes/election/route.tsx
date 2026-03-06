import {
	CheckCircle,
	ClipboardCopy,
	Clock,
	Loader2,
	Send,
	XCircle,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import type { Election, VotingApplication } from "votesecure-js";
import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardFooter,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import {
	FieldError,
	FieldGroup,
	FieldLegend,
	FieldSet,
} from "~/components/ui/field";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Election | Vote Insecure Research" },
		{
			name: "description",
			content: "Run a digital election to test security protocols.",
		},
	];
}

type BallotForm = { candidateId: string };

const wasmReady =
	typeof window !== "undefined"
		? import("votesecure-js").then(({ default: init }) => init())
		: Promise.resolve();

export default function ElectionPage() {
	const [election, setElection] = useState<Election | null>(null);
	const [votingApp, setVotingApp] = useState<VotingApplication | null>(null);
	const [voterPseudonym, setVoterPseudonym] = useState<string | null>(null);
	const [ballotTracker, setBallotTracker] = useState<string | null>(null);
	const [ballotAction, setBallotAction] = useState<
		"pending" | "challenging" | "cast"
	>("pending");
	const [copied, setCopied] = useState(false);
	const [checkPrompt, setCheckPrompt] = useState<string | null>(null);
	const [checkResponse, setCheckResponse] = useState<
		"approved" | "denied" | null
	>(null);
	const pollingRef = useRef(false);

	useEffect(() => {
		(async () => {
			const { VotingApplication } = await import("votesecure-js");
			await wasmReady;
			const va = await VotingApplication.builder()
				.services_url("http://localhost:3001")
				.connect();
			// Capture election data before authenticate() takes a &mut self borrow
			// on the WASM object. Reading it during render while auth is in-flight
			// would cause a "recursive use of an object" panic.
			const electionData = va.election;
			const pseudonym = await va.authenticate();
			setElection(electionData);
			setVoterPseudonym(pseudonym ?? null);
			setVotingApp(va);
		})();
	}, []);

	// Once the voter chooses "Challenge", poll the DBB for incoming ballot-check
	// requests from the BCA. When one arrives, surface the approval prompt.
	// The BCA runs on a separate device and communicates only via the server.
	useEffect(() => {
		if (!votingApp || !ballotTracker || ballotAction !== "challenging") return;
		pollingRef.current = true;
		(async () => {
			while (pollingRef.current) {
				try {
					const prompt = await votingApp.poll_check_request();
					if (prompt != null) {
						setCheckPrompt(prompt);
						return;
					}
				} catch {
					// ignore transient errors, keep polling
				}
				await new Promise((r) => setTimeout(r, 2000));
			}
		})();
		return () => {
			pollingRef.current = false;
		};
	}, [votingApp, ballotTracker, ballotAction]);

	const {
		control,
		handleSubmit,
		watch,
		formState: { errors },
	} = useForm<BallotForm>();
	const selectedId = watch("candidateId");

	const onSubmit = async (data: BallotForm) => {
		if (!votingApp) return;
		await votingApp.submit_ballot(data.candidateId);
		setBallotTracker(votingApp.ballot_tracker ?? null);
	};

	const copyTracker = () => {
		if (!ballotTracker) return;
		navigator.clipboard.writeText(ballotTracker);
		setCopied(true);
		setTimeout(() => setCopied(false), 2000);
	};

	const onCastBallot = async () => {
		if (!votingApp) return;
		await votingApp.cast_ballot();
		setBallotAction("cast");
	};

	const onChallengeBallot = () => {
		setBallotAction("challenging");
	};

	const onApproveCheck = async (approved: boolean) => {
		if (!votingApp) return;
		await votingApp.approve_check_request(approved);
		setCheckPrompt(null);
		setCheckResponse(approved ? "approved" : "denied");
	};

	return (
		<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex flex-col px-6">
			<div className="flex-1 flex items-center justify-center">
				{!election || !votingApp ? (
					<p className="text-slate-500 dark:text-slate-400">
						Loading election…
					</p>
				) : ballotTracker ? (
					<div className="w-full max-w-2xl">
						<header className="mb-8 text-center">
							<div className="flex justify-center mb-4">
								<div className="p-3 bg-amber-100 dark:bg-amber-900/30 rounded-full">
									<Clock className="w-10 h-10 text-amber-600 dark:text-amber-400" />
								</div>
							</div>
							{ballotAction === "cast" ? (
								<>
									<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
										Ballot Cast
									</h1>
									<p className="text-slate-600 dark:text-slate-400">
										Your ballot has been recorded. You can verify it using the
										Ballot Check app with your tracker below.
									</p>
									{voterPseudonym && (
										<div className="flex justify-center pb-4">
											<Badge variant="secondary" className="font-mono">
												Voter: {voterPseudonym}
											</Badge>
										</div>
									)}
								</>
							) : (
								<>
									<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
										Ballot Submitted
									</h1>
									<p className="text-slate-600 dark:text-slate-400">
										Your ballot has been submitted but{" "}
										<strong className="text-slate-800 dark:text-slate-200">
											has not been cast yet
										</strong>
										. Choose to cast it now, or audit it first.
									</p>
									{voterPseudonym && (
										<div className="flex justify-center pb-4">
											<Badge variant="secondary" className="font-mono">
												Voter: {voterPseudonym}
											</Badge>
										</div>
									)}
								</>
							)}
						</header>

						<Card className="border-amber-300 dark:border-amber-700">
							<CardHeader className="border-b border-amber-100 dark:border-amber-900/50">
								<CardTitle>Your Ballot Tracker</CardTitle>
								<CardDescription>
									Save this tracker to verify your ballot on the Ballot Check
									app.
								</CardDescription>
							</CardHeader>
							<CardContent className="pt-4">
								<div className="flex items-center gap-2 p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-sm break-all">
									<span className="flex-1 text-slate-900 dark:text-slate-100">
										{ballotTracker}
									</span>
									<button
										type="button"
										onClick={copyTracker}
										className="shrink-0 p-1.5 rounded hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors"
										aria-label="Copy tracker"
									>
										<ClipboardCopy className="w-4 h-4 text-slate-500" />
									</button>
								</div>
								{copied && (
									<p className="mt-2 text-xs text-green-600 dark:text-green-400">
										Copied to clipboard
									</p>
								)}
							</CardContent>

							{/* Cast/Challenge choice */}
							{ballotAction === "pending" && (
								<div className="px-6 pb-6 flex gap-3">
									<Button
										onClick={onCastBallot}
										className="flex-1 bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white"
									>
										<CheckCircle className="w-4 h-4 mr-2" />
										Cast My Ballot
									</Button>
									<Button
										onClick={onChallengeBallot}
										variant="outline"
										className="flex-1"
									>
										Challenge Ballot
									</Button>
								</div>
							)}

							{/* Cast success */}
							{ballotAction === "cast" && (
								<CardFooter>
									<p className="text-sm text-green-600 dark:text-green-400">
										✓ Your ballot has been cast and confirmed.
									</p>
								</CardFooter>
							)}

							{/* Challenge flow — check request prompt */}
							{ballotAction === "challenging" && checkPrompt && (
								<div className="px-6 pb-4 space-y-3">
									<div className="p-4 rounded-lg bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800">
										<p className="text-xs font-semibold uppercase tracking-widest text-amber-600 dark:text-amber-400 mb-1">
											Ballot Check Request
										</p>
										<p className="text-sm text-zinc-700 dark:text-zinc-300">
											{checkPrompt}
										</p>
									</div>
									<div className="flex gap-3">
										<Button
											onClick={() => onApproveCheck(true)}
											className="flex-1 bg-amber-600 hover:bg-amber-700 dark:bg-amber-500 dark:hover:bg-amber-600 text-white"
										>
											<CheckCircle className="w-4 h-4 mr-2" />
											Approve
										</Button>
										<Button
											onClick={() => onApproveCheck(false)}
											variant="outline"
											className="flex-1"
										>
											<XCircle className="w-4 h-4 mr-2" />
											Deny
										</Button>
									</div>
								</div>
							)}
							{ballotAction === "challenging" &&
								!checkPrompt &&
								checkResponse == null && (
									<div className="px-6 pb-6 flex items-center gap-2 text-sm text-zinc-500 dark:text-zinc-400">
										<Loader2 className="w-4 h-4 animate-spin shrink-0" />
										Waiting for ballot check request…
									</div>
								)}
							{ballotAction === "challenging" && checkResponse != null && (
								<CardFooter className="flex-col items-start gap-3">
									<p className="text-sm text-zinc-500 dark:text-zinc-400">
										{checkResponse === "approved"
											? "✓ Check request approved. The ballot checker can now verify your ballot."
											: "✗ Check request denied."}
									</p>
									{checkResponse === "approved" && (
										<Button
											variant="outline"
											onClick={() => {
												setBallotTracker(null);
												setCheckPrompt(null);
												setCheckResponse(null);
												setBallotAction("pending");
											}}
										>
											Start New Ballot
										</Button>
									)}
								</CardFooter>
							)}
						</Card>
					</div>
				) : (
					<div className="w-full max-w-2xl">
						<header className="mb-8 text-center">
							<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
								{election.title}
							</h1>
							<p className="text-slate-600 dark:text-slate-400">
								{election.description}
							</p>
							{voterPseudonym && (
								<div className="flex justify-center pb-4">
									<Badge variant="secondary" className="font-mono">
										Voter: {voterPseudonym}
									</Badge>
								</div>
							)}
						</header>

						<Card>
							<CardHeader>
								<CardTitle>Cast Your Ballot</CardTitle>
								<CardDescription>
									Select a candidate to record your vote.
								</CardDescription>
							</CardHeader>
							<CardContent>
								<form id="ballot-form" onSubmit={handleSubmit(onSubmit)}>
									<FieldSet>
										<FieldLegend className="sr-only">Candidate</FieldLegend>
										<Controller
											name="candidateId"
											control={control}
											rules={{ required: "Please select a candidate" }}
											render={({ field }) => (
												<FieldGroup>
													{election.candidates.map((candidate) => {
														const isSelected = candidate.id === field.value;
														return (
															<label
																key={candidate.id}
																className="group block cursor-pointer"
															>
																<input
																	type="radio"
																	className="sr-only"
																	value={candidate.id}
																	checked={isSelected}
																	onChange={() => field.onChange(candidate.id)}
																	onBlur={field.onBlur}
																/>
																<div
																	className={`w-full flex items-center justify-between h-16 px-4 rounded-lg border text-lg font-medium transition-colors group-has-[:focus-visible]:ring-2 group-has-[:focus-visible]:ring-blue-500 group-has-[:focus-visible]:ring-offset-2 ${
																		isSelected
																			? "bg-blue-600 border-blue-600 text-white"
																			: "border-slate-200 bg-white text-slate-900 hover:bg-blue-50 hover:border-blue-200 hover:text-blue-700 dark:bg-slate-900 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-blue-900/20 dark:hover:border-blue-800 dark:hover:text-blue-400"
																	}`}
																>
																	{candidate.name}
																	<div
																		className={`p-2 rounded-lg ${isSelected ? "bg-blue-500" : "bg-slate-100 dark:bg-slate-800"}`}
																	>
																		<Send className="w-5 h-5" />
																	</div>
																</div>
															</label>
														);
													})}
												</FieldGroup>
											)}
										/>
										{errors.candidateId && (
											<FieldError>{errors.candidateId.message}</FieldError>
										)}
									</FieldSet>
								</form>
							</CardContent>
							<CardFooter>
								<Button
									type="submit"
									form="ballot-form"
									disabled={!selectedId}
									className="w-full h-12 text-base font-semibold"
								>
									Submit Ballot
								</Button>
							</CardFooter>
						</Card>
					</div>
				)}
			</div>
		</main>
	);
}
