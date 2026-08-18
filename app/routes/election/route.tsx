import { useEffect, useRef, useState } from "react";
import type { Election, VotingApplication } from "votesecure-js";
import { monoSerif, SERVICES_URL } from "~/lib/ballot-payout";
import { wasmReady } from "~/lib/votesecure-wasm";
import type { Route } from "./+types/route";
import { BallotSubmittedView } from "./ballot-submitted-view";
import { CandidatePicker } from "./candidate-picker";
import type { BallotStatus } from "./status";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Election | Vote Insecure Research" },
		{
			name: "description",
			content: "Run a digital election to test security protocols.",
		},
	];
}

export default function ElectionPage() {
	const [election, setElection] = useState<Election | null>(null);
	const [initError, setInitError] = useState<string | null>(null);
	const [votingApp, setVotingApp] = useState<VotingApplication | null>(null);
	const [voterPseudonym, setVoterPseudonym] = useState<string | null>(null);
	const [ballotTracker, setBallotTracker] = useState<string | null>(null);
	const [ballotRandomizer, setBallotRandomizer] = useState<string | null>(null);
	const [castTracker, setCastTracker] = useState<string | null>(null);
	const [status, setStatus] = useState<BallotStatus>({ kind: "pending" });
	const pollingRef = useRef(false);

	useEffect(() => {
		(async () => {
			try {
				const { VotingApplication } = await import("votesecure-js");
				await wasmReady;
				const va = await VotingApplication.builder()
					.services_url(SERVICES_URL)
					.connect();
				// Capture election data before authenticate() takes a &mut self borrow
				// on the WASM object. Reading it during render while auth is in-flight
				// would cause a "recursive use of an object" panic.
				const electionData = va.election;
				const pseudonym = await va.authenticate();
				setElection(electionData);
				setVoterPseudonym(pseudonym ?? null);
				setVotingApp(va);
			} catch (e) {
				setInitError(String(e));
			}
		})();
	}, []);

	// Once the voter chooses "Challenge", poll the DBB for incoming ballot-check
	// requests from the BCA. When one arrives, move to "challenge_prompt", which
	// takes `status.kind` out of "challenge_waiting" and so (via the dependency
	// array below) stops this effect from polling further.
	// The BCA runs on a separate device and communicates only via the server.
	useEffect(() => {
		if (!votingApp || !ballotTracker || status.kind !== "challenge_waiting")
			return;
		pollingRef.current = true;
		(async () => {
			while (pollingRef.current) {
				try {
					const prompt = await votingApp.poll_check_request();
					if (prompt != null) {
						setStatus({ kind: "challenge_prompt", prompt });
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
	}, [votingApp, ballotTracker, status.kind]);

	const onSubmit = async (candidateId: string) => {
		if (!votingApp) return;
		await votingApp.submit_ballot(candidateId);
		setBallotTracker(votingApp.ballot_tracker ?? null);
		setBallotRandomizer(votingApp.ballot_randomizer_b64 ?? null);
	};

	const onCastBallot = async () => {
		if (!votingApp) return;
		await votingApp.cast_ballot();
		setCastTracker(votingApp.cast_tracker ?? null);
		setStatus({ kind: "cast" });
	};

	const onChallengeBallot = () => {
		setStatus({ kind: "challenge_waiting" });
	};

	const onApproveCheck = async (approved: boolean) => {
		if (!votingApp) return;
		await votingApp.approve_check_request(approved);
		setStatus({ kind: "challenge_responded", approved });
	};

	const startNewBallot = () => {
		setBallotTracker(null);
		setCastTracker(null);
		setStatus({ kind: "pending" });
	};

	return (
		<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex flex-col px-6">
			<div className="flex-1 flex items-center justify-center">
				{!election || !votingApp ? (
					initError ? (
						<div className="w-full max-w-md text-center space-y-3">
							<p className="text-red-600 dark:text-red-400 font-semibold">
								Failed to connect to the election server.
							</p>
							<p
								className="text-sm text-zinc-600 dark:text-zinc-400 break-all"
								style={monoSerif}
							>
								{initError}
							</p>
						</div>
					) : (
						<p className="text-slate-500 dark:text-slate-400">
							Loading election…
						</p>
					)
				) : ballotTracker ? (
					<BallotSubmittedView
						voterPseudonym={voterPseudonym}
						ballotTracker={ballotTracker}
						ballotRandomizer={ballotRandomizer}
						castTracker={castTracker}
						status={status}
						onCastBallot={onCastBallot}
						onChallengeBallot={onChallengeBallot}
						onApproveCheck={onApproveCheck}
						startNewBallot={startNewBallot}
					/>
				) : (
					<CandidatePicker
						election={election}
						voterPseudonym={voterPseudonym}
						onSubmit={onSubmit}
					/>
				)}
			</div>
		</main>
	);
}
