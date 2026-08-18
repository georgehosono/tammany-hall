import { CheckCircle } from "lucide-react";
import { CopyButton } from "~/components/copy-button";
import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import { ChallengeFlow } from "./challenge-flow";
import type { BallotStatus } from "./status";

/** Everything shown once a ballot has been submitted (`ballotTracker`
 * exists): the tracker, the "Sell Your Vote" card (once cast), and the
 * cast/challenge/start-over actions. Replaces `CandidatePicker` once a
 * ballot's been submitted. */
export function BallotSubmittedView({
	voterPseudonym,
	ballotTracker,
	ballotRandomizer,
	castTracker,
	status,
	onCastBallot,
	onChallengeBallot,
	onApproveCheck,
	startNewBallot,
}: {
	voterPseudonym: string | null;
	ballotTracker: string;
	ballotRandomizer: string | null;
	castTracker: string | null;
	status: BallotStatus;
	onCastBallot: () => void | Promise<void>;
	onChallengeBallot: () => void;
	onApproveCheck: (approved: boolean) => void | Promise<void>;
	startNewBallot: () => void;
}) {
	return (
		<div className="w-full max-w-2xl space-y-4">
			<header className="text-center">
				{status.kind === "cast" ? (
					<>
						<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
							Ballot Cast
						</h1>
						<p className="text-slate-600 dark:text-slate-400">
							Your ballot has been recorded. Use the tracker below to verify it
							in the Ballot Check app.
						</p>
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
							. Cast it now, or challenge it first.
						</p>
					</>
				)}
				{voterPseudonym && (
					<div className="flex justify-center pt-3">
						<Badge variant="secondary" className="font-mono">
							Voter Pseudonym: {voterPseudonym}
						</Badge>
					</div>
				)}
			</header>

			{/* Tracker */}
			<Card className="border-amber-300 dark:border-amber-700">
				<CardHeader className="border-b border-amber-100 dark:border-amber-900/50 pb-3">
					<CardTitle className="text-base">Your Ballot Tracker</CardTitle>
					<CardDescription>
						Save this to verify your ballot in the Ballot Check app.
					</CardDescription>
				</CardHeader>
				<CardContent className="pt-4">
					<div className="flex items-center gap-2 p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-sm break-all">
						<span className="flex-1 text-slate-900 dark:text-slate-100">
							{ballotTracker}
						</span>
						<CopyButton value={ballotTracker} title="Copy tracker" />
					</div>
				</CardContent>
			</Card>

			{/* Sell Your Vote: needs BOTH the cast tracker (identifies
			    *which* real, DBB-signed ballot to prove against) and
			    the randomizer (the secret that proves what it
			    decrypts to) -- only complete once the ballot has
			    actually been cast, not just submitted. */}
			{ballotRandomizer && (
				<Card className="border-violet-300 dark:border-violet-700">
					<CardHeader className="border-b border-violet-100 dark:border-violet-900/50 pb-3">
						<CardTitle className="text-base">Sell Your Vote</CardTitle>
						<CardDescription>
							{castTracker
								? "Paste both of these into the Sell Vote page to prove and claim a payout for this specific ballot."
								: "The randomizer is ready; cast your ballot to also get the cast tracker needed to sell it."}
						</CardDescription>
					</CardHeader>
					<CardContent className="pt-4 space-y-3">
						{castTracker && (
							<div>
								<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
									Cast Tracker
								</p>
								<div className="flex items-center gap-2 p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs break-all">
									<span className="flex-1 text-slate-900 dark:text-slate-100">
										{castTracker}
									</span>
									<CopyButton value={castTracker} title="Copy cast tracker" />
								</div>
							</div>
						)}
						<div>
							<p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400 mb-1">
								Ballot Randomizer r_s
							</p>
							<div className="flex items-center gap-2 p-3 bg-slate-100 dark:bg-slate-800 rounded-lg font-mono text-xs break-all">
								<span className="flex-1 text-slate-900 dark:text-slate-100">
									{ballotRandomizer}
								</span>
								<CopyButton value={ballotRandomizer} title="Copy randomizer" />
							</div>
						</div>
					</CardContent>
				</Card>
			)}

			{/* Actions */}
			<Card>
				<CardContent className="pt-6 space-y-3">
					{/* Cast status / button */}
					{status.kind === "cast" ? (
						<p className="text-sm text-green-600 dark:text-green-400 flex items-center gap-2">
							<CheckCircle className="w-4 h-4 shrink-0" />
							Your ballot has been cast and confirmed.
						</p>
					) : (
						<Button
							onClick={onCastBallot}
							className="w-full bg-blue-600 hover:bg-blue-700 dark:bg-blue-500 dark:hover:bg-blue-600 text-white"
						>
							<CheckCircle className="w-4 h-4 mr-2" />
							Cast My Ballot
						</Button>
					)}

					{/* Challenge section */}
					{status.kind === "pending" && (
						<Button
							onClick={onChallengeBallot}
							variant="outline"
							className="w-full"
						>
							Challenge Ballot
						</Button>
					)}

					{status.kind !== "pending" && status.kind !== "cast" && (
						<ChallengeFlow status={status} onApproveCheck={onApproveCheck} />
					)}

					{/* Always available */}
					<Button variant="outline" onClick={startNewBallot} className="w-full">
						Start New Ballot
					</Button>
				</CardContent>
			</Card>
		</div>
	);
}
