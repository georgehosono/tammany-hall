import { CheckCircle } from "lucide-react";
import { CopyButton } from "~/components/copy-button";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import { CheckFlow } from "./check-flow";
import type { BallotStatus } from "./status";

/** One mono value box with a copy button. */
function ValueBox({ value, title }: { value: string; title: string }) {
	return (
		<div className="flex items-center gap-2 rounded-md bg-muted p-3 font-mono text-xs break-all">
			<span className="flex-1">{value}</span>
			<CopyButton value={value} title={title} />
		</div>
	);
}

/** Everything shown once a ballot has been submitted. Before it's cast: the
 * submission tracker (for the Ballot Check app) and the cast/check
 * actions. After it's cast: only the cast tracker (the submission tracker is
 * no longer relevant), plus the sell-your-vote hand-off. Rendered on the
 * `official` surface. */
export function BallotSubmittedView({
	voterPseudonym,
	ballotTracker,
	ballotRandomizer,
	castTracker,
	status,
	onCastBallot,
	onCheckBallot,
	onApproveCheck,
	startNewBallot,
}: {
	voterPseudonym: string | null;
	ballotTracker: string;
	ballotRandomizer: string | null;
	castTracker: string | null;
	status: BallotStatus;
	onCastBallot: () => void | Promise<void>;
	onCheckBallot: () => void;
	onApproveCheck: (approved: boolean) => void | Promise<void>;
	startNewBallot: () => void;
}) {
	const isCast = status.kind === "cast";

	return (
		<div className="max-w-2xl space-y-5">
			<div>
				{isCast ? (
					<>
						<h1 className="vi-display mb-2 text-4xl">Ballot Cast</h1>
						<p className="text-[17px] text-muted-foreground">
							Your vote has been recorded. Only cast ballots are counted in the
							final tally.
						</p>
					</>
				) : (
					<>
						<h1 className="vi-display mb-2 text-4xl">Ballot Submitted</h1>
						<p className="text-[17px] text-muted-foreground">
							Your ballot has been submitted but{" "}
							<strong className="text-foreground">has not been cast yet</strong>
							. Cast it now, or check it first.
						</p>
					</>
				)}
				{voterPseudonym && (
					<div className="mt-4 flex items-center gap-2 rounded-sm border border-border bg-card px-4 py-2.5">
						<span className="text-sm text-muted-foreground">Voter</span>
						<span className="font-mono text-[13px] font-medium">
							{voterPseudonym}
						</span>
					</div>
				)}
			</div>

			{isCast ? (
				<Card>
					<CardHeader className="border-b pb-3">
						<CardTitle className="text-base">
							Your cast ballot tracker
						</CardTitle>
						<CardDescription>
							This identifies your cast ballot. The submission tracker you saw
							earlier is no longer needed.
						</CardDescription>
					</CardHeader>
					<CardContent className="pt-4">
						{castTracker ? (
							<ValueBox value={castTracker} title="Copy cast tracker" />
						) : (
							<p className="text-sm text-muted-foreground">
								Cast tracker unavailable.
							</p>
						)}
					</CardContent>
				</Card>
			) : (
				<Card>
					<CardHeader className="border-b pb-3">
						<CardTitle className="text-base">Your ballot tracker</CardTitle>
						<CardDescription>
							Save this to verify your ballot in the Ballot Check app.
						</CardDescription>
					</CardHeader>
					<CardContent className="pt-4">
						<ValueBox value={ballotTracker} title="Copy tracker" />
					</CardContent>
				</Card>
			)}

			{/* The hand-off to the vote buyer -- a red edge marks that this data
			    leaves the official system entirely once it's pasted elsewhere. */}
			{ballotRandomizer && (
				<Card className="border-l-4 border-l-destructive">
					<CardHeader className="border-b pb-3">
						<CardTitle className="text-base">Sell your vote</CardTitle>
						<CardDescription>
							{isCast
								? "With your cast tracker above, paste both into the Sell Your Vote page to prove and claim a payout. That page is run by the vote buyer, not the election authority."
								: "The randomizer is ready; cast your ballot to also get the cast tracker needed to sell it."}
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-3 pt-4">
						<div>
							<p className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
								Ballot Randomizer r_s
							</p>
							<ValueBox value={ballotRandomizer} title="Copy randomizer" />
						</div>
					</CardContent>
				</Card>
			)}

			<Card>
				<CardContent className="space-y-3 pt-6">
					{isCast ? (
						<p className="flex items-center gap-2 text-sm text-[color:var(--vi-ok)]">
							<CheckCircle className="size-4 shrink-0" />
							Your ballot has been cast and confirmed.
						</p>
					) : (
						<Button onClick={onCastBallot} className="w-full">
							<CheckCircle className="mr-2 size-4" />
							Cast My Ballot
						</Button>
					)}

					{status.kind === "pending" && (
						<Button
							onClick={onCheckBallot}
							variant="outline"
							className="w-full"
						>
							Check Ballot
						</Button>
					)}

					{status.kind !== "pending" && status.kind !== "cast" && (
						<CheckFlow status={status} onApproveCheck={onApproveCheck} />
					)}

					<Button variant="outline" onClick={startNewBallot} className="w-full">
						Start New Ballot
					</Button>
				</CardContent>
			</Card>
		</div>
	);
}
