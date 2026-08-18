import { CheckCircle, Loader2, XCircle } from "lucide-react";
import { Button } from "~/components/ui/button";
import { monoSerif } from "~/lib/ballot-payout";
import type { BallotStatus } from "./status";

/** The three sub-states a "Challenge Ballot" click can be in: waiting for
 * the BCA (a separate device) to poll up a check request, showing that
 * request for approve/deny, or showing the voter's response. Rendered
 * inline in the Actions card only while `status.kind` starts with
 * `"challenge_"` -- `ElectionPage` doesn't render this at all otherwise. */
export function ChallengeFlow({
	status,
	onApproveCheck,
}: {
	status: Extract<BallotStatus, { kind: `challenge_${string}` }>;
	onApproveCheck: (approved: boolean) => void | Promise<void>;
}) {
	if (status.kind === "challenge_waiting") {
		return (
			<div className="flex items-center gap-2 text-sm text-zinc-500 dark:text-zinc-400 py-1">
				<Loader2 className="w-4 h-4 animate-spin shrink-0" />
				Waiting for ballot check request...
			</div>
		);
	}

	if (status.kind === "challenge_prompt") {
		return (
			<div className="space-y-3">
				<div className="p-4 rounded-lg bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800">
					<p className="text-xs font-semibold uppercase tracking-widest text-amber-600 dark:text-amber-400 mb-2">
						Ballot Check Request
					</p>
					<p
						className="text-sm text-zinc-700 dark:text-zinc-300 whitespace-pre-wrap break-all"
						style={monoSerif}
					>
						{status.prompt}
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
		);
	}

	// status.kind === "challenge_responded"
	return (
		<p className="text-sm text-zinc-500 dark:text-zinc-400">
			{status.approved
				? "✓ Check request approved. The ballot checker can now verify your ballot."
				: "✗ Check request denied."}
		</p>
	);
}
