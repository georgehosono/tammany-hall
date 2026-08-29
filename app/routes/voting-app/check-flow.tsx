import { CheckCircle, Loader2, XCircle } from "lucide-react";
import { Button } from "~/components/ui/button";
import type { BallotStatus } from "./status";

/** The three sub-states a "Check Ballot" click can be in: waiting for
 * the BCA (a separate device) to poll up a check request, showing that
 * request for approve/deny, or showing the voter's response. Rendered
 * inline in the Actions card on the `official` surface. */
export function CheckFlow({
	status,
	onApproveCheck,
}: {
	status: Extract<BallotStatus, { kind: `check_${string}` }>;
	onApproveCheck: (approved: boolean) => void | Promise<void>;
}) {
	if (status.kind === "check_waiting") {
		return (
			<div className="flex items-center gap-2 py-1 text-sm text-muted-foreground">
				<Loader2 className="size-4 shrink-0 animate-spin" />
				Waiting for ballot check request...
			</div>
		);
	}

	if (status.kind === "check_prompt") {
		return (
			<div className="space-y-3">
				<div className="rounded-md border border-border bg-accent p-4">
					<p className="mb-2 text-xs font-semibold uppercase tracking-widest text-accent-foreground">
						Ballot Check Request
					</p>
					<p className="break-all whitespace-pre-wrap font-mono text-sm text-foreground">
						{status.prompt}
					</p>
				</div>
				<div className="flex gap-3">
					<Button onClick={() => onApproveCheck(true)} className="flex-1">
						<CheckCircle className="mr-2 size-4" />
						Approve
					</Button>
					<Button
						onClick={() => onApproveCheck(false)}
						variant="outline"
						className="flex-1"
					>
						<XCircle className="mr-2 size-4" />
						Deny
					</Button>
				</div>
			</div>
		);
	}

	// status.kind === "check_responded"
	return (
		<p className="text-sm text-muted-foreground">
			{status.approved
				? "✓ Check request approved. The ballot checker can now verify your ballot."
				: "✗ Check request denied."}
		</p>
	);
}
