import type * as React from "react";
import { cn } from "~/lib/utils";

/** Page scaffold for the `buyer` surface (the vote buyer). A discreet,
 * competently-run operation: manila stock, hard black form rules, a single
 * stamp-red accent, monospace throughout. Illicit, but orderly and honest
 * about what it does. Always light. Pair with
 * `export const handle = { surface: "buyer" }`. */
export function BuyerPage({
	caseNote,
	contentClassName,
	children,
}: {
	/** Small right-aligned label in the case-file header (e.g. "Settlement desk"). */
	caseNote: string;
	contentClassName?: string;
	children: React.ReactNode;
}) {
	return (
		<>
			<div
				className="flex items-center gap-3 border-b-[1.5px] px-6 py-3"
				style={{ borderColor: "var(--foreground)" }}
			>
				<span className="size-3.5" style={{ background: "var(--vi-stamp)" }} />
				<span className="vi-display text-base tracking-[0.06em]">
					SELL.VOTE
				</span>
				<span className="flex-1" />
				<span
					className="text-[11px] uppercase tracking-wide"
					style={{ color: "var(--vi-faint)" }}
				>
					{caseNote}
				</span>
			</div>
			<main className="flex-1 bg-background px-6 py-11">
				<div className={cn("mx-auto w-full max-w-xl", contentClassName)}>
					{children}
				</div>
			</main>
		</>
	);
}
