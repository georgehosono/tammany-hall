import type * as React from "react";
import { cn } from "~/lib/utils";

/** Page scaffold for the `buyer` surface: a discreet, orderly operation --
 * manila stock, hard rules, one stamp-red accent, always light. Pair with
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
				className="flex items-center gap-3 border-b-[1.5px] px-4 py-3 sm:px-6"
				style={{ borderColor: "var(--foreground)" }}
			>
				<span
					className="size-3.5 shrink-0"
					style={{ background: "var(--vi-stamp)" }}
				/>
				<span className="vi-display text-base tracking-[0.06em]">
					SELL.VOTE
				</span>
				<span className="flex-1" />
				<span
					className="shrink-0 text-[11px] uppercase tracking-wide"
					style={{ color: "var(--vi-faint)" }}
				>
					{caseNote}
				</span>
			</div>
			<main className="flex-1 bg-background px-4 py-11 sm:px-6">
				<div className={cn("mx-auto w-full max-w-xl", contentClassName)}>
					{children}
				</div>
			</main>
		</>
	);
}
