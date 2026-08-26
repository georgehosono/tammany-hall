import type * as React from "react";
import { cn } from "~/lib/utils";

/** Page scaffold for the `buyer` surface (the vote buyer). A redacted paper
 * dossier: manila stock, hard black form rules, stamp-red accents. Always
 * light. Pair with `export const handle = { surface: "buyer" }`.
 *
 * The "NO NAMES · NO LOGS" strip is intentionally omitted. */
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
				<span className="text-[11px]" style={{ color: "var(--vi-faint)" }}>
					FILE No. ██-4471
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

/** A self-awarded, unconvincing guarantee — a red rubber stamp, set askew. */
export function ForgedSeal({ className }: { className?: string }) {
	return (
		<div
			className={cn(
				"flex size-28 shrink-0 -rotate-[8deg] flex-col items-center justify-center rounded-full border-[3px] text-center",
				className,
			)}
			style={{
				borderColor: "var(--vi-stamp)",
				color: "var(--vi-stamp)",
				boxShadow:
					"inset 0 0 0 1.5px color-mix(in srgb, var(--vi-stamp) 45%, transparent)",
			}}
		>
			<span className="vi-display text-[8.5px] tracking-[0.08em]">
				GUARANTEED
			</span>
			<span className="vi-display text-[13px] leading-tight tracking-tight">
				ANONYMOUS
			</span>
			<span className="mt-0.5 text-[6.5px] font-bold tracking-[0.12em]">
				NO RECORDS KEPT
			</span>
		</div>
	);
}

/** Yellow-and-black warning tape. Put it directly above an irreversible action. */
export function HazardTape({ className }: { className?: string }) {
	return (
		<div
			className={cn("h-2.5", className)}
			style={{
				background:
					"repeating-linear-gradient(45deg, var(--vi-hazard) 0 11px, var(--foreground) 11px 22px)",
			}}
		/>
	);
}

/** A solid black redaction bar. With no children it prints a run of blocks;
 * with children it blacks the text out (still selectable-hidden). */
export function Redacted({ children }: { children?: React.ReactNode }) {
	return (
		<span
			className="select-none rounded-[1px] align-middle text-transparent"
			style={{ background: "var(--foreground)" }}
		>
			{children ?? "██████████"}
		</span>
	);
}
