import type * as React from "react";
import { cn } from "~/lib/utils";

/** Page scaffold for the `verifier` surface (Independent Ballot Checker).
 * The dark page background is the "workbench"; `children` render inside a
 * light companion-device frame floating on it. Pair with
 * `export const handle = { surface: "verifier" }`. */
export function VerifierPage({
	note,
	contentClassName,
	children,
}: {
	/** Optional caption printed on the workbench beneath the device. */
	note?: React.ReactNode;
	contentClassName?: string;
	children: React.ReactNode;
}) {
	return (
		<main
			className="flex flex-1 justify-center px-3 py-8 sm:px-6 sm:py-12"
			style={{ background: "var(--vi-desk)", color: "var(--vi-desk-note)" }}
		>
			<div className={cn("w-full max-w-2xl", contentClassName)}>
				<div
					className="rounded-2xl border p-1.5 shadow-2xl sm:p-2"
					style={{
						background: "var(--vi-frame)",
						borderColor: "var(--vi-bezel)",
					}}
				>
					<div className="flex items-center gap-2.5 px-3 py-2.5">
						<span className="flex gap-1.5">
							<span
								className="size-2.5 rounded-full"
								style={{ background: "var(--vi-edge-strong)" }}
							/>
							<span
								className="size-2.5 rounded-full"
								style={{ background: "var(--vi-edge-strong)" }}
							/>
							<span
								className="size-2.5 rounded-full"
								style={{ background: "var(--vi-edge-strong)" }}
							/>
						</span>
						<span className="font-mono text-[11px] text-muted-foreground">
							ballot-checker — companion device
						</span>
					</div>
					<div className="rounded-xl border bg-card p-4 text-card-foreground sm:p-6">
						{children}
					</div>
				</div>
				{note != null && (
					<p
						className="mt-4 px-0.5 text-sm leading-relaxed"
						style={{ color: "var(--vi-desk-note)" }}
					>
						{note}
					</p>
				)}
			</div>
		</main>
	);
}
