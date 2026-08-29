import { ShieldCheck } from "lucide-react";
import type * as React from "react";
import { cn } from "~/lib/utils";

/** Page scaffold for the `official` surface (Election Authority). Adds the
 * agency masthead under the shared nav; the caller supplies the content.
 * Pair with `export const handle = { surface: "official" }`. */
export function OfficialPage({
	subtitle,
	contentClassName,
	children,
}: {
	/** Appended after "Digital Ballot Box ·" in the masthead. */
	subtitle: string;
	/** Width wrapper for the content column. Defaults to `max-w-2xl`. */
	contentClassName?: string;
	children: React.ReactNode;
}) {
	return (
		<>
			<div
				className="px-4 py-3.5 sm:px-6"
				style={{ background: "var(--vi-masthead)" }}
			>
				<div className="container mx-auto flex flex-wrap items-center gap-x-3 gap-y-1">
					<ShieldCheck
						className="size-5 shrink-0"
						style={{ color: "var(--vi-masthead-foreground, #fff)" }}
						strokeWidth={1.6}
					/>
					<span
						className="text-[15px] font-bold"
						style={{ color: "var(--vi-masthead-foreground, #fff)" }}
					>
						Real Voting Page
					</span>
					<span
						className="hidden text-md sm:inline"
						style={{ color: "var(--vi-masthead-muted)" }}
					>
						|
					</span>
					<span
						className="w-full text-sm sm:w-auto"
						style={{ color: "var(--vi-masthead-muted)" }}
					>
						{subtitle}
					</span>
				</div>
			</div>
			<main className="flex-1 bg-background px-4 py-12 sm:px-6">
				<div className={cn("mx-auto w-full max-w-2xl", contentClassName)}>
					{children}
				</div>
			</main>
		</>
	);
}
