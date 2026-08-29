import { Menu, X } from "lucide-react";
import { useState } from "react";
import { NavLink } from "react-router";

/** The neutral frame around every page. It never takes on a party's identity
 * -- it only reads `--vi-shell-*` (fixed slate) so you always know you're
 * still inside the research demo. The active link uses the current surface's
 * `--primary`. */

const NAV_LINKS = [
	{ to: "/", label: "Home", end: true },
	{ to: "/voting-app", label: "Voting App", end: false },
	{ to: "/ballot-check", label: "Ballot Check", end: false },
	{ to: "/bulletins", label: "Bulletins", end: false },
	{ to: "/sell-vote", label: "Sell Your Vote", end: false },
] as const;

function Wordmark() {
	return (
		<span className="flex items-center gap-2">
			<span className="flex size-7 items-center justify-center rounded-md bg-[color:var(--vi-shell-fg)]">
				<span className="font-mono text-[10px] font-bold text-[color:var(--vi-shell-bg)]">
					TH
				</span>
			</span>
			<span className="text-sm font-bold text-[color:var(--vi-shell-fg)]">
				Tammany Hall
			</span>
		</span>
	);
}

function linkClass({ isActive }: { isActive: boolean }) {
	return isActive
		? "font-medium text-primary"
		: "text-[color:var(--vi-shell-muted)] transition-colors hover:text-[color:var(--vi-shell-fg)]";
}

export function SiteNav() {
	const [open, setOpen] = useState(false);

	return (
		<nav
			className="border-b"
			style={{
				background: "var(--vi-shell-bg)",
				borderColor: "var(--vi-shell-border)",
			}}
		>
			<div className="container mx-auto flex h-16 items-center justify-between px-4 sm:px-6">
				<NavLink to="/" onClick={() => setOpen(false)}>
					<Wordmark />
				</NavLink>

				{/* Desktop: inline links */}
				<div className="hidden items-center gap-5 text-sm md:flex">
					{NAV_LINKS.map((l) => (
						<NavLink key={l.to} to={l.to} end={l.end} className={linkClass}>
							{l.label}
						</NavLink>
					))}
				</div>

				{/* Mobile: disclosure toggle */}
				<button
					type="button"
					onClick={() => setOpen((v) => !v)}
					aria-expanded={open}
					aria-label={open ? "Close menu" : "Open menu"}
					className="-mr-1 flex size-9 items-center justify-center rounded-md text-[color:var(--vi-shell-fg)] hover:bg-black/5 md:hidden"
				>
					{open ? <X className="size-5" /> : <Menu className="size-5" />}
				</button>
			</div>

			{/* Mobile: expanding panel */}
			{open && (
				<div
					className="border-t md:hidden"
					style={{ borderColor: "var(--vi-shell-border)" }}
				>
					<div className="container mx-auto flex flex-col px-4 py-2 sm:px-6">
						{NAV_LINKS.map((l) => (
							<NavLink
								key={l.to}
								to={l.to}
								end={l.end}
								onClick={() => setOpen(false)}
								className={({ isActive }) =>
									`${linkClass({ isActive })} py-2.5 text-[15px]`
								}
							>
								{l.label}
							</NavLink>
						))}
					</div>
				</div>
			)}
		</nav>
	);
}

export function SiteFooter() {
	return (
		<footer
			className="border-t py-10"
			style={{
				background: "var(--vi-shell-bg)",
				borderColor: "var(--vi-shell-border)",
			}}
		>
			<div className="container mx-auto flex flex-col items-center justify-between gap-6 px-4 text-center sm:px-6 md:flex-row md:text-left">
				<Wordmark />
				<span className="text-sm text-[color:var(--vi-shell-muted)]">
					Tammany Hall — the dangers of internet voting.
				</span>
			</div>
		</footer>
	);
}
