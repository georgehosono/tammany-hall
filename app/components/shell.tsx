import { NavLink } from "react-router";
import { ThemeToggle } from "~/components/theme-toggle";

/** The neutral frame around every page. It never takes on a party's identity
 * -- it only reads `--vi-shell-*` (fixed slate, light/dark) so you always know
 * you're still inside the research demo. The one concession to context is the
 * active link, which uses the current surface's `--primary`. */

const NAV_LINKS = [
	{ to: "/", label: "Home", end: true },
	{ to: "/voting-app", label: "Voting App", end: false },
	{ to: "/ballot-check", label: "Ballot Check", end: false },
	{ to: "/bulletins", label: "Bulletins", end: false },
	{ to: "/deploy-contract", label: "Deploy Contract", end: false },
	{ to: "/sell-vote", label: "Sell Your Vote", end: false },
] as const;

function Wordmark() {
	return (
		<span className="flex items-center gap-2">
			<span className="flex size-7 items-center justify-center rounded-md bg-[color:var(--vi-shell-fg)]">
				<span className="font-mono text-[10px] font-bold text-[color:var(--vi-shell-bg)]">
					VI
				</span>
			</span>
			<span className="text-sm font-bold text-[color:var(--vi-shell-fg)]">
				vote-insecure research
			</span>
		</span>
	);
}

export function SiteNav() {
	return (
		<nav
			className="border-b"
			style={{
				background: "var(--vi-shell-bg)",
				borderColor: "var(--vi-shell-border)",
			}}
		>
			<div className="container mx-auto flex h-16 items-center justify-between px-6">
				<NavLink to="/">
					<Wordmark />
				</NavLink>
				<div className="flex items-center gap-5 text-sm">
					{NAV_LINKS.map((link) => (
						<NavLink
							key={link.to}
							to={link.to}
							end={link.end}
							className={({ isActive }) =>
								isActive
									? "font-medium text-primary"
									: "text-[color:var(--vi-shell-muted)] transition-colors hover:text-[color:var(--vi-shell-fg)]"
							}
						>
							{link.label}
						</NavLink>
					))}
					<ThemeToggle />
				</div>
			</div>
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
			<div className="container mx-auto flex flex-col items-center justify-between gap-6 px-6 md:flex-row">
				<Wordmark />
				<span className="text-sm text-[color:var(--vi-shell-muted)]">
					© 2026 Vote Insecure Research Project.
				</span>
			</div>
		</footer>
	);
}
