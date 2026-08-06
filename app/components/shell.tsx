import { NavLink } from "react-router";

export function SiteNav() {
	return (
		<nav className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950">
			<div className="container mx-auto px-6 h-16 flex items-center justify-between">
				<NavLink to="/" className="flex items-center gap-2">
					<div className="w-8 h-8 bg-slate-900 dark:bg-slate-50 rounded flex items-center justify-center">
						<span className="text-white dark:text-slate-900 font-bold text-xs">
							VI
						</span>
					</div>
					<span className="font-bold text-slate-800 dark:text-slate-100">
						vote-insecure research
					</span>
				</NavLink>
				<div className="flex gap-6 text-sm">
					<NavLink
						to="/"
						end
						className={({ isActive }) =>
							isActive
								? "text-blue-600 font-medium"
								: "text-slate-500 hover:text-blue-600 transition-colors"
						}
					>
						Home
					</NavLink>
					<NavLink
						to="/election"
						className={({ isActive }) =>
							isActive
								? "text-blue-600 font-medium"
								: "text-slate-500 hover:text-blue-600 transition-colors"
						}
					>
						Election
					</NavLink>
					<NavLink
						to="/ballot-check"
						className={({ isActive }) =>
							isActive
								? "text-amber-600 font-medium"
								: "text-slate-500 hover:text-amber-600 transition-colors"
						}
					>
						Ballot Check
					</NavLink>
					<NavLink
						to="/bulletins"
						className={({ isActive }) =>
							isActive
								? "text-blue-600 font-medium"
								: "text-slate-500 hover:text-blue-600 transition-colors"
						}
					>
						Bulletins
					</NavLink>
					<NavLink
						to="/deploy-contract"
						className={({ isActive }) =>
							isActive
								? "text-blue-600 font-medium"
								: "text-slate-500 hover:text-blue-600 transition-colors"
						}
					>
						Deploy Contract
					</NavLink>
					<NavLink
						to="/sell-vote"
						className={({ isActive }) =>
							isActive
								? "text-blue-600 font-medium"
								: "text-slate-500 hover:text-blue-600 transition-colors"
						}
					>
						Sell Your Vote
					</NavLink>
				</div>
			</div>
		</nav>
	);
}

export function SiteFooter() {
	return (
		<footer className="py-12 border-t border-slate-200 dark:border-slate-800">
			<div className="container mx-auto px-6 flex flex-col md:flex-row justify-between items-center gap-8">
				<div className="flex items-center gap-2">
					<div className="w-8 h-8 bg-slate-900 dark:bg-slate-50 rounded flex items-center justify-center">
						<span className="text-white dark:text-slate-900 font-bold text-xs">
							VI
						</span>
					</div>
					<span className="font-bold text-slate-800 dark:text-slate-100">
						vote-insecure research
					</span>
				</div>
				<div className="flex gap-8 text-slate-500 text-sm">
					<a href="/" className="hover:text-blue-600 transition-colors">
						Methodology
					</a>
					<a href="/" className="hover:text-blue-600 transition-colors">
						Publications
					</a>
					<a href="/" className="hover:text-blue-600 transition-colors">
						Team
					</a>
					<a href="/" className="hover:text-blue-600 transition-colors">
						Contact
					</a>
				</div>
				<div className="text-slate-400 text-sm">
					© 2026 Vote Insecure Research Project.
				</div>
			</div>
		</footer>
	);
}
