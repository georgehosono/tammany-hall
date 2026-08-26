import { Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";

/** Header light/dark switch. The class is set before hydration by the inline
 * script in `root.tsx`; this only mirrors and flips it, persisting the choice
 * under `vi-theme`. Surfaces without a `.dark` block in `app.css` (the
 * `buyer` pages) don't respond to the class -- that's deliberate. */
export function ThemeToggle() {
	const [dark, setDark] = useState(false);

	useEffect(() => {
		setDark(document.documentElement.classList.contains("dark"));
	}, []);

	const toggle = () => {
		const next = !document.documentElement.classList.contains("dark");
		document.documentElement.classList.toggle("dark", next);
		try {
			localStorage.setItem("vi-theme", next ? "dark" : "light");
		} catch {
			// private mode / storage disabled -- the class still flips for this view
		}
		setDark(next);
	};

	return (
		<button
			type="button"
			onClick={toggle}
			aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
			className="flex size-8 items-center justify-center rounded-md border border-[color:var(--vi-shell-border)] text-[color:var(--vi-shell-muted)] transition-colors hover:text-[color:var(--vi-shell-fg)]"
		>
			{dark ? <Sun className="size-4" /> : <Moon className="size-4" />}
		</button>
	);
}
