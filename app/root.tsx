import {
	isRouteErrorResponse,
	Links,
	Meta,
	Outlet,
	Scripts,
	ScrollRestoration,
	useMatches,
} from "react-router";

import type { Route } from "./+types/root";
import "./app.css";
import { SiteFooter, SiteNav } from "~/components/shell";
import { DEFAULT_SURFACE, type Surface } from "~/lib/surface";

export const links: Route.LinksFunction = () => [
	{ rel: "preconnect", href: "https://fonts.googleapis.com" },
	{
		rel: "preconnect",
		href: "https://fonts.gstatic.com",
		crossOrigin: "anonymous",
	},
	{
		rel: "stylesheet",
		href: "https://fonts.googleapis.com/css2?family=Inter:ital,opsz,wght@0,14..32,100..900;1,14..32,100..900&family=Public+Sans:wght@400;600;700;900&family=IBM+Plex+Sans:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600&family=JetBrains+Mono:wght@400;500;700;800&display=swap",
	},
];

// Runs before first paint so a dark-mode reader never sees a light flash.
// Pairs with `ThemeToggle`, which writes the same key. Surfaces without a
// `.dark` block in app.css (currently `buyer`) simply ignore the class.
const THEME_INIT = `try{var t=localStorage.getItem('vi-theme');if(t==='dark'||(!t&&window.matchMedia('(prefers-color-scheme: dark)').matches)){document.documentElement.classList.add('dark')}}catch(e){}`;

export function Layout({ children }: { children: React.ReactNode }) {
	return (
		<html lang="en">
			<head>
				<meta charSet="utf-8" />
				<meta name="viewport" content="width=device-width, initial-scale=1" />
				<Meta />
				<Links />
				{/* biome-ignore lint/security/noDangerouslySetInnerHtml: tiny inline theme bootstrap, no user data */}
				<script dangerouslySetInnerHTML={{ __html: THEME_INIT }} />
			</head>
			<body>
				{children}
				<ScrollRestoration />
				<Scripts />
			</body>
		</html>
	);
}

/** The deepest matched route wins. A route opts into a surface with
 * `export const handle = { surface: "official" }` (see `app/lib/surface.ts`
 * and the `[data-surface]` blocks in `app.css`). */
function useSurface(): Surface {
	const matches = useMatches();
	for (let i = matches.length - 1; i >= 0; i--) {
		const handle = matches[i]?.handle as { surface?: Surface } | undefined;
		if (handle?.surface) return handle.surface;
	}
	return DEFAULT_SURFACE;
}

export default function App() {
	const surface = useSurface();
	return (
		<div
			data-surface={surface}
			className="flex flex-col min-h-screen bg-background text-foreground"
		>
			<SiteNav />
			<Outlet />
			<SiteFooter />
		</div>
	);
}

export function ErrorBoundary({ error }: Route.ErrorBoundaryProps) {
	let message = "Oops!";
	let details = "An unexpected error occurred.";
	let stack: string | undefined;

	if (isRouteErrorResponse(error)) {
		message = error.status === 404 ? "404" : "Error";
		details =
			error.status === 404
				? "The requested page could not be found."
				: error.statusText || details;
	} else if (import.meta.env.DEV && error && error instanceof Error) {
		details = error.message;
		stack = error.stack;
	}

	return (
		<main className="pt-16 p-4 container mx-auto">
			<h1>{message}</h1>
			<p>{details}</p>
			{stack && (
				<pre className="w-full p-4 overflow-x-auto">
					<code>{stack}</code>
				</pre>
			)}
		</main>
	);
}
