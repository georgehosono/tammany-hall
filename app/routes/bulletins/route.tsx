import { ClipboardCopy, Loader2, ScrollText, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge } from "~/components/ui/badge";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Bulletin Board | Vote Insecure Research" },
		{
			name: "description",
			content: "Public bulletin board showing all election bulletins.",
		},
	];
}

const SERVICES_URL = "http://localhost:3001";

const wasmReady =
	typeof window !== "undefined"
		? import("votesecure-js").then(({ default: init }) => init())
		: Promise.resolve();

type BulletinRow = {
	kind: string;
	tracker: string;
	voter_pseudonym: string;
	ciphertext_b64: string | null;
};

type PageState =
	| { phase: "loading" }
	| { phase: "loaded"; rows: BulletinRow[] }
	| { phase: "error"; message: string };

function badgeClassForKind(kind: string) {
	if (kind === "BallotSubmission")
		return "bg-blue-100 text-blue-800 dark:bg-blue-900/50 dark:text-blue-300 border-transparent";
	if (kind === "BallotCast")
		return "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300 border-transparent";
	// VoterAuthorization
	return "bg-violet-100 text-violet-800 dark:bg-violet-900/50 dark:text-violet-300 border-transparent";
}

function CopyButton({ value }: { value: string }) {
	const [copied, setCopied] = useState(false);
	const onClick = async () => {
		await navigator.clipboard.writeText(value);
		setCopied(true);
		setTimeout(() => setCopied(false), 1500);
	};
	return (
		<button
			type="button"
			onClick={onClick}
			title="Copy full ciphertext"
			className="ml-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 transition-colors"
		>
			<ClipboardCopy className="w-3.5 h-3.5 inline" />
			{copied && (
				<span className="ml-1 text-xs text-green-600 dark:text-green-400">
					copied
				</span>
			)}
		</button>
	);
}

export default function BulletinsPage() {
	const [state, setState] = useState<PageState>({ phase: "loading" });

	useEffect(() => {
		let cancelled = false;
		(async () => {
			try {
				await wasmReady;
				const { parse_bulletin } = await import("votesecure-js");

				const res = await fetch(`${SERVICES_URL}/ballotbox/bulletins`);
				if (!res.ok) {
					const body = await res.json().catch(() => ({}));
					throw new Error(
						(body as { error?: string }).error ?? `HTTP ${res.status}`,
					);
				}
				const data = (await res.json()) as {
					bulletins: { tracker: string; bulletin: Record<string, string> }[];
				};

				const rows: BulletinRow[] = data.bulletins.map(
					({ tracker, bulletin }) => {
						const [tag, b64] = Object.entries(bulletin)[0];
						try {
							const info = parse_bulletin(tag, b64);
							return {
								kind: info.kind,
								tracker,
								voter_pseudonym: info.voter_pseudonym,
								ciphertext_b64: info.ciphertext_b64 ?? null,
							};
						} catch {
							return {
								kind: tag,
								tracker,
								voter_pseudonym: "",
								ciphertext_b64: null,
							};
						}
					},
				);

				if (!cancelled) setState({ phase: "loaded", rows });
			} catch (err) {
				if (!cancelled) setState({ phase: "error", message: String(err) });
			}
		})();
		return () => {
			cancelled = true;
		};
	}, []);

	return (
		<main className="flex-1 bg-zinc-200 dark:bg-zinc-950 px-6 py-12">
			<div className="w-full max-w-5xl mx-auto">
				<header className="mb-8 text-center">
					<div className="flex justify-center mb-4">
						<div className="p-3 bg-blue-100 dark:bg-blue-900/30 rounded-full">
							<ScrollText className="w-10 h-10 text-blue-600 dark:text-blue-400" />
						</div>
					</div>
					<h1 className="text-4xl font-bold text-zinc-900 dark:text-zinc-50 mb-2">
						Public Bulletin Board
					</h1>
					<p className="text-zinc-600 dark:text-zinc-400">
						All election bulletins posted to the Digital Ballot Box.
					</p>
				</header>

				{state.phase === "loading" && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
						<CardContent className="flex flex-col items-center justify-center py-16 gap-4">
							<Loader2 className="w-10 h-10 text-blue-500 animate-spin" />
							<p className="text-zinc-600 dark:text-zinc-400">
								Loading bulletins…
							</p>
						</CardContent>
					</Card>
				)}

				{state.phase === "error" && (
					<Card className="bg-white dark:bg-zinc-900 border-red-300 dark:border-red-700 shadow-md">
						<CardContent className="flex flex-col items-center justify-center py-16 gap-4">
							<XCircle className="w-10 h-10 text-red-500" />
							<p className="text-zinc-600 dark:text-zinc-400 text-center font-mono text-sm break-all">
								{state.message}
							</p>
						</CardContent>
					</Card>
				)}

				{state.phase === "loaded" && state.rows.length === 0 && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
						<CardContent className="flex flex-col items-center justify-center py-16 gap-4">
							<ScrollText className="w-10 h-10 text-zinc-400" />
							<p className="text-zinc-500 dark:text-zinc-400">
								No bulletins posted yet.
							</p>
						</CardContent>
					</Card>
				)}

				{state.phase === "loaded" && state.rows.length > 0 && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
						<CardHeader>
							<CardTitle className="text-zinc-900 dark:text-zinc-100">
								Bulletins
							</CardTitle>
							<CardDescription className="text-zinc-500 dark:text-zinc-400">
								{state.rows.length} bulletin
								{state.rows.length !== 1 ? "s" : ""} recorded.
							</CardDescription>
						</CardHeader>
						<CardContent className="p-0">
							<div className="overflow-x-auto">
								<table className="w-full text-sm">
									<thead>
										<tr className="border-b border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800/60">
											<th className="text-left px-4 py-3 font-semibold text-zinc-500 dark:text-zinc-400 w-12">
												#
											</th>
											<th className="text-left px-4 py-3 font-semibold text-zinc-500 dark:text-zinc-400">
												Type
											</th>
											<th className="text-left px-4 py-3 font-semibold text-zinc-500 dark:text-zinc-400">
												Tracker
											</th>
											<th className="text-left px-4 py-3 font-semibold text-zinc-500 dark:text-zinc-400">
												Voter Pseudonym
											</th>
											<th className="text-left px-4 py-3 font-semibold text-zinc-500 dark:text-zinc-400">
												Ciphertext
											</th>
										</tr>
									</thead>
									<tbody>
										{state.rows.map((row, i) => (
											<tr
												// biome-ignore lint/suspicious/noArrayIndexKey: bulletin index is the natural key here
												key={i}
												className="border-b border-zinc-100 dark:border-zinc-800 last:border-0 hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors"
											>
												<td className="px-4 py-3 text-zinc-400 dark:text-zinc-500 tabular-nums">
													{i + 1}
												</td>
												<td className="px-4 py-3">
													<Badge
														variant="outline"
														className={badgeClassForKind(row.kind)}
													>
														{row.kind}
													</Badge>
												</td>
												<td className="px-4 py-3 font-mono text-xs text-zinc-700 dark:text-zinc-300 break-all max-w-xs">
													{row.kind === "VoterAuthorization" ? (
														<span className="text-zinc-400">—</span>
													) : (
														<span className="flex items-center gap-1">
															<span>{row.tracker}</span>
															<CopyButton value={row.tracker} />
														</span>
													)}
												</td>
												<td className="px-4 py-3 font-mono text-xs text-zinc-700 dark:text-zinc-300 break-all max-w-xs">
													<span className="flex items-center gap-1">
														<span>{row.voter_pseudonym}</span>
														<CopyButton value={row.voter_pseudonym} />
													</span>
												</td>
												<td className="px-4 py-3 font-mono text-xs text-zinc-700 dark:text-zinc-300">
													{row.ciphertext_b64 ? (
														<span className="flex items-center gap-1">
															<span className="truncate max-w-[160px] inline-block align-bottom">
																{row.ciphertext_b64.slice(0, 20)}…
															</span>
															<CopyButton value={row.ciphertext_b64} />
														</span>
													) : (
														<span className="text-zinc-400">—</span>
													)}
												</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						</CardContent>
					</Card>
				)}
			</div>
		</main>
	);
}
