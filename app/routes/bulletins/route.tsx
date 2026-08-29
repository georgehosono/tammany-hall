import { Loader2, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { CopyButton } from "~/components/copy-button";
import { OfficialPage } from "~/components/surfaces/official-page";
import { SERVICES_URL } from "~/lib/ballot-payout";
import type { RouteHandle } from "~/lib/surface";
import { wasmReady } from "~/lib/votesecure-wasm";
import type { Route } from "./+types/route";

export const handle = { surface: "official" } satisfies RouteHandle;

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Bulletin Board | Tammany Hall" },
		{
			name: "description",
			content: "Public bulletin board showing all election bulletins.",
		},
	];
}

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

function pill(kind: string): { label: string; className: string } {
	if (kind === "BallotSubmission")
		return {
			label: "SUBMITTED",
			className: "bg-[#dfeaf5] text-[#0b4778]",
		};
	if (kind === "BallotCast")
		return {
			label: "CAST",
			className: "bg-[#e7f6e8] text-[#14601f]",
		};
	return { label: "UNKNOWN", className: "bg-muted text-muted-foreground" };
}

function Pill({ kind }: { kind: string }) {
	const p = pill(kind);
	return (
		<span
			className={`inline-flex items-center rounded-[2px] px-2 py-0.5 text-[11px] font-bold tracking-wide ${p.className}`}
		>
			{p.label}
		</span>
	);
}

/** A long opaque value shown truncated, with a copy button for the full text. */
function TruncatedValue({ value }: { value: string }) {
	return (
		<span className="flex items-center gap-1">
			<span className="min-w-0 flex-1 truncate font-mono text-xs">{value}</span>
			<CopyButton value={value} />
		</span>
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
					bulletins: { tracker: string; bulletin: string }[];
				};

				const rows: BulletinRow[] = data.bulletins.map(
					({ tracker, bulletin }) => {
						try {
							const info = parse_bulletin(bulletin);
							return {
								kind: info.kind,
								tracker,
								voter_pseudonym: info.voter_pseudonym,
								ciphertext_b64: info.ciphertext_b64 ?? null,
							};
						} catch {
							return {
								kind: "unknown",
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
		<OfficialPage subtitle="Public Bulletin Board" contentClassName="max-w-5xl">
			<h1 className="vi-display mb-2 text-4xl">Public Bulletin Board</h1>
			<p className="max-w-2xl text-base leading-relaxed text-muted-foreground">
				Every bulletin the Digital Ballot Box has posted. This is the public
				record a real deployment would publish.
			</p>

			{state.phase === "loading" && (
				<div className="mt-8 flex flex-col items-center gap-4 rounded-sm border border-border bg-card py-16">
					<Loader2 className="size-9 animate-spin text-primary" />
					<p className="text-muted-foreground">Loading bulletins…</p>
				</div>
			)}

			{state.phase === "error" && (
				<div className="mt-8 flex flex-col items-center gap-4 rounded-sm border border-destructive/40 bg-card py-16">
					<XCircle className="size-9 text-destructive" />
					<p className="break-all text-center font-mono text-sm text-muted-foreground">
						{state.message}
					</p>
				</div>
			)}

			{state.phase === "loaded" && (
				<>
					<p className="mt-2 mb-6 font-mono text-xs text-muted-foreground">
						{state.rows.length} record{state.rows.length !== 1 ? "s" : ""} ·
						General Election 2026
					</p>
					{state.rows.length === 0 ? (
						<div className="rounded-sm border border-border bg-card py-16 text-center text-muted-foreground">
							No bulletins posted yet.
						</div>
					) : (
						<>
							{/* Mobile: one card per bulletin -- a wide table of opaque hex
							    blobs squishes unreadably on a phone. */}
							<ul className="space-y-3 md:hidden">
								{state.rows.map((row, i) => (
									<li
										// biome-ignore lint/suspicious/noArrayIndexKey: bulletin index is the natural key here
										key={i}
										className="rounded-sm border border-border bg-card p-4"
									>
										<div className="mb-3 flex items-center gap-2">
											<span className="font-mono text-xs text-muted-foreground tabular-nums">
												#{i + 1}
											</span>
											<Pill kind={row.kind} />
										</div>
										<dl className="space-y-2">
											<div>
												<dt className="text-[10px] font-bold uppercase tracking-wide text-muted-foreground">
													Tracker
												</dt>
												<dd className="mt-0.5">
													<TruncatedValue value={row.tracker} />
												</dd>
											</div>
											<div>
												<dt className="text-[10px] font-bold uppercase tracking-wide text-muted-foreground">
													Voter pseudonym
												</dt>
												<dd className="mt-0.5">
													{row.voter_pseudonym ? (
														<TruncatedValue value={row.voter_pseudonym} />
													) : (
														<span className="text-muted-foreground">—</span>
													)}
												</dd>
											</div>
											<div>
												<dt className="text-[10px] font-bold uppercase tracking-wide text-muted-foreground">
													Ciphertext
												</dt>
												<dd className="mt-0.5">
													{row.ciphertext_b64 ? (
														<TruncatedValue value={row.ciphertext_b64} />
													) : (
														<span className="text-muted-foreground">—</span>
													)}
												</dd>
											</div>
										</dl>
									</li>
								))}
							</ul>

							{/* Desktop: dense table. */}
							<div className="hidden overflow-hidden rounded-sm border border-border bg-card md:block">
								<div className="overflow-x-auto">
									<table className="w-full text-sm">
										<thead>
											<tr
												className="bg-muted"
												style={{ borderBottom: "2px solid var(--vi-rule)" }}
											>
												<th className="w-12 px-4 py-3 text-left text-[11px] font-bold uppercase tracking-wide text-muted-foreground">
													#
												</th>
												<th className="px-4 py-3 text-left text-[11px] font-bold uppercase tracking-wide text-muted-foreground">
													Type
												</th>
												<th className="px-4 py-3 text-left text-[11px] font-bold uppercase tracking-wide text-muted-foreground">
													Tracker
												</th>
												<th className="px-4 py-3 text-left text-[11px] font-bold uppercase tracking-wide text-muted-foreground">
													Voter pseudonym
												</th>
												<th className="px-4 py-3 text-left text-[11px] font-bold uppercase tracking-wide text-muted-foreground">
													Ciphertext
												</th>
											</tr>
										</thead>
										<tbody>
											{state.rows.map((row, i) => (
												<tr
													// biome-ignore lint/suspicious/noArrayIndexKey: bulletin index is the natural key here
													key={i}
													className="border-b border-border last:border-0"
												>
													<td className="px-4 py-3 font-mono text-muted-foreground tabular-nums">
														{i + 1}
													</td>
													<td className="px-4 py-3">
														<Pill kind={row.kind} />
													</td>
													<td className="px-4 py-3 font-mono text-xs break-all">
														<span className="flex items-center gap-1">
															<span>{row.tracker}</span>
															<CopyButton value={row.tracker} />
														</span>
													</td>
													<td className="px-4 py-3 font-mono text-xs break-all">
														{row.voter_pseudonym ? (
															<span className="flex items-center gap-1">
																<span>{row.voter_pseudonym}</span>
																<CopyButton value={row.voter_pseudonym} />
															</span>
														) : (
															<span className="text-muted-foreground">—</span>
														)}
													</td>
													<td className="px-4 py-3 font-mono text-xs text-muted-foreground">
														{row.ciphertext_b64 ? (
															<span className="flex items-center gap-1">
																<span className="inline-block max-w-[160px] truncate align-bottom">
																	{row.ciphertext_b64.slice(0, 20)}…
																</span>
																<CopyButton value={row.ciphertext_b64} />
															</span>
														) : (
															<span>—</span>
														)}
													</td>
												</tr>
											))}
										</tbody>
									</table>
								</div>
							</div>
						</>
					)}
				</>
			)}
		</OfficialPage>
	);
}
