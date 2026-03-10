import {
	CheckCircle2,
	ClipboardCopy,
	KeyRound,
	Loader2,
	ShieldCheck,
	XCircle,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import { Label } from "~/components/ui/label";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Ring Proof | Vote Insecure Research" },
		{
			name: "description",
			content:
				"Generate a Linkable Spontaneous Anonymous Group (LSAG) ring signature proving ballot membership without revealing voter identity.",
		},
	];
}

const SERVICES_URL = "http://localhost:3001";

const wasmReady =
	typeof window !== "undefined"
		? import("votesecure-js").then(({ default: init }) => init())
		: Promise.resolve();

// ── types ────────────────────────────────────────────────────────────────────

type BulletinRow = {
	tracker: string;
	voter_pseudonym: string;
	ciphertext_b64: string;
	u_b: string;
	v_b: string;
};

type Candidate = { id: string; name: string };

type PageState =
	| { phase: "loading" }
	| { phase: "ready"; rows: BulletinRow[]; candidates: Candidate[] }
	| { phase: "error"; message: string };

type ProofState =
	| { phase: "idle" }
	| { phase: "generating" }
	| {
			phase: "done";
			proofJson: string;
			keyImage: string;
			valid: boolean;
	  }
	| { phase: "error"; message: string };

// ── helpers ───────────────────────────────────────────────────────────────────

function CopyButton({ value, label }: { value: string; label?: string }) {
	const [copied, setCopied] = useState(false);
	return (
		<button
			type="button"
			onClick={async () => {
				await navigator.clipboard.writeText(value);
				setCopied(true);
				setTimeout(() => setCopied(false), 1500);
			}}
			className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 transition-colors text-xs"
		>
			<ClipboardCopy className="w-3.5 h-3.5" />
			{label && <span>{label}</span>}
			{copied && (
				<span className="text-green-600 dark:text-green-400">copied</span>
			)}
		</button>
	);
}

const inputClass =
	"w-full px-3 py-2 rounded-md border border-zinc-300 dark:border-zinc-600 bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 text-sm font-mono placeholder:text-zinc-400 focus:outline-none focus:ring-2 focus:ring-violet-500 focus:border-transparent";

// ── page ──────────────────────────────────────────────────────────────────────

export default function RingProofPage() {
	const [pageState, setPageState] = useState<PageState>({ phase: "loading" });
	const [myTracker, setMyTracker] = useState("");
	const [myRandomizer, setMyRandomizer] = useState("");
	const [candidateId, setCandidateId] = useState("");
	const [proofState, setProofState] = useState<ProofState>({ phase: "idle" });

	// ── load bulletin board & election ────────────────────────────────────────
	useEffect(() => {
		let cancelled = false;
		(async () => {
			try {
				await wasmReady;
				const wasm = await import("votesecure-js");

				// Fetch raw election JSON for candidate list
				const elRes = await fetch(`${SERVICES_URL}/authority/election`);
				if (!elRes.ok)
					throw new Error(`HTTP ${elRes.status} fetching election`);
				const elJson = (await elRes.json()) as {
					candidates?: Candidate[];
				};
				const candidates: Candidate[] = elJson.candidates ?? [];

				// Fetch bulletins
				const bRes = await fetch(`${SERVICES_URL}/ballotbox/bulletins`);
				if (!bRes.ok) throw new Error(`HTTP ${bRes.status} fetching bulletins`);
				const data = (await bRes.json()) as {
					bulletins: {
						tracker: string;
						bulletin: Record<string, string>;
					}[];
				};

				const rows: BulletinRow[] = [];
				for (const { tracker, bulletin } of data.bulletins) {
					const [tag, b64] = Object.entries(bulletin)[0];
					if (tag !== "BallotSubmission" && tag !== "BallotCast") continue;
					try {
						const info = wasm.parse_bulletin(tag, b64);
						if (!info.ciphertext_b64) continue;
						const comps = JSON.parse(
							wasm.parse_ballot_ciphertext_components(info.ciphertext_b64),
						) as { u_b: string; v_b: string };
						rows.push({
							tracker,
							voter_pseudonym: info.voter_pseudonym,
							ciphertext_b64: info.ciphertext_b64,
							u_b: comps.u_b,
							v_b: comps.v_b,
						});
					} catch {
						// skip unparseable bulletins
					}
				}

				if (!cancelled) setPageState({ phase: "ready", rows, candidates });
			} catch (err) {
				if (!cancelled) setPageState({ phase: "error", message: String(err) });
			}
		})();
		return () => {
			cancelled = true;
		};
	}, []);

	// ── generate LSAG proof ───────────────────────────────────────────────────
	async function handleGenerate() {
		if (pageState.phase !== "ready") return;
		const { rows } = pageState;
		setProofState({ phase: "generating" });
		try {
			await wasmReady;
			const wasm = await import("votesecure-js");

			if (!myTracker) throw new Error("Enter your ballot tracker");
			if (!myRandomizer) throw new Error("Enter your randomizer (base64)");
			if (!candidateId) throw new Error("Select the candidate you voted for");

			const myIdx = rows.findIndex((r) => r.tracker === myTracker);
			if (myIdx === -1)
				throw new Error(
					"Your tracker was not found on the bulletin board. Only submitted ballots appear here.",
				);
			const myRow = rows[myIdx];

			// Parse election via WASM to get the proper Election object
			const elRes = await fetch(`${SERVICES_URL}/authority/election`);
			if (!elRes.ok) throw new Error(`HTTP ${elRes.status}`);
			const elText = await elRes.text();
			const election = wasm.parse_election_from_json(elText);

			const m_x_b64 = wasm.compute_candidate_element(election, candidateId);
			const election_pk_b64 = wasm.get_election_pk(election);

			// Build ring arrays (use all valid rows)
			const ring_ub: string[] = rows.map((r) => r.u_b);
			const ring_w: string[] = rows.map((r) =>
				wasm.compute_ring_w(r.v_b, m_x_b64),
			);

			const key_image_b64 = wasm.compute_key_image(myRandomizer, myRow.u_b);

			const proofJson = wasm.lsag_sign(
				myRandomizer,
				myIdx,
				JSON.stringify(ring_ub),
				JSON.stringify(ring_w),
				key_image_b64,
				election_pk_b64,
				m_x_b64,
			);

			const valid = wasm.lsag_verify(
				proofJson,
				JSON.stringify(ring_ub),
				JSON.stringify(ring_w),
				election_pk_b64,
				m_x_b64,
			);

			setProofState({
				phase: "done",
				proofJson,
				keyImage: key_image_b64,
				valid,
			});
		} catch (err) {
			setProofState({ phase: "error", message: String(err) });
		}
	}

	const rows = pageState.phase === "ready" ? pageState.rows : [];
	const candidates = pageState.phase === "ready" ? pageState.candidates : [];
	const myRow = rows.find((r) => r.tracker === myTracker);
	const myRowIndex = rows.findIndex((r) => r.tracker === myTracker);

	// ── render ────────────────────────────────────────────────────────────────
	return (
		<main className="flex-1 bg-zinc-200 dark:bg-zinc-950 px-6 py-12">
			<div className="w-full max-w-4xl mx-auto space-y-8">
				{/* Header */}
				<header className="text-center">
					<div className="flex justify-center mb-4">
						<div className="p-3 bg-violet-100 dark:bg-violet-900/30 rounded-full">
							<KeyRound className="w-10 h-10 text-violet-600 dark:text-violet-400" />
						</div>
					</div>
					<h1 className="text-4xl font-bold text-zinc-900 dark:text-zinc-50 mb-2">
						Ring Proof
					</h1>
					<p className="text-zinc-600 dark:text-zinc-400 max-w-2xl mx-auto">
						Generate an{" "}
						<span className="font-semibold text-violet-700 dark:text-violet-300">
							LSAG ring signature
						</span>{" "}
						that proves your ballot is on the bulletin board and decrypts to a
						specific candidate — without revealing which entry is yours.
					</p>
				</header>

				{/* How it works */}
				<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700">
					<CardHeader>
						<CardTitle className="text-zinc-900 dark:text-zinc-100 text-lg">
							How it works
						</CardTitle>
					</CardHeader>
					<CardContent className="text-sm text-zinc-600 dark:text-zinc-400 space-y-2">
						<p>
							Each ciphertext{" "}
							<code className="font-mono bg-zinc-100 dark:bg-zinc-800 px-1 rounded">
								(u_b = g^r, v_b = M·pk^r)
							</code>{" "}
							on the board contains your ballot. Given your randomizer{" "}
							<code className="font-mono">r_s</code>, the LSAG protocol proves
							you know the secret for one ring member <em>and</em> that it
							decrypts to candidate X — without revealing which member.
						</p>
						<p>
							The key image{" "}
							<code className="font-mono bg-zinc-100 dark:bg-zinc-800 px-1 rounded">
								I = r_s · H(u_b_s)
							</code>{" "}
							is deterministic per ballot, enabling double-vote detection.
						</p>
						<p className="text-amber-700 dark:text-amber-400 font-medium">
							Phase 2 (browser LSAG). Phase 4 wraps this in a PLONK ZK-SNARK for
							on-chain verification via an Ethereum smart contract.
						</p>
					</CardContent>
				</Card>

				{/* Ring members table */}
				<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700">
					<CardHeader>
						<CardTitle className="text-zinc-900 dark:text-zinc-100">
							Ring members
						</CardTitle>
						<CardDescription className="text-zinc-500 dark:text-zinc-400">
							{pageState.phase === "loading"
								? "Loading bulletins…"
								: pageState.phase === "error"
									? `Error: ${pageState.message}`
									: `${rows.length} ballot${rows.length !== 1 ? "s" : ""} on the board`}
						</CardDescription>
					</CardHeader>
					{pageState.phase === "loading" && (
						<CardContent className="flex justify-center py-8">
							<Loader2 className="w-8 h-8 text-violet-500 animate-spin" />
						</CardContent>
					)}
					{pageState.phase === "error" && (
						<CardContent>
							<p className="text-sm text-red-600 dark:text-red-400 font-mono">
								{pageState.message}
							</p>
						</CardContent>
					)}
					{pageState.phase === "ready" && rows.length > 0 && (
						<CardContent className="p-0">
							<div className="overflow-x-auto">
								<table className="w-full text-sm">
									<thead>
										<tr className="border-b border-zinc-200 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-800/60">
											<th className="text-left px-4 py-2 font-semibold text-zinc-500 dark:text-zinc-400 w-8">
												#
											</th>
											<th className="text-left px-4 py-2 font-semibold text-zinc-500 dark:text-zinc-400">
												Tracker
											</th>
											<th className="text-left px-4 py-2 font-semibold text-zinc-500 dark:text-zinc-400">
												u_b (g^r)
											</th>
										</tr>
									</thead>
									<tbody>
										{rows.map((row, i) => (
											<tr
												// biome-ignore lint/suspicious/noArrayIndexKey: stable index
												key={i}
												className={`border-b border-zinc-100 dark:border-zinc-800 last:border-0 transition-colors ${
													row.tracker === myTracker
														? "bg-violet-50 dark:bg-violet-900/20"
														: "hover:bg-zinc-50 dark:hover:bg-zinc-800/40"
												}`}
											>
												<td className="px-4 py-2 text-zinc-400 tabular-nums">
													{i}
												</td>
												<td className="px-4 py-2 font-mono text-xs text-zinc-700 dark:text-zinc-300 max-w-[180px] truncate">
													{row.tracker}
												</td>
												<td className="px-4 py-2 font-mono text-xs text-zinc-500 dark:text-zinc-500">
													{`${row.u_b.slice(0, 16)}…`}
												</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						</CardContent>
					)}
					{pageState.phase === "ready" && rows.length === 0 && (
						<CardContent>
							<p className="text-sm text-zinc-500 dark:text-zinc-400 text-center py-4">
								No ballots on the board yet. Submit a ballot via the Election
								page first.
							</p>
						</CardContent>
					)}
				</Card>

				{/* Input form */}
				<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700">
					<CardHeader>
						<CardTitle className="text-zinc-900 dark:text-zinc-100">
							Prove your vote
						</CardTitle>
						<CardDescription className="text-zinc-500 dark:text-zinc-400">
							Enter your ballot details. The randomizer{" "}
							<code className="font-mono text-xs">r_s</code> is shown on the
							Election page after submitting your ballot.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-5">
						{/* Tracker */}
						<div className="space-y-1.5">
							<Label
								htmlFor="tracker"
								className="text-zinc-700 dark:text-zinc-300"
							>
								Your ballot tracker
							</Label>
							<input
								id="tracker"
								className={inputClass}
								placeholder="Paste your tracker here"
								value={myTracker}
								onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
									setMyTracker(e.target.value)
								}
							/>
							{myTracker && myRow ? (
								<p className="text-xs text-green-600 dark:text-green-400">
									Found at ring index {myRowIndex}
								</p>
							) : myTracker ? (
								<p className="text-xs text-amber-600 dark:text-amber-400">
									Tracker not found on the board yet
								</p>
							) : null}
						</div>

						{/* Randomizer */}
						<div className="space-y-1.5">
							<Label
								htmlFor="randomizer"
								className="text-zinc-700 dark:text-zinc-300"
							>
								Ballot randomizer <code className="font-mono text-xs">r_s</code>{" "}
								<span className="text-zinc-400 font-normal text-xs">
									(base64, 32 bytes)
								</span>
							</Label>
							<input
								id="randomizer"
								className={inputClass}
								placeholder="base64-encoded 32-byte scalar"
								value={myRandomizer}
								onChange={(e: React.ChangeEvent<HTMLInputElement>) =>
									setMyRandomizer(e.target.value)
								}
							/>
						</div>

						{/* Candidate */}
						<div className="space-y-1.5">
							<Label className="text-zinc-700 dark:text-zinc-300">
								Candidate you voted for
							</Label>
							{candidates.length === 0 ? (
								<p className="text-xs text-zinc-400">Loading candidates…</p>
							) : (
								<div className="flex flex-wrap gap-2">
									{candidates.map((c) => (
										<button
											key={c.id}
											type="button"
											onClick={() => setCandidateId(c.id)}
											className={`px-4 py-2 rounded-lg border text-sm font-medium transition-colors ${
												candidateId === c.id
													? "bg-violet-600 text-white border-violet-600"
													: "bg-white dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 border-zinc-300 dark:border-zinc-600 hover:border-violet-400"
											}`}
										>
											{c.name}
										</button>
									))}
								</div>
							)}
						</div>

						<Button
							onClick={handleGenerate}
							disabled={
								proofState.phase === "generating" ||
								!myTracker ||
								!myRandomizer ||
								!candidateId ||
								rows.length === 0 ||
								pageState.phase !== "ready"
							}
							className="w-full bg-violet-600 hover:bg-violet-700 text-white"
						>
							{proofState.phase === "generating" ? (
								<>
									<Loader2 className="w-4 h-4 mr-2 animate-spin" />
									Generating ring signature…
								</>
							) : (
								<>
									<ShieldCheck className="w-4 h-4 mr-2" />
									Generate LSAG Proof
								</>
							)}
						</Button>
					</CardContent>
				</Card>

				{/* Results */}
				{proofState.phase === "error" && (
					<Card className="bg-white dark:bg-zinc-900 border-red-300 dark:border-red-700">
						<CardContent className="flex items-start gap-3 py-5">
							<XCircle className="w-5 h-5 text-red-500 mt-0.5 shrink-0" />
							<p className="text-sm text-red-700 dark:text-red-400 font-mono break-all">
								{proofState.message}
							</p>
						</CardContent>
					</Card>
				)}

				{proofState.phase === "done" && (
					<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700">
						<CardHeader>
							<div className="flex items-center gap-3">
								{proofState.valid ? (
									<CheckCircle2 className="w-6 h-6 text-green-500" />
								) : (
									<XCircle className="w-6 h-6 text-red-500" />
								)}
								<CardTitle className="text-zinc-900 dark:text-zinc-100">
									{proofState.valid ? "Proof verified" : "Proof invalid"}
								</CardTitle>
								<Badge
									variant="outline"
									className={
										proofState.valid
											? "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300 border-transparent"
											: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300 border-transparent"
									}
								>
									{proofState.valid ? "VALID" : "INVALID"}
								</Badge>
							</div>
							<CardDescription className="text-zinc-500 dark:text-zinc-400">
								Ring size: {rows.length} · LSAG over Ristretto255
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-4">
							{/* Key image */}
							<div className="space-y-1">
								<div className="flex items-center gap-2">
									<span className="text-sm font-semibold text-zinc-700 dark:text-zinc-300">
										Key image I
									</span>
									<CopyButton value={proofState.keyImage} label="copy" />
								</div>
								<p className="font-mono text-xs text-zinc-600 dark:text-zinc-400 break-all bg-zinc-50 dark:bg-zinc-800 p-2 rounded">
									{proofState.keyImage}
								</p>
								<p className="text-xs text-zinc-400">
									Deterministic per ballot — submitting two proofs with the same
									ballot produces the same key image, enabling double-vote
									detection.
								</p>
							</div>

							{/* Proof JSON */}
							<div className="space-y-1">
								<div className="flex items-center gap-2">
									<span className="text-sm font-semibold text-zinc-700 dark:text-zinc-300">
										Proof JSON
									</span>
									<CopyButton value={proofState.proofJson} label="copy" />
								</div>
								<pre className="font-mono text-xs text-zinc-600 dark:text-zinc-400 bg-zinc-50 dark:bg-zinc-800 p-3 rounded overflow-x-auto max-h-64 overflow-y-auto">
									{JSON.stringify(JSON.parse(proofState.proofJson), null, 2)}
								</pre>
							</div>

							<p className="text-xs text-zinc-400 dark:text-zinc-500">
								Phase 3–4: this proof will be wrapped in a PLONK ZK-SNARK via
								SnarkJS + Circom so an Ethereum smart contract can verify it
								on-chain without knowing the ring member index.
							</p>
						</CardContent>
					</Card>
				)}
			</div>
		</main>
	);
}
