import { Send } from "lucide-react";
import { useEffect, useState } from "react";
import { useLoaderData } from "react-router";
import init, { add } from "vote-secure-js";
import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardFooter,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import { Progress } from "~/components/ui/progress";
import { Separator } from "~/components/ui/separator";
import type { Election } from "~/types/election";
import type { Route } from "./+types/election";

export async function loader() {
	try {
		const apiUrl = process.env.ELECTION_API_URL ?? "http://localhost:3001";
		const res = await fetch(`${apiUrl}/election`);
		if (!res.ok) return null;
		return (await res.json()) as Election;
	} catch {
		return null;
	}
}

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Election | Vote Insecure Research" },
		{
			name: "description",
			content: "Run a digital election to test security protocols.",
		},
	];
}

interface CandidateWithVotes {
	id: string;
	name: string;
	votes: number;
}

export default function ElectionPage() {
	const election = useLoaderData<typeof loader>();

	const [candidates, setCandidates] = useState<CandidateWithVotes[]>(
		election?.candidates.map((c) => ({ id: c.id, name: c.name, votes: 0 })) ??
			[],
	);
	const [isWasmLoaded, setIsWasmLoaded] = useState(false);
	const [totalVotes, setTotalVotes] = useState(0);

	useEffect(() => {
		init()
			.then(() => setIsWasmLoaded(true))
			.catch(console.error);
	}, []);

	if (!election) {
		return (
			<main className="min-h-screen bg-slate-50 py-12 dark:bg-slate-950">
				<div className="container mx-auto px-6 max-w-4xl">
					<div className="text-center py-24">
						<h1 className="text-2xl font-bold text-slate-900 dark:text-slate-50 mb-3">
							Election Unavailable
						</h1>
						<p className="text-slate-500 dark:text-slate-400">
							Could not connect to the election server. Please try again later.
						</p>
					</div>
				</div>
			</main>
		);
	}

	const handleVote = (id: string) => {
		setCandidates(
			candidates.map((c) => {
				if (c.id === id) {
					const newCount = isWasmLoaded
						? Number(add(BigInt(c.votes), BigInt(1)))
						: c.votes + 1;
					return { ...c, votes: newCount };
				}
				return c;
			}),
		);
		setTotalVotes((prev) => prev + 1);
	};

	return (
		<main className="min-h-screen bg-slate-50 py-12 dark:bg-slate-950">
			<div className="container mx-auto px-6 max-w-4xl">
				<header className="mb-12">
					<div className="flex items-center gap-3 mb-4">
						<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50">
							{election.title}
						</h1>
						{isWasmLoaded ? (
							<Badge
								variant="secondary"
								className="bg-green-100 text-green-800 hover:bg-green-100 dark:bg-green-900 dark:text-green-100"
							>
								Wasm Module Active
							</Badge>
						) : (
							<Badge variant="outline" className="animate-pulse">
								Loading Wasm...
							</Badge>
						)}
					</div>
					<p className="text-slate-600 dark:text-slate-400">
						{election.description}
					</p>
				</header>

				<div className="grid md:grid-cols-2 gap-8">
					{/* Voting Interface */}
					<Card>
						<CardHeader>
							<CardTitle>Cast Your Ballot</CardTitle>
							<CardDescription>
								Select a candidate to record your vote.
							</CardDescription>
						</CardHeader>
						<CardContent className="space-y-4">
							{candidates.map((candidate) => (
								<Button
									key={candidate.id}
									variant="outline"
									className="w-full justify-between h-14 text-lg font-medium hover:bg-blue-50 hover:text-blue-700 hover:border-blue-200 dark:hover:bg-blue-900/20 dark:hover:text-blue-400 dark:hover:border-blue-800"
									onClick={() => handleVote(candidate.id)}
								>
									{candidate.name}
									<div className="bg-slate-100 dark:bg-slate-800 p-2 rounded-lg group-hover:bg-blue-100 dark:group-hover:bg-blue-900 transition-colors">
										<Send className="w-5 h-5" />
									</div>
								</Button>
							))}
						</CardContent>
						<CardFooter>
							<p className="text-xs text-slate-400 italic">
								Note: In this research mock-up, votes are counted locally. In a
								real-world scenario, these would be cryptographically signed and
								sent to a secure ledger.
							</p>
						</CardFooter>
					</Card>

					{/* Results Sidebar */}
					<div className="space-y-6">
						<Card className="bg-slate-900 text-white border-slate-800 shadow-xl">
							<CardHeader>
								<CardTitle className="text-blue-400">
									Live Audit Trail
								</CardTitle>
							</CardHeader>
							<CardContent className="space-y-6">
								{candidates.map((candidate) => {
									const percentage =
										totalVotes > 0 ? (candidate.votes / totalVotes) * 100 : 0;
									return (
										<div key={candidate.id} className="space-y-2">
											<div className="flex justify-between text-sm">
												<span className="font-medium">{candidate.name}</span>
												<span className="font-mono text-slate-400">
													{candidate.votes} votes
												</span>
											</div>
											<Progress
												value={percentage}
												className="h-2 bg-slate-800"
											/>
										</div>
									);
								})}
							</CardContent>
							<Separator className="bg-slate-800" />
							<CardFooter className="flex justify-between items-end pt-6">
								<div>
									<div className="text-slate-400 text-xs uppercase tracking-wider mb-1">
										Total Ballots
									</div>
									<div className="text-3xl font-bold font-mono">
										{totalVotes}
									</div>
								</div>
								<div className="text-right">
									<div className="text-slate-400 text-xs uppercase tracking-wider mb-1">
										Status
									</div>
									<Badge className="bg-green-500 hover:bg-green-500 text-slate-950 font-bold">
										{election.status.toUpperCase()}
									</Badge>
								</div>
							</CardFooter>
						</Card>

						<Card className="bg-blue-50 dark:bg-blue-950/30 border-blue-100 dark:border-blue-900">
							<CardHeader className="pb-2">
								<CardTitle className="text-sm font-bold text-blue-800 dark:text-blue-300 uppercase tracking-wide">
									Security Analytics
								</CardTitle>
							</CardHeader>
							<CardContent>
								<p className="text-blue-700 dark:text-blue-400 text-sm leading-relaxed">
									Each vote is being processed through our Rust-based
									WebAssembly layer to demonstrate high-performance, verifiable
									tallying logic.
								</p>
							</CardContent>
						</Card>
					</div>
				</div>
			</div>
		</main>
	);
}
