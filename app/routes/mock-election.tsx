import { useEffect, useState } from "react";
import init, { add } from "vote-secure-js";
import type { Route } from "./+types/mock-election";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Mock Election | Vote Insecure Research" },
		{
			name: "description",
			content: "Run a mock digital election to test security protocols.",
		},
	];
}

interface Candidate {
	id: number;
	name: string;
	votes: number;
}

export default function MockElection() {
	const [candidates, setCandidates] = useState<Candidate[]>([
		{ id: 1, name: "Candidate Alpha", votes: 0 },
		{ id: 2, name: "Candidate Beta", votes: 0 },
		{ id: 3, name: "Candidate Gamma", votes: 0 },
	]);
	const [isWasmLoaded, setIsWasmLoaded] = useState(false);
	const [totalVotes, setTotalVotes] = useState(0);

	useEffect(() => {
		init()
			.then(() => setIsWasmLoaded(true))
			.catch(console.error);
	}, []);

	const handleVote = (id: number) => {
		setCandidates(
			candidates.map((c) => {
				if (c.id === id) {
					// Demonstrate Wasm integration using the 'add' function from Rust
					// Even though it's overkill for +1, it proves the pipeline works.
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
		<main className="min-h-screen bg-slate-50 py-12">
			<div className="container mx-auto px-6 max-w-4xl">
				<header className="mb-12">
					<h1 className="text-4xl font-bold text-slate-900 mb-4">
						Mock Election Dashboard
					</h1>
					<p className="text-slate-600">
						This is a research environment for testing election integrity.
						{isWasmLoaded ? (
							<span className="ml-2 inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800">
								Wasm Module Active
							</span>
						) : (
							<span className="ml-2 inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-amber-100 text-amber-800">
								Loading Wasm...
							</span>
						)}
					</p>
				</header>

				<div className="grid md:grid-cols-2 gap-8">
					{/* Voting Interface */}
					<div className="bg-white p-8 rounded-2xl shadow-sm border border-slate-200">
						<h2 className="text-xl font-bold mb-6">Cast Your Ballot</h2>
						<div className="space-y-4">
							{candidates.map((candidate) => (
								<button
									type="submit"
									key={candidate.id}
									onClick={() => handleVote(candidate.id)}
									className="w-full flex justify-between items-center p-4 rounded-xl border border-slate-200 hover:border-blue-500 hover:bg-blue-50 transition-all group"
								>
									<span className="font-medium text-slate-700 group-hover:text-blue-700">
										{candidate.name}
									</span>
									<div className="bg-slate-100 group-hover:bg-blue-100 p-2 rounded-lg transition-colors">
										<VoteIcon />
									</div>
								</button>
							))}
						</div>
						<p className="mt-6 text-xs text-slate-400 italic">
							Note: In this research mock-up, votes are counted locally. In a
							real-world scenario, these would be cryptographically signed and
							sent to a secure ledger.
						</p>
					</div>

					{/* Results Sidebar */}
					<div className="space-y-6">
						<div className="bg-slate-900 text-white p-8 rounded-2xl shadow-xl">
							<h2 className="text-xl font-bold mb-6 text-blue-400">
								Live Audit Trail
							</h2>
							<div className="space-y-4">
								{candidates.map((candidate) => {
									const percentage =
										totalVotes > 0 ? (candidate.votes / totalVotes) * 100 : 0;
									return (
										<div key={candidate.id}>
											<div className="flex justify-between text-sm mb-1">
												<span>{candidate.name}</span>
												<span className="font-mono">
													{candidate.votes} votes
												</span>
											</div>
											<div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
												<div
													className="bg-blue-500 h-full transition-all duration-500"
													style={{ width: `${percentage}%` }}
												></div>
											</div>
										</div>
									);
								})}
							</div>
							<div className="mt-8 pt-6 border-t border-slate-800 flex justify-between items-end">
								<div>
									<div className="text-slate-400 text-xs uppercase tracking-wider">
										Total Ballots
									</div>
									<div className="text-3xl font-bold font-mono">
										{totalVotes}
									</div>
								</div>
								<div className="text-right">
									<div className="text-slate-400 text-xs uppercase tracking-wider">
										Status
									</div>
									<div className="text-green-400 font-bold">ACTIVE</div>
								</div>
							</div>
						</div>

						<div className="bg-blue-50 p-6 rounded-2xl border border-blue-100">
							<h3 className="font-bold text-blue-800 mb-2 text-sm uppercase tracking-wide">
								Security Analytics
							</h3>
							<p className="text-blue-700 text-sm">
								Each vote is being processed through our Rust-based WebAssembly
								layer to demonstrate high-performance, verifiable tallying
								logic.
							</p>
						</div>
					</div>
				</div>
			</div>
		</main>
	);
}

function VoteIcon() {
	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			fill="none"
			viewBox="0 0 24 24"
			strokeWidth={2}
			stroke="currentColor"
			className="w-5 h-5"
		>
			<title>a paper airplane</title>
			<path
				strokeLinecap="round"
				strokeLinejoin="round"
				d="M6 12L3.269 3.126A59.768 59.768 0 0121.485 12 59.77 59.77 0 013.27 20.876L5.999 12zm0 0h7.5"
			/>
		</svg>
	);
}
