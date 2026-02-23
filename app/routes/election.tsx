import { Send } from "lucide-react";
import { useLoaderData } from "react-router";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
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

export default function ElectionPage() {
	const election = useLoaderData<typeof loader>();

	if (!election) {
		return (
			<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex items-center justify-center">
				<div className="text-center">
					<h1 className="text-2xl font-bold text-slate-900 dark:text-slate-50 mb-3">
						Election Unavailable
					</h1>
					<p className="text-slate-500 dark:text-slate-400">
						Could not connect to the election server. Please try again later.
					</p>
				</div>
			</main>
		);
	}

	return (
		<main className="flex-1 bg-slate-50 dark:bg-slate-950 flex items-center justify-center px-6">
			<div className="w-full max-w-2xl">
				<header className="mb-8 text-center">
					<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
						{election.title}
					</h1>
					<p className="text-slate-600 dark:text-slate-400">
						{election.description}
					</p>
				</header>

				<Card>
					<CardHeader>
						<CardTitle>Cast Your Ballot</CardTitle>
						<CardDescription>
							Select a candidate to record your vote.
						</CardDescription>
					</CardHeader>
					<CardContent className="space-y-4">
						{election.candidates.map((candidate) => (
							<Button
								key={candidate.id}
								variant="outline"
								className="w-full justify-between h-16 text-lg font-medium hover:bg-blue-50 hover:text-blue-700 hover:border-blue-200 dark:hover:bg-blue-900/20 dark:hover:text-blue-400 dark:hover:border-blue-800"
							>
								{candidate.name}
								<div className="bg-slate-100 dark:bg-slate-800 p-2 rounded-lg">
									<Send className="w-5 h-5" />
								</div>
							</Button>
						))}
					</CardContent>
				</Card>
			</div>
		</main>
	);
}
