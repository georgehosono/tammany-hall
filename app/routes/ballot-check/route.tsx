import { Search, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardFooter,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Ballot Check | Vote Insecure Research" },
		{
			name: "description",
			content: "Verify your ballot was correctly recorded using your tracker.",
		},
	];
}

export default function BallotCheckPage() {
	const [tracker, setTracker] = useState("");

	const onCheck = (e: React.FormEvent) => {
		e.preventDefault();
		// TODO: wire up to the BCA protocol
	};

	return (
		<main className="flex-1 bg-zinc-200 dark:bg-zinc-950 flex items-center justify-center px-6">
			<div className="w-full max-w-2xl">
				<header className="mb-8 text-center">
					<div className="flex justify-center mb-4">
						<div className="p-3 bg-amber-100 dark:bg-amber-900/30 rounded-full">
							<ShieldAlert className="w-10 h-10 text-amber-600 dark:text-amber-400" />
						</div>
					</div>
					<h1 className="text-4xl font-bold text-zinc-900 dark:text-zinc-50 mb-2">
						Ballot Checking Application
					</h1>
					<p className="text-zinc-600 dark:text-zinc-400">
						Paste your ballot tracker below to verify your vote was recorded
						correctly — without revealing how you voted.
					</p>
				</header>

				<Card className="bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 shadow-md">
					<CardHeader>
						<CardTitle className="text-zinc-900 dark:text-zinc-100">
							Enter Ballot Tracker
						</CardTitle>
						<CardDescription className="text-zinc-500 dark:text-zinc-400">
							Your tracker was provided after submitting your ballot. It is a
							unique identifier that lets you verify your vote on the public
							bulletin board.
						</CardDescription>
					</CardHeader>
					<CardContent>
						<form id="check-form" onSubmit={onCheck}>
							<label
								htmlFor="tracker-input"
								className="block text-sm font-medium text-zinc-700 dark:text-zinc-300 mb-2"
							>
								Ballot Tracker
							</label>
							<textarea
								id="tracker-input"
								rows={3}
								value={tracker}
								onChange={(e) => setTracker(e.target.value)}
								placeholder="Paste your ballot tracker here…"
								className="w-full font-mono text-sm px-3 py-2 rounded-lg border border-zinc-300 dark:border-zinc-600 bg-zinc-50 dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 placeholder-zinc-400 dark:placeholder-zinc-500 focus:outline-none focus:ring-2 focus:ring-amber-500 focus:border-transparent resize-none"
							/>
						</form>
					</CardContent>
					<CardFooter>
						<Button
							type="submit"
							form="check-form"
							disabled={tracker.trim().length === 0}
							className="w-full h-12 text-base font-semibold bg-amber-600 hover:bg-amber-700 dark:bg-amber-500 dark:hover:bg-amber-600 text-white"
						>
							<Search className="w-4 h-4 mr-2" />
							Check Ballot
						</Button>
					</CardFooter>
				</Card>
			</div>
		</main>
	);
}
