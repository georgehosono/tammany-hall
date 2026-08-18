import { ArrowRight } from "lucide-react";
import { Link } from "react-router";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import type { Route } from "./+types/route";

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "VoteInsecure" },
		{
			name: "description",
			content: "A demonstration of election vulnerabilities",
		},
	];
}

// One card per real route, in the order a first-time visitor would walk
// them -- this page's only job is to explain the demo and point at them,
// not to restate what each page already explains itself.
const STEPS = [
	{
		title: "1. Election",
		description:
			"Authenticate as a voter, pick a candidate, and cast a real, signed ballot through the digital ballot box.",
		href: "/election",
	},
	{
		title: "2. Bulletins",
		description:
			"Browse every bulletin the digital ballot box has posted -- the public record a real deployment would publish.",
		href: "/bulletins",
	},
	{
		title: "3. Ballot Check",
		description:
			"Play the ballot-check authority: respond to a voter's challenge and confirm their ballot was recorded honestly.",
		href: "/ballot-check",
	},
	{
		title: "4. Deploy Contract",
		description:
			"Deploy a per-candidate BallotPayoutHonk contract to a local anvil chain -- the vote-buyer's side of the attack.",
		href: "/deploy-contract",
	},
	{
		title: "5. Sell Your Vote",
		description:
			"Prove, in zero knowledge and entirely in your browser, that your cast ballot contains a specific candidate's vote -- then claim a payout without ever revealing your vote.",
		href: "/sell-vote",
	},
] as const;

export default function Home() {
	return (
		<main className="min-h-screen bg-slate-50 text-slate-900 font-sans dark:bg-slate-950 dark:text-slate-50">
			<section className="py-20 bg-slate-900 text-white dark:bg-slate-950">
				<div className="container mx-auto px-6 max-w-3xl">
					<h1 className="text-5xl md:text-6xl font-extrabold tracking-tight mb-6 font-mono text-blue-400">
						vote-insecure
					</h1>
					<p className="text-xl text-slate-300 mb-10 leading-relaxed">
						A research demo of a ballot-selling attack against digital
						elections: a voter casts a real, signed ballot through the normal
						flow, then proves -- in zero knowledge, without revealing which
						candidate they voted for or any other secret -- that their ballot
						contains a specific candidate's vote. A per-candidate on-chain
						contract pays out against that proof, letting a vote-buyer verify
						compliance without the voter ever disclosing their vote directly. It
						is intentionally insecure, built for educational and research
						purposes.
					</p>
					<Button
						asChild
						size="lg"
						className="bg-blue-600 hover:bg-blue-700 text-white font-bold h-14 px-8"
					>
						<Link to="/election">
							Start: Cast a Ballot
							<ArrowRight className="w-5 h-5 ml-2" />
						</Link>
					</Button>
				</div>
			</section>

			<section className="py-24 container mx-auto px-6">
				<h2 className="text-3xl font-bold mb-10 text-center">Walk the flow</h2>
				<div className="grid md:grid-cols-2 gap-6 max-w-4xl mx-auto">
					{STEPS.map((step) => (
						<Link key={step.href} to={step.href}>
							<Card className="h-full hover:shadow-md transition-shadow">
								<CardHeader>
									<CardTitle>{step.title}</CardTitle>
									<CardDescription>{step.description}</CardDescription>
								</CardHeader>
							</Card>
						</Link>
					))}
				</div>
			</section>
		</main>
	);
}
