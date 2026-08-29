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

// Home has no `handle` -- it uses the default `neutral` surface (the research
// demo's own layer). Each card is tagged with the party that runs that page,
// which the pages themselves then look the part of.
const PARTY_TAG: Record<string, string> = {
	authority: "text-blue-800 dark:text-blue-300",
	verifier: "text-amber-700 dark:text-amber-400",
	buyer: "text-red-700 dark:text-red-400",
};

const STEPS = [
	{
		title: "1. Election",
		tag: "Election Authority",
		party: "authority",
		description:
			"Authenticate as a voter, pick a candidate, and cast a real, signed ballot through the digital ballot box.",
		href: "/voting-app",
	},
	{
		title: "2. Bulletins",
		tag: "Election Authority",
		party: "authority",
		description:
			"Browse every bulletin the digital ballot box has posted -- the public record a real deployment would publish.",
		href: "/bulletins",
	},
	{
		title: "3. Ballot Check",
		tag: "Independent · separate device",
		party: "verifier",
		description:
			"Play the ballot-check authority: respond to a voter's challenge and confirm their ballot was recorded honestly.",
		href: "/ballot-check",
	},
	{
		title: "4. Deploy Contract",
		tag: "Vote buyer",
		party: "buyer",
		description:
			"Deploy a per-candidate BallotPayoutHonk contract to a local anvil chain -- the vote-buyer's side of the attack.",
		href: "/deploy-contract",
	},
	{
		title: "5. Sell Your Vote",
		tag: "Vote buyer",
		party: "buyer",
		description:
			"Prove, in zero knowledge and entirely in your browser, that your cast ballot contains a specific candidate's vote -- then claim a payout without ever revealing your vote.",
		href: "/sell-vote",
	},
] as const;

export default function Home() {
	return (
		<main className="flex-1 bg-background">
			{/* The hero is always dark -- an intentional anchor for the demo. */}
			<section className="bg-[#020617] py-20 text-white">
				<div className="container mx-auto max-w-3xl px-6">
					<h1 className="mb-6 font-mono text-5xl font-extrabold tracking-tight text-blue-400 md:text-6xl">
						vote-insecure
					</h1>
					<p className="mb-10 text-xl leading-relaxed text-slate-300">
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
						className="h-14 bg-blue-600 px-8 font-bold text-white hover:bg-blue-700"
					>
						<Link to="/voting-app">
							Start: Cast a Ballot
							<ArrowRight className="ml-2 h-5 w-5" />
						</Link>
					</Button>
				</div>
			</section>

			<section className="container mx-auto px-6 py-24">
				<h2 className="mb-3 text-center text-3xl font-bold">Walk the flow</h2>
				<p className="mx-auto mb-10 max-w-xl text-center text-sm text-muted-foreground">
					Each page is run by a different party -- the tag on each card -- and
					looks the part.
				</p>
				<div className="mx-auto grid max-w-4xl gap-6 md:grid-cols-2">
					{STEPS.map((step) => (
						<Link key={step.href} to={step.href}>
							<Card className="h-full transition-shadow hover:shadow-md">
								<CardHeader>
									<span
										className={`text-[11px] font-bold uppercase tracking-wide ${PARTY_TAG[step.party]}`}
									>
										{step.tag}
									</span>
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
