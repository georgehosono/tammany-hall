import { ArrowRight } from "lucide-react";
import { Link } from "react-router";
import { Button } from "~/components/ui/button";
import type { RouteHandle } from "~/lib/surface";
import type { Route } from "./+types/route";

// Home uses the same `official` surface as the Voting App -- navy masthead,
// Public Sans, flat cards, hairline rules.
export const handle = { surface: "official" } satisfies RouteHandle;

export function meta(_: Route.MetaArgs) {
	return [
		{ title: "Tammany Hall" },
		{
			name: "description",
			content:
				"A research demo of a vote-selling attack against VoteSecure, an internet voting platform intended for elections for US government.",
		},
	];
}

const VOTESECURE_URL = "https://github.com/FreeAndFair/VoteSecure";

const link =
	"font-medium text-primary underline underline-offset-2 hover:no-underline";

function Rule() {
	return (
		<div className="my-10 h-px" style={{ background: "var(--vi-rule)" }} />
	);
}

function H2({ children }: { children: React.ReactNode }) {
	return <h2 className="vi-display mt-2 mb-3 text-2xl">{children}</h2>;
}

function H3({ children }: { children: React.ReactNode }) {
	return <h3 className="vi-display mt-8 mb-2 text-lg">{children}</h3>;
}

function P({ children }: { children: React.ReactNode }) {
	return (
		<p className="mt-3 text-[15px] leading-relaxed text-foreground">
			{children}
		</p>
	);
}

export default function Home() {
	return (
		<>
			<div
				className="px-4 py-3.5 sm:px-6"
				style={{ background: "var(--vi-masthead)" }}
			>
				<div className="container mx-auto flex flex-wrap items-center gap-x-3 gap-y-1">
					<span
						className="text-[15px] font-bold"
						style={{ color: "var(--vi-masthead-foreground, #fff)" }}
					>
						Tammany Hall
					</span>
					<span
						className="hidden text-md sm:inline"
						style={{ color: "var(--vi-masthead-muted)" }}
					>
						|
					</span>
					<span
						className="text-sm"
						style={{ color: "var(--vi-masthead-muted)" }}
					>
						the dangers of internet voting
					</span>
				</div>
			</div>

			<main className="flex-1 bg-background px-4 py-12 sm:px-6">
				<div className="mx-auto w-full max-w-3xl">
					<h1 className="vi-display text-4xl md:text-5xl">Tammany Hall</h1>
					<p className="mt-4 text-lg leading-relaxed text-foreground">
						A research demo of a vote-selling attack against{" "}
						<a
							className={link}
							href={VOTESECURE_URL}
							target="_blank"
							rel="noreferrer"
						>
							VoteSecure
						</a>
						, an internet voting platform intended for use in elections for US
						government. Security researchers have long considered internet
						voting unfit for high-stakes elections, and this is the clearest
						demonstration of why.
					</p>

					<div className="mt-6 flex flex-wrap gap-3">
						<Button asChild className="h-11">
							<Link to="/voting-app">
								Open the Voting App
								<ArrowRight className="ml-2 size-4" />
							</Link>
						</Button>
						<Button asChild variant="outline" className="h-11">
							<Link to="/sell-vote">Sell Your Vote</Link>
						</Button>
					</div>

					<Rule />

					<H2>Voting</H2>
					<P>
						This site runs a mock election using the VoteSecure SDK. You can go
						through the same ballot-casting flow VoteSecure's users would.
						Here's how it works.
					</P>

					<H3>Submitting a vote</H3>
					<P>
						The Voting Application is your main way of interacting with the
						election. You can reach it at{" "}
						<Link className={link} to="/voting-app">
							/voting-app
						</Link>
						. The voting app encrypts your choices and lets you submit your
						ballot. Once you submit your ballot, you will see a{" "}
						<strong>ballot tracker</strong>.
					</P>
					<P>
						You can <em>submit</em> any number of votes. You can only{" "}
						<em>cast</em> one vote, and only cast votes get counted in the final
						tally. You can <em>check</em> a vote after submitting it, and you
						can cast a vote after checking it.
					</P>
					<P>
						For this demo, anyone is allowed to vote. Every time you load{" "}
						<Link className={link} to="/voting-app">
							/voting-app
						</Link>{" "}
						you are issued a new pseudonym to vote under. This makes it easy to
						test multiple different flows. VoteSecure includes a system for
						authenticating voters, but we ignore it for this demo.
					</P>

					<H3>Checking your vote (optional)</H3>
					<P>
						VoteSecure's checking protocol lets you decrypt your ballot on a
						second device. Here's how to do it:
					</P>
					<ol className="mt-3 space-y-3 text-[15px] leading-relaxed text-foreground">
						<li className="flex gap-3">
							<span className="font-semibold text-primary tabular-nums">
								1.
							</span>
							<span>
								Choose <em>Check Ballot</em> on your Voting App.
							</span>
						</li>
						<li className="flex gap-3">
							<span className="font-semibold text-primary tabular-nums">
								2.
							</span>
							<span>
								Open your Ballot Check App by navigating to{" "}
								<Link className={link} to="/ballot-check">
									/ballot-check
								</Link>{" "}
								on another device. If you don't have another device, just open
								it in another tab for this demo.
							</span>
						</li>
						<li className="flex gap-3">
							<span className="font-semibold text-primary tabular-nums">
								3.
							</span>
							<span>
								Paste your <strong>ballot tracker</strong> from your Voting App
								into your Ballot Check App.
							</span>
						</li>
						<li className="flex gap-3">
							<span className="font-semibold text-primary tabular-nums">
								4.
							</span>
							<span>
								Verify that the BCA public key on the Voting App matches the one
								on the Ballot Check App.
								<span className="mt-1.5 block border-l-2 border-[color:var(--vi-rule)] pl-3 text-[13px] text-muted-foreground">
									The string you see on the Voting App is just what VoteSecure's
									SDK gives us. It's buggy, and the numbers won't match even
									when they should. Just click approve.
								</span>
							</span>
						</li>
						<li className="flex gap-3">
							<span className="font-semibold text-primary tabular-nums">
								5.
							</span>
							<span>
								View your ballots on the Ballot Check App. Verify that the
								ballot shown is the one you submitted. If it is, great! If not,
								you can't really do anything.
							</span>
						</li>
					</ol>

					<H3>Casting your ballot</H3>
					<P>
						You can cast your ballot without checking it. You can also cast a
						vote that you've already checked. To cast your vote, simply select{" "}
						<strong>Cast My Ballot</strong> on your Voting App.
					</P>

					<Rule />

					<H2>Bulletin Board</H2>
					<P>
						You can view all the bulletins for the election at{" "}
						<Link className={link} to="/bulletins">
							/bulletins
						</Link>
						. These include records of every ballot submitted and cast. The
						bulletin board also includes the ciphertext of every encrypted vote.
					</P>

					<Rule />

					<H2>Selling your vote</H2>
					<P>
						Selling your vote is as easy as casting it! Before casting your
						vote, navigate to{" "}
						<Link className={link} to="/sell-vote">
							/sell-vote
						</Link>{" "}
						and see who is buying votes. If you vote for the right person, you
						can get paid!
					</P>
					<P>
						To sell your vote, submit a ballot for the right candidate. Choose
						to <em>check</em> the ballot instead of casting it. When you check
						your ballot, you will see your <strong>ballot randomizer</strong>.
						This is a secret piece of information that the Voting App and Ballot
						Check App aren't supposed to show you. But they have this info, so
						it's possible for them to show it to you. Write down the ballot
						randomizer.
					</P>
					<P>
						Go back to the Voting App, and <em>cast</em> the ballot you just
						checked. Write down your <strong>cast ballot tracker</strong>.
					</P>
					<P>
						Go to{" "}
						<Link className={link} to="/sell-vote">
							/sell-vote
						</Link>
						. Paste your cast ballot tracker and randomizer into the right
						fields. Click <em>Prove in Browser</em> to generate a zero-knowledge
						proof of how you voted. This could take up to 5 minutes. Then click{" "}
						<em>Claim Payout</em> to receive fake Ethereum to a fake wallet.
					</P>
				</div>
			</main>
		</>
	);
}
