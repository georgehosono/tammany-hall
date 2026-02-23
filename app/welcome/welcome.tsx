import { Button } from "~/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "~/components/ui/card";

export function Welcome() {
	return (
		<main className="min-h-screen bg-slate-50 text-slate-900 font-sans dark:bg-slate-950 dark:text-slate-50">
			{/* Hero Section */}
			<section className="relative py-20 overflow-hidden bg-slate-900 text-white dark:bg-slate-950">
				<div className="container mx-auto px-6 relative z-10">
					<div className="max-w-3xl">
						<h1 className="text-5xl md:text-7xl font-extrabold tracking-tight mb-6">
							Securing the Future of{" "}
							<span className="text-blue-500">Digital Democracy</span>
						</h1>
						<p className="text-xl md:text-2xl text-slate-300 mb-10 leading-relaxed">
							The <span className="font-mono text-blue-400">vote-insecure</span>{" "}
							project is a multidisciplinary research initiative dedicated to
							identifying and mitigating vulnerabilities in internet voting
							systems.
						</p>
						<div className="flex flex-wrap gap-4">
							<Button
								size="lg"
								className="bg-blue-600 hover:bg-blue-700 text-white font-bold h-14 px-8"
							>
								Read our Whitepaper
							</Button>
							<Button
								size="lg"
								variant="outline"
								className="bg-white/10 hover:bg-white/20 text-white font-bold h-14 px-8 border-white/20 backdrop-blur-sm"
							>
								View the Code
							</Button>
						</div>
					</div>
				</div>
				{/* Abstract Background Element */}
				<div className="absolute top-0 right-0 -translate-y-1/2 translate-x-1/4 w-[800px] h-[800px] bg-blue-500/10 rounded-full blur-3xl"></div>
			</section>

			{/* Mission Section */}
			<section className="py-24 container mx-auto px-6">
				<div className="grid md:grid-cols-2 gap-16 items-center">
					<div>
						<h2 className="text-3xl font-bold mb-6 flex items-center gap-3 text-slate-800 dark:text-slate-100">
							<span className="w-8 h-1 bg-blue-600"></span>
							Our Mission
						</h2>
						<p className="text-lg text-slate-600 mb-6 dark:text-slate-400">
							As the world moves towards digital governance, the integrity of
							our elections remains our most critical challenge. Our research
							focuses on the intersection of cryptography, human behavior, and
							systems security.
						</p>
						<p className="text-lg text-slate-600 dark:text-slate-400">
							We aim to provide open-source tools and peer-reviewed analysis to
							ensure that internet voting systems are not only secure but also
							transparent and accessible to all citizens.
						</p>
					</div>
					<Card className="shadow-xl">
						<CardContent className="p-8 space-y-6">
							<div className="flex items-start gap-4">
								<div className="w-12 h-12 bg-blue-100 text-blue-600 dark:bg-blue-900/50 dark:text-blue-400 rounded-lg flex items-center justify-center shrink-0">
									<ShieldCheckIcon />
								</div>
								<div>
									<h3 className="text-xl font-bold mb-1">
										End-to-End Verifiability
									</h3>
									<p className="text-slate-500 dark:text-slate-400">
										Developing protocols that allow voters to verify their vote
										was recorded as intended.
									</p>
								</div>
							</div>
							<div className="flex items-start gap-4">
								<div className="w-12 h-12 bg-green-100 text-green-600 dark:bg-green-900/50 dark:text-green-400 rounded-lg flex items-center justify-center shrink-0">
									<LockClosedIcon />
								</div>
								<div>
									<h3 className="text-xl font-bold mb-1">
										Coercion Resistance
									</h3>
									<p className="text-slate-500 dark:text-slate-400">
										Ensuring voters can cast their ballots freely without fear
										of intimidation or bribery.
									</p>
								</div>
							</div>
							<div className="flex items-start gap-4">
								<div className="w-12 h-12 bg-purple-100 text-purple-600 dark:bg-purple-900/50 dark:text-purple-400 rounded-lg flex items-center justify-center shrink-0">
									<GlobeAltIcon />
								</div>
								<div>
									<h3 className="text-xl font-bold mb-1">
										Universal Accessibility
									</h3>
									<p className="text-slate-500 dark:text-slate-400">
										Designing interfaces that are usable by every citizen,
										regardless of technical literacy.
									</p>
								</div>
							</div>
						</CardContent>
					</Card>
				</div>
			</section>

			{/* Research Areas */}
			<section className="py-24 bg-slate-100 dark:bg-slate-900/50">
				<div className="container mx-auto px-6">
					<div className="text-center max-w-2xl mx-auto mb-16">
						<h2 className="text-4xl font-bold mb-4">Core Research Pillars</h2>
						<p className="text-slate-600 dark:text-slate-400">
							Our team explores the frontier of voting technology through three
							primary lenses.
						</p>
					</div>
					<div className="grid md:grid-cols-3 gap-8">
						{[
							{
								title: "Cryptography",
								description:
									"Leveraging zero-knowledge proofs and homomorphic encryption to ensure privacy while maintaining auditability.",
								color: "text-blue-600 dark:text-blue-400",
							},
							{
								title: "Systems Security",
								description:
									"Analyzing hardware roots of trust and secure execution environments for ballot processing.",
								color: "text-emerald-600 dark:text-emerald-400",
							},
							{
								title: "Policy & Ethics",
								description:
									"Bridging the gap between technological possibility and democratic necessity through policy research.",
								color: "text-indigo-600 dark:text-indigo-400",
							},
						].map((pillar) => (
							<Card
								key={pillar.title}
								className="hover:shadow-md transition-shadow"
							>
								<CardHeader>
									<div
										className={`${pillar.color} font-mono text-sm mb-4 uppercase tracking-widest`}
									>
										{pillar.title}
									</div>
									<CardTitle className="text-2xl">{pillar.title}</CardTitle>
								</CardHeader>
								<CardContent>
									<p className="text-slate-600 dark:text-slate-400 leading-relaxed">
										{pillar.description}
									</p>
								</CardContent>
							</Card>
						))}
					</div>
				</div>
			</section>

			{/* Footer */}
			<footer className="py-12 border-t border-slate-200 dark:border-slate-800">
				<div className="container mx-auto px-6 flex flex-col md:flex-row justify-between items-center gap-8">
					<div className="flex items-center gap-2">
						<div className="w-8 h-8 bg-slate-900 dark:bg-slate-50 rounded flex items-center justify-center">
							<span className="text-white dark:text-slate-900 font-bold text-xs">
								VI
							</span>
						</div>
						<span className="font-bold text-slate-800 dark:text-slate-100">
							vote-insecure research
						</span>
					</div>
					<div className="flex gap-8 text-slate-500 text-sm">
						<a href="/" className="hover:text-blue-600 transition-colors">
							Methodology
						</a>
						<a href="/" className="hover:text-blue-600 transition-colors">
							Publications
						</a>
						<a href="/" className="hover:text-blue-600 transition-colors">
							Team
						</a>
						<a href="/" className="hover:text-blue-600 transition-colors">
							Contact
						</a>
					</div>
					<div className="text-slate-400 text-sm">
						© 2026 Vote Insecure Research Project.
					</div>
				</div>
			</footer>
		</main>
	);
}

function ShieldCheckIcon() {
	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			fill="none"
			viewBox="0 0 24 24"
			strokeWidth={1.5}
			stroke="currentColor"
			className="w-6 h-6"
		>
			<title>shield</title>
			<path
				strokeLinecap="round"
				strokeLinejoin="round"
				d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.744c0 5.051 3.11 9.38 7.456 11.185a11.95 11.95 0 009.088 0c4.346-1.805 7.456-6.134 7.456-11.185 0-1.332-.218-2.611-.621-3.808A11.959 11.959 0 0112 2.714z"
			/>
		</svg>
	);
}

function LockClosedIcon() {
	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			fill="none"
			viewBox="0 0 24 24"
			strokeWidth={1.5}
			stroke="currentColor"
			className="w-6 h-6"
		>
			<title>lock</title>
			<path
				strokeLinecap="round"
				strokeLinejoin="round"
				d="M16.5 10.5V6.75a4.5 4.5 0 10-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 002.25-2.25v-6.75a2.25 2.25 0 00-2.25-2.25H6.75a2.25 2.25 0 00-2.25 2.25v6.75a2.25 2.25 0 002.25 2.25z"
			/>
		</svg>
	);
}

function GlobeAltIcon() {
	return (
		<svg
			xmlns="http://www.w3.org/2000/svg"
			fill="none"
			viewBox="0 0 24 24"
			strokeWidth={1.5}
			stroke="currentColor"
			className="w-6 h-6"
		>
			<title>globe</title>
			<path
				strokeLinecap="round"
				strokeLinejoin="round"
				d="M12 21a9.004 9.004 0 008.716-6.747M12 21a9.004 9.004 0 01-8.716-6.747M12 21c2.485 0 4.5-4.03 4.5-9S14.485 3 12 3m0 18c-2.485 0-4.5-4.03-4.5-9S9.515 3 12 3m0 0a8.997 8.997 0 017.843 4.582M12 3a8.997 8.997 0 00-7.843 4.582m15.686 0A11.953 11.953 0 0112 10.5c-2.998 0-5.74-1.1-7.843-2.918m15.686 0A8.959 8.959 0 0121 12c0 .778-.099 1.533-.284 2.253m0 0A17.919 17.919 0 0112 16.5c-3.162 0-6.133-.815-8.716-2.247m0 0A9.015 9.015 0 013 12c0-1.605.42-3.113 1.157-4.418"
			/>
		</svg>
	);
}
