import { Globe, Lock, ShieldCheck } from "lucide-react";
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
									<ShieldCheck className="w-6 h-6" />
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
									<Lock className="w-6 h-6" />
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
									<Globe className="w-6 h-6" />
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

