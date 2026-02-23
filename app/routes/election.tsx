import { Send } from "lucide-react";
import { Controller, useForm } from "react-hook-form";
import { useFetcher, useLoaderData } from "react-router";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardFooter,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import {
	FieldError,
	FieldGroup,
	FieldLegend,
	FieldSet,
} from "~/components/ui/field";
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

export async function action({ request }: Route.ActionArgs) {
	const formData = await request.formData();
	const candidateId = formData.get("candidateId");
	// TODO: submit ballot to Axum server
	return { candidateId };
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

type BallotForm = {
	candidateId: string;
};

export default function ElectionPage() {
	const election = useLoaderData<typeof loader>();
	const fetcher = useFetcher();
	const {
		control,
		handleSubmit,
		watch,
		formState: { errors },
	} = useForm<BallotForm>();
	const selectedId = watch("candidateId");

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

	const onSubmit = (data: BallotForm) => {
		fetcher.submit(data, { method: "post" });
	};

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
					<CardContent>
						<form id="ballot-form" onSubmit={handleSubmit(onSubmit)}>
							<FieldSet>
								<FieldLegend className="sr-only">Candidate</FieldLegend>
								<Controller
									name="candidateId"
									control={control}
									rules={{ required: "Please select a candidate" }}
									render={({ field }) => (
										<FieldGroup>
											{election.candidates.map((candidate) => {
												const isSelected = candidate.id === field.value;
												return (
													<label
														key={candidate.id}
														className="group block cursor-pointer"
													>
														<input
															type="radio"
															className="sr-only"
															value={candidate.id}
															checked={isSelected}
															onChange={() => field.onChange(candidate.id)}
															onBlur={field.onBlur}
														/>
														<div
															className={`w-full flex items-center justify-between h-16 px-4 rounded-lg border text-lg font-medium transition-colors group-has-[:focus-visible]:ring-2 group-has-[:focus-visible]:ring-blue-500 group-has-[:focus-visible]:ring-offset-2 ${
																isSelected
																	? "bg-blue-600 border-blue-600 text-white"
																	: "border-slate-200 bg-white text-slate-900 hover:bg-blue-50 hover:border-blue-200 hover:text-blue-700 dark:bg-slate-900 dark:border-slate-700 dark:text-slate-100 dark:hover:bg-blue-900/20 dark:hover:border-blue-800 dark:hover:text-blue-400"
															}`}
														>
															{candidate.name}
															<div
																className={`p-2 rounded-lg ${isSelected ? "bg-blue-500" : "bg-slate-100 dark:bg-slate-800"}`}
															>
																<Send className="w-5 h-5" />
															</div>
														</div>
													</label>
												);
											})}
										</FieldGroup>
									)}
								/>
								{errors.candidateId && (
									<FieldError>{errors.candidateId.message}</FieldError>
								)}
							</FieldSet>
						</form>
					</CardContent>
					<CardFooter>
						<Button
							type="submit"
							form="ballot-form"
							disabled={!selectedId}
							className="w-full h-12 text-base font-semibold"
						>
							Submit Ballot
						</Button>
					</CardFooter>
				</Card>
			</div>
		</main>
	);
}
