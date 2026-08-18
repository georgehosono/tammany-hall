import { Send } from "lucide-react";
import { Controller, useForm } from "react-hook-form";
import type { Election } from "votesecure-js";
import { Badge } from "~/components/ui/badge";
import { Button } from "~/components/ui/button";
import {
	Card,
	CardContent,
	CardDescription,
	CardHeader,
	CardTitle,
} from "~/components/ui/card";
import {
	FieldError,
	FieldGroup,
	FieldLegend,
	FieldSet,
} from "~/components/ui/field";

type BallotForm = { candidateId: string };

/** The pre-submission view: pick a candidate and submit the ballot. Shown
 * until `votingApp.ballot_tracker` exists, at which point the page switches
 * to `BallotSubmittedView`. */
export function CandidatePicker({
	election,
	voterPseudonym,
	onSubmit,
}: {
	election: Election;
	voterPseudonym: string | null;
	onSubmit: (candidateId: string) => void | Promise<void>;
}) {
	const {
		control,
		handleSubmit,
		watch,
		formState: { errors },
	} = useForm<BallotForm>();
	const selectedId = watch("candidateId");

	return (
		<div className="w-full max-w-2xl">
			<header className="mb-8 text-center">
				<h1 className="text-4xl font-bold text-slate-900 dark:text-slate-50 mb-2">
					{election.title}
				</h1>
				<p className="text-slate-600 dark:text-slate-400">
					{election.description}
				</p>
				{voterPseudonym && (
					<div className="flex justify-center pt-3">
						<Badge variant="secondary" className="font-mono">
							Voter: {voterPseudonym}
						</Badge>
					</div>
				)}
			</header>

			<Card>
				<CardHeader>
					<CardTitle>Cast Your Ballot</CardTitle>
					<CardDescription>
						Select a candidate to record your vote.
					</CardDescription>
				</CardHeader>
				<CardContent>
					<form
						id="ballot-form"
						onSubmit={handleSubmit((data) => onSubmit(data.candidateId))}
					>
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
				<div className="px-6 pb-6">
					<Button
						type="submit"
						form="ballot-form"
						disabled={!selectedId}
						className="w-full h-12 text-base font-semibold"
					>
						Submit Ballot
					</Button>
				</div>
			</Card>
		</div>
	);
}
