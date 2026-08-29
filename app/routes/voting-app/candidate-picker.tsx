import { Controller, useForm } from "react-hook-form";
import type { Election } from "votesecure-js";
import { Button } from "~/components/ui/button";
import {
	FieldError,
	FieldGroup,
	FieldLegend,
	FieldSet,
} from "~/components/ui/field";

type BallotForm = { candidateId: string };

/** The pre-submission view: pick a candidate and submit the ballot. Shown
 * until `votingApp.ballot_tracker` exists, at which point the page switches
 * to `BallotSubmittedView`. Rendered on the `official` surface. */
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
		<div className="max-w-2xl">
			<h1 className="vi-display mb-2 text-4xl">{election.title}</h1>
			<p className="text-[17px] leading-relaxed text-muted-foreground">
				{election.description}
			</p>
			{voterPseudonym && (
				<div className="mt-6 flex items-center gap-2 rounded-sm border border-border bg-card px-4 py-3">
					<span className="text-sm text-muted-foreground">
						Signed in as voter
					</span>
					<span className="font-mono text-[13px] font-medium">
						{voterPseudonym}
					</span>
				</div>
			)}

			<div className="my-7 h-px" style={{ background: "var(--vi-rule)" }} />

			<h2 className="vi-display mb-1.5 text-[22px] font-bold">
				Cast your ballot
			</h2>
			<p className="mb-5 text-[15px] text-muted-foreground">
				Select one candidate, then submit to record your vote.
			</p>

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
							<FieldGroup className="gap-3">
								{election.candidates.map((candidate) => {
									const isSelected = candidate.id === field.value;
									return (
										<label
											key={candidate.id}
											className="flex cursor-pointer gap-3.5 rounded-sm border border-l-4 border-border bg-card p-4 transition-colors has-[:checked]:border-l-primary has-[:checked]:bg-[color:var(--vi-select-bg)] has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring"
										>
											<input
												type="radio"
												className="sr-only"
												value={candidate.id}
												checked={isSelected}
												onChange={() => field.onChange(candidate.id)}
												onBlur={field.onBlur}
											/>
											<span
												className={`mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full border-2 ${
													isSelected
														? "border-primary"
														: "border-muted-foreground"
												}`}
											>
												{isSelected && (
													<span className="size-2.5 rounded-full bg-primary" />
												)}
											</span>
											<span className="flex flex-col gap-0.5">
												<span className="text-base font-bold">
													{candidate.name}
												</span>
												<span className="text-sm leading-snug text-muted-foreground">
													{candidate.description}
												</span>
											</span>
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

			<Button
				type="submit"
				form="ballot-form"
				disabled={!selectedId}
				className="mt-7 h-12 px-7 text-base"
			>
				Submit Ballot
			</Button>
		</div>
	);
}
