/** The sub-phases a submitted ballot moves through, replacing the old ad hoc
 * `ballotAction`/`checkPrompt`/`checkResponse` trio of independent state
 * variables with one discriminated union -- matching the state-machine style
 * `bulletins/route.tsx`'s `PageState` and `ballot-check/route.tsx`'s
 * `CheckState` already use. Each variant carries exactly the data that
 * phase needs, so an impossible combination (e.g. a challenge response with
 * no prompt ever having arrived) can't be represented. */
export type BallotStatus =
	| { kind: "pending" }
	| { kind: "challenge_waiting" }
	| { kind: "challenge_prompt"; prompt: string }
	| { kind: "challenge_responded"; approved: boolean }
	| { kind: "cast" };
