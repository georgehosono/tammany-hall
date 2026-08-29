/** The phases a submitted ballot moves through. Each variant carries just
 * that phase's data, so impossible states can't be represented. */
export type BallotStatus =
	| { kind: "pending" }
	| { kind: "challenge_waiting" }
	| { kind: "challenge_prompt"; prompt: string }
	| { kind: "challenge_responded"; approved: boolean }
	| { kind: "cast" };
