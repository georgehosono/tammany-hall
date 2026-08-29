/** The phases a submitted ballot moves through. Each variant carries just
 * that phase's data, so impossible states can't be represented. */
export type BallotStatus =
	| { kind: "pending" }
	| { kind: "check_waiting" }
	| { kind: "check_prompt"; prompt: string }
	| { kind: "check_responded"; approved: boolean }
	| { kind: "cast" };
