import {
	type NoirClaimData,
	type ProveCastData,
	proveBallotCast,
} from "~/lib/noir-prove";

export type ProverWorkerResult = { claim: NoirClaimData } | { error: string };

self.addEventListener("message", async (e: MessageEvent<ProveCastData>) => {
	let result: ProverWorkerResult;
	try {
		result = { claim: await proveBallotCast(e.data) };
	} catch (err) {
		result = { error: err instanceof Error ? err.message : String(err) };
	}
	postMessage(result);
});
