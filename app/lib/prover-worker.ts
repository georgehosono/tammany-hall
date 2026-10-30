import { proveBallotCast, type ProveCastData } from "~/lib/noir-prove"

onmessage = async (e: MessageEvent<ProveCastData>) => {
  const claimData = await proveBallotCast(e.data);
  postMessage(claimData);
}
