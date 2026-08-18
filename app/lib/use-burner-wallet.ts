import { useCallback, useEffect, useMemo, useState } from "react";
import {
	createPublicClient,
	createTestClient,
	createWalletClient,
	http,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import { loadOrCreatePrivateKey } from "./ballot-payout";

/** A browser-local burner signer plus the viem clients built against it,
 * shared by every page that needs its own wallet against a local anvil
 * node. `storageKey` is a required parameter, not a shared default, so
 * that pages keep separate identities on purpose -- e.g. Deploy Contract
 * and Sell Vote must never end up sharing a wallet, since there's no
 * reason a vote-seller should be the same browser identity as whoever
 * deployed the contract they're claiming from (see `loadOrCreatePrivateKey`'s
 * docs in `lib/ballot-payout.ts`). Does *not* auto-fund the account --
 * pages that want that (or a manual "fund" button) still do it themselves,
 * since how/when to fund varies per page. */
export function useBurnerWallet(storageKey: string, rpcUrl: string) {
	const [account, setAccount] = useState<ReturnType<
		typeof privateKeyToAccount
	> | null>(null);
	const [balanceWei, setBalanceWei] = useState<bigint | null>(null);

	useEffect(() => {
		setAccount(privateKeyToAccount(loadOrCreatePrivateKey(storageKey)));
	}, [storageKey]);

	const publicClient = useMemo(
		() => createPublicClient({ chain: foundry, transport: http(rpcUrl) }),
		[rpcUrl],
	);

	const testClient = useMemo(
		() =>
			createTestClient({
				chain: foundry,
				mode: "anvil",
				transport: http(rpcUrl),
			}),
		[rpcUrl],
	);

	const walletClient = useMemo(() => {
		if (!account) return null;
		return createWalletClient({
			account,
			chain: foundry,
			transport: http(rpcUrl),
		});
	}, [account, rpcUrl]);

	const refreshBalance = useCallback(async () => {
		if (!account) return;
		const wei = await publicClient.getBalance({ address: account.address });
		setBalanceWei(wei);
	}, [publicClient, account]);

	useEffect(() => {
		refreshBalance();
	}, [refreshBalance]);

	return {
		account,
		balanceWei,
		publicClient,
		testClient,
		walletClient,
		refreshBalance,
	};
}
