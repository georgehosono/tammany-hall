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

/** A browser-local burner signer + viem clients against a local anvil node.
 * `storageKey` is per-page so pages keep separate identities. Does not
 * auto-fund -- pages handle that themselves. */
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
