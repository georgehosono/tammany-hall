// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Script} from "forge-std/Script.sol";
import {BallotPayout} from "../src/BallotPayout.sol";

/// Deploys the ballot-cast payout contract to whatever --rpc-url is given,
/// e.g. a local `anvil` node:
///   anvil
///   forge script script/Deploy.s.sol --rpc-url http://localhost:8545 --broadcast
contract DeployBallotPayout is Script {
    /// Demo placeholder, trivially changed -- the amount paid out per valid,
    /// unique-nullifier claim.
    uint256 constant PAYOUT_AMOUNT = 0.01 ether;

    /// Must match `sell_vote_circuit::demo_witness::demo_election_params()`'s
    /// actual values exactly (real, circuit-enforced constants baked into
    /// `Halo2Verifier`'s bytecode by `bin/gen_verifier`) -- printed by that
    /// binary each run for exactly this purpose. These are demo values, not
    /// pulled from any real election-authority key management.
    bytes32 constant DBB_VERIFYING_KEY = 0x2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12;
    bytes32 constant ACCEPTED_MESSAGE = 0x6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919;

    /// Informational only -- not checked by the circuit or `BallotPayout`
    /// (see that contract's docs). Any fixed demo label works here.
    bytes32 constant ELECTION_HASH = keccak256("verify-test-election");

    function run() external returns (address deployed) {
        vm.startBroadcast();
        deployed = address(
            new BallotPayout(PAYOUT_AMOUNT, DBB_VERIFYING_KEY, ACCEPTED_MESSAGE, ELECTION_HASH)
        );
        vm.stopBroadcast();
    }
}
