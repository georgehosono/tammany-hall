// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Script} from "forge-std/Script.sol";
import {Groth16Verifier} from "../src/Groth16Verifier.sol";
import {DemoVerifyingKey} from "../src/DemoVerifyingKey.sol";
import {BallotPayout} from "../src/BallotPayout.sol";

/// Deploys the verifier and ballot-cast payout contracts to whatever
/// --rpc-url is given, e.g. a local `anvil` node:
///   anvil
///   forge script script/Deploy.s.sol --rpc-url http://localhost:8545 --broadcast
contract DeployBallotPayout is Script {
    /// Demo placeholder, trivially changed -- the amount paid out per valid,
    /// unique-nullifier claim.
    uint256 constant PAYOUT_AMOUNT = 0.01 ether;

    /// Must match `sell_vote::demo_witness::demo_election_params()`'s
    /// actual values exactly (real, circuit-enforced constants baked into
    /// `Groth16Verifier`'s bytecode by `bin/gen_groth16_verifier`) --
    /// printed by that binary each run for exactly this purpose. These are
    /// demo values, not pulled from any real election-authority key
    /// management.
    bytes32 constant DBB_VERIFYING_KEY = 0x2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12;
    bytes32 constant ACCEPTED_MESSAGE = 0x6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919;

    /// `services`' real `election_hash` (`string_to_election_hash("general-2026")`)
    /// is 64 bytes (SHA3-512), which doesn't fit `bytes32` directly -- these
    /// are its two 32-byte halves, printed by `bin/gen_groth16_verifier` for
    /// exactly this purpose. `ELECTION_HASH` below is `keccak256` of their
    /// concatenation: a deterministic fingerprint of the real value, not
    /// the value itself. Informational only either way -- not checked by
    /// the circuit or `BallotPayout` (see that contract's docs), so this
    /// compression loses nothing that was ever enforced.
    bytes32 constant ELECTION_HASH_HI = 0x100d5a1546a59366b480fbe8a5afb977f53398992cf3f385dda7c50dacfbf48e;
    bytes32 constant ELECTION_HASH_LO = 0xa15e0e7fe78c41b2a83d0017198f9cca4c807c21c02ece30ec3eceafbfe2457e;
    bytes32 constant ELECTION_HASH = keccak256(abi.encodePacked(ELECTION_HASH_HI, ELECTION_HASH_LO));

    function run() external returns (address deployed) {
        vm.startBroadcast();
        Groth16Verifier verifier = new Groth16Verifier(DemoVerifyingKey.get());
        deployed = address(
            new BallotPayout(verifier, PAYOUT_AMOUNT, DBB_VERIFYING_KEY, ACCEPTED_MESSAGE, ELECTION_HASH)
        );
        vm.stopBroadcast();
    }
}
