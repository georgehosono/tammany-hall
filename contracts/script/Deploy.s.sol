// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

import {Script} from "forge-std/Script.sol";
import {Halo2Verifier} from "../src/Halo2Verifier.sol";

/// Deploys the ballot-cast verifier to whatever --rpc-url is given, e.g. a
/// local `anvil` node:
///   anvil
///   forge script script/Deploy.s.sol --rpc-url http://localhost:8545 --broadcast
contract DeployHalo2Verifier is Script {
    function run() external returns (address deployed) {
        vm.startBroadcast();
        deployed = address(new Halo2Verifier());
        vm.stopBroadcast();
    }
}
