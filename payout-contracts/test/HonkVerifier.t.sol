// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.19;

import {Test} from "forge-std/Test.sol";
import {HonkVerifier} from "../src/HonkVerifier.sol";

/// Verifies the real proof fixture against the deployed verifier -- the
/// on-chain counterpart of `circuit-toolchain`'s in-process self-check.
contract HonkVerifierTest is Test {
    HonkVerifier internal verifier;
    bytes internal proof;
    bytes32[] internal publicInputs;

    function setUp() public {
        verifier = new HonkVerifier();

        string memory json = vm.readFile("test/fixtures/noir_calldata.json");
        proof = vm.parseJsonBytes(json, ".proof");
        publicInputs = vm.parseJsonBytes32Array(json, ".publicInputs");
    }

    function test_acceptsValidProof() public view {
        bool ok = verifier.verify(proof, publicInputs);
        assertTrue(ok, "verifier should accept a real, valid proof");
    }

    /// A tampered public input makes the verifier revert (`SumcheckFailed`),
    /// not return `false`; this test documents that failure mode.
    function test_rejectsProofForTamperedPublicInput() public {
        bytes32[] memory tampered = publicInputs;
        tampered[0] = bytes32(uint256(tampered[0]) + 1);
        vm.expectRevert();
        verifier.verify(proof, tampered);
    }
}
