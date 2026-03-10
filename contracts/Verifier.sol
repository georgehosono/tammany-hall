// SPDX-License-Identifier: GPL-3.0
//
// AUTO-GENERATED — DO NOT EDIT MANUALLY
//
// This file is the output of:
//   snarkjs zkey export solidityverifier lsag_final.zkey contracts/Verifier.sol
//
// To regenerate:
//   1. Download Ethereum KZG SRS (no new ceremony required):
//        snarkjs powersoftau download bn128 20 pot20_final.ptau
//
//   2. Compile the Circom circuit:
//        circom circuits/lsag_verify.circom --r1cs --wasm --sym \
//              -l lib/ -o build/
//
//   3. Generate PLONK proving + verification keys:
//        snarkjs plonk setup build/lsag_verify.r1cs pot20_final.ptau \
//              lsag_final.zkey
//
//   4. Export this file:
//        snarkjs zkey export solidityverifier lsag_final.zkey \
//              contracts/Verifier.sol
//
// Until Phase 3 is complete this is a STUB verifier that always returns true.
// Replace with the snarkjs-generated file before deployment.
//
pragma solidity ^0.8.24;

/**
 * @title PlonkVerifier (stub)
 * @notice Placeholder PLONK verifier.  Replace with the snarkjs-generated
 *         contract once the Circom circuit and trusted-setup are finalised
 *         (Phase 3 of the ring-proof plan).
 *
 * @dev WARNING: This stub accepts ALL proofs.  It is intentionally insecure
 *      and exists only to allow the VoteClaims contract to deploy during
 *      development.  NEVER use this in production.
 */
contract PlonkVerifier {
    /**
     * @notice Verify a PLONK proof.
     *
     * STUB IMPLEMENTATION — always returns true.
     * Replace the body of this function with the snarkjs-generated code.
     */
    function verifyProof(
        bytes calldata /* proof */,
        uint256[] calldata /* pubSignals */
    ) external pure returns (bool) {
        // TODO Phase 3: replace with real snarkjs PLONK verification logic.
        return true;
    }
}
