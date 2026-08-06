// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {HonkVerifier} from "./HonkVerifier.sol";

/// @notice The Noir/UltraHonk counterpart of `BallotPayout.sol` -- same
/// nullifier registry and fixed-payout logic, proving the same relation
/// (see `circuits/ballot_cast/src/main.nr`) via a different proving system.
/// An additional backend, not a replacement: `BallotPayout`/`Groth16Verifier`
/// are untouched and remain the primary path.
///
/// @dev `HonkVerifier.verify` takes a flat `(bytes proof, bytes32[]
/// publicInputs)` rather than Groth16's structured `(a, b, c)` -- UltraHonk
/// proofs don't have Groth16's fixed 3-group-element shape, so there's no
/// equivalent structured decomposition to expose. The circuit's sole public
/// output (`publicInputs[0]`) is the nullifier, matching
/// `BallotPayout.claimPayout`'s first argument exactly.
///
/// Same known, accepted limitations as `BallotPayout.sol` -- this is a demo,
/// not a security-audited production system (see that contract's docs).
contract BallotPayoutHonk {
    error AlreadyClaimed(uint256 nullifier);
    error InvalidProof();
    error InsufficientBalance();
    error PayoutFailed();
    error WrongPublicInputCount(uint256 got);

    HonkVerifier public immutable verifier;
    uint256 public immutable payoutAmount;
    /// The DBB (election authority) ed25519 verifying key this deployment's
    /// circuit was built to check signatures against -- a real, enforced
    /// circuit constant (`circuits/ballot_cast/src/constants.nr`). Stored
    /// here again purely so it's easy to read back; this value plays no
    /// role in verification itself.
    bytes32 public immutable dbbVerifyingKey;
    /// The Ristretto message point this deployment's circuit checks the
    /// ElGamal ciphertext against -- likewise a real, enforced circuit
    /// constant, stored here only for convenient read access.
    bytes32 public immutable acceptedMessage;
    /// Informational only -- see `BallotPayout.sol`'s docs on the identical
    /// field. Not checked by the circuit or this contract.
    bytes32 public immutable electionHash;

    mapping(uint256 => bool) public seenNullifiers;

    constructor(
        HonkVerifier _verifier,
        uint256 _payoutAmount,
        bytes32 _dbbVerifyingKey,
        bytes32 _acceptedMessage,
        bytes32 _electionHash
    ) {
        verifier = _verifier;
        payoutAmount = _payoutAmount;
        dbbVerifyingKey = _dbbVerifyingKey;
        acceptedMessage = _acceptedMessage;
        electionHash = _electionHash;
    }

    receive() external payable {}

    /// @param proof Raw UltraHonk proof bytes, from `noir-prover`'s
    /// `prove()` (or `bin/prove_cli.ts`).
    /// @param publicInputs The circuit's public inputs -- exactly one
    /// entry, the nullifier, as a `bytes32`.
    function claimPayout(bytes calldata proof, bytes32[] calldata publicInputs) external {
        if (publicInputs.length != 1) revert WrongPublicInputCount(publicInputs.length);
        uint256 nullifier = uint256(publicInputs[0]);

        if (seenNullifiers[nullifier]) revert AlreadyClaimed(nullifier);
        if (address(this).balance < payoutAmount) revert InsufficientBalance();
        // `try/catch` rather than a plain call: unlike `Groth16Verifier`'s
        // pairing check (which can just return `false`), UltraHonk's
        // sumcheck protocol reverts outright on a structurally-inconsistent
        // proof/public-input pair (e.g. a tampered nullifier) instead of
        // returning `false`. Catching that keeps this contract's error
        // surface uniform -- callers only ever see `InvalidProof()` for any
        // kind of verification failure, not an unpredictable
        // Honk-internal revert reason.
        try verifier.verify(proof, publicInputs) returns (bool ok) {
            if (!ok) revert InvalidProof();
        } catch {
            revert InvalidProof();
        }

        // Effects before interaction.
        seenNullifiers[nullifier] = true;

        (bool sent,) = payable(msg.sender).call{value: payoutAmount}("");
        if (!sent) revert PayoutFailed();
    }
}
