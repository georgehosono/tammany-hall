// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Groth16Verifier} from "./Groth16Verifier.sol";

/// @notice Wraps a `Groth16Verifier` with a nullifier registry and a fixed
/// payout: anyone who submits a valid proof with a nullifier this contract
/// hasn't seen before gets paid once, and can never claim again with the
/// same nullifier.
///
/// @dev Holds the verifier by composition (`verifier`), not inheritance --
/// unlike the earlier halo2-based `Halo2Verifier`, which only exposed an
/// assembly-only fallback (forcing `claimPayout` to reconstruct raw calldata
/// and reach it via a self-`staticcall`, with an accompanying
/// selector-collision guard), `Groth16Verifier.verifyProof` is a real named
/// function, so a plain external call is enough. This removes both the
/// self-call trick and the selector-collision guard the halo2 version
/// needed.
///
/// Known, accepted limitations (see the design conversation this was built
/// from -- this is a demo, not a security-audited production system):
/// - The payout goes to `msg.sender`. Proofs/nullifiers are public once
///   submitted (visible in the mempool pre-confirmation), so anyone can
///   copy a pending legitimate claim's calldata and resubmit it with more
///   gas to steal the payout. Not mitigated here; a real deployment would
///   need to bind the claiming address into the proof itself (a circuit
///   change).
/// - `electionHash` is *not* checked by the circuit at all -- it lives
///   inside the private, unverified blob witness. This getter is purely
///   informational; nothing stops a deployer from mislabeling it.
contract BallotPayout {
    error AlreadyClaimed(uint256 nullifier);
    error InvalidProof();
    error InsufficientBalance();
    error PayoutFailed();

    Groth16Verifier public immutable verifier;
    uint256 public immutable payoutAmount;
    /// The DBB (election authority) ed25519 verifying key this deployment's
    /// circuit was built to check signatures against -- a real, enforced
    /// circuit constant, baked into `Groth16Verifier`'s bytecode at
    /// generation time. Stored here again purely so it's easy to read back;
    /// this value plays no role in verification itself.
    bytes32 public immutable dbbVerifyingKey;
    /// The Ristretto message point this deployment's circuit checks the
    /// ElGamal ciphertext against -- likewise a real, enforced circuit
    /// constant, stored here only for convenient read access.
    bytes32 public immutable acceptedMessage;
    /// Informational only -- see contract-level docs. Not checked by the
    /// circuit or this contract.
    bytes32 public immutable electionHash;

    mapping(uint256 => bool) public seenNullifiers;

    constructor(
        Groth16Verifier _verifier,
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

    /// @param nullifier The circuit's public instance for this proof.
    /// @param a Proof.A (G1), from `sell-vote`'s proving library
    /// (`bin/prove_cli`, or `services`' `/prove` route).
    /// @param b Proof.B (G2), as `[[x.c1, x.c0], [y.c1, y.c0]]` (EIP-197 order).
    /// @param c Proof.C (G1).
    function claimPayout(
        uint256 nullifier,
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c
    ) external {
        if (seenNullifiers[nullifier]) revert AlreadyClaimed(nullifier);
        if (address(this).balance < payoutAmount) revert InsufficientBalance();
        if (!verifier.verifyProof(a, b, c, [nullifier])) revert InvalidProof();

        // Effects before interaction.
        seenNullifiers[nullifier] = true;

        (bool sent,) = payable(msg.sender).call{value: payoutAmount}("");
        if (!sent) revert PayoutFailed();
    }
}
