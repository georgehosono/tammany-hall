// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Halo2Verifier} from "./Halo2Verifier.sol";

/// @notice Wraps the generated `Halo2Verifier` with a nullifier registry and
/// a fixed payout: anyone who submits a valid proof with a nullifier this
/// contract hasn't seen before gets paid once, and can never claim again
/// with the same nullifier.
///
/// @dev Inherits `Halo2Verifier` rather than modifying its machine-generated
/// body (which `sell-vote-circuit`'s `gen_verifier` binary regenerates from
/// scratch on every circuit change) -- the same pattern OpenVM's own
/// production verifier wrapper (`OpenVmHalo2Verifier is Halo2Verifier`)
/// uses. `claimPayout` reconstructs the raw calldata the inherited
/// `fallback` expects (`[instance (32 bytes)][proof bytes]`, confirmed
/// directly from the generated source: `mstore(0xa0, mod(calldataload(0x0), f_q))`
/// loads the sole instance -- the nullifier -- from calldata offset 0) and
/// reaches it via a `staticcall` to `address(this)`.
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
contract BallotPayout is Halo2Verifier {
    error AlreadyClaimed(uint256 nullifier);
    error InvalidProof();
    error InsufficientBalance();
    error PayoutFailed();

    uint256 public immutable payoutAmount;
    /// The DBB (election authority) ed25519 verifying key this deployment's
    /// circuit was built to check signatures against -- a real, enforced
    /// circuit constant, baked into `Halo2Verifier`'s bytecode at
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
        uint256 _payoutAmount,
        bytes32 _dbbVerifyingKey,
        bytes32 _acceptedMessage,
        bytes32 _electionHash
    ) {
        payoutAmount = _payoutAmount;
        dbbVerifyingKey = _dbbVerifyingKey;
        acceptedMessage = _acceptedMessage;
        electionHash = _electionHash;
    }

    receive() external payable {}

    /// @param nullifier The circuit's public instance for this proof.
    /// @param proof Everything `sell-vote-circuit`'s proving library
    /// (`bin/prove_cli`, or `services`' `/prove` route) produces *after*
    /// the leading 32-byte nullifier word (split its calldata output at
    /// byte 32).
    function claimPayout(uint256 nullifier, bytes calldata proof) external {
        if (seenNullifiers[nullifier]) revert AlreadyClaimed(nullifier);
        if (address(this).balance < payoutAmount) revert InsufficientBalance();

        // Known, accepted structural limitation of "verify via the
        // inherited fallback, reached by a self-call": the reconstructed
        // calldata's first 4 bytes are the nullifier's own leading bytes
        // (an essentially uniform field element, being a Poseidon hash
        // output), so there's a vanishingly small but nonzero chance they
        // collide with claimPayout's own selector, which would make the
        // staticcall below dispatch back into *this* function instead of
        // falling through to Halo2Verifier's fallback -- silently
        // "succeeding" without having verified anything. OpenVM's own
        // OpenVmHalo2Verifier (this design's reference) guards its own
        // verify() the same way against exactly this; mirrored here.
        if (bytes4(bytes32(nullifier)) == this.claimPayout.selector) revert InvalidProof();

        (bool ok,) = address(this).staticcall(abi.encodePacked(nullifier, proof));
        if (!ok) revert InvalidProof();

        // Effects before interaction.
        seenNullifiers[nullifier] = true;

        (bool sent,) = payable(msg.sender).call{value: payoutAmount}("");
        if (!sent) revert PayoutFailed();
    }
}
