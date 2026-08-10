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
/// equivalent structured decomposition to expose.
///
/// Unlike the Groth16 path (a fresh circuit + verifying key per candidate,
/// via `sell-vote`'s `election_params_for_candidate`), this circuit's
/// `message` is a *public input*, not a compile-time constant -- see
/// `circuits/ballot_cast/src/constants.nr`'s docs for why that's cheap here
/// specifically. One compiled circuit and one deployed `HonkVerifier` then
/// serve every candidate in the election; a `BallotPayoutHonk` instance
/// picks its candidate by fixing the `message` it requires at deploy time
/// and checking the proof's `message_x`/`message_y` public inputs against
/// it below, before ever calling into the verifier.
///
/// `main.nr`'s public inputs are ordered by declaration -- `message_x[0..3]`,
/// `message_y[0..3]` -- then the return value (the nullifier) appended
/// last, at index 6. See `noir-prover/src/prove.ts`.
///
/// Same known, accepted limitations as `BallotPayout.sol` -- this is a demo,
/// not a security-audited production system (see that contract's docs).
contract BallotPayoutHonk {
    error AlreadyClaimed(uint256 nullifier);
    error InvalidProof();
    error InsufficientBalance();
    error PayoutFailed();
    error WrongPublicInputCount(uint256 got);
    error WrongMessage();

    uint256 private constant PUBLIC_INPUT_COUNT = 7;
    uint256 private constant NULLIFIER_INDEX = 6;

    HonkVerifier public immutable verifier;
    uint256 public immutable payoutAmount;
    /// The DBB (election authority) ed25519 verifying key this deployment's
    /// circuit was built to check signatures against -- a real, enforced
    /// circuit constant (`circuits/ballot_cast/src/constants.nr`). Stored
    /// here again purely so it's easy to read back; this value plays no
    /// role in verification itself.
    bytes32 public immutable dbbVerifyingKey;
    /// This deployment's candidate: the Ristretto `message` point
    /// `claimPayout` requires the proof's `message_x`/`message_y` public
    /// inputs to match, as `noir-bignum`'s 3x120-bit limbs (same layout
    /// `noir-witness-dump`/`votesecure-js` produce) -- *not* the compressed
    /// 32-byte encoding `BallotPayout.sol`'s `acceptedMessage` uses, since
    /// there's no encoding step here: the circuit's public inputs are the
    /// raw affine coordinates.
    uint256 public immutable messageX0;
    uint256 public immutable messageX1;
    uint256 public immutable messageX2;
    uint256 public immutable messageY0;
    uint256 public immutable messageY1;
    uint256 public immutable messageY2;
    /// Informational only -- see `BallotPayout.sol`'s docs on the identical
    /// field. Not checked by the circuit or this contract.
    bytes32 public immutable electionHash;

    mapping(uint256 => bool) public seenNullifiers;

    constructor(
        HonkVerifier _verifier,
        uint256 _payoutAmount,
        bytes32 _dbbVerifyingKey,
        uint256[3] memory _messageX,
        uint256[3] memory _messageY,
        bytes32 _electionHash
    ) {
        verifier = _verifier;
        payoutAmount = _payoutAmount;
        dbbVerifyingKey = _dbbVerifyingKey;
        messageX0 = _messageX[0];
        messageX1 = _messageX[1];
        messageX2 = _messageX[2];
        messageY0 = _messageY[0];
        messageY1 = _messageY[1];
        messageY2 = _messageY[2];
        electionHash = _electionHash;
    }

    receive() external payable {}

    /// @param proof Raw UltraHonk proof bytes, from `noir-prover`'s
    /// `prove()` (or `bin/prove_cli.ts`).
    /// @param publicInputs The circuit's 7 public inputs: `message_x[0..3]`,
    /// `message_y[0..3]`, then the nullifier last.
    function claimPayout(bytes calldata proof, bytes32[] calldata publicInputs) external {
        if (publicInputs.length != PUBLIC_INPUT_COUNT) revert WrongPublicInputCount(publicInputs.length);
        // Bind the proof to *this* deployment's candidate before ever
        // calling into the verifier -- a structurally valid proof for a
        // different candidate's message must not pay out here.
        if (
            uint256(publicInputs[0]) != messageX0 || uint256(publicInputs[1]) != messageX1
                || uint256(publicInputs[2]) != messageX2 || uint256(publicInputs[3]) != messageY0
                || uint256(publicInputs[4]) != messageY1 || uint256(publicInputs[5]) != messageY2
        ) {
            revert WrongMessage();
        }
        uint256 nullifier = uint256(publicInputs[NULLIFIER_INDEX]);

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
