// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {HonkVerifier} from "./HonkVerifier.sol";

/// @notice Wraps a `HonkVerifier` with a nullifier registry and a fixed
/// payout: anyone who submits a valid proof with a nullifier this contract
/// hasn't seen before gets paid once, and can never claim again with the
/// same nullifier. Proves the relation in `circuits/ballot_cast/src/main.nr`
/// via Noir/UltraHonk (the sole proving system this repo uses -- an earlier
/// halo2-based path and an arkworks/Groth16 path were both removed once
/// this one covered the same ground, see `git log`).
///
/// @dev `HonkVerifier.verify` takes a flat `(bytes proof, bytes32[]
/// publicInputs)`; holds it by composition, not inheritance, so a plain
/// external call reaches it directly.
///
/// This circuit's `message` is a *public input*, not a compile-time
/// constant -- see `circuits/ballot_cast/src/constants.nr`'s docs for why
/// that's cheap here specifically. One compiled circuit and one deployed
/// `HonkVerifier` then serve every candidate in the election; a
/// `BallotPayoutHonk` instance picks its candidate by fixing the `message`
/// it requires at deploy time and checking the proof's
/// `message_x`/`message_y` public inputs against it below, before ever
/// calling into the verifier.
///
/// `main.nr`'s public inputs are ordered by declaration -- `message_x[0..3]`,
/// `message_y[0..3]`, `claimer_address` -- then the return value (the
/// nullifier) appended last, at index 7. See `noir-prover/src/prove.ts`.
///
/// The payout goes to `claimer_address` (decoded from the proof's public
/// inputs), not `msg.sender`: proofs/nullifiers are public once submitted
/// (visible in the mempool pre-confirmation), so if the payout went to
/// whoever happens to submit the transaction, anyone could copy a pending
/// legitimate claim's calldata and resubmit it with more gas to steal the
/// payout. Binding the destination into the proof itself defeats that --
/// resubmitting the same calldata just pays the same address again.
/// `claimer_address` is otherwise unconstrained by the circuit (see
/// `main.nr`'s docs for why that's sound) and submission isn't restricted to
/// that address either: anyone may call `claimPayout`, e.g. a relayer paying
/// gas on the claimant's behalf, funds always land on `claimer_address`
/// regardless of who calls it.
///
/// Known, accepted limitations (this is a demo, not a security-audited
/// production system):
/// - `electionHash` is *not* checked by the circuit at all -- it lives
///   inside the private, unverified blob witness. This getter is purely
///   informational; nothing stops a deployer from mislabeling it.
contract BallotPayoutHonk {
    error AlreadyClaimed(uint256 nullifier);
    error InvalidProof();
    error InsufficientBalance();
    error PayoutFailed();
    error WrongPublicInputCount(uint256 got);
    error WrongMessage();

    uint256 private constant PUBLIC_INPUT_COUNT = 8;
    uint256 private constant CLAIMER_ADDRESS_INDEX = 6;
    uint256 private constant NULLIFIER_INDEX = 7;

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
    /// `noir-witness-dump`/`votesecure-js` produce) -- not a compressed
    /// 32-byte encoding, since there's no encoding step here: the circuit's
    /// public inputs are the raw affine coordinates.
    uint256 public immutable messageX0;
    uint256 public immutable messageX1;
    uint256 public immutable messageX2;
    uint256 public immutable messageY0;
    uint256 public immutable messageY1;
    uint256 public immutable messageY2;
    /// Informational only, an arbitrary fingerprint of the real election
    /// hash the deployer chooses to record here -- not checked by the
    /// circuit or this contract, nothing enforces it's accurate.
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
    /// @param publicInputs The circuit's 8 public inputs: `message_x[0..3]`,
    /// `message_y[0..3]`, `claimer_address`, then the nullifier last.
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
        // The proof's own `claimer_address` decides who gets paid, not
        // whoever happens to submit this transaction -- see the contract
        // doc comment.
        address claimant = address(uint160(uint256(publicInputs[CLAIMER_ADDRESS_INDEX])));
        uint256 nullifier = uint256(publicInputs[NULLIFIER_INDEX]);

        if (seenNullifiers[nullifier]) revert AlreadyClaimed(nullifier);
        if (address(this).balance < payoutAmount) revert InsufficientBalance();
        // `try/catch` rather than a plain call: unlike a Groth16 verifier's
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

        (bool sent,) = payable(claimant).call{value: payoutAmount}("");
        if (!sent) revert PayoutFailed();
    }
}
