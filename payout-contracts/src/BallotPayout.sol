// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.19;

import {HonkVerifier} from "./HonkVerifier.sol";

/// @notice Per-candidate, one-shot payout wrapping a `HonkVerifier`. A valid
/// proof of the `ballot-circuit` relation with an unseen nullifier pays a
/// fixed amount once to the address carried in the proof.
///
/// @dev `message`, `dbb_pubkey`, `election_pubkey` are circuit public inputs,
/// not constants -- so `claimPayout` must itself reject proofs whose inputs
/// don't match the constructor-pinned values, or a proof against
/// attacker-controlled keys would verify. Indices: the `*_INDEX` constants.
///
/// Payout goes to the proof's `claimer_address`, not `msg.sender`, so a copied
/// pending claim can't be resubmitted to redirect it. Anyone may call this.
///
/// Demo code, not audited. `electionHash` is informational -- checked nowhere.
contract BallotPayout {
    error AlreadyClaimed(uint256 nullifier);
    error InvalidProof();
    error InsufficientBalance();
    error PayoutFailed();
    error WrongPublicInputCount(uint256 got);
    error WrongMessage();
    error WrongDbbPubkey();
    error WrongElectionPubkey();

    uint256 private constant PUBLIC_INPUT_COUNT = 20;
    uint256 private constant CLAIMER_ADDRESS_INDEX = 6;
    uint256 private constant DBB_PUBKEY_X_INDEX = 7;
    uint256 private constant DBB_PUBKEY_Y_INDEX = 10;
    uint256 private constant ELECTION_PUBKEY_X_INDEX = 13;
    uint256 private constant ELECTION_PUBKEY_Y_INDEX = 16;
    uint256 private constant NULLIFIER_INDEX = 19;

    HonkVerifier public immutable verifier;
    uint256 public immutable payoutAmount;
    /// DBB ed25519 verifying key, as noir-bignum 3x120-bit affine limbs.
    /// `claimPayout` requires the proof's `dbb_pubkey_*` inputs to equal these.
    uint256 public immutable dbbPubkeyX0;
    uint256 public immutable dbbPubkeyX1;
    uint256 public immutable dbbPubkeyX2;
    uint256 public immutable dbbPubkeyY0;
    uint256 public immutable dbbPubkeyY1;
    uint256 public immutable dbbPubkeyY2;
    /// Election Ristretto encryption key `pk_b`, same limb layout as dbbPubkeyX0.
    uint256 public immutable electionPubkeyX0;
    uint256 public immutable electionPubkeyX1;
    uint256 public immutable electionPubkeyX2;
    uint256 public immutable electionPubkeyY0;
    uint256 public immutable electionPubkeyY1;
    uint256 public immutable electionPubkeyY2;
    /// This deployment's candidate `message` point, same limb layout.
    uint256 public immutable messageX0;
    uint256 public immutable messageX1;
    uint256 public immutable messageX2;
    uint256 public immutable messageY0;
    uint256 public immutable messageY1;
    uint256 public immutable messageY2;
    /// Informational only -- not checked by the circuit or this contract.
    bytes32 public immutable electionHash;

    mapping(uint256 => bool) public seenNullifiers;

    constructor(
        HonkVerifier _verifier,
        uint256 _payoutAmount,
        uint256[3] memory _dbbPubkeyX,
        uint256[3] memory _dbbPubkeyY,
        uint256[3] memory _electionPubkeyX,
        uint256[3] memory _electionPubkeyY,
        uint256[3] memory _messageX,
        uint256[3] memory _messageY,
        bytes32 _electionHash
    ) {
        verifier = _verifier;
        payoutAmount = _payoutAmount;
        dbbPubkeyX0 = _dbbPubkeyX[0];
        dbbPubkeyX1 = _dbbPubkeyX[1];
        dbbPubkeyX2 = _dbbPubkeyX[2];
        dbbPubkeyY0 = _dbbPubkeyY[0];
        dbbPubkeyY1 = _dbbPubkeyY[1];
        dbbPubkeyY2 = _dbbPubkeyY[2];
        electionPubkeyX0 = _electionPubkeyX[0];
        electionPubkeyX1 = _electionPubkeyX[1];
        electionPubkeyX2 = _electionPubkeyX[2];
        electionPubkeyY0 = _electionPubkeyY[0];
        electionPubkeyY1 = _electionPubkeyY[1];
        electionPubkeyY2 = _electionPubkeyY[2];
        messageX0 = _messageX[0];
        messageX1 = _messageX[1];
        messageX2 = _messageX[2];
        messageY0 = _messageY[0];
        messageY1 = _messageY[1];
        messageY2 = _messageY[2];
        electionHash = _electionHash;
    }

    receive() external payable {}

    /// @param proof UltraHonk proof bytes from `circuit-toolchain`.
    /// @param publicInputs The 20 inputs, in the order noted on the contract.
    function claimPayout(bytes calldata proof, bytes32[] calldata publicInputs) external {
        if (publicInputs.length != PUBLIC_INPUT_COUNT) revert WrongPublicInputCount(publicInputs.length);
        // Reject a valid proof built for a different candidate's message.
        if (
            uint256(publicInputs[0]) != messageX0 || uint256(publicInputs[1]) != messageX1
                || uint256(publicInputs[2]) != messageX2 || uint256(publicInputs[3]) != messageY0
                || uint256(publicInputs[4]) != messageY1 || uint256(publicInputs[5]) != messageY2
        ) {
            revert WrongMessage();
        }
        // Same for this deployment's DBB and election keys (see contract dev note).
        if (
            uint256(publicInputs[DBB_PUBKEY_X_INDEX]) != dbbPubkeyX0
                || uint256(publicInputs[DBB_PUBKEY_X_INDEX + 1]) != dbbPubkeyX1
                || uint256(publicInputs[DBB_PUBKEY_X_INDEX + 2]) != dbbPubkeyX2
                || uint256(publicInputs[DBB_PUBKEY_Y_INDEX]) != dbbPubkeyY0
                || uint256(publicInputs[DBB_PUBKEY_Y_INDEX + 1]) != dbbPubkeyY1
                || uint256(publicInputs[DBB_PUBKEY_Y_INDEX + 2]) != dbbPubkeyY2
        ) {
            revert WrongDbbPubkey();
        }
        if (
            uint256(publicInputs[ELECTION_PUBKEY_X_INDEX]) != electionPubkeyX0
                || uint256(publicInputs[ELECTION_PUBKEY_X_INDEX + 1]) != electionPubkeyX1
                || uint256(publicInputs[ELECTION_PUBKEY_X_INDEX + 2]) != electionPubkeyX2
                || uint256(publicInputs[ELECTION_PUBKEY_Y_INDEX]) != electionPubkeyY0
                || uint256(publicInputs[ELECTION_PUBKEY_Y_INDEX + 1]) != electionPubkeyY1
                || uint256(publicInputs[ELECTION_PUBKEY_Y_INDEX + 2]) != electionPubkeyY2
        ) {
            revert WrongElectionPubkey();
        }
        // Recipient comes from the proof, not msg.sender (see contract notice).
        address claimant = address(uint160(uint256(publicInputs[CLAIMER_ADDRESS_INDEX])));
        uint256 nullifier = uint256(publicInputs[NULLIFIER_INDEX]);

        if (seenNullifiers[nullifier]) revert AlreadyClaimed(nullifier);
        if (address(this).balance < payoutAmount) revert InsufficientBalance();
        // The verifier reverts (not returns false) on a bad proof; normalize
        // every verification failure to InvalidProof().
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
