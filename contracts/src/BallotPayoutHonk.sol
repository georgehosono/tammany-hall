// SPDX-License-Identifier: GPL-3.0-or-later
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
/// This circuit's `message`, `dbb_pubkey`, and `election_pubkey` are all
/// *public inputs*, not compile-time constants (see `main.nr`/`relation.nr`'s
/// docs) -- so one compiled circuit and one deployed `HonkVerifier` serve
/// every candidate of *every* election, not just one election's fixed keys.
/// That means this contract, not the circuit, is entirely responsible for
/// making sure a proof was built against the right election before ever
/// calling into the verifier: `claimPayout` checks the proof's
/// `message_x`/`message_y`, `dbb_pubkey_x`/`_y`, and
/// `election_pubkey_x`/`_y` public inputs against this deployment's
/// constructor-pinned values below. Unlike the old compile-time-constant
/// design (where a mismatched key just couldn't produce a *valid* proof at
/// all, structurally), a bug or omission in these checks would let someone
/// prove against a DBB/election keypair *they* control -- see each check's
/// own comment.
///
/// `main.nr`'s public inputs are ordered by declaration -- `message_x[0..3]`,
/// `message_y[0..3]`, `claimer_address`, `dbb_pubkey_x[0..3]`,
/// `dbb_pubkey_y[0..3]`, `election_pubkey_x[0..3]`, `election_pubkey_y[0..3]`
/// -- then the return value (the nullifier) appended last, at index 19. See
/// `noir-prover/src/prove.ts`.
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
    /// The DBB (election authority) ed25519 verifying key `claimPayout`
    /// requires the proof's `dbb_pubkey_x`/`dbb_pubkey_y` public inputs to
    /// match, as `noir-bignum`'s 3x120-bit limbs (same layout `message`
    /// below uses, and the same layout `votesecure-js` produces) -- affine
    /// coordinates, not a compressed 32-byte encoding, since the circuit's
    /// public inputs are the raw coordinates. A real, enforced check now
    /// that `dbb_pubkey` is a circuit *public input*, not a compile-time
    /// constant (see `main.nr`'s docs) -- get this wrong (or omit it) and
    /// a proof signed by a DBB key the caller controls would verify fine.
    uint256 public immutable dbbPubkeyX0;
    uint256 public immutable dbbPubkeyX1;
    uint256 public immutable dbbPubkeyX2;
    uint256 public immutable dbbPubkeyY0;
    uint256 public immutable dbbPubkeyY1;
    uint256 public immutable dbbPubkeyY2;
    /// The election's Ristretto public encryption key (`pk_b`) `claimPayout`
    /// requires the proof's `election_pubkey_x`/`election_pubkey_y` public
    /// inputs to match -- same layout/reasoning as `dbbPubkeyX0` etc. above.
    uint256 public immutable electionPubkeyX0;
    uint256 public immutable electionPubkeyX1;
    uint256 public immutable electionPubkeyX2;
    uint256 public immutable electionPubkeyY0;
    uint256 public immutable electionPubkeyY1;
    uint256 public immutable electionPubkeyY2;
    /// This deployment's candidate: the Ristretto `message` point
    /// `claimPayout` requires the proof's `message_x`/`message_y` public
    /// inputs to match, as `noir-bignum`'s 3x120-bit limbs (same layout
    /// `votesecure-js` produces) -- not a compressed 32-byte encoding, since
    /// there's no encoding step here: the circuit's public inputs are the
    /// raw affine coordinates.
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

    /// @param proof Raw UltraHonk proof bytes, from `noir-prover`'s
    /// `prove()` (or `bin/prove_cli.ts`).
    /// @param publicInputs The circuit's 20 public inputs: `message_x[0..3]`,
    /// `message_y[0..3]`, `claimer_address`, `dbb_pubkey_x[0..3]`,
    /// `dbb_pubkey_y[0..3]`, `election_pubkey_x[0..3]`,
    /// `election_pubkey_y[0..3]`, then the nullifier last.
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
        // Bind the proof to *this* deployment's DBB and election keys.
        // Unlike `messageX0` etc. above (always a real, enforced check --
        // `message` was already a public input before this circuit's other
        // constants were), this check is only needed *because*
        // `dbb_pubkey`/`election_pubkey` became public inputs too (see
        // `main.nr`'s docs): a proof is no longer structurally tied to one
        // election's keys by the verifying key itself, so this contract has
        // to enforce that instead -- get this wrong (or omit it) and a
        // proof built with a DBB/election keypair the caller controls would
        // verify just fine.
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
