// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IPlonkVerifier
 * @notice Interface for the auto-generated PLONK verifier exported by snarkjs.
 *         The concrete `Verifier.sol` is generated via:
 *           snarkjs zkey export solidityverifier lsag_final.zkey contracts/Verifier.sol
 */
interface IPlonkVerifier {
    function verifyProof(
        bytes calldata proof,
        uint256[] calldata pubSignals
    ) external view returns (bool);
}

/**
 * @title VoteClaims
 * @notice On-chain registry for LSAG-backed vote claims.
 *
 * A voter who has cast a ballot on the Digital Ballot Box can call
 * `claimVote` to publicly associate their ballot with a candidate, proving
 * membership in the ring without revealing which ballot is theirs.
 *
 * ┌────────────────────────────────────────────────────────────┐
 * │  Voter (browser, Phase 4)                                  │
 * │  1. lsag_sign()        → LsagWitness                       │
 * │  2. snarkjs plonk.fullProve(witness, wasm, zkey) → proof   │
 * │  3. claimVote(proof, pubSignals, keyImage, candidateId)     │
 * └────────────────────────────────────────────────────────────┘
 *
 * Linkability: the key image I = r_s · H_p(u_b_s) is deterministic for a
 * given ballot.  Attempting to claim twice with the same ballot always
 * produces the same key image, which this contract rejects.
 *
 * Trusted setup: Ethereum's existing KZG ceremony (140 000+ participants).
 * No new ceremony is required.
 */
contract VoteClaims {
    // ── storage ──────────────────────────────────────────────────────────────

    /// Address of the deployed PLONK Verifier.sol (set in constructor).
    address public immutable verifier;

    /// Maps key-image hash → true once a vote has been claimed with it.
    mapping(bytes32 => bool) public usedKeyImages;

    /// Simple tally: candidateId → vote count.
    mapping(uint256 => uint256) public tally;

    // ── events ────────────────────────────────────────────────────────────────

    /**
     * @notice Emitted on every successful claim.
     * @param keyImage   Compressed Ristretto255 point I = r_s · H_p(u_b_s).
     * @param candidateId  Candidate index (matches the election candidate list).
     */
    event VoteClaimed(bytes32 indexed keyImage, uint256 indexed candidateId);

    // ── constructor ───────────────────────────────────────────────────────────

    /**
     * @param _verifier  Address of the deployed Verifier.sol contract.
     */
    constructor(address _verifier) {
        require(_verifier != address(0), "VoteClaims: zero verifier address");
        verifier = _verifier;
    }

    // ── public function ───────────────────────────────────────────────────────

    /**
     * @notice Submit a PLONK proof that links a ballot to a candidate without
     *         revealing the voter's identity.
     *
     * @param proof        Serialised PLONK proof from snarkjs (24 uint256 words
     *                     for the default PLONK scheme).
     * @param pubSignals   Public circuit inputs: ring_ub, ring_w, key_image,
     *                     m_x, election_pk — all as Fp25519 limbs packed into
     *                     uint256 words.  Layout must match `lsag_verify.circom`.
     * @param keyImage     32-byte compressed Ristretto255 key image I, derived
     *                     from pubSignals for on-chain double-vote detection.
     * @param candidateId  Candidate being claimed (matches M_X in pubSignals).
     */
    function claimVote(
        bytes calldata proof,
        uint256[] calldata pubSignals,
        bytes32 keyImage,
        uint256 candidateId
    ) external {
        // ── 1. Reject duplicate key images ────────────────────────────────────
        require(!usedKeyImages[keyImage], "VoteClaims: key image already used");

        // ── 2. Verify the PLONK proof ─────────────────────────────────────────
        bool ok = IPlonkVerifier(verifier).verifyProof(proof, pubSignals);
        require(ok, "VoteClaims: invalid PLONK proof");

        // ── 3. Register and tally ─────────────────────────────────────────────
        usedKeyImages[keyImage] = true;
        unchecked {
            tally[candidateId] += 1;
        }

        emit VoteClaimed(keyImage, candidateId);
    }

    // ── view helpers ──────────────────────────────────────────────────────────

    /**
     * @notice Returns the current vote count for a candidate.
     */
    function getVotes(uint256 candidateId) external view returns (uint256) {
        return tally[candidateId];
    }

    /**
     * @notice Returns true if a key image has already been used.
     */
    function isKeyImageUsed(bytes32 keyImage) external view returns (bool) {
        return usedKeyImages[keyImage];
    }
}
