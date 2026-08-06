// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// @notice Groth16 verifier for `sell-vote`'s ballot-cast circuit (arkworks
/// 0.6.0, BN254, 1 public input -- the nullifier). Hand-written rather than
/// machine-generated, matching the validated `arkworks-groth16-poc`
/// prototype template exactly (only the VK values and IC/input array
/// length differ) -- see the migration plan for the prototype's own
/// validation history (real proof accepted, tampered proof rejected,
/// deployed to anvil).
///
/// Implements the standard Groth16 pairing check
///   e(A, B) = e(alpha, beta) * e(vk_x, gamma) * e(C, delta)
/// rearranged into a single pairing-product-equals-one check (so it can
/// be done in one call to the `ecPairing` precompile at 0x08):
///   e(A, B) * e(-alpha, beta) * e(-vk_x, gamma) * e(-C, delta) == 1
/// where `vk_x = IC[0] + input[0] * IC[1]`.
///
/// @dev The verifying key is a *constructor* argument (stored as
/// immutables), not hardcoded constants: this circuit's verifying key
/// depends on which candidate a `BallotPayout` deployment accepts votes for
/// (the `message` constant baked into Groth16 setup differs per candidate,
/// see `sell-vote/src/election_params.rs`), and deploying a fresh candidate
/// must not require regenerating and recompiling Solidity source each time
/// -- one fixed bytecode/ABI, redeployed with different constructor
/// arguments, covers every candidate.
contract Groth16Verifier {
    struct VerifyingKey {
        uint256 alphaX;
        uint256 alphaY;
        // G2 points: EIP-197 calldata order is (x.c1, x.c0, y.c1, y.c0) --
        // imaginary component first.
        uint256 betaX1;
        uint256 betaX0;
        uint256 betaY1;
        uint256 betaY0;
        uint256 gammaX1;
        uint256 gammaX0;
        uint256 gammaY1;
        uint256 gammaY0;
        uint256 deltaX1;
        uint256 deltaX0;
        uint256 deltaY1;
        uint256 deltaY0;
        // IC[i] = gamma_abc_g1[i]; IC0 is the constant term, IC1 pairs with
        // the sole public input (the nullifier).
        uint256 ic0X;
        uint256 ic0Y;
        uint256 ic1X;
        uint256 ic1Y;
    }

    uint256 public immutable ALPHA_X;
    uint256 public immutable ALPHA_Y;
    uint256 public immutable BETA_X1;
    uint256 public immutable BETA_X0;
    uint256 public immutable BETA_Y1;
    uint256 public immutable BETA_Y0;
    uint256 public immutable GAMMA_X1;
    uint256 public immutable GAMMA_X0;
    uint256 public immutable GAMMA_Y1;
    uint256 public immutable GAMMA_Y0;
    uint256 public immutable DELTA_X1;
    uint256 public immutable DELTA_X0;
    uint256 public immutable DELTA_Y1;
    uint256 public immutable DELTA_Y0;
    uint256 public immutable IC0X;
    uint256 public immutable IC0Y;
    uint256 public immutable IC1X;
    uint256 public immutable IC1Y;

    // BN254 base field modulus -- used to negate a G1 point (p -> (x, q - y)).
    uint256 constant Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    constructor(VerifyingKey memory vk) {
        ALPHA_X = vk.alphaX;
        ALPHA_Y = vk.alphaY;
        BETA_X1 = vk.betaX1;
        BETA_X0 = vk.betaX0;
        BETA_Y1 = vk.betaY1;
        BETA_Y0 = vk.betaY0;
        GAMMA_X1 = vk.gammaX1;
        GAMMA_X0 = vk.gammaX0;
        GAMMA_Y1 = vk.gammaY1;
        GAMMA_Y0 = vk.gammaY0;
        DELTA_X1 = vk.deltaX1;
        DELTA_X0 = vk.deltaX0;
        DELTA_Y1 = vk.deltaY1;
        DELTA_Y0 = vk.deltaY0;
        IC0X = vk.ic0X;
        IC0Y = vk.ic0Y;
        IC1X = vk.ic1X;
        IC1Y = vk.ic1Y;
    }

    function negate(uint256 y) internal pure returns (uint256) {
        return y == 0 ? 0 : Q - y;
    }

    /// @dev `ecAdd` precompile at 0x06.
    function pointAdd(uint256 ax, uint256 ay, uint256 bx, uint256 by) internal view returns (uint256, uint256) {
        uint256[4] memory input = [ax, ay, bx, by];
        uint256[2] memory result;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x06, input, 0x80, result, 0x40)
        }
        require(ok, "ecAdd failed");
        return (result[0], result[1]);
    }

    /// @dev `ecMul` precompile at 0x07.
    function pointMul(uint256 x, uint256 y, uint256 scalar) internal view returns (uint256, uint256) {
        uint256[3] memory input = [x, y, scalar];
        uint256[2] memory result;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, result, 0x40)
        }
        require(ok, "ecMul failed");
        return (result[0], result[1]);
    }

    /// @param a Proof.A (G1)
    /// @param b Proof.B (G2), as [[x.c1, x.c0], [y.c1, y.c0]] (EIP-197 order)
    /// @param c Proof.C (G1)
    /// @param input The sole public input: the nullifier.
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[1] calldata input
    ) public view returns (bool) {
        // vk_x = IC0 + input[0] * IC1
        (uint256 vkx, uint256 vky) = pointMul(IC1X, IC1Y, input[0]);
        (vkx, vky) = pointAdd(vkx, vky, IC0X, IC0Y);

        // Pairing check input: 4 (G1, G2) pairs, 6 words each = 24 words.
        uint256[24] memory pairingInput = [
            a[0], a[1], b[0][0], b[0][1], b[1][0], b[1][1],
            ALPHA_X, negate(ALPHA_Y), BETA_X1, BETA_X0, BETA_Y1, BETA_Y0,
            vkx, negate(vky), GAMMA_X1, GAMMA_X0, GAMMA_Y1, GAMMA_Y0,
            c[0], negate(c[1]), DELTA_X1, DELTA_X0, DELTA_Y1, DELTA_Y0
        ];

        uint256[1] memory result;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x08, pairingInput, 0x300, result, 0x20)
        }
        require(ok, "pairing check failed");
        return result[0] == 1;
    }
}
