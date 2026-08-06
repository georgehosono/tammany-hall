// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {Groth16Verifier} from "./Groth16Verifier.sol";

/// @notice The one fixed verifying key `sell-vote`'s
/// `demo_witness::demo_election_params()` produces (the `"demo"` key in
/// `arkworks_prove::setup`/`load`) -- shared by `Deploy.s.sol` and the
/// Solidity test suite so this literal exists exactly once. A real
/// (non-demo) `BallotPayout` deployment gets its verifying key from
/// `prover_server`'s `POST /setup` instead (a different value per
/// candidate, since each candidate's `message` circuit constant differs) --
/// see `sell-vote/src/election_params.rs`.
library DemoVerifyingKey {
    function get() internal pure returns (Groth16Verifier.VerifyingKey memory) {
        return Groth16Verifier.VerifyingKey({
            alphaX: 0x127150d546cf31f0aea54ff9c20ec194f0622af494c395fd172b147cb66a2f2a,
            alphaY: 0x28278e338d03a597d5fa34fe16bfa199b974b4a64dba11defa339a4b0b275f40,
            betaX1: 0x040363a617e55befdbc517b8e5aefebaeb5afea347215ee8e8fd08927c01c912,
            betaX0: 0x03a1ebbe269d6c2f6b968cdfe5a46f59ba4b96cdadca45b6e0ce77a9f92c2c4e,
            betaY1: 0x1e396c8bbdd675eccded615430e7199aedac17d3ee676d0c8833a1ed59d550f8,
            betaY0: 0x06c3b21870d17efd6725f2adfc844c79b3ee11e7ff5aabcb2cc2eb6ccd5a6eb7,
            gammaX1: 0x11583f7a2a52dc27ca8a6959b15ce0ca72905b123a60c7d6b73315cc8e5552df,
            gammaX0: 0x000c5c4e23745df96ad517d3350b8d78b1921f116d3be392c18c0647f93803e4,
            gammaY1: 0x0bc7a9aec8f6385a38abe396aa316bb9da565dc199e2dea36a952e3aee6edd50,
            gammaY0: 0x2ed3ca1867f9871d990727aa1a8d659a8d2f3d197ff4fcbc0037eda08266d52f,
            deltaX1: 0x120962ee5a8deba0f492cb4b79dc3722d2535ff053a08a9feebaec758ac4f8da,
            deltaX0: 0x15b11bfccc60d9971567d4cfed833823138c1920103e4237e191d68d8a1d32b2,
            deltaY1: 0x2470390f605520b6368ee7930d88b12dabc29e4ed416264452c03fbec28c11fd,
            deltaY0: 0x193cddbe26e2ff8f07b92cd63e56087ac7973512eeef9641ac2e60cae761a4e4,
            ic0X: 0x2800b9b8ed8e53c84db08f8f2a6a54dc71c32ffa524b4a8bf5dc52c2bb44675a,
            ic0Y: 0x0b6106e24eaebccc3a6d5535991fcab639bcfce6ca27455a0433795d160923b7,
            ic1X: 0x128fc7ede0979511998564d2b19f48e29865fa269efbd1beece623be4956c05b,
            ic1Y: 0x0d17b887c14e88bd993f3b8cf69da552f453311c91d11defd796cf86d8d6cd7b
        });
    }
}
