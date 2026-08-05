//! A witness that doesn't satisfy the ciphertext relation must fail at
//! proving time -- an unsatisfiable circuit can't produce a proof at all,
//! so there's nothing to hand to a verifier in the first place. The valid
//! case (and the actual EVM verification of a real proof) lives in
//! `contracts/test/Halo2Verifier.t.sol`, run via `forge test` against
//! artifacts `bin/gen_verifier` and `bin/gen_calldata` produce.

use halo2_ed25519::halo2_base::{
    halo2_proofs::{halo2curves::ff::PrimeField, plonk::keygen_pk, plonk::keygen_vk},
    utils::fs::gen_srs,
};
use sell_vote_circuit::deploy::{build_keygen_circuit, build_prover_circuit, BallotCastWitness};
use sell_vote_circuit::demo_witness::{build_demo_bundle, demo_election_params};
use snark_verifier_sdk::{evm::gen_evm_proof_shplonk, CircuitExt};

const K: u32 = 20;
const LOOKUP_BITS: usize = 19;

#[test]
fn test_tampered_witness_fails_to_produce_a_proof() {
    let bundle = build_demo_bundle(&demo_election_params());
    let mut witness = BallotCastWitness::from(&bundle);
    // Corrupt w -- the ciphertext relation no longer holds, so `valid`'s
    // `assert_is_const(..., ONE)` inside the circuit can't be satisfied.
    let mut w_bytes = witness.w_bytes;
    w_bytes[0] ^= 0x01;
    // Keep it a canonical scalar encoding so the failure is specifically
    // the relation check, not an earlier `from_repr` panic.
    let bumped = halo2_ed25519::halo2_base::halo2_proofs::halo2curves::ed25519::Fr::from_repr(
        w_bytes,
    );
    witness.w_bytes = if bool::from(bumped.is_some()) { w_bytes } else { witness.w_bytes };

    let (keygen_circuit, config_params) = build_keygen_circuit(K, LOOKUP_BITS, &witness);
    let params = gen_srs(K);
    let vk = keygen_vk(&params, &keygen_circuit).unwrap();
    let pk = keygen_pk(&params, vk, &keygen_circuit).unwrap();
    let break_points = keygen_circuit.break_points();

    let prover_circuit = build_prover_circuit(config_params, break_points, &witness);
    let instances = prover_circuit.instances();

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        gen_evm_proof_shplonk(&params, &pk, prover_circuit, instances)
    }));
    assert!(result.is_err(), "proving must fail for a witness that doesn't satisfy the relation");
}
