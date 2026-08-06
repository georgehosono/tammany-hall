//! Phase 3 validation: the new arkworks/Groth16 circuit accepts a real
//! witness -- built the same way `demo_witness::build_demo_bundle` always
//! has (real ed25519 signature, real ristretto ElGamal encryption) -- and
//! produces a proof that verifies against the expected nullifier.

use ark_bn254::Bn254;
use ark_groth16::Groth16;
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};
use sell_vote::arkworks_circuit::{expected_nullifier, BallotCastCircuit, BallotCastWitness};
use sell_vote::demo_witness::{build_demo_bundle, demo_election_params};
use std::time::Instant;

fn real_witness() -> BallotCastWitness {
    let election = demo_election_params();
    let bundle = build_demo_bundle(&election);
    BallotCastWitness {
        dbb_verifying_key_bytes: bundle.dbb_verifying_key.to_bytes(),
        dbb_signature_bytes: bundle.dbb_signature.to_bytes(),
        message_bytes: bundle.message_bytes,
        election_pubkey_bytes: bundle.election_pubkey_bytes,
        blob: bundle.blob,
        w_bytes: bundle.w_bytes,
    }
}

#[test]
fn real_witness_produces_a_verifiable_proof() {
    let witness = real_witness();
    let nullifier = expected_nullifier(&witness);

    let mut rng = StdRng::seed_from_u64(42);
    let setup_circuit = BallotCastCircuit { witness: witness.clone() };
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(setup_circuit, &mut rng).unwrap();

    let prove_circuit = BallotCastCircuit { witness };
    let proof = Groth16::<Bn254>::prove(&pk, prove_circuit, &mut rng).unwrap();

    let valid = Groth16::<Bn254>::verify(&vk, &[nullifier], &proof).unwrap();
    assert!(valid, "real witness should produce a verifying proof");
}

/// Groth16's SRS is circuit-specific (unlike Plonk's universal SRS), and
/// `ark-groth16` has no support for bootstrapping from an external
/// Powers-of-Tau/two-phase ceremony -- `generate_parameters_with_qap` always
/// computes the full circuit-specific CRS in one step. The only "reuse" that
/// actually applies here is what a real deployment does anyway: generate the
/// proving key once per circuit version, then reuse it for every subsequent
/// proof. This measures exactly that split -- setup once, prove twice against
/// the same cached key -- since setup is a one-time cost, not part of a
/// user's per-ballot-cast latency.
#[test]
fn prove_alone_after_cached_setup() {
    let witness = real_witness();
    let nullifier = expected_nullifier(&witness);
    let mut rng = StdRng::seed_from_u64(42);

    let setup_start = Instant::now();
    let setup_circuit = BallotCastCircuit { witness: witness.clone() };
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(setup_circuit, &mut rng).unwrap();
    println!("SETUP time: {:?}", setup_start.elapsed());

    let prove_start = Instant::now();
    let prove_circuit = BallotCastCircuit { witness: witness.clone() };
    let proof = Groth16::<Bn254>::prove(&pk, prove_circuit, &mut rng).unwrap();
    println!("PROVE time (1st, cached pk): {:?}", prove_start.elapsed());

    let valid = Groth16::<Bn254>::verify(&vk, &[nullifier], &proof).unwrap();
    assert!(valid, "real witness should produce a verifying proof");

    // Prove again with the same already-generated key, to see whether a
    // second proof (no re-setup) is faster/more memory-stable.
    let prove_start2 = Instant::now();
    let prove_circuit2 = BallotCastCircuit { witness };
    let proof2 = Groth16::<Bn254>::prove(&pk, prove_circuit2, &mut rng).unwrap();
    println!("PROVE time (2nd, cached pk): {:?}", prove_start2.elapsed());
    assert!(Groth16::<Bn254>::verify(&vk, &[nullifier], &proof2).unwrap());
}

#[test]
fn tampered_witness_fails_to_prove_or_verify() {
    let mut witness = real_witness();
    let nullifier = expected_nullifier(&witness);

    let mut rng = StdRng::seed_from_u64(43);
    let setup_circuit = BallotCastCircuit { witness: witness.clone() };
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(setup_circuit, &mut rng).unwrap();

    // Flip a bit in the signature -- this must not be provable/verifiable
    // against the ORIGINAL (correct) nullifier.
    witness.dbb_signature_bytes[0] ^= 0x01;
    let prove_circuit = BallotCastCircuit { witness };

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Groth16::<Bn254>::prove(&pk, prove_circuit, &mut rng)
    }));

    let rejected = match result {
        Err(_) => true,
        Ok(Err(_)) => true,
        Ok(Ok(proof)) => !Groth16::<Bn254>::verify(&vk, &[nullifier], &proof).unwrap_or(false),
    };
    assert!(rejected, "a tampered signature must not produce a valid proof");
}
