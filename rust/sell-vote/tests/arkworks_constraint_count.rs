//! Cheap check (no Groth16 setup/prove) of the full ballot-cast circuit's
//! total constraint count, to see the effect of windowed fixed-base scalar
//! multiplication without paying for a full ~10-15 minute Groth16 run.

use ark_bn254::Fr;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
use sell_vote::arkworks_circuit::BallotCastCircuit;
use sell_vote::demo_witness::{build_demo_bundle, demo_election_params};

#[test]
fn full_circuit_is_satisfied_and_report_constraint_count() {
    let election = demo_election_params();
    let bundle = build_demo_bundle(&election);
    let witness = sell_vote::arkworks_circuit::BallotCastWitness {
        dbb_verifying_key_bytes: bundle.dbb_verifying_key.to_bytes(),
        dbb_signature_bytes: bundle.dbb_signature.to_bytes(),
        message_bytes: bundle.message_bytes,
        election_pubkey_bytes: bundle.election_pubkey_bytes,
        blob: bundle.blob,
        w_bytes: bundle.w_bytes,
    };

    let cs = ConstraintSystem::<Fr>::new_ref();
    let circuit = BallotCastCircuit { witness };
    circuit.generate_constraints(cs.clone()).unwrap();

    assert!(cs.is_satisfied().unwrap());
    println!("FULL CIRCUIT num_constraints = {}", cs.num_constraints());
}
