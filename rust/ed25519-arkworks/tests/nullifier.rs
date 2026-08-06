use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::{ConstraintSystem, ConstraintSystemRef};
use ed25519_arkworks::{nullifier, OuterFr};

#[test]
fn nullifier_circuit_matches_native() {
    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();
    let w = OuterFr::from(123456789u64);

    let expected = nullifier::nullifier_native(w);
    let w_var = FpVar::new_witness(cs.clone(), || Ok(w)).unwrap();
    let got = nullifier::nullifier_circuit(cs.clone(), &w_var).unwrap();

    assert!(cs.is_satisfied().unwrap());
    assert_eq!(got.value().unwrap(), expected);

    // Different w must give a different nullifier (not a hardcoded/degenerate hash).
    let other_expected = nullifier::nullifier_native(OuterFr::from(987654321u64));
    assert_ne!(expected, other_expected);

    println!("nullifier gadget PASSED; num_constraints = {}", cs.num_constraints());
}
