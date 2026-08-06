use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::uint8::UInt8;
use ark_relations::gr1cs::{ConstraintSystem, ConstraintSystemRef};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use ed25519_arkworks::{ristretto, OuterFr};
use rand::rngs::OsRng;
use rand::RngCore;

fn decode_point_bytes(bytes: [u8; 32]) {
    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();
    let byte_vars: Vec<UInt8<OuterFr>> = bytes
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();
    let byte_array: [UInt8<OuterFr>; 32] = byte_vars.try_into().unwrap();

    let _ = ristretto::decode(cs.clone(), &byte_array).unwrap();
    assert!(cs.is_satisfied().unwrap(), "constraint system not satisfied for {:?}", bytes);
    println!("ristretto decode PASSED, num_constraints = {}", cs.num_constraints());
}

#[test]
fn decode_matches_real_ristretto_basepoint() {
    let bytes = RISTRETTO_BASEPOINT_POINT.compress().to_bytes();
    decode_point_bytes(bytes);
}

#[test]
fn decode_matches_real_random_ristretto_points() {
    let mut csprng = OsRng;
    for _ in 0..3 {
        let mut scalar_bytes = [0u8; 32];
        csprng.fill_bytes(&mut scalar_bytes);
        let scalar = Scalar::from_bytes_mod_order(scalar_bytes);
        let point: RistrettoPoint = RISTRETTO_BASEPOINT_POINT * scalar;
        let bytes = point.compress().to_bytes();
        decode_point_bytes(bytes);
    }
}
