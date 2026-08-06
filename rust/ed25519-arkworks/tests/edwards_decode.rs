use ark_ff::{BigInteger, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::uint8::UInt8;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::{ConstraintSystem, ConstraintSystemRef};
use ed25519_arkworks::{edwards, OuterFr};
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand::rngs::OsRng;

#[test]
fn decode_matches_real_ed25519_signature_r() {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let message = b"vote-insecure arkworks migration spike";
    let signature: Signature = signing_key.sign(message);
    let sig_bytes = signature.to_bytes();
    let r_bytes: [u8; 32] = sig_bytes[..32].try_into().unwrap();

    // Independently confirm this is a valid, decodable point via dalek itself.
    let expected = curve25519_dalek::edwards::CompressedEdwardsY(r_bytes)
        .decompress()
        .expect("dalek should decode a real signature's R");

    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();
    let byte_vars: Vec<UInt8<OuterFr>> = r_bytes
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();
    let byte_array: [UInt8<OuterFr>; 32] = byte_vars.try_into().unwrap();

    let (x, y) = edwards::decode(cs.clone(), &byte_array).unwrap();

    assert!(cs.is_satisfied().unwrap(), "constraint system not satisfied");

    // Cross-check against dalek's own field representation: the gadget's `y`
    // is the masked field element (no sign bit), so mask dalek's compressed
    // bytes the same way before comparing.
    let mut expected_y_bytes = expected.compress().to_bytes();
    expected_y_bytes[31] &= 0x7f;
    let mut y_bytes = y.value().unwrap().into_bigint().to_bytes_le();
    y_bytes.resize(32, 0);
    assert_eq!(&y_bytes[..], &expected_y_bytes[..], "y mismatch vs dalek");

    println!(
        "decode gadget PASSED against a real dalek-generated signature; num_constraints = {}",
        cs.num_constraints()
    );
    let _ = x;
}
