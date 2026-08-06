use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::uint8::UInt8;
use ark_relations::gr1cs::{ConstraintSystem, ConstraintSystemRef};
use ed25519_arkworks::{eddsa, OuterFr};
use ed25519_dalek::{Signer, SigningKey, Verifier};
use rand::rngs::OsRng;
use std::time::Instant;

#[test]
fn verify_matches_a_real_ed25519_signature() {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    // A fixed-length "blob" message, matching this relation's real usage
    // (a fixed-length ballot-cast blob, not an arbitrary-length message).
    let message = [0x42u8; 1044];
    let signature = signing_key.sign(&message);

    // Sanity: dalek itself accepts this signature before we even touch the gadget.
    verifying_key.verify(&message, &signature).expect("dalek should accept its own signature");

    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();
    let sig_bytes = signature.to_bytes();
    let sig_vars: Vec<UInt8<OuterFr>> = sig_bytes
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();
    let sig_array: [UInt8<OuterFr>; 64] = sig_vars.try_into().unwrap();
    let message_vars: Vec<UInt8<OuterFr>> = message
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();

    let pubkey_bytes = verifying_key.to_bytes();
    let (px, py) = ed25519_arkworks::edwards::native_decode(pubkey_bytes);
    let pubkey_point = ed25519_arkworks::EdwardsAffine::new(px, py);

    let start = Instant::now();
    eddsa::verify(cs.clone(), &sig_array, pubkey_point, pubkey_bytes, &message_vars).unwrap();
    let elapsed = start.elapsed();

    assert!(cs.is_satisfied().unwrap(), "constraint system not satisfied for a real, valid signature");
    println!(
        "EdDSA verify gadget PASSED for a real ed25519-dalek signature; num_constraints = {}, build time = {:?}",
        cs.num_constraints(),
        elapsed
    );
}

#[test]
fn verify_rejects_a_tampered_signature() {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let message = [0x42u8; 1044];
    let signature = signing_key.sign(&message);
    let mut sig_bytes = signature.to_bytes();
    sig_bytes[0] ^= 0x01; // flip a bit in R

    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();
    let sig_vars: Vec<UInt8<OuterFr>> = sig_bytes
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();
    let sig_array: [UInt8<OuterFr>; 64] = sig_vars.try_into().unwrap();
    let message_vars: Vec<UInt8<OuterFr>> = message
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();

    let pubkey_bytes = verifying_key.to_bytes();
    let (px, py) = ed25519_arkworks::edwards::native_decode(pubkey_bytes);
    let pubkey_point = ed25519_arkworks::EdwardsAffine::new(px, py);

    // Tampering flips a bit inside R, so R no longer decodes to a valid
    // curve point -- edwards::decode's on-curve constraint should fail
    // (a `Result::Err`), which is itself a correct rejection.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eddsa::verify(cs.clone(), &sig_array, pubkey_point, pubkey_bytes, &message_vars)
    }));

    let rejected = match result {
        Err(_) => true,
        Ok(Err(_)) => true,
        Ok(Ok(())) => !cs.is_satisfied().unwrap(),
    };
    assert!(rejected, "tampered signature must not verify");
}
