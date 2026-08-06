use ark_ff::{BigInteger, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::uint8::UInt8;
use ark_relations::gr1cs::{ConstraintSystem, ConstraintSystemRef};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use ed25519_arkworks::{elgamal, ristretto, Ed25519Fr, EdwardsAffine, OuterFr};
use rand::rngs::OsRng;
use rand::RngCore;

fn rand_scalar(csprng: &mut OsRng) -> Scalar {
    let mut b = [0u8; 32];
    csprng.fill_bytes(&mut b);
    Scalar::from_bytes_mod_order(b)
}

#[test]
fn elgamal_check_matches_real_ristretto_arithmetic() {
    let mut csprng = OsRng;

    // election_pubkey and message_point: real ristretto constant points,
    // decoded the same way `sell-vote/src/deploy.rs`'s
    // `assign_constant_ristretto_point` decodes them off-circuit.
    let pk_scalar = rand_scalar(&mut csprng);
    let election_pubkey_point = RISTRETTO_BASEPOINT_POINT * pk_scalar;
    let m_scalar = rand_scalar(&mut csprng);
    let message_point = RISTRETTO_BASEPOINT_POINT * m_scalar;

    let w_scalar = rand_scalar(&mut csprng);
    let v_b: RistrettoPoint = message_point + election_pubkey_point * w_scalar;
    let v_b_bytes = v_b.compress().to_bytes();

    let (epk_x, epk_y) = ristretto::native_decode(election_pubkey_point.compress().to_bytes());
    let (m_x, m_y) = ristretto::native_decode(message_point.compress().to_bytes());
    // `new_unchecked`, not `new`: a ristretto point's internal (x, y)
    // representative is deliberately not required to lie in the
    // prime-order subgroup (that's the whole point of the ristretto
    // construction working around the cofactor) -- `new` panics on real
    // ristretto points.
    let election_pubkey = EdwardsAffine::new_unchecked(epk_x, epk_y);
    let message_pt = EdwardsAffine::new_unchecked(m_x, m_y);

    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();

    let vb_byte_vars: Vec<UInt8<OuterFr>> = v_b_bytes
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();
    let vb_byte_array: [UInt8<OuterFr>; 32] = vb_byte_vars.try_into().unwrap();
    let (vb_x, vb_y) = ristretto::decode(cs.clone(), &vb_byte_array).unwrap();

    let w_fr = Ed25519Fr::from_le_bytes_mod_order(w_scalar.as_bytes());
    let w_bits_native = w_fr.into_bigint().to_bits_le();
    let w_bits: Vec<Boolean<OuterFr>> = w_bits_native
        .iter()
        .map(|b| Boolean::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();

    elgamal::check(&w_bits, message_pt, election_pubkey, &vb_x, &vb_y).unwrap();

    assert!(cs.is_satisfied().unwrap(), "constraint system not satisfied for a real ElGamal ciphertext");
    println!("ElGamal check gadget PASSED; num_constraints = {}", cs.num_constraints());
}

#[test]
fn elgamal_check_rejects_wrong_ciphertext() {
    let mut csprng = OsRng;
    let pk_scalar = rand_scalar(&mut csprng);
    let election_pubkey_point = RISTRETTO_BASEPOINT_POINT * pk_scalar;
    let m_scalar = rand_scalar(&mut csprng);
    let message_point = RISTRETTO_BASEPOINT_POINT * m_scalar;
    let w_scalar = rand_scalar(&mut csprng);
    let wrong_w_scalar = rand_scalar(&mut csprng);

    // Encrypt with `w_scalar` but claim the witness is `wrong_w_scalar`.
    let v_b: RistrettoPoint = message_point + election_pubkey_point * w_scalar;
    let v_b_bytes = v_b.compress().to_bytes();

    let (epk_x, epk_y) = ristretto::native_decode(election_pubkey_point.compress().to_bytes());
    let (m_x, m_y) = ristretto::native_decode(message_point.compress().to_bytes());
    let election_pubkey = EdwardsAffine::new_unchecked(epk_x, epk_y);
    let message_pt = EdwardsAffine::new_unchecked(m_x, m_y);

    let cs: ConstraintSystemRef<OuterFr> = ConstraintSystem::new_ref();
    let vb_byte_vars: Vec<UInt8<OuterFr>> = v_b_bytes
        .iter()
        .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();
    let vb_byte_array: [UInt8<OuterFr>; 32] = vb_byte_vars.try_into().unwrap();
    let (vb_x, vb_y) = ristretto::decode(cs.clone(), &vb_byte_array).unwrap();

    let wrong_w_fr = Ed25519Fr::from_le_bytes_mod_order(wrong_w_scalar.as_bytes());
    let wrong_w_bits_native = wrong_w_fr.into_bigint().to_bits_le();
    let wrong_w_bits: Vec<Boolean<OuterFr>> = wrong_w_bits_native
        .iter()
        .map(|b| Boolean::new_witness(cs.clone(), || Ok(*b)).unwrap())
        .collect();

    elgamal::check(&wrong_w_bits, message_pt, election_pubkey, &vb_x, &vb_y).unwrap();
    assert!(!cs.is_satisfied().unwrap(), "wrong witness scalar must not satisfy the ElGamal check");
}
