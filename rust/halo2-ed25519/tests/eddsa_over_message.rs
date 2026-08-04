//! End-to-end test of `EddsaChip::verify_over_message`: a real ed25519-dalek
//! signature, verified with the signed message as a private witness and the
//! Fiat-Shamir challenge computed entirely in-circuit via the SHA-512
//! gadget -- this is the capstone check that message tampering is actually
//! caught, which `EddsaChip::verify` alone (taking `k` as an external input)
//! could never exercise meaningfully.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use halo2_base::{
    gates::{circuit::CircuitBuilderStage, RangeChip, RangeInstructions},
    halo2_proofs::dev::MockProver,
    halo2_proofs::halo2curves::bn256,
    utils::BigPrimeField,
    AssignedValue, Context,
};
use halo2_ed25519::{
    circuit::{Sha512CircuitBuilder, SPREAD_MAX_BITS},
    ecc::{EdwardsChip, FqChip, FrChip},
    eddsa::{EddsaChip, PublicKey, Signature, MAX_APP_MESSAGE_LEN},
    sha512::Sha512Chips,
    spread::{extract::ExtractChip, SpreadChip},
};
use rand::rngs::OsRng;

const K: u32 = 19;
const LOOKUP_BITS: usize = 18;
const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

#[allow(clippy::too_many_arguments)]
fn run_circuit<F: BigPrimeField>(
    ctx: &mut Context<F>,
    range: &RangeChip<F>,
    sha512_chips: &Sha512Chips<F>,
    a_bytes: [u8; 32],
    sig_bytes: [u8; 64],
    msg: &[u8],
) -> AssignedValue<F> {
    let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
    let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
    let edwards = EdwardsChip::new(&fq_chip, ctx);
    let eddsa = EddsaChip::new(edwards, &fr_chip);

    let pubkey = PublicKey::assign(&eddsa.edwards, ctx, a_bytes);
    let sig = Signature::assign(&eddsa.edwards, &fr_chip, ctx, sig_bytes);

    assert!(msg.len() <= MAX_APP_MESSAGE_LEN);
    let mut msg_buf = vec![0u8; MAX_APP_MESSAGE_LEN];
    msg_buf[..msg.len()].copy_from_slice(msg);
    let message: [AssignedValue<F>; MAX_APP_MESSAGE_LEN] =
        std::array::from_fn(|i| ctx.load_witness(F::from(msg_buf[i] as u64)));
    let msg_len = ctx.load_witness(F::from(msg.len() as u64));

    eddsa.verify_over_message(ctx, sha512_chips, &pubkey, &sig, &message, msg_len)
}

fn run_test(a_bytes: [u8; 32], sig_bytes: [u8; 64], msg: &[u8], expect_valid: bool) {
    let mut builder = Sha512CircuitBuilder::<bn256::Fr>::from_stage(CircuitBuilderStage::Mock);
    builder.base.set_k(K as usize);
    builder.base.set_lookup_bits(LOOKUP_BITS);

    let range = builder.base.range_chip();
    let gate = range.gate();
    let spread = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
    let extract = ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
    let sha512_chips = Sha512Chips { gate, range: &range, spread: &spread, extract: &extract };
    let ctx = builder.base.main(0);

    let valid = run_circuit(ctx, &range, &sha512_chips, a_bytes, sig_bytes, msg);
    assert_eq!(*valid.value(), bn256::Fr::from(expect_valid as u64));

    let _params = builder.calculate_params(Some(9));
    MockProver::run(K, &builder, vec![]).unwrap().assert_satisfied();
}

fn sig_bytes(r_bytes: [u8; 32], s_bytes: [u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r_bytes);
    out[32..].copy_from_slice(&s_bytes);
    out
}

#[test]
fn test_hidden_message_signature_verifies() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key: VerifyingKey = signing_key.verifying_key();
    let msg = b"the ristretto elements encoded in this message satisfy the claimed relation";
    let signature = signing_key.sign(msg);

    let a_bytes = verifying_key.to_bytes();
    let r_bytes: [u8; 32] = *signature.r_bytes();
    let s_bytes: [u8; 32] = *signature.s_bytes();

    run_test(a_bytes, sig_bytes(r_bytes, s_bytes), msg, true);
}

#[test]
fn test_tampered_hidden_message_rejected() {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key: VerifyingKey = signing_key.verifying_key();
    let msg = b"the ristretto elements encoded in this message satisfy the claimed relation";
    let signature = signing_key.sign(msg);

    let a_bytes = verifying_key.to_bytes();
    let r_bytes: [u8; 32] = *signature.r_bytes();
    let s_bytes: [u8; 32] = *signature.s_bytes();

    // Same signature, but the prover now claims a different message -- this
    // is exactly the attack `EddsaChip::verify` alone (unconstrained k) could
    // not detect, and is only caught because k is now derived from the
    // message via an in-circuit SHA-512.
    let mut tampered = msg.to_vec();
    tampered[0] ^= 0x01;

    run_test(a_bytes, sig_bytes(r_bytes, s_bytes), &tampered, false);
}
