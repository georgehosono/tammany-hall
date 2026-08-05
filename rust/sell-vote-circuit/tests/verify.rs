//! End-to-end test of `verify_ballot_cast`: a real DBB-signed
//! `BallotCastBulletinData` with a real ElGamal ciphertext, verified in
//! `MockProver`. Mirrors `halo2-ed25519`'s `eddsa_over_message.rs` test
//! shape (valid case + tamper-rejection case).

use halo2_ed25519::halo2_base::{
    gates::{circuit::CircuitBuilderStage, RangeInstructions},
    halo2_proofs::{dev::MockProver, halo2curves::bn256, halo2curves::ff::PrimeField},
};
use halo2_ed25519::halo2_ecc::fields::FieldChip;
use halo2_ed25519::{
    circuit::{Sha512CircuitBuilder, SPREAD_MAX_BITS},
    ecc::{EdwardsChip, FqChip, FrChip},
    eddsa::{EddsaChip, PublicKey, Signature},
    ristretto::RistrettoChip,
    sha512::Sha512Chips,
    spread::{extract::ExtractChip, SpreadChip},
};

use sell_vote_circuit::demo_witness::{build_demo_bundle, demo_election_params, DemoBundle};

const K: u32 = 20;
const LOOKUP_BITS: usize = 19;
const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

fn run_test(bundle: &DemoBundle, tamper_blob_byte: Option<usize>, expect_valid: bool) {
    let mut builder = Sha512CircuitBuilder::<bn256::Fr>::from_stage(CircuitBuilderStage::Mock);
    builder.base.set_k(K as usize);
    builder.base.set_lookup_bits(LOOKUP_BITS);

    let range = builder.base.range_chip();
    let gate = range.gate();
    let spread = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
    let extract = ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
    let sha512_chips = Sha512Chips { gate, range: &range, spread: &spread, extract: &extract };
    let ctx = builder.base.main(0);

    let fq_chip = FqChip::new(&range, LIMB_BITS, NUM_LIMBS);
    let fr_chip = FrChip::new(&range, LIMB_BITS, NUM_LIMBS);
    let edwards = EdwardsChip::new(&fq_chip, ctx);
    let ristretto = RistrettoChip::new(edwards, ctx);
    let edwards2 = EdwardsChip::new(&fq_chip, ctx);
    let eddsa = EddsaChip::new(edwards2, &fr_chip);

    let dbb_pubkey = PublicKey::assign(&eddsa.edwards, ctx, bundle.dbb_verifying_key.to_bytes());
    let sig_bytes: [u8; 64] = bundle.dbb_signature.to_bytes();
    let signature = Signature::assign(&eddsa.edwards, &fr_chip, ctx, sig_bytes);

    let message_point = ristretto.decompress(ctx, bundle.message_bytes);
    let election_pubkey = ristretto.decompress(ctx, bundle.election_pubkey_bytes);

    let w_scalar = halo2_ed25519::halo2_base::halo2_proofs::halo2curves::ed25519::Fr::from_repr(
        bundle.w_bytes,
    )
    .expect("valid scalar");
    let w = fr_chip.load_private_reduced(ctx, w_scalar);

    let mut blob = bundle.blob;
    if let Some(i) = tamper_blob_byte {
        blob[i] ^= 0x01;
    }

    let mut poseidon = sell_vote_circuit::verify::new_poseidon_hasher();
    poseidon.initialize_consts(ctx, gate);

    let (valid, _nullifier) = sell_vote_circuit::verify::verify_ballot_cast(
        &eddsa,
        &ristretto,
        &sha512_chips,
        &poseidon,
        ctx,
        &dbb_pubkey,
        &message_point,
        &election_pubkey,
        &blob,
        &signature,
        &w,
    );
    assert_eq!(*valid.value(), bn256::Fr::from(expect_valid as u64));

    let _params = builder.calculate_params(Some(9));
    MockProver::run(K, &builder, vec![]).unwrap().assert_satisfied();
}

#[test]
fn test_valid_ballot_cast_verifies() {
    let bundle = build_demo_bundle(&demo_election_params());
    run_test(&bundle, None, true);
}

#[test]
fn test_tampered_blob_rejected() {
    let bundle = build_demo_bundle(&demo_election_params());
    // Flip a byte inside the signed data (well before the ciphertext, in
    // the fixed election_hash prefix) -- signature no longer matches.
    run_test(&bundle, Some(4), false);
}
