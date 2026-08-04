use halo2_base::{
    gates::{circuit::CircuitBuilderStage, RangeInstructions},
    halo2_proofs::{dev::MockProver, halo2curves::bn256},
};
use halo2_ed25519::{
    circuit::{Sha512CircuitBuilder, SPREAD_MAX_BITS},
    sha512::{variable::{hash_var_len, MAX_MESSAGE_LEN}, Sha512Chips},
    spread::{extract::ExtractChip, SpreadChip},
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha2::{Digest, Sha512};

const K: u32 = 18;
const LOOKUP_BITS: usize = 17;

fn digest_to_words(digest: &[u8]) -> [u64; 8] {
    std::array::from_fn(|i| u64::from_be_bytes(digest[i * 8..i * 8 + 8].try_into().unwrap()))
}

fn run_case(len: usize, seed: u64) {
    assert!(len <= MAX_MESSAGE_LEN);
    let mut rng = StdRng::seed_from_u64(seed);
    let mut msg = vec![0u8; MAX_MESSAGE_LEN];
    rng.fill(&mut msg[..]);

    let expected = digest_to_words(&Sha512::digest(&msg[..len]));

    let mut builder = Sha512CircuitBuilder::<bn256::Fr>::from_stage(CircuitBuilderStage::Mock);
    builder.base.set_k(K as usize);
    builder.base.set_lookup_bits(LOOKUP_BITS);

    let range = builder.base.range_chip();
    let gate = range.gate();
    let spread = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
    let extract = ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
    let chips = Sha512Chips { gate, range: &range, spread: &spread, extract: &extract };
    let ctx = builder.base.main(0);

    let message: [_; MAX_MESSAGE_LEN] =
        std::array::from_fn(|i| ctx.load_witness(bn256::Fr::from(msg[i] as u64)));
    let len_cell = ctx.load_witness(bn256::Fr::from(len as u64));
    let out = hash_var_len(&chips, ctx, &message, len_cell);
    for i in 0..8 {
        assert_eq!(*out[i].value(), bn256::Fr::from(expected[i]), "len={len} word {i}");
    }

    let _params = builder.calculate_params(Some(9));
    MockProver::run(K, &builder, vec![]).unwrap().assert_satisfied();
}

#[test]
fn test_short_single_block() {
    run_case(50, 1);
}

#[test]
fn test_empty_message() {
    run_case(0, 2);
}

#[test]
fn test_boundary_fits_in_final_block() {
    // full_len = 111, remainder = 111 <= 111: no extra block needed.
    run_case(110, 3);
}

#[test]
fn test_boundary_needs_extra_block() {
    // full_len = 112, remainder = 112 > 111: needs the extra padding block.
    run_case(111, 4);
}

#[test]
fn test_exactly_one_block_of_content() {
    run_case(128, 5);
}

#[test]
fn test_multi_block() {
    run_case(300, 6);
}

#[test]
fn test_max_length() {
    run_case(MAX_MESSAGE_LEN, 7);
}

#[test]
fn test_max_length_minus_one() {
    run_case(MAX_MESSAGE_LEN - 1, 8);
}
