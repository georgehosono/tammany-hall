use halo2_base::{
    gates::{circuit::CircuitBuilderStage, RangeInstructions},
    halo2_proofs::{dev::MockProver, halo2curves::bn256},
};
use halo2_ed25519::{
    circuit::{Sha512CircuitBuilder, SPREAD_MAX_BITS},
    sha512::{compress, Sha512Chips},
    spread::{extract::ExtractChip, SpreadChip},
};
use rand::{rngs::StdRng, Rng, SeedableRng};
use sha2::compress512;

const K: u32 = 17;
const LOOKUP_BITS: usize = 16;

fn be_bytes_to_words(bytes: &[u8; 128]) -> [u64; 16] {
    std::array::from_fn(|i| u64::from_be_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap()))
}

fn run_circuit(
    logic: impl FnOnce(&Sha512Chips<bn256::Fr>, &mut halo2_base::Context<bn256::Fr>),
) {
    let mut builder = Sha512CircuitBuilder::<bn256::Fr>::from_stage(CircuitBuilderStage::Mock);
    builder.base.set_k(K as usize);
    builder.base.set_lookup_bits(LOOKUP_BITS);

    let range = builder.base.range_chip();
    let gate = range.gate();
    let spread = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
    let extract = ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
    let chips = Sha512Chips { gate, range: &range, spread: &spread, extract: &extract };
    let ctx = builder.base.main(0);

    logic(&chips, ctx);

    let _params = builder.calculate_params(Some(9));
    MockProver::run(K, &builder, vec![]).unwrap().assert_satisfied();
}

/// Cross-checks the in-circuit compression function against `sha2::compress512`
/// (the RustCrypto native reference), starting from an arbitrary (not just IV)
/// state -- a stronger test than only ever starting from IV, since it
/// exercises the general round-function behavior independent of any
/// coincidence tied to the specific IV constants.
#[test]
fn test_compress_matches_native() {
    let mut rng = StdRng::seed_from_u64(42);

    let mut block_bytes = [0u8; 128];
    rng.fill(&mut block_bytes);
    let words = be_bytes_to_words(&block_bytes);

    let start_state: [u64; 8] = std::array::from_fn(|_| rng.gen());

    let mut native_state = start_state;
    compress512(&mut native_state, &[block_bytes.into()]);

    run_circuit(|chips, ctx| {
        let state = start_state.map(|w| ctx.load_witness(bn256::Fr::from(w)));
        let block = words.map(|w| ctx.load_witness(bn256::Fr::from(w)));
        let out = compress(chips, ctx, &state, &block);

        for i in 0..8 {
            assert_eq!(*out[i].value(), bn256::Fr::from(native_state[i]), "word {i} mismatch");
        }
    });
}

/// Same cross-check, but starting from the real SHA-512 IV, which is the
/// case actually used when hashing a message's first block.
#[test]
fn test_compress_from_iv_matches_native() {
    let mut rng = StdRng::seed_from_u64(7);

    let mut block_bytes = [0u8; 128];
    rng.fill(&mut block_bytes);
    let words = be_bytes_to_words(&block_bytes);

    let mut native_state = halo2_ed25519::sha512::IV;
    compress512(&mut native_state, &[block_bytes.into()]);

    run_circuit(|chips, ctx| {
        let state = halo2_ed25519::sha512::iv(ctx);
        let block = words.map(|w| ctx.load_witness(bn256::Fr::from(w)));
        let out = compress(chips, ctx, &state, &block);

        for i in 0..8 {
            assert_eq!(*out[i].value(), bn256::Fr::from(native_state[i]), "word {i} mismatch");
        }
    });
}
