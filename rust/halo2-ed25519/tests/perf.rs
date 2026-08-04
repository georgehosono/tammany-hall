//! Real-prover performance tests (key generation, proving, verification --
//! not just `MockProver` constraint checking). `perf_scalar_multiply` still
//! uses `BaseTester::bench_builder` (it never touches the spread/extract
//! tables); the SHA-512-touching benchmarks use a hand-rolled harness for
//! `Sha512CircuitBuilder`, mirroring `BaseTester::bench_builder`'s own body
//! (see `sha512_bench` below) since that helper is hardcoded to
//! `RangeCircuitBuilder` and can't drive a custom `Circuit`. Both use
//! `halo2_base::utils::testing::{gen_proof, check_proof, gen_srs}`, which
//! *are* generic over `impl Circuit<Fr>` and work unmodified either way.
//!
//! Run with `cargo test --release --test perf -- --nocapture --test-threads=1`;
//! timings are printed by the underlying `ark_std` timers.

use ark_std::{end_timer, start_timer};
use halo2_base::{
    gates::{circuit::CircuitBuilderStage, RangeInstructions},
    halo2_proofs::{
        halo2curves::{bn256, ed25519::Fr as EdFr},
        plonk::{keygen_pk, keygen_vk},
    },
    utils::{
        fs::gen_srs,
        testing::{base_test, check_proof, gen_proof},
    },
    Context,
};
use halo2_ecc::fields::FieldChip;
use halo2_ed25519::{
    circuit::{Sha512CircuitBuilder, Sha512CircuitParams, SPREAD_MAX_BITS},
    ecc::{generator, EdwardsChip, FqChip, FrChip},
    eddsa::{EddsaChip, PublicKey, Signature, MAX_APP_MESSAGE_LEN},
    sha512::{variable::hash_var_len, variable::MAX_MESSAGE_LEN, Sha512Chips},
    spread::{extract::ExtractChip, SpreadChip},
};

const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

/// Like `halo2_base::utils::testing::BenchStats` but for `Sha512CircuitBuilder`,
/// whose `Circuit::Params` is `Sha512CircuitParams`, not `BaseCircuitParams`.
/// Doesn't keep the vk/pk/proof/verify `TimerInfo`s the underlying
/// `start_timer!`/`end_timer!` calls produce -- those are printed as a side
/// effect of `end_timer!` itself, and nothing here reads them back out.
struct Sha512BenchStats {
    config_params: Sha512CircuitParams,
    proof_size: usize,
}

fn report(name: &str, k: usize, lookup_bits: Option<usize>, proof_size: usize) {
    println!(
        "\n=== {name} ===\n  k = {k}, lookup_bits = {lookup_bits:?}\n  proof size = {proof_size} bytes\n  (see timers above for vkey/pkey/proving/verify time)\n",
    );
}

/// Mirrors `BaseTester::bench_builder`'s body (Keygen witness-gen ->
/// `calculate_params` -> keygen_vk/pk -> Prover witness-gen -> gen_proof ->
/// check_proof), but for `Sha512CircuitBuilder` instead of
/// `RangeCircuitBuilder`, since the former isn't a `RangeCircuitBuilder` and
/// `base_test()`'s helpers can't construct it.
fn sha512_bench<I: Clone>(
    k: u32,
    lookup_bits: usize,
    init_input: I,
    logic_input: I,
    f: impl Fn(&mut Context<bn256::Fr>, &Sha512Chips<bn256::Fr>, I),
) -> Sha512BenchStats {
    let mut builder = Sha512CircuitBuilder::<bn256::Fr>::from_stage(CircuitBuilderStage::Keygen);
    builder.base.set_k(k as usize);
    builder.base.set_lookup_bits(lookup_bits);
    {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let extract = ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
        let chips = Sha512Chips { gate, range: &range, spread: &spread, extract: &extract };
        f(builder.base.main(0), &chips, init_input);
    }

    let config_params = builder.calculate_params(Some(9));

    let params = gen_srs(k);
    let vk_time = start_timer!(|| "Generating vkey");
    let vk = keygen_vk(&params, &builder).unwrap();
    end_timer!(vk_time);
    let pk_time = start_timer!(|| "Generating pkey");
    let pk = keygen_pk(&params, vk, &builder).unwrap();
    end_timer!(pk_time);

    let break_points = builder.base.break_points();
    drop(builder);

    let proof_time = start_timer!(|| "Proving time");
    let mut builder = Sha512CircuitBuilder::<bn256::Fr>::prover(config_params.clone(), break_points);
    {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let extract = ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
        let chips = Sha512Chips { gate, range: &range, spread: &spread, extract: &extract };
        f(builder.base.main(0), &chips, logic_input);
    }
    let proof = gen_proof(&params, &pk, builder);
    end_timer!(proof_time);

    let proof_size = proof.len();

    let verify_time = start_timer!(|| "Verify time");
    check_proof(&params, pk.get_vk(), &proof, true);
    end_timer!(verify_time);

    Sha512BenchStats { config_params, proof_size }
}

/// Baseline: a single ed25519 scalar multiplication, for comparison against
/// the SHA-512 and full-eddsa costs below. Doesn't touch the spread/extract
/// tables, so the plain `RangeCircuitBuilder`-based harness works fine.
#[test]
fn perf_scalar_multiply() {
    let k = 18u32;
    let stats = base_test()
        .k(k)
        .lookup_bits((k - 1) as usize)
        .bench_builder((), (), |pool, range, _| {
            let ctx = pool.main();
            let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
            let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
            let edwards = EdwardsChip::new(&fq_chip, ctx);
            let g = edwards.assign_constant_point(ctx, generator());
            let s = fr_chip.load_private(ctx, EdFr::from(12345u64));
            let bits = edwards.scalar_to_bits(ctx, s.limbs());
            edwards.scalar_multiply(ctx, &g, &bits);
        });
    report(
        "ed25519 scalar_multiply",
        stats.config_params.k,
        stats.config_params.lookup_bits,
        stats.proof_size,
    );
}

/// SHA-512 over the maximum-length (1088-byte) input alone, isolating the
/// hashing cost from the elliptic-curve cost.
#[test]
fn perf_sha512_max_length() {
    let k = 17u32;
    let msg = [0x42u8; MAX_MESSAGE_LEN];
    let stats = sha512_bench(k, k as usize - 1, (), (), move |ctx, chips, _| {
        let message: [_; MAX_MESSAGE_LEN] =
            std::array::from_fn(|i| ctx.load_witness(bn256::Fr::from(msg[i] as u64)));
        let len = ctx.load_witness(bn256::Fr::from(MAX_MESSAGE_LEN as u64));
        hash_var_len(chips, ctx, &message, len);
    });
    report(
        "SHA-512 (1088-byte input)",
        stats.config_params.base.k,
        stats.config_params.base.lookup_bits,
        stats.proof_size,
    );
}

/// The full, realistic circuit: EdDSA verification with the message as a
/// private witness and the challenge computed in-circuit -- this is the
/// number that answers "how expensive is proving actually verifying a
/// hidden-message signature."
#[test]
fn perf_full_eddsa_over_message() {
    let k = 19u32;
    let msg = b"benchmark message payload for full eddsa-over-message circuit";

    // Fixed, deterministic (not secret, not even a real signature) point/
    // scalar values purely for sizing the circuit consistently between the
    // keygen and proving passes -- decompress_point succeeds for any valid
    // curve y-coordinate regardless of which sign is requested, so this
    // never panics; the resulting "signature" just won't verify, which is
    // fine since this circuit doesn't assert the result.
    let r_y = generator().y;
    let a_y = generator().y;

    let stats = sha512_bench(k, k as usize - 1, (), (), move |ctx, chips, _| {
        let range = chips.range;
        let fq_chip = FqChip::new(range, LIMB_BITS, NUM_LIMBS);
        let fr_chip = FrChip::new(range, LIMB_BITS, NUM_LIMBS);
        let edwards = EdwardsChip::new(&fq_chip, ctx);
        let eddsa = EddsaChip::new(edwards, &fr_chip);

        let r_point = eddsa.edwards.decompress_point(ctx, r_y, false);
        let a_point = eddsa.edwards.decompress_point(ctx, a_y, false);
        let s = fr_chip.load_private_reduced(ctx, EdFr::from(42u64));

        let pubkey = PublicKey { point: a_point };
        let sig = Signature { r: r_point, s };

        let mut msg_buf = [0u8; MAX_APP_MESSAGE_LEN];
        msg_buf[..msg.len()].copy_from_slice(msg);
        let message: [_; MAX_APP_MESSAGE_LEN] =
            std::array::from_fn(|i| ctx.load_witness(bn256::Fr::from(msg_buf[i] as u64)));
        let msg_len = ctx.load_witness(bn256::Fr::from(msg.len() as u64));

        eddsa.verify_over_message(ctx, chips, &pubkey, &sig, &message, msg_len);
    });
    report(
        "full verify_eddsa_over_message",
        stats.config_params.base.k,
        stats.config_params.base.lookup_bits,
        stats.proof_size,
    );
}
