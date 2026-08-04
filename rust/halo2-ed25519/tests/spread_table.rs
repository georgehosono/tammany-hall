//! Stage A + Stage B (per the approved spread-table rewrite plan): validates
//! the fixed spread/extract lookup tables and the custom
//! `Sha512CircuitBuilder` composition in isolation, before anything
//! downstream depends on them.
//!
//! This also folds in the Phase 0 "does the custom Circuit + extra lookup
//! table composition actually work" spike, since building the real
//! (parameterized) `SpreadTableConfig`/`Sha512CircuitBuilder` was no more
//! work than a throwaway version would have been.

use halo2_base::{
    gates::{circuit::CircuitBuilderStage, GateInstructions, RangeInstructions},
    halo2_proofs::{
        dev::{MockProver, VerifyFailure},
        halo2curves::bn256::Fr,
    },
};
use halo2_ed25519::{
    circuit::{Sha512CircuitBuilder, SPREAD_MAX_BITS},
    spread::{extract::ExtractChip, spread_bits, SpreadChip},
};
use rand::{rngs::StdRng, Rng, SeedableRng};

const K: u32 = 17;
const LOOKUP_BITS: usize = 16;

fn build_and_run(
    k: u32,
    lookup_bits: usize,
    logic: impl FnOnce(&mut Sha512CircuitBuilder<Fr>),
) -> Result<(), Vec<VerifyFailure>> {
    let mut builder = Sha512CircuitBuilder::<Fr>::from_stage(CircuitBuilderStage::Mock);
    builder.base.set_k(k as usize);
    builder.base.set_lookup_bits(lookup_bits);
    logic(&mut builder);

    let _params = builder.calculate_params(Some(9));

    MockProver::run(k, &builder, vec![]).unwrap().verify()
}

// ---------- Stage A: forward spread table ----------

#[test]
fn test_spread_round_trip_random_values() {
    let mut rng = StdRng::seed_from_u64(0);
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread_chip = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let ctx = builder.base.main(0);

        for _ in 0..20 {
            let dense_val: u8 = rng.gen();
            let dense = ctx.load_witness(Fr::from(dense_val as u64));
            let spread = spread_chip.spread(ctx, dense, 8);
            assert_eq!(*spread.value(), Fr::from(spread_bits(dense_val as u64)));
        }
    });
    result.expect("honest spread lookups should satisfy the circuit");
}

#[test]
fn test_spread_boundary_values() {
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread_chip = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let ctx = builder.base.main(0);

        for &dense_val in &[0u64, 1, 2, 3, 0x7f, 0x80, 0xff] {
            let dense = ctx.load_witness(Fr::from(dense_val));
            let spread = spread_chip.spread(ctx, dense, 8);
            assert_eq!(*spread.value(), Fr::from(spread_bits(dense_val)));
        }
    });
    result.expect("boundary values should satisfy the circuit");
}

#[test]
fn test_narrow_width_claim_is_range_checked() {
    // A dense value that genuinely fits in `width` bits must still work when
    // looked up at that (narrower) width -- exercises the tag<=width check
    // on the *honest* path, not just width=max_bits.
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread_chip = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let ctx = builder.base.main(0);

        let dense = ctx.load_witness(Fr::from(0b101101u64)); // 6 bits
        let spread = spread_chip.spread(ctx, dense, 6);
        assert_eq!(*spread.value(), Fr::from(spread_bits(0b101101)));
    });
    result.expect("value that fits its claimed width should satisfy the circuit");
}

/// Adversarial test: directly inject a lookup triple whose `spread` value
/// does *not* match `dense`'s true spread (bypassing `SpreadChip::spread`,
/// which cannot construct this on its own -- exactly the point). This
/// simulates a malicious prover trying to claim an incorrect spread value.
/// `(tag, dense, spread)` triples with a wrong `spread` for that `dense`
/// simply aren't rows in the fixed table, so the lookup argument itself
/// must reject this.
#[test]
fn test_forged_spread_value_rejected() {
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let ctx = builder.base.main(0);
        let dense_val = 0b1010u64;
        let real_tag = halo2_ed25519::spread::bit_length(dense_val);
        let wrong_spread_val = spread_bits(dense_val) ^ 1; // flip the low bit: not a valid spread of anything with this tag/dense

        let tag = ctx.load_witness(Fr::from(real_tag));
        let dense = ctx.load_witness(Fr::from(dense_val));
        let wrong_spread = ctx.load_witness(Fr::from(wrong_spread_val));

        builder.spread_manager.add_lookup(ctx.tag(), [tag, dense, wrong_spread]);
    });
    assert!(result.is_err(), "a forged (tag, dense, spread) triple must not satisfy the lookup argument");
}

/// Adversarial test: claim a smaller width than the value actually needs.
/// The lookup itself succeeds (the table's *own* tag for this dense value is
/// used), so what must catch this is the `tag <= width` range check inside
/// `SpreadChip::spread` -- confirms that check is load-bearing, not
/// redundant with the lookup.
#[test]
fn test_oversized_dense_for_claimed_width_rejected() {
    let mut builder = Sha512CircuitBuilder::<Fr>::from_stage(CircuitBuilderStage::Mock);
    builder.base.set_k(K as usize);
    builder.base.set_lookup_bits(LOOKUP_BITS);

    let range = builder.base.range_chip();
    let ctx = builder.base.main(0);

    // 0xff needs 8 bits; claim it only needs 6.
    let dense = ctx.load_witness(Fr::from(0xffu64));
    // SpreadChip::spread itself asserts this at witness-generation time
    // (a caller bug, not a malicious-prover scenario reachable through the
    // API) -- so exercise the underlying primitive directly instead to
    // simulate what an adversarial witness assignment would look like.
    let dense_val = 0xffu64;
    let real_tag = halo2_ed25519::spread::bit_length(dense_val); // 8
    let spread_val = spread_bits(dense_val);
    let tag = ctx.load_witness(Fr::from(real_tag));
    let spread = ctx.load_witness(Fr::from(spread_val));
    builder.spread_manager.add_lookup(ctx.tag(), [tag, dense, spread]);
    // Claim width=6 by range-checking the (honest, ==8) tag against 6+1 --
    // this must fail.
    range.check_less_than_safe(ctx, tag, 7);

    let _params = builder.calculate_params(Some(9));
    let result = MockProver::run(K, &builder, vec![]).unwrap().verify();
    assert!(result.is_err(), "claiming a too-small width for an oversized value must be rejected");
}

#[test]
fn test_spread_and_range_lookups_coexist() {
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread_chip = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let ctx = builder.base.main(0);

        let a = ctx.load_witness(Fr::from(12345u64));
        range.range_check(ctx, a, 16);

        let dense = ctx.load_witness(Fr::from(0xabu64));
        let spread = spread_chip.spread(ctx, dense, 8);
        assert_eq!(*spread.value(), Fr::from(spread_bits(0xab)));
    });
    result.expect("range checks and spread lookups should coexist without interference");
}

// ---------- Stage B: spread-based XOR/AND/XOR3/Maj via the extract table ----------

#[test]
fn test_two_way_xor_and_via_extract() {
    let mut rng = StdRng::seed_from_u64(1);
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread_chip = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let extract_chip =
            ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
        let ctx = builder.base.main(0);

        for _ in 0..20 {
            let a_val: u8 = rng.gen();
            let b_val: u8 = rng.gen();
            let a = ctx.load_witness(Fr::from(a_val as u64));
            let b = ctx.load_witness(Fr::from(b_val as u64));

            let spread_a = spread_chip.spread(ctx, a, 8);
            let spread_b = spread_chip.spread(ctx, b, 8);
            let combined = gate.add(ctx, spread_a, spread_b);
            let (xor, and) = extract_chip.extract(ctx, combined);

            assert_eq!(*xor.value(), Fr::from((a_val ^ b_val) as u64), "xor a={a_val} b={b_val}");
            assert_eq!(*and.value(), Fr::from((a_val & b_val) as u64), "and a={a_val} b={b_val}");
        }
    });
    result.expect("honest two-way spread XOR/AND should satisfy the circuit");
}

#[test]
fn test_three_way_xor_maj_via_extract() {
    let mut rng = StdRng::seed_from_u64(2);
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let range = builder.base.range_chip();
        let gate = range.gate();
        let spread_chip = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
        let extract_chip =
            ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
        let ctx = builder.base.main(0);

        for _ in 0..20 {
            let a_val: u8 = rng.gen();
            let b_val: u8 = rng.gen();
            let c_val: u8 = rng.gen();
            let a = ctx.load_witness(Fr::from(a_val as u64));
            let b = ctx.load_witness(Fr::from(b_val as u64));
            let c = ctx.load_witness(Fr::from(c_val as u64));

            let spread_a = spread_chip.spread(ctx, a, 8);
            let spread_b = spread_chip.spread(ctx, b, 8);
            let spread_c = spread_chip.spread(ctx, c, 8);
            let sum_ab = gate.add(ctx, spread_a, spread_b);
            let combined = gate.add(ctx, sum_ab, spread_c);
            let (xor3, maj) = extract_chip.extract(ctx, combined);

            let expected_xor3 = a_val ^ b_val ^ c_val;
            let expected_maj = (a_val & b_val) | (a_val & c_val) | (b_val & c_val);
            assert_eq!(*xor3.value(), Fr::from(expected_xor3 as u64), "xor3 a={a_val} b={b_val} c={c_val}");
            assert_eq!(*maj.value(), Fr::from(expected_maj as u64), "maj a={a_val} b={b_val} c={c_val}");
        }
    });
    result.expect("honest three-way spread XOR3/Maj should satisfy the circuit");
}

/// Adversarial test: forge an extract-table entry whose (even, odd) don't
/// match the combined value's true extraction. Confirms the extract lookup
/// argument -- not just the forward spread lookup -- actually constrains
/// this, since `extract()`'s inputs are entirely witness-computed (there's
/// no external check like the forward table's tag/width range check here;
/// the lookup argument itself is the only thing enforcing correctness).
#[test]
fn test_forged_extraction_rejected() {
    let result = build_and_run(K, LOOKUP_BITS, |builder| {
        let ctx = builder.base.main(0);
        let combined_val = spread_bits(0b1010) + spread_bits(0b0110); // a real, valid combined value
        let (real_even, real_odd) = halo2_ed25519::spread::extract::extract_even_odd(combined_val, SPREAD_MAX_BITS);
        let forged_even = real_even ^ 1; // wrong

        let combined = ctx.load_witness(Fr::from(combined_val));
        let even = ctx.load_witness(Fr::from(forged_even));
        let odd = ctx.load_witness(Fr::from(real_odd));
        builder.extract_manager.add_lookup(ctx.tag(), [combined, even, odd]);
    });
    assert!(result.is_err(), "a forged (combined, even, odd) triple must not satisfy the extract lookup argument");
}
