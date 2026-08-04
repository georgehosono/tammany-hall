//! Reduces a SHA-512 digest (8 packed big-endian words, SHA-512's own output
//! format) to an ed25519 scalar mod L, per RFC 8032: the 64-byte digest is
//! read as a little-endian integer and reduced mod the subgroup order.
//!
//! The reduction can't be done by just summing the 8 words into a single
//! native field element with power-of-2 coefficients -- the true integer
//! value is up to 512 bits, far past the native field's capacity, so that
//! would silently wrap.
//!
//! It also can't be done by handing the whole 512-bit value to `FrChip` as
//! one wide (3-limb, heavily "overflowed") `CRTInteger` and calling
//! `carry_mod` once: `FrChip` is configured with `num_limbs = 3` at
//! `limb_bits = 88` (264 bits nominal), and a 512-bit value needs its top
//! limb to individually carry ~336 overflow bits, which itself doesn't fit
//! in the ~254-bit native field element that would have to store it -- and
//! pushing past a workable overflow bound also blows past `check_carry_to_zero`'s
//! internal range-check table (confirmed by hitting exactly that panic while
//! developing this).
//!
//! Instead: split the 512-bit value into two 256-bit halves, `HI` and `LO`
//! (`hash_int = HI * 2^256 + LO`). Each half needs only ~80 bits of overflow
//! beyond `FrChip`'s nominal 88-bit limbs -- comfortably within its normal
//! operating range, the same range every other `FieldChip::carry_mod` call in
//! this crate already relies on. Then:
//!
//! ```text
//! hash_int mod L = ((HI mod L) * (2^256 mod L) + (LO mod L)) mod L
//! ```
//!
//! computed with two ordinary `carry_mod` calls (one per half) followed by
//! one ordinary `FieldChip::mul` and `add_no_carry` + a final `carry_mod`,
//! i.e. entirely through `FrChip`'s standard, already-exercised API instead
//! of hand-built bigint plumbing.

use halo2_base::{
    gates::{GateInstructions, RangeInstructions},
    utils::{fe_to_biguint, BigPrimeField},
    AssignedValue, Context,
};
use halo2_ecc::{
    bigint::{CRTInteger, OverflowInteger},
    fields::FieldChip,
};
use num_bigint::BigInt;
use num_traits::ToPrimitive;

use super::ops::{bits_to_field, byteswap, to_bits};
use crate::ecc::FrChip;

/// Builds a raw (not necessarily `< L`) `CRTInteger` for a 256-bit value out
/// of already-boolean-constrained little-endian bits, using limbs
/// `[n, n, 256 - 2n]` bits wide -- matching `FrChip`'s own `limb_bases` so
/// the result can be fed directly into `FrChip::carry_mod`. Since
/// `256 - 2n <= n` for `FrChip`'s configuration (`n = 88`), every limb stays
/// within `FrChip`'s normal nominal-width operating range: no exotic
/// overflow budget is needed here.
fn half_to_raw_crt<F: BigPrimeField>(
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    bits: &[AssignedValue<F>],
    n: usize,
    limb_bases: &[F],
    value: BigInt,
) -> CRTInteger<F> {
    assert_eq!(bits.len(), 256);
    assert!(256 - 2 * n <= n, "top limb would exceed nominal limb width");

    let limb0 = bits_to_field(gate, ctx, &bits[0..n]);
    let limb1 = bits_to_field(gate, ctx, &bits[n..2 * n]);
    let limb2 = bits_to_field(gate, ctx, &bits[2 * n..256]);

    let truncation = OverflowInteger::new(vec![limb0, limb1, limb2], n);
    let native = OverflowInteger::evaluate_native(ctx, gate, [limb0, limb1, limb2], limb_bases);
    CRTInteger::new(truncation, native, value)
}

/// Converts a SHA-512 digest into a `FrChip::ReducedFieldPoint`, i.e. an
/// ed25519 scalar `k` with `0 <= k < L`.
///
/// # Panics
/// If `fr_chip` isn't configured with exactly 3 limbs (the standard
/// configuration used throughout this crate).
pub fn digest_to_scalar<'a, F: BigPrimeField>(
    fr_chip: &FrChip<'a, F>,
    ctx: &mut Context<F>,
    digest: &[AssignedValue<F>; 8],
) -> <FrChip<'a, F> as FieldChip<F>>::ReducedFieldPoint {
    assert_eq!(
        fr_chip.num_limbs, 3,
        "digest_to_scalar assumes a 3-limb FrChip"
    );
    let n = fr_chip.limb_bits;

    let range = fr_chip.range();
    let gate = range.gate();

    // Byte-swap each word and lay out all 512 bits little-endian, matching
    // RFC 8032's reading of the digest as one little-endian integer.
    let mut global_bits: Vec<AssignedValue<F>> = Vec::with_capacity(512);
    let mut hash_int = BigInt::from(0u64);
    for (w, &word) in digest.iter().enumerate() {
        let bits = to_bits(gate, ctx, word);
        global_bits.extend_from_slice(&byteswap(&bits));

        let word_u64 = fe_to_biguint(word.value())
            .to_u64()
            .expect("SHA-512 digest word must fit in u64 by construction");
        hash_int += BigInt::from(word_u64.swap_bytes()) << (64 * w);
    }

    let hi_val = &hash_int >> 256;
    let lo_val = &hash_int - (&hi_val << 256);

    let lo_crt = half_to_raw_crt(
        gate,
        ctx,
        &global_bits[0..256],
        n,
        &fr_chip.limb_bases,
        lo_val,
    );
    let hi_crt = half_to_raw_crt(
        gate,
        ctx,
        &global_bits[256..512],
        n,
        &fr_chip.limb_bases,
        hi_val,
    );

    let lo_reduced = fr_chip.carry_mod(ctx, lo_crt);
    let hi_reduced = fr_chip.carry_mod(ctx, hi_crt);

    // 2^256 mod L, computed once via the field's own (mod L) arithmetic.
    use halo2_base::halo2_proofs::halo2curves::{ed25519::Fr, ff::Field};
    let two_256_mod_l = Fr::from(2u64).pow([256u64]);
    let two_256_const = fr_chip.load_constant(ctx, two_256_mod_l);

    let hi_term = fr_chip.mul(ctx, hi_reduced, two_256_const);
    let sum = fr_chip.add_no_carry(ctx, hi_term, lo_reduced);
    let reduced = fr_chip.carry_mod(ctx, sum);
    fr_chip.enforce_less_than(ctx, reduced)
}
