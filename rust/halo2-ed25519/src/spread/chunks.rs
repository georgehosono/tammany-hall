//! Word-level SHA-512 round-function primitives (Sigma0/Sigma1/sigma0/sigma1/
//! Ch/Maj) built from [`super::SpreadChip`]/[`super::extract::ExtractChip`],
//! plus the chunk-boundary derivation and decompose/recombine machinery they
//! need.
//!
//! # Chunk-boundary derivation
//!
//! A 64-bit word consumed only through a fixed set of rotation/shift amounts
//! can be decomposed into pieces bounded by cut points
//! `{0} u {amounts} u {64}` -- every rotated/shifted variant is then just a
//! linear reweighting of the *same* per-piece spread values (relabeling
//! which power-of-4 coefficient each piece gets), with no fresh lookups per
//! rotation. Pieces wider than [`super::table::SpreadTableConfig`]'s (and,
//! more restrictively, [`super::extract::ExtractTableConfig`]'s) practical
//! width get subdivided further -- those secondary cuts are unconstrained by
//! any rotation amount and chosen just to balance piece count/width.
//!
//! # Two decompositions, two soundness sources
//!
//! - **Input decomposition** (a word into rotation-aligned pieces): each
//!   piece's width bound comes from [`super::SpreadChip::spread`]'s tag
//!   check -- *every* piece produced by [`spread_pieces`] gets spread
//!   immediately, so this bound is never skippable by construction.
//! - **Output decomposition** (a wide combined spread-sum into 16-bit
//!   slices for extraction): no separate range check is needed here, since
//!   [`super::extract::ExtractTableConfig`]'s table is exhaustive over its
//!   full `2^16` domain -- any 16-bit value looks up successfully, so the
//!   lookup itself is already a complete range check.

use halo2_base::{
    gates::GateInstructions, utils::BigPrimeField, AssignedValue, Context, QuantumCell::Constant,
};
use num_bigint::BigUint;

use super::{extract::ExtractChip, SpreadChip};

/// `2^i` as a field element, valid beyond 63 (unlike a native `u64` shift) --
/// needed since combined spread-sums span up to 128 bits.
fn pow2<F: BigPrimeField>(i: usize) -> F {
    let mut x = F::ONE;
    for _ in 0..i {
        x += x;
    }
    x
}

/// Spread-domain coefficient for dense bit-offset `i`: spreading doubles bit
/// positions, so dense offset `i` lands at spread offset `2*i`, i.e. weight
/// `4^i`.
fn pow4<F: BigPrimeField>(i: usize) -> F {
    pow2(2 * i)
}

/// Cut points `{0, ..., 64}` such that every value in `amounts` is a cut
/// point and every piece (gap between consecutive cuts) is `<= max_width`.
pub fn derive_cuts(amounts: &[usize], max_width: usize) -> Vec<usize> {
    let mut primary: Vec<usize> =
        std::iter::once(0).chain(amounts.iter().copied()).chain(std::iter::once(64)).collect();
    primary.sort_unstable();
    primary.dedup();

    let mut cuts = vec![0usize];
    for w in primary.windows(2) {
        let (start, end) = (w[0], w[1]);
        let width = end - start;
        let num_pieces = width.div_ceil(max_width);
        for i in 1..=num_pieces {
            cuts.push(start + (width * i) / num_pieces);
        }
    }
    cuts.dedup();
    cuts
}

pub fn piece_widths(cuts: &[usize]) -> Vec<usize> {
    cuts.windows(2).map(|w| w[1] - w[0]).collect()
}

/// Witnesses `value`'s decomposition into pieces of the given widths
/// (LSB-first) and constrains they reconstruct `value` via a weighted sum.
/// See module docs for where each caller's soundness bound on individual
/// pieces comes from -- this function alone does not bound them.
pub fn decompose<F: BigPrimeField>(
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    value: AssignedValue<F>,
    widths: &[usize],
) -> Vec<AssignedValue<F>> {
    let value_native: BigUint = halo2_base::utils::fe_to_biguint(value.value());
    let mut pieces = Vec::with_capacity(widths.len());
    let mut offset = 0usize;
    for &w in widths {
        let mask = (BigUint::from(1u64) << w) - BigUint::from(1u64);
        let piece_val: u64 = ((&value_native >> offset) & mask).try_into().unwrap();
        pieces.push(ctx.load_witness(F::from(piece_val)));
        offset += w;
    }

    let mut acc_offset = 0usize;
    let coeffs: Vec<F> = widths
        .iter()
        .map(|&w| {
            let c = pow2(acc_offset);
            acc_offset += w;
            c
        })
        .collect();
    let reconstructed =
        gate.inner_product(ctx, pieces.iter().copied(), coeffs.into_iter().map(Constant));
    ctx.constrain_equal(&reconstructed, &value);
    pieces
}

/// Decomposes `word` per `cuts`/`widths` and spreads every piece -- the
/// pairing that gives each piece's width bound (see module docs).
pub fn spread_pieces<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    word: AssignedValue<F>,
    widths: &[usize],
) -> (Vec<AssignedValue<F>>, Vec<AssignedValue<F>>) {
    let pieces = decompose(gate, ctx, word, widths);
    let spreads: Vec<_> =
        pieces.iter().zip(widths).map(|(&p, &w)| spread_chip.spread(ctx, p, w)).collect();
    (pieces, spreads)
}

#[derive(Clone, Copy)]
pub enum ShiftMode {
    Rotate,
    Shift,
}

/// Reweighted `(spread_piece, spread-domain coefficient)` terms for `word`
/// rotated or shifted right by `amount`, an entry of `cuts`. For
/// [`ShiftMode::Shift`], pieces below the shift amount are simply omitted
/// (contribute nothing) rather than wrapping to a high offset.
fn reweighted_terms<F: BigPrimeField>(
    cuts: &[usize],
    widths: &[usize],
    spreads: &[AssignedValue<F>],
    amount: usize,
    mode: ShiftMode,
) -> Vec<(AssignedValue<F>, F)> {
    let n = widths.len();
    let k = cuts.iter().position(|&c| c == amount).expect("amount must be a cut point");
    match mode {
        ShiftMode::Rotate => {
            let mut terms = Vec::with_capacity(n);
            let mut new_offset = 0usize;
            for i in 0..n {
                let idx = (k + i) % n;
                terms.push((spreads[idx], pow4(new_offset)));
                new_offset += widths[idx];
            }
            terms
        }
        ShiftMode::Shift => {
            let mut terms = Vec::with_capacity(n - k);
            for idx in k..n {
                let new_offset = cuts[idx] - amount;
                terms.push((spreads[idx], pow4(new_offset)));
            }
            terms
        }
    }
}

/// Sums several term-lists (from [`reweighted_terms`] or a plain "identity"
/// listing for unrotated words -- see [`identity_terms`]) into one combined
/// spread-domain value, slices it into 16-bit chunks (matching
/// [`super::extract::ExtractTableConfig`]'s domain), extracts each, and
/// recombines the dense even/odd bytes into two 64-bit words.
fn combine_and_extract<F: BigPrimeField>(
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    term_lists: &[Vec<(AssignedValue<F>, F)>],
) -> (AssignedValue<F>, AssignedValue<F>) {
    let mut all_terms: Vec<(AssignedValue<F>, F)> = Vec::new();
    for list in term_lists {
        all_terms.extend_from_slice(list);
    }
    let combined = gate.inner_product(
        ctx,
        all_terms.iter().map(|(s, _)| *s),
        all_terms.iter().map(|(_, c)| Constant(*c)),
    );

    let slice_widths = [16usize; 8]; // 8 x 16-bit slices = 128 bits = 8 output bytes x 2 (spread)
    let slices = decompose(gate, ctx, combined, &slice_widths);
    let (mut even_bytes, mut odd_bytes) = (Vec::with_capacity(8), Vec::with_capacity(8));
    for slice in slices {
        let (even, odd) = extract_chip.extract(ctx, slice);
        even_bytes.push(even);
        odd_bytes.push(odd);
    }
    let byte_coeffs: Vec<F> = (0..8).map(|i| pow2(8 * i)).collect();
    let even_word =
        gate.inner_product(ctx, even_bytes, byte_coeffs.iter().copied().map(Constant));
    let odd_word = gate.inner_product(ctx, odd_bytes, byte_coeffs.into_iter().map(Constant));
    (even_word, odd_word)
}

/// Reweighted terms for `word` used *unrotated* (Ch/Maj's own operands) --
/// each piece at its original offset, i.e. `amount = 0` with
/// [`ShiftMode::Rotate`] (a rotation by 0 is the identity and never drops or
/// reorders anything).
fn identity_terms<F: BigPrimeField>(widths: &[usize], spreads: &[AssignedValue<F>]) -> Vec<(AssignedValue<F>, F)> {
    let mut terms = Vec::with_capacity(widths.len());
    let mut offset = 0usize;
    for (i, &w) in widths.iter().enumerate() {
        terms.push((spreads[i], pow4(offset)));
        offset += w;
    }
    terms
}

/// `Sigma0(a) = ROTR28(a) ^ ROTR34(a) ^ ROTR39(a)`.
pub fn big_sigma0<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    a: AssignedValue<F>,
) -> AssignedValue<F> {
    let cuts = derive_cuts(&[28, 34, 39], spread_chip.max_bits());
    let widths = piece_widths(&cuts);
    let (_, spreads) = spread_pieces(spread_chip, gate, ctx, a, &widths);
    let terms: Vec<_> = [28, 34, 39]
        .iter()
        .map(|&r| reweighted_terms(&cuts, &widths, &spreads, r, ShiftMode::Rotate))
        .collect();
    combine_and_extract(extract_chip, gate, ctx, &terms).0
}

/// `Sigma1(e) = ROTR14(e) ^ ROTR18(e) ^ ROTR41(e)`.
pub fn big_sigma1<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    e: AssignedValue<F>,
) -> AssignedValue<F> {
    let cuts = derive_cuts(&[14, 18, 41], spread_chip.max_bits());
    let widths = piece_widths(&cuts);
    let (_, spreads) = spread_pieces(spread_chip, gate, ctx, e, &widths);
    let terms: Vec<_> = [14, 18, 41]
        .iter()
        .map(|&r| reweighted_terms(&cuts, &widths, &spreads, r, ShiftMode::Rotate))
        .collect();
    combine_and_extract(extract_chip, gate, ctx, &terms).0
}

/// `sigma0(x) = ROTR1(x) ^ ROTR8(x) ^ SHR7(x)`.
pub fn small_sigma0<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    x: AssignedValue<F>,
) -> AssignedValue<F> {
    let cuts = derive_cuts(&[1, 8, 7], spread_chip.max_bits());
    let widths = piece_widths(&cuts);
    let (_, spreads) = spread_pieces(spread_chip, gate, ctx, x, &widths);
    let terms = vec![
        reweighted_terms(&cuts, &widths, &spreads, 1, ShiftMode::Rotate),
        reweighted_terms(&cuts, &widths, &spreads, 8, ShiftMode::Rotate),
        reweighted_terms(&cuts, &widths, &spreads, 7, ShiftMode::Shift),
    ];
    combine_and_extract(extract_chip, gate, ctx, &terms).0
}

/// `sigma1(x) = ROTR19(x) ^ ROTR61(x) ^ SHR6(x)`.
pub fn small_sigma1<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    x: AssignedValue<F>,
) -> AssignedValue<F> {
    let cuts = derive_cuts(&[19, 61, 6], spread_chip.max_bits());
    let widths = piece_widths(&cuts);
    let (_, spreads) = spread_pieces(spread_chip, gate, ctx, x, &widths);
    let terms = vec![
        reweighted_terms(&cuts, &widths, &spreads, 19, ShiftMode::Rotate),
        reweighted_terms(&cuts, &widths, &spreads, 61, ShiftMode::Rotate),
        reweighted_terms(&cuts, &widths, &spreads, 6, ShiftMode::Shift),
    ];
    combine_and_extract(extract_chip, gate, ctx, &terms).0
}

/// The rotation-independent (`ch`/`maj`-style) piece widths for a 64-bit
/// word, given the spread table's chunk width -- shared by [`uniform_spread`]
/// and the `_from_spreads` variants below so callers computing spreads once
/// and callers computing them fresh agree on the same cut points.
fn uniform_widths(max_bits: usize) -> Vec<usize> {
    piece_widths(&derive_cuts(&[], max_bits))
}

/// Spreads `value` using `ch`/`maj`'s uniform (rotation-independent) cuts.
///
/// Exists separately from [`ch`]/[`maj`] so [`super::super::sha512::compress`]
/// can cache and reuse a state word's spread across rounds: SHA-512's
/// compression loop is a shift register (`e,f,g` and `a,b,c` each round come
/// from the previous round's `d..h`/`d..a`), and since `ch`/`maj` always use
/// this same rotation-independent cut set regardless of which slot a value
/// occupies, a value spread while it was `e` doesn't need re-spreading once
/// it slides into `f` the next round -- only the one genuinely new value
/// introduced per round (`new_a`/`new_e`) does.
pub fn uniform_spread<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    value: AssignedValue<F>,
) -> Vec<AssignedValue<F>> {
    let widths = uniform_widths(spread_chip.max_bits());
    let (_, spreads) = spread_pieces(spread_chip, gate, ctx, value, &widths);
    spreads
}

/// `Maj(a, b, c) = (a & b) ^ (a & c) ^ (b & c)` from each input's
/// pre-computed [`uniform_spread`] -- see that function's docs for why this
/// split exists.
pub fn maj_from_spreads<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    spreads_a: &[AssignedValue<F>],
    spreads_b: &[AssignedValue<F>],
    spreads_c: &[AssignedValue<F>],
) -> AssignedValue<F> {
    let widths = uniform_widths(spread_chip.max_bits());
    let terms = vec![
        identity_terms(&widths, spreads_a),
        identity_terms(&widths, spreads_b),
        identity_terms(&widths, spreads_c),
    ];
    combine_and_extract(extract_chip, gate, ctx, &terms).1
}

/// `Maj(a, b, c) = (a & b) ^ (a & c) ^ (b & c)`. Unrotated inputs, so uses
/// the coarsest cut set (max-width pieces, no rotation constraint) rather
/// than a Sigma-specific one.
pub fn maj<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    a: AssignedValue<F>,
    b: AssignedValue<F>,
    c: AssignedValue<F>,
) -> AssignedValue<F> {
    let spreads_a = uniform_spread(spread_chip, gate, ctx, a);
    let spreads_b = uniform_spread(spread_chip, gate, ctx, b);
    let spreads_c = uniform_spread(spread_chip, gate, ctx, c);
    maj_from_spreads(spread_chip, extract_chip, gate, ctx, &spreads_a, &spreads_b, &spreads_c)
}

/// `Ch(e, f, g) = (e & f) ^ (~e & g)` from each input's pre-computed
/// [`uniform_spread`] -- see that function's docs for why this split exists.
#[allow(non_snake_case)]
pub fn ch_from_spreads<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    spreads_e: &[AssignedValue<F>],
    spreads_f: &[AssignedValue<F>],
    spreads_g: &[AssignedValue<F>],
) -> AssignedValue<F> {
    let widths = uniform_widths(spread_chip.max_bits());

    // spread(~e) per piece = spread(2^w - 1) - spread(e) -- a linear
    // identity, no fresh lookup needed.
    let not_spreads_e: Vec<_> = widths
        .iter()
        .zip(spreads_e)
        .map(|(&w, &se)| {
            let full_mask_spread = F::from(super::table::spread_bits((1u64 << w) - 1));
            gate.sub(ctx, Constant(full_mask_spread), se)
        })
        .collect();

    let and_ef =
        combine_and_extract(extract_chip, gate, ctx, &[identity_terms(&widths, spreads_e), identity_terms(&widths, spreads_f)]).1;
    let and_note_g = combine_and_extract(
        extract_chip,
        gate,
        ctx,
        &[identity_terms(&widths, &not_spreads_e), identity_terms(&widths, spreads_g)],
    )
    .1;

    // `and_ef`/`and_note_g` are fresh values derived this round (not slid
    // through the shift register), so these two spreads are never cacheable
    // -- only the e/f/g (and a/b/c) inputs above are.
    let (_, spreads_and_ef) = spread_pieces(spread_chip, gate, ctx, and_ef, &widths);
    let (_, spreads_and_note_g) = spread_pieces(spread_chip, gate, ctx, and_note_g, &widths);
    combine_and_extract(
        extract_chip,
        gate,
        ctx,
        &[identity_terms(&widths, &spreads_and_ef), identity_terms(&widths, &spreads_and_note_g)],
    )
    .0
}

/// `Ch(e, f, g) = (e & f) ^ (~e & g)`.
#[allow(non_snake_case)]
pub fn ch<F: BigPrimeField>(
    spread_chip: &SpreadChip<F>,
    extract_chip: &ExtractChip<F>,
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    e: AssignedValue<F>,
    f: AssignedValue<F>,
    g: AssignedValue<F>,
) -> AssignedValue<F> {
    let spreads_e = uniform_spread(spread_chip, gate, ctx, e);
    let spreads_f = uniform_spread(spread_chip, gate, ctx, f);
    let spreads_g = uniform_spread(spread_chip, gate, ctx, g);
    ch_from_spreads(spread_chip, extract_chip, gate, ctx, &spreads_e, &spreads_f, &spreads_g)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_cuts(amounts: &[usize], max_width: usize) -> Vec<usize> {
        let cuts = derive_cuts(amounts, max_width);
        assert_eq!(cuts[0], 0, "{amounts:?}");
        assert_eq!(*cuts.last().unwrap(), 64, "{amounts:?}");
        for &a in amounts {
            assert!(cuts.contains(&a), "cut points {cuts:?} missing amount {a} for {amounts:?}");
        }
        let widths = piece_widths(&cuts);
        assert_eq!(widths.iter().sum::<usize>(), 64, "{amounts:?}");
        for &w in &widths {
            assert!(w >= 1 && w <= max_width, "piece width {w} out of [1,{max_width}] for {amounts:?}, cuts={cuts:?}");
        }
        cuts
    }

    #[test]
    fn test_derive_cuts_big_sigma0() {
        check_cuts(&[28, 34, 39], 8);
    }

    #[test]
    fn test_derive_cuts_big_sigma1() {
        check_cuts(&[14, 18, 41], 8);
    }

    #[test]
    fn test_derive_cuts_small_sigma0() {
        check_cuts(&[1, 8, 7], 8);
    }

    #[test]
    fn test_derive_cuts_small_sigma1() {
        check_cuts(&[19, 61, 6], 8);
    }

    #[test]
    fn test_derive_cuts_empty() {
        check_cuts(&[], 8);
    }

    #[test]
    fn test_derive_cuts_various_max_widths() {
        for max_width in [4, 6, 8] {
            for amounts in [
                vec![28, 34, 39],
                vec![14, 18, 41],
                vec![1, 8, 7],
                vec![19, 61, 6],
                vec![],
                vec![1],
                vec![63],
            ] {
                check_cuts(&amounts, max_width);
            }
        }
    }
}
