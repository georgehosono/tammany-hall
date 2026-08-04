//! Bit-level primitives for the SHA-512 gadget: packed <-> bit-array
//! conversion and mod-2^64 addition. The original bit-decomposition
//! implementations of XOR/Ch/Maj/Sigma (superseded by the spread-table
//! versions in [`crate::spread::chunks`]) now live only in
//! `tests/spread_sha512_words.rs`, as an independent cross-check oracle.

use halo2_base::{
    gates::GateInstructions, utils::BigPrimeField, AssignedValue, Context, QuantumCell::Constant,
};

/// A 64-bit word as individual boolean-constrained bits, little-endian
/// (`bits[0]` is the LSB).
pub type Word64<F> = [AssignedValue<F>; 64];

/// `2^i` as a field element, computed by repeated doubling so it's valid for
/// `i` beyond 63 (unlike a native `u64` shift).
fn pow2<F: BigPrimeField>(i: usize) -> F {
    let mut x = F::ONE;
    for _ in 0..i {
        x += x;
    }
    x
}

/// Number of extra bits needed to hold the sum of `n` values that are each
/// `< 2^64`, i.e. `ceil(log2(n))`.
fn extra_bits_for(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut bits = 0usize;
    let mut v = n - 1;
    while v > 0 {
        bits += 1;
        v >>= 1;
    }
    bits
}

/// Decomposes a packed 64-bit word into little-endian bits, constraining both
/// that each bit is boolean and that they reconstruct to `x` (this is exactly
/// `x < 2^64`).
pub fn to_bits<F: BigPrimeField>(
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    x: AssignedValue<F>,
) -> Word64<F> {
    gate.num_to_bits(ctx, x, 64).try_into().unwrap()
}

/// Repacks little-endian bits into a single field element `sum bits[i] * 2^i`.
fn from_bits<F: BigPrimeField>(
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    bits: &Word64<F>,
) -> AssignedValue<F> {
    gate.inner_product(
        ctx,
        bits.iter().copied(),
        (0..64).map(|i| Constant(pow2(i))),
    )
}

/// Reverses byte order (not bit order within each byte): pure relabeling.
/// Used to convert a SHA-512 word (big-endian per RFC 6234) into the
/// little-endian form RFC 8032 wants when reading the digest as an integer.
pub(crate) fn byteswap<F: BigPrimeField>(bits: &Word64<F>) -> Word64<F> {
    std::array::from_fn(|i| {
        let (byte, bit) = (i / 8, i % 8);
        bits[8 * (7 - byte) + bit]
    })
}

/// Repacks an arbitrary-length little-endian bit slice into a single field
/// element `sum bits[i] * 2^i`. Like `from_bits` but not fixed to 64 bits,
/// for building wider (e.g. multi-word) values out of already-constrained
/// bits.
pub(crate) fn bits_to_field<F: BigPrimeField>(
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    bits: &[AssignedValue<F>],
) -> AssignedValue<F> {
    gate.inner_product(
        ctx,
        bits.iter().copied(),
        (0..bits.len()).map(|i| Constant(pow2(i))),
    )
}

/// Sums `terms` (each assumed `< 2^64`) and reduces mod `2^64` by
/// decomposing into enough bits to hold the unreduced sum and discarding the
/// overflow bits above position 63.
pub(crate) fn add_mod64<F: BigPrimeField>(
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    terms: &[AssignedValue<F>],
) -> AssignedValue<F> {
    assert!(!terms.is_empty());
    let mut sum = terms[0];
    for t in &terms[1..] {
        sum = gate.add(ctx, sum, *t);
    }
    let total_bits = 64 + extra_bits_for(terms.len());
    let bits = gate.num_to_bits(ctx, sum, total_bits);
    let low: Word64<F> = bits[0..64].try_into().unwrap();
    from_bits(gate, ctx, &low)
}
