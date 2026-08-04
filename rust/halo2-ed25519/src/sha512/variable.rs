//! Variable-length SHA-512 over a message that's a private witness up to a
//! fixed maximum length, per RFC 6234 padding (a single `0x80` byte, zero
//! fill, then a 16-byte big-endian bit-length -- SHA-512 uses a 128-bit
//! length field, but since `MAX_MESSAGE_LEN` here is small, only its low 2
//! bytes are ever nonzero).
//!
//! The circuit always runs exactly [`MAX_BLOCKS`] compression-function calls
//! regardless of the real message length (so the circuit shape doesn't leak
//! length beyond that bound): unused trailing blocks are still compressed
//! (chaining forward through them so their compression doesn't panic/misuse
//! degenerate inputs), but the *published* running state stops advancing
//! once the real, length-determined final block has been processed --
//! implemented as a per-block `select` gated on whether the block index is
//! within range, not by skipping computation.

use halo2_base::{
    gates::{GateInstructions, RangeInstructions},
    utils::BigPrimeField,
    AssignedValue, Context,
    QuantumCell::Constant,
};
use num_bigint::BigUint;

use super::{compress, iv, Block, Sha512Chips};

/// Maximum supported message length, in bytes. 1152 = 1088 + 64, sized so
/// that `eddsa::verify_eddsa_over_message` can hash `R || A || M` (a 64-byte
/// prefix plus an application message `M` up to 1088 bytes) without needing
/// a second, larger instantiation. Bumped from the original 1024-byte `M`
/// budget for `sell-vote-circuit`'s ballot-cast blob (1044 bytes, per
/// Stage 0's empirical measurement against real `votesecure` types) plus
/// some headroom, rather than adding a third gadget instantiation.
pub const MAX_MESSAGE_LEN: usize = 1152;
const BLOCK_BYTES: usize = 128;
/// `ceil((MAX_MESSAGE_LEN + 1 + 16) / BLOCK_BYTES)`: content blocks plus the
/// one extra block needed in the worst case, when there's no room left for
/// the `0x80` marker and length field in the last content block.
pub const MAX_BLOCKS: usize = (MAX_MESSAGE_LEN + 1 + 16).div_ceil(BLOCK_BYTES);
const PADDED_LEN: usize = MAX_BLOCKS * BLOCK_BYTES;

/// Bits needed to range-check a value that can be as large as `PADDED_LEN`.
fn len_bits() -> usize {
    (usize::BITS - (PADDED_LEN as u32).leading_zeros()) as usize
}

/// Computes SHA-512 of `message[0..len]` (`len` a private witness,
/// `0 <= len <= MAX_MESSAGE_LEN`), returning the 8 packed 64-bit digest
/// words. Every message byte must already be a `0..256`-valued witness;
/// this function range-checks each one to 8 bits.
pub fn hash_var_len<F: BigPrimeField>(
    chips: &Sha512Chips<F>,
    ctx: &mut Context<F>,
    message: &[AssignedValue<F>; MAX_MESSAGE_LEN],
    len: AssignedValue<F>,
) -> [AssignedValue<F>; 8] {
    let range = chips.range;
    let gate = chips.gate;
    let lb = len_bits();

    range.check_less_than_safe(ctx, len, (MAX_MESSAGE_LEN + 1) as u64);
    for &b in message {
        range.range_check(ctx, b, 8);
    }

    // full_len = len + 1 (message bytes plus the 0x80 marker byte)
    let full_len = gate.add(ctx, len, Constant(F::ONE));
    let (quotient, remainder) = range.div_mod(ctx, full_len, BigUint::from(BLOCK_BYTES as u64), lb);
    // Room for the 16-byte length field in the same block iff remainder <= 112
    // (remainder == 112 means content+marker exactly fill the first 112
    // bytes, leaving exactly the 16 bytes needed).
    let has_room = range.is_less_than(ctx, remainder, Constant(F::from(113u64)), 7);
    let no_room = gate.not(ctx, has_room);
    let length_block_index = gate.add(ctx, quotient, no_room);

    // Big-endian encoding of the bit-length `len * 8`; only the low 2 bytes
    // can ever be nonzero given MAX_MESSAGE_LEN.
    let bit_len = gate.mul(ctx, len, Constant(F::from(8u64)));
    let (len_hi, len_lo) = range.div_mod(ctx, bit_len, BigUint::from(256u64), 14);
    let zero = ctx.load_constant(F::ZERO);
    let mut length_field_bytes = [zero; 16];
    length_field_bytes[14] = len_hi;
    length_field_bytes[15] = len_lo;

    // Base padded byte array: message bytes, the 0x80 marker at the
    // (variable) position `len`, and zero everywhere else. The 16-byte
    // length field is overlaid afterward, block by block, since its
    // position only varies at block granularity.
    let mut padded = Vec::with_capacity(PADDED_LEN);
    // `i` is used both as `message`'s index and as the numeric position fed
    // into the in-circuit `is_before`/`is_marker` comparisons below, so it
    // isn't just a loop-over-`message` index `.enumerate()` could replace.
    #[allow(clippy::needless_range_loop)]
    for i in 0..PADDED_LEN {
        let is_before = range.is_less_than(ctx, Constant(F::from(i as u64)), len, lb);
        let is_marker = gate.is_equal(ctx, Constant(F::from(i as u64)), len);
        let data_byte = if i < MAX_MESSAGE_LEN {
            message[i]
        } else {
            zero
        };
        let data_term = gate.mul(ctx, data_byte, is_before);
        let marker_term = gate.mul(ctx, Constant(F::from(0x80u64)), is_marker);
        padded.push(gate.add(ctx, data_term, marker_term));
    }

    for j in 0..MAX_BLOCKS {
        let is_length_block = gate.is_equal(ctx, Constant(F::from(j as u64)), length_block_index);
        // `o` is used both as `length_field_bytes`'s index and to compute
        // `pos` below, so it isn't just a loop-over-`length_field_bytes`
        // index `.enumerate()` could replace.
        #[allow(clippy::needless_range_loop)]
        for o in 0..16 {
            let pos = j * BLOCK_BYTES + 112 + o;
            padded[pos] = gate.select(ctx, length_field_bytes[o], padded[pos], is_length_block);
        }
    }

    // Pack bytes into big-endian 64-bit words, 16 per block.
    let word_coeffs: Vec<_> = (0..8)
        .map(|k| Constant(F::from(1u64 << (8 * (7 - k)))))
        .collect();
    let blocks: Vec<Block<F>> = (0..MAX_BLOCKS)
        .map(|j| -> Block<F> {
            std::array::from_fn(|w| {
                let start = j * BLOCK_BYTES + w * 8;
                gate.inner_product(
                    ctx,
                    padded[start..start + 8].iter().copied(),
                    word_coeffs.clone(),
                )
            })
        })
        .collect();

    // block j is part of the real padded message iff j <= length_block_index;
    // both operands below are in 0..=MAX_BLOCKS, comfortably under 2^4
    let length_block_index_p1 = gate.add(ctx, length_block_index, Constant(F::ONE));

    let mut running_state = iv(ctx);
    let mut output_state = iv(ctx);
    for (j, block) in blocks.iter().enumerate() {
        let compressed = compress(chips, ctx, &running_state, block);
        let in_use = range.is_less_than(ctx, Constant(F::from(j as u64)), length_block_index_p1, 4);
        output_state =
            std::array::from_fn(|i| gate.select(ctx, compressed[i], output_state[i], in_use));
        running_state = compressed;
    }
    output_state
}
