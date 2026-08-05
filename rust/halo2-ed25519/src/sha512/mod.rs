//! In-circuit SHA-512 (FIPS 180-4), built directly on `halo2-base`'s
//! `GateChip`/`RangeChip` -- not adapted from any existing halo2 SHA gadget,
//! since none exist that are type-compatible with the Axiom halo2-base/
//! halo2-ecc fork this crate targets (checked: Axiom's own now-removed
//! `zkevm-hashes` SHA-256, zcash's `halo2_gadgets::sha256`, and
//! aerius-labs/sha512-halo2 are all built on other halo2_proofs forks whose
//! circuit types are not composable with this one).
//!
//! Words are represented two ways depending on what's needed next:
//! - "packed": a single `AssignedValue<F>` holding the word's numeric value
//!   (native field elements here are hundreds of bits, so a u64 fits with
//!   huge headroom) -- used for the mod-2^64 additions.
//! - "bits": `[AssignedValue<F>; 64]`, little-endian (bit 0 = LSB), each
//!   boolean-constrained -- used for XOR/rotate/shift, none of which have a
//!   cheap arithmetic encoding but which are all free or near-free at the bit
//!   level (rotate/shift are pure relabeling; XOR is one arithmetic gate/bit).
//!
//! Round constants and IV are copied verbatim from the `sha2` crate's
//! `consts::{K64, H512_512}` (RustCrypto, a dependency here already) rather
//! than retyped from the spec by hand, to eliminate transcription risk for
//! 80 magic constants; correctness is then verified by testing against that
//! same crate's output, which would catch a wrong constant regardless of its
//! source.

pub mod challenge;
pub mod ops;
pub mod variable;

use halo2_base::{
    gates::{GateChip, RangeChip},
    utils::BigPrimeField,
    AssignedValue, Context,
};

use ops::add_mod64;

use crate::spread::{chunks, extract::ExtractChip, SpreadChip};

/// Bundles the chips the spread-table SHA-512 gadget needs: the ordinary
/// gate/range chips (for mod-2^64 additions and the padding/chaining logic
/// in [`variable`]) plus the two extra lookup-table chips
/// ([`crate::spread::SpreadChip`], [`crate::spread::extract::ExtractChip`])
/// that back the round function's XOR/Ch/Maj/Sigma. Threading one bundle
/// through `compress`/`message_schedule`/`hash_var_len` keeps their call
/// shapes close to what they were before this chip was needed.
pub struct Sha512Chips<'a, F: BigPrimeField> {
    pub gate: &'a GateChip<F>,
    pub range: &'a RangeChip<F>,
    pub spread: &'a SpreadChip<'a, F>,
    pub extract: &'a ExtractChip<'a, F>,
}

/// SHA-512 initial hash value (`sha2::consts::H512_512`).
pub const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// SHA-512 round constants (`sha2::consts::K64`).
pub const K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// A SHA-512 block: 16 packed 64-bit words (the 128 bytes of input, big-endian
/// per word, as SHA-512 defines it).
pub type Block<F> = [AssignedValue<F>; 16];

/// SHA-512 message schedule expansion: `W[0..16]` are the block's own words;
/// `W[16..80]` are derived via `W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16] (mod 2^64)`.
fn message_schedule<F: BigPrimeField>(
    chips: &Sha512Chips<F>,
    ctx: &mut Context<F>,
    block: &Block<F>,
) -> [AssignedValue<F>; 80] {
    let mut w: Vec<AssignedValue<F>> = block.to_vec();
    for t in 16..80 {
        let s0 = chunks::small_sigma0(chips.spread, chips.extract, chips.gate, ctx, w[t - 15]);
        let s1 = chunks::small_sigma1(chips.spread, chips.extract, chips.gate, ctx, w[t - 2]);
        let sum = add_mod64(chips.gate, ctx, &[w[t - 16], s0, w[t - 7], s1]);
        w.push(sum);
    }
    w.try_into().unwrap()
}

/// SHA-512 compression function: given the current 8-word state and one
/// 128-byte block, returns the new state after 80 rounds and the Davies-Meyer
/// feedforward addition (`new_state = state + compress(state, block)`).
pub fn compress<F: BigPrimeField>(
    chips: &Sha512Chips<F>,
    ctx: &mut Context<F>,
    state: &[AssignedValue<F>; 8],
    block: &Block<F>,
) -> [AssignedValue<F>; 8] {
    let w = message_schedule(chips, ctx, block);
    let gate = chips.gate;

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    // `ch`/`maj`'s spread of a state word only depends on the word's value,
    // not which slot (e/f/g or a/b/c) it's currently in -- and the
    // compression loop's shift register moves each new value through
    // multiple slots over the following rounds (new_e is `e`, then `f`, then
    // `g`; new_a is `a`, then `b`, then `c`). Caching these and shifting them
    // in lockstep with the state means only the one genuinely new value each
    // round (new_a/new_e) needs a fresh spread, instead of re-spreading all
    // six of e/f/g/a/b/c every round.
    let mut spread_a = chunks::uniform_spread(chips.spread, gate, ctx, a);
    let mut spread_b = chunks::uniform_spread(chips.spread, gate, ctx, b);
    let mut spread_c = chunks::uniform_spread(chips.spread, gate, ctx, c);
    let mut spread_e = chunks::uniform_spread(chips.spread, gate, ctx, e);
    let mut spread_f = chunks::uniform_spread(chips.spread, gate, ctx, f);
    let mut spread_g = chunks::uniform_spread(chips.spread, gate, ctx, g);

    for t in 0..80 {
        let big_s1 = chunks::big_sigma1(chips.spread, chips.extract, gate, ctx, e);
        let ch_val = chunks::ch_from_spreads(
            chips.spread,
            chips.extract,
            gate,
            ctx,
            &spread_e,
            &spread_f,
            &spread_g,
        );
        let k_t = ctx.load_constant(F::from(K[t]));
        let t1 = add_mod64(gate, ctx, &[h, big_s1, ch_val, k_t, w[t]]);

        let big_s0 = chunks::big_sigma0(chips.spread, chips.extract, gate, ctx, a);
        let maj_val = chunks::maj_from_spreads(
            chips.spread,
            chips.extract,
            gate,
            ctx,
            &spread_a,
            &spread_b,
            &spread_c,
        );
        let t2 = add_mod64(gate, ctx, &[big_s0, maj_val]);

        let new_a = add_mod64(gate, ctx, &[t1, t2]);
        let new_e = add_mod64(gate, ctx, &[d, t1]);

        h = g;
        g = f;
        f = e;
        e = new_e;
        d = c;
        c = b;
        b = a;
        a = new_a;

        // Shift the cache in lockstep: new g/f are old f/e, already spread;
        // only the brand-new e needs a fresh one. Same for a/b/c.
        spread_g = spread_f;
        spread_f = spread_e;
        spread_e = chunks::uniform_spread(chips.spread, gate, ctx, e);
        spread_c = spread_b;
        spread_b = spread_a;
        spread_a = chunks::uniform_spread(chips.spread, gate, ctx, a);
    }

    let new_state = [a, b, c, d, e, f, g, h];
    let mut out = Vec::with_capacity(8);
    for i in 0..8 {
        out.push(add_mod64(gate, ctx, &[state[i], new_state[i]]));
    }
    out.try_into().unwrap()
}

/// Loads the SHA-512 IV as constants.
pub fn iv<F: BigPrimeField>(ctx: &mut Context<F>) -> [AssignedValue<F>; 8] {
    IV.map(|x| ctx.load_constant(F::from(x)))
}
