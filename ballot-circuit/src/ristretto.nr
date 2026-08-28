//! Ristretto255 canonical *encode* only (RFC 9496 §4.3.2). No decode: per
//! CLAUDE.md's gadget notes, the relation always produces the point R = M +
//! [w]Q forward, so we only ever need to turn a computed curve point into
//! its canonical 32-byte representative and compare it against bytes
//! already sitting in the blob -- never the reverse.
//!
//! Ristretto255 is defined directly over edwards25519 (same a=-1, d, same
//! field, no isogeny), so the point arithmetic needed to compute M + [w]Q
//! is already covered by `edwards_bignum::ed25519::Ed25519`
//! (`Curve<ED25519_Fq, Ed25519Params>`) -- this module only adds the
//! encode-specific formula on top of that existing point type.
//!
//! All constants and the algorithm itself are transcribed verbatim from RFC
//! 9496 (not from memory) and cross-checked against an independent Python
//! reference translation, including a torsion-invariance check (encoding
//! two points that differ by a nonzero order-dividing-8 element and
//! confirming they produce identical bytes) -- that invariant is the entire
//! reason to use Ristretto instead of raw Edwards compression, so it's the
//! test that actually matters.

use bignum::ED25519_Fq as Fq;
use bignum::bignum::{BigNum, conditional_select};
use edwards_bignum::ed25519::Ed25519;
use std::ops::Neg;

// RFC 9496 §4.1, decomposed into noir-bignum's 3x120-bit limb layout.
// SQRT_M1 = sqrt(-1) mod p.
fn sqrt_m1() -> Fq {
    Fq::from_limbs([
        0x431806ad2fe478c4ee1b274a0ea0b0,
        0x24804fc1df0b2b4d00993dfbd7a72f,
        0x2b83,
    ])
}

// INVSQRT_A_MINUS_D = 1/sqrt(a - d) mod p, with a = -1 (edwards25519's `a`).
fn invsqrt_a_minus_d() -> Fq {
    Fq::from_limbs([
        0x2f16175a4172be99c8fdaa805d40ea,
        0x8905cfaffca216c27b91fe01d8409d,
        0x786c,
    ])
}

/// RFC 9496 §2.2 IS_NEGATIVE: parity of the *canonical* (< p) representative.
///
/// `to_le_bytes` serializes the BigNum's current limbs directly with no
/// implicit reduction (per its doc: distinct from `validate_in_field`,
/// nothing here guarantees `self < MOD` on its own). Since this bit feeds
/// directly into which branch `ristretto_encode` takes -- i.e. it's
/// load-bearing for the canonical-encoding-uniqueness property the whole
/// design depends on, not a performance detail -- we force canonical form
/// with `validate_in_field()` first rather than assume it. This mirrors the
/// same `to_le_bytes()[0] & 1` trick noir-ed25519's `compress()` already
/// uses for the identical purpose on already-canonical inputs.
fn is_negative(e: Fq) -> bool {
    e.validate_in_field();
    let bytes = e.to_le_bytes();
    (bytes[0] & 1) == 1
}

fn ct_abs(u: Fq) -> Fq {
    conditional_select(u.neg(), u, is_negative(u))
}

/// Computes `1/sqrt(v)`, witnessed off-circuit and constrained by squaring
/// (the pattern CLAUDE.md's gadget notes call for, and the same one
/// `edwards_bignum`'s `add_internal`/`dbl_internal` already use elsewhere in
/// this stack). `v` is always `u1 * u2^2` for a valid point going through
/// `ristretto_encode`, which RFC 9496 §4.3.2 notes is provably always a
/// nonzero square -- so `__sqrt` always succeeds and the constraint below
/// always closes. If it didn't, this would fail loudly (unwrap panics /
/// the equality assert fails) rather than silently producing a wrong point.
fn invsqrt(v: Fq) -> Fq {
    // Safety: constrained immediately below via `r^2 * v == 1`.
    let r = unsafe { __invsqrt_witness(v) };
    assert(r.sqr() * v == Fq::one());
    r
}

unconstrained fn __invsqrt_witness(v: Fq) -> Fq {
    v.__invmod().__sqrt().unwrap()
}

/// Encode a curve point as its canonical 32-byte Ristretto255 representative.
///
/// `point` is given in affine coordinates (z0 = 1, t0 = x0*y0), which is all
/// `Ed25519`/`Curve` ever stores; RFC 9496's algorithm is stated over
/// extended coordinates (x0,y0,z0,t0) and specialized here for z0 = 1.
pub fn ristretto_encode(point: Ed25519) -> [u8; 32] {
    let x0 = point.x;
    let y0 = point.y;
    let one = Fq::one();
    let t0 = x0 * y0; // = u2, since z0 = 1

    let u1 = (one + y0) * (one - y0);
    let u2 = t0;

    let invsqrt_val = invsqrt(u1 * u2 * u2);

    let den1 = invsqrt_val * u1;
    let den2 = invsqrt_val * u2;
    let z_inv = den1 * den2 * t0;

    let ix0 = x0 * sqrt_m1();
    let iy0 = y0 * sqrt_m1();
    let enchanted_denominator = den1 * invsqrt_a_minus_d();

    let rotate = is_negative(t0 * z_inv);

    let x = conditional_select(iy0, x0, rotate);
    let mut y = conditional_select(ix0, y0, rotate);
    let den_inv = conditional_select(enchanted_denominator, den2, rotate);

    y = conditional_select(y.neg(), y, is_negative(x * z_inv));

    // z0 = 1
    let s = ct_abs(den_inv * (one - y));
    s.validate_in_field();
    s.to_le_bytes()
}
