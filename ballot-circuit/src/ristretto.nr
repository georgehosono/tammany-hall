//! Ristretto255 canonical *encode* only (RFC 9496 §4.3.2) -- the relation
//! only ever computes a point forward and compares its bytes to the blob,
//! never decodes. Point arithmetic reuses `edwards_bignum::ed25519::Ed25519`
//! (Ristretto255 is defined directly over edwards25519).
//!
//! Constants and algorithm are transcribed verbatim from RFC 9496 and
//! cross-checked against an independent Python reference, including a
//! torsion-invariance test (the property that motivates Ristretto at all).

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

/// RFC 9496 §2.2 IS_NEGATIVE: parity of the canonical (< p) representative.
/// `validate_in_field()` first because `to_le_bytes` doesn't reduce, and this
/// bit picks a branch in `ristretto_encode` (canonical-encoding uniqueness).
fn is_negative(e: Fq) -> bool {
    e.validate_in_field();
    let bytes = e.to_le_bytes();
    (bytes[0] & 1) == 1
}

fn ct_abs(u: Fq) -> Fq {
    conditional_select(u.neg(), u, is_negative(u))
}

/// `1/sqrt(v)`, witnessed off-circuit and constrained by `r^2 * v == 1`. For
/// any point through `ristretto_encode`, `v = u1*u2^2` is a nonzero square
/// (RFC 9496 §4.3.2), so this always closes; a bad `v` fails loudly.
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
/// Affine input (z0 = 1); RFC 9496's extended-coordinate algorithm specialized
/// for z0 = 1.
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
