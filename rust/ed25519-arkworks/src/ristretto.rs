//! Ristretto255 point decode, as an in-circuit gadget.
//!
//! Ported from `halo2-ed25519/src/ristretto.rs`'s native `ristretto_decode`
//! (native helpers below) and `RistrettoChip::compress`/`decompress` (the
//! in-circuit gadgets below), which are themselves transcribed from
//! `curve25519-dalek`.
//!
//! Unlike RFC 8032 Edwards decode, ristretto validity isn't fully captured
//! by "on the curve" -- there's also a canonical-s, a coset-selection sign
//! condition, and an `invsqrt`-successful flag. Rather than re-derive and
//! check each of those conditions separately in-circuit, we follow the same
//! trick the reference `RistrettoChip::decompress` uses: witness the native
//! decode result, constrain it's on-curve, then re-run compression
//! *in-circuit* and constrain the result equals the original input bytes.
//! Since `compress` is a deterministic, faithful function of a valid
//! ristretto point, and only round-trips correctly for genuine encodings,
//! this one equality check (32 bytes) implicitly enforces every validity
//! condition compress's math depends on.

use crate::codec::is_odd;
use crate::{Ed25519Fq, EdwardsConfig, FqVar, OuterFr};
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ec::AdditiveGroup;
use ark_ff::{BigInteger, Field, PrimeField, Zero};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::convert::ToBitsGadget;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::select::CondSelectGadget;
use ark_r1cs_std::uint8::UInt8;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};

// ---- Native reference implementation (ground truth for witnessing) ----

fn is_negative_native(x: Ed25519Fq) -> bool {
    x.into_bigint().is_odd()
}

fn ct_abs_native(x: Ed25519Fq) -> Ed25519Fq {
    if is_negative_native(x) {
        -x
    } else {
        x
    }
}

pub fn sqrt_m1() -> Ed25519Fq {
    let root = (-Ed25519Fq::ONE).sqrt().expect("-1 is a square mod p since p == 5 (mod 8)");
    ct_abs_native(root)
}

fn sqrt_ratio_i_native(u: Ed25519Fq, v: Ed25519Fq) -> (bool, Ed25519Fq) {
    if v.is_zero() {
        return (u.is_zero(), Ed25519Fq::ZERO);
    }
    let x = u * v.inverse().unwrap();
    if let Some(candidate) = x.sqrt() {
        (true, ct_abs_native(candidate))
    } else {
        let x_i = x * sqrt_m1();
        let r = x_i.sqrt().expect("ristretto invariant: if u/v is not square, sqrt_m1 * u/v must be");
        (false, ct_abs_native(r))
    }
}

fn invsqrt_native(x: Ed25519Fq) -> (bool, Ed25519Fq) {
    sqrt_ratio_i_native(Ed25519Fq::ONE, x)
}

pub fn invsqrt_a_minus_d() -> Ed25519Fq {
    invsqrt_native(-Ed25519Fq::ONE - EdwardsConfig::COEFF_D).1
}

/// Native reference decode, matching `halo2-ed25519/src/ristretto.rs`'s
/// `ristretto_decode` exactly.
pub fn native_decode(bytes: [u8; 32]) -> (Ed25519Fq, Ed25519Fq) {
    let s = Ed25519Fq::from_le_bytes_mod_order(&bytes);
    let ss = s * s;
    let u1 = Ed25519Fq::ONE - ss;
    let u2 = Ed25519Fq::ONE + ss;
    let u2_sqr = u2 * u2;
    let v = -EdwardsConfig::COEFF_D * u1 * u1 - u2_sqr;
    let (_ok, inv) = invsqrt_native(v * u2_sqr);

    let dx = inv * u2;
    let dy = inv * dx * v;
    let x = ct_abs_native((s + s) * dx);
    let y = u1 * dy;
    (x, y)
}

// ---- In-circuit gadgets ----

fn abs(x: &FqVar) -> Result<FqVar, SynthesisError> {
    let neg = is_odd(x)?;
    FqVar::conditionally_select(&neg, &x.negate()?, x)
}

fn conditional_negate(x: &FqVar, bit: &Boolean<OuterFr>) -> Result<FqVar, SynthesisError> {
    FqVar::conditionally_select(bit, &x.negate()?, x)
}

/// Verifies `inv` is a valid `invsqrt(v)` witness (i.e. `v * inv^2 == 1` when
/// `v != 0`, and `inv == 0` when `v == 0`), mirroring
/// `RistrettoChip::compress`'s inline invsqrt-correctness check.
fn assert_is_invsqrt(v: &FqVar, inv: &FqVar) -> Result<(), SynthesisError> {
    let v_is_zero = v.is_zero()?;
    let check = v * inv * inv;
    let expected = FqVar::conditionally_select(&v_is_zero, &FqVar::zero(), &FqVar::one())?;
    check.enforce_equal(&expected)?;
    let inv_if_nonzero = FqVar::conditionally_select(&v_is_zero, &FqVar::zero(), inv)?;
    inv_if_nonzero.enforce_equal(inv)
}

/// In-circuit ristretto255 compression: `(x, y)` on the curve -> 32 bytes.
/// Direct port of `RistrettoChip::compress`.
pub fn compress(
    cs: ConstraintSystemRef<OuterFr>,
    x: &FqVar,
    y: &FqVar,
) -> Result<[UInt8<OuterFr>; 32], SynthesisError> {
    let sqrt_m1_var = FqVar::constant(sqrt_m1());
    let invsqrt_a_minus_d_var = FqVar::constant(invsqrt_a_minus_d());

    let y2 = y * y;
    let u1 = FqVar::one() - &y2;
    let u2 = x * y;
    let u2_sq = &u2 * &u2;
    let v = &u1 * &u2_sq;

    let v_native = v.value().unwrap_or_default();
    let (_ok, inv_native) = invsqrt_native(v_native);
    let inv = FqVar::new_witness(cs, || Ok(inv_native))?;
    assert_is_invsqrt(&v, &inv)?;

    let i1 = &inv * &u1;
    let i2 = &inv * &u2;
    let t = &i2 * &u2;
    let z_inv = &i1 * &t;

    let ix0 = x * &sqrt_m1_var;
    let iy0 = y * &sqrt_m1_var;
    let enchanted_denom = &i1 * &invsqrt_a_minus_d_var;

    let t_z_inv = &u2 * &z_inv;
    let rotate = is_odd(&t_z_inv)?;

    let x_out = FqVar::conditionally_select(&rotate, &iy0, x)?;
    let mut y_out = FqVar::conditionally_select(&rotate, &ix0, y)?;
    let den_inv = FqVar::conditionally_select(&rotate, &enchanted_denom, &i2)?;

    let x_z_inv = &x_out * &z_inv;
    let sign2 = is_odd(&x_z_inv)?;
    y_out = conditional_negate(&y_out, &sign2)?;

    let one_minus_y = FqVar::one() - &y_out;
    let s_raw = &den_inv * &one_minus_y;
    let s = abs(&s_raw)?;

    let mut bits = s.to_bits_le()?;
    bits.resize(256, Boolean::constant(false));
    let bytes: Vec<UInt8<OuterFr>> = bits.chunks(8).map(UInt8::from_bits_le).collect();
    Ok(bytes.try_into().unwrap())
}

/// Decode a compressed 32-byte ristretto point (already allocated as circuit
/// bytes) into a validated `(x, y)` point, via witness-then-round-trip.
pub fn decode(
    cs: ConstraintSystemRef<OuterFr>,
    bytes: &[UInt8<OuterFr>; 32],
) -> Result<(FqVar, FqVar), SynthesisError> {
    let native_bytes: Vec<u8> = bytes.iter().map(|b| b.value().unwrap_or(0)).collect();
    let native_bytes: [u8; 32] = native_bytes.try_into().unwrap();
    let (x_native, y_native) = native_decode(native_bytes);

    let x = FqVar::new_witness(cs.clone(), || Ok(x_native))?;
    let y = FqVar::new_witness(cs.clone(), || Ok(y_native))?;

    // On-curve check (same a=-1 twisted Edwards equation as edwards::decode).
    let d = FqVar::constant(EdwardsConfig::COEFF_D);
    let x2 = &x * &x;
    let y2 = &y * &y;
    let lhs = &y2 - &x2;
    let rhs = FqVar::one() + &d * &x2 * &y2;
    lhs.enforce_equal(&rhs)?;

    // Round-trip: re-compressing (x, y) must reproduce the input bytes
    // exactly, which is what actually pins down every ristretto validity
    // condition (canonical s, coset sign, invsqrt success).
    let recompressed = compress(cs, &x, &y)?;
    for (actual, expected) in recompressed.iter().zip(bytes.iter()) {
        actual.enforce_equal(expected)?;
    }

    Ok((x, y))
}
