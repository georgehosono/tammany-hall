//! RFC 8032 compressed Edwards point decode, as an in-circuit gadget.
//!
//! Ported from the native algorithm at `sell-vote/src/deploy.rs`'s
//! `ed25519_native_decode` / `halo2-ed25519/src/ecc.rs`'s
//! `EdwardsChip::decompress_point`:
//!
//! ```text
//! sign = top bit of byte 31
//! y = little-endian bytes with that bit masked off
//! x^2 = (y^2 - 1) / (d*y^2 + 1)         (a = -1 twisted Edwards form)
//! x = sqrt(x^2), negated if is_odd(x) != sign
//! ```
//!
//! Rather than compute the square root *in-circuit* (expensive: fixed-exponent
//! modular exponentiation), we witness the native result and constrain the
//! three properties that make it correct: it satisfies the curve equation, it
//! reproduces the given `y` bytes, and its sign matches the given sign bit.
//! This is the same "witness square root, verify by curve equation" pattern
//! `ecc.rs`'s own circuit gadget uses.

use crate::codec::{bytes_to_fq_masked, is_odd, sign_bit};
use crate::{Ed25519Fq, EdwardsConfig, FqVar, OuterFr};
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ff::{BigInteger, Field, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::uint8::UInt8;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};

/// Native reference decode, byte-for-byte identical to
/// `sell-vote/src/deploy.rs::ed25519_native_decode`.
pub fn native_decode(bytes: [u8; 32]) -> (Ed25519Fq, Ed25519Fq) {
    let sign = (bytes[31] >> 7) == 1;
    let mut masked = bytes;
    masked[31] &= 0x7f;
    let y = Ed25519Fq::from_le_bytes_mod_order(&masked);
    let y2 = y * y;
    let num = y2 - Ed25519Fq::ONE;
    let denom = Ed25519Fq::ONE + EdwardsConfig::COEFF_D * y2;
    let x2 = num * denom.inverse().expect("denominator is 0 iff y is not a valid curve y-coordinate");
    let mut x = x2.sqrt().expect("y is not the y-coordinate of any ed25519 point");
    if x.into_bigint().is_odd() != sign {
        x = -x;
    }
    (x, y)
}

/// Decode a compressed 32-byte Edwards point (already allocated as circuit
/// bytes, e.g. because it's also fed into a SHA-512 gadget) into a validated
/// `(x, y)` point on the curve.
pub fn decode(
    cs: ConstraintSystemRef<OuterFr>,
    bytes: &[UInt8<OuterFr>; 32],
) -> Result<(FqVar, FqVar), SynthesisError> {
    let native_bytes: Vec<u8> = bytes.iter().map(|b| b.value().unwrap_or(0)).collect();
    let native_bytes: [u8; 32] = native_bytes.try_into().unwrap();
    let (x_native, y_native) = native_decode(native_bytes);

    let x = FqVar::new_witness(cs.clone(), || Ok(x_native))?;
    let y = FqVar::new_witness(cs, || Ok(y_native))?;

    // y must equal the field element encoded by the given bytes (sign bit masked off).
    let y_from_bytes = bytes_to_fq_masked(bytes)?;
    y.enforce_equal(&y_from_bytes)?;

    // x's sign (LSB of its canonical representative) must equal the given sign bit.
    let expected_sign = sign_bit(bytes)?;
    let actual_sign = is_odd(&x)?;
    expected_sign.enforce_equal(&actual_sign)?;

    // (x, y) must satisfy the twisted Edwards curve equation, a = -1:
    // -x^2 + y^2 == 1 + d*x^2*y^2.
    let d = FqVar::constant(EdwardsConfig::COEFF_D);
    let x2 = &x * &x;
    let y2 = &y * &y;
    let lhs = &y2 - &x2;
    let rhs = FqVar::one() + &d * &x2 * &y2;
    lhs.enforce_equal(&rhs)?;

    Ok((x, y))
}
