//! Native (non-in-circuit) RFC 8032 Edwards and Ristretto255 point decode --
//! verbatim copies of the same algorithms in
//! `votesecure-js/src/{noir_bridge,candidate_message}.rs` (see those files
//! for validation history: cross-checked against real `ed25519-dalek`
//! signatures and `curve25519-dalek` points respectively). Duplicated here
//! rather than shared: those live in a wasm-facing crate, this is a native
//! CLI tool, and it's a handful of pure field-arithmetic functions, not
//! worth a shared dependency between them.

use ark_ec::AdditiveGroup;
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed25519::{EdwardsConfig, Fq as Ed25519Fq};
use ark_ff::{BigInteger, Field, PrimeField, Zero};

/// RFC 8032 Edwards point decode.
pub fn edwards_decode(bytes: [u8; 32]) -> (Ed25519Fq, Ed25519Fq) {
    let sign = (bytes[31] >> 7) == 1;
    let mut masked = bytes;
    masked[31] &= 0x7f;
    let y = Ed25519Fq::from_le_bytes_mod_order(&masked);
    let y2 = y * y;
    let num = y2 - Ed25519Fq::ONE;
    let denom = Ed25519Fq::ONE + EdwardsConfig::COEFF_D * y2;
    let x2 = num
        * denom
            .inverse()
            .expect("denominator is 0 iff y is not a valid curve y-coordinate");
    let mut x = x2
        .sqrt()
        .expect("y is not the y-coordinate of any ed25519 point");
    if x.into_bigint().is_odd() != sign {
        x = -x;
    }
    (x, y)
}

fn is_negative(x: Ed25519Fq) -> bool {
    x.into_bigint().is_odd()
}

fn ct_abs(x: Ed25519Fq) -> Ed25519Fq {
    if is_negative(x) { -x } else { x }
}

fn sqrt_m1() -> Ed25519Fq {
    let root = (-Ed25519Fq::ONE)
        .sqrt()
        .expect("-1 is a square mod p since p == 5 (mod 8)");
    ct_abs(root)
}

fn sqrt_ratio_i(u: Ed25519Fq, v: Ed25519Fq) -> Ed25519Fq {
    if v.is_zero() {
        return Ed25519Fq::ZERO;
    }
    let x = u * v.inverse().unwrap();
    if let Some(candidate) = x.sqrt() {
        ct_abs(candidate)
    } else {
        let x_i = x * sqrt_m1();
        let r = x_i
            .sqrt()
            .expect("ristretto invariant: if u/v is not square, sqrt_m1 * u/v must be");
        ct_abs(r)
    }
}

fn invsqrt(x: Ed25519Fq) -> Ed25519Fq {
    sqrt_ratio_i(Ed25519Fq::ONE, x)
}

/// Ristretto255 point decode: canonical 32-byte encoding -> affine `(x, y)`.
pub fn ristretto_decode(bytes: [u8; 32]) -> (Ed25519Fq, Ed25519Fq) {
    let s = Ed25519Fq::from_le_bytes_mod_order(&bytes);
    let ss = s * s;
    let u1 = Ed25519Fq::ONE - ss;
    let u2 = Ed25519Fq::ONE + ss;
    let u2_sqr = u2 * u2;
    let v = -EdwardsConfig::COEFF_D * u1 * u1 - u2_sqr;
    let inv = invsqrt(v * u2_sqr);

    let dx = inv * u2;
    let dy = inv * dx * v;
    let x = ct_abs((s + s) * dx);
    let y = u1 * dy;
    (x, y)
}
