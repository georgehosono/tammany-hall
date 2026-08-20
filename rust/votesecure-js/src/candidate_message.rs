//! Computes a candidate's Ristretto `message` point -- the one per-candidate
//! value the `circuits/ballot_cast` Noir circuit takes as a public input
//! (`message_x`/`message_y`, see `constants.nr`'s docs for why) -- entirely
//! client-side, from the plain `Election` JSON the frontend already fetches
//! from `services`' `GET /authority/election` for candidate display. No
//! live ballot data is needed: `message` is a deterministic function of the
//! election and the chosen candidate alone, via
//! `Election::candidate_id_to_ballot` and `encode_ballot`.

use ark_ec::AdditiveGroup;
use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed25519::{EdwardsConfig, Fq as Ed25519Fq};
use ark_ff::{BigInteger, Field, PrimeField, Zero};
use common::Election;
use votesecure::cryptography::{VSerializable, encode_ballot};
use wasm_bindgen::prelude::*;

use crate::noir_bridge::fq_limbs;

// ---- Ristretto255 native decode -----------------------------------------
//
// Depends only on bare `ark-ed25519`/`ark-ff` field arithmetic, like
// `noir_bridge.rs`'s `edwards_decode` -- no R1CS/circuit-building machinery
// needed for plain decoding. Validated below (`decodes_real_points_onto_the_curve`)
// against real `curve25519-dalek` points. `demo_bindings.rs` reuses this
// (via `pub(crate)`) for the same decode over synthetic demo points.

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
/// `pub(crate)`: also used by `demo_bindings.rs`.
pub(crate) fn ristretto_decode(bytes: [u8; 32]) -> (Ed25519Fq, Ed25519Fq) {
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

/// The Noir circuit's `message_x`/`message_y` public inputs, as
/// `noir-bignum`'s 3x120-bit limbs.
#[wasm_bindgen]
pub struct NoirMessagePoint {
    x: Vec<String>,
    y: Vec<String>,
}

#[wasm_bindgen]
impl NoirMessagePoint {
    #[wasm_bindgen(getter)]
    pub fn x(&self) -> Vec<String> {
        self.x.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn y(&self) -> Vec<String> {
        self.y.clone()
    }
}

/// `election_json` is the raw JSON body of `GET /authority/election`
/// (the frontend already fetches this for candidate display); `candidate_id`
/// picks which candidate's `message` to compute.
#[wasm_bindgen]
pub fn candidate_message_point(
    election_json: &str,
    candidate_id: &str,
) -> Result<NoirMessagePoint, JsError> {
    let election: Election = serde_json::from_str(election_json)
        .map_err(|e| JsError::new(&format!("parsing election: {e}")))?;
    let ballot = election
        .candidate_id_to_ballot(candidate_id)
        .map_err(|e| JsError::new(&e))?;
    let elements = encode_ballot(&ballot)
        .map_err(|e| JsError::new(&format!("encoding candidate as a ballot: {e:?}")))?;
    let message_bytes: [u8; 32] = elements[0]
        .ser()
        .try_into()
        .map_err(|v: Vec<u8>| JsError::new(&format!("message length {} != 32", v.len())))?;

    let (x, y) = ristretto_decode(message_bytes);
    Ok(NoirMessagePoint {
        x: fq_limbs(x).to_vec(),
        y: fq_limbs(y).to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::{Ed25519Fq, ristretto_decode};
    use ark_ec::twisted_edwards::TECurveConfig;
    use ark_ed25519::EdwardsConfig;
    use ark_ff::Field;
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
    use curve25519_dalek::scalar::Scalar;

    /// Checks this file's ported `ristretto_decode` against the one
    /// property that matters most for a transcription mistake to violate:
    /// the decoded `(x, y)` genuinely satisfies edwards25519's curve
    /// equation `-x^2 + y^2 = 1 + d*x^2*y^2`, for real
    /// `curve25519-dalek`-encoded points (not just points this file made
    /// up itself, which would validate a self-consistent but wrong
    /// algorithm just as happily).
    #[test]
    fn decodes_real_points_onto_the_curve() {
        let points = [
            RISTRETTO_BASEPOINT_POINT,
            RISTRETTO_BASEPOINT_POINT * Scalar::from(12345u64),
            RISTRETTO_BASEPOINT_POINT * Scalar::from(2u64),
            RISTRETTO_BASEPOINT_POINT * Scalar::from(u64::MAX),
        ];
        for point in points {
            let bytes = point.compress().to_bytes();
            let (x, y) = ristretto_decode(bytes);
            let lhs = -(x * x) + y * y;
            let rhs = Ed25519Fq::ONE + EdwardsConfig::COEFF_D * x * x * y * y;
            assert_eq!(lhs, rhs, "decoded point isn't on the curve for {bytes:?}");
        }
    }
}
