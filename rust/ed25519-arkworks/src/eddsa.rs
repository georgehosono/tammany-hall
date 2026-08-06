//! EdDSA verification gadget: the cofactored RFC 8032 §5.1.7 check
//! `[8][s]B == [8](R + [k]A)`, `k = SHA512(R_bytes || A_bytes || M) mod L`,
//! ported from `halo2-ed25519/src/eddsa.rs`'s `EddsaChip::verify_over_message`.
//!
//! Two simplifications versus the halo2 reference, both sound (not cut
//! corners), made possible by this crate's bit-level scalar multiplication:
//!
//! - **No explicit "mod L" reduction.** Group exponentiation is inherently
//!   periodic: for any group element `P` of order `n`, `[k]P == [(k mod n)]P`
//!   for *any* integer `k`, reduced or not -- that's what "mod n" reduction
//!   is *for* when the end goal is computing a scalar multiple. Our
//!   `fixed_base_scalar_mul` does plain double-and-add over however many
//!   bits it's given, so feeding it the full, unreduced 512-bit digest (or
//!   256-bit `s`) as the scalar computes the exact same point `[k]A` (resp.
//!   `[s]B`) that reducing mod `L` first would, without needing the
//!   halo2 reference's separate CRT-based scalar-field reduction chip.
//! - **`A` (the signer's pubkey) is a circuit constant**, per this
//!   migration's relation (`dbb_pubkey` is fixed), so `[k]A` uses fixed-base
//!   multiplication just like `[s]B`, not the ~2x costlier variable-base
//!   version.

use crate::codec::bytes_to_bits_le;
use crate::edwards;
use crate::{add, windowed_fixed_base_scalar_mul, EdwardsAffine, EdwardsConfig, FqVar, OuterFr, OPTIMAL_WINDOW_BITS};
use ark_crypto_primitives::crh::sha512::constraints::Sha512Gadget;
use ark_ec::twisted_edwards::TECurveConfig;
use ark_r1cs_std::convert::ToBytesGadget;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::uint8::UInt8;
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};

/// `[8]P`, via three doublings (ed25519's cofactor is 8 = 2^3).
fn mul_by_cofactor(x: &FqVar, y: &FqVar) -> (FqVar, FqVar) {
    let (mut x, mut y) = (x.clone(), y.clone());
    for _ in 0..3 {
        let (dx, dy) = add(&x, &y, &x, &y);
        x = dx;
        y = dy;
    }
    (x, y)
}

/// Verifies an EdDSA signature over `message` (a fixed-length byte slice --
/// the exact bytes that were signed) by a constant public key.
///
/// `sig_bytes` is the raw 64-byte signature (`R || s`), allocated as circuit
/// witnesses (e.g. because it's also used elsewhere, or simply because it's
/// per-proof data). `pubkey_point`/`pubkey_bytes` are the signer's public
/// key, both **native constants** (decoded once, off-circuit, since this
/// relation treats the DBB's pubkey as fixed -- see the migration plan's
/// "constants don't need in-circuit decode" design note).
pub fn verify(
    cs: ConstraintSystemRef<OuterFr>,
    sig_bytes: &[UInt8<OuterFr>; 64],
    pubkey_point: EdwardsAffine,
    pubkey_bytes: [u8; 32],
    message: &[UInt8<OuterFr>],
) -> Result<(), SynthesisError> {
    let r_bytes: &[UInt8<OuterFr>; 32] = sig_bytes[..32].try_into().unwrap();
    let s_bytes: &[UInt8<OuterFr>; 32] = sig_bytes[32..].try_into().unwrap();

    let (rx, ry) = edwards::decode(cs.clone(), r_bytes)?;

    let pubkey_byte_vars: Vec<UInt8<OuterFr>> =
        pubkey_bytes.iter().map(|b| UInt8::constant(*b)).collect();
    let mut hash_input = Vec::with_capacity(64 + message.len());
    hash_input.extend_from_slice(r_bytes);
    hash_input.extend_from_slice(&pubkey_byte_vars);
    hash_input.extend_from_slice(message);
    let digest = Sha512Gadget::digest(&hash_input)?;
    let digest_bytes = digest.to_bytes_le()?;
    let k_bits = bytes_to_bits_le(&digest_bytes)?;

    let s_bits = bytes_to_bits_le(s_bytes)?;

    let generator = EdwardsConfig::GENERATOR;
    let (sb_x, sb_y) = windowed_fixed_base_scalar_mul(&s_bits, generator, OPTIMAL_WINDOW_BITS);
    let (ka_x, ka_y) = windowed_fixed_base_scalar_mul(&k_bits, pubkey_point, OPTIMAL_WINDOW_BITS);
    let (rka_x, rka_y) = add(&rx, &ry, &ka_x, &ka_y);

    let (lhs_x, lhs_y) = mul_by_cofactor(&sb_x, &sb_y);
    let (rhs_x, rhs_y) = mul_by_cofactor(&rka_x, &rka_y);

    lhs_x.enforce_equal(&rhs_x)?;
    lhs_y.enforce_equal(&rhs_y)?;
    Ok(())
}
