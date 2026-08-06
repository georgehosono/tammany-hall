//! ElGamal ciphertext check: `v_b == m + [w]pk` (additive notation), ported
//! from `sell-vote/src/verify.rs`'s ristretto `scalar_multiply`/`add`/`equals`
//! call sequence.
//!
//! `message_point` (m) and `election_pubkey` (pk) are circuit constants per
//! this migration's relation, so `[w]pk` uses the same fixed-base
//! multiplication as `eddsa::verify`'s `[s]B`/`[k]A`.
//!
//! Unlike EdDSA's cofactored check (whose `[8]x` step specifically cancels
//! any small-order-torsion ambiguity in plain Edwards points), a ristretto
//! *element* can have several valid affine `(x, y)` representatives that
//! differ by a torsion component -- two representatives of the same
//! ristretto point only need to agree after *compression*, not
//! coordinate-for-coordinate. `add(m, [w]pk)` and `ristretto::decode`'s
//! witnessed `v_b` can therefore be mathematically equal as ristretto
//! elements while landing on different raw `(x, y)` pairs. Comparing raw
//! coordinates directly (an earlier version of this function did exactly
//! that, and it round-tripped correctly against real ciphertexts only
//! ~27% of the time in testing) is simply wrong here; the correct
//! representative-independent test is the cross-multiplication check
//! `x1*y2 == y1*x2` used by `RistrettoChip::equals` in the reference
//! halo2 implementation (`ristretto.rs:431-445`), matching
//! `curve25519-dalek`'s own `RistrettoPoint::ct_eq`.

use crate::{add, windowed_fixed_base_scalar_mul, EdwardsAffine, FqVar, OuterFr, OPTIMAL_WINDOW_BITS};
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::FieldVar;
use ark_relations::gr1cs::SynthesisError;

/// Enforces `v_b == m + [w]pk`. `w_bits` (little-endian) is the private
/// witness scalar; `v_b` is typically the output of `ristretto::decode`.
pub fn check(
    w_bits: &[Boolean<OuterFr>],
    message_point: EdwardsAffine,
    election_pubkey: EdwardsAffine,
    vb_x: &FqVar,
    vb_y: &FqVar,
) -> Result<(), SynthesisError> {
    let (wpk_x, wpk_y) = windowed_fixed_base_scalar_mul(w_bits, election_pubkey, OPTIMAL_WINDOW_BITS);
    let m_x = FqVar::constant(message_point.x);
    let m_y = FqVar::constant(message_point.y);
    let (sum_x, sum_y) = add(&m_x, &m_y, &wpk_x, &wpk_y);

    // Ristretto equality (matching `RistrettoChip::equals`/dalek's
    // `RistrettoPoint::ct_eq`): (sum_x, sum_y) and (vb_x, vb_y) represent the
    // same element iff `sum_x*vb_y == sum_y*vb_x` OR `sum_x*vb_x ==
    // sum_y*vb_y` -- both cross-multiplication conditions are needed (one
    // alone is not sufficient; the *matches* test failed to reject a wrong
    // witness scalar when only the first was checked).
    let x1y2 = &sum_x * vb_y;
    let y1x2 = &sum_y * vb_x;
    let x1x2 = &sum_x * vb_x;
    let y1y2 = &sum_y * vb_y;
    let eq1 = x1y2.is_eq(&y1x2)?;
    let eq2 = x1x2.is_eq(&y1y2)?;
    let ok = eq1 | eq2;
    ok.enforce_equal(&Boolean::constant(true))?;
    Ok(())
}
