//! The Ristretto side of the statement: `v_b = message + [w]election_pubkey`,
//! where `v_b`'s canonical Ristretto encoding sits at a fixed byte offset in
//! the signed blob (`cast_blob::V_B_OFFSET` on the Rust side). Ported from
//! the original nargo_test gate-count spike's `check_ristretto_relation`;
//! see `constants.nr` for why `election_pubkey` must be a compile-time
//! constant, never a witness. `message` is the one exception: it's only
//! ever added to a point here, never scalar-multiplied, so unlike
//! `election_pubkey` it costs nothing extra to accept as a public input
//! (`main.nr`'s `message_x`/`message_y`, passed in here already assembled
//! into a point) instead of a circuit constant -- see `constants.nr` for
//! why that's worth doing.

use bignum::ED25519_Fr as Fr;
use bignum::bignum::BigNum;
use edwards_bignum::CurveTrait;
use edwards_bignum::ScalarField;
use edwards_bignum::ed25519::Ed25519;
use std::static_assert;

use crate::constants::hardcoded_q;
use crate::ristretto::ristretto_encode;

/// Checks `v_b = message + [w]election_pubkey` and that `v_b`'s canonical
/// Ristretto encoding equals `blob[V_B_OFFSET..V_B_OFFSET+32]`, for a fixed
/// compile-time `V_B_OFFSET`. Also returns `w` reconstructed as a native
/// `Field` (needed by `main.nr` for the nullifier -- computed once here
/// rather than a second time by the caller).
///
/// `w` is given as raw `ED25519_Fr` limbs and range-checked to `w < ell`:
/// without this, `w` and `w + ell` produce the same `[w]election_pubkey` --
/// hence the same `v_b` and the same blob bytes -- but a different reduced
/// nullifier input, breaking double-spend prevention silently. The curve
/// equation is satisfied either way, so this has to be enforced here, not
/// left to the scalar-mult gadget.
///
/// `V_B_OFFSET` must be a hard compile-time constant, not prover-supplied:
/// a prover free to choose it could scan the blob for any of the many
/// candidate 32-byte windows that happen to decode validly, each yielding a
/// different valid `w` -- unlimited nullifiers from one blob.
pub fn check_ristretto_relation<let BLOB_LEN: u32, let V_B_OFFSET: u32>(
    blob: [u8; BLOB_LEN],
    w: [u128; 3],
    message: Ed25519,
) -> (bool, Field) {
    // V_B_OFFSET is a `let` generic (resolved at compile time), so this
    // bound is enforced at compile time rather than being a runtime check
    // on prover-controlled data.
    static_assert(V_B_OFFSET + 32 <= BLOB_LEN, "V_B_OFFSET + 32 must fit within the blob");

    let election_pubkey = hardcoded_q();
    // election_pubkey must not be the identity, or v_b = message for every w
    // and w would be entirely unconstrained. Both operands are hardcoded
    // constants, so this constant-folds away -- it's here as an explicit,
    // checkable assertion rather than a silent assumption.
    assert(!election_pubkey.is_zero());

    let w_fr = Fr::from_limbs(w);
    w_fr.validate_in_field(); // w <= ell (canonical range -- see doc above)

    // Reconstruct w as a native Field from its now-validated 120-bit limbs.
    // ell is < the native SNARK field's modulus, so there's no wraparound
    // risk in this direct Horner reconstruction (same limbs-to-Field
    // pattern noir-ed25519's own `reduce_wide` uses).
    let w_limbs = w_fr.get_limbs();
    let p120: Field = 0x1000000000000000000000000000000; // 2^120
    let w_field = (w_limbs[0] as Field) + (w_limbs[1] as Field) * p120 + (w_limbs[2] as Field) * p120 * p120;
    let w_scalar = ScalarField::<64>::from(w_field);

    let v_b_point = message + election_pubkey.mul(w_scalar);
    let v_b_encoded = ristretto_encode(v_b_point);

    let mut relation_ok = true;
    for k in 0..32 {
        relation_ok &= v_b_encoded[k] == blob[V_B_OFFSET + k];
    }
    (relation_ok, w_field)
}
