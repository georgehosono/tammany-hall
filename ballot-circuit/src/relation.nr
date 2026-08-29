//! The Ristretto side of the statement: `v_b = message + [w]*election_pubkey`,
//! with `v_b`'s Ristretto encoding at a fixed offset in the signed blob.
//! `election_pubkey` is a `main.nr` public input (~1% more constraints than a
//! constant); `BallotPayout.sol` binds it on-chain.

use bignum::bignum::BigNum;
use bignum::ED25519_Fr as Fr;
use edwards_bignum::CurveTrait;
use edwards_bignum::ed25519::Ed25519;
use edwards_bignum::ScalarField;
use std::static_assert;

use crate::ristretto::ristretto_encode;

/// Checks `v_b = message + [w]*election_pubkey` and that `v_b`'s Ristretto
/// encoding equals `blob[V_B_OFFSET..+32]`. Also returns `w` as a `Field`
/// for `main.nr`'s nullifier.
///
/// `w < ell` is enforced: `w` and `w + ell` give the same `v_b` but a
/// different nullifier, silently breaking double-spend prevention.
/// `V_B_OFFSET` must be compile-time: a prover who could pick it would scan
/// the blob for any decodable window, yielding unlimited nullifiers per blob.
pub fn check_ristretto_relation<let BLOB_LEN: u32, let V_B_OFFSET: u32>(
    blob: [u8; BLOB_LEN],
    w: [u128; 3],
    message: Ed25519,
    election_pubkey: Ed25519,
) -> (bool, Field) {
    // Compile-time bound (V_B_OFFSET is a `let` generic), not a runtime check.
    static_assert(
        V_B_OFFSET + 32 <= BLOB_LEN,
        "V_B_OFFSET + 32 must fit within the blob",
    );

    // Reject the identity: else v_b = message for every w and w is unconstrained.
    assert(!election_pubkey.is_zero());

    let w_fr = Fr::from_limbs(w);
    w_fr.validate_in_field(); // w <= ell (canonical range -- see doc above)

    // Reconstruct w as a Field from its validated 120-bit limbs; ell < the
    // SNARK field modulus, so no wraparound.
    let w_limbs = w_fr.get_limbs();
    let p120: Field = 0x1000000000000000000000000000000; // 2^120
    let w_field =
        (w_limbs[0] as Field) + (w_limbs[1] as Field) * p120 + (w_limbs[2] as Field) * p120 * p120;
    let w_scalar = ScalarField::<64>::from(w_field);

    let v_b_point = message + election_pubkey.mul(w_scalar);
    let v_b_encoded = ristretto_encode(v_b_point);

    let mut relation_ok = true;
    for k in 0..32 {
        relation_ok &= v_b_encoded[k] == blob[V_B_OFFSET + k];
    }
    (relation_ok, w_field)
}
