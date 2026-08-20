//! Cross-checks for `ristretto_encode` against an independent Python
//! reference translation of RFC 9496 §4.3.2, and structural tests of
//! `check_ristretto_relation` against this file's own placeholder
//! `election_pubkey` (`[3]B`) and placeholder `message` (`[2]B`) -- both
//! `main.nr` public inputs now, not circuit constants (see `relation.nr`'s
//! module docs) -- these are NOT the real demo election's values, just
//! enough to exercise the circuit's logic.

use bignum::bignum::BigNum;
use bignum::ED25519_Fq as Fq;
use edwards_bignum::CurveTrait;
use edwards_bignum::ed25519::Ed25519;
use edwards_bignum::ScalarField;

use crate::relation::check_ristretto_relation;
use crate::ristretto::ristretto_encode;

// 7 * B (B = the standard edwards25519 basepoint), computed independently in
// Python and cross-checked there against `nargo`'s own point arithmetic
// convention (affine (x, y), 3x120-bit limbs).
fn seven_b() -> Ed25519 {
    Ed25519::from((
        Fq::from_limbs([0xe809f3bbf1ce955855981af50e4107, 0x8685fcf4bd4ee9e3ee194b1d810783, 0x1456]),
        Fq::from_limbs([0x882b46f7abf23d12c4c4b59f4062b8, 0x63e32b47d52f87ce6468dd36ad41f0, 0x31c5]),
    ))
}

// A genuine nonzero order-4 point: T = [L] * P0 for an arbitrary P0 not in
// the prime-order subgroup, where L is the prime subgroup order. Adding it
// to any point moves to a different representative of the same Ristretto
// group element -- encode() must be blind to this, which is the entire
// reason Ristretto exists instead of raw Edwards compression.
fn torsion_point() -> Ed25519 {
    Ed25519::from((
        Fq::from_limbs([0xbce7f952d01b873b11e4d8b5f15f3d, 0xdb7fb03e20f4d4b2ff66c2042858d0, 0x547c]),
        Fq::zero(),
    ))
}

fn expected_encoding_of_seven_b() -> [u8; 32] {
    [
        68, 245, 53, 32, 146, 110, 200, 31, 189, 90, 56, 120, 69, 190, 183, 223, 133, 169, 106, 36,
        236, 225, 135, 56, 189, 207, 166, 167, 130, 42, 23, 109,
    ]
}

#[test]
fn test_encode_matches_reference() {
    let encoded = ristretto_encode(seven_b());
    assert(encoded == expected_encoding_of_seven_b());
}

#[test]
fn test_encode_derived_via_scalar_mul_matches() {
    let seven = ScalarField::<64>::from(7);
    let point = Ed25519::one().mul(seven);
    let encoded = ristretto_encode(point);
    assert(encoded == expected_encoding_of_seven_b());
}

#[test]
fn test_encode_is_torsion_invariant() {
    let p = seven_b();
    let shifted = p + torsion_point();
    assert(ristretto_encode(p) == ristretto_encode(shifted));
}

// w such that v_b = message + [w]election_pubkey, for the placeholder
// constants (message = [2]B, election_pubkey = [3]B) and v_b's
// independently-computed canonical encoding -- all from the same Python
// reference used elsewhere in this file.
fn test_w() -> [u128; 3] {
    [0xa2b3c4d5e6f708192a3b4c5d6e7f80, 0xb3c4d5e6f708192a3b4c5d6e7f8091, 0x1a2]
}

fn test_w_plus_group_order() -> [u128; 3] {
    [0x81ada378de93de713c9e66ba64536d, 0xb3c4d5e6f708192a3b4c5d6e7f80a6, 0x11a2]
}

fn expected_v_b_encoding() -> [u8; 32] {
    [
        250, 10, 150, 110, 147, 91, 233, 23, 234, 173, 217, 221, 45, 82, 235, 225, 74, 74, 48, 21,
        223, 117, 54, 106, 142, 16, 0, 2, 48, 0, 169, 24,
    ]
}

// `[2]B` -- the placeholder `message` these tests check against.
fn demo_message() -> Ed25519 {
    Ed25519::one().mul(ScalarField::<64>::from(2))
}

// `[3]B` -- the placeholder `election_pubkey` these tests check against
// (formerly `constants.nr`'s `hardcoded_q`, before `election_pubkey` became
// a `main.nr` public input; see `relation.nr`'s module docs).
fn demo_election_pubkey() -> Ed25519 {
    Ed25519::one().mul(ScalarField::<64>::from(3))
}

#[test]
fn test_ristretto_relation_holds_for_correct_w() {
    let blob: [u8; 32] = expected_v_b_encoding();
    let (ok, _) =
        check_ristretto_relation::<32, 0>(blob, test_w(), demo_message(), demo_election_pubkey());
    assert(ok);
}

#[test]
fn test_ristretto_relation_rejects_wrong_w() {
    let blob: [u8; 32] = expected_v_b_encoding();
    let mut wrong_w = test_w();
    wrong_w[0] += 1;
    let (ok, _) =
        check_ristretto_relation::<32, 0>(blob, wrong_w, demo_message(), demo_election_pubkey());
    assert(!ok);
}

#[test(should_fail)]
fn test_w_must_be_less_than_group_order() {
    // w and w + ell produce the same [w]election_pubkey (hence the same
    // v_b), but this must still be rejected outright by the range check
    // rather than silently accepted with a different reduced value --
    // otherwise it's a second, distinct valid witness for the same blob,
    // i.e. a second nullifier for what should be one.
    let blob: [u8; 32] = expected_v_b_encoding();
    let (_, _) = check_ristretto_relation::<32, 0>(
        blob,
        test_w_plus_group_order(),
        demo_message(),
        demo_election_pubkey(),
    );
}

#[test]
fn test_ristretto_relation_returns_w_as_field() {
    let blob: [u8; 32] = expected_v_b_encoding();
    let (ok, w_field) =
        check_ristretto_relation::<32, 0>(blob, test_w(), demo_message(), demo_election_pubkey());
    assert(ok);
    assert(w_field != 0);
}
