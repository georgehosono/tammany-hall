//! Fixed-offset extraction of the ElGamal ciphertext (`u_b`, `v_b`) from a
//! `BallotCastBulletinData::ser()` blob.
//!
//! Every offset below is a compile-time constant pinned down empirically
//! (Stage 0, `tests/stage0_offsets.rs`) by constructing a real
//! `BallotCastBulletinData` with production field formats -- confirmed with
//! the user: `voter_pseudonym = "session_{uuid_v4}"`
//! (`rust/services/src/authentication_service.rs:46`), and
//! `ballot_tracker`/`previous_bb_msg_hash` both hex-encoded 32-byte hashes
//! from `InMemoryBulletinBoard::compute_bulletin_hash`. All three are fixed
//! length in every real instance, so the whole blob -- and every offset in
//! it -- is fixed too; no runtime length-prefix parsing is needed.
//!
//! # Why a fixed-size blob (no separate "is this really a cast bulletin"
//! check beyond the array length + signature)
//!
//! `blob` is a fixed `[_; BLOB_LEN]` array, and `verify::verify_ballot_cast`
//! verifies the DBB's ed25519 signature over *all* `BLOB_LEN` bytes. Since
//! ed25519 is unforgeable, a valid signature over an exact `BLOB_LEN`-byte
//! string proves the DBB actually signed *that specific string* at some
//! point -- and because every variable-length field the DBB ever signs
//! (pseudonyms, trackers, hashes) is fixed-length in this system, a
//! `BallotSubBulletinData` (720 bytes) can never be padded into a
//! `BLOB_LEN`-byte string that still carries a valid DBB signature: the
//! signature was computed over the original 720 bytes specifically, not
//! 720 bytes plus arbitrary padding. So the fixed array length, combined
//! with the signature check, already rules out feeding in a genuinely
//! DBB-signed bulletin of the wrong type -- no separate structural walk
//! needed on top of that.

use halo2_ed25519::halo2_base::{utils::BigPrimeField, AssignedValue, Context};
use halo2_ed25519::halo2_ecc::{ecc::EcPoint, fields::FieldChip};
use halo2_ed25519::ristretto::{ristretto_decode, RistrettoChip, RistrettoPoint};

/// Total length of a real `BallotCastBulletinData::ser()` blob with
/// production-format fields, per Stage 0.
pub const BLOB_LEN: usize = 1044;

/// Byte offset of `ballot.data.ballot_cryptogram.ciphertext.u_b[0]`
/// (`g^w`) within the blob, per Stage 0. Not extracted by
/// [`extract_ciphertext`] -- the `u = m*pk^w` relation this circuit checks
/// (see `verify.rs`) only involves `v_b`; `u_b` would only matter for
/// verifying Naor-Yung's well-formedness proof, which this scheme doesn't
/// do. Kept as a named constant purely as documentation of where it lives,
/// and because Stage 0's harness cross-checks it.
#[allow(dead_code)]
pub const U_B_OFFSET: usize = 312;
/// Byte offset of `ballot.data.ballot_cryptogram.ciphertext.v_b[0]`
/// (`m * pk^w`) within the blob, per Stage 0.
pub const V_B_OFFSET: usize = 360;

/// Witnesses the ristretto255 point encoded at `blob[offset..offset+32]`
/// and constrains it to actually match those bytes -- i.e. `blob[offset..]`
/// is provably the compressed encoding of the returned point, not an
/// independently-witnessed value that merely happens to be nearby.
///
/// Deliberately doesn't call `RistrettoChip::decompress` directly: that
/// method takes native bytes and witnesses *fresh* cells for them, which
/// would sever the link to `blob`'s existing (already
/// signature-verified) cells. This mirrors `decompress`'s own logic --
/// native decode, witness, on-curve check, re-`compress`, constrain equal
/// -- but binds the final equality against `blob`'s existing cells instead.
fn extract_point<F: BigPrimeField>(
    ristretto: &RistrettoChip<F>,
    ctx: &mut Context<F>,
    blob_native: &[u8; BLOB_LEN],
    blob: &[AssignedValue<F>; BLOB_LEN],
    offset: usize,
) -> RistrettoPoint<F> {
    let bytes: [u8; 32] = blob_native[offset..offset + 32].try_into().unwrap();
    let (x_native, y_native) = ristretto_decode(bytes);

    let chip = ristretto.edwards.field_chip;
    let x = chip.load_private(ctx, x_native);
    let y = chip.load_private(ctx, y_native);
    let pt = EcPoint::new(x, y);
    ristretto.edwards.check_on_curve(ctx, &pt);

    let point = RistrettoPoint { inner: pt };
    let re_bytes = ristretto.compress(ctx, &point);
    for i in 0..32 {
        ctx.constrain_equal(&re_bytes[i], &blob[offset + i]);
    }
    point
}

/// Extracts `v_b` -- the ElGamal ciphertext element `m * pk^w` -- from a
/// `BallotCastBulletinData` blob, at the fixed offset above.
///
/// `blob_native` must be the exact same bytes `blob` was witnessed from
/// (the caller's responsibility, same as any other native/witness pairing
/// in this codebase) -- this function only *uses* `blob_native` to compute
/// what to witness; the actual soundness comes from binding against
/// `blob`'s cells in [`extract_point`].
pub fn extract_ciphertext<F: BigPrimeField>(
    ristretto: &RistrettoChip<F>,
    ctx: &mut Context<F>,
    blob_native: &[u8; BLOB_LEN],
    blob: &[AssignedValue<F>; BLOB_LEN],
) -> RistrettoPoint<F> {
    extract_point(ristretto, ctx, blob_native, blob, V_B_OFFSET)
}
