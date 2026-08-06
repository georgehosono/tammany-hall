//! Fixed offsets within a `BallotCastBulletinData::ser()` blob.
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
//! `blob` is a fixed `[_; BLOB_LEN]` array, and the ballot-cast circuit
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

/// Total length of a real `BallotCastBulletinData::ser()` blob with
/// production-format fields, per Stage 0.
pub const BLOB_LEN: usize = 1044;

/// Byte offset of `ballot.data.ballot_cryptogram.ciphertext.u_b[0]`
/// (`g^w`) within the blob, per Stage 0. Not used by the circuit -- the
/// `v_b = m*pk^w` relation it checks only involves `v_b`; `u_b` would only
/// matter for verifying Naor-Yung's well-formedness proof, which this
/// scheme doesn't do. Kept as a named constant purely as documentation of
/// where it lives, and because Stage 0's harness cross-checks it.
#[allow(dead_code)]
pub const U_B_OFFSET: usize = 312;
/// Byte offset of `ballot.data.ballot_cryptogram.ciphertext.v_b[0]`
/// (`m * pk^w`) within the blob, per Stage 0.
pub const V_B_OFFSET: usize = 360;
