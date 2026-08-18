//! Real ballot-cast circuit: proves, via Noir/UltraHonk, that a real
//! ballot-cast bulletin was validly signed by the DBB and encrypts a given
//! candidate's `message` under the election's public key. An earlier
//! halo2-based circuit and an arkworks/Groth16 one both proved the same
//! relation and were removed once this one covered the same ground (see
//! `git log`) -- this is now the sole proving system in this repo.
//!
//! 1. `Ed25519.Verify(dbb_pubkey, blob, sig)` -- the DBB's signature validly
//!    signs the real `BulletinData::ser()` blob (VoteSecure v1.4's unified
//!    bulletin format). `dbb_pubkey` is
//!    a circuit *constant* (see `constants.nr`); only the signature (`R`,
//!    `s`) is a witness.
//! 2. `v_b = message + [w]election_pubkey`, checked against the blob's
//!    fixed `V_B_OFFSET` (see `relation.nr`). `election_pubkey` is a
//!    circuit constant; `message` is a *public input* (`message_x`/`_y`) --
//!    the one per-candidate value in this relation, and cheap to expose
//!    this way since it's never scalar-multiplied (see `constants.nr`).
//!    A deployer picks which candidate a `BallotPayoutHonk` instance pays
//!    for by fixing the `message` it requires at deploy time and checking
//!    it against this public input on-chain -- one compiled circuit and
//!    verifying key then serves every candidate in the election, not just
//!    one fixed bundle.
//! 3. Nullifier: `Poseidon2(w)`, also a public output.
//!
//! Both `sig_ok` and `relation_ok` are `assert`ed rather than returned as a
//! bool: a witness that doesn't satisfy the relation must make proving
//! itself fail, not produce a valid proof of `false`.

use bignum::ED25519_Fq as Fq;
use bignum::bignum::BigNum;
use ed25519::ed25519_verify;
use edwards_bignum::ScalarField;
use edwards_bignum::ed25519::Ed25519;
use poseidon::poseidon2::Poseidon2;

mod constants;
mod relation;
mod ristretto;
mod test;

use constants::hardcoded_dbb_pubkey;
use relation::check_ristretto_relation;

/// Real `BulletinData::ser()` blob length (VoteSecure v1.4 bulletin format:
/// a type-name prefix plus a `BallotCastContents` wrapping the ballot and
/// cast intent, each of which now carries a `VoterAuthorization` token
/// rather than flat voter fields) with production-format fields, per
/// `noir-witness-dump`'s `demo_witness::BLOB_LEN` (Rust side, measured).
global BLOB_LEN: u32 = 1320;

/// Byte offset of `ballot.data.ballot_cryptogram.ciphertext.v_b[0]` within
/// the blob, per `noir-witness-dump`'s measurement (see `demo_witness.rs`).
global V_B_OFFSET: u32 = 458;

fn main(
    sig_point_x: [u128; 3],
    sig_point_y: [u128; 3],
    sig_scalar: Field,
    blob: [u8; BLOB_LEN],
    w: [u128; 3],
    message_x: pub [u128; 3],
    message_y: pub [u128; 3],
) -> pub Field {
    let pubkey = hardcoded_dbb_pubkey();
    let sig_point = Ed25519::from((Fq::from_limbs(sig_point_x), Fq::from_limbs(sig_point_y)));
    let s = ScalarField::<64>::from(sig_scalar);

    let mut signed_message: BoundedVec<u8, BLOB_LEN> = BoundedVec::new();
    signed_message.extend_from_array(blob);
    let sig_ok = ed25519_verify(pubkey, s, sig_point, signed_message);
    assert(sig_ok);

    let message = Ed25519::from((Fq::from_limbs(message_x), Fq::from_limbs(message_y)));
    let (relation_ok, w_field) = check_ristretto_relation::<BLOB_LEN, V_B_OFFSET>(blob, w, message);
    assert(relation_ok);

    Poseidon2::hash([w_field], 1)
}
