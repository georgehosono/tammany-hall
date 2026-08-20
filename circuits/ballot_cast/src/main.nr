//! Real ballot-cast circuit: proves, via Noir/UltraHonk, that a real
//! ballot-cast bulletin was validly signed by the DBB and encrypts a given
//! candidate's `message` under the election's public key. An earlier
//! halo2-based circuit and an arkworks/Groth16 one both proved the same
//! relation and were removed once this one covered the same ground (see
//! `git log`) -- this is now the sole proving system in this repo.
//!
//! 1. `Ed25519.Verify(dbb_pubkey, blob, sig)` -- the DBB's signature validly
//!    signs the real `BulletinData::ser()` blob (VoteSecure v1.4's unified
//!    bulletin format). `dbb_pubkey` is a *public input*
//!    (`dbb_pubkey_x`/`_y`), not a circuit constant -- see
//!    `BallotPayoutHonk.sol`'s docs for why: this circuit and its verifier
//!    aren't pinned to one election's keys, `BallotPayoutHonk` checks them
//!    against its own constructor-pinned values before ever calling the
//!    verifier. Only the signature (`R`, `s`) is a witness.
//! 2. `blob[0..BALLOT_CAST_PREFIX.len()] == BALLOT_CAST_PREFIX` -- the signed
//!    blob is specifically a `BallotCast` bulletin (VoteSecure's
//!    `BALLOT_CAST_BULLETIN` type-name string, as it appears at the start of
//!    `BulletinData::ser()`'s output), not some other DBB-signed bulletin
//!    type (e.g. `BallotSubmission`) whose bytes happen to also satisfy the
//!    checks below.
//! 3. `v_b = message + [w]election_pubkey`, checked against the blob's
//!    fixed `V_B_OFFSET` (see `relation.nr`). `election_pubkey` is a public
//!    input (`election_pubkey_x`/`_y`), same reasoning as `dbb_pubkey`
//!    above -- checked on-chain, not baked into the circuit. `message` is
//!    the one per-candidate value in this relation: a deployer picks which
//!    candidate a `BallotPayoutHonk` instance pays for by fixing the
//!    `message` it requires at deploy time and checking it against this
//!    public input on-chain -- one compiled circuit and verifying key then
//!    serves every candidate of every election, not just one fixed bundle.
//! 4. `claimer_address` is exposed as a public input but otherwise
//!    unconstrained -- it doesn't need to be: an UltraHonk proof is only
//!    valid for the exact public inputs it was generated against, so a
//!    proof made with one address baked in can't be replayed with another
//!    address's calldata. `BallotPayoutHonk.claimPayout` pays out to
//!    whatever address is present in the verified public inputs (not
//!    `msg.sender`), which is what actually binds the payout -- this input
//!    just carries that address through the proof.
//! 5. Nullifier: `Poseidon2(w)`, also a public output.
//!
//! `sig_ok`, `prefix_ok`, and `relation_ok` are all `assert`ed rather than
//! returned as a bool: a witness that doesn't satisfy the relation must make
//! proving itself fail, not produce a valid proof of `false`.

use bignum::bignum::BigNum;
use bignum::ED25519_Fq as Fq;
use ed25519::ed25519_verify;
use edwards_bignum::ed25519::Ed25519;
use edwards_bignum::ScalarField;
use poseidon::poseidon2::Poseidon2;

mod relation;
mod ristretto;
mod test;

use relation::check_ristretto_relation;

/// Real `BulletinData::ser()` blob length (VoteSecure v1.4 bulletin format:
/// a type-name prefix plus a `BallotCastContents` wrapping the ballot and
/// cast intent, each of which now carries a `VoterAuthorization` token
/// rather than flat voter fields) with production-format fields, measured
/// against `noir-prover/src/bin/gen_witness.ts`'s demo bundle (see that
/// file's fixed field lengths, which this constant depends on).
global BLOB_LEN: u32 = 1320;

/// Byte offset of `ballot.data.ballot_cryptogram.ciphertext.v_b[0]` within
/// the blob, per `gen_witness.ts`'s demo bundle (same measurement).
global V_B_OFFSET: u32 = 458;

/// `BulletinData::ser()`'s leading bytes for a `BALLOT_CAST_BULLETIN`
/// ("BallotCast") type-name string: an 8-byte big-endian length prefix
/// (`LENGTH_BYTES`, `cryptography::utils::serialization::variable`) of the
/// string's byte length (10), followed by its ASCII bytes. Fixed by the
/// library's serialization format and the literal string "BallotCast" --
/// doesn't depend on election params, unlike `BLOB_LEN`/`V_B_OFFSET` above.
global BALLOT_CAST_PREFIX: [u8; 18] =
    [0, 0, 0, 0, 0, 0, 0, 10, 0x42, 0x61, 0x6c, 0x6c, 0x6f, 0x74, 0x43, 0x61, 0x73, 0x74];

fn main(
    sig_point_x: [u128; 3],
    sig_point_y: [u128; 3],
    sig_scalar: Field,
    blob: [u8; BLOB_LEN],
    w: [u128; 3],
    message_x: pub [u128; 3],
    message_y: pub [u128; 3],
    claimer_address: pub Field,
    dbb_pubkey_x: pub [u128; 3],
    dbb_pubkey_y: pub [u128; 3],
    election_pubkey_x: pub [u128; 3],
    election_pubkey_y: pub [u128; 3],
) -> pub Field {
    // `claimer_address` isn't used here -- see the module docs above for why
    // it doesn't need to be. It's still bound into the proof regardless of
    // gate usage (public inputs are part of what UltraHonk verifies against),
    // this just silences the unused-variable warning.
    let _ = claimer_address;
    let pubkey = Ed25519::from((Fq::from_limbs(dbb_pubkey_x), Fq::from_limbs(dbb_pubkey_y)));
    let election_pubkey = Ed25519::from((
        Fq::from_limbs(election_pubkey_x), Fq::from_limbs(election_pubkey_y),
    ));
    let sig_point = Ed25519::from((Fq::from_limbs(sig_point_x), Fq::from_limbs(sig_point_y)));
    let s = ScalarField::<64>::from(sig_scalar);

    let signed_message = BoundedVec::<u8, BLOB_LEN>::from_array(blob);
    let sig_ok = ed25519_verify(pubkey, s, sig_point, signed_message);
    assert(sig_ok);

    let mut prefix_ok = true;
    for k in 0..18 {
        prefix_ok &= blob[k] == BALLOT_CAST_PREFIX[k];
    }
    assert(prefix_ok);

    let message = Ed25519::from((Fq::from_limbs(message_x), Fq::from_limbs(message_y)));
    let (relation_ok, w_field) =
        check_ristretto_relation::<BLOB_LEN, V_B_OFFSET>(blob, w, message, election_pubkey);
    assert(relation_ok);

    Poseidon2::hash([w_field], 1)
}
