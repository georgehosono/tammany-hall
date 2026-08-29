//! Ballot-cast circuit (Noir/UltraHonk), the repo's only proving system.
//! Proves, without revealing the randomizer `w` or which ballot:
//!
//! 1. Ed25519.Verify(dbb_pubkey, blob, sig): the DBB signed `blob`, the real
//!    `BulletinData::ser()` bytes (VoteSecure v1.4). Only `sig` is a witness.
//! 2. `blob` starts with BALLOT_CAST_PREFIX: it's a `BallotCast` bulletin,
//!    not another DBB-signed type whose bytes might also pass (3).
//! 3. v_b = message + [w]*election_pubkey, at the blob's `V_B_OFFSET` (see
//!    `relation.nr`). `message` selects the candidate.
//! 4. Returns the nullifier Poseidon2(w).
//!
//! `dbb_pubkey`, `election_pubkey`, `message`, `claimer_address` are public
//! inputs, not constants -- `BallotPayout.sol` binds them on-chain. Every
//! check is `assert`ed, so a bad witness fails proving rather than proving `false`.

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

/// Length of the real `BulletinData::ser()` blob (VoteSecure v1.4), measured
/// against `circuit-toolchain/src/bin/gen_witness.ts`'s demo bundle.
global BLOB_LEN: u32 = 1320;

/// Byte offset of the ciphertext `v_b[0]` within the blob, same measurement.
global V_B_OFFSET: u32 = 458;

/// `BulletinData::ser()`'s leading bytes for the "BallotCast" type name: an
/// 8-byte big-endian length prefix (10) then the ASCII bytes. Format-fixed,
/// independent of election params (unlike `BLOB_LEN`/`V_B_OFFSET`).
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
    // Unused in-gate (see module docs); still bound as a public input. Read
    // to silence the unused-variable warning.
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
