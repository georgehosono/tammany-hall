//! Stage 0 (per the plan): construct *real* `BallotCastBulletinData` and
//! `BallotSubBulletinData` instances using actual `votesecure` types, with
//! field values matching real production formats (confirmed with the user:
//! `voter_pseudonym = "session_{uuid_v4}"`, from
//! `rust/services/src/authentication_service.rs:46`; `ballot_tracker` and
//! `previous_bb_msg_hash` are both hex-encoded 32-byte hashes from
//! `InMemoryBulletinBoard::compute_bulletin_hash`) -- and empirically
//! record the exact byte offsets/lengths `cast_blob.rs` needs, rather than
//! hand-deriving them from reading the serialization macro's source (which
//! turns out to nest an extra length header inside `String`'s own `ser()`
//! on top of the per-field header every struct field gets -- exactly the
//! kind of subtlety this empirical approach is meant to avoid getting
//! wrong by hand).

use votesecure::bulletins::{BallotCastBulletinData, BallotSubBulletinData};
use votesecure::cryptography::{
    generate_signature_keypair, sign_data, BallotCryptogram, Context, CryptographyContext,
    ElectionKeyPair, VSerializable, BALLOT_CIPHERTEXT_WIDTH,
};
use votesecure::elections::string_to_election_hash;
use votesecure::messages::{CastReqMsg, CastReqMsgData, SignedBallotMsg, SignedBallotMsgData};
use vs_cryptography::traits::groups::{CryptographicGroup, GroupScalar};

/// `"session_{uuid_v4}"`, matching `authentication_service.rs`'s
/// `create_session`: `format!("session_{id}")` with `Uuid::new_v4()`
/// (hyphenated form, 36 chars) -- always 8 + 36 = 44 ASCII bytes.
fn real_voter_pseudonym() -> String {
    format!("session_{}", uuid::Uuid::new_v4())
}

/// A hex-encoded 32-byte hash, matching `compute_bulletin_hash`'s output
/// format (`hex::encode` of a 256-bit hash) -- always 64 ASCII bytes.
/// Content doesn't matter for offset-finding, only length, so a
/// deterministic placeholder hash is fine here.
fn real_hash_string(tag: u8) -> String {
    hex::encode([tag; 32])
}

#[test]
fn print_ballot_cast_bulletin_data_offsets() {
    assert_eq!(BALLOT_CIPHERTEXT_WIDTH, 1, "plan assumed W=1; re-check cast_blob.rs if this fails");

    let election_hash = string_to_election_hash("stage0-election");
    let pseudonym = real_voter_pseudonym();
    assert_eq!(pseudonym.len(), 44, "voter_pseudonym format assumption");

    // A real Naor-Yung keypair and a real ElGamal encryption of a known
    // message under a known randomizer `w` -- exactly the witness/relation
    // `verify_ballot_cast` will need later, not just dummy bytes.
    let keypair: ElectionKeyPair = ElectionKeyPair::generate(b"stage0-election-context").unwrap();
    let message = [<CryptographyContext as Context>::G::generator()];
    let w = <<CryptographyContext as Context>::Scalar as GroupScalar>::random(
        &mut <CryptographyContext as Context>::get_rng(),
    );
    let ciphertext = keypair
        .pkey
        .encrypt_with_r(&message, &[w], b"stage0-encryption-context")
        .unwrap();
    let u_b_bytes = ciphertext.u_b[0].ser();
    let v_b_bytes = ciphertext.v_b[0].ser();
    assert_eq!(u_b_bytes.len(), 32, "expected a 32-byte compressed Ristretto element");
    assert_eq!(v_b_bytes.len(), 32, "expected a 32-byte compressed Ristretto element");

    let ballot_cryptogram = BallotCryptogram { ballot_style: 1, ciphertext };

    let (voter_sk, voter_vk) = generate_signature_keypair();
    let signed_ballot_data = SignedBallotMsgData {
        election_hash,
        voter_pseudonym: pseudonym.clone(),
        voter_verifying_key: voter_vk,
        ballot_style: 1,
        ballot_cryptogram,
    };
    let ballot = SignedBallotMsg {
        signature: sign_data(&signed_ballot_data.ser(), &voter_sk),
        data: signed_ballot_data,
    };

    let ballot_tracker = real_hash_string(0xAB);
    assert_eq!(ballot_tracker.len(), 64, "ballot_tracker format assumption");
    let cast_intent_data = CastReqMsgData {
        election_hash,
        voter_pseudonym: pseudonym.clone(),
        voter_verifying_key: voter_vk,
        ballot_tracker,
    };
    let cast_intent = CastReqMsg {
        signature: sign_data(&cast_intent_data.ser(), &voter_sk),
        data: cast_intent_data,
    };

    let previous_bb_msg_hash = real_hash_string(0xCD);
    assert_eq!(previous_bb_msg_hash.len(), 64, "previous_bb_msg_hash format assumption");

    let cast_data = BallotCastBulletinData {
        election_hash,
        timestamp: 1_700_000_000u64,
        ballot: ballot.clone(),
        cast_intent,
        previous_bb_msg_hash: previous_bb_msg_hash.clone(),
    };
    let cast_bytes = cast_data.ser();

    let sub_data = BallotSubBulletinData {
        election_hash,
        timestamp: 1_700_000_000u64,
        ballot,
        previous_bb_msg_hash,
    };
    let sub_bytes = sub_data.ser();

    let u_b_offset = cast_bytes
        .windows(32)
        .position(|w| w == u_b_bytes.as_slice())
        .expect("u_b bytes should appear verbatim somewhere in the serialized blob");
    let v_b_offset = cast_bytes
        .windows(32)
        .position(|w| w == v_b_bytes.as_slice())
        .expect("v_b bytes should appear verbatim somewhere in the serialized blob");

    println!("=== Stage 0 offsets (real production field formats) ===");
    println!("BALLOT_CIPHERTEXT_WIDTH = {BALLOT_CIPHERTEXT_WIDTH}");
    println!("BallotCastBulletinData total len = {}", cast_bytes.len());
    println!("BallotSubBulletinData total len = {}", sub_bytes.len());
    println!("u_b offset within BallotCastBulletinData bytes = {u_b_offset}");
    println!("v_b offset within BallotCastBulletinData bytes = {v_b_offset}");
    println!("v_b - u_b = {}", v_b_offset as i64 - u_b_offset as i64);

    assert_ne!(
        cast_bytes.len(),
        sub_bytes.len(),
        "lengths must differ for the blob_len equality check to discriminate bulletin types"
    );

    // Sanity check: BallotSubBulletinData's prefix, up through the shared
    // `ballot` field, must byte-for-byte match BallotCastBulletinData's --
    // both structs share the same fields up to that point, so the fixed
    // offsets found above should be identical whichever bulletin type is
    // actually being parsed (relevant once cast_blob.rs also needs to
    // locate u_b/v_b to decide whether decompression even looks sane before
    // the length check runs).
    let shared_len = u_b_offset + 32 + 8; // through end of v_b's field
    assert_eq!(
        cast_bytes[..shared_len.min(cast_bytes.len())],
        sub_bytes[..shared_len.min(sub_bytes.len())],
        "BallotCast/Sub bulletins should share identical prefix bytes up to ballot_cryptogram"
    );
}
