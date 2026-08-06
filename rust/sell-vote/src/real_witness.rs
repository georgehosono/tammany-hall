//! Builds a real `BallotCastWitness` from an actual cast ballot on the
//! bulletin board, given its cast tracker and the voter's own ballot
//! randomizer `r_s` -- the "sell your vote" path. Contrast with
//! `demo_witness.rs`, which fabricates an entire fake ballot from scratch;
//! this module proves a real one instead.
//!
//! The tracker identifies *which* real, DBB-signed ballot to fetch (a
//! ballot's `BallotCast` bulletin and its earlier `BallotSubmission`
//! bulletin are hashed and stored under *different* trackers -- see
//! `bulletin_board.rs`'s `append_bulletin`, which hashes each bulletin's own
//! serialized content -- so this must be the *cast* tracker, not the
//! submission tracker shown earlier in the flow). The randomizer is the
//! secret that proves what the ballot's ElGamal ciphertext decrypts to.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::Deserialize;
use votesecure::bulletins::BallotCastBulletin;
use votesecure::cryptography::{VDeserializable, VSerializable};

use crate::arkworks_circuit::BallotCastWitness;
use crate::cast_blob::BLOB_LEN;
use crate::demo_witness::ElectionParams;

/// Mirrors `common::messages::BulletinResponse`'s wire shape exactly (a
/// plain externally-tagged enum, same variant names) without depending on
/// `common` itself, which pulls in `wasm_bindgen` for its error type --
/// unnecessary coupling for this native, non-wasm binary.
// The other two variants' payloads exist only to match the wire shape;
// only `BallotCast`'s is ever read.
#[derive(Deserialize)]
#[allow(dead_code)]
enum BulletinResponse {
    BallotSubmission(String),
    VoterAuthorization(String),
    BallotCast(String),
}

#[derive(Debug)]
pub enum RealWitnessError {
    Http(String),
    NotFound(String),
    WrongBulletinKind,
    Decode(String),
}

impl std::fmt::Display for RealWitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RealWitnessError::Http(e) => write!(f, "fetching bulletin: {e}"),
            RealWitnessError::NotFound(t) => write!(f, "no bulletin found for tracker {t}"),
            RealWitnessError::WrongBulletinKind => {
                write!(f, "tracker refers to a bulletin that isn't a cast ballot -- use the *cast* tracker (from casting), not the submission tracker")
            }
            RealWitnessError::Decode(e) => write!(f, "decoding real ballot data: {e}"),
        }
    }
}

/// The real cast ballot's *public* fields -- its blob and the DBB's
/// signature over it, both already visible to anyone who queries the
/// bulletin board. Deliberately excludes anything derived from the voter's
/// randomizer: this is also used by the Noir browser-proving path
/// (`noir-witness` HTTP route), which must never see `r_s` at all -- it's
/// the one genuinely secret value in this relation, and the whole point of
/// proving in the browser is that it never has to leave the browser.
pub struct RealBulletin {
    pub blob: [u8; BLOB_LEN],
    pub dbb_signature_bytes: [u8; 64],
}

/// Fetches and decodes the real `BallotCast` bulletin for `cast_tracker`
/// from `services` -- no randomizer needed, since both fields returned are
/// already public.
pub async fn fetch_real_bulletin(services_url: &str, cast_tracker: &str) -> Result<RealBulletin, RealWitnessError> {
    let url = format!("{services_url}/ballotbox/bulletin/{cast_tracker}");
    let resp = reqwest::get(&url).await.map_err(|e| RealWitnessError::Http(e.to_string()))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(RealWitnessError::NotFound(cast_tracker.to_string()));
    }
    if !resp.status().is_success() {
        return Err(RealWitnessError::Http(format!("HTTP {}", resp.status())));
    }
    let bulletin_resp: BulletinResponse =
        resp.json().await.map_err(|e| RealWitnessError::Decode(format!("parsing response JSON: {e}")))?;
    let BulletinResponse::BallotCast(b64) = bulletin_resp else {
        return Err(RealWitnessError::WrongBulletinKind);
    };

    let bytes = B64.decode(&b64).map_err(|e| RealWitnessError::Decode(format!("base64: {e}")))?;
    let bc: BallotCastBulletin =
        VDeserializable::deser(&bytes).map_err(|e| RealWitnessError::Decode(format!("BallotCastBulletin: {e:?}")))?;

    let blob_vec = bc.data.ser();
    let blob: [u8; BLOB_LEN] = blob_vec
        .try_into()
        .map_err(|v: Vec<u8>| RealWitnessError::Decode(format!("blob length {} != {BLOB_LEN}", v.len())))?;

    let sig_bytes = hex::decode(&bc.signature).map_err(|e| RealWitnessError::Decode(format!("signature hex: {e}")))?;
    let dbb_signature_bytes: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|v: Vec<u8>| RealWitnessError::Decode(format!("signature length {} != 64", v.len())))?;

    Ok(RealBulletin { blob, dbb_signature_bytes })
}

/// Fetches the real `BallotCast` bulletin for `cast_tracker` from `services`
/// and combines it with the voter-supplied `randomizer_b64` (`r_s`) to build
/// a real witness for the arkworks/Groth16 path. `election`'s baked-*constant*
/// fields (DBB verifying key, message, election pubkey) are trusted as-is --
/// they're the same fixed values the running `services` process and the
/// deployed circuit both use (see `services/src/main.rs`, which constructs
/// its DBB signing key from this exact same `demo_election_params()`), so
/// there's no need to also fetch `/authority/election` just to re-derive them.
pub async fn fetch_real_ballot_witness(
    services_url: &str,
    cast_tracker: &str,
    randomizer_b64: &str,
    election: &ElectionParams,
) -> Result<BallotCastWitness, RealWitnessError> {
    let bulletin = fetch_real_bulletin(services_url, cast_tracker).await?;

    let w_vec = B64.decode(randomizer_b64).map_err(|e| RealWitnessError::Decode(format!("randomizer base64: {e}")))?;
    let w_bytes: [u8; 32] = w_vec
        .try_into()
        .map_err(|v: Vec<u8>| RealWitnessError::Decode(format!("randomizer length {} != 32", v.len())))?;

    Ok(BallotCastWitness {
        dbb_verifying_key_bytes: election.dbb_verifying_key_bytes(),
        dbb_signature_bytes: bulletin.dbb_signature_bytes,
        message_bytes: election.message_bytes(),
        election_pubkey_bytes: election.election_pubkey_bytes(),
        blob: bulletin.blob,
        w_bytes,
    })
}
