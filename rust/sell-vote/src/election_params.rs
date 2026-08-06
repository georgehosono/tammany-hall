//! Turns a real election spec (fetched from `services`' `/authority/election`)
//! plus a chosen candidate id into the same [`ElectionParams`] shape
//! `demo_witness::demo_election_params` fabricates -- the real counterpart
//! used by the deploy-contract flow and by `prover_server`'s per-candidate
//! Groth16 setup, instead of the fixed demo constants.
//!
//! # The real candidate -> message-point encoding
//!
//! A cast ballot's `v_b = m + w*pk` (see `cast_blob.rs`) encrypts `m`, a
//! single Ristretto point produced by `votesecure::cryptography::encode_ballot`
//! from the voter's whole serialized `Ballot { ballot_style, rank }` (26
//! padded bytes, fitting in exactly one point --
//! `BALLOT_CIPHERTEXT_WIDTH == 1` for this size). `rank` is the chosen
//! candidate's index in `Election.candidates`
//! (`Election::candidate_id_to_ballot`). This is a deterministic function of
//! the candidate alone (no per-encryption randomness), so it can be
//! recomputed here exactly, off-chain, without needing a live encryption to
//! have ever happened for that candidate.
//!
//! `pk` is specifically `election_public_key.pk_b` -- the Naor-Yung public
//! key's "b" half, per `cryptography::decrypt_ballot`'s
//! `EGPublicKey::new(election_public_key.pk_b)` (this circuit only checks
//! `v_b`, never `pk_a`/the well-formedness proof).

use common::election::Election as RealElection;
use votesecure::cryptography::{encode_ballot, SelectionElement};

use crate::demo_witness::ElectionParams;

#[derive(Debug)]
pub enum FetchElectionError {
    Http(String),
    Decode(String),
}

impl std::fmt::Display for FetchElectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FetchElectionError::Http(e) => write!(f, "fetching election spec: {e}"),
            FetchElectionError::Decode(e) => write!(f, "decoding election spec: {e}"),
        }
    }
}

impl std::error::Error for FetchElectionError {}

pub async fn fetch_election(services_url: &str) -> Result<RealElection, FetchElectionError> {
    let url = format!("{services_url}/authority/election");
    let resp = reqwest::get(&url).await.map_err(|e| FetchElectionError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(FetchElectionError::Http(format!("HTTP {}", resp.status())));
    }
    resp.json::<RealElection>().await.map_err(|e| FetchElectionError::Decode(e.to_string()))
}

#[derive(Debug)]
pub enum CandidateParamsError {
    UnknownCandidate(String),
    Encoding(String),
}

impl std::fmt::Display for CandidateParamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CandidateParamsError::UnknownCandidate(e) => write!(f, "{e}"),
            CandidateParamsError::Encoding(e) => write!(f, "encoding candidate as a ballot: {e}"),
        }
    }
}

impl std::error::Error for CandidateParamsError {}

/// Computes the real [`ElectionParams`] a `BallotPayout` deployment for
/// `candidate_id` needs: the real DBB verifying key, the real election
/// public key's `pk_b`, and `candidate_id`'s real message point.
pub fn election_params_for_candidate(
    election: &RealElection,
    candidate_id: &str,
) -> Result<ElectionParams, CandidateParamsError> {
    let ballot = election
        .candidate_id_to_ballot(candidate_id)
        .map_err(CandidateParamsError::UnknownCandidate)?;
    let elements: [SelectionElement; 1] =
        encode_ballot(&ballot).map_err(|e| CandidateParamsError::Encoding(format!("{e:?}")))?;

    Ok(ElectionParams {
        dbb_verifying_key: election.dbb_verifying_key,
        message: elements[0],
        election_pubkey: election.election_public_key.pk_b,
    })
}
