//! Server-side proving: `POST /prove` runs the real halo2 prover
//! (`sell_vote_circuit::prove`) against a fresh demo ballot-cast bundle and
//! returns the nullifier and `BallotPayout.claimPayout` calldata as JSON.
//! No request body -- this demo has no live bulletin board to pull a real
//! voter's cast ballot from (see `demo_witness.rs`), so every call proves
//! a freshly synthesized-but-real bundle instead (fresh `w`/pseudonym each
//! time, so repeated calls yield distinct nullifiers rather than always
//! colliding on `AlreadyClaimed`).
//!
//! Proving takes ~65-70s and is CPU-heavy; the handler runs it on
//! `spawn_blocking` so it doesn't block tokio's async scheduling loop, and
//! `main.rs` caps rayon's global thread pool at startup so it doesn't
//! starve tokio's worker threads of real CPU time for that whole window
//! (see `main.rs`'s comment on `build_global` for why `spawn_blocking`
//! alone isn't sufficient).

use std::sync::Arc;

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use sell_vote_circuit::demo_witness::{ElectionParams, build_demo_bundle};
use sell_vote_circuit::deploy::BallotCastWitness;
use sell_vote_circuit::prove::{ProvingContext, prove};
use serde::Serialize;

use crate::ApiError;

struct ProverInner {
    ctx: ProvingContext,
    election: ElectionParams,
}

#[derive(Clone)]
pub struct ProverState(Arc<ProverInner>);

impl ProverState {
    pub fn new(ctx: ProvingContext, election: ElectionParams) -> Self {
        ProverState(Arc::new(ProverInner { ctx, election }))
    }
}

#[derive(Serialize)]
struct ProveResponse {
    nullifier: String,
    calldata: String,
}

async fn prove_handler(State(state): State<ProverState>) -> Result<Json<ProveResponse>, ApiError> {
    // `_nullifier` (the `Fr` value) is dropped in favor of slicing
    // `calldata` below -- its first 32 bytes are the same nullifier's
    // big-endian EVM encoding (see `prove()`'s docs), avoiding a second,
    // possibly-inconsistent encoding of the same value.
    let (_nullifier, calldata) = tokio::task::spawn_blocking(move || {
        let bundle = build_demo_bundle(&state.0.election);
        let witness = BallotCastWitness::from(&bundle);
        prove(&state.0.ctx, &witness)
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("proving task panicked: {e}")))?;

    Ok(Json(ProveResponse {
        nullifier: format!("0x{}", hex::encode(&calldata[..32])),
        calldata: format!("0x{}", hex::encode(&calldata)),
    }))
}

pub fn router(state: ProverState) -> Router {
    Router::new()
        .route("/", post(prove_handler))
        .with_state(state)
}
