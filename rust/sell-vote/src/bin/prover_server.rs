//! Standalone HTTP server for real halo2 proving: `POST /prove` runs
//! `crate::prove` against a fresh demo ballot-cast bundle and returns
//! `{ nullifier, proof }`, ready to pass directly as
//! `claimPayout(nullifier, proof)`'s two arguments -- not the raw
//! `[nullifier][proof]` calldata blob `prove()` itself returns, so callers
//! never have to know about (or risk forgetting) that internal offset-32
//! split. Deliberately
//! its own process rather than a route on `services` -- proving is
//! CPU-bound circuit work with nothing to do with VoteSecure's own
//! authority/ballotbox/authentication protocol, and bundling it into that
//! crate would tie an unrelated dependency (the whole halo2 proving stack)
//! to it. This server has no other routes to protect from proving's CPU
//! usage -- `/prove` is the only thing it does -- so unlike an earlier
//! design that ran proving as one route among several in `services`, there
//! is nothing here for a rayon thread-pool cap to protect: OS-level
//! scheduling between this process and others (anvil, `services`, the
//! frontend dev server) already handles fairness. Capping it anyway was
//! tried and produced a real bug: `gen_evm_proof_shplonk`'s own
//! self-verification (`assertion failed: accept` in
//! snark-verifier-sdk-0.2.6/src/evm.rs) failed reproducibly with rayon's
//! global pool capped to a non-default (`num_cpus - 2`) thread count on
//! this machine, while the uncapped default thread count worked
//! reliably -- some parallel routine here (MSM/FFT, most likely) isn't
//! safe under an arbitrary thread count. Left uncapped deliberately.
//!
//! No request body -- this demo has no live bulletin board to pull a real
//! voter's cast ballot from (see `demo_witness.rs`), so every call proves
//! a freshly synthesized-but-real bundle instead (fresh `w`/pseudonym each
//! time, so repeated calls yield distinct nullifiers rather than always
//! colliding on `AlreadyClaimed`).
//!
//! Run with: cargo run --release --bin prover_server
//! Or: PORT=3002 cargo run --release --bin prover_server

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use sell_vote::demo_witness::{ElectionParams, build_demo_bundle, demo_election_params};
use sell_vote::deploy::BallotCastWitness;
use sell_vote::prove::{ProvingContext, prove, setup};
use serde::Serialize;
use tower_http::cors::CorsLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

struct ProverInner {
    ctx: ProvingContext,
    election: ElectionParams,
}

#[derive(Clone)]
struct ProverState(Arc<ProverInner>);

#[derive(Serialize)]
struct ProveResponse {
    nullifier: String,
    proof: String,
}

async fn prove_handler(State(state): State<ProverState>) -> Result<Json<ProveResponse>, ApiError> {
    // `calldata` is `prove()`'s raw `[nullifier: 32 bytes][proof bytes]`
    // encoding -- split it here so the response's `proof` field is exactly
    // `claimPayout`'s second argument, never the whole blob.
    let (_nullifier, calldata) = tokio::task::spawn_blocking(move || {
        let bundle = build_demo_bundle(&state.0.election);
        let witness = BallotCastWitness::from(&bundle);
        prove(&state.0.ctx, &witness)
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("proving task panicked: {e}")))?;

    Ok(Json(ProveResponse {
        nullifier: format!("0x{}", hex::encode(&calldata[..32])),
        proof: format!("0x{}", hex::encode(&calldata[32..])),
    }))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "prover_server=info".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let election = demo_election_params();

    tracing::info!("Running local setup (SRS load + keygen)...");
    let ctx = setup(&election);
    let state = ProverState(Arc::new(ProverInner { ctx, election }));

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3002);

    let app = Router::new()
        .route("/prove", post(prove_handler))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("Prover server listening on :{port}");
    axum::serve(listener, app).await.unwrap();
}
