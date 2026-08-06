//! Standalone HTTP server for real arkworks/Groth16 proving: `POST /prove`
//! runs `crate::arkworks_prove` against a fresh demo ballot-cast bundle and
//! returns `{ nullifier, a, b, c }`, ready to pass directly as
//! `claimPayout`'s four arguments -- a structured response, not an opaque
//! blob (see the migration plan on why: the original halo2 calldata-shape
//! bug this avoids). Deliberately its own process rather than a route on
//! `services` -- proving is CPU-bound circuit work with nothing to do with
//! VoteSecure's own authority/ballotbox/authentication protocol, and
//! bundling it into that crate would tie an unrelated dependency (the whole
//! arkworks/Groth16 proving stack) to it. `ark-groth16`'s `parallel`
//! feature is intentionally left disabled workspace-wide (see
//! `Cargo.toml`'s comment) so the exact same proving code stays
//! wasm32-buildable -- this server therefore runs proving single-threaded,
//! same cost as measured in the migration plan (~1 minute/proof once the
//! proving key is cached).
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
use sell_vote::arkworks_circuit::BallotCastWitness;
use sell_vote::arkworks_prove::{ProveOutput, ProvingContext, load, prove_to_output};
use sell_vote::demo_witness::{ElectionParams, build_demo_bundle, demo_election_params};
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

/// `{nullifier, a, b, c}`, exactly `BallotPayout.claimPayout`'s four
/// arguments -- not an opaque blob (see the migration plan on why: the
/// original halo2 calldata-shape bug this avoids).
async fn prove_handler(State(state): State<ProverState>) -> Result<Json<ProveOutput>, ApiError> {
    let output = tokio::task::spawn_blocking(move || {
        let bundle = build_demo_bundle(&state.0.election);
        let witness = BallotCastWitness::from(&bundle);
        prove_to_output(&state.0.ctx, &witness)
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("proving task panicked: {e}")))?;

    Ok(Json(output))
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

    tracing::info!("Loading the persisted proving key (run bin/gen_groth16_verifier first if this fails)...");
    let ctx = load(&election);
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
