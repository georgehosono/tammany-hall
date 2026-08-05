mod authentication_service;
mod digital_ballot_box;
mod election_authority;
mod prover_service;

use authentication_service::AsState;
use axum::{
    Json,
    extract::Request,
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
};
use digital_ballot_box::DbbState;
use prover_service::ProverState;
use sell_vote_circuit::demo_witness::demo_election_params;
use tower_http::cors::CorsLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use votesecure::{
    cryptography::{Context, CryptographyContext, ElectionKey, SigningKey},
    elections::string_to_election_hash,
};

const MANIFEST: &str = "general-2026";

/// Common JSON error response: `{"error": "..."}`.
pub(crate) struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

async fn log_request(req: Request, next: middleware::Next) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let response = next.run(req).await;
    tracing::info!("{} {} → {}", method, uri, response.status());
    response
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "services=debug".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    // Constrain rayon's global pool *before* any proving happens (it's
    // lazily initialized on first use and configurable exactly once) so
    // halo2's witness-gen/MSM/FFT work -- which defaults to using every
    // core, same as tokio's multi-threaded runtime's worker count -- can't
    // starve the async workers of real CPU time for the ~65-70s a proof
    // takes. Costs some proving wall-clock in exchange for the rest of the
    // API staying responsive during that window; worth it since proving
    // already takes over a minute regardless.
    rayon::ThreadPoolBuilder::new()
        .num_threads(num_cpus::get().saturating_sub(2).max(1))
        .build_global()
        .expect("rayon global pool not yet initialized");

    // --- Generate shared election keys ---
    // Fixed (not randomly generated) DBB/election keys, matching
    // `BallotPayout`'s baked-in circuit constants exactly: anything this
    // server signs/encrypts only verifies against the deployed contract if
    // it agrees with those constants. See `demo_witness.rs`'s docs.
    let election_hash = string_to_election_hash(MANIFEST);
    let election = demo_election_params();
    let dbb_signing_key = election.dbb_signing_key.clone();
    let dbb_verifying_key = dbb_signing_key.verifying_key();
    let election_public_key = ElectionKey {
        pk_b: election.election_pubkey,
        pk_a: election.election_pubkey,
    };

    // EAS has no baked-in circuit constants to match, so it stays freshly
    // random each run -- nothing to synchronize.
    let mut rng = CryptographyContext::get_rng();
    let eas_signing_key = SigningKey::generate(&mut rng);
    let eas_verifying_key = eas_signing_key.verifying_key();

    tracing::info!("Running local setup (SRS load + keygen) for /prove...");
    let proving_ctx = sell_vote_circuit::prove::setup(&election);
    let prover_state = ProverState::new(proving_ctx, election);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3001);

    // --- Build shared in-memory service states ---
    let as_state = AsState::new();
    let dbb_state = DbbState::new(
        election_hash,
        dbb_signing_key,
        dbb_verifying_key,
        eas_verifying_key,
        election_public_key.clone(),
    );

    // --- Combine all services on a single server ---
    let app = axum::Router::new()
        .nest(
            "/authority",
            election_authority::router(
                election_hash,
                eas_signing_key,
                eas_verifying_key,
                dbb_verifying_key,
                election_public_key,
                as_state.clone(),
                dbb_state.clone(),
            ),
        )
        .nest("/ballotbox", digital_ballot_box::router(dbb_state))
        .nest("/authentication", authentication_service::router(as_state))
        .nest("/prove", prover_service::router(prover_state))
        .layer(middleware::from_fn(log_request))
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("Services listening on :{port} (authority | ballotbox | authentication)");
    axum::serve(listener, app).await.unwrap();
}
