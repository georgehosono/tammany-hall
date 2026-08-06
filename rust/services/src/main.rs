mod authentication_service;
mod config;
mod digital_ballot_box;
mod election_authority;

use std::path::Path;

use authentication_service::AsState;
use axum::{
    Json,
    extract::Request,
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
};
use digital_ballot_box::DbbState;
use tower_http::cors::CorsLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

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

    // --- Load this deployment's election parameters ---
    // Fixed (checked into config/election.json, not randomly generated)
    // purely so restarting `services` doesn't invalidate ballots already
    // cast or contracts already deployed against its current keys -- a real
    // deployment would generate and manage these properly instead. Deploy
    // Contract always reads the *current* live values from
    // `GET /authority/election` at deploy time, so nothing else needs to
    // agree with this file in advance (see `sell-vote/src/election_params.rs`).
    let config_path = std::env::var("ELECTION_CONFIG_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("config/election.json"));
    let cfg = config::load(&config_path);
    let election_id = cfg.election_id;
    let election_hash = cfg.election_hash;
    let dbb_signing_key = cfg.dbb_signing_key;
    let dbb_verifying_key = dbb_signing_key.verifying_key();
    let eas_signing_key = cfg.eas_signing_key;
    let eas_verifying_key = eas_signing_key.verifying_key();
    let election_public_key = cfg.election_key;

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
                election_id,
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
        .layer(middleware::from_fn(log_request))
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("Services listening on :{port} (authority | ballotbox | authentication)");
    axum::serve(listener, app).await.unwrap();
}
