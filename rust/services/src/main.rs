mod authentication_service;
mod digital_ballot_box;
mod election_authority;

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
use votesecure::{
    cryptography::{Context, CryptographyContext, SigningKey, generate_election_keypair},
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

    // --- Generate shared election keys ---
    let election_hash = string_to_election_hash(MANIFEST);
    let election_keypair = generate_election_keypair(MANIFEST.as_bytes())
        .expect("failed to generate election keypair");
    let election_public_key = election_keypair.pkey;

    let mut rng = CryptographyContext::get_rng();
    let eas_signing_key = SigningKey::generate(&mut rng);
    let eas_verifying_key = eas_signing_key.verifying_key();
    let dbb_signing_key = SigningKey::generate(&mut rng);
    let dbb_verifying_key = dbb_signing_key.verifying_key();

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
        .layer(middleware::from_fn(log_request))
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("Services listening on :{port} (authority | ballotbox | authentication)");
    axum::serve(listener, app).await.unwrap();
}
