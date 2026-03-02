mod election_authority;

use common::election;

use axum::{Json, Router, routing::get};
use election::{Candidate, Election, ElectionStatus};
use tower_http::cors::CorsLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use votesecure::cryptography::{Context, CryptographyContext};
use votesecure::cryptography::{Digest, generate_election_keypair};

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "server=debug".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/election", get(get_election))
        .layer(CorsLayer::permissive());

    let _app2 = election_authority::router();

    let port = std::env::var("PORT").unwrap_or_else(|_| "3001".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("listening on {}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
}

async fn get_election() -> Json<Election> {
    let mut hasher = CryptographyContext::get_hasher();
    hasher.update("election!");
    let election_hash = hasher.finalize();
    let eas_verifying_key = CryptographyContext::gen_signing_key().verifying_key();
    let dbb_verifying_key = CryptographyContext::gen_signing_key().verifying_key();
    let election_public_key = generate_election_keypair(b"election!").unwrap().pkey;

    Json(Election {
        id: "general-2026".into(),
        title: "General Election 2026".into(),
        description: "Annual research mock election for testing security protocols.".into(),
        status: ElectionStatus::Active,
        candidates: vec![
            Candidate {
                id: "alpha".into(),
                name: "Candidate Alpha".into(),
                description: "Platform focuses on digital infrastructure.".into(),
            },
            Candidate {
                id: "beta".into(),
                name: "Candidate Beta".into(),
                description: "Platform focuses on privacy and civil liberties.".into(),
            },
            Candidate {
                id: "gamma".into(),
                name: "Candidate Gamma".into(),
                description: "Platform focuses on electoral transparency.".into(),
            },
        ],
        election_hash,
        eas_verifying_key,
        dbb_verifying_key,
        election_public_key,
    })
}
