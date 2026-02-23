mod election;

use axum::{Json, Router, routing::get};
use election::{Candidate, Election, ElectionStatus};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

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
        .route("/election", get(get_election));

    let port = std::env::var("PORT").unwrap_or_else(|_| "3001".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("listening on {}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
}

async fn get_election() -> Json<Election> {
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
    })
}
