//! Mock Authentication Service (AS).
//!
//! Simulates a third-party authentication provider. When the EAS initiates an
//! auth session it calls POST /init-auth; when it wants to confirm the voter
//! completed authentication it calls POST /query.

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower_http::cors::CorsLayer;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AsState {
    inner: Arc<Mutex<AsInner>>,
}

struct AsInner {
    /// Maps session_id -> token for sessions we have created.
    sessions: HashMap<String, String>,
    next_id: u64,
}

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct InitAuthBody {
    project_id: String,
    api_key: String,
}

#[derive(Serialize)]
struct TokenReturnDto {
    token: String,
    session_id: String,
}

#[derive(Deserialize)]
struct AuthQueryBody {
    session_id: String,
    api_key: String,
}

#[derive(Serialize)]
struct AuthReportDto {
    token: String,
    session_id: String,
    biographical_info: Option<String>,
    authenticated: bool,
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// EAS calls this to create an auth session.  Returns a (token, session_id)
/// pair that the EAS stores and eventually hands the token to the voter.
async fn init_auth(
    State(state): State<AsState>,
    Json(_body): Json<InitAuthBody>,
) -> Json<TokenReturnDto> {
    let mut inner = state.inner.lock().unwrap();
    let id = inner.next_id;
    inner.next_id += 1;

    let session_id = format!("session_{id}");
    let token = format!("token_{id}");
    inner.sessions.insert(session_id.clone(), token.clone());

    Json(TokenReturnDto { token, session_id })
}

/// EAS calls this after the voter claims to have completed authentication.
/// In this mock, authentication always succeeds.
async fn query(
    State(state): State<AsState>,
    Json(body): Json<AuthQueryBody>,
) -> Result<Json<AuthReportDto>, (StatusCode, String)> {
    let inner = state.inner.lock().unwrap();
    let token = inner
        .sessions
        .get(&body.session_id)
        .cloned()
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Session not found".to_string()))?;

    Ok(Json(AuthReportDto {
        token,
        session_id: body.session_id.clone(),
        // biographical_info is used as the voter_pseudonym by the EAS
        biographical_info: Some(format!("voter_{}", body.session_id)),
        authenticated: true,
    }))
}

// ---------------------------------------------------------------------------
// Service entry point
// ---------------------------------------------------------------------------

pub async fn serve(port: u16) {
    let state = AsState {
        inner: Arc::new(Mutex::new(AsInner {
            sessions: HashMap::new(),
            next_id: 0,
        })),
    };

    let app = Router::new()
        .route("/health", axum::routing::get(|| async { "ok" }))
        .route("/init-auth", post(init_auth))
        .route("/query", post(query))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("AS  listening on :{port}");
    axum::serve(listener, app).await.unwrap();
}
