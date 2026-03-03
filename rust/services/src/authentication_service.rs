//! Mock Authentication Service (AS).
//!
//! Simulates a third-party authentication provider. When the EAS initiates an
//! auth session it calls POST /init-auth; when it wants to confirm the voter
//! completed authentication it calls POST /query.
//!
//! `AsState` is public so the EAS can hold a clone and call `create_session`
//! / `query_session` directly without going through HTTP.

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use votesecure::auth_service::{AuthServiceReportMsg, TokenReturnMsg};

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

impl AsState {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(AsInner {
                sessions: HashMap::new(),
                next_id: 0,
            })),
        }
    }

    /// Create a new auth session and return the token/session pair.
    pub fn create_session(&self) -> TokenReturnMsg {
        let mut inner = self.inner.lock().unwrap();
        let id = inner.next_id;
        inner.next_id += 1;
        let session_id = format!("session_{id}");
        let token = format!("token_{id}");
        inner.sessions.insert(session_id.clone(), token.clone());
        TokenReturnMsg { token, session_id }
    }

    /// Query an existing session. Returns `None` if the session_id is unknown.
    /// In this mock, authentication always succeeds.
    pub fn query_session(&self, session_id: &str) -> Option<AuthServiceReportMsg> {
        let inner = self.inner.lock().unwrap();
        let token = inner.sessions.get(session_id)?.clone();
        Some(AuthServiceReportMsg {
            token,
            session_id: session_id.to_string(),
            // biographical_info is used as the voter_pseudonym by the EAS
            biographical_info: Some(format!("voter_{session_id}")),
            authenticated: true,
        })
    }
}

// ---------------------------------------------------------------------------
// Wire types (HTTP only)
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

async fn init_auth(
    State(state): State<AsState>,
    Json(_body): Json<InitAuthBody>,
) -> Json<TokenReturnDto> {
    let msg = state.create_session();
    Json(TokenReturnDto {
        token: msg.token,
        session_id: msg.session_id,
    })
}

async fn query(
    State(state): State<AsState>,
    Json(body): Json<AuthQueryBody>,
) -> Result<Json<AuthReportDto>, (StatusCode, String)> {
    let report = state
        .query_session(&body.session_id)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Session not found".to_string()))?;
    Ok(Json(AuthReportDto {
        token: report.token,
        session_id: report.session_id,
        biographical_info: report.biographical_info,
        authenticated: report.authenticated,
    }))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: AsState) -> Router {
    Router::new()
        .route("/init-auth", post(init_auth))
        .route("/query", post(query))
        .with_state(state)
}
