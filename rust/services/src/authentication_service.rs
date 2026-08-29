//! Mock Authentication Service (AS): stands in for a third-party auth
//! provider. The EAS holds an `AsState` clone and calls `create_session` /
//! `query_session` directly (not over HTTP).

use axum::{Json, Router, extract::State, http::StatusCode, routing::post};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use votesecure::auth_service::{AuthServiceReportMsg, TokenReturnMsg};

use crate::ApiError;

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
}

impl AsState {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(AsInner {
                sessions: HashMap::new(),
            })),
        }
    }

    /// Create a new auth session and return the token/session pair.
    pub fn create_session(&self) -> TokenReturnMsg {
        let mut inner = self.inner.lock().unwrap();
        let id = Uuid::new_v4();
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
            biographical_info: Some(session_id.into()),
            authenticated: true,
        })
    }
}

// ---------------------------------------------------------------------------
// Wire types (HTTP only)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AuthQueryBody {
    session_id: String,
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

async fn query(
    State(state): State<AsState>,
    Json(body): Json<AuthQueryBody>,
) -> Result<Json<AuthReportDto>, ApiError> {
    let report = state
        .query_session(&body.session_id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "Session not found".into()))?;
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
    Router::new().route("/query", post(query)).with_state(state)
}
