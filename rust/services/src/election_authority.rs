//! Election Administration Service (EAS).
//!
//! Handles voter authentication across three HTTP endpoints:
//!   GET  /election       – returns election metadata (keys, candidates, etc.)
//!   POST /auth/request   – VA sends AuthReqMsg; EAS talks to AS, returns HandToken
//!   POST /auth/finish    – VA sends AuthFinishMsg; EAS talks to AS, sends AuthVoter
//!                          to DBB, returns ConfirmAuthorization
//!
//! The EASActor is a synchronous state machine. Between its steps we make
//! in-memory calls to the AS and DBB (held as cloned Arc state), releasing the
//! EAS tokio mutex before each call to avoid lock-ordering issues.

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;

use crate::authentication_service::AsState;
use crate::digital_ballot_box::DbbState;
use common::election::{Candidate, Election, ElectionStatus};
use votesecure::{
    auth_service::{AuthServiceMessage, AuthServiceReportMsg, TokenReturnMsg},
    cryptography::{ElectionKey, SigningKey, VDeserializable, VSerializable, VerifyingKey},
    elections::ElectionHash,
    messages::ProtocolMessage,
    participants::election_admin_server::{
        sub_actors::voter_authentication::{VoterAuthenticationInput, VoterAuthenticationOutput},
        top_level_actor::{
            ActorInput as EasInput, Command as EasCommand, SubprotocolInput as EasSubprotocolInput,
            SubprotocolOutput as EasSubprotocolOutput, TopLevelActor as EasActor,
        },
    },
};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct EasInner {
    actor: EasActor,
    as_state: AsState,
    dbb_state: DbbState,
    election_hash: ElectionHash,
    eas_verifying_key: VerifyingKey,
    dbb_verifying_key: VerifyingKey,
    election_public_key: ElectionKey,
}

#[derive(Clone)]
struct EasState(Arc<Mutex<EasInner>>);

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AuthRequestBody {
    message: String, // base64 AuthReqMsg
}

#[derive(Serialize)]
struct AuthRequestResponse {
    auth_req_id: u64,
    hand_token: String, // base64 HandTokenMsg
}

#[derive(Deserialize)]
struct AuthFinishBody {
    auth_req_id: u64,
    message: String, // base64 AuthFinishMsg
}

#[derive(Serialize)]
struct AuthFinishResponse {
    confirm_authorization: String, // base64 ConfirmAuthorizationMsg
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn encode<T: VSerializable>(msg: &T) -> String {
    B64.encode(msg.ser())
}

fn decode<T: VDeserializable>(s: &str) -> Result<T, (StatusCode, String)> {
    let bytes = B64
        .decode(s)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("base64 decode: {e}")))?;
    T::deser(&bytes).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("message deserialize: {e:?}"),
        )
    })
}

fn internal(msg: impl ToString) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, msg.to_string())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn get_election(State(state): State<EasState>) -> Json<Election> {
    let inner = state.0.lock().await;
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
        election_hash: inner.election_hash,
        eas_verifying_key: inner.eas_verifying_key,
        dbb_verifying_key: inner.dbb_verifying_key,
        election_public_key: inner.election_public_key.clone(),
    })
}

/// Step 1 of authentication: VA sends AuthReqMsg, EAS talks to AS, returns HandToken.
async fn auth_request(
    State(state): State<EasState>,
    Json(body): Json<AuthRequestBody>,
) -> Result<Json<AuthRequestResponse>, (StatusCode, String)> {
    let auth_req = decode(&body.message)?;

    // Lock: start voter authentication, verify we get the expected InitAuthReq output.
    let (auth_req_id, as_state) = {
        let mut inner = state.0.lock().await;
        let output = inner
            .actor
            .process_input(EasInput::Command(EasCommand::StartVoterAuthentication(
                auth_req,
            )))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(va_out, id) = output else {
            return Err(internal("unexpected EAS output after AuthReq"));
        };
        let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMessage::InitAuthReq(_)) =
            va_out
        else {
            return Err(internal("expected InitAuthReq from EAS"));
        };
        (id, inner.as_state.clone())
    }; // lock released

    // No lock: call AS in-memory (project_id / api_key are ignored by the mock).
    let token_return: TokenReturnMsg = as_state.create_session();

    // Lock: feed TokenReturn, get HandToken.
    let hand_token = {
        let mut inner = state.0.lock().await;
        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(
                    VoterAuthenticationInput::AuthServiceMessage(AuthServiceMessage::TokenReturn(
                        token_return,
                    )),
                ),
                auth_req_id,
            ))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(
            VoterAuthenticationOutput::NetworkMessage(msgs),
            _,
        ) = output
        else {
            return Err(internal("expected NetworkMessage (HandToken) from EAS"));
        };

        msgs.into_iter()
            .find_map(|m| {
                if let ProtocolMessage::HandToken(ht) = m {
                    Some(ht)
                } else {
                    None
                }
            })
            .ok_or_else(|| internal("HandToken missing from EAS response"))?
    }; // lock released

    Ok(Json(AuthRequestResponse {
        auth_req_id,
        hand_token: encode(&hand_token),
    }))
}

/// Steps 2-4 of authentication: VA sends AuthFinishMsg, EAS coordinates with AS
/// and DBB, returns ConfirmAuthorization.
async fn auth_finish(
    State(state): State<EasState>,
    Json(body): Json<AuthFinishBody>,
) -> Result<Json<AuthFinishResponse>, (StatusCode, String)> {
    let auth_finish_msg = decode(&body.message)?;

    // Lock: feed AuthFinish, get AuthServiceQuery.
    let (query, auth_req_id, as_state) = {
        let mut inner = state.0.lock().await;
        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(VoterAuthenticationInput::NetworkMessage(
                    ProtocolMessage::AuthFinish(auth_finish_msg),
                )),
                body.auth_req_id,
            ))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(va_out, id) = output else {
            return Err(internal("unexpected EAS output after AuthFinish"));
        };
        let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMessage::AuthServiceQuery(q)) =
            va_out
        else {
            return Err(internal("expected AuthServiceQuery from EAS"));
        };
        (q, id, inner.as_state.clone())
    }; // lock released

    // No lock: query AS in-memory.
    let report: AuthServiceReportMsg = as_state
        .query_session(&query.session_id)
        .ok_or_else(|| internal("session not found in AS"))?;

    let voter_pseudonym = report
        .biographical_info
        .clone()
        .unwrap_or_else(|| "unknown_voter".to_string());

    // Lock: feed AuthServiceReport → CheckBiographicalInfo,
    //       then auto-approve → [AuthVoter, ConfirmAuthorization].
    let (auth_voter_pm, confirm_auth, dbb_state) = {
        let mut inner = state.0.lock().await;

        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(
                    VoterAuthenticationInput::AuthServiceMessage(
                        AuthServiceMessage::AuthServiceReport(report),
                    ),
                ),
                auth_req_id,
            ))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(
            VoterAuthenticationOutput::CheckBiographicalInfo(_),
            _,
        ) = output
        else {
            return Err(internal("expected CheckBiographicalInfo from EAS"));
        };

        // For the demo, always approve with ballot_style = 1.
        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(
                    VoterAuthenticationInput::BiographicalInfoOk {
                        voter_pseudonym,
                        ballot_style: 1,
                    },
                ),
                auth_req_id,
            ))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(
            VoterAuthenticationOutput::NetworkMessage(msgs),
            _,
        ) = output
        else {
            return Err(internal(
                "expected NetworkMessage [AuthVoter, ConfirmAuthorization] from EAS",
            ));
        };

        let mut auth_voter_pm: Option<ProtocolMessage> = None;
        let mut confirm_auth = None;
        for msg in msgs {
            match msg {
                pm @ ProtocolMessage::AuthVoter(_) => auth_voter_pm = Some(pm),
                ProtocolMessage::ConfirmAuthorization(m) => confirm_auth = Some(m),
                _ => {}
            }
        }

        (
            auth_voter_pm.ok_or_else(|| internal("AuthVoter missing"))?,
            confirm_auth.ok_or_else(|| internal("ConfirmAuthorization missing"))?,
            inner.dbb_state.clone(),
        )
    }; // lock released

    // No lock: register voter with DBB in-memory.
    dbb_state
        .process_eas_auth_voter(auth_voter_pm)
        .map_err(internal)?;

    Ok(Json(AuthFinishResponse {
        confirm_authorization: encode(&confirm_auth),
    }))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(
    election_hash: ElectionHash,
    eas_signing_key: SigningKey,
    eas_verifying_key: VerifyingKey,
    dbb_verifying_key: VerifyingKey,
    election_public_key: ElectionKey,
    as_state: AsState,
    dbb_state: DbbState,
) -> Router {
    let actor = EasActor::new(
        election_hash,
        eas_signing_key,
        Duration::from_secs(300),
        "demo_project".to_string(),
        "demo_api_key".to_string(),
    );

    let state = EasState(Arc::new(Mutex::new(EasInner {
        actor,
        as_state,
        dbb_state,
        election_hash,
        eas_verifying_key,
        dbb_verifying_key,
        election_public_key,
    })));

    Router::new()
        .route("/election", get(get_election))
        .route("/auth/request", post(auth_request))
        .route("/auth/finish", post(auth_finish))
        .with_state(state)
}
