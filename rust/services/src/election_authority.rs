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
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;

use crate::authentication_service::AsState;
use crate::{ApiError, config::ElectionConfig};
use common::election::{Candidate, Election, ElectionStatus};
use common::messages::{AuthFinishBody, AuthFinishResponse, AuthRequestBody, AuthRequestResponse};
use votesecure::{
    auth_service::{AuthServiceMsg, AuthServiceReportMsg, TokenReturnMsg},
    cryptography::{ElectionKey, VDeserializable, VSerializable, VerifyingKey},
    elections::{ElectionHash, VoterAuthorizationTimestamp},
    messages::ProtocolMsg,
    participants::election_admin_server::{
        sub_actors::voter_authentication::{VoterAuthenticationInput, VoterAuthenticationOutput},
        top_level_actor::{
            ActorInput as EasInput, Command as EasCommand, ElectionAdminServerActor as EasActor,
            SubprotocolInput as EasSubprotocolInput, SubprotocolOutput as EasSubprotocolOutput,
        },
    },
};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct EasInner {
    election_id: String,
    actor: EasActor,
    as_state: AsState,
    election_hash: ElectionHash,
    eas_verifying_key: VerifyingKey,
    dbb_verifying_key: VerifyingKey,
    election_public_key: ElectionKey,
}

#[derive(Clone)]
struct EasState(Arc<Mutex<EasInner>>);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn encode<T: VSerializable>(msg: &T) -> String {
    B64.encode(msg.ser())
}

fn decode<T: VDeserializable>(s: &str) -> Result<T, ApiError> {
    let bytes = B64
        .decode(s)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("base64 decode: {e}")))?;
    T::deser(&bytes).map_err(|e| {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("message deserialize: {e:?}"),
        )
    })
}

fn internal(msg: impl ToString) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, msg.to_string())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn get_election(State(state): State<EasState>) -> Json<Election> {
    let inner = state.0.lock().await;
    Json(Election {
        id: inner.election_id.clone(),
        title: "General Election 2026".into(),
        description: "Annual research mock election for testing security protocols.".into(),
        status: ElectionStatus::Active,
        candidates: vec![
            Candidate {
                id: "washington".into(),
                name: "George Washington".into(),
                description: "Platform focuses on digital infrastructure.".into(),
            },
            Candidate {
                id: "hamilton".into(),
                name: "Alexander Hamilton".into(),
                description: "Platform focuses on privacy and civil liberties.".into(),
            },
            Candidate {
                id: "franklin".into(),
                name: "Benjamin Franklin".into(),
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
) -> Result<Json<AuthRequestResponse>, ApiError> {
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
        let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMsg::InitAuthReq(_)) = va_out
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
                    VoterAuthenticationInput::AuthServiceMessage(AuthServiceMsg::TokenReturn(
                        token_return,
                    )),
                ),
                auth_req_id,
            ))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(
            VoterAuthenticationOutput::NetworkMessage(ProtocolMsg::AuthServiceToken(ht)),
            _,
        ) = output
        else {
            return Err(internal("expected AuthServiceToken from EAS"));
        };
        ht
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
) -> Result<Json<AuthFinishResponse>, ApiError> {
    let auth_finish_msg = decode(&body.message)?;

    // Lock: feed AuthFinish, get AuthServiceQuery.
    let (query, auth_req_id, as_state) = {
        let mut inner = state.0.lock().await;
        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(VoterAuthenticationInput::NetworkMessage(
                    ProtocolMsg::AuthFinish(auth_finish_msg),
                )),
                body.auth_req_id,
            ))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(va_out, id) = output else {
            return Err(internal("unexpected EAS output after AuthFinish"));
        };
        let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMsg::AuthServiceQuery(q)) =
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
    //       then auto-approve → ConfirmAuthorization (carrying the voter's
    //       new VoterAuthorization token, which the VA retains and includes
    //       in its ballot submission and cast requests -- the DBB is never
    //       told about it directly).
    let confirm_auth = {
        let mut inner = state.0.lock().await;

        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(
                    VoterAuthenticationInput::AuthServiceMessage(
                        AuthServiceMsg::AuthServiceReport(report),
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
            VoterAuthenticationOutput::NetworkMessage(ProtocolMsg::ConfirmAuthorization(m)),
            _,
        ) = output
        else {
            return Err(internal("expected ConfirmAuthorization from EAS"));
        };
        m
    }; // lock released

    // `VoterAuthorization::validate` (votesecure's own elections.rs, called
    // both by the VA right after this response arrives and later by the DBB
    // when the VA submits/casts) rejects a token whose whole-second
    // Unix timestamp isn't strictly less than the whole-second "now" at
    // validation time. The token embedded in `confirm_auth` was just minted
    // with `VoterAuthorizationTimestamp::Now` a moment ago -- on a fast local
    // round trip, the validator's own clock read can easily land in the same
    // second as the mint, which fails that check even though the token is
    // perfectly valid (see rust/vendor/votesecure-protocol-library/PATCHES.md).
    // Rather than patch that comparison, wait out the worst case here: if the
    // mint happened at the very start of a wall-clock second, up to ~1s can
    // still remain in that same second, so sleeping longer than that (with
    // margin for processing/network jitter) guarantees every validator's
    // clock read lands in a later second, regardless of where in a second
    // the mint happened to fall.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    Ok(Json(AuthFinishResponse {
        confirm_authorization: encode(&confirm_auth),
    }))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(cfg: ElectionConfig, as_state: AsState) -> Router {
    let eas_verifying_key = cfg.eas_signing_key.verifying_key();
    let dbb_verifying_key = cfg.dbb_signing_key.verifying_key();

    let actor = EasActor::new(
        cfg.election_hash,
        cfg.eas_signing_key,
        Duration::from_secs(300),
        "demo_project".to_string(),
        "demo_api_key".to_string(),
        VoterAuthorizationTimestamp::Now,
    );

    let state = EasState(Arc::new(Mutex::new(EasInner {
        election_id: cfg.election_id,
        actor,
        as_state,
        election_hash: cfg.election_hash,
        eas_verifying_key,
        dbb_verifying_key,
        election_public_key: cfg.election_public_key,
    })));

    Router::new()
        .route("/election", get(get_election))
        .route("/auth/request", post(auth_request))
        .route("/auth/finish", post(auth_finish))
        .with_state(state)
}
