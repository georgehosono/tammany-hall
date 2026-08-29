//! Election Administration Service (EAS).
//!
//! Handles voter authentication across three HTTP endpoints (mounted under
//! `/authority` by `main.rs`):
//!   GET  /authority/election       – returns election metadata (keys, candidates, etc.)
//!   POST /authority/auth/request   – VA sends AuthReqMsg; EAS talks to AS, returns AuthServiceToken
//!   POST /authority/auth/finish    – VA sends AuthFinishMsg; EAS talks to AS, returns
//!                                    ConfirmAuthorization (carrying a VoterAuthorization
//!                                    token the VA retains itself -- the EAS doesn't talk
//!                                    to the DBB at all, see `digital_ballot_box.rs`'s docs)
//!
//! The EASActor is a synchronous state machine. Between its steps we make
//! in-memory calls to the AS (held as cloned Arc state), releasing the EAS
//! tokio mutex before each call to avoid lock-ordering issues.

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;

use crate::ApiError;
use crate::authentication_service::AsState;
use crate::config::ElectionConfig;
use crate::wire::{decode, encode, internal};
use common::election::{Candidate, Election, ElectionStatus};
use common::messages::{AuthFinishBody, AuthFinishResponse, AuthRequestBody, AuthRequestResponse};
use votesecure::{
    auth_service::{AuthServiceMsg, AuthServiceReportMsg, TokenReturnMsg},
    cryptography::{ElectionKey, VerifyingKey},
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

impl EasState {
    /// `as_state` never changes after construction, so cloning it doesn't
    /// need to share a lock acquisition with a `step` call -- callers that
    /// need both just do each separately.
    async fn as_state(&self) -> AsState {
        self.0.lock().await.as_state.clone()
    }
}

/// Feeds `input` to the EAS actor, releasing the lock immediately after.
/// Every step of `auth_request`/`auth_finish` goes through this so actor
/// errors turn into `ApiError`s uniformly; the per-call-site output-variant
/// matching (which differs each time) stays inline at each call site.
async fn step(state: &EasState, input: EasInput) -> Result<EasSubprotocolOutput, ApiError> {
    state
        .0
        .lock()
        .await
        .actor
        .process_input(input)
        .map_err(internal)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn get_election(State(state): State<EasState>) -> Json<Election> {
    let inner = state.0.lock().await;
    Json(Election {
        id: inner.election_id.clone(),
        title: "General Election 2026".into(),
        description: "An election for public office".into(),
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

    // Start voter authentication, verify we get the expected InitAuthReq output.
    let output = step(
        &state,
        EasInput::Command(EasCommand::StartVoterAuthentication(auth_req)),
    )
    .await?;
    let EasSubprotocolOutput::VoterAuthentication(va_out, auth_req_id) = output else {
        return Err(internal("unexpected EAS output after AuthReq"));
    };
    let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMsg::InitAuthReq(_)) = va_out
    else {
        return Err(internal("expected InitAuthReq from EAS"));
    };

    // Call AS in-memory (project_id / api_key are ignored by the mock).
    let token_return: TokenReturnMsg = state.as_state().await.create_session();

    // Feed TokenReturn, get HandToken.
    let output = step(
        &state,
        EasInput::SubprotocolInput(
            EasSubprotocolInput::VoterAuthentication(VoterAuthenticationInput::AuthServiceMessage(
                AuthServiceMsg::TokenReturn(token_return),
            )),
            auth_req_id,
        ),
    )
    .await?;
    let EasSubprotocolOutput::VoterAuthentication(
        VoterAuthenticationOutput::NetworkMessage(ProtocolMsg::AuthServiceToken(hand_token)),
        _,
    ) = output
    else {
        return Err(internal("expected AuthServiceToken from EAS"));
    };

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

    // Feed AuthFinish, get AuthServiceQuery.
    let output = step(
        &state,
        EasInput::SubprotocolInput(
            EasSubprotocolInput::VoterAuthentication(VoterAuthenticationInput::NetworkMessage(
                ProtocolMsg::AuthFinish(auth_finish_msg),
            )),
            body.auth_req_id,
        ),
    )
    .await?;
    let EasSubprotocolOutput::VoterAuthentication(va_out, auth_req_id) = output else {
        return Err(internal("unexpected EAS output after AuthFinish"));
    };
    let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMsg::AuthServiceQuery(query)) =
        va_out
    else {
        return Err(internal("expected AuthServiceQuery from EAS"));
    };

    // Query AS in-memory.
    let report: AuthServiceReportMsg = state
        .as_state()
        .await
        .query_session(&query.session_id)
        .ok_or_else(|| internal("session not found in AS"))?;

    let voter_pseudonym = report
        .biographical_info
        .clone()
        .unwrap_or_else(|| "unknown_voter".to_string());

    // Feed AuthServiceReport → CheckBiographicalInfo.
    let output = step(
        &state,
        EasInput::SubprotocolInput(
            EasSubprotocolInput::VoterAuthentication(VoterAuthenticationInput::AuthServiceMessage(
                AuthServiceMsg::AuthServiceReport(report),
            )),
            auth_req_id,
        ),
    )
    .await?;
    let EasSubprotocolOutput::VoterAuthentication(
        VoterAuthenticationOutput::CheckBiographicalInfo(_),
        _,
    ) = output
    else {
        return Err(internal("expected CheckBiographicalInfo from EAS"));
    };

    // For the demo, always approve with ballot_style = 1. Then
    // CheckBiographicalInfo → ConfirmAuthorization (carrying the voter's new
    // VoterAuthorization token, which the VA retains and includes in its own
    // ballot submission and cast requests -- the DBB is never told about it
    // directly).
    let output = step(
        &state,
        EasInput::SubprotocolInput(
            EasSubprotocolInput::VoterAuthentication(
                VoterAuthenticationInput::BiographicalInfoOk {
                    voter_pseudonym,
                    ballot_style: 1,
                },
            ),
            auth_req_id,
        ),
    )
    .await?;
    let EasSubprotocolOutput::VoterAuthentication(
        VoterAuthenticationOutput::NetworkMessage(ProtocolMsg::ConfirmAuthorization(confirm_auth)),
        _,
    ) = output
    else {
        return Err(internal("expected ConfirmAuthorization from EAS"));
    };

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
