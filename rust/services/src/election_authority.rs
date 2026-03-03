//! Election Administration Service (EAS).
//!
//! Handles voter authentication across three HTTP endpoints:
//!   GET  /election       – returns election metadata (keys, candidates, etc.)
//!   POST /auth/request   – VA sends AuthReqMsg; EAS talks to AS, returns HandToken
//!   POST /auth/finish    – VA sends AuthFinishMsg; EAS talks to AS, sends AuthVoter
//!                          to DBB, returns ConfirmAuthorization
//!
//! The EASActor is a synchronous state machine. Between its steps we make async
//! HTTP calls to AS and DBB, so we use tokio::sync::Mutex and release the lock
//! before each outbound request.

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
use tower_http::cors::CorsLayer;

use common::election::{Candidate, Election, ElectionStatus};
use votesecure::{
    auth_service::{AuthServiceMessage, AuthServiceReportMsg, TokenReturnMsg},
    cryptography::{ElectionKey, SigningKey, VDeserializable, VSerializable, VerifyingKey},
    elections::ElectionHash,
    messages::ProtocolMessage,
    participants::election_admin_server::{
        sub_actors::voter_authentication::{VoterAuthenticationInput, VoterAuthenticationOutput},
        top_level_actor::{
            ActorInput as EasInput, Command as EasCommand,
            SubprotocolInput as EasSubprotocolInput, SubprotocolOutput as EasSubprotocolOutput,
            TopLevelActor as EasActor,
        },
    },
};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

struct EasInner {
    actor: EasActor,
    as_base_url: String,
    dbb_base_url: String,
    http: reqwest::Client,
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

// DTOs for inter-service calls to the AS
#[derive(Serialize)]
struct InitAuthDto {
    project_id: String,
    api_key: String,
}

#[derive(Deserialize)]
struct TokenReturnDto {
    token: String,
    session_id: String,
}

#[derive(Serialize)]
struct AuthQueryDto {
    session_id: String,
    api_key: String,
}

#[derive(Deserialize)]
struct AuthReportDto {
    token: String,
    session_id: String,
    biographical_info: Option<String>,
    authenticated: bool,
}

// DTO for sending AuthVoterMsg to the DBB
#[derive(Serialize)]
struct AuthVoterDto {
    message: String, // base64 AuthVoterMsg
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
    T::deser(&bytes)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("message deserialize: {e:?}")))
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

    // Lock: start voter authentication, get InitAuthReq to send to AS
    let (init_req, auth_req_id, as_url, http) = {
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
        let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMessage::InitAuthReq(req)) =
            va_out
        else {
            return Err(internal("expected InitAuthReq from EAS"));
        };
        (req, id, inner.as_base_url.clone(), inner.http.clone())
    }; // lock released

    // No lock: call AS
    let token_dto: TokenReturnDto = http
        .post(format!("{as_url}/init-auth"))
        .json(&InitAuthDto {
            project_id: init_req.project_id,
            api_key: init_req.api_key,
        })
        .send()
        .await
        .map_err(internal)?
        .json()
        .await
        .map_err(internal)?;

    let token_return = TokenReturnMsg {
        token: token_dto.token,
        session_id: token_dto.session_id,
    };

    // Lock: feed TokenReturn, get HandToken messages
    let hand_token = {
        let mut inner = state.0.lock().await;
        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(
                    VoterAuthenticationInput::AuthServiceMessage(
                        AuthServiceMessage::TokenReturn(token_return),
                    ),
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

    // Lock: feed AuthFinish, get AuthServiceQuery
    let (query, auth_req_id, as_url, http) = {
        let mut inner = state.0.lock().await;
        let output = inner
            .actor
            .process_input(EasInput::SubprotocolInput(
                EasSubprotocolInput::VoterAuthentication(
                    VoterAuthenticationInput::NetworkMessage(ProtocolMessage::AuthFinish(
                        auth_finish_msg,
                    )),
                ),
                body.auth_req_id,
            ))
            .map_err(internal)?;

        let EasSubprotocolOutput::VoterAuthentication(va_out, id) = output else {
            return Err(internal("unexpected EAS output after AuthFinish"));
        };
        let VoterAuthenticationOutput::AuthServiceMessage(AuthServiceMessage::AuthServiceQuery(
            q,
        )) = va_out
        else {
            return Err(internal("expected AuthServiceQuery from EAS"));
        };
        (q, id, inner.as_base_url.clone(), inner.http.clone())
    }; // lock released

    // No lock: query AS for auth result
    let report_dto: AuthReportDto = http
        .post(format!("{as_url}/query"))
        .json(&AuthQueryDto {
            session_id: query.session_id,
            api_key: query.api_key,
        })
        .send()
        .await
        .map_err(internal)?
        .json()
        .await
        .map_err(internal)?;

    let voter_pseudonym = report_dto
        .biographical_info
        .clone()
        .unwrap_or_else(|| "unknown_voter".to_string());

    let report = AuthServiceReportMsg {
        token: report_dto.token,
        session_id: report_dto.session_id,
        biographical_info: report_dto.biographical_info,
        authenticated: report_dto.authenticated,
    };

    // Lock: feed AuthServiceReport → CheckBiographicalInfo,
    //       then auto-approve → [AuthVoter, ConfirmAuthorization]
    let (auth_voter, confirm_auth, dbb_url, http) = {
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

        // For the demo, always approve with ballot_style = 1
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

        let mut auth_voter = None;
        let mut confirm_auth = None;
        for msg in msgs {
            match msg {
                ProtocolMessage::AuthVoter(m) => auth_voter = Some(m),
                ProtocolMessage::ConfirmAuthorization(m) => confirm_auth = Some(m),
                _ => {}
            }
        }

        (
            auth_voter.ok_or_else(|| internal("AuthVoter missing"))?,
            confirm_auth.ok_or_else(|| internal("ConfirmAuthorization missing"))?,
            inner.dbb_base_url.clone(),
            inner.http.clone(),
        )
    }; // lock released

    // No lock: send AuthVoter to DBB
    http.post(format!("{dbb_url}/eas/auth-voter"))
        .json(&AuthVoterDto {
            message: encode(&auth_voter),
        })
        .send()
        .await
        .map_err(internal)?;

    Ok(Json(AuthFinishResponse {
        confirm_authorization: encode(&confirm_auth),
    }))
}

// ---------------------------------------------------------------------------
// Service entry point
// ---------------------------------------------------------------------------

pub async fn serve(
    election_hash: ElectionHash,
    eas_signing_key: SigningKey,
    eas_verifying_key: VerifyingKey,
    dbb_verifying_key: VerifyingKey,
    election_public_key: ElectionKey,
    as_base_url: String,
    dbb_base_url: String,
    port: u16,
) {
    let actor = EasActor::new(
        election_hash,
        eas_signing_key,
        Duration::from_secs(300),
        "demo_project".to_string(),
        "demo_api_key".to_string(),
    );

    let state = EasState(Arc::new(Mutex::new(EasInner {
        actor,
        as_base_url,
        dbb_base_url,
        http: reqwest::Client::new(),
        election_hash,
        eas_verifying_key,
        dbb_verifying_key,
        election_public_key,
    })));

    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/election", get(get_election))
        .route("/auth/request", post(auth_request))
        .route("/auth/finish", post(auth_finish))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("EAS listening on :{port}");
    axum::serve(listener, app).await.unwrap();
}
