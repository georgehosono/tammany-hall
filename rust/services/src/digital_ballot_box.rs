//! Digital Ballot Box (DBB) service.
//!
//! Endpoints:
//!   POST /submit                  – VA submits a signed ballot, gets back a tracker
//!   POST /cast                    – VA casts their ballot
//!   POST /check                   – BCA initiates a ballot check
//!   GET  /check/:session_id/result – BCA polls for the forwarded randomizer
//!   GET  /va/pending              – VA polls for a pending FwdCheckReq
//!   POST /va/randomizer/:session_id – VA sends their randomizer (approving the check)
//!   POST /eas/auth-voter          – EAS registers a voter authorization
//!   GET  /bulletin/:tracker       – Fetch a bulletin by its tracker hash
//!
//! `DbbState` is public so the EAS can hold a clone and call
//! `process_eas_auth_voter` directly without going through HTTP.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

use crate::ApiError;
use common::messages::{
    BinaryBody, BulletinList, BulletinResponse, BulletinWithTracker, BulletinWithTrackerList,
    CheckInitResponse, PendingCheckResponse, SubmitResponse,
};
use votesecure::{
    bulletins::Bulletin,
    cryptography::{
        Digest, ElectionKey, Hasher256, OldHasher, SigningKey, VDeserializable, VSerializable,
        VerifyingKey,
    },
    elections::{BallotTracker, ElectionHash, VoterPseudonym},
    messages::ProtocolMessage,
    participants::digital_ballot_box::{
        ActorInput, ActorOutput, BulletinBoard, BulletinType, Command, DBBIncomingMessage,
        DigitalBallotBoxActor, EASMessage, InMemoryBulletinBoard, InMemoryStorage,
    },
};

// ---------------------------------------------------------------------------
// Shared bulletin board
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SharedBulletinBoard {
    inner: Arc<Mutex<InMemoryBulletinBoard>>,
}

impl SharedBulletinBoard {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(InMemoryBulletinBoard::new())),
        }
    }

    fn get_bulletin_tagged(&self, tracker: &BallotTracker) -> Option<BulletinResponse> {
        self.inner
            .lock()
            .unwrap()
            .get_bulletin(tracker)
            .ok()
            .flatten()
            .map(Into::into)
    }
}

impl fmt::Debug for SharedBulletinBoard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedBulletinBoard")
    }
}

// copy of private method from votesecure library
fn compute_bulletin_hash(bulletin: &Bulletin) -> String {
    let serialized = match bulletin {
        Bulletin::BallotSubmission(b) => b.ser(),
        Bulletin::VoterAuthorization(b) => b.ser(),
        Bulletin::BallotCast(b) => b.ser(),
    };

    let mut hasher = Hasher256::hasher();
    hasher.update(&serialized);
    let result = hasher.finalize();
    hex::encode(result)
}

impl BulletinBoard for SharedBulletinBoard {
    fn append_bulletin(&mut self, bulletin: Bulletin) -> Result<BallotTracker, String> {
        self.inner.lock().unwrap().append_bulletin(bulletin)
    }

    fn get_bulletin(&self, tracker: &BallotTracker) -> Result<Option<Bulletin>, String> {
        self.inner.lock().unwrap().get_bulletin(tracker)
    }

    fn get_all_bulletins(&self) -> Vec<Bulletin> {
        self.inner.lock().unwrap().get_all_bulletins()
    }

    fn get_bulletins_by_type(&self, bulletin_type: BulletinType) -> Vec<Bulletin> {
        self.inner
            .lock()
            .unwrap()
            .get_bulletins_by_type(bulletin_type)
    }

    fn get_bulletins_by_pseudonym(&self, voter_pseudonym: VoterPseudonym) -> Vec<Bulletin> {
        self.inner
            .lock()
            .unwrap()
            .get_bulletins_by_pseudonym(voter_pseudonym)
    }

    fn get_last_bulletin_hash(&self) -> Option<String> {
        self.inner.lock().unwrap().get_last_bulletin_hash()
    }

    fn validate_chain(&self) -> Result<(), String> {
        self.inner.lock().unwrap().validate_chain()
    }
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct DbbInner {
    actor: DigitalBallotBoxActor<InMemoryStorage, SharedBulletinBoard>,
    bulletin_board: SharedBulletinBoard,
    next_connection_id: u64,
    /// VA connection_id → (bca_session_id, base64 FwdCheckReqMsg)
    pending_va_checks: HashMap<u64, (u64, String)>,
    /// BCA session_id → base64 FwdRandomizerMsg
    pending_bca_results: HashMap<u64, String>,
    /// ballot tracker → VA connection_id (populated on submit)
    tracker_to_conn: HashMap<String, u64>,
}

#[derive(Debug, Clone)]
pub struct DbbState(Arc<Mutex<DbbInner>>);

impl DbbState {
    pub fn new(
        election_hash: ElectionHash,
        dbb_signing_key: SigningKey,
        dbb_verifying_key: VerifyingKey,
        eas_verifying_key: VerifyingKey,
        election_public_key: ElectionKey,
    ) -> Self {
        let bulletin_board = SharedBulletinBoard::new();
        let actor = DigitalBallotBoxActor::new(
            InMemoryStorage::new(),
            bulletin_board.clone(),
            election_hash,
            dbb_signing_key,
            dbb_verifying_key,
            eas_verifying_key,
            election_public_key,
        );
        DbbState(Arc::new(Mutex::new(DbbInner {
            actor,
            bulletin_board,
            next_connection_id: 1,
            pending_va_checks: HashMap::new(),
            pending_bca_results: HashMap::new(),
            tracker_to_conn: HashMap::new(),
        })))
    }

    /// Register a voter authorization sent by the EAS. Called directly
    /// (in-memory) instead of over HTTP when all services run in the same
    /// process.
    pub fn process_eas_auth_voter(&self, message: ProtocolMessage) -> Result<(), String> {
        match message {
            ProtocolMessage::AuthVoter(msg) => {
                let mut inner = self.0.lock().unwrap();
                inner
                    .actor
                    .process_input(ActorInput::EASMessage(EASMessage { message: msg }))
                    .map(|_| ())
            }
            _ => Err("expected AuthVoter protocol message".to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn encode<T: VSerializable>(msg: &T) -> String {
    B64.encode(msg.ser())
}

fn decode<T: VDeserializable>(s: &str) -> Result<T, ApiError> {
    let bytes = B64
        .decode(s)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("base64: {e}")))?;
    T::deser(&bytes).map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("deser: {e:?}")))
}

fn internal(msg: impl ToString) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, msg.to_string())
}

fn connection_id_from_headers(headers: &HeaderMap) -> Option<u64> {
    headers
        .get("x-connection-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn submit(
    State(state): State<DbbState>,
    headers: HeaderMap,
    Json(body): Json<BinaryBody>,
) -> Result<Json<SubmitResponse>, ApiError> {
    let msg: votesecure::messages::SignedBallotMsg = decode(&body.message)?;

    let mut inner = state.0.lock().unwrap();

    let connection_id = connection_id_from_headers(&headers).unwrap_or_else(|| {
        let id = inner.next_connection_id;
        inner.next_connection_id += 1;
        id
    });

    let output = inner
        .actor
        .process_input(ActorInput::IncomingMessage(DBBIncomingMessage {
            connection_id,
            message: ProtocolMessage::SubmitSignedBallot(msg),
        }))
        .map_err(internal)?;

    let ActorOutput::OutgoingMessage(outgoing) = output else {
        return Err(internal("unexpected DBB output for submit"));
    };
    let ProtocolMessage::ReturnBallotTracker(tracker_msg) = outgoing.message else {
        return Err(internal("expected ReturnBallotTracker from DBB"));
    };

    let tracker = tracker_msg.data.tracker.clone().unwrap_or_default();
    inner.tracker_to_conn.insert(tracker.clone(), connection_id);

    Ok(Json(SubmitResponse {
        connection_id,
        tracker,
        tracker_message: encode(&tracker_msg),
    }))
}

async fn cast(
    State(state): State<DbbState>,
    headers: HeaderMap,
    Json(body): Json<BinaryBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let msg = decode(&body.message)?;
    let connection_id = connection_id_from_headers(&headers).ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "X-Connection-Id header required".into(),
        )
    })?;

    let mut inner = state.0.lock().unwrap();
    let output = inner
        .actor
        .process_input(ActorInput::IncomingMessage(DBBIncomingMessage {
            connection_id,
            message: ProtocolMessage::CastReq(msg),
        }))
        .map_err(internal)?;

    let ActorOutput::OutgoingMessage(outgoing) = output else {
        return Err(internal("unexpected DBB output for cast"));
    };
    let ProtocolMessage::CastConf(cast_conf) = outgoing.message else {
        return Err(internal("expected CastConf from DBB"));
    };

    Ok(Json(serde_json::json!({ "cast_conf": encode(&cast_conf) })))
}

async fn check(
    State(state): State<DbbState>,
    Json(body): Json<BinaryBody>,
) -> Result<Json<CheckInitResponse>, ApiError> {
    let msg = decode(&body.message)?;

    let mut inner = state.0.lock().unwrap();

    let bca_session_id = inner.next_connection_id;
    inner.next_connection_id += 1;

    let output = inner
        .actor
        .process_input(ActorInput::IncomingMessage(DBBIncomingMessage {
            connection_id: bca_session_id,
            message: ProtocolMessage::CheckReq(msg),
        }))
        .map_err(internal)?;

    let ActorOutput::RequestVAConnection {
        tracker,
        bca_connection_id: _,
    } = output
    else {
        return Err(internal("expected RequestVAConnection from DBB"));
    };

    let va_connection_id = inner
        .tracker_to_conn
        .get(&tracker)
        .copied()
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("no VA connection for tracker {tracker}"),
            )
        })?;

    let output2 = inner
        .actor
        .process_input(ActorInput::Command(Command::ProvideVAConnection {
            checking_session_id: bca_session_id,
            va_connection_id,
        }))
        .map_err(internal)?;

    let ActorOutput::OutgoingMessage(outgoing) = output2 else {
        return Err(internal(
            "expected OutgoingMessage after ProvideVAConnection",
        ));
    };
    let ProtocolMessage::FwdCheckReq(fwd_check) = outgoing.message else {
        return Err(internal("expected FwdCheckReq from DBB"));
    };

    inner
        .pending_va_checks
        .insert(va_connection_id, (bca_session_id, encode(&fwd_check)));

    Ok(Json(CheckInitResponse {
        session_id: bca_session_id,
    }))
}

async fn check_result(
    State(state): State<DbbState>,
    Path(session_id): Path<u64>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let inner = state.0.lock().unwrap();
    match inner.pending_bca_results.get(&session_id) {
        Some(b64) => Ok(Json(serde_json::json!({ "fwd_randomizer": b64 }))),
        None => Err(ApiError(StatusCode::ACCEPTED, "pending".into())),
    }
}

async fn va_pending(
    State(state): State<DbbState>,
    headers: HeaderMap,
) -> Result<Json<PendingCheckResponse>, ApiError> {
    let connection_id = connection_id_from_headers(&headers).ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "X-Connection-Id header required".into(),
        )
    })?;

    let inner = state.0.lock().unwrap();
    match inner.pending_va_checks.get(&connection_id) {
        Some((bca_session_id, b64)) => Ok(Json(PendingCheckResponse {
            session_id: *bca_session_id,
            message: b64.clone(),
        })),
        None => Err(ApiError(StatusCode::NO_CONTENT, "no pending checks".into())),
    }
}

async fn va_randomizer(
    State(state): State<DbbState>,
    headers: HeaderMap,
    Path(session_id): Path<u64>,
    Json(body): Json<BinaryBody>,
) -> Result<StatusCode, ApiError> {
    let va_connection_id = connection_id_from_headers(&headers).ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "X-Connection-Id header required".into(),
        )
    })?;
    let msg = decode(&body.message)?;

    let mut inner = state.0.lock().unwrap();

    inner.pending_va_checks.remove(&va_connection_id);

    let output = inner
        .actor
        .process_input(ActorInput::IncomingMessage(DBBIncomingMessage {
            connection_id: session_id,
            message: ProtocolMessage::Randomizer(msg),
        }))
        .map_err(internal)?;

    let ActorOutput::OutgoingMessage(outgoing) = output else {
        return Err(internal("unexpected DBB output for randomizer"));
    };
    let ProtocolMessage::FwdRandomizer(fwd_rand) = outgoing.message else {
        return Err(internal("expected FwdRandomizer from DBB"));
    };

    inner
        .pending_bca_results
        .insert(session_id, encode(&fwd_rand));

    Ok(StatusCode::OK)
}

async fn eas_auth_voter(
    State(state): State<DbbState>,
    Json(body): Json<BinaryBody>,
) -> Result<StatusCode, ApiError> {
    let msg = decode(&body.message)?;
    let mut inner = state.0.lock().unwrap();
    inner
        .actor
        .process_input(ActorInput::EASMessage(EASMessage { message: msg }))
        .map_err(internal)?;
    Ok(StatusCode::OK)
}

async fn bulletins(
    State(state): State<DbbState>,
) -> Result<Json<BulletinWithTrackerList>, ApiError> {
    let inner = state.0.lock().unwrap();
    let bulletins = inner.bulletin_board.get_all_bulletins();
    let bulletins = bulletins
        .into_iter()
        .map(|b| BulletinWithTracker {
            tracker: match &b {
                Bulletin::VoterAuthorization(_) => "".into(),
                _ => compute_bulletin_hash(&b),
            },
            bulletin: b.into(),
        })
        .collect();
    Ok(Json(BulletinWithTrackerList { bulletins }))
}

async fn get_bulletin(
    State(state): State<DbbState>,
    Path(tracker): Path<String>,
) -> Result<Json<BulletinResponse>, ApiError> {
    let inner = state.0.lock().unwrap();
    match inner.bulletin_board.get_bulletin_tagged(&tracker) {
        Some(bulletin) => Ok(Json(bulletin)),
        None => Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("bulletin {tracker} not found"),
        )),
    }
}

/// Returns all bulletins for the voter who owns the given tracker.
/// Looks up the voter pseudonym from the BallotSubmission bulletin, then
/// fetches all bulletins for that pseudonym.
async fn bulletins_by_tracker(
    State(state): State<DbbState>,
    Path(tracker): Path<String>,
) -> Result<Json<BulletinList>, ApiError> {
    let inner = state.0.lock().unwrap();

    let submission_bulletin = inner
        .bulletin_board
        .get_bulletin(&tracker)
        .map_err(internal)?
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("tracker {tracker} not found"),
            )
        })?;

    let pseudonym = match &submission_bulletin {
        Bulletin::BallotSubmission(b) => b.data.ballot.data.voter_pseudonym.clone(),
        _ => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "tracker does not point to a BallotSubmission".into(),
            ));
        }
    };

    let bulletins = inner
        .bulletin_board
        .get_bulletins_by_pseudonym(pseudonym)
        .into_iter()
        .map(BulletinResponse::from)
        .collect();

    Ok(Json(BulletinList { bulletins }))
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router(state: DbbState) -> Router {
    Router::new()
        .route("/submit", post(submit))
        .route("/cast", post(cast))
        .route("/check", post(check))
        .route("/check/{session_id}/result", get(check_result))
        .route("/va/pending", get(va_pending))
        .route("/va/randomizer/{session_id}", post(va_randomizer))
        .route("/eas/auth-voter", post(eas_auth_voter))
        .route("/bulletins", get(bulletins))
        .route("/bulletin/{tracker}", get(get_bulletin))
        .route("/bulletins-by-tracker/{tracker}", get(bulletins_by_tracker))
        .with_state(state)
}
