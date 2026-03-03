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
//! Ballot checking uses a simple pending-message pattern: after processing a
//! CheckReq the DBB notifies the VA by storing a FwdCheckReq in a map keyed
//! by the VA's connection_id; the VA polls GET /va/pending to retrieve it.
//!
//! The SharedBulletinBoard wraps InMemoryBulletinBoard in an Arc<Mutex<>> so
//! the actor holds one half and the HTTP handlers hold the other, enabling the
//! GET /bulletin endpoint without relying on the test-only accessor.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};
use tower_http::cors::CorsLayer;

use votesecure::{
    bulletins::Bulletin,
    cryptography::{ElectionKey, SigningKey, VDeserializable, VSerializable, VerifyingKey},
    elections::{BallotTracker, ElectionHash, VoterPseudonym},
    messages::ProtocolMessage,
    participants::digital_ballot_box::{
        ActorInput, ActorOutput, BulletinBoard, BulletinType, Command, DBBIncomingMessage,
        DigitalBallotBoxActor, EASMessage, InMemoryBulletinBoard, InMemoryStorage,
    },
};

// ---------------------------------------------------------------------------
// Shared bulletin board
//
// The actor owns a SharedBulletinBoard; the HTTP handlers independently hold
// the same Arc so they can serve GET /bulletin without a test-only backdoor.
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

    /// Returns `(type_tag, serialized_bytes)` for the requested bulletin.
    /// `Bulletin` is an enum whose variants each implement `VSerializable`
    /// independently; we match here to dispatch to the right impl.
    fn get_bulletin_tagged(&self, tracker: &BallotTracker) -> Option<(&'static str, Vec<u8>)> {
        self.inner
            .lock()
            .unwrap()
            .get_bulletin(tracker)
            .ok()
            .flatten()
            .map(|b| match b {
                Bulletin::BallotSubmission(inner) => ("BallotSubmission", inner.ser()),
                Bulletin::VoterAuthorization(inner) => ("VoterAuthorization", inner.ser()),
                Bulletin::BallotCast(inner) => ("BallotCast", inner.ser()),
            })
    }
}

impl fmt::Debug for SharedBulletinBoard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedBulletinBoard")
    }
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

#[derive(Clone)]
struct DbbState(Arc<Mutex<DbbInner>>);

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct BinaryBody {
    message: String, // base64-encoded protocol message
}

#[derive(Serialize)]
struct SubmitResponse {
    /// Stable connection ID for this voter – must be sent as X-Connection-Id
    /// in future /cast and /va/* calls.
    connection_id: u64,
    tracker: String,
    tracker_message: String, // base64 TrackerMsg
}

#[derive(Serialize)]
struct CheckInitResponse {
    /// BCA should poll GET /check/{session_id}/result with this id.
    session_id: u64,
}

#[derive(Serialize)]
struct PendingCheckResponse {
    /// The BCA's session_id; the VA must send this to POST /va/randomizer/:session_id
    session_id: u64,
    message: String, // base64 FwdCheckReqMsg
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
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("base64: {e}")))?;
    T::deser(&bytes).map_err(|e| (StatusCode::BAD_REQUEST, format!("deser: {e:?}")))
}

fn internal(msg: impl ToString) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, msg.to_string())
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

/// VA submits an encrypted ballot.  Returns the connection_id (to be used in
/// future requests) and the ballot tracker.
async fn submit(
    State(state): State<DbbState>,
    headers: HeaderMap,
    Json(body): Json<BinaryBody>,
) -> Result<Json<SubmitResponse>, (StatusCode, String)> {
    let msg = decode(&body.message)?;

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

/// VA casts (finalises) their ballot.
async fn cast(
    State(state): State<DbbState>,
    headers: HeaderMap,
    Json(body): Json<BinaryBody>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let msg = decode(&body.message)?;
    let connection_id = connection_id_from_headers(&headers).ok_or_else(|| {
        (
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

/// BCA initiates a ballot check.  The DBB needs to involve the original VA, so
/// it looks up the VA's connection_id from the tracker, stores a pending
/// FwdCheckReq for the VA to poll, and returns the BCA session_id.
async fn check(
    State(state): State<DbbState>,
    Json(body): Json<BinaryBody>,
) -> Result<Json<CheckInitResponse>, (StatusCode, String)> {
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
            (
                StatusCode::NOT_FOUND,
                format!("no VA connection for tracker {tracker}"),
            )
        })?;

    // Tell the DBB actor which VA connection maps to this checking session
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

    // Store pending check for the VA to pick up via GET /va/pending
    inner
        .pending_va_checks
        .insert(va_connection_id, (bca_session_id, encode(&fwd_check)));

    Ok(Json(CheckInitResponse {
        session_id: bca_session_id,
    }))
}

/// BCA polls here until the VA has responded and the FwdRandomizer is ready.
async fn check_result(
    State(state): State<DbbState>,
    Path(session_id): Path<u64>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let inner = state.0.lock().unwrap();
    match inner.pending_bca_results.get(&session_id) {
        Some(b64) => Ok(Json(serde_json::json!({ "fwd_randomizer": b64 }))),
        None => Err((StatusCode::ACCEPTED, "pending".into())),
    }
}

/// VA polls here to learn whether a BCA has requested a check on their ballot.
async fn va_pending(
    State(state): State<DbbState>,
    headers: HeaderMap,
) -> Result<Json<PendingCheckResponse>, (StatusCode, String)> {
    let connection_id = connection_id_from_headers(&headers).ok_or_else(|| {
        (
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
        None => Err((StatusCode::NO_CONTENT, "no pending checks".into())),
    }
}

/// VA approves the check and sends their randomizer.  The DBB forwards it to
/// the BCA's checking session and stores the FwdRandomizer for polling.
async fn va_randomizer(
    State(state): State<DbbState>,
    headers: HeaderMap,
    Path(session_id): Path<u64>,
    Json(body): Json<BinaryBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    let va_connection_id = connection_id_from_headers(&headers).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "X-Connection-Id header required".into(),
        )
    })?;
    let msg = decode(&body.message)?;

    let mut inner = state.0.lock().unwrap();

    // Consume the pending check for this VA
    inner.pending_va_checks.remove(&va_connection_id);

    // Feed the Randomizer using the BCA's session_id as the connection_id so
    // the DBB routes it to the right checking session
    let output = inner
        .actor
        .process_input(ActorInput::IncomingMessage(DBBIncomingMessage {
            connection_id: session_id, // this is the bca_session_id
            message: ProtocolMessage::Randomizer(msg),
        }))
        .map_err(internal)?;

    let ActorOutput::OutgoingMessage(outgoing) = output else {
        return Err(internal("unexpected DBB output for randomizer"));
    };
    let ProtocolMessage::FwdRandomizer(fwd_rand) = outgoing.message else {
        return Err(internal("expected FwdRandomizer from DBB"));
    };

    // Store for BCA to pick up via GET /check/:session_id/result
    inner
        .pending_bca_results
        .insert(session_id, encode(&fwd_rand));

    Ok(StatusCode::OK)
}

/// EAS notifies the DBB that a voter has been authorised.
async fn eas_auth_voter(
    State(state): State<DbbState>,
    Json(body): Json<BinaryBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    let msg = decode(&body.message)?;
    let mut inner = state.0.lock().unwrap();
    inner
        .actor
        .process_input(ActorInput::EASMessage(EASMessage { message: msg }))
        .map_err(internal)?;
    Ok(StatusCode::OK)
}

/// Fetch a bulletin by its tracker (used by the VA's WASM module after submission
/// and by the BCA before initiating a check).
async fn get_bulletin(
    State(state): State<DbbState>,
    Path(tracker): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let inner = state.0.lock().unwrap();
    match inner.bulletin_board.get_bulletin_tagged(&tracker) {
        Some((type_tag, bytes)) => Ok(Json(
            serde_json::json!({ "type": type_tag, "data": B64.encode(bytes) }),
        )),
        None => Err((
            StatusCode::NOT_FOUND,
            format!("bulletin {tracker} not found"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Service entry point
// ---------------------------------------------------------------------------

pub async fn serve(
    election_hash: ElectionHash,
    dbb_signing_key: SigningKey,
    dbb_verifying_key: VerifyingKey,
    eas_verifying_key: VerifyingKey,
    election_public_key: ElectionKey,
    port: u16,
) {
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

    let state = DbbState(Arc::new(Mutex::new(DbbInner {
        actor,
        bulletin_board,
        next_connection_id: 1,
        pending_va_checks: HashMap::new(),
        pending_bca_results: HashMap::new(),
        tracker_to_conn: HashMap::new(),
    })));

    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/submit", post(submit))
        .route("/cast", post(cast))
        .route("/check", post(check))
        .route("/check/:session_id/result", get(check_result))
        .route("/va/pending", get(va_pending))
        .route("/va/randomizer/:session_id", post(va_randomizer))
        .route("/eas/auth-voter", post(eas_auth_voter))
        .route("/bulletin/:tracker", get(get_bulletin))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}"))
        .await
        .unwrap();
    tracing::info!("DBB listening on :{port}");
    axum::serve(listener, app).await.unwrap();
}
