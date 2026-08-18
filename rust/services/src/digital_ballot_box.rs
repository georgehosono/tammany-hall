//! Digital Ballot Box (DBB) service.
//!
//! Endpoints:
//!   POST /submit                  – VA submits a signed ballot, gets back a tracker
//!   POST /cast                    – VA casts their ballot
//!   POST /check                   – BCA initiates a ballot check
//!   GET  /check/:session_id/result – BCA polls for the forwarded randomizer
//!   GET  /va/pending              – VA polls for a pending FwdCheckReq
//!   POST /va/randomizer/:session_id – VA sends their randomizer (approving the check)
//!   GET  /bulletins                – List all bulletins
//!   GET  /bulletin/:tracker        – Fetch a bulletin by its tracker hash
//!   GET  /bulletins-by-tracker/:tracker – All bulletins for the tracker's voter
//!
//! `DbbState` is public so `main.rs` can construct one and hand it to both
//! this router and the EAS's. As of VoteSecure v1.4 the EAS no longer talks
//! to the DBB at all -- voter authorization is a token the EAS hands
//! directly to the VA (see `election_authority.rs`'s `auth_finish`), which
//! the VA then includes in its own ballot submission and cast requests.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use sha3::Digest;
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

use crate::wire::{decode, encode, internal};
use crate::{ApiError, config::ElectionConfig};
use common::messages::{
    BinaryBody, BulletinList, BulletinResponse, BulletinWithTracker, BulletinWithTrackerList,
    CheckInitResponse, PendingCheckResponse, SubmitResponse,
};
use votesecure::{
    bulletins::Bulletin,
    cryptography::{BallotCiphertext, Hasher256, HasherTrait, VSerializable},
    elections::{BallotTracker, VoterPseudonym},
    messages::ProtocolMsg,
    participants::digital_ballot_box::{
        ActorInput, ActorOutput, BulletinBoard, Command, DBBIncomingMessage, DigitalBallotBoxActor,
        InMemoryBulletinBoard,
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
    let mut hasher = Hasher256::hasher();
    hasher.update(bulletin.ser());
    let result = hasher.finalize();
    hex::encode(result)
}

impl BulletinBoard for SharedBulletinBoard {
    fn append_bulletin_atomic<F>(&mut self, build: F) -> Result<BallotTracker, String>
    where
        F: Fn(&Self) -> Result<Bulletin, String>,
    {
        // `build` may call back into `self` (e.g. `get_last_bulletin_hash`,
        // `has_ciphertext`) to perform its board-dependent checks, and each
        // of those individually locks `self.inner` -- so `build` must run
        // *before* (not while holding) the lock taken below, or it would
        // deadlock against itself (`std::sync::Mutex` isn't reentrant).
        // This means there's a real build-then-append gap here, but this
        // demo server already serializes every DBB operation through
        // `DbbState`'s own outer lock (every handler below takes
        // `state.0.lock()` before touching `inner.actor`), so there's no
        // actual concurrent writer for that gap to race against.
        let bulletin = build(self)?;
        self.inner
            .lock()
            .unwrap()
            .append_bulletin_atomic(|_| Ok(bulletin.clone()))
    }

    fn get_bulletin(&self, tracker: &BallotTracker) -> Result<Option<Bulletin>, String> {
        self.inner.lock().unwrap().get_bulletin(tracker)
    }

    fn get_all_bulletins(&self) -> Vec<Bulletin> {
        self.inner.lock().unwrap().get_all_bulletins()
    }

    fn get_bulletins_by_type(&self, bulletin_type: &str) -> Vec<Bulletin> {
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

    fn get_bulletins_by_type_and_pseudonym(
        &self,
        bulletin_type: &str,
        voter_pseudonym: VoterPseudonym,
    ) -> Vec<Bulletin> {
        self.inner
            .lock()
            .unwrap()
            .get_bulletins_by_type_and_pseudonym(bulletin_type, voter_pseudonym)
    }

    fn has_ciphertext(&self, ciphertext: &BallotCiphertext) -> Result<bool, String> {
        self.inner.lock().unwrap().has_ciphertext(ciphertext)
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
    actor: DigitalBallotBoxActor<SharedBulletinBoard>,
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
    pub fn new(cfg: ElectionConfig) -> Self {
        let bulletin_board = SharedBulletinBoard::new();
        let actor = DigitalBallotBoxActor::new(
            bulletin_board.clone(),
            cfg.election_hash,
            cfg.dbb_signing_key.clone(),
            cfg.dbb_signing_key.verifying_key(),
            cfg.eas_signing_key.verifying_key(),
            cfg.election_public_key,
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
}

impl DbbInner {
    /// Feeds an incoming protocol message from `connection_id` to the DBB
    /// actor. Every handler below that receives a message from a connection
    /// goes through this, so actor errors turn into `ApiError`s uniformly.
    fn handle_message(
        &mut self,
        connection_id: u64,
        message: ProtocolMsg,
    ) -> Result<ActorOutput, ApiError> {
        self.actor
            .process_input(ActorInput::IncomingMessage(DBBIncomingMessage {
                connection_id,
                message,
            }))
            .map_err(internal)
    }

    /// Feeds a host command (as opposed to a connection's message, see
    /// `handle_message`) to the DBB actor, same uniform error handling.
    fn handle_command(&mut self, command: Command) -> Result<ActorOutput, ApiError> {
        self.actor
            .process_input(ActorInput::Command(command))
            .map_err(internal)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// `X-Connection-Id` if present and parseable, `None` otherwise -- for
/// `submit`, the only handler where a missing header means "assign a new
/// connection" rather than an error. Every other handler that needs the
/// header requires it; see `require_connection_id`.
fn connection_id_from_headers(headers: &HeaderMap) -> Option<u64> {
    headers
        .get("x-connection-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
}

/// Like `connection_id_from_headers`, but a missing/unparseable header is a
/// 400 rather than `None` -- for handlers where the caller must already have
/// an assigned connection id (everything except `submit`).
fn require_connection_id(headers: &HeaderMap) -> Result<u64, ApiError> {
    connection_id_from_headers(headers).ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "X-Connection-Id header required".into(),
        )
    })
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

    let output = inner.handle_message(connection_id, ProtocolMsg::SubmitSignedBallot(msg))?;

    let ActorOutput::OutgoingMessage(outgoing) = output else {
        return Err(internal("unexpected DBB output for submit"));
    };
    let ProtocolMsg::ReturnBallotTracker(tracker_msg) = outgoing.message else {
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
    let connection_id = require_connection_id(&headers)?;

    let mut inner = state.0.lock().unwrap();
    let output = inner.handle_message(connection_id, ProtocolMsg::CastReq(msg))?;

    let ActorOutput::OutgoingMessage(outgoing) = output else {
        return Err(internal("unexpected DBB output for cast"));
    };
    let ProtocolMsg::CastConf(cast_conf) = outgoing.message else {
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

    let output = inner.handle_message(bca_session_id, ProtocolMsg::CheckReq(msg))?;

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

    let provide_output = inner.handle_command(Command::ProvideVAConnection {
        checking_session_id: bca_session_id,
        va_connection_id,
    })?;

    let ActorOutput::OutgoingMessage(outgoing) = provide_output else {
        return Err(internal(
            "expected OutgoingMessage after ProvideVAConnection",
        ));
    };
    let ProtocolMsg::FwdCheckReq(fwd_check) = outgoing.message else {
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
    let connection_id = require_connection_id(&headers)?;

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
    let va_connection_id = require_connection_id(&headers)?;
    let msg = decode(&body.message)?;

    let mut inner = state.0.lock().unwrap();

    inner.pending_va_checks.remove(&va_connection_id);

    let output = inner.handle_message(session_id, ProtocolMsg::Randomizer(msg))?;

    let ActorOutput::OutgoingMessage(outgoing) = output else {
        return Err(internal("unexpected DBB output for randomizer"));
    };
    let ProtocolMsg::FwdRandomizer(fwd_rand) = outgoing.message else {
        return Err(internal("expected FwdRandomizer from DBB"));
    };

    inner
        .pending_bca_results
        .insert(session_id, encode(&fwd_rand));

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
            tracker: compute_bulletin_hash(&b),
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
/// Looks up the voter pseudonym from the tracked bulletin, then fetches all
/// bulletins for that pseudonym.
async fn bulletins_by_tracker(
    State(state): State<DbbState>,
    Path(tracker): Path<String>,
) -> Result<Json<BulletinList>, ApiError> {
    let inner = state.0.lock().unwrap();

    let tracked_bulletin = inner
        .bulletin_board
        .get_bulletin(&tracker)
        .map_err(internal)?
        .ok_or_else(|| {
            ApiError(
                StatusCode::NOT_FOUND,
                format!("tracker {tracker} not found"),
            )
        })?;

    let pseudonym = tracked_bulletin
        .data
        .contents
        .voter_pseudonym()
        .ok_or_else(|| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "tracker does not point to a voter-specific bulletin".into(),
            )
        })?;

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
        .route("/bulletins", get(bulletins))
        .route("/bulletin/{tracker}", get(get_bulletin))
        .route("/bulletins-by-tracker/{tracker}", get(bulletins_by_tracker))
        .with_state(state)
}
