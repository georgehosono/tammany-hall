//! Standalone HTTP server for real arkworks/Groth16 proving, keyed per real
//! election candidate:
//!
//! - `POST /setup { candidate_id }`: fetches the real election spec from
//!   `services`, computes that candidate's real message-point encoding
//!   (`election_params.rs`), and runs (or reuses a cached) Groth16 setup for
//!   it -- returns the verifying key and the circuit-constant bytes a
//!   `BallotPayout` deployment for this candidate needs. Used by the
//!   Deploy Contract page.
//! - `GET /candidate-for-message?message_hex=0x..`: reverse-looks-up which
//!   real candidate a deployed contract's on-chain `acceptedMessage`
//!   corresponds to (by recomputing every candidate's message point and
//!   matching) -- used by the Sell Vote page to show which candidate a
//!   contract pays out for.
//! - `POST /prove { cast_tracker, randomizer_b64, candidate_id }`: fetches a
//!   real, already-cast ballot from `services`' bulletin board (given its
//!   cast tracker) and the caller's ballot randomizer `r_s`, proves the real
//!   relation against them via `crate::arkworks_prove`, and returns
//!   `{ nullifier, a, b, c }` -- ready to pass directly as `claimPayout`'s
//!   four arguments.
//! - `GET /noir-blob/{cast_tracker}`: fetches and decodes the same real cast
//!   ballot, but returns only its *public* fields (blob bytes, DBB signature)
//!   in the Noir circuit's exact input shape -- no randomizer involved. This
//!   backs the Noir/UltraHonk proving path, which runs entirely in the
//!   browser: the randomizer (the one real secret in this relation) is
//!   supplied and used locally by the browser, and this route exists only
//!   because decoding VoteSecure's binary bulletin format has no JS/TS
//!   implementation, not because the proof itself needs a server.
//!
//! Deliberately its own process rather than a route on `services` -- proving
//! is CPU-bound circuit work with nothing to do with VoteSecure's own
//! authority/ballotbox/authentication protocol, and bundling it into that
//! crate would tie an unrelated dependency (the whole arkworks/Groth16
//! proving stack) to it. `ark-groth16`'s `parallel` feature is intentionally
//! left disabled workspace-wide (see `Cargo.toml`'s comment) so the exact
//! same proving code stays wasm32-buildable -- this server therefore runs
//! proving single-threaded, same cost as measured in the migration plan
//! (roughly a minute/setup-or-proof once windowed, see that plan for exact
//! numbers).
//!
//! Run with: cargo run --release --bin prover_server
//! Or: PORT=3002 SERVICES_URL=http://localhost:3001 cargo run --release --bin prover_server

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use sell_vote::arkworks_prove::{
    key_exists, load, pk_verifying_key, prove_to_output, setup, vk_solidity_constants, ProveOutput,
    ProvingContext,
};
use sell_vote::election_params::{election_params_for_candidate, fetch_election, CandidateParamsError, FetchElectionError};
use sell_vote::noir_bridge::{public_fields, NoirPublicFields};
use sell_vote::real_witness::{fetch_real_ballot_witness, fetch_real_bulletin, RealWitnessError};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tower_http::cors::CorsLayer;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl From<RealWitnessError> for ApiError {
    fn from(e: RealWitnessError) -> Self {
        let status = match e {
            RealWitnessError::NotFound(_) => StatusCode::NOT_FOUND,
            RealWitnessError::WrongBulletinKind | RealWitnessError::Decode(_) => StatusCode::BAD_REQUEST,
            RealWitnessError::Http(_) => StatusCode::BAD_GATEWAY,
        };
        ApiError(status, e.to_string())
    }
}

impl From<FetchElectionError> for ApiError {
    fn from(e: FetchElectionError) -> Self {
        ApiError(StatusCode::BAD_GATEWAY, e.to_string())
    }
}

impl From<CandidateParamsError> for ApiError {
    fn from(e: CandidateParamsError) -> Self {
        let status = match e {
            CandidateParamsError::UnknownCandidate(_) => StatusCode::NOT_FOUND,
            CandidateParamsError::Encoding(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

struct ProverInner {
    services_url: String,
    /// Per-candidate Groth16 proving contexts -- each candidate's `message`
    /// circuit constant differs, so each needs its own setup (see
    /// `election_params.rs`). Lazily populated by [`get_or_setup_context`]
    /// on first use (loading a cached key from disk if `bin/prover_server`
    /// was already run for this candidate in a previous process, otherwise
    /// running a fresh, expensive `setup`).
    contexts: Mutex<HashMap<String, Arc<ProvingContext>>>,
}

#[derive(Clone)]
struct ProverState(Arc<ProverInner>);

/// Returns the cached [`ProvingContext`] for `candidate_id`, loading it from
/// disk or (if this is the first time this candidate has ever been set up)
/// running a real, ~1-2 minute Groth16 setup for it.
async fn get_or_setup_context(state: &ProverState, candidate_id: &str) -> Result<Arc<ProvingContext>, ApiError> {
    {
        let contexts = state.0.contexts.lock().await;
        if let Some(ctx) = contexts.get(candidate_id) {
            return Ok(ctx.clone());
        }
    }

    let election = fetch_election(&state.0.services_url).await?;
    let params = election_params_for_candidate(&election, candidate_id)?;

    let key = candidate_id.to_string();
    let ctx = tokio::task::spawn_blocking(move || {
        if key_exists(&key) {
            load(&key)
        } else {
            setup(&params, &key)
        }
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("setup task panicked: {e}")))?;

    let ctx = Arc::new(ctx);
    state.0.contexts.lock().await.insert(candidate_id.to_string(), ctx.clone());
    Ok(ctx)
}

/// Named to match `Groth16Verifier.VerifyingKey`'s Solidity struct fields
/// exactly, in order -- the frontend passes this object straight through as
/// that constructor argument.
#[derive(Serialize)]
struct VkJson {
    #[serde(rename = "alphaX")]
    alpha_x: String,
    #[serde(rename = "alphaY")]
    alpha_y: String,
    #[serde(rename = "betaX1")]
    beta_x1: String,
    #[serde(rename = "betaX0")]
    beta_x0: String,
    #[serde(rename = "betaY1")]
    beta_y1: String,
    #[serde(rename = "betaY0")]
    beta_y0: String,
    #[serde(rename = "gammaX1")]
    gamma_x1: String,
    #[serde(rename = "gammaX0")]
    gamma_x0: String,
    #[serde(rename = "gammaY1")]
    gamma_y1: String,
    #[serde(rename = "gammaY0")]
    gamma_y0: String,
    #[serde(rename = "deltaX1")]
    delta_x1: String,
    #[serde(rename = "deltaX0")]
    delta_x0: String,
    #[serde(rename = "deltaY1")]
    delta_y1: String,
    #[serde(rename = "deltaY0")]
    delta_y0: String,
    #[serde(rename = "ic0X")]
    ic0_x: String,
    #[serde(rename = "ic0Y")]
    ic0_y: String,
    #[serde(rename = "ic1X")]
    ic1_x: String,
    #[serde(rename = "ic1Y")]
    ic1_y: String,
}

impl From<Vec<(&'static str, String)>> for VkJson {
    /// `vk_solidity_constants`' fixed field order (see its own docs) --
    /// matches this struct's field order and `Groth16Verifier.VerifyingKey`'s
    /// exactly.
    fn from(fields: Vec<(&'static str, String)>) -> Self {
        let v: Vec<String> = fields.into_iter().map(|(_, v)| v).collect();
        VkJson {
            alpha_x: v[0].clone(),
            alpha_y: v[1].clone(),
            beta_x1: v[2].clone(),
            beta_x0: v[3].clone(),
            beta_y1: v[4].clone(),
            beta_y0: v[5].clone(),
            gamma_x1: v[6].clone(),
            gamma_x0: v[7].clone(),
            gamma_y1: v[8].clone(),
            gamma_y0: v[9].clone(),
            delta_x1: v[10].clone(),
            delta_x0: v[11].clone(),
            delta_y1: v[12].clone(),
            delta_y0: v[13].clone(),
            ic0_x: v[14].clone(),
            ic0_y: v[15].clone(),
            ic1_x: v[16].clone(),
            ic1_y: v[17].clone(),
        }
    }
}

#[derive(Deserialize)]
struct SetupRequest {
    candidate_id: String,
}

#[derive(Serialize)]
struct SetupResponse {
    candidate_id: String,
    candidate_name: String,
    message_hex: String,
    dbb_verifying_key_hex: String,
    /// 64 bytes (SHA3-512) -- doesn't fit a `bytes32` constructor arg
    /// directly, see `BallotPayout.sol`'s `electionHash` docs. The frontend
    /// compresses this the same way `Deploy.s.sol`'s demo path already did:
    /// `keccak256` of the raw bytes.
    election_hash_hex: String,
    vk: VkJson,
}

async fn setup_handler(
    State(state): State<ProverState>,
    Json(req): Json<SetupRequest>,
) -> Result<Json<SetupResponse>, ApiError> {
    let election = fetch_election(&state.0.services_url).await?;
    let candidate = election
        .candidates
        .iter()
        .find(|c| c.id == req.candidate_id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("candidate `{}` not found", req.candidate_id)))?
        .clone();
    let params = election_params_for_candidate(&election, &req.candidate_id)?;

    let ctx = get_or_setup_context(&state, &req.candidate_id).await?;
    let vk = pk_verifying_key(&ctx);

    Ok(Json(SetupResponse {
        candidate_id: req.candidate_id,
        candidate_name: candidate.name,
        message_hex: format!("0x{}", hex::encode(params.message_bytes())),
        dbb_verifying_key_hex: format!("0x{}", hex::encode(params.dbb_verifying_key_bytes())),
        election_hash_hex: format!("0x{}", hex::encode(election.election_hash)),
        vk: vk_solidity_constants(vk).into(),
    }))
}

#[derive(Deserialize)]
struct CandidateForMessageQuery {
    message_hex: String,
}

#[derive(Serialize)]
struct CandidateForMessageResponse {
    candidate_id: String,
    candidate_name: String,
}

async fn candidate_for_message_handler(
    State(state): State<ProverState>,
    Query(query): Query<CandidateForMessageQuery>,
) -> Result<Json<CandidateForMessageResponse>, ApiError> {
    let target = query.message_hex.trim_start_matches("0x").to_lowercase();
    let election = fetch_election(&state.0.services_url).await?;

    for candidate in &election.candidates {
        let params = election_params_for_candidate(&election, &candidate.id)?;
        if hex::encode(params.message_bytes()) == target {
            return Ok(Json(CandidateForMessageResponse {
                candidate_id: candidate.id.clone(),
                candidate_name: candidate.name.clone(),
            }));
        }
    }

    Err(ApiError(StatusCode::NOT_FOUND, "no candidate matches this message".to_string()))
}

/// Body for `POST /prove`: the cast tracker identifies *which* real,
/// DBB-signed ballot to prove against (from the Election page's "Sell Your
/// Vote" card, the tracker shown *after casting*, not the earlier
/// submission tracker); `randomizer_b64` is that same ballot's `r_s`;
/// `candidate_id` selects which candidate's proving key to prove with (must
/// match the `BallotPayout` deployment being claimed against).
#[derive(Deserialize)]
struct ProveRequest {
    cast_tracker: String,
    randomizer_b64: String,
    candidate_id: String,
}

/// `{nullifier, a, b, c}`, exactly `BallotPayout.claimPayout`'s four
/// arguments -- not an opaque blob (see the migration plan on why: the
/// original halo2 calldata-shape bug this avoids).
async fn prove_handler(
    State(state): State<ProverState>,
    Json(req): Json<ProveRequest>,
) -> Result<Json<ProveOutput>, ApiError> {
    let election = fetch_election(&state.0.services_url).await?;
    let params = election_params_for_candidate(&election, &req.candidate_id)?;

    let witness =
        fetch_real_ballot_witness(&state.0.services_url, &req.cast_tracker, &req.randomizer_b64, &params).await?;

    let ctx = get_or_setup_context(&state, &req.candidate_id).await?;
    let output = tokio::task::spawn_blocking(move || prove_to_output(&ctx, &witness))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("proving task panicked: {e}")))?
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.to_string()))?;

    Ok(Json(output))
}

/// The real cast ballot's public fields, in the Noir circuit's exact input
/// shape -- everything the browser needs to prove locally except `w` (the
/// randomizer), which it already has from the pasted `r_s` and derives
/// itself (plain big-integer limb-splitting, no cryptography, no network).
async fn noir_blob_handler(
    State(state): State<ProverState>,
    Path(cast_tracker): Path<String>,
) -> Result<Json<NoirPublicFields>, ApiError> {
    let bulletin = fetch_real_bulletin(&state.0.services_url, &cast_tracker).await?;
    Ok(Json(public_fields(&bulletin)))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| "prover_server=info".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let services_url = std::env::var("SERVICES_URL").unwrap_or_else(|_| "http://localhost:3001".to_string());
    let state = ProverState(Arc::new(ProverInner { services_url, contexts: Mutex::new(HashMap::new()) }));

    let port: u16 = std::env::var("PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(3002);

    let app = Router::new()
        .route("/setup", post(setup_handler))
        .route("/candidate-for-message", get(candidate_for_message_handler))
        .route("/prove", post(prove_handler))
        .route("/noir-blob/{cast_tracker}", get(noir_blob_handler))
        .with_state(state)
        .layer(CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.unwrap();
    tracing::info!("Prover server listening on :{port}");
    axum::serve(listener, app).await.unwrap();
}
