use std::{cell::RefCell, rc::Rc};

use js_sys::Uint8Array;
use serde::Deserialize;
use votesecure::bulletins::{BallotCastBulletin, BallotSubBulletin, Bulletin, VoterAuthBulletin};
use votesecure::cryptography::{ElectionKey, VDeserializable, VSerializable, VerifyingKey};
use votesecure::elections::ElectionHash;
use votesecure::messages::{
    AuthFinishMsg, AuthReqMsg, AuthVoterMsg, CastConfMsg, CastReqMsg, CheckReqMsg,
    ConfirmAuthorizationMsg, FwdCheckReqMsg, FwdRandomizerMsg, HandTokenMsg, ProtocolMessage,
    RandomizerMsg, SignedBallotMsg, TrackerMsg,
};
use votesecure::participants::voting_application::sub_actors::{
    authentication::AuthenticationOutput, casting::CastingOutput, checking::CheckingOutput,
    submission::SubmissionOutput,
};
use votesecure::{
    ActorInput, AuthenticationInput, Ballot, BallotCheckOutcome, CastingInput, CheckingInput,
    Command, SubmissionInput, SubprotocolInput, SubprotocolOutput, TopLevelActor,
};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

// ── Election schema (server response) ────────────────────────────────────────

#[derive(Deserialize)]
struct ElectionSchema {
    id: String,
    title: String,
    description: String,
    status: String,
    candidates: Vec<CandidateSchema>,
    /// SHA-3-512 election hash (64 bytes, hex-encoded).
    election_hash: String,
    /// EAS Ed25519 verifying key (32 bytes, hex-encoded).
    eas_verifying_key: String,
    /// DBB Ed25519 verifying key (32 bytes, hex-encoded).
    dbb_verifying_key: String,
    /// Naor-Yung election public key (64 bytes, hex-encoded).
    election_public_key: String,
}

#[derive(Deserialize)]
struct CandidateSchema {
    id: String,
    name: String,
    description: String,
}

// Internal candidate record stored on VotingApplication.
struct CandidateRecord {
    id: String,
    name: String,
    description: String,
}

// ── ProtocolMessage byte encoding ────────────────────────────────────────────
//
// Format: [type_tag: u8, ...VSerializable bytes of inner type]
//
// Tags match ProtocolMessage variant declaration order:
//   0  AuthReq                 7  CastReq
//   1  HandToken               8  CastConf
//   2  AuthFinish              9  CheckReq
//   3  AuthVoter              10  FwdCheckReq
//   4  ConfirmAuthorization   11  Randomizer
//   5  SubmitSignedBallot     12  FwdRandomizer
//   6  ReturnBallotTracker

fn encode_protocol_message(msg: &ProtocolMessage) -> Vec<u8> {
    let (tag, inner): (u8, Vec<u8>) = match msg {
        ProtocolMessage::AuthReq(m) => (0, m.ser()),
        ProtocolMessage::HandToken(m) => (1, m.ser()),
        ProtocolMessage::AuthFinish(m) => (2, m.ser()),
        ProtocolMessage::AuthVoter(m) => (3, m.ser()),
        ProtocolMessage::ConfirmAuthorization(m) => (4, m.ser()),
        ProtocolMessage::SubmitSignedBallot(m) => (5, m.ser()),
        ProtocolMessage::ReturnBallotTracker(m) => (6, m.ser()),
        ProtocolMessage::CastReq(m) => (7, m.ser()),
        ProtocolMessage::CastConf(m) => (8, m.ser()),
        ProtocolMessage::CheckReq(m) => (9, m.ser()),
        ProtocolMessage::FwdCheckReq(m) => (10, m.ser()),
        ProtocolMessage::Randomizer(m) => (11, m.ser()),
        ProtocolMessage::FwdRandomizer(m) => (12, m.ser()),
    };
    let mut out = vec![tag];
    out.extend(inner);
    out
}

fn decode_protocol_message(bytes: &[u8]) -> Result<ProtocolMessage, JsError> {
    let (&tag, rest) = bytes
        .split_first()
        .ok_or_else(|| JsError::new("empty protocol message bytes"))?;
    let err = |e: &dyn std::fmt::Display| JsError::new(&e.to_string());
    match tag {
        0 => AuthReqMsg::deser(rest)
            .map(ProtocolMessage::AuthReq)
            .map_err(|e| err(&e)),
        1 => HandTokenMsg::deser(rest)
            .map(ProtocolMessage::HandToken)
            .map_err(|e| err(&e)),
        2 => AuthFinishMsg::deser(rest)
            .map(ProtocolMessage::AuthFinish)
            .map_err(|e| err(&e)),
        3 => AuthVoterMsg::deser(rest)
            .map(ProtocolMessage::AuthVoter)
            .map_err(|e| err(&e)),
        4 => ConfirmAuthorizationMsg::deser(rest)
            .map(ProtocolMessage::ConfirmAuthorization)
            .map_err(|e| err(&e)),
        5 => SignedBallotMsg::deser(rest)
            .map(ProtocolMessage::SubmitSignedBallot)
            .map_err(|e| err(&e)),
        6 => TrackerMsg::deser(rest)
            .map(ProtocolMessage::ReturnBallotTracker)
            .map_err(|e| err(&e)),
        7 => CastReqMsg::deser(rest)
            .map(ProtocolMessage::CastReq)
            .map_err(|e| err(&e)),
        8 => CastConfMsg::deser(rest)
            .map(ProtocolMessage::CastConf)
            .map_err(|e| err(&e)),
        9 => CheckReqMsg::deser(rest)
            .map(ProtocolMessage::CheckReq)
            .map_err(|e| err(&e)),
        10 => FwdCheckReqMsg::deser(rest)
            .map(ProtocolMessage::FwdCheckReq)
            .map_err(|e| err(&e)),
        11 => RandomizerMsg::deser(rest)
            .map(ProtocolMessage::Randomizer)
            .map_err(|e| err(&e)),
        12 => FwdRandomizerMsg::deser(rest)
            .map(ProtocolMessage::FwdRandomizer)
            .map_err(|e| err(&e)),
        n => Err(JsError::new(&format!("unknown protocol message tag: {n}"))),
    }
}

// ── Bulletin byte encoding ────────────────────────────────────────────────────
//
// Format: [type_tag: u8, ...VSerializable bytes of inner type]
//
// Tags match Bulletin variant declaration order:
//   0  BallotSubmission
//   1  VoterAuthorization
//   2  BallotCast

fn decode_bulletin(bytes: &[u8]) -> Result<Bulletin, JsError> {
    let (&tag, rest) = bytes
        .split_first()
        .ok_or_else(|| JsError::new("empty bulletin bytes"))?;
    let err = |e: &dyn std::fmt::Display| JsError::new(&e.to_string());
    match tag {
        0 => BallotSubBulletin::deser(rest)
            .map(Bulletin::BallotSubmission)
            .map_err(|e| err(&e)),
        1 => VoterAuthBulletin::deser(rest)
            .map(Bulletin::VoterAuthorization)
            .map_err(|e| err(&e)),
        2 => BallotCastBulletin::deser(rest)
            .map(Bulletin::BallotCast)
            .map_err(|e| err(&e)),
        n => Err(JsError::new(&format!("unknown bulletin tag: {n}"))),
    }
}

// ── Hex helper ────────────────────────────────────────────────────────────────

fn decode_hex(s: &str) -> Result<Vec<u8>, JsError> {
    if s.len() % 2 != 0 {
        return Err(JsError::new("hex string has odd length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| JsError::new(&format!("invalid hex: {e}")))
        })
        .collect()
}

// ── HTTP helpers ──────────────────────────────────────────────────────────────

async fn post_bytes(url: &str, body: &[u8]) -> Result<Vec<u8>, JsError> {
    let response = gloo_net::http::Request::post(url)
        .header("Content-Type", "application/octet-stream")
        .body(Uint8Array::from(body))
        .map_err(|e| JsError::new(&e.to_string()))?
        .send()
        .await
        .map_err(|e| JsError::new(&e.to_string()))?;
    response
        .binary()
        .await
        .map_err(|e| JsError::new(&e.to_string()))
}

async fn get_bytes(url: &str) -> Result<Vec<u8>, JsError> {
    let response = gloo_net::http::Request::get(url)
        .send()
        .await
        .map_err(|e| JsError::new(&e.to_string()))?;
    response
        .binary()
        .await
        .map_err(|e| JsError::new(&e.to_string()))
}

// ── Protocol loop helpers ─────────────────────────────────────────────────────
//
// Each loop drives a subprotocol forward until a terminal state, handling any
// SendMessage outputs by POSTing to the appropriate server endpoint and feeding
// the response back as a NetworkMessage input.
//
// The `actor` RefCell borrow is always released before any `.await` point.

async fn run_auth_loop(
    actor: Rc<RefCell<TopLevelActor>>,
    mut current: SubprotocolOutput,
    eas_url: String,
) -> Result<JsValue, JsValue> {
    loop {
        match current {
            SubprotocolOutput::Authentication(AuthenticationOutput::SendMessage(msg)) => {
                let bytes = encode_protocol_message(&msg);
                let resp = post_bytes(&eas_url, &bytes).await.map_err(JsValue::from)?;
                let resp_msg = decode_protocol_message(&resp).map_err(JsValue::from)?;
                current = actor
                    .borrow_mut()
                    .process_input(ActorInput::SubprotocolInput(
                        SubprotocolInput::Authentication(AuthenticationInput::NetworkMessage(
                            resp_msg,
                        )),
                    ))
                    .map_err(|e| JsValue::from(JsError::new(&e)))?;
            }
            SubprotocolOutput::Authentication(AuthenticationOutput::RequestThirdPartyAuth(
                token,
            )) => {
                // Return the OAuth URL to JS so it can redirect the user.
                return Ok(JsValue::from_str(&token));
            }
            SubprotocolOutput::Authentication(AuthenticationOutput::Success(_)) => {
                return Ok(JsValue::null());
            }
            SubprotocolOutput::Authentication(AuthenticationOutput::Failure(msg)) => {
                return Err(JsValue::from(JsError::new(&msg)));
            }
            _ => {
                return Err(JsValue::from(JsError::new(
                    "unexpected output type during authentication",
                )));
            }
        }
    }
}

async fn run_submission_loop(
    actor: Rc<RefCell<TopLevelActor>>,
    mut current: SubprotocolOutput,
    dbb_url: String,
    pbb_url: String,
) -> Result<JsValue, JsValue> {
    loop {
        match current {
            SubprotocolOutput::Submission(SubmissionOutput::SendMessage(msg)) => {
                let bytes = encode_protocol_message(&msg);
                let resp = post_bytes(&dbb_url, &bytes).await.map_err(JsValue::from)?;
                let resp_msg = decode_protocol_message(&resp).map_err(JsValue::from)?;
                current = actor
                    .borrow_mut()
                    .process_input(ActorInput::SubprotocolInput(SubprotocolInput::Submission(
                        SubmissionInput::NetworkMessage(resp_msg),
                    )))
                    .map_err(|e| JsValue::from(JsError::new(&e)))?;
            }
            SubprotocolOutput::Submission(SubmissionOutput::FetchBulletin(tracker)) => {
                let bulletin_bytes = get_bytes(&format!("{pbb_url}/{tracker}"))
                    .await
                    .map_err(JsValue::from)?;
                let bulletin = decode_bulletin(&bulletin_bytes).map_err(JsValue::from)?;
                current = actor
                    .borrow_mut()
                    .process_input(ActorInput::SubprotocolInput(SubprotocolInput::Submission(
                        SubmissionInput::PBBData(bulletin),
                    )))
                    .map_err(|e| JsValue::from(JsError::new(&e)))?;
            }
            SubprotocolOutput::Submission(SubmissionOutput::Success(success)) => {
                return Ok(JsValue::from_str(&success.tracker));
            }
            SubprotocolOutput::Submission(SubmissionOutput::Failure(msg)) => {
                return Err(JsValue::from(JsError::new(&msg)));
            }
            _ => {
                return Err(JsValue::from(JsError::new(
                    "unexpected output type during submission",
                )));
            }
        }
    }
}

async fn run_casting_loop(
    actor: Rc<RefCell<TopLevelActor>>,
    mut current: SubprotocolOutput,
    dbb_url: String,
) -> Result<JsValue, JsValue> {
    loop {
        match current {
            SubprotocolOutput::Casting(CastingOutput::SendMessage(msg)) => {
                let bytes = encode_protocol_message(&msg);
                let resp = post_bytes(&dbb_url, &bytes).await.map_err(JsValue::from)?;
                let resp_msg = decode_protocol_message(&resp).map_err(JsValue::from)?;
                current = actor
                    .borrow_mut()
                    .process_input(ActorInput::SubprotocolInput(SubprotocolInput::Casting(
                        CastingInput::NetworkMessage(resp_msg),
                    )))
                    .map_err(|e| JsValue::from(JsError::new(&e)))?;
            }
            SubprotocolOutput::Casting(CastingOutput::Success(success)) => {
                return Ok(JsValue::from_str(&success.cast_tracker));
            }
            SubprotocolOutput::Casting(CastingOutput::Failure(msg)) => {
                return Err(JsValue::from(JsError::new(&msg)));
            }
            _ => {
                return Err(JsValue::from(JsError::new(
                    "unexpected output type during casting",
                )));
            }
        }
    }
}

/// After the voter approves or denies a ballot check, handle any resulting
/// network I/O (e.g., posting the randomizer message to the DBB).
async fn handle_checking_response(
    output: SubprotocolOutput,
    dbb_url: String,
) -> Result<JsValue, JsValue> {
    match output {
        SubprotocolOutput::Checking(CheckingOutput::Success(outcome)) => {
            if let BallotCheckOutcome::RandomizersSent { randomizer_msg } = outcome {
                let bytes = encode_protocol_message(&randomizer_msg);
                post_bytes(&dbb_url, &bytes).await.map_err(JsValue::from)?;
            }
            Ok(JsValue::null())
        }
        SubprotocolOutput::Checking(CheckingOutput::Failure(msg)) => {
            Err(JsValue::from(JsError::new(&msg)))
        }
        _ => Err(JsValue::from(JsError::new(
            "unexpected output during checking response",
        ))),
    }
}

// ── VotingApplication ─────────────────────────────────────────────────────────

#[wasm_bindgen]
pub struct VotingApplication {
    actor: Rc<RefCell<TopLevelActor>>,
    server_url: String,
    // Election metadata — populated by `load()`; empty when constructed directly.
    election_id: String,
    election_title: String,
    election_description: String,
    election_status: String,
    candidates: Vec<CandidateRecord>,
}

#[wasm_bindgen]
impl VotingApplication {
    /// Fetch the election schema from `{server_url}/election`, deserialise the
    /// cryptographic parameters, and return a fully initialised
    /// `VotingApplication` with the election metadata accessible via getters.
    pub async fn load(server_url: String) -> Result<VotingApplication, JsError> {
        let election_url = format!("{server_url}/election");
        let response = gloo_net::http::Request::get(&election_url)
            .send()
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        let text = response
            .text()
            .await
            .map_err(|e| JsError::new(&e.to_string()))?;
        let schema: ElectionSchema =
            serde_json::from_str(&text).map_err(|e| JsError::new(&e.to_string()))?;

        let deser_err = |e: &dyn std::fmt::Display| JsError::new(&e.to_string());
        let hash_bytes = decode_hex(&schema.election_hash)?;
        let eas_bytes = decode_hex(&schema.eas_verifying_key)?;
        let dbb_bytes = decode_hex(&schema.dbb_verifying_key)?;
        let pk_bytes = decode_hex(&schema.election_public_key)?;

        let hash = ElectionHash::deser(&hash_bytes).map_err(|e| deser_err(&e))?;
        let eas_vk = VerifyingKey::deser(&eas_bytes).map_err(|e| deser_err(&e))?;
        let dbb_vk = VerifyingKey::deser(&dbb_bytes).map_err(|e| deser_err(&e))?;
        let election_pk = ElectionKey::deser(&pk_bytes).map_err(|e| deser_err(&e))?;

        Ok(VotingApplication {
            actor: Rc::new(RefCell::new(TopLevelActor::new(
                hash,
                eas_vk,
                dbb_vk,
                election_pk,
            ))),
            server_url,
            election_id: schema.id,
            election_title: schema.title,
            election_description: schema.description,
            election_status: schema.status,
            candidates: schema
                .candidates
                .into_iter()
                .map(|c| CandidateRecord {
                    id: c.id,
                    name: c.name,
                    description: c.description,
                })
                .collect(),
        })
    }

    // ── Election metadata getters ─────────────────────────────────────────────

    #[wasm_bindgen(getter, js_name = "electionId")]
    pub fn election_id(&self) -> String {
        self.election_id.clone()
    }

    #[wasm_bindgen(getter, js_name = "electionTitle")]
    pub fn election_title(&self) -> String {
        self.election_title.clone()
    }

    #[wasm_bindgen(getter, js_name = "electionDescription")]
    pub fn election_description(&self) -> String {
        self.election_description.clone()
    }

    /// Election status string: `"pending"`, `"active"`, or `"closed"`.
    #[wasm_bindgen(getter, js_name = "electionStatus")]
    pub fn election_status(&self) -> String {
        self.election_status.clone()
    }

    /// Returns a JS Array of `{ id, name, description }` objects.
    #[wasm_bindgen(getter)]
    pub fn candidates(&self) -> js_sys::Array {
        self.candidates
            .iter()
            .map(|c| {
                let obj = js_sys::Object::new();
                js_sys::Reflect::set(&obj, &"id".into(), &c.id.clone().into()).unwrap();
                js_sys::Reflect::set(&obj, &"name".into(), &c.name.clone().into()).unwrap();
                js_sys::Reflect::set(&obj, &"description".into(), &c.description.clone().into())
                    .unwrap();
                JsValue::from(obj)
            })
            .collect()
    }

    // ── Protocol methods ──────────────────────────────────────────────────────

    /// Start the authentication protocol with the EAS.
    ///
    /// Resolves with a string (the OAuth redirect URL) when third-party
    /// authentication is required, or `null` when authentication completes
    /// without a redirect. Rejects on protocol or network error.
    pub fn authenticate(&self) -> js_sys::Promise {
        let actor = Rc::clone(&self.actor);
        let eas_url = format!("{}/eas", self.server_url);
        future_to_promise(async move {
            let output = actor
                .borrow_mut()
                .process_input(ActorInput::Command(Command::StartAuthentication))
                .map_err(|e| JsValue::from(JsError::new(&e)))?;
            run_auth_loop(actor, output, eas_url).await
        })
    }

    /// Resume authentication after returning from an OAuth redirect.
    ///
    /// Resolves with `null` on success or rejects on error.
    pub fn finish_authentication(&self) -> js_sys::Promise {
        let actor = Rc::clone(&self.actor);
        let eas_url = format!("{}/eas", self.server_url);
        future_to_promise(async move {
            let output = actor
                .borrow_mut()
                .process_input(ActorInput::SubprotocolInput(
                    SubprotocolInput::Authentication(AuthenticationInput::Finish),
                ))
                .map_err(|e| JsValue::from(JsError::new(&e)))?;
            run_auth_loop(actor, output, eas_url).await
        })
    }

    /// Submit a ballot to the DBB.
    ///
    /// `ballot` must be the `VSerializable`-encoded `Ballot`.
    /// Resolves with the ballot tracker string on success.
    pub fn submit_ballot(&self, ballot: &[u8]) -> js_sys::Promise {
        let actor = Rc::clone(&self.actor);
        let dbb_url = format!("{}/dbb", self.server_url);
        let pbb_url = format!("{}/pbb", self.server_url);
        let ballot = ballot.to_vec();
        future_to_promise(async move {
            let ballot =
                Ballot::deser(&ballot).map_err(|e| JsValue::from(JsError::new(&e.to_string())))?;
            let output = actor
                .borrow_mut()
                .process_input(ActorInput::Command(Command::StartSubmission(ballot)))
                .map_err(|e| JsValue::from(JsError::new(&e)))?;
            run_submission_loop(actor, output, dbb_url, pbb_url).await
        })
    }

    /// Cast the previously submitted ballot.
    ///
    /// Resolves with the cast ballot tracker string on success.
    pub fn cast_ballot(&self) -> js_sys::Promise {
        let actor = Rc::clone(&self.actor);
        let dbb_url = format!("{}/dbb", self.server_url);
        future_to_promise(async move {
            let output = actor
                .borrow_mut()
                .process_input(ActorInput::Command(Command::StartCasting))
                .map_err(|e| JsValue::from(JsError::new(&e)))?;
            run_casting_loop(actor, output, dbb_url).await
        })
    }

    /// Enter the ballot-check listener state.
    ///
    /// The actor is now ready to receive an inbound check request. Poll
    /// `GET {server_url}/dbb/check-request` for the raw message bytes, then
    /// pass them to `receive_check_request`.
    ///
    /// Resolves with `null` on success.
    pub fn start_ballot_check(&self) -> js_sys::Promise {
        let actor = Rc::clone(&self.actor);
        future_to_promise(async move {
            actor
                .borrow_mut()
                .process_input(ActorInput::Command(Command::StartBallotCheck))
                .map_err(|e| JsValue::from(JsError::new(&e)))?;
            Ok(JsValue::null())
        })
    }

    /// Feed an inbound `FwdCheckReq` message from the DBB into the checking
    /// subprotocol.
    ///
    /// Resolves with the question string to present to the voter.
    pub fn receive_check_request(&self, msg: &[u8]) -> js_sys::Promise {
        let actor = Rc::clone(&self.actor);
        let msg = msg.to_vec();
        future_to_promise(async move {
            let msg = decode_protocol_message(&msg).map_err(JsValue::from)?;
            let output = actor
                .borrow_mut()
                .process_input(ActorInput::SubprotocolInput(SubprotocolInput::Checking(
                    CheckingInput::NetworkMessage(msg),
                )))
                .map_err(|e| JsValue::from(JsError::new(&e)))?;
            match output {
                SubprotocolOutput::Checking(CheckingOutput::InteractionRequired(question)) => {
                    Ok(JsValue::from_str(&question))
                }
                SubprotocolOutput::Checking(CheckingOutput::Failure(msg)) => {
                    Err(JsValue::from(JsError::new(&msg)))
                }
                _ => Err(JsValue::from(JsError::new(
                    "unexpected output after check request",
                ))),
            }
        })
    }

    /// Submit the voter's response to a ballot-check request.
    ///
    /// Handles any resulting network I/O with the DBB (e.g., posting randomizers).
    /// Resolves with `null` on completion.
    pub fn provide_user_approval(&self, approved: bool) -> js_sys::Promise {
        let actor = Rc::clone(&self.actor);
        let dbb_url = format!("{}/dbb", self.server_url);
        future_to_promise(async move {
            let output = actor
                .borrow_mut()
                .process_input(ActorInput::SubprotocolInput(SubprotocolInput::Checking(
                    CheckingInput::UserApproval(approved),
                )))
                .map_err(|e| JsValue::from(JsError::new(&e)))?;
            handle_checking_response(output, dbb_url).await
        })
    }
}
