use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use common::Election;
use gloo_net::http;
use serde::{Deserialize, Serialize};
use tracing::{error, info};
use votesecure::{
    ActorInput as VAInput, AuthenticationInput, Ballot, Command, SubprotocolInput,
    SubprotocolOutput, TopLevelActor,
    cryptography::{VDeserializable, VSerializable},
    messages::ProtocolMessage,
    participants::voting_application::sub_actors::{
        authentication::AuthenticationOutput,
        submission::{SubmissionInput, SubmissionOutput},
    },
};
use wasm_bindgen::prelude::*;

// ---------------------------------------------------------------------------
// HTTP wire types for EAS endpoints
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct AuthRequestBody {
    message: String, // base64 AuthReqMsg
}

#[derive(Deserialize)]
struct AuthRequestResponse {
    auth_req_id: u64,
    hand_token: String, // base64 HandTokenMsg
}

#[derive(Serialize)]
struct AuthFinishBody {
    auth_req_id: u64,
    message: String, // base64 AuthFinishMsg
}

#[derive(Deserialize)]
struct AuthFinishResponse {
    confirm_authorization: String, // base64 ConfirmAuthorizationMsg
}

// Shared wire type for DBB binary endpoints
#[derive(Serialize)]
struct BinaryBody {
    message: String, // base64-encoded protocol message
}

#[derive(Deserialize)]
struct SubmitResponse {
    connection_id: u64,
    tracker_message: String, // base64 TrackerMsg
}

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------

fn deser_b64<T: VDeserializable>(s: &str) -> Result<T, JsError> {
    let bytes = B64.decode(s).map_err(|e| JsError::new(&e.to_string()))?;
    T::deser(&bytes).map_err(|e| JsError::new(&format!("{e:?}")))
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

#[wasm_bindgen]
#[derive(Default)]
pub struct VotingApplicationBuilder {
    services_url: Option<String>,
}

#[wasm_bindgen]
impl VotingApplicationBuilder {
    pub fn services_url(mut self, url: &str) -> VotingApplicationBuilder {
        self.services_url = Some(url.into());
        self
    }

    /// Connect to the election server and download the election schema
    pub async fn connect(self) -> Result<VotingApplication, JsError> {
        console_error_panic_hook::set_once();

        let services_url = self.services_url.ok_or(JsError::new("no services url"))?;

        let election: Election = http::Request::get(&format!("{services_url}/authority/election"))
            .send()
            .await?
            .json()
            .await?;

        let va = VotingApplication {
            services_url,
            ballot_tracker: None,
            va: TopLevelActor::new(
                election.election_hash,
                election.eas_verifying_key,
                election.dbb_verifying_key,
                election.election_public_key.clone(),
            ),
            election,
        };
        Ok(va)
    }
}

// ---------------------------------------------------------------------------
// VotingApplication
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub struct VotingApplication {
    services_url: String,
    election: Election,
    ballot_tracker: Option<String>,
    // The wrapped voting application
    va: TopLevelActor,
}

#[wasm_bindgen]
impl VotingApplication {
    pub fn builder() -> VotingApplicationBuilder {
        VotingApplicationBuilder::default()
    }

    #[wasm_bindgen(getter)]
    pub fn election(&self) -> Election {
        self.election.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn ballot_tracker(&self) -> Option<String> {
        self.ballot_tracker.clone()
    }

    #[wasm_bindgen]
    pub async fn authenticate(&mut self) -> Result<(), JsError> {
        // Step 1: start authentication, produce AuthReq
        let auth_req = match self
            .va
            .process_input(VAInput::Command(Command::StartAuthentication))
        {
            Ok(SubprotocolOutput::Authentication(AuthenticationOutput::SendMessage(
                ProtocolMessage::AuthReq(auth_req),
            ))) => auth_req,
            Err(e) => return Err(JsError::new(&e)),
            Ok(x) => {
                error!("invalid auth protocol output: {x:#?}");
                return Err(JsError::new("invalid auth output"));
            }
        };

        // Step 2: POST AuthReq to EAS → HandToken
        let auth_resp: AuthRequestResponse =
            http::Request::post(&format!("{}/authority/auth/request", self.services_url))
                .json(&AuthRequestBody {
                    message: B64.encode(auth_req.ser()),
                })?
                .send()
                .await?
                .json()
                .await?;

        // Step 3: feed HandToken into the VA
        let hand_token = deser_b64(&auth_resp.hand_token)?;
        self.va
            .process_input(VAInput::SubprotocolInput(SubprotocolInput::Authentication(
                AuthenticationInput::NetworkMessage(ProtocolMessage::HandToken(hand_token)),
            )))
            .map_err(|s| {
                error!("VA did not accept HandToken: {s}");
                JsError::new(&s)
            })?;

        info!("external authentication complete");

        // Step 4: finish auth inside the VA, produce AuthFinish
        let finish_msg = match self.va.process_input(VAInput::SubprotocolInput(
            SubprotocolInput::Authentication(AuthenticationInput::Finish),
        )) {
            Ok(SubprotocolOutput::Authentication(AuthenticationOutput::SendMessage(
                ProtocolMessage::AuthFinish(msg),
            ))) => msg,
            Ok(x) => {
                error!("unexpected VA output for Finish: {x:#?}");
                return Err(JsError::new("unexpected VA output for AuthFinish"));
            }
            Err(e) => return Err(JsError::new(&e)),
        };

        // Step 5: POST AuthFinish to EAS → ConfirmAuthorization
        let finish_resp: AuthFinishResponse =
            http::Request::post(&format!("{}/authority/auth/finish", self.services_url))
                .json(&AuthFinishBody {
                    auth_req_id: auth_resp.auth_req_id,
                    message: B64.encode(finish_msg.ser()),
                })?
                .send()
                .await?
                .json()
                .await?;

        // Step 6: feed ConfirmAuthorization into the VA
        let confirm_auth = deser_b64(&finish_resp.confirm_authorization)?;
        self.va
            .process_input(VAInput::SubprotocolInput(SubprotocolInput::Authentication(
                AuthenticationInput::NetworkMessage(ProtocolMessage::ConfirmAuthorization(
                    confirm_auth,
                )),
            )))
            .map_err(|s| {
                error!("auth confirmation failed: {s}");
                JsError::new(&s)
            })?;

        Ok(())
    }

    #[wasm_bindgen]
    pub async fn submit_ballot(&mut self, candidate_id: &str) -> Result<(), JsError> {
        info!("Submiting ballot for {candidate_id}");
        let candidate = self
            .election
            .candidates
            .iter()
            .find(|&c| c.id == candidate_id)
            .ok_or(JsError::new(&format!(
                "could not find candidate {candidate_id}"
            )))?;

        // TODO
        let b = Ballot {
            ballot_style: 0,
            rank: 0,
        };

        // Sign ballot (yes this is the only way)
        let signed_ballot = match self
            .va
            .process_input(VAInput::Command(Command::StartSubmission(b)))
        {
            Ok(SubprotocolOutput::Submission(SubmissionOutput::SendMessage(
                ProtocolMessage::SubmitSignedBallot(signed_ballot),
            ))) => signed_ballot,
            Err(s) => return Err(JsError::new(&s)),
            Ok(x) => {
                error!("invalid protocol output: {x:#?}");
                return Err(JsError::new("invalid protocol output"));
            }
        };

        // Step 1: submit signed ballot → get tracker + connection_id
        let submit_resp: SubmitResponse =
            http::Request::post(&format!("{}/ballotbox/submit", &self.services_url))
                .json(&BinaryBody {
                    message: B64.encode(signed_ballot.ser()),
                })?
                .send()
                .await?
                .json()
                .await?;

        // Step 2: feed ReturnBallotTracker into the VA → get FetchBulletin
        let tracker_msg = deser_b64(&submit_resp.tracker_message)?;
        let tracker =
            match self
                .va
                .process_input(VAInput::SubprotocolInput(SubprotocolInput::Submission(
                    SubmissionInput::NetworkMessage(ProtocolMessage::ReturnBallotTracker(
                        tracker_msg,
                    )),
                ))) {
                Ok(SubprotocolOutput::Submission(SubmissionOutput::FetchBulletin(tracker))) => {
                    tracker
                }
                Ok(x) => {
                    error!("unexpected VA output after tracker: {x:#?}");
                    return Err(JsError::new("unexpected VA output after tracker"));
                }
                Err(e) => return Err(JsError::new(&e)),
            };

        info!("submitted ballot and got tracker: {tracker}");

        self.ballot_tracker = Some(tracker);

        Ok(())
    }
}

#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsError> {
    tracing_wasm::set_as_global_default();
    Ok(())
}
