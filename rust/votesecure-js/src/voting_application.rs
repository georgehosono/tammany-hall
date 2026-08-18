use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use common::Election;
use gloo_net::http;
use tracing::{error, info, warn};
use votesecure::{
    bulletins::Bulletin,
    cryptography::VSerializable,
    messages::ProtocolMsg,
    participants::voting_application::{
        sub_actors::{
            authentication::{AuthenticationInput, AuthenticationOutput},
            casting::{CastingInput, CastingOutput},
            checking::{BallotCheckOutcome, CheckingInput, CheckingOutput},
            submission::{SubmissionInput, SubmissionOutput},
        },
        top_level_actor::{
            ActorInput as VAInput, BallotCastingSuccess, Command, SubprotocolInput,
            SubprotocolOutput, VotingApplicationActor,
        },
    },
};
use wasm_bindgen::prelude::*;

use common::messages::{
    AuthFinishBody, AuthFinishResponse, AuthRequestBody, AuthRequestResponse, BinaryBody,
    BulletinResponse, CastResponse, PendingCheckResponse, SubmitResponse, deser_b64,
};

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

        let election: Election = crate::fetch_json(
            http::Request::get(&format!("{services_url}/authority/election"))
                .send()
                .await?,
        )
        .await?;

        let va = VotingApplication {
            services_url,
            ballot_tracker: None,
            connection_id: None,
            pending_check_session_id: None,
            ballot_randomizer_b64: None,
            cast_tracker: None,
            va: VotingApplicationActor::new(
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
    /// Connection ID assigned by the DBB on submit; required for VA polling.
    connection_id: Option<u64>,
    /// Session ID of an in-progress ballot check, set by `poll_check_request`.
    pending_check_session_id: Option<u64>,
    /// Base64-encoded first ballot randomizer, stored after successful submission.
    ballot_randomizer_b64: Option<String>,
    /// Bulletin-board tracker for the final `BallotCast` bulletin (distinct
    /// from `ballot_tracker`, the earlier `BallotSubmission` bulletin's
    /// tracker -- see `bulletin_board.rs`'s `append_bulletin`, which hashes
    /// each bulletin's own serialized content, so the two are unrelated
    /// keys for two different bulletin-board entries). Set after
    /// `cast_ballot` succeeds; together with `ballot_randomizer_b64`, this
    /// is what "sell your vote" needs -- the tracker identifies *which*
    /// real, DBB-signed ballot to fetch, the randomizer is the secret that
    /// proves what it decrypts to.
    cast_tracker: Option<String>,
    // The wrapped voting application
    va: VotingApplicationActor,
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

    /// Base64-encoded ballot randomizer `r_s` (the first/only Ristretto scalar
    /// used when encrypting the ballot).  Available after `submit_ballot`.
    #[wasm_bindgen(getter)]
    pub fn ballot_randomizer_b64(&self) -> Option<String> {
        self.ballot_randomizer_b64.clone()
    }

    /// Bulletin-board tracker for the final `BallotCast` bulletin. Available
    /// after `cast_ballot` succeeds. Together with `ballot_randomizer_b64`,
    /// this is what "sell your vote" needs.
    #[wasm_bindgen(getter)]
    pub fn cast_tracker(&self) -> Option<String> {
        self.cast_tracker.clone()
    }

    #[wasm_bindgen]
    pub async fn authenticate(&mut self) -> Result<Option<String>, JsError> {
        // Step 1: start authentication, produce AuthReq
        let auth_req = match self
            .va
            .process_input(VAInput::Command(Command::StartAuthentication))
        {
            Ok(SubprotocolOutput::Authentication(AuthenticationOutput::SendMessage(
                ProtocolMsg::AuthReq(auth_req),
            ))) => auth_req,
            Err(e) => return Err(JsError::new(&e)),
            Ok(x) => {
                error!("invalid auth protocol output: {x:#?}");
                return Err(JsError::new("invalid auth output"));
            }
        };

        // Step 2: POST AuthReq to EAS → HandToken
        let auth_resp: AuthRequestResponse = crate::fetch_json(
            http::Request::post(&format!("{}/authority/auth/request", self.services_url))
                .json(&AuthRequestBody {
                    message: B64.encode(auth_req.ser()),
                })?
                .send()
                .await?,
        )
        .await?;

        // Step 3: feed HandToken into the VA
        let hand_token = deser_b64(&auth_resp.hand_token)?;
        self.va
            .process_input(VAInput::SubprotocolInput(SubprotocolInput::Authentication(
                AuthenticationInput::NetworkMessage(ProtocolMsg::AuthServiceToken(hand_token)),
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
                ProtocolMsg::AuthFinish(msg),
            ))) => msg,
            Ok(x) => {
                error!("unexpected VA output for Finish: {x:#?}");
                return Err(JsError::new("unexpected VA output for AuthFinish"));
            }
            Err(e) => return Err(JsError::new(&e)),
        };

        // Step 5: POST AuthFinish to EAS → ConfirmAuthorization
        let finish_resp: AuthFinishResponse = crate::fetch_json(
            http::Request::post(&format!("{}/authority/auth/finish", self.services_url))
                .json(&AuthFinishBody {
                    auth_req_id: auth_resp.auth_req_id,
                    message: B64.encode(finish_msg.ser()),
                })?
                .send()
                .await?,
        )
        .await?;

        // Step 6: feed ConfirmAuthorization into the VA
        let confirm_auth: votesecure::messages::ConfirmAuthorizationMsg =
            deser_b64(&finish_resp.confirm_authorization)?;
        let voter_pseudonym = confirm_auth
            .data
            .voter_authorization
            .as_ref()
            .map(|va| va.data.voter_pseudonym.clone());
        self.va
            .process_input(VAInput::SubprotocolInput(SubprotocolInput::Authentication(
                AuthenticationInput::NetworkMessage(ProtocolMsg::ConfirmAuthorization(
                    confirm_auth,
                )),
            )))
            .map_err(|s| {
                error!("auth confirmation failed: {s}");
                JsError::new(&s)
            })?;

        Ok(voter_pseudonym)
    }

    #[wasm_bindgen]
    pub async fn submit_ballot(&mut self, candidate_id: &str) -> Result<(), JsError> {
        info!("Submiting ballot for {candidate_id}");

        let ballot = self
            .election
            .candidate_id_to_ballot(candidate_id)
            .map_err(|e| JsError::new(&e))?;

        // Sign ballot (yes this is the only way)
        let signed_ballot = match self
            .va
            .process_input(VAInput::Command(Command::StartSubmission(ballot)))
        {
            Ok(SubprotocolOutput::Submission(SubmissionOutput::SendMessage(
                ProtocolMsg::SubmitSignedBallot(signed_ballot),
            ))) => signed_ballot,
            Err(s) => return Err(JsError::new(&s)),
            Ok(x) => {
                error!("invalid protocol output: {x:#?}");
                return Err(JsError::new("invalid protocol output"));
            }
        };

        let ballot_style = signed_ballot.data.ballot_cryptogram.ballot_style;
        info!("ballot style: {ballot_style}");

        // Step 1: submit signed ballot → get tracker + connection_id
        let submit_resp: SubmitResponse = crate::fetch_json(
            http::Request::post(&format!("{}/ballotbox/submit", self.services_url))
                .json(&BinaryBody {
                    message: B64.encode(signed_ballot.ser()),
                })?
                .send()
                .await?,
        )
        .await?;

        // Step 2: feed ReturnBallotTracker into the VA → get FetchBulletin
        let tracker_msg = deser_b64(&submit_resp.tracker_message)?;
        let tracker =
            match self
                .va
                .process_input(VAInput::SubprotocolInput(SubprotocolInput::Submission(
                    SubmissionInput::NetworkMessage(ProtocolMsg::ReturnBallotTracker(tracker_msg)),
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

        // Step 3: fetch the BallotSubmission bulletin and feed it back to the VA
        let bulletin_resp: BulletinResponse = crate::fetch_json(
            http::Request::get(&format!(
                "{}/ballotbox/bulletin/{tracker}",
                self.services_url
            ))
            .send()
            .await?,
        )
        .await?;
        let bulletin: Bulletin = bulletin_resp.try_into()?;

        match self
            .va
            .process_input(VAInput::SubprotocolInput(SubprotocolInput::Submission(
                SubmissionInput::PBBData(bulletin),
            ))) {
            Ok(SubprotocolOutput::Submission(SubmissionOutput::Success(success))) => {
                info!("ballot submission verified, tracker: {}", success.tracker);
                if let Some(r) = success.randomizers.randomizers.first() {
                    self.ballot_randomizer_b64 = Some(B64.encode(r.ser()));
                }
            }
            Ok(x) => {
                error!("unexpected VA output after PBBData: {x:#?}");
                return Err(JsError::new("unexpected VA output after PBBData"));
            }
            Err(e) => return Err(JsError::new(&e)),
        }

        // Step 4: put the VA in ballot-check listening mode
        match self
            .va
            .process_input(VAInput::Command(Command::StartBallotCheck))
        {
            Ok(SubprotocolOutput::Checking(CheckingOutput::Listening)) => {
                info!("VA now listening for ballot check requests");
            }
            Ok(x) => {
                error!("unexpected VA output after StartBallotCheck: {x:#?}");
                return Err(JsError::new("unexpected VA output after StartBallotCheck"));
            }
            Err(e) => return Err(JsError::new(&e)),
        }

        self.connection_id = Some(submit_resp.connection_id);
        self.ballot_tracker = Some(tracker);

        Ok(())
    }

    /// Poll once for a pending ballot-check request from the BCA.
    ///
    /// Returns the `InteractionRequired` prompt string if a request arrived,
    /// or `None` if nothing is pending. After this returns `Some(msg)`, the UI
    /// should display `msg` and call `approve_check_request(true/false)`.
    #[wasm_bindgen]
    pub async fn poll_check_request(&mut self) -> Result<Option<String>, JsError> {
        let connection_id = self
            .connection_id
            .ok_or(JsError::new("ballot not yet submitted"))?;

        let resp = http::Request::get(&format!("{}/ballotbox/va/pending", self.services_url))
            .header("X-Connection-Id", &connection_id.to_string())
            .send()
            .await?;

        // 204 / any non-200 means no pending check request yet — not an error.
        if resp.status() != 200 {
            return Ok(None);
        }

        let pending: PendingCheckResponse = crate::fetch_json(resp).await?;
        let fwd_check_req: votesecure::messages::FwdCheckReqMsg = deser_b64(&pending.message)?;

        let bca_sign_key = fwd_check_req.data.message.data.public_sign_key;
        warn!("bca_sign_key, {bca_sign_key:#?}");

        // Feed FwdCheckReq into the VA → InteractionRequired
        let prompt =
            match self
                .va
                .process_input(VAInput::SubprotocolInput(SubprotocolInput::Checking(
                    CheckingInput::NetworkMessage(ProtocolMsg::FwdCheckReq(fwd_check_req)),
                ))) {
                Ok(SubprotocolOutput::Checking(CheckingOutput::InteractionRequired(msg))) => msg,
                Ok(x) => {
                    error!("unexpected VA output after FwdCheckReq: {x:#?}");
                    return Err(JsError::new("unexpected VA output after FwdCheckReq"));
                }
                Err(e) => return Err(JsError::new(&e)),
            };

        self.pending_check_session_id = Some(pending.session_id);
        info!(
            "VA received ballot check request for session {}",
            pending.session_id
        );
        Ok(Some(prompt))
    }

    /// Respond to the pending ballot-check request surfaced by `poll_check_request`.
    ///
    /// Pass `true` to approve (sends randomizer to DBB) or `false` to deny.
    #[wasm_bindgen]
    pub async fn approve_check_request(&mut self, approved: bool) -> Result<(), JsError> {
        let connection_id = self
            .connection_id
            .ok_or(JsError::new("ballot not yet submitted"))?;
        let session_id = self.pending_check_session_id.take().ok_or(JsError::new(
            "no pending check request; call poll_check_request first",
        ))?;

        let output = self
            .va
            .process_input(VAInput::SubprotocolInput(SubprotocolInput::Checking(
                CheckingInput::UserApproval(approved),
            )))
            .map_err(|e| JsError::new(&e))?;

        let randomizer_msg = match output {
            SubprotocolOutput::Checking(CheckingOutput::Success(
                BallotCheckOutcome::RandomizersSent { randomizer_msg },
            )) => randomizer_msg,
            SubprotocolOutput::Checking(CheckingOutput::Success(
                BallotCheckOutcome::RequestDenied,
            )) => {
                info!("VA denied ballot check request for session {session_id}");
                return Ok(());
            }
            x => {
                error!("unexpected VA output after UserApproval: {x:#?}");
                return Err(JsError::new("unexpected VA output after UserApproval"));
            }
        };

        let ProtocolMsg::Randomizer(randomizer) = randomizer_msg else {
            return Err(JsError::new("expected Randomizer protocol message"));
        };

        info!(
            "ny ciphertext: {:#?}",
            randomizer.data.encrypted_randomizers.ciphertext
        );

        crate::check_ok(
            http::Request::post(&format!(
                "{}/ballotbox/va/randomizer/{session_id}",
                self.services_url
            ))
            .header("X-Connection-Id", &connection_id.to_string())
            .json(&BinaryBody {
                message: B64.encode(randomizer.ser()),
            })?
            .send()
            .await?,
        )
        .await?;

        info!("VA sent randomizer for session {session_id}");
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn cast_ballot(&mut self) -> Result<(), JsError> {
        let connection_id = self
            .connection_id
            .ok_or(JsError::new("ballot not yet submitted"))?;

        let cast_req = match self
            .va
            .process_input(VAInput::Command(Command::StartCasting))
        {
            Ok(SubprotocolOutput::Casting(CastingOutput::SendMessage(ProtocolMsg::CastReq(
                cast_req,
            )))) => cast_req,
            Err(s) => return Err(JsError::new(&s)),
            Ok(x) => {
                error!("unexpected VA output for StartCasting: {x:#?}");
                return Err(JsError::new("unexpected VA output for StartCasting"));
            }
        };

        let cast_resp: CastResponse = crate::fetch_json(
            http::Request::post(&format!("{}/ballotbox/cast", self.services_url))
                .header("X-Connection-Id", &connection_id.to_string())
                .json(&BinaryBody {
                    message: B64.encode(cast_req.ser()),
                })?
                .send()
                .await?,
        )
        .await?;

        let cast_conf = deser_b64(&cast_resp.cast_conf)?;
        let casting_output =
            self.va
                .process_input(VAInput::SubprotocolInput(SubprotocolInput::Casting(
                    CastingInput::NetworkMessage(ProtocolMsg::CastConf(cast_conf)),
                )));

        match casting_output {
            Ok(SubprotocolOutput::Casting(CastingOutput::Success(BallotCastingSuccess {
                cast_tracker,
            }))) => {
                info!("ballot cast confirmed with tracker: {cast_tracker}");
                self.cast_tracker = Some(cast_tracker);
                Ok(())
            }

            Ok(SubprotocolOutput::Casting(CastingOutput::Failure(msg))) => {
                error!(msg);
                Err(JsError::new(&msg))
            }

            _ => {
                let s = "unexpected casting output";
                error!(s);
                Err(JsError::new(s))
            }
        }
    }
}

#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsError> {
    tracing_wasm::set_as_global_default();
    Ok(())
}
