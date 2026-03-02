use common::{Election, election::Candidate};
use gloo_net::http;
use tracing::{error, info};
use votesecure::{
    ActorInput as VAInput, AuthenticationInput, Ballot, Command, SubprotocolInput,
    SubprotocolOutput, TopLevelActor,
    cryptography::VSerializable,
    messages::ProtocolMessage,
    participants::voting_application::sub_actors::{
        authentication::AuthenticationOutput, submission::SubmissionOutput,
    },
};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
#[derive(Default)]
pub struct VotingApplicationBuilder {
    election_authority_url: Option<String>,
    digital_ballot_box_url: Option<String>,
}

#[wasm_bindgen]
impl VotingApplicationBuilder {
    pub fn election_authority_url(mut self, url: &str) -> VotingApplicationBuilder {
        self.election_authority_url = Some(url.into());
        self
    }
    pub fn digital_ballot_box_url(mut self, url: &str) -> VotingApplicationBuilder {
        self.digital_ballot_box_url = Some(url.into());
        self
    }

    /// Connect to the election server and download the election schema
    pub async fn connect(self) -> Result<VotingApplication, JsError> {
        let eas_url = self
            .election_authority_url
            .ok_or(JsError::new("no election authority url"))?;
        let dbb_url = self
            .digital_ballot_box_url
            .ok_or(JsError::new("no digital ballot box url"))?;

        let election: Election = http::Request::get(&format!("{eas_url}/election"))
            .send()
            .await?
            .json()
            .await?;

        let va = VotingApplication {
            eas_url,
            dbb_url,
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

#[wasm_bindgen]
pub struct VotingApplication {
    eas_url: String,
    dbb_url: String,
    election: Election,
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

    #[wasm_bindgen]
    pub async fn authenticate(&mut self) -> Result<(), JsError> {
        // Start Authentication
        let auth_msg = match self
            .va
            .process_input(VAInput::Command(Command::StartAuthentication))
        {
            Ok(SubprotocolOutput::Authentication(AuthenticationOutput::SendMessage(
                ProtocolMessage::AuthReq(auth_req),
            ))) => auth_req,
            Err(_) => todo!(),
            Ok(x) => {
                error!("invalid auth protocol output: {x:#?}");
                return Err(JsError::new("invalid auth output"));
            }
        };

        // TODO send auth_msg to auth service

        let token = todo!();
        self.va
            .process_input(VAInput::SubprotocolInput(SubprotocolInput::Authentication(
                AuthenticationInput::NetworkMessage(ProtocolMessage::HandToken(token)),
            )))
            .map_err(|s| {
                error!("VA did not accept token: {s}");
                JsError::new(&s)
            })?;

        info!("external authenticaion complete");

        // Finish auth
        let finish_msg = match self.va.process_input(VAInput::SubprotocolInput(
            SubprotocolInput::Authentication(AuthenticationInput::Finish),
        )) {
            Ok(SubprotocolOutput::Authentication(AuthenticationOutput::SendMessage(
                ProtocolMessage::AuthFinish(msg),
            ))) => msg,
            _ => todo!(),
        };

        // TODO send finish msg to EAS

        let confirm_auth_msg = todo!();

        if let Err(s) =
            self.va
                .process_input(VAInput::SubprotocolInput(SubprotocolInput::Authentication(
                    AuthenticationInput::NetworkMessage(ProtocolMessage::ConfirmAuthorization(
                        confirm_auth_msg,
                    )),
                )))
        {
            error!("auth confirmation failed: {s}");
            return Err(JsError::new(&s));
        }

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

        // Send ballot to Digital Ballot Box
        http::Request::get(&self.dbb_url)
            .method(http::Method::POST)
            .body(signed_ballot.ser())?
            .send()
            .await?;

        Err(JsError::new("todo"))
    }
}

#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsError> {
    tracing_wasm::set_as_global_default();
    Ok(())
}
