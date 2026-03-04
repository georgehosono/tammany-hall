use common::{Election, messages::BulletinResponse, messages::deser_b64};
use gloo_net::http;
use tracing::{error, info};
use votesecure::{
    bulletins::Bulletin,
    participants::ballot_check_application::{
        sub_actors::ballot_check::BallotCheckOutput,
        top_level_actor::{
            ActorInput, Command, SubprotocolInput, SubprotocolOutput, TopLevelActor,
        },
    },
};
use wasm_bindgen::{JsError, prelude::wasm_bindgen};

#[wasm_bindgen]
#[derive(Default)]
pub struct BallotCheckBuilder {
    services_url: Option<String>,
}

#[wasm_bindgen]
impl BallotCheckBuilder {
    pub fn services_url(mut self, url: &str) -> BallotCheckBuilder {
        self.services_url = Some(url.into());
        self
    }

    pub async fn connect(self) -> Result<BallotCheck, JsError> {
        console_error_panic_hook::set_once();

        let services_url = self.services_url.ok_or(JsError::new("no services url"))?;

        let election: Election = http::Request::get(&format!("{services_url}/authority/election"))
            .send()
            .await?
            .json()
            .await?;

        Ok(BallotCheck {
            services_url,
            bca: TopLevelActor::new(
                election.election_hash,
                election.election_public_key.clone(),
                election.dbb_verifying_key,
            ),
            election,
        })
    }
}

#[wasm_bindgen]
pub struct BallotCheck {
    services_url: String,
    election: Election,
    bca: TopLevelActor,
}

#[wasm_bindgen]
impl BallotCheck {
    pub fn builder() -> BallotCheckBuilder {
        BallotCheckBuilder::default()
    }

    pub async fn start(&mut self, tracker: &str) -> Result<(), JsError> {
        info!("start checking for: {tracker}");
        let bulletin: BulletinResponse =
            http::Request::get(&format!("{}/bulletin/{tracker}", &self.services_url))
                .send()
                .await?
                .json()
                .await?;
        let bulletin: Bulletin = bulletin.try_into()?;
        let ballot = match bulletin {
            Bulletin::BallotSubmission(bsb) => bsb.data.ballot,
            _ => return Err(JsError::new("unexpected bulletin type")),
        };

        let check_output = self
            .bca
            .process_input(ActorInput::Command(Command::StartBallotCheck(
                tracker.into(),
                ballot,
            )));
        let check_output = match check_output {
            Ok(Some(SubprotocolOutput::BallotCheck(BallotCheckOutput::SendMessage(
                votesecure::messages::ProtocolMessage::CheckReq(check_msg),
            )))) => check_msg,
            e => {
                let s = format!("unexpected ballot start output: {e:#?}");
                error!("{}", &s);
                return Err(JsError::new(&s));
            }
        };

        Ok(())
    }
}
