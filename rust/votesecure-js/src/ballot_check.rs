use common::Election;
use gloo_net::http;
use votesecure::participants::ballot_check_application::top_level_actor::{
    ActorInput, Command, SubprotocolInput, TopLevelActor,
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

    pub async fn start(&self, tracker: &str) -> Result<(), JsError> {
        // let bulletin = http::Request::get(&format!("{}/bulletin/{tracker}", &self.services_url))
        //     .send()
        //     .await?
        //     .json()
        //     .await;
        // let bulletin = bulletin.deser();
        // let bulletin = self
        //     .bca
        //     .process_input(ActorInput::Command(Command::StartBallotCheck(
        //         tracker, bulletin,
        //     )));

        Ok(())
    }
}
