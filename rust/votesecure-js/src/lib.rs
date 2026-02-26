use common::Election;
use gloo_net::http;
use votesecure::{
    TopLevelActor,
    cryptography::{ElectionKey, VDeserializable, VerifyingKey},
    elections::ElectionHash,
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
    pub async fn init(self) -> Result<VotingApplication, JsError> {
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
            election,
            va: todo!(),
            // va: TopLevelActor::new(todo!()),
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

// #[wasm_bindgen]
impl VotingApplication {
    pub fn builder() -> VotingApplicationBuilder {
        VotingApplicationBuilder::default()
    }

    pub fn new(
        eas_url: &str,
        dbb_url: &str,
        election: Election,
        election_hash: &[u8],
        eas_verifying_key: &[u8],
        dbb_verifying_key: &[u8],
        election_public_key: &[u8],
    ) -> Result<VotingApplication, JsError> {
        Ok(VotingApplication {
            eas_url: eas_url.into(),
            dbb_url: dbb_url.into(),
            election,
            va: TopLevelActor::new(
                ElectionHash::deser(election_hash)?,
                VerifyingKey::deser(eas_verifying_key)?,
                VerifyingKey::deser(dbb_verifying_key)?,
                ElectionKey::deser(election_public_key)?,
            ),
        })
    }
}
