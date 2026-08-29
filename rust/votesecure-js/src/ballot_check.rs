use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use common::{
    Election,
    messages::{
        BinaryBody, BulletinList, BulletinResponse, CheckInitResponse, CheckResultResponse,
        deser_b64,
    },
};
use gloo_net::http;
use gloo_timers::future::sleep;
use std::time::Duration;
use tracing::{error, info};
use votesecure::{
    Ballot,
    bulletins::{BallotSubContents, Bulletin},
    cryptography::VSerializable,
    elections::CastOrNot,
    messages::ProtocolMsg,
    participants::ballot_check_application::{
        sub_actors::ballot_check::{BallotCheckInput, BallotCheckOutput},
        top_level_actor::{
            ActorInput, BallotCheckApplicationActor, Command, SubprotocolInput, SubprotocolOutput,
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

        let election: Election = crate::fetch_json(
            http::Request::get(&format!("{services_url}/authority/election"))
                .send()
                .await?,
        )
        .await?;

        Ok(BallotCheck {
            services_url,
            bca: BallotCheckApplicationActor::new(
                election.election_hash,
                election.election_public_key.clone(),
                election.dbb_verifying_key,
            ),
            election,
            ballot: None,
            ballot_randomizer_b64: None,
            tracker: None,
            public_key_str: None,
            pseudonym: None,
            check_init: None,
        })
    }
}

#[wasm_bindgen]
pub struct BallotCheck {
    services_url: String,
    election: Election,
    bca: BallotCheckApplicationActor,
    /// rank as a string because u128 isn't directly transferable to JS.
    ballot: Option<Ballot>,
    /// Base64-encoded ballot randomizer `r_s`, recovered by the BCA while
    /// decrypting the ballot. Same value the Voting Application shows.
    ballot_randomizer_b64: Option<String>,
    /// Tracker string saved during `start()` for use in `confirm()`.
    tracker: Option<String>,
    public_key_str: Option<String>,
    pseudonym: Option<String>,
    check_init: Option<CheckInitResponse>,
}

#[wasm_bindgen]
impl BallotCheck {
    pub fn builder() -> BallotCheckBuilder {
        BallotCheckBuilder::default()
    }

    #[wasm_bindgen(getter)]
    pub fn election(&self) -> Election {
        self.election.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn chosen_candidate_id(&self) -> Option<String> {
        self.election
            .ballot_to_candidate(self.ballot.as_ref()?)
            .map(|b| b.id)
            .ok()
    }

    #[wasm_bindgen(getter)]
    pub fn public_key_str(&self) -> Option<String> {
        self.public_key_str.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn pseudonym(&self) -> Option<String> {
        self.pseudonym.clone()
    }

    /// Base64-encoded ballot randomizer `r_s` -- available after
    /// `wait_for_randomizers()`. Same value the Voting Application exposes as
    /// `ballot_randomizer_b64`.
    #[wasm_bindgen(getter)]
    pub fn ballot_randomizer_b64(&self) -> Option<String> {
        self.ballot_randomizer_b64.clone()
    }

    /// Runs the BCA protocol up through decrypting and displaying the ballot.
    pub async fn start(&mut self, tracker: &str) -> Result<(), JsError> {
        info!("start checking for: {tracker}");

        // Step 1: fetch the BallotSubmission bulletin for this tracker
        let bulletin: BulletinResponse = crate::fetch_json(
            http::Request::get(&format!(
                "{}/ballotbox/bulletin/{tracker}",
                self.services_url
            ))
            .send()
            .await?,
        )
        .await?;
        let bulletin: Bulletin = bulletin.try_into()?;
        let ballot = bulletin
            .data
            .contents
            .as_any()
            .downcast_ref::<BallotSubContents>()
            .ok_or_else(|| JsError::new("unexpected bulletin type"))?
            .ballot
            .clone();

        self.pseudonym = Some(ballot.data.voter_authorization.data.voter_pseudonym.clone());
        self.tracker = Some(tracker.to_string());

        // Step 3: start the BCA protocol — produce CheckReq
        let check_msg =
            match self
                .bca
                .process_input(ActorInput::Command(Command::StartBallotCheck(
                    tracker.into(),
                    ballot,
                ))) {
                Ok(Some(SubprotocolOutput::BallotCheck(BallotCheckOutput::SendMessage(
                    ProtocolMsg::CheckReq(check_msg),
                )))) => check_msg,
                e => {
                    let s = format!("unexpected ballot start output: {e:#?}");
                    error!("{}", &s);
                    return Err(JsError::new(&s));
                }
            };

        self.public_key_str = Some(format!(
            "BCA Encryption Key: {:?}\nBCA Signing Key: {:?}",
            check_msg.data.public_enc_key, check_msg.data.public_sign_key
        ));

        // Step 4: POST CheckReq to DBB → get session_id
        let check_init: CheckInitResponse = crate::fetch_json(
            http::Request::post(&format!("{}/ballotbox/check", self.services_url))
                .json(&BinaryBody {
                    message: B64.encode(check_msg.ser()),
                })?
                .send()
                .await?,
        )
        .await?;
        info!("ballot check session_id: {}", check_init.session_id);

        self.check_init = Some(check_init);
        Ok(())
    }

    pub async fn wait_for_randomizers(&mut self) -> Result<(), JsError> {
        // Step 5: poll until the DBB forwards the VA's randomizer.
        // 200 = randomizer ready, 202 = still waiting, anything else = error.
        let fwd_randomizer_b64 = loop {
            let resp = http::Request::get(&format!(
                "{}/ballotbox/check/{}/result",
                self.services_url,
                self.check_init
                    .as_ref()
                    .ok_or(JsError::new("wait called before start"))?
                    .session_id
            ))
            .send()
            .await?;

            match resp.status() {
                200 => {
                    let result: CheckResultResponse = crate::fetch_json(resp).await?;
                    break result.fwd_randomizer;
                }
                202 => {
                    sleep(Duration::from_millis(500)).await;
                }
                _ => {
                    return Err(crate::response_error(resp).await);
                }
            }
        };

        // Step 6: deserialize FwdRandomizer and feed it to the BCA → PlaintextBallot
        let fwd_rand: votesecure::messages::FwdRandomizerMsg = deser_b64(&fwd_randomizer_b64)?;

        let output = self
            .bca
            .process_input(ActorInput::SubprotocolInput(SubprotocolInput::BallotCheck(
                BallotCheckInput::NetworkMessage(ProtocolMsg::FwdRandomizer(fwd_rand)),
            )))
            .map_err(|e| JsError::new(&e))?;

        let (plaintext, randomizers) = match output {
            Some(SubprotocolOutput::BallotCheck(BallotCheckOutput::PlaintextBallot(
                b,
                randomizers,
            ))) => (b, randomizers),
            x => {
                let s = format!("expected PlaintextBallot, got: {x:#?}");
                error!("{}", &s);
                return Err(JsError::new(&s));
            }
        };
        self.ballot = Some(plaintext);
        // Same encoding the VA uses for `ballot_randomizer_b64`.
        self.ballot_randomizer_b64 = randomizers
            .randomizers
            .first()
            .map(|r| B64.encode(r.ser()));

        Ok(())
    }

    /// Completes the verification.
    ///
    /// `did_cast = true` → the voter meant to cast this ballot
    /// `did_cast = false` → the voter meant to check this ballot
    pub async fn confirm(&mut self, did_cast: bool) -> Result<bool, JsError> {
        let decision = match did_cast {
            true => CastOrNot::Cast,
            false => CastOrNot::NotCast,
        };

        let bulletins_resp: BulletinList = crate::fetch_json(
            http::Request::get(&format!(
                "{}/ballotbox/bulletins-by-tracker/{}",
                self.services_url,
                self.tracker
                    .as_ref()
                    .expect("tracker should be set in confirm")
            ))
            .send()
            .await?,
        )
        .await?;
        let bulletins = bulletins_resp
            .bulletins
            .into_iter()
            .map(TryInto::try_into)
            .collect::<Result<Vec<_>, _>>()?;

        let cast_decision_result = self
            .bca
            .process_input(ActorInput::SubprotocolInput(SubprotocolInput::BallotCheck(
                BallotCheckInput::CastDecision(decision, bulletins),
            )))
            .map_err(|e| JsError::new(&e))?
            .ok_or(JsError::new("expected output"))?;

        match cast_decision_result {
            SubprotocolOutput::BallotCheck(BallotCheckOutput::Success()) => Ok(true),
            SubprotocolOutput::BallotCheck(BallotCheckOutput::Failure(_)) => Ok(false),
            _ => Err(JsError::new("unexpected subprotocol output")),
        }
    }
}
