use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use common::{
    Election,
    messages::{
        BinaryBody, BulletinResponse, BulletinsByTrackerResponse, CheckInitResponse,
        CheckResultResponse, deser_b64,
    },
};
use gloo_net::http;
use gloo_timers::future::sleep;
use std::time::Duration;
use tracing::{error, info};
use votesecure::{
    bulletins::Bulletin,
    cryptography::VSerializable,
    messages::ProtocolMessage,
    participants::ballot_check_application::{
        sub_actors::ballot_check::{BallotCheckInput, BallotCheckOutput},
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

        let election: Election = crate::fetch_json(
            http::Request::get(&format!("{services_url}/authority/election"))
                .send()
                .await?,
        )
        .await?;

        Ok(BallotCheck {
            services_url,
            bca: TopLevelActor::new(
                election.election_hash,
                election.election_public_key.clone(),
                election.dbb_verifying_key,
            ),
            election,
            plaintext_ballot_style: None,
            plaintext_ballot_rank: None,
            tracker: None,
            already_cast: false,
        })
    }
}

#[wasm_bindgen]
pub struct BallotCheck {
    services_url: String,
    election: Election,
    bca: TopLevelActor,
    /// Decrypted ballot style shown after FwdRandomizer is received.
    plaintext_ballot_style: Option<u16>,
    /// rank as a string because u128 isn't directly transferable to JS.
    plaintext_ballot_rank: Option<String>,
    /// Tracker string saved during `start()` for use in `confirm()`.
    tracker: Option<String>,
    already_cast: bool,
}

#[wasm_bindgen]
impl BallotCheck {
    pub fn builder() -> BallotCheckBuilder {
        BallotCheckBuilder::default()
    }

    #[wasm_bindgen(getter)]
    pub fn plaintext_ballot_style(&self) -> Option<u16> {
        self.plaintext_ballot_style
    }

    #[wasm_bindgen(getter)]
    pub fn plaintext_ballot_rank(&self) -> Option<String> {
        self.plaintext_ballot_rank.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn already_cast(&self) -> bool {
        self.already_cast
    }

    /// Runs the BCA protocol up through decrypting and displaying the ballot.
    /// After this returns, `plaintext_ballot_style` and `plaintext_ballot_rank`
    /// are set (unless `already_cast` is true). Call `confirm(did_cast)` to
    /// complete the verification.
    pub async fn start(&mut self, tracker: &str) -> Result<(), JsError> {
        info!("start checking for: {tracker}");

        // Step 1: fetch the BallotSubmission bulletin for this tracker
        let bulletin: BulletinResponse = crate::fetch_json(
            http::Request::get(&format!(
                "{}/ballotbox/bulletin/{tracker}",
                &self.services_url
            ))
            .send()
            .await?,
        )
        .await?;
        let bulletin: Bulletin = bulletin.try_into()?;
        let ballot = match &bulletin {
            Bulletin::BallotSubmission(bsb) => bsb.data.ballot.clone(),
            _ => return Err(JsError::new("unexpected bulletin type")),
        };

        self.tracker = Some(tracker.to_string());

        // Step 2: check whether the ballot has already been cast
        let by_tracker: BulletinsByTrackerResponse = crate::fetch_json(
            http::Request::get(&format!(
                "{}/ballotbox/bulletins-by-tracker/{tracker}",
                &self.services_url
            ))
            .send()
            .await?,
        )
        .await?;

        let is_cast = by_tracker
            .bulletins
            .iter()
            .any(|b| matches!(b, BulletinResponse::BallotCast(_)));

        self.already_cast = is_cast;

        if is_cast {
            return Ok(());
        }

        // Step 3: start the BCA protocol — produce CheckReq
        let check_msg =
            match self
                .bca
                .process_input(ActorInput::Command(Command::StartBallotCheck(
                    tracker.into(),
                    ballot,
                ))) {
                Ok(Some(SubprotocolOutput::BallotCheck(BallotCheckOutput::SendMessage(
                    ProtocolMessage::CheckReq(check_msg),
                )))) => check_msg,
                e => {
                    let s = format!("unexpected ballot start output: {e:#?}");
                    error!("{}", &s);
                    return Err(JsError::new(&s));
                }
            };

        // Step 4: POST CheckReq to DBB → get session_id
        let check_init: CheckInitResponse = crate::fetch_json(
            http::Request::post(&format!("{}/ballotbox/check", &self.services_url))
                .json(&BinaryBody {
                    message: B64.encode(check_msg.ser()),
                })?
                .send()
                .await?,
        )
        .await?;

        info!("ballot check session_id: {}", check_init.session_id);

        // Step 5: poll until the DBB forwards the VA's randomizer.
        // 200 = randomizer ready, 202 = still waiting, anything else = error.
        let fwd_randomizer_b64 = loop {
            let resp = http::Request::get(&format!(
                "{}/ballotbox/check/{}/result",
                &self.services_url, check_init.session_id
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
        info!(
            "ny ciphertext: {:#?}",
            fwd_rand.data.message.data.encrypted_randomizers.ciphertext
        );

        let output = self
            .bca
            .process_input(ActorInput::SubprotocolInput(SubprotocolInput::BallotCheck(
                BallotCheckInput::NetworkMessage(ProtocolMessage::FwdRandomizer(fwd_rand)),
            )))
            .map_err(|e| JsError::new(&e))?;

        let plaintext = match output {
            Some(SubprotocolOutput::BallotCheck(BallotCheckOutput::PlaintextBallot(b))) => b,
            x => {
                let s = format!("expected PlaintextBallot, got: {x:#?}");
                error!("{}", &s);
                return Err(JsError::new(&s));
            }
        };

        info!(
            "decrypted ballot: style={} rank={}",
            plaintext.ballot_style, plaintext.rank
        );
        self.plaintext_ballot_style = Some(plaintext.ballot_style);
        self.plaintext_ballot_rank = Some(plaintext.rank.to_string());

        Ok(())
    }

    /// Completes the verification.
    ///
    /// `did_cast = true` → the voter meant to cast this ballot (check passes)
    /// `did_cast = false` → the voter meant to challenge this ballot (check fails)
    pub fn confirm(&mut self, did_cast: bool) -> bool {
        did_cast
    }
}
