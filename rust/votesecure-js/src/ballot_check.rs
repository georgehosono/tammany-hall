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
use tracing::{error, info, warn};
use votesecure::{
    bulletins::Bulletin,
    cryptography::VSerializable,
    elections::CastOrNot,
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
            plaintext_ballot_style: None,
            plaintext_ballot_rank: None,
            voter_bulletins: Vec::new(),
            check_passed: None,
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
    /// Voter's bulletin board entries fetched during `start()`, used in `confirm()`.
    voter_bulletins: Vec<Bulletin>,
    check_passed: Option<bool>,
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
    pub fn check_passed(&self) -> Option<bool> {
        self.check_passed
    }

    /// Runs the BCA protocol up through decrypting and displaying the ballot.
    /// After this returns, `plaintext_ballot_style` and `plaintext_ballot_rank`
    /// are set. Call `confirm(did_cast)` to complete the verification.
    pub async fn start(&mut self, tracker: &str) -> Result<(), JsError> {
        info!("start checking for: {tracker}");

        // Step 1: fetch the BallotSubmission bulletin for this tracker
        let bulletin: BulletinResponse = http::Request::get(&format!(
            "{}/ballotbox/bulletin/{tracker}",
            &self.services_url
        ))
        .send()
        .await?
        .json()
        .await?;
        let bulletin: Bulletin = bulletin.try_into()?;
        let ballot = match &bulletin {
            Bulletin::BallotSubmission(bsb) => bsb.data.ballot.clone(),
            _ => return Err(JsError::new("unexpected bulletin type")),
        };

        // Step 2: fetch all bulletins for this voter (needed later in confirm())
        let by_tracker: BulletinsByTrackerResponse = http::Request::get(&format!(
            "{}/ballotbox/bulletins-by-tracker/{tracker}",
            &self.services_url
        ))
        .send()
        .await?
        .json()
        .await?;

        let mut voter_bulletins = Vec::new();
        for br in by_tracker.bulletins {
            voter_bulletins.push(br.try_into()?);
        }
        self.voter_bulletins = voter_bulletins;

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

        let bca_sign_key = check_msg.data.public_sign_key;
        warn!("bca_sign_key, {bca_sign_key:#?}");

        // Step 4: POST CheckReq to DBB → get session_id
        let check_init: CheckInitResponse =
            http::Request::post(&format!("{}/ballotbox/check", &self.services_url))
                .json(&BinaryBody {
                    message: B64.encode(check_msg.ser()),
                })?
                .send()
                .await?
                .json()
                .await?;

        info!("ballot check session_id: {}", check_init.session_id);

        // Step 5: poll until the DBB forwards the VA's randomizer
        let fwd_randomizer_b64 = loop {
            let resp = http::Request::get(&format!(
                "{}/ballotbox/check/{}/result",
                &self.services_url, check_init.session_id
            ))
            .send()
            .await?;

            if resp.status() == 200 {
                let result: CheckResultResponse = resp.json().await?;
                break result.fwd_randomizer;
            }

            // 202 Accepted means the VA hasn't responded yet; wait and retry
            sleep(Duration::from_millis(500)).await;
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
            .map_err(|e| JsError::new(&format!("{e:?}")))?;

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

    /// Completes the verification by telling the BCA whether the voter cast
    /// their ballot. Returns `true` if the bulletin board is consistent with
    /// `did_cast`, `false` otherwise.
    pub fn confirm(&mut self, did_cast: bool) -> Result<bool, JsError> {
        let cast_or_not = if did_cast {
            CastOrNot::Cast
        } else {
            CastOrNot::NotCast
        };

        let bulletins = std::mem::take(&mut self.voter_bulletins);

        let output = self
            .bca
            .process_input(ActorInput::SubprotocolInput(SubprotocolInput::BallotCheck(
                BallotCheckInput::CastDecision(cast_or_not, bulletins),
            )))
            .map_err(|e| JsError::new(&format!("{e:?}")))?;

        let passed = match output {
            Some(SubprotocolOutput::BallotCheck(BallotCheckOutput::Success())) => true,
            Some(SubprotocolOutput::BallotCheck(BallotCheckOutput::Failure(reason))) => {
                info!("ballot check failed: {reason}");
                false
            }
            x => {
                let s = format!("unexpected BCA output after CastDecision: {x:#?}");
                error!("{}", &s);
                return Err(JsError::new(&s));
            }
        };

        self.check_passed = Some(passed);
        Ok(passed)
    }
}
