use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use common::messages::BulletinResponse;
use votesecure::{
    bulletins::{
        BALLOT_CAST_BULLETIN, BALLOT_SUBMISSION_BULLETIN, BallotCastContents, BallotSubContents,
        Bulletin,
    },
    cryptography::VSerializable,
};
use wasm_bindgen::{JsError, prelude::wasm_bindgen};

#[wasm_bindgen]
pub struct BulletinInfo {
    kind: String,
    voter_pseudonym: String,
    ciphertext_b64: Option<String>,
}

#[wasm_bindgen]
impl BulletinInfo {
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        self.kind.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn voter_pseudonym(&self) -> String {
        self.voter_pseudonym.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn ciphertext_b64(&self) -> Option<String> {
        self.ciphertext_b64.clone()
    }
}

/// Parses a single bulletin from its base64-encoded wire body. The bulletin's
/// concrete kind (`"BallotSubmission"`/`"BallotCast"`) is embedded in the
/// bytes themselves (see [`votesecure::bulletins::BulletinContents::type_name`])
/// rather than passed separately -- there's no more `"VoterAuthorization"`
/// bulletin kind to distinguish since v1.4 (voter authorization is a token
/// handed directly from the EAS to the VA, never posted to the bulletin board).
///
/// `b64` — the base64 string value from the API response
#[wasm_bindgen]
pub fn parse_bulletin(b64: &str) -> Result<BulletinInfo, JsError> {
    let bulletin: Bulletin = BulletinResponse(b64.to_string()).try_into()?;
    let kind = bulletin.data.contents.type_name().to_string();
    let voter_pseudonym =
        bulletin.data.contents.voter_pseudonym().ok_or_else(|| {
            JsError::new(&format!("bulletin kind '{kind}' has no voter pseudonym"))
        })?;

    let ciphertext_b64 = match kind.as_str() {
        BALLOT_SUBMISSION_BULLETIN => bulletin
            .data
            .contents
            .as_any()
            .downcast_ref::<BallotSubContents>()
            .map(|c| B64.encode(c.ballot.data.ballot_cryptogram.ser())),
        BALLOT_CAST_BULLETIN => bulletin
            .data
            .contents
            .as_any()
            .downcast_ref::<BallotCastContents>()
            .map(|c| B64.encode(c.ballot.data.ballot_cryptogram.ser())),
        _ => None,
    };

    Ok(BulletinInfo {
        kind,
        voter_pseudonym,
        ciphertext_b64,
    })
}
