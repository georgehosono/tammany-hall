use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use common::messages::BulletinResponse;
use votesecure::{bulletins::Bulletin, cryptography::VSerializable};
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

/// Parses a single bulletin from its JSON tag and base64-encoded binary body.
///
/// `tag` — one of `"BallotSubmission"`, `"VoterAuthorization"`, `"BallotCast"`
/// `b64` — the base64 string value from the API response
#[wasm_bindgen]
pub fn parse_bulletin(tag: &str, b64: &str) -> Result<BulletinInfo, JsError> {
    let resp = match tag {
        "BallotSubmission" => BulletinResponse::BallotSubmission(b64.to_string()),
        "VoterAuthorization" => BulletinResponse::VoterAuthorization(b64.to_string()),
        "BallotCast" => BulletinResponse::BallotCast(b64.to_string()),
        _ => return Err(JsError::new(&format!("unknown bulletin tag: {tag}"))),
    };
    let bulletin: Bulletin = resp.try_into()?;
    let (voter_pseudonym, ciphertext_b64) = match &bulletin {
        Bulletin::BallotSubmission(b) => (
            b.data.ballot.data.voter_pseudonym.clone(),
            Some(B64.encode(b.data.ballot.data.ballot_cryptogram.ser())),
        ),
        Bulletin::BallotCast(b) => (
            b.data.ballot.data.voter_pseudonym.clone(),
            Some(B64.encode(b.data.ballot.data.ballot_cryptogram.ser())),
        ),
        Bulletin::VoterAuthorization(b) => {
            (b.data.authorization.data.voter_pseudonym.clone(), None)
        }
    };
    Ok(BulletinInfo {
        kind: tag.to_string(),
        voter_pseudonym,
        ciphertext_b64,
    })
}
