//! Shared HTTP wire types used by the backend services and the WASM clients.
//!
//! Both the `services` crate (server side) and `votesecure-js` (browser client)
//! derive both `Serialize` and `Deserialize` on every type so either end can
//! encode or decode them without needing separate mirror structs.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use votesecure::{
    bulletins::{Bulletin, BulletinTypeRegistry},
    cryptography::{VDeserializable, VSerializable},
    elections::BallotTracker,
};
use wasm_bindgen::JsError;

pub fn deser_b64<T: VDeserializable>(s: &str) -> Result<T, JsError> {
    let bytes = B64.decode(s).map_err(|e| JsError::new(&e.to_string()))?;
    T::deser(&bytes).map_err(|e| JsError::new(&format!("{e:?}")))
}

// ---------------------------------------------------------------------------
// Election Authority Service (EAS)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct AuthRequestBody {
    pub message: String, // base64 AuthReqMsg
}

#[derive(Serialize, Deserialize)]
pub struct AuthRequestResponse {
    pub auth_req_id: u64,
    pub hand_token: String, // base64 AuthServiceTokenMsg
}

#[derive(Serialize, Deserialize)]
pub struct AuthFinishBody {
    pub auth_req_id: u64,
    pub message: String, // base64 AuthFinishMsg
}

#[derive(Serialize, Deserialize)]
pub struct AuthFinishResponse {
    pub confirm_authorization: String, // base64 ConfirmAuthorizationMsg
}

// ---------------------------------------------------------------------------
// Digital Ballot Box (DBB)
// ---------------------------------------------------------------------------

/// Generic wrapper for a base64-encoded binary protocol message.
/// Used as the request body for all binary DBB endpoints.
#[derive(Serialize, Deserialize, Debug)]
pub struct BinaryBody {
    pub message: String, // base64-encoded protocol message
}

#[derive(Serialize, Deserialize)]
pub struct SubmitResponse {
    pub connection_id: u64,
    pub tracker: String,
    pub tracker_message: String, // base64 TrackerMsg
}

/// Response from POST /ballotbox/check — returned to the BCA.
#[derive(Serialize, Deserialize)]
pub struct CheckInitResponse {
    pub session_id: u64,
}

/// Polled by the VA from GET /ballotbox/va/pending.
#[derive(Serialize, Deserialize)]
pub struct PendingCheckResponse {
    pub session_id: u64,
    pub message: String, // base64 FwdCheckReqMsg
}

/// Response from POST /ballotbox/cast — returned to the VA.
#[derive(Serialize, Deserialize)]
pub struct CastResponse {
    pub cast_conf: String, // base64 CastConfMsg
}

/// Polled by the BCA from GET /ballotbox/check/{session_id}/result.
#[derive(Serialize, Deserialize)]
pub struct CheckResultResponse {
    pub fwd_randomizer: String, // base64 FwdRandomizerMsg
}

#[derive(Serialize, Deserialize)]
pub struct BulletinWithTracker {
    pub tracker: BallotTracker,
    pub bulletin: BulletinResponse,
}

#[derive(Serialize, Deserialize)]
pub struct BulletinWithTrackerList {
    pub bulletins: Vec<BulletinWithTracker>,
}

/// All bulletins for the voter associated with a given tracker.
/// Returned from GET /ballotbox/bulletins-by-tracker/{tracker}.
#[derive(Serialize, Deserialize)]
pub struct BulletinList {
    pub bulletins: Vec<BulletinResponse>,
}

/// A whole serialized `Bulletin` (data + signature), base64-encoded. Unlike
/// the pre-v1.4 library, `Bulletin` is no longer a fixed 3-variant enum --
/// its concrete content type is embedded in the bytes themselves (as a
/// type-name prefix) and recovered on deserialization via a
/// `BulletinTypeRegistry`, so there's nothing left for this wrapper to tag.
#[derive(Serialize, Deserialize)]
pub struct BulletinResponse(pub String);

impl From<Bulletin> for BulletinResponse {
    fn from(value: Bulletin) -> Self {
        BulletinResponse(B64.encode(value.ser()))
    }
}

impl TryInto<Bulletin> for BulletinResponse {
    type Error = JsError;
    fn try_into(self) -> Result<Bulletin, JsError> {
        let bytes = B64
            .decode(&self.0)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Bulletin::from_bytes(&bytes, &BulletinTypeRegistry::new()).map_err(|e| JsError::new(&e))
    }
}
