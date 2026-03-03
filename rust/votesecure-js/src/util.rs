use base64::{Engine, prelude::BASE64_STANDARD as B64};
use serde::{Deserialize, Serialize};
use votesecure::cryptography::VDeserializable;
use wasm_bindgen::JsError;

pub(crate) fn deser_b64<T: VDeserializable>(s: &str) -> Result<T, JsError> {
    let bytes = B64.decode(s).map_err(|e| JsError::new(&e.to_string()))?;
    T::deser(&bytes).map_err(|e| JsError::new(&format!("{e:?}")))
}

// ---------------------------------------------------------------------------
// HTTP wire types for EAS endpoints
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub(crate) struct AuthRequestBody {
    pub(crate) message: String, // base64 AuthReqMsg
}

#[derive(Deserialize)]
pub(crate) struct AuthRequestResponse {
    pub(crate) auth_req_id: u64,
    pub(crate) hand_token: String, // base64 HandTokenMsg
}

#[derive(Serialize)]
pub(crate) struct AuthFinishBody {
    pub(crate) auth_req_id: u64,
    pub(crate) message: String, // base64 AuthFinishMsg
}

#[derive(Deserialize)]
pub(crate) struct AuthFinishResponse {
    pub(crate) confirm_authorization: String, // base64 ConfirmAuthorizationMsg
}

// Shared wire type for DBB binary endpoints
#[derive(Serialize)]
pub(crate) struct BinaryBody {
    pub(crate) message: String, // base64-encoded protocol message
}

#[derive(Deserialize)]
pub(crate) struct SubmitResponse {
    pub(crate) connection_id: u64,
    pub(crate) tracker_message: String, // base64 TrackerMsg
}
