//! Small helpers shared by `election_authority.rs` and `digital_ballot_box.rs`
//! for moving `VSerializable` protocol messages across the wire as
//! base64-encoded JSON string fields, and for turning arbitrary errors into
//! this service's uniform `{"error": "..."}` response shape.

use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use votesecure::cryptography::{VDeserializable, VSerializable};

use crate::ApiError;

pub(crate) fn encode<T: VSerializable>(msg: &T) -> String {
    B64.encode(msg.ser())
}

pub(crate) fn decode<T: VDeserializable>(s: &str) -> Result<T, ApiError> {
    let bytes = B64
        .decode(s)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("base64 decode: {e}")))?;
    T::deser(&bytes).map_err(|e| {
        ApiError(
            StatusCode::BAD_REQUEST,
            format!("message deserialize: {e:?}"),
        )
    })
}

pub(crate) fn internal(msg: impl ToString) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, msg.to_string())
}
