mod ballot_check;
mod bulletins;
mod candidate_message;
mod demo_bindings;
mod noir_bridge;
mod voting_application;

pub use ballot_check::*;
pub use bulletins::*;
pub use candidate_message::*;
pub use demo_bindings::*;
pub use noir_bridge::*;
pub use voting_application::*;

/// Deserializes the JSON body of a 2xx response.
/// On any other status, reads `{"error": "..."}` from the body and returns it
/// as a `JsError` so callers see the server-side message rather than a generic
/// parse failure.
pub(crate) async fn fetch_json<T: serde::de::DeserializeOwned>(
    response: gloo_net::http::Response,
) -> Result<T, wasm_bindgen::JsError> {
    if !response.ok() {
        return Err(response_error(response).await);
    }
    response
        .json()
        .await
        .map_err(|e| wasm_bindgen::JsError::new(&e.to_string()))
}

/// Checks that a response is 2xx without reading any body.
/// On failure, reads `{"error": "..."}` and returns it as a `JsError`.
pub(crate) async fn check_ok(
    response: gloo_net::http::Response,
) -> Result<(), wasm_bindgen::JsError> {
    if !response.ok() {
        return Err(response_error(response).await);
    }
    Ok(())
}

/// Extracts the server-side `{"error": "..."}` message from an error response.
pub(crate) async fn response_error(response: gloo_net::http::Response) -> wasm_bindgen::JsError {
    let status = response.status();
    let msg = response
        .json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("HTTP {status}"));
    wasm_bindgen::JsError::new(&msg)
}
