//! Thin wasm-bindgen bridge over `common::puzzle` - the Schnorr
//! proof-of-discrete-log logic itself lives in `common` so it stays shareable
//! outside the browser too, this module just adapts it to JS-friendly types.

use common::puzzle::*;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct DLogPuzzle {
    h: Element,
    x: Scalar,
}

#[wasm_bindgen]
impl DLogPuzzle {
    #[wasm_bindgen(getter)]
    pub fn statement(&self) -> Vec<u8> {
        self.h.compress().as_bytes().into()
    }

    #[wasm_bindgen(getter)]
    pub fn witness(&self) -> Vec<u8> {
        self.x.as_bytes().into()
    }

    #[wasm_bindgen(constructor)]
    pub fn rand_dlog() -> Self {
        let DLog { x, h } = DLog::rand_dlog();
        Self { x, h }
    }
}

#[wasm_bindgen]
pub struct PuzzleProof {
    commitment: [u8; 32],
    response: [u8; 32],
}

#[wasm_bindgen]
impl PuzzleProof {
    #[wasm_bindgen(getter)]
    pub fn commitment(&self) -> Vec<u8> {
        self.commitment.to_vec()
    }

    #[wasm_bindgen(getter)]
    pub fn response(&self) -> Vec<u8> {
        self.response.to_vec()
    }
}

/// Proves knowledge of the discrete log `secret` of `target`, bound to
/// `claimant` (the pubkey of the Solana account that will submit the claim
/// transaction) so the proof can't be replayed by a different claimant.
#[wasm_bindgen]
pub fn puzzle_prove(
    witness: &[u8],
    statement: &[u8],
    metadata: &[u8],
) -> Result<PuzzleProof, JsError> {
    let DLog { h, x } = DLog::from_bytes(witness, statement).map_err(JsError::new)?;

    let proof = Proof::prove(&x, &h, metadata);
    Ok(PuzzleProof {
        commitment: proof.commitment.compress().to_bytes(),
        response: proof.response.to_bytes(),
    })
}
