//! Decodes a real cast ballot's *public* fields (blob bytes, DBB signature)
//! into the `circuits/ballot_cast` Noir circuit's exact input shape
//! (`noir-bignum`'s 3x120-bit limbs, `0x`-hex `Field` literals) -- entirely
//! client-side, in the browser. The frontend fetches the raw bulletin from
//! `services`' existing generic `GET /ballotbox/bulletin/{tracker}` (a
//! neutral bulletin-board read, nothing vote-selling-specific about it) and
//! decodes it itself via this module before proving -- no server-side
//! Noir-specific route anywhere.
//!
//! Deliberately excludes the ballot randomizer `w`: that's the one
//! genuinely secret value in this relation, and stays entirely in the
//! frontend's own hands (derived from the pasted `r_s` with plain BigInt
//! math, see `app/lib/noir-prove.ts`) -- this module never sees it.
//!
//! Depends directly on `ark-ed25519`/`ark-ff` rather than the heavier
//! `ed25519-arkworks` crate (which pulls in `ark-r1cs-std`/`ark-relations`'s
//! whole constraint-system machinery): decoding a point needs only field
//! arithmetic, no R1CS gadgets, so there's no reason to widen this crate's
//! wasm32 dependency surface for it. The algorithm itself is copied
//! verbatim from `ed25519-arkworks::edwards::native_decode`, already
//! validated there against real signatures.

use ark_ec::twisted_edwards::TECurveConfig;
use ark_ed25519::{EdwardsConfig, Fq as Ed25519Fq};
use ark_ff::{BigInteger, Field, PrimeField};
use common::messages::BulletinResponse;
use num_bigint::BigUint;
use votesecure::bulletins::Bulletin;
use votesecure::cryptography::VSerializable;
use wasm_bindgen::prelude::*;

/// RFC 8032 Edwards point decode -- verbatim copy of
/// `ed25519-arkworks::edwards::native_decode` (see that crate for the
/// validation history: cross-checked against real `ed25519-dalek` signatures).
fn edwards_decode(bytes: [u8; 32]) -> (Ed25519Fq, Ed25519Fq) {
    let sign = (bytes[31] >> 7) == 1;
    let mut masked = bytes;
    masked[31] &= 0x7f;
    let y = Ed25519Fq::from_le_bytes_mod_order(&masked);
    let y2 = y * y;
    let num = y2 - Ed25519Fq::ONE;
    let denom = Ed25519Fq::ONE + EdwardsConfig::COEFF_D * y2;
    let x2 = num * denom.inverse().expect("denominator is 0 iff y is not a valid curve y-coordinate");
    let mut x = x2.sqrt().expect("y is not the y-coordinate of any ed25519 point");
    if x.into_bigint().is_odd() != sign {
        x = -x;
    }
    (x, y)
}

/// `noir-bignum`'s 3x120-bit little-endian limb layout.
fn limbs_120(bytes_le: &[u8]) -> [String; 3] {
    let n = BigUint::from_bytes_le(bytes_le);
    let mask = (BigUint::from(1u32) << 120) - BigUint::from(1u32);
    let limb = |shift: u32| format!("0x{:x}", (&n >> shift) & &mask);
    [limb(0), limb(120), limb(240)]
}

/// `pub(crate)`: also used by `candidate_message.rs` to format its own
/// (differently-decoded, but same underlying `Ed25519Fq`) Ristretto point.
pub(crate) fn fq_limbs(fq: Ed25519Fq) -> [String; 3] {
    limbs_120(&fq.into_bigint().to_bytes_le())
}

/// RFC 8032's little-endian wire encoding of a scalar, as the big-endian
/// `0x`-hex string Noir's `Field` literals expect. Not a plain
/// `hex::encode`, which would silently emit the byte-reversed, wrong value.
fn scalar_hex(bytes_le: &[u8; 32]) -> String {
    format!("0x{:x}", BigUint::from_bytes_le(bytes_le))
}

/// The `circuits/ballot_cast` Noir circuit's public witness fields.
#[wasm_bindgen]
pub struct NoirPublicFields {
    sig_point_x: Vec<String>,
    sig_point_y: Vec<String>,
    sig_scalar: String,
    blob: Vec<u8>,
}

#[wasm_bindgen]
impl NoirPublicFields {
    #[wasm_bindgen(getter)]
    pub fn sig_point_x(&self) -> Vec<String> {
        self.sig_point_x.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn sig_point_y(&self) -> Vec<String> {
        self.sig_point_y.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn sig_scalar(&self) -> String {
        self.sig_scalar.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn blob(&self) -> Vec<u8> {
        self.blob.clone()
    }
}

/// `b64` is the base64 payload from a `{"BallotCast": "<b64>"}` response to
/// `GET /ballotbox/bulletin/{tracker}` -- the same wire shape
/// `parse_bulletin` already handles.
#[wasm_bindgen]
pub fn decode_ballot_cast_noir_fields(b64: &str) -> Result<NoirPublicFields, JsError> {
    let resp = BulletinResponse::BallotCast(b64.to_string());
    let bulletin: Bulletin = resp.try_into()?;
    let Bulletin::BallotCast(bc) = bulletin else {
        return Err(JsError::new("expected a BallotCast bulletin"));
    };

    let blob = bc.data.ser();

    let sig_bytes = hex::decode(&bc.signature).map_err(|e| JsError::new(&format!("signature hex: {e}")))?;
    let dbb_signature_bytes: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|v: Vec<u8>| JsError::new(&format!("signature length {} != 64", v.len())))?;
    let r_bytes: [u8; 32] = dbb_signature_bytes[..32].try_into().unwrap();
    let s_bytes: [u8; 32] = dbb_signature_bytes[32..].try_into().unwrap();
    let (x, y) = edwards_decode(r_bytes);

    Ok(NoirPublicFields {
        sig_point_x: fq_limbs(x).to_vec(),
        sig_point_y: fq_limbs(y).to_vec(),
        sig_scalar: scalar_hex(&s_bytes),
        blob,
    })
}
