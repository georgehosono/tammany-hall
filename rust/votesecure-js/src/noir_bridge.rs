//! Decodes a cast ballot's public fields (blob bytes, DBB signature) into the
//! `ballot-circuit` input shape (noir-bignum 3x120-bit limbs, `0x`-hex),
//! client-side. Never sees the randomizer `w`. `demo_bindings.rs` reuses the
//! `pub(crate)` helpers here for the same decode over synthetic points.

use ark_ed25519::{EdwardsAffine, Fq as Ed25519Fq};
use ark_ff::{BigInteger, PrimeField};
use common::messages::BulletinResponse;
use num_bigint::BigUint;
use votesecure::bulletins::{BALLOT_CAST_BULLETIN, Bulletin};
use votesecure::cryptography::VSerializable;
use wasm_bindgen::prelude::*;

/// RFC 8032 Edwards point decode. The curve solve is arkworks'
/// `get_xs_from_y_unchecked`, but sign selection must be ours: arkworks'
/// `deserialize_compressed` picks the root by lexicographic order, not RFC
/// 8032's "is x odd", so it decodes the wrong point half the time.
pub(crate) fn edwards_decode(bytes: [u8; 32]) -> EdwardsAffine {
    let sign = (bytes[31] >> 7) == 1;
    let mut masked = bytes;
    masked[31] &= 0x7f;
    let y = Ed25519Fq::from_le_bytes_mod_order(&masked);
    let (x, neg_x) = EdwardsAffine::get_xs_from_y_unchecked(y)
        .expect("y is not the y-coordinate of any ed25519 point");
    let x = if x.into_bigint().is_odd() == sign {
        x
    } else {
        neg_x
    };
    EdwardsAffine { x, y }
}

/// `noir-bignum`'s 3x120-bit little-endian limb layout.
pub(crate) fn limbs_120(bytes_le: &[u8]) -> [String; 3] {
    let n = BigUint::from_bytes_le(bytes_le);
    let mask = (BigUint::from(1u32) << 120) - BigUint::from(1u32);
    let limb = |shift: u32| format!("0x{:x}", (&n >> shift) & &mask);
    [limb(0), limb(120), limb(240)]
}

pub(crate) fn fq_limbs(fq: Ed25519Fq) -> [String; 3] {
    limbs_120(&fq.into_bigint().to_bytes_le())
}

/// An RFC 8032 little-endian scalar as the big-endian `0x`-hex a Noir `Field`
/// literal expects (a plain `hex::encode` would be byte-reversed).
pub(crate) fn scalar_hex(bytes_le: &[u8; 32]) -> String {
    format!("0x{:x}", BigUint::from_bytes_le(bytes_le))
}

/// The `ballot-circuit` Noir circuit's public witness fields.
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

/// `b64` is the base64 payload from a `GET /ballotbox/bulletin/{tracker}`
/// response -- the same wire shape `parse_bulletin` already handles.
#[wasm_bindgen]
pub fn decode_ballot_cast_noir_fields(b64: &str) -> Result<NoirPublicFields, JsError> {
    let bulletin: Bulletin = BulletinResponse(b64.to_string()).try_into()?;
    if bulletin.data.contents.type_name() != BALLOT_CAST_BULLETIN {
        return Err(JsError::new("expected a BallotCast bulletin"));
    }

    // The exact bytes the DBB signed (the whole `BulletinData`). The circuit's
    // `BLOB_LEN`/`V_B_OFFSET` are measured against this serialization.
    let blob = bulletin.data.ser();

    let sig_bytes = hex::decode(&bulletin.signature)
        .map_err(|e| JsError::new(&format!("signature hex: {e}")))?;
    let dbb_signature_bytes: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|v: Vec<u8>| JsError::new(&format!("signature length {} != 64", v.len())))?;
    let r_bytes: [u8; 32] = dbb_signature_bytes[..32].try_into().unwrap();
    let s_bytes: [u8; 32] = dbb_signature_bytes[32..].try_into().unwrap();
    let EdwardsAffine { x, y } = edwards_decode(r_bytes);

    Ok(NoirPublicFields {
        sig_point_x: fq_limbs(x).to_vec(),
        sig_point_y: fq_limbs(y).to_vec(),
        sig_scalar: scalar_hex(&s_bytes),
        blob,
    })
}
