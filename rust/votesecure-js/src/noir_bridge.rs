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
//! Depends only on bare `ark-ed25519`/`ark-ff` field arithmetic, no R1CS/
//! circuit-building machinery -- nothing this module does needs it, so
//! there's no reason to widen this crate's wasm32 dependency surface for
//! it. `demo_bindings.rs` reuses `edwards_decode`/`limbs_120`/`scalar_hex`
//! from here (via `pub(crate)`) for the same decode over synthetic demo
//! points, rather than carrying its own copy.

use ark_ed25519::{EdwardsAffine, Fq as Ed25519Fq};
use ark_ff::{BigInteger, PrimeField};
use common::messages::BulletinResponse;
use num_bigint::BigUint;
use votesecure::bulletins::{BALLOT_CAST_BULLETIN, Bulletin};
use votesecure::cryptography::VSerializable;
use wasm_bindgen::prelude::*;

/// RFC 8032 Edwards point decode. `pub(crate)`: also used by
/// `demo_bindings.rs` to expose the same decode for synthetic demo points.
///
/// The curve-equation solve (`x² = (1-y²)/(a-d·y²)`, plus the inverse/sqrt
/// that requires) is `ark_ed25519::EdwardsAffine::get_xs_from_y_unchecked`,
/// not hand-derived here -- but the *sign* selection has to stay ours:
/// arkworks' own compressed (de)serialization for `Affine<P>` picks between
/// the two roots by "is x the lexicographically smaller of `{x, -x}`"
/// (`TEFlags::from_x_coordinate`), not RFC 8032's "is x odd" -- a different
/// convention that silently decodes the wrong point for about half of all
/// inputs, so `EdwardsAffine::deserialize_compressed` itself is not usable
/// here. Taking both roots from `get_xs_from_y_unchecked` and testing parity
/// ourselves sidesteps that mismatch entirely.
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

/// `noir-bignum`'s 3x120-bit little-endian limb layout. `pub(crate)`: also
/// used directly by `demo_bindings.rs` for non-point scalars (e.g. a ballot
/// randomizer), which don't go through `fq_limbs`' point decode.
pub(crate) fn limbs_120(bytes_le: &[u8]) -> [String; 3] {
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
/// `pub(crate)`: also used by `demo_bindings.rs`.
pub(crate) fn scalar_hex(bytes_le: &[u8; 32]) -> String {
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

/// `b64` is the base64 payload from a `GET /ballotbox/bulletin/{tracker}`
/// response -- the same wire shape `parse_bulletin` already handles.
#[wasm_bindgen]
pub fn decode_ballot_cast_noir_fields(b64: &str) -> Result<NoirPublicFields, JsError> {
    let bulletin: Bulletin = BulletinResponse(b64.to_string()).try_into()?;
    if bulletin.data.contents.type_name() != BALLOT_CAST_BULLETIN {
        return Err(JsError::new("expected a BallotCast bulletin"));
    }

    // The exact bytes the DBB signed -- the whole `BulletinData` (type-name
    // prefix included), not just the ballot-cast-specific contents. The
    // circuit's `BLOB_LEN`/`V_B_OFFSET` (see `circuits/ballot_cast/src/main.nr`)
    // are measured against this exact serialization.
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
