//! Shared conversions between Rust's native curve types and the Noir
//! circuit's exact input shapes (`noir-bignum`'s 3x120-bit limbs, `0x`-hex
//! `Field` literals) -- used by both `bin/noir_witness_dump` (regenerates
//! `circuits/ballot_cast/src/constants.nr` and its demo `Prover.toml`) and
//! the `POST /noir-blob` route (serves a real cast ballot's *public* fields
//! to the browser for client-side proving, see `real_witness.rs`'s
//! `RealBulletin` docs on why only the public fields, never the randomizer).
//!
//! Deliberately reuses `ed25519_arkworks::{edwards, ristretto}::native_decode`
//! rather than hand-deriving curve math here: those functions are already
//! validated (native-vs-gadget cross-checks, real independently-generated
//! test data) elsewhere in this workspace, and Ristretto arithmetic is
//! representative-independent -- *any* valid Edwards representative of a
//! Ristretto element works as a circuit constant, it does not need to be
//! curve25519-dalek's own internal representative, only a genuine RFC 9496
//! decode of that element's real canonical encoding.

use ark_ff::{BigInteger, PrimeField};
use ed25519_arkworks::{edwards, Ed25519Fq};
use num_bigint::BigUint;
use serde::Serialize;

use crate::real_witness::RealBulletin;

/// `noir-bignum`'s 3x120-bit little-endian limb layout (matches
/// `circuits/ballot_cast/src/constants.nr`'s hardcoded constants and every
/// `Prover.toml` array this workspace uses).
pub fn limbs_120(bytes_le: &[u8]) -> [String; 3] {
    let n = BigUint::from_bytes_le(bytes_le);
    let mask = (BigUint::from(1u32) << 120) - BigUint::from(1u32);
    let limb = |shift: u32| format!("0x{:x}", (&n >> shift) & &mask);
    [limb(0), limb(120), limb(240)]
}

pub fn fq_limbs(fq: Ed25519Fq) -> [String; 3] {
    limbs_120(&fq.into_bigint().to_bytes_le())
}

/// RFC 8032's little-endian wire encoding of a scalar, as the big-endian
/// `0x`-hex string Noir's `Field` literals expect. Not a plain
/// `hex::encode`, which would silently emit the byte-reversed, wrong value
/// (a real bug caught once already by `nargo execute` rejecting the result
/// as exceeding the field modulus).
pub fn scalar_hex(bytes_le: &[u8; 32]) -> String {
    format!("0x{:x}", BigUint::from_bytes_le(bytes_le))
}

/// The circuit's public witness fields, ready to serialize as JSON for the
/// browser: everything `Noir.execute` needs *except* `w` (the randomizer),
/// which the browser derives itself from the pasted `r_s` and never sends
/// anywhere.
#[derive(Serialize)]
pub struct NoirPublicFields {
    pub sig_point_x: [String; 3],
    pub sig_point_y: [String; 3],
    pub sig_scalar: String,
    pub blob: Vec<u8>,
}

pub fn public_fields(bulletin: &RealBulletin) -> NoirPublicFields {
    let r_bytes: [u8; 32] = bulletin.dbb_signature_bytes[..32].try_into().unwrap();
    let s_bytes: [u8; 32] = bulletin.dbb_signature_bytes[32..].try_into().unwrap();
    let sig_point = edwards::native_decode(r_bytes);

    NoirPublicFields {
        sig_point_x: fq_limbs(sig_point.0),
        sig_point_y: fq_limbs(sig_point.1),
        sig_scalar: scalar_hex(&s_bytes),
        blob: bulletin.blob.to_vec(),
    }
}
