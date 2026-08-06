use crate::{Ed25519Fq, FqVar, OuterFr};
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::convert::ToBitsGadget;
use ark_r1cs_std::fields::FieldVar;
use ark_r1cs_std::select::CondSelectGadget;
use ark_r1cs_std::uint8::UInt8;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::SynthesisError;

/// Reconstruct a non-native `Fq` element from little-endian bits (native
/// `Boolean`s), as `sum_i bit_i * 2^i mod Fq`. Built by accumulating
/// conditionally-selected constant powers of two rather than multiplying,
/// since addition of `EmulatedFpVar`s is far cheaper than multiplication.
pub fn bits_le_to_fq(bits: &[Boolean<OuterFr>]) -> Result<FqVar, SynthesisError> {
    let mut acc = FqVar::zero();
    let mut power = Ed25519Fq::from(1u64);
    for bit in bits {
        let term = FqVar::conditionally_select(bit, &FqVar::constant(power), &FqVar::zero())?;
        acc += term;
        power = power + power;
    }
    Ok(acc)
}

/// Little-endian bits of 32 `UInt8`s (each byte's own bits are already
/// little-endian per `UInt8::to_bits_le`), flattened byte-by-byte.
pub fn bytes_to_bits_le(bytes: &[UInt8<OuterFr>]) -> Result<Vec<Boolean<OuterFr>>, SynthesisError> {
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for byte in bytes {
        bits.extend(byte.to_bits_le()?);
    }
    Ok(bits)
}

/// Reconstruct a non-native `Fq` element from 32 little-endian bytes,
/// masking off the top (sign) bit as RFC 8032 field-element encodings do.
pub fn bytes_to_fq_masked(bytes: &[UInt8<OuterFr>; 32]) -> Result<FqVar, SynthesisError> {
    let mut bits = bytes_to_bits_le(bytes)?;
    bits[255] = Boolean::constant(false);
    bits_le_to_fq(&bits)
}

/// Extracts the RFC 8032 sign bit (top bit of byte 31).
pub fn sign_bit(bytes: &[UInt8<OuterFr>; 32]) -> Result<Boolean<OuterFr>, SynthesisError> {
    Ok(bytes[31].to_bits_le()?[7].clone())
}

/// True iff the non-native field element `x`'s canonical representative is
/// odd (its least-significant bit is 1) -- needed for RFC 8032 sign checks.
/// Implemented via `to_bits_le()`, which arkworks's `EmulatedFpVar` provides
/// by range-checking a bit decomposition against the target modulus.
pub fn is_odd(x: &FqVar) -> Result<Boolean<OuterFr>, SynthesisError> {
    let bits = x.to_bits_le()?;
    Ok(bits[0].clone())
}

pub fn fq_value(x: &FqVar) -> Ed25519Fq {
    x.value().unwrap_or_default()
}
