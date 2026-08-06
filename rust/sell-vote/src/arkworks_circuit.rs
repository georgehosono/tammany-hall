//! The arkworks/Groth16 replacement for `verify.rs`/`deploy.rs`'s
//! halo2-based circuit -- see the migration plan for full context. This
//! file coexists with the halo2 path until it's validated end to end; it
//! does not yet replace anything.
//!
//! Ports `verify::verify_ballot_cast` exactly, using the gadgets validated
//! in `ed25519-arkworks`: EdDSA verification over the real signed blob,
//! ristretto ElGamal check on `v_b` extracted from the same blob bytes at
//! `cast_blob::V_B_OFFSET`, and a Poseidon nullifier over `w`.

use crate::cast_blob::{BLOB_LEN, V_B_OFFSET};
use ark_ff::{BigInteger, PrimeField};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::boolean::Boolean;
use ark_r1cs_std::eq::EqGadget;
use ark_r1cs_std::fields::fp::FpVar;
use ark_r1cs_std::uint8::UInt8;
use ark_r1cs_std::GR1CSVar;
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ed25519_arkworks::{eddsa, edwards, elgamal, nullifier, ristretto, Ed25519Fr, EdwardsAffine, OuterFr};

/// The witness this circuit needs, as plain native bytes -- mirrors
/// `deploy::BallotCastWitness` exactly (same fields, same meaning), kept as
/// a separate type so this crate's two proving backends don't need to
/// depend on each other's internals.
#[derive(Clone)]
pub struct BallotCastWitness {
    pub dbb_verifying_key_bytes: [u8; 32],
    pub dbb_signature_bytes: [u8; 64],
    pub message_bytes: [u8; 32],
    pub election_pubkey_bytes: [u8; 32],
    pub blob: [u8; BLOB_LEN],
    pub w_bytes: [u8; 32],
}

/// Reuses `deploy::BallotCastWitness`/`demo_witness::keygen_only_witness`'s
/// existing "inert but decode-valid filler" values -- same field shapes,
/// no need to duplicate that logic for this proving backend.
impl From<&crate::deploy::BallotCastWitness> for BallotCastWitness {
    fn from(w: &crate::deploy::BallotCastWitness) -> Self {
        Self {
            dbb_verifying_key_bytes: w.dbb_verifying_key_bytes,
            dbb_signature_bytes: w.dbb_signature_bytes,
            message_bytes: w.message_bytes,
            election_pubkey_bytes: w.election_pubkey_bytes,
            blob: w.blob,
            w_bytes: w.w_bytes,
        }
    }
}

impl From<&crate::demo_witness::DemoBundle> for BallotCastWitness {
    fn from(bundle: &crate::demo_witness::DemoBundle) -> Self {
        Self {
            dbb_verifying_key_bytes: bundle.dbb_verifying_key.to_bytes(),
            dbb_signature_bytes: bundle.dbb_signature.to_bytes(),
            message_bytes: bundle.message_bytes,
            election_pubkey_bytes: bundle.election_pubkey_bytes,
            blob: bundle.blob,
            w_bytes: bundle.w_bytes,
        }
    }
}

#[derive(Clone)]
pub struct BallotCastCircuit {
    pub witness: BallotCastWitness,
}

/// Computes the nullifier a given witness produces, natively -- the public
/// output the caller needs to know ahead of building the circuit (Groth16's
/// public inputs are supplied to both proving and verification, not derived
/// from the proof itself).
pub fn expected_nullifier(witness: &BallotCastWitness) -> OuterFr {
    let w_fr = Ed25519Fr::from_le_bytes_mod_order(&witness.w_bytes);
    let w_bits = w_fr.into_bigint().to_bits_le();
    let w_native = OuterFr::from_le_bytes_mod_order(
        &w_bits
            .chunks(8)
            .map(|c| c.iter().enumerate().fold(0u8, |acc, (i, &b)| acc | ((b as u8) << i)))
            .collect::<Vec<_>>(),
    );
    nullifier::nullifier_native(w_native)
}

impl ConstraintSynthesizer<OuterFr> for BallotCastCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<OuterFr>) -> Result<(), SynthesisError> {
        let w = &self.witness;

        // Constants: dbb_pubkey (plain Edwards), message_point/election_pubkey
        // (ristretto) -- decoded natively, no in-circuit decode needed.
        let (dbb_x, dbb_y) = edwards::native_decode(w.dbb_verifying_key_bytes);
        let dbb_pubkey_point = EdwardsAffine::new_unchecked(dbb_x, dbb_y);
        let (m_x, m_y) = ristretto::native_decode(w.message_bytes);
        let message_point = EdwardsAffine::new_unchecked(m_x, m_y);
        let (epk_x, epk_y) = ristretto::native_decode(w.election_pubkey_bytes);
        let election_pubkey = EdwardsAffine::new_unchecked(epk_x, epk_y);

        // Witness the blob once; both the signature check and ciphertext
        // extraction operate on these same cells (binding v_b's decode to
        // the actual signed bytes, not an independently-witnessed value).
        let blob_vars: Vec<UInt8<OuterFr>> =
            w.blob.iter().map(|b| UInt8::new_witness(cs.clone(), || Ok(*b))).collect::<Result<_, _>>()?;

        let sig_vars: Vec<UInt8<OuterFr>> = w
            .dbb_signature_bytes
            .iter()
            .map(|b| UInt8::new_witness(cs.clone(), || Ok(*b)))
            .collect::<Result<_, _>>()?;
        let sig_array: [UInt8<OuterFr>; 64] = sig_vars.try_into().unwrap();

        eddsa::verify(cs.clone(), &sig_array, dbb_pubkey_point, w.dbb_verifying_key_bytes, &blob_vars)?;

        let vb_bytes: [UInt8<OuterFr>; 32] = blob_vars[V_B_OFFSET..V_B_OFFSET + 32].to_vec().try_into().unwrap();
        let (vb_x, vb_y) = ristretto::decode(cs.clone(), &vb_bytes)?;

        let w_fr = Ed25519Fr::from_le_bytes_mod_order(&w.w_bytes);
        let w_bits_native = w_fr.into_bigint().to_bits_le();
        let w_bits: Vec<Boolean<OuterFr>> =
            w_bits_native.iter().map(|b| Boolean::new_witness(cs.clone(), || Ok(*b))).collect::<Result<_, _>>()?;

        elgamal::check(&w_bits, message_point, election_pubkey, &vb_x, &vb_y)?;

        // Nullifier: Poseidon over `w` reduced natively into this circuit's
        // own field, reusing the same w_bits already constrained above.
        let w_native_fp = Boolean::le_bits_to_fp(&w_bits)?;
        let computed_nullifier = nullifier::nullifier_circuit(cs.clone(), &w_native_fp)?;
        let public_nullifier = FpVar::new_input(cs, || computed_nullifier.value())?;
        computed_nullifier.enforce_equal(&public_nullifier)?;

        Ok(())
    }
}
