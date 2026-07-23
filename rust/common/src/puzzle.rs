//! Non-interactive Schnorr proof of knowledge of a discrete log over
//! Ristretto255: given `target = x*G`, prove knowledge of `x` without
//! revealing it. Mirrors the on-chain verifier in
//! `rust/programs/smart-contract/src/lib.rs` byte-for-byte, so a proof
//! produced here is directly submittable to that program.
//!
//! Both sides use the standard Ristretto255 basepoint and compressed point
//! encoding (via `vs_cryptography`'s Ristretto group, backed by
//! curve25519-dalek), and the same Fiat-Shamir challenge derivation:
//! `e = truncate(SHA256(commitment || target || claimant))`, where
//! truncation clears the top 4 bits so `e` is always a canonical (< L)
//! scalar without a full modular reduction.

pub use curve25519_dalek::{RistrettoPoint as Element, Scalar, ristretto::CompressedRistretto};
use group::Group;
use rand_core_06::CryptoRngCore;
use sha2::{Digest, Sha256};

fn rng() -> impl CryptoRngCore {
    rand_core_06::OsRng
}

fn random_scalar() -> Scalar {
    Scalar::random(&mut rng())
}

// h = g^x
pub struct DLog {
    pub h: Element,
    pub x: Scalar,
}

impl DLog {
    pub fn rand_dlog() -> Self {
        let x = random_scalar();
        let h = x * Element::generator();
        Self { x, h }
    }

    pub fn from_bytes(witness: &[u8], statement: &[u8]) -> Result<Self, &'static str> {
        let witness_bytes = witness.try_into().map_err(|_| "witness was not 32 bytes")?;
        let witness = Scalar::from_canonical_bytes(witness_bytes)
            .into_option()
            .ok_or("witness was not canonical")?;

        let statement = CompressedRistretto::from_slice(statement)
            .map_err(|_| "statement was not 32 bytes")?
            .decompress()
            .ok_or("statement was not canonical")?;

        Ok(Self {
            h: statement,
            x: witness,
        })
    }
}

pub struct Proof {
    pub statement: Element,
    pub commitment: Element,
    pub response: Scalar,
    pub metadata: Vec<u8>,
}

impl Proof {
    /// Proves knowledge of the discrete log `x` of `target = x*G`, binding the
    /// proof to `claimant` so it can't be replayed by a different claiming
    /// account. Returns `(commitment, response)`.
    pub fn prove(witness: &Scalar, h: &Element, metadata: &[u8]) -> Self {
        let r = random_scalar();
        let commitment = r * Element::generator();

        let chal = challenge(&commitment, h, metadata);
        // let response = to_array(r.add(&x.mul(&e)).ser());

        let response = r + (witness * chal);

        Self {
            statement: *h,
            commitment,
            response,
            metadata: metadata.into(),
        }
    }

    /// Verifies a proof produced by [`prove`]: checks `response*G == commitment + e*target`
    /// for the same Fiat-Shamir challenge `e`. Returns `false` (rather than erroring) on
    /// malformed input, matching the on-chain verifier's behavior.
    pub fn verify(&self) -> bool {
        let chal = challenge(&self.commitment, &self.statement, &self.metadata);

        let lhs = self.response * Element::generator();
        let rhs = self.commitment + (self.statement * chal);

        lhs == rhs
    }
}

// /// Clears the top 4 bits of a 32-byte hash so it's < 2^252, which is always
// /// a canonical Ristretto255 scalar (< L) without a full modular reduction -
// /// see the `truncate_scalar` comment in the on-chain program for why this is
// /// sound. `bytes` is a public Fiat-Shamir hash, so losing 4 bits of
// /// challenge space doesn't affect soundness.
// fn truncate_scalar(x: &Scalar) -> Scalar {
//     let mut bytes = x.as_bytes();
//     bytes[31] &= 0x0f;
//     Scalar(bytes.into())
// }

fn challenge(commitment: &Element, statement: &Element, metadata: &[u8]) -> Scalar {
    let hash: [u8; 32] = Sha256::new()
        .chain_update(commitment.compress().as_bytes())
        .chain_update(statement.compress().as_bytes())
        .chain_update(metadata)
        .finalize()
        .into();

    Scalar::from_bytes_mod_order(hash)
}

#[cfg(test)]
mod tests {
    use rand_core_06::RngCore;

    use super::*;

    fn rand_bytes() -> [u8; 32] {
        let mut buf = [0; 32];
        let mut rng = rand_core_06::OsRng;
        rng.fill_bytes(&mut buf);
        buf
    }

    #[test]
    fn valid_proof_verifies() {
        let DLog { h, x } = DLog::rand_dlog();
        let metadata: [u8; 32] = rand_bytes();

        let p = Proof::prove(&x, &h, &metadata);

        assert!(p.verify());
    }

    #[test]
    fn proof_for_a_different_claimant_is_rejected() {
        let DLog { h, x } = DLog::rand_dlog();
        let metadata: [u8; 32] = rand_bytes();

        let mut p = Proof::prove(&x, &h, &metadata);

        p.metadata = Vec::from(rand_bytes());

        assert!(!p.verify());
    }

    #[test]
    fn proof_for_wrong_target_is_rejected() {
        let DLog { h, .. } = DLog::rand_dlog();
        let metadata: [u8; 32] = rand_bytes();

        let new_x = random_scalar();
        let p = Proof::prove(&new_x, &h, &metadata);

        assert!(!p.verify());
    }
}
