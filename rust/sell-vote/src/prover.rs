//! Off-chain, `curve25519-dalek`-backed prover for the sell-vote relation:
//! proves knowledge of `w` such that `ciphertexts[l] - message = w*public_key`
//! for a secret slot `l`, and gets `w`'s Triptych key image as a nullifier -
//! see the `triptych` crate for the underlying proof system itself. This
//! module is just the application-specific glue: which point plays which
//! role in `triptych::prove`/`verify`.
//!
//! `g := public_key` (per sale) and `u :=` `triptych::Generators`'s own
//! fixed default - deliberately *not* a per-sale value, so the resulting
//! nullifier (`proof.j`) is the same for a given secret `w` no matter which
//! sale it's used against, per this project's intended nullifier scoping.

use curve25519_dalek::{RistrettoPoint as Element, Scalar};
use rand_core_06::OsRng;
use triptych::Generators;

pub use triptych::{Proof, ProveError, VerifyError};

/// The sale's fixed public parameters: `ciphertexts[l] - message = w*public_key`
/// is the relation a seller proves knowledge of, for whichever slot `l`
/// they own, without revealing `l`.
#[derive(Clone)]
pub struct PublicParams {
    pub ciphertexts: Vec<Element>,
    pub public_key: Element,
    pub message: Element,
}

/// A seller's knowledge of one ciphertext's opening.
pub struct Witness {
    pub witness: Scalar,
    pub index: usize,
    pub params: PublicParams,
}

/// `ciphertexts.len()` as the `m` in `2^m`, for `triptych`'s `m` parameter.
/// Callers are responsible for keeping the ciphertext count a power of two
/// (see `programs/sell-vote`, where this is a `sell`-time requirement, the
/// same way batching that list up via repeated calls is already a client
/// responsibility).
fn dimension(ciphertext_count: usize) -> usize {
    ciphertext_count.trailing_zeros() as usize
}

fn generators(public_key: Element, m: usize) -> Generators<Element> {
    let mut gens = Generators::new(m);
    gens.g = public_key;
    gens
}

/// Proves `witness`'s relation against its own `params`, binding the proof
/// to `metadata` (e.g. the claiming seller's account pubkey - see
/// `triptych::prove`'s docs for why).
pub fn prove(witness: &Witness, metadata: &[u8]) -> Result<Proof<Element>, ProveError> {
    let m = dimension(witness.params.ciphertexts.len());
    let gens = generators(witness.params.public_key, m);
    triptych::prove(
        &gens,
        &witness.params.ciphertexts,
        witness.params.message,
        witness.index,
        witness.witness,
        m,
        metadata,
        &mut OsRng,
    )
}

/// Verifies `proof` against `params`, off-chain - a convenience for tests
/// and for sanity-checking a proof before submitting it on-chain. The
/// on-chain check (`sell-vote-contract`'s `sell` instruction) is the one
/// that actually matters; this doesn't touch the Solana-native
/// `SolanaRistretto`/`SolanaScalar` path at all.
pub fn verify(
    params: &PublicParams,
    proof: &Proof<Element>,
    metadata: &[u8],
) -> Result<(), VerifyError> {
    let m = dimension(params.ciphertexts.len());
    let gens = generators(params.public_key, m);
    triptych::verify(
        &gens,
        &params.ciphertexts,
        params.message,
        proof,
        metadata,
        m,
    )
}

#[cfg(test)]
mod tests {
    use rand_core_06::RngCore;

    use super::*;

    /// Builds a `PublicParams` with `n` ciphertexts (a power of two), one
    /// of which (`index`) is a real opening under a random witness scalar.
    fn rand_params(n: usize) -> (PublicParams, Witness) {
        let public_key = Element::random(&mut OsRng);
        let message = Element::random(&mut OsRng);
        let index = (OsRng.next_u32() as usize) % n;
        let witness_scalar = Scalar::random(&mut OsRng);

        let mut ciphertexts: Vec<Element> = (0..n).map(|_| Element::random(&mut OsRng)).collect();
        ciphertexts[index] = (witness_scalar * public_key) + message;

        let params = PublicParams {
            ciphertexts,
            public_key,
            message,
        };
        let witness = Witness {
            witness: witness_scalar,
            index,
            params: params.clone(),
        };

        (params, witness)
    }

    fn rand_metadata() -> [u8; 32] {
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        buf
    }

    #[test]
    fn valid_proof_verifies() {
        let (params, witness) = rand_params(8);
        let metadata = rand_metadata();

        let proof = prove(&witness, &metadata).expect("prove should succeed");

        verify(&params, &proof, &metadata).expect("verify should succeed");
    }

    #[test]
    fn proof_with_tampered_metadata_is_rejected() {
        let (params, witness) = rand_params(8);
        let metadata = rand_metadata();

        let proof = prove(&witness, &metadata).expect("prove should succeed");

        assert_eq!(
            verify(&params, &proof, &rand_metadata()),
            Err(VerifyError::VerificationFailed)
        );
    }

    #[test]
    fn proof_with_tampered_z_is_rejected() {
        let (params, witness) = rand_params(8);
        let metadata = rand_metadata();

        let mut proof = prove(&witness, &metadata).expect("prove should succeed");
        proof.z += Scalar::ONE;

        assert_eq!(
            verify(&params, &proof, &metadata),
            Err(VerifyError::VerificationFailed)
        );
    }

    #[test]
    fn proof_with_tampered_ciphertext_is_rejected() {
        let (mut params, witness) = rand_params(8);
        let metadata = rand_metadata();

        let proof = prove(&witness, &metadata).expect("prove should succeed");
        params.ciphertexts[0] = Element::random(&mut OsRng);

        assert_eq!(
            verify(&params, &proof, &metadata),
            Err(VerifyError::VerificationFailed)
        );
    }

    #[test]
    fn proof_with_wrong_public_key_is_rejected() {
        let (mut params, witness) = rand_params(8);
        let metadata = rand_metadata();

        let proof = prove(&witness, &metadata).expect("prove should succeed");
        params.public_key = Element::random(&mut OsRng);

        assert_eq!(
            verify(&params, &proof, &metadata),
            Err(VerifyError::VerificationFailed)
        );
    }

    #[test]
    fn two_witnesses_for_the_same_secret_share_a_key_image() {
        let (params, witness) = rand_params(8);
        let metadata = rand_metadata();
        let proof1 = prove(&witness, &metadata).expect("prove should succeed");

        // Same underlying witness scalar, a different slot in a different
        // sale's ciphertext list.
        let mut params2 = params.clone();
        let index2 = (witness.index + 1) % params.ciphertexts.len();
        params2.ciphertexts[index2] = (witness.witness * params2.public_key) + params2.message;
        let witness2 = Witness {
            witness: witness.witness,
            index: index2,
            params: params2,
        };
        let proof2 = prove(&witness2, &metadata).expect("prove should succeed");

        assert_eq!(proof1.j, proof2.j);
    }
}
