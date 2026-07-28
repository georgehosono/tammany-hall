//! A generic Rust port of Triptych (Noether & Goodell,
//! <https://eprint.iacr.org/2020/018>) - a linkable, logarithmic-sized
//! "one-out-of-many" commitment-to-zero proof, generalizing Groth &
//! Kohlweiss's construction with Bootle et al.'s efficiency improvements
//! and a native linking tag (key image).
//!
//! Ported from the implementation at <https://github.com/SarangNoether/skunkworks/tree/triptych>,
//! specialized to a single, affine relation - see `proof.rs`'s module docs
//! for why that's a sound reduction rather than a different protocol.

mod generators;
mod gray;
mod hash;
mod msm;
mod proof;

pub use generators::Generators;
pub use msm::MultiscalarMul;
pub use proof::{Proof, ProveError, RecoveredAux, VerifyError, prove, verify};

/// The digit base Triptych decomposes the `2^m`-sized anonymity set into.
/// The reference implementation's `gray()`/`com_matrix()` helpers are
/// written generically in terms of this base, but `prove`/`verify`
/// themselves always fix it to 2 - so this port does too.
pub(crate) const DECOMPOSITION_BASE: usize = 2;

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::RistrettoPoint;
    use curve25519_dalek::Scalar;
    use rand_core_06::OsRng;
    use rand_core_06::RngCore;

    /// Builds a random instance of the relation `m_list[l] - message = r*g`
    /// (using `gens.g`) for `2^m` entries.
    fn rand_instance(
        m: usize,
    ) -> (
        Generators<RistrettoPoint>,
        Vec<RistrettoPoint>,
        RistrettoPoint,
        usize,
        Scalar,
    ) {
        let n = 1usize << m;
        let gens = Generators::<RistrettoPoint>::new(m);
        let message = RistrettoPoint::random(&mut OsRng);
        let l = (OsRng.next_u32() as usize) % n;
        let r = Scalar::random(&mut OsRng);

        let m_list: Vec<RistrettoPoint> = (0..n)
            .map(|i| {
                if i == l {
                    gens.g * r + message
                } else {
                    RistrettoPoint::random(&mut OsRng)
                }
            })
            .collect();

        (gens, m_list, message, l, r)
    }

    #[test]
    fn valid_proof_verifies() {
        let m = 4;
        let (gens, m_list, message, l, r) = rand_instance(m);

        let proof = prove(
            &gens,
            &m_list,
            message,
            l,
            r,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");

        let result = verify(
            &gens,
            &m_list,
            message,
            std::slice::from_ref(&proof),
            m,
            &mut OsRng,
        )
        .expect("verify should succeed");
        assert_eq!(result, vec![None]);
    }

    #[test]
    fn proof_is_rejected_against_the_wrong_message() {
        let m = 4;
        let (gens, m_list, message, l, r) = rand_instance(m);

        let proof = prove(
            &gens,
            &m_list,
            message,
            l,
            r,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");

        let wrong_message = message + gens.g;
        assert_eq!(
            verify(
                &gens,
                &m_list,
                wrong_message,
                std::slice::from_ref(&proof),
                m,
                &mut OsRng,
            ),
            Err(VerifyError::VerificationFailed)
        );
    }

    #[test]
    fn batch_of_independent_proofs_verifies() {
        let m = 4;
        let (gens, m_list, message, l1, r1) = rand_instance(m);
        let n = 1usize << m;
        let mut l2 = (OsRng.next_u32() as usize) % n;
        while l2 == l1 {
            l2 = (OsRng.next_u32() as usize) % n;
        }
        let r2 = Scalar::random(&mut OsRng);
        let mut m_list = m_list;
        m_list[l2] = gens.g * r2 + message;

        let proof1 = prove(
            &gens,
            &m_list,
            message,
            l1,
            r1,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");
        let proof2 = prove(
            &gens,
            &m_list,
            message,
            l2,
            r2,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");

        let result = verify(&gens, &m_list, message, &[proof1, proof2], m, &mut OsRng)
            .expect("verify should succeed");
        assert_eq!(result, vec![None, None]);
    }

    #[test]
    fn proof_with_tampered_z_is_rejected() {
        let m = 4;
        let (gens, m_list, message, l, r) = rand_instance(m);

        let mut proof = prove(
            &gens,
            &m_list,
            message,
            l,
            r,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");
        proof.z += Scalar::ONE;

        assert_eq!(
            verify(
                &gens,
                &m_list,
                message,
                std::slice::from_ref(&proof),
                m,
                &mut OsRng
            ),
            Err(VerifyError::VerificationFailed)
        );
    }

    #[test]
    fn two_proofs_from_the_same_secret_share_a_key_image() {
        let m = 4;
        let (gens, m_list, message, l, r) = rand_instance(m);

        let proof1 = prove(
            &gens,
            &m_list,
            message,
            l,
            r,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");
        // Same r (and so the same key image j), a different index.
        let mut m_list2 = m_list.clone();
        let l2 = (l + 1) % m_list.len();
        m_list2[l2] = gens.g * r + message;

        let proof2 = prove(
            &gens,
            &m_list2,
            message,
            l2,
            r,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");

        assert_eq!(proof1.j, proof2.j);
    }

    #[test]
    fn bad_commitment_is_rejected_at_prove_time() {
        let m = 4;
        let (gens, m_list, message, l, r) = rand_instance(m);

        let wrong_r = r + Scalar::ONE;
        assert_eq!(
            prove(
                &gens,
                &m_list,
                message,
                l,
                wrong_r,
                m,
                None,
                Scalar::ZERO,
                Scalar::ZERO,
                &mut OsRng
            ),
            Err(ProveError::BadCommitment)
        );
    }

    #[test]
    fn seeded_proof_recovers_aux_data() {
        let m = 4;
        let (gens, m_list, message, l, r) = rand_instance(m);
        let seed = b"a shared seed known to prover and recovering verifier";
        let aux1 = Scalar::from(42u64);
        let aux2 = Scalar::from(1337u64);

        let proof = prove(
            &gens,
            &m_list,
            message,
            l,
            r,
            m,
            Some(seed),
            aux1,
            aux2,
            &mut OsRng,
        )
        .expect("prove should succeed");

        let result = verify(
            &gens,
            &m_list,
            message,
            std::slice::from_ref(&proof),
            m,
            &mut OsRng,
        )
        .expect("verify should succeed");
        assert_eq!(result, vec![Some((aux1, aux2))]);
    }

    /// `with_base` lets a caller state the relation against an
    /// application-specific `g` (rather than the curve's generator) and
    /// scope the resulting key image to an application-specific `u`.
    #[test]
    fn custom_base_verifies_and_scopes_the_key_image_by_u() {
        let m = 4;
        let n = 1usize << m;
        let g = RistrettoPoint::random(&mut OsRng);
        let u1 = RistrettoPoint::random(&mut OsRng);
        let u2 = RistrettoPoint::random(&mut OsRng);
        let gens1 = Generators::<RistrettoPoint>::with_base(g, u1, m);
        let gens2 = Generators::<RistrettoPoint>::with_base(g, u2, m);

        let message = RistrettoPoint::random(&mut OsRng);
        let l = (OsRng.next_u32() as usize) % n;
        let r = Scalar::random(&mut OsRng);
        let m_list: Vec<RistrettoPoint> = (0..n)
            .map(|i| {
                if i == l {
                    g * r + message
                } else {
                    RistrettoPoint::random(&mut OsRng)
                }
            })
            .collect();

        let proof1 = prove(
            &gens1,
            &m_list,
            message,
            l,
            r,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");
        let proof2 = prove(
            &gens2,
            &m_list,
            message,
            l,
            r,
            m,
            None,
            Scalar::ZERO,
            Scalar::ZERO,
            &mut OsRng,
        )
        .expect("prove should succeed");

        verify(
            &gens1,
            &m_list,
            message,
            std::slice::from_ref(&proof1),
            m,
            &mut OsRng,
        )
        .expect("verify against gens1 should succeed");
        verify(
            &gens2,
            &m_list,
            message,
            std::slice::from_ref(&proof2),
            m,
            &mut OsRng,
        )
        .expect("verify against gens2 should succeed");

        // Same underlying secret r, but scoped to different u - the key
        // images must differ, or a nullifier built from j would leak that
        // the same secret was used under both contexts.
        assert_ne!(proof1.j, proof2.j);
    }
}
