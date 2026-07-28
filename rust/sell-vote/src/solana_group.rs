//! A `MultiscalarMul` implementation backed by the `solana_curve25519`
//! syscalls, so `triptych::verify` can run on-chain.
//!
//! Deliberately implements only `MultiscalarMul`, not `PrimeGroup`: every
//! point operation here is a syscall with real fixed overhead, so
//! implementing `PrimeGroup`'s `Add`/`Sub`/`Neg`/`double()` faithfully
//! would mean paying for a syscall on every single one, defeating the
//! entire purpose of batching everything into one `multiscalar_multiply_ristretto`
//! call (see `triptych::MultiscalarMul`'s own module docs).

use group::GroupEncoding;
use solana_curve25519::ristretto::{PodRistrettoPoint, multiscalar_multiply_ristretto};
use solana_curve25519::scalar::PodScalar;
use subtle::{Choice, CtOption};
use triptych::MultiscalarMul;

use crate::solana_scalar::SolanaScalar;

/// A Ristretto255 point, represented the same way `solana_curve25519`'s
/// syscalls want it: a compressed 32-byte encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolanaRistretto(pub PodRistrettoPoint);

impl GroupEncoding for SolanaRistretto {
    type Repr = [u8; 32];

    fn from_bytes(bytes: &Self::Repr) -> CtOption<Self> {
        let point = PodRistrettoPoint(*bytes);
        let is_valid = solana_curve25519::ristretto::validate_ristretto(&point);
        CtOption::new(Self(point), Choice::from(is_valid as u8))
    }

    fn from_bytes_unchecked(bytes: &Self::Repr) -> CtOption<Self> {
        CtOption::new(Self(PodRistrettoPoint(*bytes)), Choice::from(1))
    }

    fn to_bytes(&self) -> Self::Repr {
        self.0.0
    }
}

impl MultiscalarMul for SolanaRistretto {
    type Scalar = SolanaScalar;

    fn identity() -> Self {
        // The Ristretto identity's compressed encoding is all-zero bytes
        // (`curve25519_dalek::ristretto::CompressedRistretto::identity`).
        Self(PodRistrettoPoint([0u8; 32]))
    }

    fn multiscalar_mul(scalars: &[Self::Scalar], points: &[Self]) -> Self {
        let pod_scalars: Vec<PodScalar> = scalars.iter().map(|s| PodScalar(s.to_bytes())).collect();
        let pod_points: Vec<PodRistrettoPoint> = points.iter().map(|p| p.0).collect();

        match multiscalar_multiply_ristretto(&pod_scalars, &pod_points) {
            Some(result) => Self(result),
            // The syscall only fails if one of `points` doesn't decode to
            // a valid curve point - which a caller should already have
            // ruled out (`sell`'s `Generators` are trusted, and a
            // submitted proof's points go through `GroupEncoding::from_bytes`
            // during deserialization, which rejects invalid ones). If it
            // ever happens anyway, return a value guaranteed not to equal
            // `identity()` (all-zero), so `verify`'s
            // `multiscalar_mul(..) != identity()` check safely treats it as
            // a rejected proof rather than panicking.
            None => Self(PodRistrettoPoint([0xffu8; 32])),
        }
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::{RistrettoPoint, Scalar};
    use rand_core_06::OsRng;
    use rand_core_06::RngCore;
    use triptych::{Generators, Proof};

    use super::*;

    fn to_solana_point(p: &RistrettoPoint) -> SolanaRistretto {
        SolanaRistretto(PodRistrettoPoint::from(p))
    }

    fn to_solana_scalar(s: &Scalar) -> SolanaScalar {
        SolanaScalar::from_canonical_bytes(s.to_bytes()).expect("dalek scalars are canonical")
    }

    fn to_solana_proof(proof: &Proof<RistrettoPoint>) -> Proof<SolanaRistretto> {
        Proof {
            j: to_solana_point(&proof.j),
            a: to_solana_point(&proof.a),
            b: to_solana_point(&proof.b),
            c: to_solana_point(&proof.c),
            d: to_solana_point(&proof.d),
            x: proof.x.iter().map(to_solana_point).collect(),
            y: proof.y.iter().map(to_solana_point).collect(),
            f: proof
                .f
                .iter()
                .map(|row| row.iter().map(to_solana_scalar).collect())
                .collect(),
            z_a: to_solana_scalar(&proof.z_a),
            z_c: to_solana_scalar(&proof.z_c),
            z: to_solana_scalar(&proof.z),
        }
    }

    /// Proves against `curve25519-dalek`'s `RistrettoPoint` (as the
    /// off-chain prover does), converts every point/scalar in the result to
    /// its `SolanaRistretto`/`SolanaScalar` equivalent, and confirms
    /// `triptych::verify` accepts it through the on-chain-shaped backend -
    /// the actual thing this whole module exists to make possible.
    #[test]
    fn proof_built_with_dalek_verifies_through_solana_backend() {
        let m = 4;
        let n = 1usize << m;
        let dalek_gens = Generators::<RistrettoPoint>::new(m);
        let message = RistrettoPoint::random(&mut OsRng);
        let l = (OsRng.next_u32() as usize) % n;
        let r = Scalar::random(&mut OsRng);
        let m_list: Vec<RistrettoPoint> = (0..n)
            .map(|i| {
                if i == l {
                    dalek_gens.g * r + message
                } else {
                    RistrettoPoint::random(&mut OsRng)
                }
            })
            .collect();

        let metadata = b"seller pubkey bytes";
        let proof = triptych::prove(&dalek_gens, &m_list, message, l, r, m, metadata, &mut OsRng)
            .expect("prove should succeed");

        let solana_gens = dalek_gens.map(to_solana_point);
        let solana_m_list: Vec<SolanaRistretto> = m_list.iter().map(to_solana_point).collect();
        let solana_message = to_solana_point(&message);
        let solana_proof = to_solana_proof(&proof);

        triptych::verify(
            &solana_gens,
            &solana_m_list,
            solana_message,
            &solana_proof,
            metadata,
            m,
        )
        .expect("verify through the Solana backend should succeed");
    }
}
