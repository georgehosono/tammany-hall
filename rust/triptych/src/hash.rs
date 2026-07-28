//! Deterministic hashing helpers: nothing-up-my-sleeve group generators, and
//! the Fiat-Shamir transcript used for the main proof challenge.
//!
//! The reference implementation gets its generators `H`, `U`, and `Gi[j][i]`
//! from `dumb25519.hash_to_point`, a Ristretto-specific hash-to-curve
//! function. `group::prime::PrimeGroup` has no hash-to-curve method (that's
//! inherently curve-specific), so instead we seed a deterministic CSPRNG
//! from a hash of the label and draw a uniform group element from it via
//! `Group::random`. This produces the same kind of unbiased,
//! label-derived, nothing-up-my-sleeve point for *any* `PrimeGroup`
//! implementation, which is what "generic" requires here.

use ff::FromUniformBytes;
use group::GroupEncoding;
use group::prime::PrimeGroup;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use sha2::{Digest, Sha256, Sha512};

/// A scalar that can be deterministically derived from a wide (64-byte)
/// hash output. This is the one piece of `ff::FromUniformBytes` this crate
/// actually needs - defined as our own trait rather than using that one
/// directly because `FromUniformBytes<N>: PrimeField` is a hard supertrait
/// bound, and `PrimeField` requires a long list of FFT-related constants
/// (`S`, `ROOT_OF_UNITY`, `MULTIPLICATIVE_GENERATOR`, ...) that need real
/// number-theoretic derivation and that this crate's logic never touches.
/// `MultiscalarMul::Scalar` only needs `ff::Field` plus this.
pub trait FromWideBytes: Sized {
    fn from_wide_bytes(bytes: &[u8; 64]) -> Self;
}

impl<S: ff::PrimeField + FromUniformBytes<64>> FromWideBytes for S {
    fn from_wide_bytes(bytes: &[u8; 64]) -> Self {
        Self::from_uniform_bytes(bytes)
    }
}

/// Derives a deterministic, uniformly-distributed group element from
/// `parts`. Each part is length-prefixed before hashing so that e.g.
/// `[b"Gi", b"1", b"2"]` and `[b"Gi", b"12"]` can never collide.
pub(crate) fn hash_to_group<G: PrimeGroup>(parts: &[&[u8]]) -> G {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let seed: [u8; 32] = hasher.finalize().into();
    G::random(ChaCha20Rng::from_seed(seed))
}

/// An append-only Fiat-Shamir transcript. Every value the proof depends on
/// is appended in a fixed order before a single scalar challenge is drawn,
/// matching the reference `transcript.Transcript` usage in `prove`/`verify`.
///
/// Group elements have a fixed-size encoding (`GroupEncoding::Repr`) and
/// scalars a fixed-size representation (`PrimeField::Repr`), and every
/// transcript in this crate appends a fixed, statically-known sequence of
/// them - so plain concatenation (no length-prefixing) is unambiguous here.
pub(crate) struct Transcript(Sha512);

impl Transcript {
    pub(crate) fn new(label: &[u8]) -> Self {
        let mut hasher = Sha512::new();
        hasher.update(label);
        Self(hasher)
    }

    pub(crate) fn append_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    pub(crate) fn append_point<G: GroupEncoding>(&mut self, point: &G) -> &mut Self {
        self.append_bytes(point.to_bytes().as_ref())
    }

    pub(crate) fn append_points<G: GroupEncoding>(&mut self, points: &[G]) -> &mut Self {
        for point in points {
            self.append_point(point);
        }
        self
    }

    pub(crate) fn challenge<S: FromWideBytes>(&mut self) -> S {
        let digest = self.0.clone().finalize();
        let bytes: [u8; 64] = digest.into();
        S::from_wide_bytes(&bytes)
    }
}
