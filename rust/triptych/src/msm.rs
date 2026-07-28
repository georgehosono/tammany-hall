//! The narrow surface `verify`'s final combined-identity check actually
//! needs from a group - deliberately much smaller than
//! [`group::prime::PrimeGroup`].
//!
//! `PrimeGroup`'s API (`Add`, `Sub`, `Neg`, `double()`, ...) assumes every
//! individual operation is cheap. That's true for an in-memory
//! representation like `curve25519-dalek`'s `RistrettoPoint`, but not for a
//! backend where curve arithmetic only exists behind a per-call-costed
//! boundary - e.g. a Solana program, where every point operation on the
//! compressed `Pod*` types is a syscall with real fixed overhead. Such a
//! backend has no cheap way to implement `PrimeGroup` faithfully, but it
//! typically *does* expose an efficient batched primitive (Solana's
//! `multiscalar_multiply_ristretto` syscall, mirroring dalek's own
//! `vartime_multiscalar_mul`) - which is all `verify` actually needs at the
//! group level. Everything else `verify` does is scalar-field arithmetic.

use ff::{Field, FromUniformBytes};
use group::GroupEncoding;
use group::prime::PrimeGroup;

use crate::hash::FromWideBytes;

/// A group whose only required curve-arithmetic primitive is a single
/// batched multiscalar multiplication. Implement this directly (rather than
/// `PrimeGroup`) for a backend whose group operations are individually
/// expensive but has an efficient native "evaluate this whole linear
/// combination at once" call, such as a Solana program wrapping the
/// `solana_curve25519` syscalls.
///
/// Any [`PrimeGroup`] gets this for free (see the blanket impl below) via a
/// naive fold, which is the right choice when individual operations
/// genuinely are cheap.
///
/// Bounded by `ff::Field` rather than `ff::PrimeField` - nothing in this
/// crate uses `PrimeField`'s canonical-byte-representation or FFT-related
/// surface, so a backend's scalar type only needs to satisfy the smaller
/// `Field` trait (see `FromWideBytes` for why hash-to-scalar doesn't need
/// `PrimeField` either).
pub trait MultiscalarMul: GroupEncoding + Copy + PartialEq {
    type Scalar: Field + FromWideBytes;

    fn identity() -> Self;

    /// Computes `sum(scalars[i] * points[i])`. Implementations should
    /// batch this into as few underlying operations as possible - that's
    /// the entire reason this trait exists instead of composing `Add`s.
    fn multiscalar_mul(scalars: &[Self::Scalar], points: &[Self]) -> Self;
}

impl<G> MultiscalarMul for G
where
    G: PrimeGroup,
    G::Scalar: FromUniformBytes<64>,
{
    type Scalar = G::Scalar;

    fn identity() -> Self {
        <Self as group::Group>::identity()
    }

    fn multiscalar_mul(scalars: &[Self::Scalar], points: &[Self]) -> Self {
        scalars
            .iter()
            .zip(points)
            .fold(<Self as group::Group>::identity(), |acc, (&s, &p)| {
                acc + p * s
            })
    }
}
