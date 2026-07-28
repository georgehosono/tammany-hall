use ff::FromUniformBytes;
use group::prime::PrimeGroup;

use crate::DECOMPOSITION_BASE;
use crate::hash::hash_to_group;

/// The fixed, public generators a Triptych proof of a given dimension `m`
/// is built and verified against: the group's standard generator `g`, two
/// independent nothing-up-my-sleeve points `h` and `u` (the reference's `H`
/// and `U`), and an `m`-by-`DECOMPOSITION_BASE` matrix `gi` of independent
/// points (the reference's `Gi`) used for the digit-commitment matrices.
///
/// The reference recomputes `H`/`U`/`Gi[j][i]` via a fresh hash-to-point
/// call every time they're referenced. Since `hash_to_group` is a pure
/// function of its label, that's observably identical to computing each
/// point once and reusing it - which is what this type does, so a proof or
/// verification of dimension `m` only pays for `m * DECOMPOSITION_BASE + 2`
/// hash-to-group calls once, rather than on every reference.
///
/// Deliberately carries no bound on `G` itself - only `new` (which needs to
/// actually derive these points) requires `G: PrimeGroup`. That's what lets
/// `Generators<G>` be passed into `verify` for a `G` that only implements
/// the much narrower `MultiscalarMul` (see `msm.rs`), such as a
/// Solana-syscall-backed group representation.
pub struct Generators<G> {
    pub g: G,
    pub h: G,
    pub u: G,
    gi: Vec<[G; DECOMPOSITION_BASE]>,
}

impl<G> Generators<G>
where
    G: PrimeGroup,
    G::Scalar: FromUniformBytes<64>,
{
    /// Builds the generators needed for proofs over `2^m` public
    /// keys/commitments, using the group's canonical generator for `g` and
    /// a fixed, nothing-up-my-sleeve point for `u`.
    pub fn new(m: usize) -> Self {
        Self::with_base(G::generator(), hash_to_group(&[b"Triptych generator U"]), m)
    }

    /// Builds generators for proofs over `2^m` public keys/commitments,
    /// using caller-supplied `g` and `u` instead of this crate's defaults.
    ///
    /// `g` is the base the proved relation `m_list[l] = r*g` is stated
    /// against, and `u` determines the resulting key image (`j = r⁻¹*u`) -
    /// the value a caller uses as a nullifier. Both are legitimately
    /// application-specific: a caller proving
    /// `ciphertexts[l] - message = w*public_key` wants `g := public_key`
    /// rather than the curve's generator, and a caller that wants
    /// nullifiers scoped to (or shared across) a particular context wants
    /// `u` set to a matching point, rather than this crate's single fixed
    /// default.
    ///
    /// `h` and the `Gi` matrix stay fixed regardless of `g`/`u` - they're
    /// just blinding generators with no identity-carrying role, so there's
    /// no reason for them to vary by caller.
    pub fn with_base(g: G, u: G, m: usize) -> Self {
        let h = hash_to_group(&[b"Triptych generator H"]);
        let gi = (0..m)
            .map(|j| {
                let j = (j as u64).to_le_bytes();
                std::array::from_fn(|i| {
                    let i = (i as u64).to_le_bytes();
                    hash_to_group(&[b"Triptych generator Gi", &j, &i])
                })
            })
            .collect();
        Self { g, h, u, gi }
    }
}

impl<G: Copy> Generators<G> {
    /// The dimension `m` these generators support: `gi` has `m` rows.
    pub fn dimension(&self) -> usize {
        self.gi.len()
    }

    /// `Gi[j][i]`, the digit-commitment generator for row `j`, column `i`.
    pub fn gi(&self, j: usize, i: usize) -> G {
        self.gi[j][i]
    }
}

impl<G> Generators<G> {
    /// Builds `Generators` directly from already-computed points, with no
    /// bound on `G` at all - unlike `new`/`with_base`, this does no
    /// hashing or point arithmetic itself.
    ///
    /// For a backend that only implements `MultiscalarMul` (not
    /// `PrimeGroup`), `new`/`with_base` aren't callable at all, since
    /// deriving `h`/`u`/`gi` needs `G::random`. Since those are meant to be
    /// fixed public constants anyway, the intended use is: compute them
    /// once with a `PrimeGroup`-backed `G` (e.g. via `with_base`), and
    /// reconstruct the same `Generators` for the `MultiscalarMul`-only `G`
    /// from the resulting (hardcoded) point values here - typically via
    /// `map`, applied to the `PrimeGroup`-backed `Generators`.
    pub fn from_parts(g: G, h: G, u: G, gi: Vec<[G; DECOMPOSITION_BASE]>) -> Self {
        Self { g, h, u, gi }
    }

    /// Converts every point in these `Generators` to another
    /// representation, e.g. `RistrettoPoint`'s compressed encoding on its
    /// way to a Solana-native `G2`.
    pub fn map<G2>(&self, mut f: impl FnMut(&G) -> G2) -> Generators<G2> {
        Generators {
            g: f(&self.g),
            h: f(&self.h),
            u: f(&self.u),
            gi: self
                .gi
                .iter()
                .map(|row| row.each_ref().map(&mut f))
                .collect(),
        }
    }
}
