//! Scalar field arithmetic mod the Ristretto255/Curve25519 basepoint
//! subgroup order `L`, hand-rolled for use on Solana.
//!
//! No scalar-arithmetic syscall exists on Solana - `solana_curve25519`
//! (every file: `ristretto.rs`, `edwards.rs`, `scalar.rs`,
//! `curve_syscall_traits.rs`) exposes only point operations; `PodScalar`
//! never appears as an operand to itself, only as the scalar in
//! scalar×point multiplication. Solana's own "ZK ElGamal Proof program"
//! does full Curve25519 scalar arithmetic for its sigma-protocol proofs,
//! but it's a *native* program compiled into the validator itself, not a
//! BPF program a user can deploy - not an option here, and `curve25519-dalek`
//! is explicitly forbidden as an on-chain dependency in this crate (see
//! `Cargo.toml`: linking it into a BPF program causes stack-frame-overflow
//! miscompilations). So this is built from scratch, extending the
//! addition-only limb arithmetic that used to live in `solana_verifier.rs`
//! (`limbs_from_bytes`/`limbs_add`/`limbs_sub`/`reduce_mod_l`, all moved
//! here) with multiplication, inversion, and wide-byte reduction.
//!
//! Implements `ff::Field`, not `ff::PrimeField` - nothing here needs
//! `PrimeField`'s canonical-byte-representation methods or its FFT-related
//! constants (`S`, `ROOT_OF_UNITY`, `MULTIPLICATIVE_GENERATOR`, `DELTA`,
//! `ZETA`, ...), which would need real number-theoretic derivation to
//! provide correctly and are otherwise pure dead weight. `Field` does
//! require `sqrt_ratio` (with no default), but nothing in `triptych` ever
//! computes a square root, so it's a documented always-fail stub.
//!
//! None of this needs to run in constant time: every value `verify` (the
//! only thing that runs on-chain) touches is public proof data, and
//! `prove` runs off-chain against `curve25519-dalek`'s own constant-time
//! arithmetic instead of this module. `subtle::ConditionallySelectable`/
//! `ConstantTimeEq` are implemented anyway (required by `ff::Field`'s own
//! trait bounds), but nothing here goes out of its way to run in constant
//! time itself, matching the "doesn't need to be constant-time" reasoning
//! `reduce_mod_l` already had before this module existed.
//!
//! Test strategy: every operation is cross-checked against
//! `curve25519_dalek::Scalar` over many random inputs plus edge cases, in
//! `#[cfg(test)]` code that never runs as part of the on-chain build.

use std::iter::{Product, Sum};
use std::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use ff::Field;
use rand_core_06::RngCore;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use triptych::FromWideBytes;

/// Order of the Ristretto255/Curve25519 basepoint subgroup, little-endian
/// `u64` limbs: `L = 2^252 + 27742317777372353535851937790883648493`.
const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

fn limbs_from_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    let mut n = [0u64; 4];
    for i in 0..4 {
        n[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
    }
    n
}

fn limbs_to_bytes(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&limbs[i].to_le_bytes());
    }
    out
}

fn limbs_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn limbs_sub(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow as u64);
        out[i] = d2;
        borrow = b1 || b2;
    }
    out
}

fn limbs_add(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry as u64);
        out[i] = s2;
        carry = c1 || c2;
    }
    out
}

/// Adds two canonical (< L) limb values mod L. The sum of two values each
/// < L is always < 2L, so a single conditional subtraction suffices.
fn limbs_add_mod_l(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let sum = limbs_add(a, b);
    if limbs_ge(&sum, &L) {
        limbs_sub(&sum, &L)
    } else {
        sum
    }
}

/// Reduces an arbitrary 512-bit value (`limbs[0]` least significant) mod L,
/// by processing it one bit at a time from the most significant bit down:
/// `r = 2r + bit`, then subtract L back out if that pushed `r` to `>= L`.
/// Since `r < L` going in, `2r + bit <= 2L - 1`, so (as with
/// `limbs_add_mod_l`) a single conditional subtraction per bit always
/// suffices - this is the wide-value analogue of the same technique,
/// applied 512 times instead of once.
///
/// This prioritizes being obviously correct over being fast - there's no
/// modular-multiplication code anywhere else in this codebase or its
/// dependencies to model a faster (e.g. Barrett) reduction against, and
/// getting this wrong is a soundness bug. If `report_costs` shows this is
/// the on-chain compute bottleneck, revisit with real numbers in hand.
fn reduce_512_mod_l(limbs: &[u64; 8]) -> [u64; 4] {
    let mut r = [0u64; 4];
    for limb_idx in (0..8).rev() {
        for bit_idx in (0..64).rev() {
            let bit = (limbs[limb_idx] >> bit_idx) & 1;
            r = limbs_add_mod_l(&r, &r);
            if bit == 1 {
                r = limbs_add_mod_l(&r, &[1, 0, 0, 0]);
            }
        }
    }
    r
}

/// 256×256→512-bit schoolbook multiplication; `out[0]` is the least
/// significant limb.
#[allow(clippy::needless_range_loop)]
fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let idx = i + j;
            let prod = (a[i] as u128) * (b[j] as u128) + out[idx] as u128 + carry;
            out[idx] = prod as u64;
            carry = prod >> 64;
        }
        let mut k = i + 4;
        while carry > 0 {
            let sum = out[k] as u128 + carry;
            out[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
    }
    out
}

/// An element of the scalar field `Z/LZ`, always kept in canonical (< L)
/// form.
#[derive(Clone, Copy, Debug)]
pub struct SolanaScalar([u64; 4]);

impl SolanaScalar {
    pub fn to_bytes(self) -> [u8; 32] {
        limbs_to_bytes(&self.0)
    }

    /// Fails (returns `None`) if `bytes` isn't a canonical (< L) encoding.
    pub fn from_canonical_bytes(bytes: [u8; 32]) -> Option<Self> {
        let limbs = limbs_from_bytes(&bytes);
        (!limbs_ge(&limbs, &L)).then_some(Self(limbs))
    }
}

impl PartialEq for SolanaScalar {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl Eq for SolanaScalar {}

impl Default for SolanaScalar {
    fn default() -> Self {
        Self::ZERO
    }
}

impl ConstantTimeEq for SolanaScalar {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0[0].ct_eq(&other.0[0])
            & self.0[1].ct_eq(&other.0[1])
            & self.0[2].ct_eq(&other.0[2])
            & self.0[3].ct_eq(&other.0[3])
    }
}

impl ConditionallySelectable for SolanaScalar {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self([
            u64::conditional_select(&a.0[0], &b.0[0], choice),
            u64::conditional_select(&a.0[1], &b.0[1], choice),
            u64::conditional_select(&a.0[2], &b.0[2], choice),
            u64::conditional_select(&a.0[3], &b.0[3], choice),
        ])
    }
}

impl Add for SolanaScalar {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(limbs_add_mod_l(&self.0, &rhs.0))
    }
}
impl Add<&SolanaScalar> for SolanaScalar {
    type Output = Self;
    fn add(self, rhs: &Self) -> Self {
        self + *rhs
    }
}
impl AddAssign for SolanaScalar {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}
impl AddAssign<&SolanaScalar> for SolanaScalar {
    fn add_assign(&mut self, rhs: &Self) {
        *self = *self + *rhs;
    }
}

impl Neg for SolanaScalar {
    type Output = Self;
    fn neg(self) -> Self {
        if self.0 == [0, 0, 0, 0] {
            self
        } else {
            Self(limbs_sub(&L, &self.0))
        }
    }
}

impl Sub for SolanaScalar {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        self + (-rhs)
    }
}
impl Sub<&SolanaScalar> for SolanaScalar {
    type Output = Self;
    fn sub(self, rhs: &Self) -> Self {
        self + (-*rhs)
    }
}
impl SubAssign for SolanaScalar {
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}
impl SubAssign<&SolanaScalar> for SolanaScalar {
    fn sub_assign(&mut self, rhs: &Self) {
        *self = *self - *rhs;
    }
}

impl Mul for SolanaScalar {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self(reduce_512_mod_l(&mul_wide(&self.0, &rhs.0)))
    }
}
impl Mul<&SolanaScalar> for SolanaScalar {
    type Output = Self;
    fn mul(self, rhs: &Self) -> Self {
        self * *rhs
    }
}
impl MulAssign for SolanaScalar {
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}
impl MulAssign<&SolanaScalar> for SolanaScalar {
    fn mul_assign(&mut self, rhs: &Self) {
        *self = *self * *rhs;
    }
}

impl Sum for SolanaScalar {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, Add::add)
    }
}
impl<'a> Sum<&'a SolanaScalar> for SolanaScalar {
    fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |acc, x| acc + *x)
    }
}
impl Product for SolanaScalar {
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, Mul::mul)
    }
}
impl<'a> Product<&'a SolanaScalar> for SolanaScalar {
    fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |acc, x| acc * *x)
    }
}

impl Field for SolanaScalar {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn random(mut rng: impl RngCore) -> Self {
        // Oversample (64 bytes for a ~252-bit field) and reduce, reusing
        // the same wide-reduction path `from_wide_bytes` does, rather than
        // a separate 256-bit sampling-with-rejection routine.
        let mut bytes = [0u8; 64];
        rng.fill_bytes(&mut bytes);
        Self::from_wide_bytes(&bytes)
    }

    fn square(&self) -> Self {
        *self * *self
    }

    fn double(&self) -> Self {
        *self + *self
    }

    fn invert(&self) -> CtOption<Self> {
        // Fermat's little theorem: a^(L-2) = a^-1 mod L, via square-and-
        // multiply. Reuses `square`/`mul` rather than an independent
        // extended-GCD implementation - one less piece of hand-rolled
        // modular arithmetic to get right.
        let exponent = limbs_sub(&L, &[2, 0, 0, 0]);
        let mut result = Self::ONE;
        for limb in exponent.iter().rev() {
            for bit_idx in (0..64).rev() {
                result = result.square();
                if (limb >> bit_idx) & 1 == 1 {
                    result *= *self;
                }
            }
        }
        CtOption::new(result, !self.ct_eq(&Self::ZERO))
    }

    fn sqrt_ratio(_num: &Self, _div: &Self) -> (Choice, Self) {
        // `triptych` never computes a square root - this is unreachable in
        // practice, but `Field` requires an implementation with no default.
        (Choice::from(0), Self::ZERO)
    }
}

impl FromWideBytes for SolanaScalar {
    fn from_wide_bytes(bytes: &[u8; 64]) -> Self {
        let mut limbs = [0u64; 8];
        for i in 0..8 {
            limbs[i] = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        }
        Self(reduce_512_mod_l(&limbs))
    }
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::Scalar as DalekScalar;
    use rand_core_06::OsRng;

    use super::*;

    fn rand_bytes32() -> [u8; 32] {
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        buf
    }

    fn rand_bytes64() -> [u8; 64] {
        let mut buf = [0u8; 64];
        OsRng.fill_bytes(&mut buf);
        buf
    }

    fn rand_pair() -> (SolanaScalar, DalekScalar) {
        let bytes = rand_bytes64();
        (
            SolanaScalar::from_wide_bytes(&bytes),
            DalekScalar::from_bytes_mod_order_wide(&bytes),
        )
    }

    /// Edge-case scalars worth checking beyond uniformly-random ones: zero,
    /// one, L-1 (largest canonical value), and values that need reduction
    /// (L itself, 2L, near 2^256).
    fn edge_case_pairs() -> Vec<(SolanaScalar, DalekScalar)> {
        let l_minus_1 = {
            let mut b = limbs_to_bytes(&L);
            b[0] -= 1;
            b
        };
        vec![
            (SolanaScalar::ZERO, DalekScalar::ZERO),
            (SolanaScalar::ONE, DalekScalar::ONE),
            (
                SolanaScalar::from_canonical_bytes(l_minus_1).unwrap(),
                DalekScalar::from_bytes_mod_order(l_minus_1),
            ),
            (
                SolanaScalar::from_wide_bytes(&{
                    let mut b = [0u8; 64];
                    b[..32].copy_from_slice(&limbs_to_bytes(&L));
                    b
                }),
                DalekScalar::from_bytes_mod_order_wide(&{
                    let mut b = [0u8; 64];
                    b[..32].copy_from_slice(&limbs_to_bytes(&L));
                    b
                }),
            ),
            (
                SolanaScalar::from_wide_bytes(&[0xffu8; 64]),
                DalekScalar::from_bytes_mod_order_wide(&[0xffu8; 64]),
            ),
        ]
    }

    #[test]
    fn from_wide_bytes_matches_dalek() {
        for _ in 0..200 {
            let bytes = rand_bytes64();
            assert_eq!(
                SolanaScalar::from_wide_bytes(&bytes).to_bytes(),
                DalekScalar::from_bytes_mod_order_wide(&bytes).to_bytes()
            );
        }
    }

    #[test]
    fn add_matches_dalek() {
        for _ in 0..200 {
            let (a, da) = rand_pair();
            let (b, db) = rand_pair();
            assert_eq!((a + b).to_bytes(), (da + db).to_bytes());
        }
        for (a, da) in edge_case_pairs() {
            for (b, db) in edge_case_pairs() {
                assert_eq!((a + b).to_bytes(), (da + db).to_bytes());
            }
        }
    }

    #[test]
    fn sub_and_neg_match_dalek() {
        for _ in 0..200 {
            let (a, da) = rand_pair();
            let (b, db) = rand_pair();
            assert_eq!((a - b).to_bytes(), (da - db).to_bytes());
            assert_eq!((-a).to_bytes(), (-da).to_bytes());
        }
        for (a, da) in edge_case_pairs() {
            assert_eq!((-a).to_bytes(), (-da).to_bytes());
        }
    }

    #[test]
    fn mul_and_square_match_dalek() {
        for _ in 0..200 {
            let (a, da) = rand_pair();
            let (b, db) = rand_pair();
            assert_eq!((a * b).to_bytes(), (da * db).to_bytes());
            assert_eq!(a.square().to_bytes(), (da * da).to_bytes());
        }
        for (a, da) in edge_case_pairs() {
            for (b, db) in edge_case_pairs() {
                assert_eq!((a * b).to_bytes(), (da * db).to_bytes());
            }
        }
    }

    #[test]
    fn invert_matches_dalek() {
        for _ in 0..200 {
            let (a, da) = rand_pair();
            if bool::from(a.ct_eq(&SolanaScalar::ZERO)) {
                continue;
            }
            let inv: SolanaScalar = a.invert().unwrap();
            assert_eq!(inv.to_bytes(), da.invert().to_bytes());
            assert_eq!((a * inv).to_bytes(), SolanaScalar::ONE.to_bytes());
        }
    }

    #[test]
    fn invert_of_zero_fails() {
        assert!(bool::from(SolanaScalar::ZERO.invert().is_none()));
    }

    #[test]
    fn random_produces_canonical_values() {
        for _ in 0..200 {
            let s = SolanaScalar::random(&mut OsRng);
            assert!(SolanaScalar::from_canonical_bytes(s.to_bytes()).is_some());
        }
    }

    #[test]
    fn from_canonical_bytes_round_trips_and_matches_dalek() {
        for _ in 0..200 {
            // A uniformly random 32-byte string is canonical (< L) with
            // overwhelming probability (L is close to 2^252, so this fails
            // only if the top few bits happen to land in a narrow range) -
            // dalek's own `is_canonical` is the reference for whether this
            // particular draw was one of those rare exceptions.
            let bytes = rand_bytes32();
            let dalek = DalekScalar::from_canonical_bytes(bytes);
            let ours = SolanaScalar::from_canonical_bytes(bytes);
            assert_eq!(ours.is_some(), bool::from(dalek.is_some()));
            if let (Some(ours), Some(dalek)) = (ours, Option::from(dalek)) {
                assert_eq!(ours.to_bytes(), DalekScalar::to_bytes(&dalek));
            }
        }
    }

    #[test]
    fn from_canonical_bytes_rejects_l_and_above() {
        assert!(SolanaScalar::from_canonical_bytes(limbs_to_bytes(&L)).is_none());
        assert!(SolanaScalar::from_canonical_bytes([0xffu8; 32]).is_none());
    }
}
