//! ristretto255: a prime-order group built as a quotient of edwards25519's
//! cofactor-8 curve by its 8-torsion subgroup. Two edwards25519 points
//! represent the same ristretto point iff they differ by an 8-torsion
//! element, so:
//!
//! - the group law (add, scalar multiply) is literally the same edwards
//!   arithmetic on any representative -- [`RistrettoChip::add`]/
//!   [`RistrettoChip::scalar_multiply`] just delegate to [`EdwardsChip`]
//!   unchanged;
//! - equality is *not* plain coordinate equality -- see
//!   [`RistrettoChip::equals`];
//! - the canonical 32-byte encoding ([`RistrettoChip::compress`]/
//!   [`RistrettoChip::decompress`]) needs real algebra (an in-circuit
//!   inverse-square-root argument with sign-correction branches) to pick a
//!   single canonical representative per equivalence class.
//!
//! Every formula and constant here was read directly out of
//! `curve25519-dalek` 4.1.3's source (`src/ristretto.rs`, `src/field.rs`,
//! `src/constants.rs`) -- the reference implementation the ristretto255
//! spec was extracted from -- rather than transcribed from memory; see the
//! doc comments below for exact citations.

use halo2_base::{
    gates::GateInstructions,
    halo2_proofs::halo2curves::{
        ed25519::Fq,
        ff::{Field, PrimeField},
    },
    utils::BigPrimeField,
    AssignedValue, Context,
};
use halo2_ecc::{
    ecc::EcPoint,
    fields::{FieldChip, Selectable},
};

use crate::ecc::{curve_d, generator, Ed25519Point, EdwardsChip, FieldPointOf};

// ---------------------------------------------------------------------
// Native (off-circuit) math
// ---------------------------------------------------------------------

/// Ristretto's sign convention, used throughout: the low bit of the
/// canonical little-endian byte encoding (dalek: `field.rs:101`,
/// `bytes[0] & 1`).
fn is_negative(x: Fq) -> bool {
    let bytes = x.to_repr();
    (bytes[0] & 1) == 1
}

/// The non-negative representative of `x` (dalek's `CT_ABS`).
fn ct_abs(x: Fq) -> Fq {
    if is_negative(x) {
        -x
    } else {
        x
    }
}

/// The non-negative square root of -1 (dalek's `SQRT_M1`, `constants.rs`).
/// Computed via `Field::sqrt()` -- same "derive via field ops, don't paste a
/// 256-bit literal" approach as [`crate::ecc::curve_d`] -- rather than a
/// hardcoded constant. Unambiguous: dalek's own test
/// (`constants.rs:127-134`, `test_sqrt_minus_one`) asserts `SQRT_M1` is
/// specifically the *non-negative* root of -1, which is exactly what
/// [`ct_abs`] selects, so there's no sign choice left to get wrong.
fn sqrt_m1() -> Fq {
    let root = (-Fq::ONE).sqrt();
    ct_abs(Option::from(root).expect("-1 is a square mod p since p == 5 (mod 8)"))
}

/// Given `u`, `v`, computes `sqrt(u/v)` if `u/v` is a nonzero square, else
/// `sqrt(SQRT_M1 * u/v)` (guaranteed square in that case, since `SQRT_M1` is
/// a quadratic non-residue) -- always returning the non-negative root.
/// Semantically identical to dalek's `FieldElement::sqrt_ratio_i`
/// (`field.rs:243-289`, read in full), but computed here via
/// `Field::sqrt()`/`invert()` rather than dalek's constant-time
/// `(p-5)/8`-exponentiation trick: this runs off-circuit, as native
/// witness-generation, not inside the constraint system, so only the
/// *value* returned matters (the in-circuit caller re-verifies it
/// algebraically regardless of how it was computed), not how it's computed.
///
/// Returns `(was_square, r)`.
fn sqrt_ratio_i(u: Fq, v: Fq) -> (bool, Fq) {
    if bool::from(v.is_zero()) {
        return (bool::from(u.is_zero()), Fq::ZERO);
    }
    let x = u * v.invert().unwrap();
    let candidate = x.sqrt();
    if bool::from(candidate.is_some()) {
        (true, ct_abs(candidate.unwrap()))
    } else {
        let x_i = x * sqrt_m1();
        let r = x_i
            .sqrt()
            .expect("ristretto invariant: if u/v is not square, SQRT_M1 * u/v must be");
        (false, ct_abs(r))
    }
}

/// `sqrt(1/x)` (dalek's `invsqrt`, `field.rs:303-305`).
fn invsqrt(x: Fq) -> (bool, Fq) {
    sqrt_ratio_i(Fq::ONE, x)
}

/// The non-negative `1/sqrt(a - d)` for edwards25519 (`a = -1`; dalek's
/// `INVSQRT_A_MINUS_D`, `constants.rs`). Same "derive via field ops"
/// approach as [`sqrt_m1`]: `invsqrt` always returns its non-negative
/// branch, same as `sqrt_m1`'s own derivation, so there's no sign ambiguity
/// here either.
fn invsqrt_a_minus_d() -> Fq {
    invsqrt(-Fq::ONE - curve_d()).1
}

/// Decodes a ristretto255 point from its canonical 32-byte compressed
/// encoding, per the decode algorithm transcribed from dalek's
/// `decompress::step_1`/`step_2` (`ristretto.rs:275-333`, read in full).
///
/// Panics if `bytes` is not a valid encoding of any point -- matching
/// [`EdwardsChip::decompress_point`]'s existing convention in this crate of
/// treating malformed input as a witness-generation-time error, not a
/// provable-false circuit output.
pub fn ristretto_decode(bytes: [u8; 32]) -> (Fq, Fq) {
    let s = Fq::from_repr(bytes).expect("not a canonical field element encoding");
    assert!(!is_negative(s), "ristretto encoding must have non-negative s");

    let ss = s.square();
    let u1 = Fq::ONE - ss;
    let u2 = Fq::ONE + ss;
    let u2_sqr = u2.square();
    let v = -curve_d() * u1.square() - u2_sqr;
    let (ok, inv) = invsqrt(v * u2_sqr);

    let dx = inv * u2;
    let dy = inv * dx * v;
    let x = ct_abs((s + s) * dx);
    let y = u1 * dy;
    let t = x * y;

    assert!(
        ok && !is_negative(t) && !bool::from(y.is_zero()),
        "invalid ristretto encoding"
    );
    (x, y)
}

/// Native (off-circuit) mirror of [`RistrettoChip::compress`]'s formula.
/// Not used by [`RistrettoChip::decompress`] (which verifies via the
/// in-circuit `compress` directly) -- exists purely so tests can round-trip
/// against `curve25519-dalek`-generated points without reaching into its
/// private internals (`RistrettoPoint` deliberately doesn't expose a way to
/// read out `(x, y)`; comparing canonical encoded bytes is the documented
/// way to compare two implementations).
#[cfg(test)]
fn ristretto_encode(x: Fq, y: Fq) -> [u8; 32] {
    let u1 = Fq::ONE - y.square();
    let u2 = x * y;
    let (_, inv) = invsqrt(u1 * u2.square());
    let i1 = inv * u1;
    let i2 = inv * u2;
    let z_inv = i1 * (i2 * u2);
    let ix0 = x * sqrt_m1();
    let iy0 = y * sqrt_m1();
    let enchanted_denom = i1 * invsqrt_a_minus_d();
    let rotate = is_negative(u2 * z_inv);
    let (x_out, mut y_out, den_inv) = if rotate { (iy0, ix0, enchanted_denom) } else { (x, y, i2) };
    if is_negative(x_out * z_inv) {
        y_out = -y_out;
    }
    let s = ct_abs(den_inv * (Fq::ONE - y_out));
    s.to_repr()
}

#[cfg(test)]
mod native_tests {
    use super::*;
    use curve25519_dalek::{ristretto::RistrettoPoint as DalekPoint, scalar::Scalar as DalekScalar};

    #[test]
    fn test_sqrt_m1_is_nonneg_root_of_minus_one() {
        let s = sqrt_m1();
        assert_eq!(s * s, -Fq::ONE);
        assert!(!is_negative(s));
    }

    #[test]
    fn test_identity_decodes_to_edwards_identity() {
        let (x, y) = ristretto_decode([0u8; 32]);
        assert_eq!((x, y), (Fq::ZERO, Fq::ONE));
        assert_eq!(ristretto_encode(x, y), [0u8; 32]);
    }

    #[test]
    fn test_basepoint_round_trips_and_is_edwards_generator_coset() {
        let bytes = curve25519_dalek::constants::RISTRETTO_BASEPOINT_COMPRESSED.to_bytes();
        let (x, y) = ristretto_decode(bytes);
        assert_eq!(ristretto_encode(x, y), bytes, "decode/encode round-trip");

        // Dalek defines RISTRETTO_BASEPOINT_POINT = RistrettoPoint(edwards
        // generator) verbatim (constants.rs:66) -- so decode() must return
        // SOME representative ristretto-equivalent to `generator()`, though
        // not necessarily the exact same affine coordinates (decode's
        // canonical-selection rule can land on any of the 4
        // torsion-cousins). Check equivalence natively via the same
        // cross-multiplication identity `RistrettoChip::equals` uses
        // in-circuit: x1*y2 == y1*x2 OR x1*x2 == y1*y2.
        let g = generator();
        let equivalent = x * g.y == y * g.x || x * g.x == y * g.y;
        assert!(equivalent, "ristretto basepoint's decoded representative isn't in the edwards generator's coset");
    }

    #[test]
    fn test_random_dalek_points_round_trip() {
        // `RistrettoPoint::random` needs dalek's "rand_core" feature (not
        // enabled here); `mul_base` with a pseudo-random scalar gives
        // equally well-spread-out test points without needing it.
        for _ in 0..20 {
            let scalar_bytes: [u8; 32] = rand::random();
            let scalar = DalekScalar::from_bytes_mod_order(scalar_bytes);
            let p = DalekPoint::mul_base(&scalar);
            let bytes = p.compress().to_bytes();
            let (x, y) = ristretto_decode(bytes);
            assert_eq!(ristretto_encode(x, y), bytes, "round-trip mismatch");
        }
    }

    #[test]
    #[should_panic(expected = "non-negative")]
    fn test_negative_s_rejected() {
        // curve25519-dalek's own `decompress_negative_s_fails` test: `d` is
        // negative mod p, so its (valid, canonical) byte encoding fails
        // ristretto's non-negative-s check.
        let bytes: [u8; 32] = curve_d().to_repr();
        ristretto_decode(bytes);
    }

    #[test]
    #[should_panic(expected = "canonical")]
    fn test_non_canonical_bytes_rejected() {
        // All bits 0..254 set, bit 255 (unused/sign) clear: value is
        // 2^255 - 1, which is >= p = 2^255 - 19, so not the canonical
        // encoding of any field element.
        let mut bytes = [0xffu8; 32];
        bytes[31] = 0x7f;
        ristretto_decode(bytes);
    }
}

// ---------------------------------------------------------------------
// In-circuit types
// ---------------------------------------------------------------------

/// A ristretto255 point, represented in-circuit by any one edwards25519
/// representative of its equivalence class.
#[derive(Clone)]
pub struct RistrettoPoint<F: BigPrimeField> {
    pub inner: Ed25519Point<F>,
}

/// In-circuit interface to ristretto255: wraps an [`EdwardsChip`] (for the
/// shared curve arithmetic) plus the two extra constants
/// ([`sqrt_m1`]/[`invsqrt_a_minus_d`]) the encoding layer needs, loaded once
/// at construction the same way `EdwardsChip::new` eagerly loads `d`.
pub struct RistrettoChip<'a, F: BigPrimeField> {
    pub edwards: EdwardsChip<'a, F>,
    sqrt_m1: FieldPointOf<F>,
    invsqrt_a_minus_d: FieldPointOf<F>,
}

impl<'a, F: BigPrimeField> RistrettoChip<'a, F> {
    pub fn new(edwards: EdwardsChip<'a, F>, ctx: &mut Context<F>) -> Self {
        let sqrt_m1_val = edwards.field_chip.load_constant(ctx, sqrt_m1());
        let invsqrt_a_minus_d_val = edwards.field_chip.load_constant(ctx, invsqrt_a_minus_d());
        Self { edwards, sqrt_m1: sqrt_m1_val, invsqrt_a_minus_d: invsqrt_a_minus_d_val }
    }

    /// In-circuit "is `x`'s canonical representative's low bit set" --
    /// ristretto's sign convention. Mirrors [`EdwardsChip::compress_point`]'s
    /// existing sign-bit extraction (`enforce_less_than` then take the low
    /// limb's low bit), just factored out since the encode formula below
    /// needs it repeatedly instead of once.
    fn is_negative(&self, ctx: &mut Context<F>, x: FieldPointOf<F>) -> AssignedValue<F> {
        let chip = self.edwards.field_chip;
        let reduced = chip.enforce_less_than(ctx, x);
        let low_limb = reduced.inner().limbs()[0];
        chip.gate().num_to_bits(ctx, low_limb, chip.limb_bits)[0]
    }

    /// `neg` selects between `-x` and `x`.
    fn conditional_negate(
        &self,
        ctx: &mut Context<F>,
        x: FieldPointOf<F>,
        neg: AssignedValue<F>,
    ) -> FieldPointOf<F> {
        let chip = self.edwards.field_chip;
        let negated = chip.negate(ctx, x.clone());
        chip.select(ctx, negated, x, neg)
    }

    /// `CT_ABS`: the non-negative representative of `x`.
    fn abs(&self, ctx: &mut Context<F>, x: FieldPointOf<F>) -> FieldPointOf<F> {
        let neg = self.is_negative(ctx, x.clone());
        self.conditional_negate(ctx, x, neg)
    }

    /// Encodes `pt` into its canonical 32-byte ristretto255 form. Direct
    /// in-circuit translation of dalek's `RistrettoPoint::compress`
    /// (`ristretto.rs:489-522`, read in full), substituting `Z=1, X=x, Y=y,
    /// T=x*y` since points here are always affine.
    pub fn compress(&self, ctx: &mut Context<F>, pt: &RistrettoPoint<F>) -> [AssignedValue<F>; 32] {
        let chip = self.edwards.field_chip;
        let x = pt.inner.x.clone();
        let y = pt.inner.y.clone();

        // u1 = 1 - y^2
        let y2 = chip.mul(ctx, y.clone(), y.clone());
        let neg_y2 = chip.negate(ctx, y2);
        let u1 = chip.add_constant_no_carry(ctx, neg_y2, Fq::ONE);

        // u2 = x*y (also T, since Z=1)
        let u2 = chip.mul(ctx, x.clone(), y.clone());
        let u2_sq = chip.mul(ctx, u2.clone(), u2.clone());

        let v = chip.mul(ctx, u1.clone(), u2_sq);

        // Witness I = invsqrt(v). For every point *except* the small handful
        // of small-order points (identity (0,1), the order-2 point (0,-1),
        // and the order-4 points (+-sqrt(-1), 0)) -- exactly the points
        // ristretto's quotient collapses -- v is nonzero and dalek's own
        // comment on this call applies verbatim ("Ignore return value since
        // this is always square", ristretto.rs:497), so v*I^2 == 1. But at
        // those small-order points v == 0, where no I satisfies v*I^2==1;
        // dalek's (and our native `invsqrt`'s) convention there is I = 0,
        // which the rest of the formula relies on to correctly propagate
        // zero through the remaining steps. So the real in-circuit
        // constraint is: v*I^2 == (v != 0 ? 1 : 0), and separately, v == 0
        // implies I == 0.
        let v_native = chip.get_assigned_value(v.as_ref());
        let (_, inv_native) = invsqrt(v_native);
        let inv = chip.load_private(ctx, inv_native);
        let v_is_zero = chip.is_zero(ctx, v.clone());

        let inv_sq = chip.mul(ctx, inv.clone(), inv.clone());
        let check = chip.mul(ctx, v, inv_sq);
        let zero_const = chip.load_constant(ctx, Fq::ZERO);
        let one_const = chip.load_constant(ctx, Fq::ONE);
        let expected_check = chip.select(ctx, zero_const.clone(), one_const, v_is_zero);
        chip.assert_equal(ctx, check, expected_check);

        let inv_if_v_nonzero = chip.select(ctx, zero_const, inv.clone(), v_is_zero);
        chip.assert_equal(ctx, inv_if_v_nonzero, inv.clone());

        let i1 = chip.mul(ctx, inv.clone(), u1);
        let i2 = chip.mul(ctx, inv, u2.clone());
        let t = chip.mul(ctx, i2.clone(), u2.clone());
        let z_inv = chip.mul(ctx, i1.clone(), t);

        let ix0 = chip.mul(ctx, x.clone(), self.sqrt_m1.clone());
        let iy0 = chip.mul(ctx, y.clone(), self.sqrt_m1.clone());
        let enchanted_denom = chip.mul(ctx, i1, self.invsqrt_a_minus_d.clone());

        let t_z_inv = chip.mul(ctx, u2, z_inv.clone());
        let rotate = self.is_negative(ctx, t_z_inv);

        let x_out = chip.select(ctx, iy0, x, rotate);
        let mut y_out = chip.select(ctx, ix0, y, rotate);
        let den_inv = chip.select(ctx, enchanted_denom, i2, rotate);

        let x_z_inv = chip.mul(ctx, x_out, z_inv);
        let sign2 = self.is_negative(ctx, x_z_inv);
        y_out = self.conditional_negate(ctx, y_out, sign2);

        let neg_y_out = chip.negate(ctx, y_out);
        let one_minus_y = chip.add_constant_no_carry(ctx, neg_y_out, Fq::ONE);
        let s_raw = chip.mul(ctx, den_inv, one_minus_y);
        let s = self.abs(ctx, s_raw);

        // Pack s's canonical bytes -- same technique as
        // EdwardsChip::compress_point, but simpler: no separate sign bit to
        // splice in, since s < p < 2^255 already leaves the top bit 0.
        let s_reduced = chip.enforce_less_than(ctx, s);
        let n = chip.limb_bits;
        let mut bits: Vec<AssignedValue<F>> = Vec::with_capacity(3 * n);
        for &limb in s_reduced.inner().limbs() {
            bits.extend(chip.gate().num_to_bits(ctx, limb, n));
        }
        bits.truncate(256);
        std::array::from_fn(|i| {
            crate::sha512::ops::bits_to_field(chip.gate(), ctx, &bits[8 * i..8 * i + 8])
        })
    }

    /// Decompresses a ristretto255 point from its canonical 32-byte
    /// encoding. Panics (at witness-generation time) if `bytes` is not a
    /// valid encoding of any point -- see module docs.
    ///
    /// Rather than transcribing the *decode* formula's algebra into circuit
    /// constraints too (a second, differently-shaped gadget to write and
    /// validate), this witnesses the point natively and checks that
    /// [`Self::compress`]-ing it in-circuit reproduces `bytes`: `compress`
    /// is a well-defined, deterministic function on *every* point of the
    /// full curve (not just canonical representatives) by ristretto's own
    /// design, so "compress(witness) == bytes" is satisfiable exactly when
    /// `witness` is a valid representative of the point `bytes` decodes to
    /// -- if `bytes` isn't a valid encoding of anything, no witness can
    /// satisfy the constraint.
    pub fn decompress(&self, ctx: &mut Context<F>, bytes: [u8; 32]) -> RistrettoPoint<F> {
        let (x_native, y_native) = ristretto_decode(bytes);
        let chip = self.edwards.field_chip;
        let x = chip.load_private(ctx, x_native);
        let y = chip.load_private(ctx, y_native);
        let pt = EcPoint::new(x, y);
        self.edwards.check_on_curve(ctx, &pt);

        let point = RistrettoPoint { inner: pt };
        let re_bytes = self.compress(ctx, &point);
        let bytes_assigned: [AssignedValue<F>; 32] =
            std::array::from_fn(|i| ctx.load_witness(F::from(bytes[i] as u64)));
        for i in 0..32 {
            ctx.constrain_equal(&re_bytes[i], &bytes_assigned[i]);
        }
        point
    }

    /// Ristretto point equality -- *not* plain coordinate equality, since
    /// two different edwards representatives can be the same ristretto
    /// point. Verified against dalek's `RistrettoPoint::ct_eq`
    /// (`ristretto.rs:835-842`), which with `Z=1` reduces exactly to:
    /// `x1*y2 == y1*x2  OR  x1*x2 == y1*y2`.
    pub fn equals(
        &self,
        ctx: &mut Context<F>,
        p: &RistrettoPoint<F>,
        q: &RistrettoPoint<F>,
    ) -> AssignedValue<F> {
        let chip = self.edwards.field_chip;
        let x1y2 = chip.mul(ctx, p.inner.x.clone(), q.inner.y.clone());
        let y1x2 = chip.mul(ctx, p.inner.y.clone(), q.inner.x.clone());
        let x1x2 = chip.mul(ctx, p.inner.x.clone(), q.inner.x.clone());
        let y1y2 = chip.mul(ctx, p.inner.y.clone(), q.inner.y.clone());
        let eq1 = chip.is_equal(ctx, x1y2, y1x2);
        let eq2 = chip.is_equal(ctx, x1x2, y1y2);
        chip.gate().or(ctx, eq1, eq2)
    }

    /// Ristretto point addition: the same edwards addition law on any
    /// representatives (see module docs).
    pub fn add(&self, ctx: &mut Context<F>, p: &RistrettoPoint<F>, q: &RistrettoPoint<F>) -> RistrettoPoint<F> {
        RistrettoPoint { inner: self.edwards.add(ctx, &p.inner, &q.inner) }
    }

    /// Ristretto scalar multiplication: same as [`Self::add`], delegates
    /// straight to [`EdwardsChip::scalar_multiply`].
    pub fn scalar_multiply(
        &self,
        ctx: &mut Context<F>,
        p: &RistrettoPoint<F>,
        scalar_bits: &[AssignedValue<F>],
    ) -> RistrettoPoint<F> {
        RistrettoPoint { inner: self.edwards.scalar_multiply(ctx, &p.inner, scalar_bits) }
    }

    /// The ristretto255 basepoint. Identical to the ed25519 basepoint:
    /// dalek defines `RISTRETTO_BASEPOINT_POINT =
    /// RistrettoPoint(ED25519_BASEPOINT_POINT)` verbatim (`constants.rs:66`)
    /// -- the ristretto and edwards25519 basepoints are the same point, no
    /// separate constant needed.
    pub fn generator(&self, ctx: &mut Context<F>) -> RistrettoPoint<F> {
        RistrettoPoint { inner: self.edwards.assign_constant_point(ctx, generator()) }
    }
}
