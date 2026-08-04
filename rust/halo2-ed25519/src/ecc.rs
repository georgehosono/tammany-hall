//! In-circuit arithmetic for the ed25519 twisted-Edwards curve
//! `-x^2 + y^2 = 1 + d*x^2*y^2` over F_q, q = 2^255 - 19.
//!
//! Unlike halo2-ecc's `EccChip` (short Weierstrass, incomplete chord-and-tangent
//! formulas), twisted-Edwards curves with square `a` and non-square `d` -- which
//! holds for ed25519 -- have a *complete* unified addition law: the same formula
//! correctly handles doubling (P == Q) and the identity element with no
//! exceptional cases. That completeness is what we rely on throughout this file;
//! there is deliberately no separate "unequal points" vs "double" code path.
//!
//! All operations are methods on [`EdwardsChip`], which owns the non-native
//! field chip and the curve constant `d` (loaded once at construction) so
//! callers don't have to thread `d` through every call.

use halo2_base::{
    gates::GateInstructions,
    halo2_proofs::halo2curves::{
        ed25519::{Ed25519Affine, Fq, Fr},
        ff::{Field, PrimeField},
    },
    utils::BigPrimeField,
    AssignedValue, Context,
};
use halo2_ecc::{
    ecc::{ec_select, EcPoint},
    fields::{fp::FpChip, FieldChip},
};

/// `halo2-ecc`'s generic non-native field chip, specialized to ed25519's base
/// field. Defined here rather than imported from `halo2_ecc::ed25519` because
/// that module isn't part of the published `halo2-ecc` crate.
pub type FqChip<'range, F> = FpChip<'range, F, Fq>;

/// Same as [`FqChip`] but for ed25519's scalar field (the subgroup order `L`).
pub type FrChip<'range, F> = FpChip<'range, F, Fr>;

/// The `FieldChip::FieldPoint` associated type for [`FqChip`]. Does not
/// actually depend on `FqChip`'s lifetime parameter, hence the `'static` here
/// is just a way to name the type, not a real `'static` requirement on usage.
pub type FieldPointOf<F> = <FqChip<'static, F> as FieldChip<F>>::FieldPoint;

/// A point on the ed25519 twisted-Edwards curve, in affine coordinates, as
/// in-circuit field elements.
pub type Ed25519Point<F> = EcPoint<F, FieldPointOf<F>>;

/// The curve coefficient `d = -121665/121666 mod q`, computed via field
/// inversion rather than hard-coded, so its provenance is checkable in the
/// diff instead of being an opaque limb array.
pub fn curve_d() -> Fq {
    -Fq::from(121665u64) * Fq::from(121666u64).invert().unwrap()
}

/// ed25519's cofactor is 2^COFACTOR_LOG2 = 8. Named so call sites never spell
/// out the literal `8` / three doublings inline.
pub const COFACTOR_LOG2: usize = 3;

pub fn generator() -> Ed25519Affine {
    Ed25519Affine::generator()
}

/// In-circuit interface to ed25519 curve arithmetic: owns the non-native
/// base-field chip and the curve constant `d` (loaded once at construction),
/// so callers never thread `d` through call sites by hand.
pub struct EdwardsChip<'a, F: BigPrimeField> {
    pub field_chip: &'a FqChip<'a, F>,
    d: FieldPointOf<F>,
}

impl<'a, F: BigPrimeField> EdwardsChip<'a, F> {
    pub fn new(field_chip: &'a FqChip<'a, F>, ctx: &mut Context<F>) -> Self {
        let d = field_chip.load_constant(ctx, curve_d());
        Self { field_chip, d }
    }

    pub fn d(&self) -> &FieldPointOf<F> {
        &self.d
    }

    pub fn limb_bits(&self) -> usize {
        self.field_chip.limb_bits
    }

    /// Complete unified twisted-Edwards addition law (works for P == Q and
    /// for either input being the identity `(0, 1)`; see module docs).
    ///
    /// x3 = (x1*y2 + y1*x2) / (1 + d*x1*x2*y1*y2)
    /// y3 = (y1*y2 + x1*x2) / (1 - d*x1*x2*y1*y2)
    pub fn add(&self, ctx: &mut Context<F>, P: &Ed25519Point<F>, Q: &Ed25519Point<F>) -> Ed25519Point<F> {
        let chip = self.field_chip;
        let x1x2 = chip.mul(ctx, &P.x, &Q.x);
        let y1y2 = chip.mul(ctx, &P.y, &Q.y);

        let x1y2 = chip.mul_no_carry(ctx, &P.x, &Q.y);
        let y1x2 = chip.mul_no_carry(ctx, &P.y, &Q.x);
        let x3_num = chip.add_no_carry(ctx, x1y2, y1x2);
        let y3_num = chip.add_no_carry(ctx, y1y2.clone(), &x1x2);

        // shared denominator term e = d * x1 * x2 * y1 * y2
        let x1x2y1y2 = chip.mul(ctx, x1x2, y1y2);
        let e = chip.mul(ctx, self.d.clone(), x1x2y1y2);

        let denom_x = chip.add_constant_no_carry(ctx, e.clone(), Fq::ONE);
        let neg_e = chip.negate(ctx, e);
        let denom_y = chip.add_constant_no_carry(ctx, neg_e, Fq::ONE);

        let x3 = chip.divide_unsafe(ctx, x3_num, denom_x);
        let y3 = chip.divide_unsafe(ctx, y3_num, denom_y);

        EcPoint::new(x3, y3)
    }

    /// `2P`. A thin wrapper over [`Self::add`] -- the unified law already
    /// handles doubling correctly, so there is no separate doubling formula
    /// to keep in sync (and no risk of the two silently diverging).
    pub fn double(&self, ctx: &mut Context<F>, P: &Ed25519Point<F>) -> Ed25519Point<F> {
        self.add(ctx, P, P)
    }

    /// Constrains that `P` lies on the ed25519 curve: `y^2 - x^2 - 1 - d*x^2*y^2 == 0`.
    pub fn check_on_curve(&self, ctx: &mut Context<F>, P: &Ed25519Point<F>) {
        let chip = self.field_chip;
        let x2 = chip.mul(ctx, &P.x, &P.x);
        let y2 = chip.mul(ctx, &P.y, &P.y);
        let x2y2 = chip.mul(ctx, x2.clone(), y2.clone());
        let d_x2y2 = chip.mul(ctx, self.d.clone(), x2y2);

        let diff = chip.sub_no_carry(ctx, y2, x2);
        let diff = chip.sub_no_carry(ctx, diff, d_x2y2);
        let diff = chip.add_constant_no_carry(ctx, diff, -Fq::ONE);
        chip.check_carry_mod_to_zero(ctx, diff);
    }

    /// Loads a (public, e.g. the generator) ed25519 affine point as a
    /// constant. Constants are trusted by construction, so no on-curve check
    /// is added -- callers must only pass points that are actually on the
    /// curve.
    pub fn assign_constant_point(&self, ctx: &mut Context<F>, pt: Ed25519Affine) -> Ed25519Point<F> {
        let x = self.field_chip.load_constant(ctx, pt.x);
        let y = self.field_chip.load_constant(ctx, pt.y);
        EcPoint::new(x, y)
    }

    /// Loads a private witness point and asserts it lies on the curve.
    pub fn assign_point(&self, ctx: &mut Context<F>, x: Fq, y: Fq) -> Ed25519Point<F> {
        let x = self.field_chip.load_private(ctx, x);
        let y = self.field_chip.load_private(ctx, y);
        let pt = EcPoint::new(x, y);
        self.check_on_curve(ctx, &pt);
        pt
    }

    /// Returns 1 iff `P` is the identity point `(0, 1)`.
    pub fn is_identity(&self, ctx: &mut Context<F>, P: &Ed25519Point<F>) -> AssignedValue<F> {
        let chip = self.field_chip;
        let x_is_zero = chip.is_zero(ctx, &P.x);
        let one = chip.load_constant(ctx, Fq::ONE);
        let y_is_one = chip.is_equal(ctx, &P.y, one);
        chip.gate().and(ctx, x_is_zero, y_is_one)
    }

    /// Variable-base scalar multiplication `[scalar] * P` via double-and-add,
    /// relying on completeness of [`Self::add`] so no blinding/random-point
    /// trick is needed to dodge exceptional cases (contrast with
    /// halo2-ecc's Weierstrass `scalar_multiply`, which must special-case
    /// P == Q).
    ///
    /// `scalar_bits` must be the little-endian bit decomposition of the scalar.
    pub fn scalar_multiply(
        &self,
        ctx: &mut Context<F>,
        P: &Ed25519Point<F>,
        scalar_bits: &[AssignedValue<F>],
    ) -> Ed25519Point<F> {
        let chip = self.field_chip;
        let zero = chip.load_constant(ctx, Fq::ZERO);
        let one = chip.load_constant(ctx, Fq::ONE);
        let mut acc = EcPoint::new(zero, one); // identity

        for bit in scalar_bits.iter().rev() {
            acc = self.double(ctx, &acc);
            let sum = self.add(ctx, &acc, P);
            acc = ec_select(chip, ctx, sum, acc, *bit);
        }
        acc
    }

    /// Little-endian bit decomposition of a non-native scalar (e.g. an
    /// ed25519 `Fr` element loaded via `FrChip`), by decomposing each limb
    /// and concatenating. Uses `self.limb_bits()` as the per-limb width, so
    /// this is only correct for limbs produced by a chip configured with the
    /// same limb width as `self.field_chip`.
    pub fn scalar_to_bits(&self, ctx: &mut Context<F>, limbs: &[AssignedValue<F>]) -> Vec<AssignedValue<F>> {
        let limb_bits = self.limb_bits();
        let mut bits = Vec::with_capacity(limbs.len() * limb_bits);
        for limb in limbs {
            bits.extend(self.field_chip.gate().num_to_bits(ctx, *limb, limb_bits));
        }
        bits
    }

    /// Decompresses an ed25519 point from its `(y, sign)` encoding (RFC 8032
    /// section 5.1.3): the prover supplies `x` as a witness (computed
    /// off-circuit via a native field square-root, which is *not* itself
    /// constrained), and the circuit constrains that:
    ///  1. `(x, y)` lies on the curve, and
    ///  2. the low bit of `x` matches the supplied `sign` bit.
    ///
    /// Together these pin `x` down to the unique value RFC 8032 decoding
    /// would produce, without needing an in-circuit square-root gadget.
    pub fn decompress_point(&self, ctx: &mut Context<F>, y: Fq, sign: bool) -> Ed25519Point<F> {
        let chip = self.field_chip;

        // x^2 = (y^2 - 1) / (1 + d*y^2)   [from -x^2 + y^2 = 1 + d*x^2*y^2, a = -1]
        let y2 = y.square();
        let num = y2 - Fq::ONE;
        let denom = Fq::ONE + curve_d() * y2;
        let x2 = num
            * denom
                .invert()
                .expect("denominator is 0 iff y is not a valid curve y-coordinate");
        let mut x = x2
            .sqrt()
            .expect("y is not the y-coordinate of any ed25519 point");
        if bool::from(x.is_odd()) != sign {
            x = -x;
        }

        let x = chip.load_private(ctx, x);
        let y = chip.load_private(ctx, y);
        let pt = EcPoint::new(x, y);
        self.check_on_curve(ctx, &pt);

        // Constrain the low bit of x (as a big integer, not as a field
        // element parity, matching RFC 8032's definition of the sign bit)
        // equals `sign`. Must decompose the *entire* low limb (not just
        // request 1 bit back) -- asking `num_to_bits` for 1 bit would
        // instead constrain the whole limb to be 0 or 1, which is false for
        // essentially every real point.
        let low_limb = pt.x.limbs()[0];
        let low_limb_bits = chip.gate().num_to_bits(ctx, low_limb, chip.limb_bits);
        let low_bit = low_limb_bits[0];
        let expected = if sign { F::ONE } else { F::ZERO };
        chip.gate().assert_is_const(ctx, &low_bit, &expected);

        pt
    }

    /// Decompresses an ed25519 point from its canonical 32-byte RFC 8032
    /// compressed encoding (`y` little-endian, sign of `x` in the high bit
    /// of the last byte) -- the single place this crate decodes that byte
    /// format, so [`crate::eddsa::PublicKey::assign`] and
    /// [`crate::eddsa::Signature::assign`] both go through it instead of
    /// each re-implementing the sign-bit/`Fq::from_repr` decode.
    pub fn decompress_point_bytes(&self, ctx: &mut Context<F>, bytes: [u8; 32]) -> Ed25519Point<F> {
        let sign = (bytes[31] >> 7) == 1;
        let mut masked = bytes;
        masked[31] &= 0x7f;
        let y = Fq::from_repr(masked).expect("invalid compressed point encoding");
        self.decompress_point(ctx, y, sign)
    }

    /// Encodes `P` into its canonical 32-byte RFC 8032 compressed form: `y`
    /// in little-endian, with the sign (low) bit of `x` placed in the high
    /// bit of the last byte.
    ///
    /// Calls `enforce_less_than` on both coordinates first -- unlike most
    /// operations in this module, byte-serialization is *not* invariant
    /// under non-canonical (`>= q`, but congruent mod `q`) representations,
    /// so unlike e.g. curve arithmetic or [`Self::is_identity`], this
    /// specifically needs the unique canonical form before decomposing into
    /// bits.
    pub fn compress_point(&self, ctx: &mut Context<F>, pt: &Ed25519Point<F>) -> [AssignedValue<F>; 32] {
        let chip = self.field_chip;
        let n = chip.limb_bits;

        let x_reduced = chip.enforce_less_than(ctx, pt.x.clone());
        let x_limb0 = x_reduced.inner().limbs()[0];
        let sign_bit = chip.gate().num_to_bits(ctx, x_limb0, n)[0];

        let y_reduced = chip.enforce_less_than(ctx, pt.y.clone());
        let mut y_bits: Vec<AssignedValue<F>> = Vec::with_capacity(3 * n);
        for &limb in y_reduced.inner().limbs() {
            y_bits.extend(chip.gate().num_to_bits(ctx, limb, n));
        }
        // q = 2^255 - 19 needs 255 bits; the 256th (top) bit of the encoding is
        // the sign bit, per RFC 8032 5.1.2.
        y_bits.truncate(255);
        y_bits.push(sign_bit);
        debug_assert_eq!(y_bits.len(), 256);

        std::array::from_fn(|i| {
            crate::sha512::ops::bits_to_field(chip.gate(), ctx, &y_bits[8 * i..8 * i + 8])
        })
    }
}
