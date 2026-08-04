//! EdDSA (ed25519) signature verification, RFC 8032 section 5.1.7, cofactored
//! verification equation:
//!
//! ```text
//! [8][s]B == [8]R + [8][k]A
//! ```
//!
//! where `B` is the ed25519 generator, `A` is the signer's public key, `(R, s)`
//! is the signature, and `k = SHA512(R || A || M) mod L` is the Fiat-Shamir
//! challenge.
//!
//! [`PublicKey`] and [`Signature`] bundle the assigned, on-curve-checked
//! in-circuit values (not raw bytes) and own their own RFC 8032 decoding via
//! [`EdwardsChip::decompress_point_bytes`]. [`EddsaChip`] bundles the chips
//! verification needs (an [`EdwardsChip`] plus the scalar-field [`FrChip`])
//! and exposes [`EddsaChip::verify`]/[`EddsaChip::verify_over_message`].
//!
//! ## What this module does and doesn't constrain
//!
//! - `A` is checked to be a curve point that is **not** the identity: an
//!   identity public key would make the verification equation trivially
//!   satisfiable by degenerate signatures and must be rejected.
//! - `s` and `k` are required as `FrChip::ReducedFieldPoint`, which is only
//!   constructible via a range check enforcing the value is `< L` (`FrChip`'s
//!   modulus *is* the subgroup order `L`). This makes the RFC 8032 "0 <= s < L"
//!   requirement a type-level guarantee instead of a step callers can forget.
//! - `R` and `A` must be supplied already on-curve-checked (which
//!   [`PublicKey::assign`]/[`Signature::assign`] and
//!   [`EdwardsChip::decompress_point`]/[`EdwardsChip::assign_point`] all
//!   guarantee); [`EddsaChip::verify`] does not re-derive them from raw bytes.
//! - **[`EddsaChip::verify`] takes `k` as an input, not computed from a
//!   message.** Binding `k` to the actual message, `R`, and `A` is what
//!   [`EddsaChip::verify_over_message`] does (via an in-circuit SHA-512). A
//!   caller using [`EddsaChip::verify`] directly for real signature
//!   verification (as opposed to verifying the ed25519 group-law relation for
//!   an already-trusted challenge) must constrain `k` some other way.
//!   Passing an unconstrained `k` makes [`EddsaChip::verify`] alone *not* a
//!   sound EdDSA verifier.

use halo2_base::{
    gates::GateInstructions,
    halo2_proofs::halo2curves::ed25519::Fr,
    utils::BigPrimeField,
    AssignedValue, Context,
    QuantumCell::Constant,
};
use halo2_ecc::fields::FieldChip;
use halo2_base::halo2_proofs::halo2curves::ff::PrimeField;

use crate::ecc::{generator, Ed25519Point, EdwardsChip, FrChip};
use crate::sha512::{challenge::digest_to_scalar, variable, Sha512Chips};

type Scalar<F> = <FrChip<'static, F> as FieldChip<F>>::ReducedFieldPoint;

/// An assigned, on-curve-checked ed25519 public key.
pub struct PublicKey<F: BigPrimeField> {
    pub point: Ed25519Point<F>,
}

impl<F: BigPrimeField> PublicKey<F> {
    /// Decompresses a public key from its canonical 32-byte RFC 8032
    /// encoding, on-curve-checking it in the process (via
    /// [`EdwardsChip::decompress_point_bytes`]).
    pub fn assign(edwards: &EdwardsChip<'_, F>, ctx: &mut Context<F>, bytes: [u8; 32]) -> Self {
        Self { point: edwards.decompress_point_bytes(ctx, bytes) }
    }
}

/// An assigned ed25519 signature: an on-curve-checked point `R` and a
/// range-checked (`< L`) scalar `s`.
pub struct Signature<F: BigPrimeField> {
    pub r: Ed25519Point<F>,
    pub s: Scalar<F>,
}

impl<F: BigPrimeField> Signature<F> {
    /// Decodes a signature from its canonical 64-byte encoding (`R || s`,
    /// matching e.g. `ed25519_dalek::Signature::to_bytes()`): `R` via
    /// [`EdwardsChip::decompress_point_bytes`], `s` via
    /// `FrChip::load_private_reduced` (which enforces `s < L`).
    pub fn assign(
        edwards: &EdwardsChip<'_, F>,
        fr_chip: &FrChip<'_, F>,
        ctx: &mut Context<F>,
        bytes: [u8; 64],
    ) -> Self {
        let r_bytes: [u8; 32] = bytes[0..32].try_into().unwrap();
        let s_bytes: [u8; 32] = bytes[32..64].try_into().unwrap();
        let r = edwards.decompress_point_bytes(ctx, r_bytes);
        let s_scalar = Fr::from_repr(s_bytes).expect("invalid scalar encoding");
        let s = fr_chip.load_private_reduced(ctx, s_scalar);
        Self { r, s }
    }
}

/// Application-message length budget: `variable::MAX_MESSAGE_LEN` (the
/// SHA-512 gadget's total input cap) minus the 64-byte `R || A` prefix
/// [`EddsaChip::verify_over_message`] prepends before hashing.
pub const MAX_APP_MESSAGE_LEN: usize = variable::MAX_MESSAGE_LEN - 64;

/// Bundles the chips EdDSA verification needs: curve arithmetic
/// ([`EdwardsChip`]) and the scalar-field chip for `s`/`k` (`FrChip`).
pub struct EddsaChip<'a, F: BigPrimeField> {
    pub edwards: EdwardsChip<'a, F>,
    pub fr_chip: &'a FrChip<'a, F>,
}

impl<'a, F: BigPrimeField> EddsaChip<'a, F> {
    pub fn new(edwards: EdwardsChip<'a, F>, fr_chip: &'a FrChip<'a, F>) -> Self {
        Self { edwards, fr_chip }
    }

    fn mul_by_cofactor(&self, ctx: &mut Context<F>, P: &Ed25519Point<F>) -> Ed25519Point<F> {
        let mut acc = P.clone();
        for _ in 0..crate::ecc::COFACTOR_LOG2 {
            acc = self.edwards.double(ctx, &acc);
        }
        acc
    }

    /// Returns an `AssignedValue` that is `1` iff the cofactored EdDSA
    /// equation holds for `(pubkey, sig, k)` and `pubkey` is not the
    /// identity. See module docs for what is and isn't constrained -- in
    /// particular, this does **not** bind `k` to a hash of the message.
    pub fn verify(
        &self,
        ctx: &mut Context<F>,
        pubkey: &PublicKey<F>,
        sig: &Signature<F>,
        k: &Scalar<F>,
    ) -> AssignedValue<F> {
        let edwards = &self.edwards;
        let gate = edwards.field_chip.gate();

        let a_is_identity = edwards.is_identity(ctx, &pubkey.point);
        let a_not_identity = gate.not(ctx, a_is_identity);

        let g = edwards.assign_constant_point(ctx, generator());
        let s_bits = edwards.scalar_to_bits(ctx, sig.s.inner().limbs());
        let k_bits = edwards.scalar_to_bits(ctx, k.inner().limbs());

        let sB = edwards.scalar_multiply(ctx, &g, &s_bits);
        let kA = edwards.scalar_multiply(ctx, &pubkey.point, &k_bits);
        let r_plus_ka = edwards.add(ctx, &sig.r, &kA);

        let lhs = self.mul_by_cofactor(ctx, &sB);
        let rhs = self.mul_by_cofactor(ctx, &r_plus_ka);

        let fq_chip = edwards.field_chip;
        let x_eq = fq_chip.is_equal(ctx, &lhs.x, &rhs.x);
        let y_eq = fq_chip.is_equal(ctx, &lhs.y, &rhs.y);
        let eq_valid = gate.and(ctx, x_eq, y_eq);

        gate.and(ctx, eq_valid, a_not_identity)
    }

    /// Same as [`Self::verify`] but constrains the result to be valid,
    /// failing circuit synthesis otherwise.
    pub fn assert_valid(
        &self,
        ctx: &mut Context<F>,
        pubkey: &PublicKey<F>,
        sig: &Signature<F>,
        k: &Scalar<F>,
    ) {
        let valid = self.verify(ctx, pubkey, sig, k);
        self.edwards.field_chip.gate().assert_is_const(ctx, &valid, &F::ONE);
    }

    /// Full RFC 8032 EdDSA verification, computing the Fiat-Shamir challenge
    /// `k = SHA512(R || A || M) mod L` in-circuit from a *private* message
    /// `M` -- unlike [`Self::verify`], which takes `k` as an unconstrained
    /// input and does not bind it to any message (see module docs for why
    /// that makes it unsound as a standalone verifier). This is the entry
    /// point for proving "a hidden message was validly signed": `M` and
    /// `msg_len` are only ever used as circuit witnesses and never need to
    /// be revealed.
    ///
    /// Derives `R || A`'s hash-input bytes from `pubkey`/`sig`'s already
    /// on-curve-checked points via [`EdwardsChip::compress_point`], rather
    /// than taking raw bytes separately, specifically so the hashed bytes
    /// can't be inconsistent with the points used in the curve arithmetic.
    pub fn verify_over_message(
        &self,
        ctx: &mut Context<F>,
        sha512_chips: &Sha512Chips<'_, F>,
        pubkey: &PublicKey<F>,
        sig: &Signature<F>,
        message: &[AssignedValue<F>; MAX_APP_MESSAGE_LEN],
        msg_len: AssignedValue<F>,
    ) -> AssignedValue<F> {
        let edwards = &self.edwards;
        let r_bytes = edwards.compress_point(ctx, &sig.r);
        let a_bytes = edwards.compress_point(ctx, &pubkey.point);

        let mut hash_input = Vec::with_capacity(variable::MAX_MESSAGE_LEN);
        hash_input.extend_from_slice(&r_bytes);
        hash_input.extend_from_slice(&a_bytes);
        hash_input.extend_from_slice(message);
        let hash_input: [AssignedValue<F>; variable::MAX_MESSAGE_LEN] = hash_input.try_into().unwrap();

        let combined_len = edwards.field_chip.gate().add(ctx, msg_len, Constant(F::from(64u64)));

        let digest = variable::hash_var_len(sha512_chips, ctx, &hash_input, combined_len);
        let k = digest_to_scalar(self.fr_chip, ctx, &digest);

        self.verify(ctx, pubkey, sig, &k)
    }
}
