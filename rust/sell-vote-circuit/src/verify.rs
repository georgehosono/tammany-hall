//! Top-level circuit: verifies the DBB's ed25519 signature over a real
//! ballot-cast blob, extracts and checks the ElGamal ciphertext relation
//! `v_b = m + w*pk` (additive notation for `v_b = m * pk^w`) for a secret
//! witnessed randomizer `w`, and derives a nullifier from `w` so the same
//! knowledge can't be redeemed twice.

use halo2_ed25519::halo2_base::{
    gates::GateInstructions,
    utils::BigPrimeField,
    AssignedValue, Context,
    QuantumCell::Constant,
};
use halo2_ed25519::halo2_ecc::fields::FieldChip;
use halo2_ed25519::{
    ecc::FrChip,
    eddsa::{EddsaChip, PublicKey, Signature, MAX_APP_MESSAGE_LEN},
    ristretto::RistrettoChip,
    sha512::{variable::hash_var_len, Sha512Chips},
};

use crate::cast_blob::{self, BLOB_LEN};

/// Same alias `halo2_ed25519::eddsa` uses internally for `s`/`k` -- not
/// exported there, so re-declared here rather than changing that crate's
/// visibility for one type alias.
type Scalar<F> = <FrChip<'static, F> as FieldChip<F>>::ReducedFieldPoint;

/// Packs a non-native scalar's limbs into 32 little-endian bytes (ed25519's
/// scalar field is ~253 bits, comfortably under 256). Small and local
/// rather than reusing `halo2_ed25519::sha512::ops::bits_to_field`, which
/// is `pub(crate)` there (an internal-only helper, not part of that
/// crate's public API -- see its own visibility audit).
fn scalar_to_bytes<F: BigPrimeField>(
    gate: &impl GateInstructions<F>,
    ctx: &mut Context<F>,
    limbs: &[AssignedValue<F>],
    limb_bits: usize,
) -> [AssignedValue<F>; 32] {
    let mut bits: Vec<AssignedValue<F>> = Vec::with_capacity(limbs.len() * limb_bits);
    for &limb in limbs {
        bits.extend(gate.num_to_bits(ctx, limb, limb_bits));
    }
    bits.resize(256, ctx.load_constant(F::ZERO));
    std::array::from_fn(|i| {
        gate.inner_product(
            ctx,
            bits[8 * i..8 * i + 8].iter().copied(),
            (0..8).map(|k| Constant(F::from(1u64 << k))),
        )
    })
}

/// Verifies one ballot-cast bulletin and returns `(valid, nullifier)`.
///
/// - `dbb_pubkey`: the election's known DBB verifying key (public).
/// - `message_point`, `election_pubkey`: the public ElGamal message `m` and
///   public key `pk` the ciphertext relation is checked against.
/// - `blob_native`/`blob`: the real `BallotCastBulletinData::ser()` bytes,
///   as both the native values (for computing witnesses) and their already
///   -assigned circuit cells -- see `cast_blob`'s module docs for why both
///   are needed.
/// - `signature`: the DBB's signature over `blob`.
/// - `w`: the secret witnessed ElGamal encryption randomizer.
#[allow(clippy::too_many_arguments)]
pub fn verify_ballot_cast<F: BigPrimeField>(
    eddsa: &EddsaChip<F>,
    ristretto: &RistrettoChip<F>,
    sha512_chips: &Sha512Chips<F>,
    ctx: &mut Context<F>,
    dbb_pubkey: &PublicKey<F>,
    message_point: &halo2_ed25519::ristretto::RistrettoPoint<F>,
    election_pubkey: &halo2_ed25519::ristretto::RistrettoPoint<F>,
    blob_native: &[u8; BLOB_LEN],
    signature: &Signature<F>,
    w: &Scalar<F>,
) -> (AssignedValue<F>, [AssignedValue<F>; 8]) {
    let gate = eddsa.edwards.field_chip.gate();

    // Witness the blob once; both the signature check and ciphertext
    // extraction operate on these same cells.
    let blob: [AssignedValue<F>; BLOB_LEN] =
        std::array::from_fn(|i| ctx.load_witness(F::from(blob_native[i] as u64)));

    // EddsaChip::verify_over_message needs a fixed MAX_APP_MESSAGE_LEN-sized
    // buffer; embed the real (shorter) blob at the front and pad the rest
    // with zeros, with msg_len telling the SHA-512 gadget where the real
    // content ends -- same pattern `hash_var_len`'s callers already use.
    let zero = ctx.load_zero();
    let mut padded_message = [zero; MAX_APP_MESSAGE_LEN];
    padded_message[..BLOB_LEN].copy_from_slice(&blob);
    let msg_len = ctx.load_witness(F::from(BLOB_LEN as u64));

    let sig_valid =
        eddsa.verify_over_message(ctx, sha512_chips, dbb_pubkey, signature, &padded_message, msg_len);

    // Extract v_b and check v_b = m + w*pk.
    let v_b = cast_blob::extract_ciphertext(ristretto, ctx, blob_native, &blob);
    let w_bits = ristretto.edwards.scalar_to_bits(ctx, w.inner().limbs());
    let w_pk = ristretto.scalar_multiply(ctx, election_pubkey, &w_bits);
    let expected_v_b = ristretto.add(ctx, &w_pk, message_point);
    let relation_valid = ristretto.equals(ctx, &expected_v_b, &v_b);

    let valid = gate.and(ctx, sig_valid, relation_valid);

    // Nullifier: SHA-512 of w's packed bytes. Binds redemption to knowledge
    // of this specific w (and thus this specific ciphertext, since w is
    // exactly the value satisfying the relation above) without revealing
    // it -- reuses the existing SHA-512 gadget, not a new hash primitive.
    // Returned as the 8 packed 64-bit digest words `hash_var_len` itself
    // produces (the same representation `digest_to_scalar` consumes
    // elsewhere in halo2-ed25519), not unpacked into individual bytes --
    // nothing downstream needs byte granularity.
    let w_bytes = scalar_to_bytes(gate, ctx, w.inner().limbs(), eddsa.edwards.limb_bits());
    let mut nullifier_input = [zero; halo2_ed25519::sha512::variable::MAX_MESSAGE_LEN];
    nullifier_input[..32].copy_from_slice(&w_bytes);
    let nullifier_len = ctx.load_witness(F::from(32u64));
    let nullifier = hash_var_len(sha512_chips, ctx, &nullifier_input, nullifier_len);

    (valid, nullifier)
}
