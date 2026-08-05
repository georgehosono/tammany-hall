//! Top-level circuit: verifies the DBB's ed25519 signature over a real
//! ballot-cast blob, extracts and checks the ElGamal ciphertext relation
//! `v_b = m + w*pk` (additive notation for `v_b = m * pk^w`) for a secret
//! witnessed randomizer `w`, and derives a nullifier from `w` so the same
//! knowledge can't be redeemed twice.

use halo2_ed25519::halo2_base::{
    gates::GateInstructions,
    poseidon::hasher::{spec::OptimizedPoseidonSpec, PoseidonHasher},
    utils::BigPrimeField,
    AssignedValue, Context,
};
use halo2_ed25519::halo2_ecc::fields::FieldChip;
use halo2_ed25519::{
    ecc::FrChip,
    eddsa::{EddsaChip, PublicKey, Signature, MAX_APP_MESSAGE_LEN},
    ristretto::{RistrettoChip, RistrettoPoint},
    sha512::Sha512Chips,
};

use crate::cast_blob::{self, BLOB_LEN};

/// Same alias `halo2_ed25519::eddsa` uses internally for `s`/`k` -- not
/// exported there, so re-declared here rather than changing that crate's
/// visibility for one type alias.
type Scalar<F> = <FrChip<'static, F> as FieldChip<F>>::ReducedFieldPoint;

/// Poseidon width/rate: the standard "128-bit security" BN254 parameters
/// (`R_F=8` full rounds, `R_P=57` partial rounds) used throughout the
/// halo2-lib ecosystem (e.g. `snark-verifier`'s own Poseidon tests use the
/// same numbers) -- a demo nullifier doesn't need a bespoke round-count
/// analysis on top of that.
pub const POSEIDON_T: usize = 3;
pub const POSEIDON_RATE: usize = 2;
const POSEIDON_R_F: usize = 8;
const POSEIDON_R_P: usize = 57;

/// Builds (but doesn't yet initialize -- that needs a `Context`, see
/// [`PoseidonHasher::initialize_consts`]) a hasher with the standard spec
/// above, so callers don't need to know `R_F`/`R_P` themselves.
pub fn new_poseidon_hasher<F: BigPrimeField>() -> PoseidonHasher<F, POSEIDON_T, POSEIDON_RATE> {
    let spec = OptimizedPoseidonSpec::new::<POSEIDON_R_F, POSEIDON_R_P, 0>();
    PoseidonHasher::new(spec)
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
/// - `poseidon`: an already-`initialize_consts`-ed hasher (see
///   [`new_poseidon_hasher`]) -- built and initialized once by the caller,
///   not per call, matching how `Sha512Chips`/`EddsaChip`/`RistrettoChip`
///   are already threaded through this codebase.
#[allow(clippy::too_many_arguments)]
pub fn verify_ballot_cast<F: BigPrimeField>(
    eddsa: &EddsaChip<F>,
    ristretto: &RistrettoChip<F>,
    sha512_chips: &Sha512Chips<F>,
    poseidon: &PoseidonHasher<F, POSEIDON_T, POSEIDON_RATE>,
    ctx: &mut Context<F>,
    dbb_pubkey: &PublicKey<F>,
    message_point: &RistrettoPoint<F>,
    election_pubkey: &RistrettoPoint<F>,
    blob_native: &[u8; BLOB_LEN],
    signature: &Signature<F>,
    w: &Scalar<F>,
) -> (AssignedValue<F>, AssignedValue<F>) {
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

    // Nullifier: Poseidon hash of w's limbs, natively over this circuit's
    // own field -- binds redemption to knowledge of this specific w (and
    // thus this specific ciphertext, since w is exactly the value
    // satisfying the relation above) without revealing it. Cheap: no
    // non-native arithmetic, unlike a second ristretto scalar
    // multiplication, and no SHA-512 spread-table gadget either.
    let nullifier = poseidon.hash_fix_len_array(ctx, gate, w.inner().limbs());

    (valid, nullifier)
}
