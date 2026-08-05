//! Wraps `verify_ballot_cast` into a concrete, deployable circuit: a
//! `snark_verifier_sdk::CircuitExt` implementation whose only public
//! instance is the nullifier, with `dbb_pubkey`/`message`/`election_pubkey`
//! baked in as circuit constants (this demo's scoping choice -- see the
//! plan for why: a production deployment reusable across elections would
//! promote those three points to public instances instead, at the cost of
//! 18 more native-field instance values for their non-native limbs).

use halo2_ed25519::halo2_base::{
    gates::{circuit::CircuitBuilderStage, flex_gate::MultiPhaseThreadBreakPoints, GateInstructions, RangeInstructions},
    halo2_proofs::{
        circuit::{Layouter, SimpleFloorPlanner},
        halo2curves::{
            bn256::Fr,
            ed25519::Fq,
            ff::{Field, PrimeField},
        },
        plonk::{Circuit, ConstraintSystem, Error},
    },
    utils::BigPrimeField,
    Context,
};
use halo2_ed25519::halo2_ecc::{ecc::EcPoint, fields::FieldChip};
use halo2_ed25519::{
    circuit::{Sha512CircuitBuilder, Sha512CircuitParams, Sha512Config, SPREAD_MAX_BITS},
    ecc::{curve_d, EdwardsChip, Ed25519Point, FqChip, FrChip},
    eddsa::{EddsaChip, PublicKey, Signature},
    ristretto::{ristretto_decode, RistrettoChip, RistrettoPoint},
    sha512::Sha512Chips,
    spread::{extract::ExtractChip, SpreadChip},
};
use snark_verifier_sdk::CircuitExt;

use crate::{cast_blob::BLOB_LEN, verify};

const LIMB_BITS: usize = 88;
const NUM_LIMBS: usize = 3;

/// The witness this circuit needs, as plain native bytes -- the production
/// counterpart of `tests/common::TestBundle`, which stays test-only since
/// it depends on `votesecure` construction helpers this crate's non-test
/// code shouldn't need to know about.
pub struct BallotCastWitness {
    pub dbb_verifying_key_bytes: [u8; 32],
    pub dbb_signature_bytes: [u8; 64],
    pub message_bytes: [u8; 32],
    pub election_pubkey_bytes: [u8; 32],
    pub blob: [u8; BLOB_LEN],
    pub w_bytes: [u8; 32],
}

/// Native (off-circuit) ed25519 point decompression -- mirrors
/// `EdwardsChip::decompress_point`'s own native math exactly, duplicated
/// here (rather than factored out of `halo2-ed25519`) because that crate
/// only exposes the in-circuit version; `ristretto_decode` is already
/// public there and reused directly below for the two ristretto points.
fn ed25519_native_decode(bytes: [u8; 32]) -> (Fq, Fq) {
    let sign = (bytes[31] >> 7) == 1;
    let mut masked = bytes;
    masked[31] &= 0x7f;
    let y = Fq::from_repr(masked).expect("invalid compressed point encoding");
    let y2 = y.square();
    let num = y2 - Fq::ONE;
    let denom = Fq::ONE + curve_d() * y2;
    let x2 = num * denom.invert().expect("denominator is 0 iff y is not a valid curve y-coordinate");
    let mut x = x2.sqrt().expect("y is not the y-coordinate of any ed25519 point");
    if bool::from(x.is_odd()) != sign {
        x = -x;
    }
    (x, y)
}

fn assign_constant_ed25519_point<F: BigPrimeField>(
    edwards: &EdwardsChip<F>,
    ctx: &mut Context<F>,
    bytes: [u8; 32],
) -> Ed25519Point<F> {
    let (x, y) = ed25519_native_decode(bytes);
    let x_a = edwards.field_chip.load_constant(ctx, x);
    let y_a = edwards.field_chip.load_constant(ctx, y);
    EcPoint::new(x_a, y_a)
}

fn assign_constant_ristretto_point<F: BigPrimeField>(
    ristretto: &RistrettoChip<F>,
    ctx: &mut Context<F>,
    bytes: [u8; 32],
) -> RistrettoPoint<F> {
    let (x, y) = ristretto_decode(bytes);
    let field_chip = ristretto.edwards.field_chip;
    let x_a = field_chip.load_constant(ctx, x);
    let y_a = field_chip.load_constant(ctx, y);
    RistrettoPoint { inner: EcPoint::new(x_a, y_a) }
}

/// Populates `builder` with the ballot-cast circuit logic and returns the
/// nullifier's native value. Shared between the Keygen-stage and
/// Prover-stage builds (same shape, different witness-generation mode --
/// the two-pass sizing pattern this codebase already uses throughout,
/// e.g. `halo2-ed25519/tests/perf.rs`'s `sha512_bench`).
fn populate_circuit(builder: &mut Sha512CircuitBuilder<Fr>, witness: &BallotCastWitness) -> Fr {
    let range = builder.base.range_chip();
    let gate = range.gate();
    let spread = SpreadChip::new(gate, &range, builder.spread_manager.clone(), SPREAD_MAX_BITS);
    let extract = ExtractChip::new(gate, builder.extract_manager.clone(), SPREAD_MAX_BITS);
    let sha512_chips = Sha512Chips { gate, range: &range, spread: &spread, extract: &extract };
    let ctx = builder.base.main(0);

    let fq_chip = FqChip::new(&range, LIMB_BITS, NUM_LIMBS);
    let fr_chip = FrChip::new(&range, LIMB_BITS, NUM_LIMBS);
    let edwards = EdwardsChip::new(&fq_chip, ctx);
    let ristretto = RistrettoChip::new(edwards, ctx);
    let edwards2 = EdwardsChip::new(&fq_chip, ctx);
    let eddsa = EddsaChip::new(edwards2, &fr_chip);

    // Baked in as constants -- see module docs for why.
    let dbb_pubkey = PublicKey {
        point: assign_constant_ed25519_point(&eddsa.edwards, ctx, witness.dbb_verifying_key_bytes),
    };
    let message_point = assign_constant_ristretto_point(&ristretto, ctx, witness.message_bytes);
    let election_pubkey =
        assign_constant_ristretto_point(&ristretto, ctx, witness.election_pubkey_bytes);

    // Witnessed per-proof.
    let signature = Signature::assign(&eddsa.edwards, &fr_chip, ctx, witness.dbb_signature_bytes);
    let w_scalar = halo2_ed25519::halo2_base::halo2_proofs::halo2curves::ed25519::Fr::from_repr(
        witness.w_bytes,
    )
    .expect("valid scalar");
    let w = fr_chip.load_private_reduced(ctx, w_scalar);

    let mut poseidon = verify::new_poseidon_hasher();
    poseidon.initialize_consts(ctx, gate);

    let (valid, nullifier) = verify::verify_ballot_cast(
        &eddsa,
        &ristretto,
        &sha512_chips,
        &poseidon,
        ctx,
        &dbb_pubkey,
        &message_point,
        &election_pubkey,
        &witness.blob,
        &signature,
        &w,
    );
    // Only a genuinely-valid witness can produce a proof at all -- same
    // idiom `EddsaChip::assert_valid` already uses -- rather than exposing
    // `valid` as a separate public instance to check.
    gate.assert_is_const(ctx, &valid, &Fr::ONE);

    builder.base.set_instance_columns(1);
    builder.base.assigned_instances[0].push(nullifier);

    *nullifier.value()
}

/// A concrete, deployable circuit for one election/sale (its DBB pubkey,
/// message, and election pubkey are fixed at build time). Wraps
/// `Sha512CircuitBuilder` -- Rust's orphan rule forbids implementing the
/// SDK's foreign `CircuitExt` directly on that type from this separate
/// crate, so a newtype is required; every `Circuit` method below just
/// forwards to `inner`, no new circuit logic.
pub struct BallotCastCircuit {
    inner: Sha512CircuitBuilder<Fr>,
    nullifier: Fr,
}

impl BallotCastCircuit {
    pub fn break_points(&self) -> MultiPhaseThreadBreakPoints {
        self.inner.base.break_points()
    }
}

impl Circuit<Fr> for BallotCastCircuit {
    type Config = Sha512Config<Fr>;
    type FloorPlanner = SimpleFloorPlanner;
    type Params = Sha512CircuitParams;

    fn params(&self) -> Self::Params {
        self.inner.params()
    }

    fn without_witnesses(&self) -> Self {
        unimplemented!()
    }

    fn configure_with_params(meta: &mut ConstraintSystem<Fr>, params: Self::Params) -> Self::Config {
        Sha512CircuitBuilder::configure_with_params(meta, params)
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
        Sha512CircuitBuilder::configure(meta)
    }

    fn synthesize(&self, config: Self::Config, layouter: impl Layouter<Fr>) -> Result<(), Error> {
        self.inner.synthesize(config, layouter)
    }
}

impl CircuitExt<Fr> for BallotCastCircuit {
    fn num_instance(&self) -> Vec<usize> {
        vec![1]
    }

    fn instances(&self) -> Vec<Vec<Fr>> {
        vec![vec![self.nullifier]]
    }
}

/// Builds the Keygen-stage circuit and sizes it -- mirrors
/// `Sha512CircuitBuilder::from_stage(Keygen)` + `calculate_params`, same
/// two-pass pattern used throughout this codebase.
pub fn build_keygen_circuit(
    k: u32,
    lookup_bits: usize,
    witness: &BallotCastWitness,
) -> (BallotCastCircuit, Sha512CircuitParams) {
    let mut builder = Sha512CircuitBuilder::<Fr>::from_stage(CircuitBuilderStage::Keygen);
    builder.base.set_k(k as usize);
    builder.base.set_lookup_bits(lookup_bits);
    let nullifier = populate_circuit(&mut builder, witness);
    let config_params = builder.calculate_params(Some(9));
    (BallotCastCircuit { inner: builder, nullifier }, config_params)
}

/// Builds the Prover-stage circuit from a previous Keygen pass's params and
/// break points -- mirrors `Sha512CircuitBuilder::prover`.
pub fn build_prover_circuit(
    config_params: Sha512CircuitParams,
    break_points: MultiPhaseThreadBreakPoints,
    witness: &BallotCastWitness,
) -> BallotCastCircuit {
    let mut builder = Sha512CircuitBuilder::<Fr>::prover(config_params, break_points);
    let nullifier = populate_circuit(&mut builder, witness);
    BallotCastCircuit { inner: builder, nullifier }
}
