//! Shared proving library: real SRS load + keygen (`setup`, expensive,
//! do once) and real per-witness proof generation (`prove`, the actual
//! per-request/per-invocation work). Used by both `bin/prove_cli` (calls
//! both once, then exits) and `services`' `/prove` route (calls `setup`
//! once at server startup, `prove` on every request) -- splitting them
//! avoids redoing the ~10-20s keygen step on every proof, which would be
//! pure waste since `ElectionParams` are fixed for this demo and keygen
//! doesn't depend on the (per-proof, private) witness at all.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use halo2_ed25519::circuit::Sha512CircuitParams;
use halo2_ed25519::halo2_base::gates::flex_gate::MultiPhaseThreadBreakPoints;
use halo2_ed25519::halo2_base::halo2_proofs::{
    halo2curves::bn256::{Bn256, Fr, G1Affine},
    plonk::{keygen_pk, keygen_vk, ProvingKey},
    poly::{commitment::Params, kzg::commitment::ParamsKZG},
};
use snark_verifier_sdk::{
    evm::{encode_calldata, gen_evm_proof_shplonk},
    CircuitExt,
};

use crate::deploy::{build_keygen_circuit, build_prover_circuit, BallotCastWitness};
use crate::demo_witness::ElectionParams;

const K: u32 = 20;
const LOOKUP_BITS: usize = 19;

/// Reads the real bundled SRS directly by path rather than
/// `halo2_base::utils::fs::read_params`/`gen_srs` (which resolve relative
/// to the *process* cwd, not the crate root) -- both `cargo run` and a
/// long-lived server process can be started from anywhere, so an
/// explicit path derived from `CARGO_MANIFEST_DIR` is the only reliable
/// option (same reasoning as `bin/gen_verifier`/the old `bin/gen_calldata`).
fn read_params(k: u32) -> ParamsKZG<Bn256> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("params").join(format!("kzg_bn254_{k}.srs"));
    let file = File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    ParamsKZG::<Bn256>::read(&mut BufReader::new(file)).unwrap()
}

/// Everything needed to prove, minus the per-proof witness: the real SRS
/// plus a real proving key, both derived once from `ElectionParams` (which
/// determine the circuit's baked-in constants, and so the verifying key)
/// and the circuit's fixed shape. Expensive to build (~10-20s), cheap to
/// reuse across any number of [`prove`] calls.
pub struct ProvingContext {
    params: ParamsKZG<Bn256>,
    pk: ProvingKey<G1Affine>,
    config_params: Sha512CircuitParams,
    break_points: MultiPhaseThreadBreakPoints,
}

/// Real SRS load + `keygen_vk` + `keygen_pk`. Uses
/// [`demo_witness::keygen_only_witness`][crate::demo_witness::keygen_only_witness]
/// (baked-constant fields from `election`, inert-but-valid filler for the
/// truly-witnessed fields, which don't affect the resulting verifying key
/// at all -- also used by `bin/gen_verifier`) since this only needs to
/// learn the circuit's shape and constants, not prove anything.
pub fn setup(election: &ElectionParams) -> ProvingContext {
    let witness = crate::demo_witness::keygen_only_witness(election);
    let (keygen_circuit, config_params) = build_keygen_circuit(K, LOOKUP_BITS, &witness);

    let params = read_params(K);
    let vk = keygen_vk(&params, &keygen_circuit).unwrap();
    let pk = keygen_pk(&params, vk, &keygen_circuit).unwrap();
    // Must come after keygen_vk/keygen_pk: those are what actually run
    // `synthesize` (via the floor planner) and populate the break points --
    // calling this before them panics with "break points not set".
    let break_points = keygen_circuit.break_points();

    ProvingContext { params, pk, config_params, break_points }
}

/// The actual per-proof work: build the prover-stage circuit from a real
/// witness, generate a real KZG proof, return the nullifier and the raw
/// EVM calldata bytes (`[nullifier: 32 bytes][proof bytes]`, matching
/// `Halo2Verifier`'s fallback layout). No file I/O here -- callers decide
/// what to do with the bytes.
pub fn prove(ctx: &ProvingContext, witness: &BallotCastWitness) -> (Fr, Vec<u8>) {
    let prover_circuit =
        build_prover_circuit(ctx.config_params.clone(), ctx.break_points.clone(), witness);
    let instances = prover_circuit.instances();
    let nullifier = instances[0][0];
    let proof = gen_evm_proof_shplonk(&ctx.params, &ctx.pk, prover_circuit, instances.clone());
    let calldata = encode_calldata(&instances, &proof);
    (nullifier, calldata)
}
