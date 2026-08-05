//! Generates a real proof's calldata for `contracts/test/Halo2Verifier.t.sol`
//! to verify. Separate from `bin/gen_verifier` since producing calldata
//! needs a real witness (a real signature, ciphertext, randomizer) while
//! generating the verifier contract needs only the circuit's structure --
//! see that binary's docs. Independently runs its own keygen pass (using
//! the same fixed `ElectionParams` `gen_verifier` uses) rather than reading
//! anything back from it: halo2 keygen is deterministic given the same
//! circuit code, k/lookup_bits, SRS, and baked-constant values, so this
//! binary's verifying key comes out identical to `gen_verifier`'s without
//! needing any file-based handoff between the two.
//!
//! Run with: cargo run --release --bin gen_calldata

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use halo2_ed25519::halo2_base::halo2_proofs::{
    halo2curves::bn256::Bn256,
    plonk::{keygen_pk, keygen_vk},
    poly::{commitment::Params, kzg::commitment::ParamsKZG},
};
use sell_vote_circuit::deploy::{build_keygen_circuit, build_prover_circuit, BallotCastWitness};
use sell_vote_circuit::demo_witness::{build_demo_bundle, demo_election_params};
use snark_verifier_sdk::{evm::{gen_evm_proof_shplonk, write_calldata}, CircuitExt};

const K: u32 = 20;
const LOOKUP_BITS: usize = 19;

/// See `bin/gen_verifier`'s copy of this function for why a direct path
/// read (rather than `halo2_base::utils::fs::gen_srs`/`read_params`, which
/// resolve relative to the process cwd) is needed under `cargo run`.
fn read_params(manifest_dir: &Path, k: u32) -> ParamsKZG<Bn256> {
    let path = manifest_dir.join("params").join(format!("kzg_bn254_{k}.srs"));
    let file = File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    ParamsKZG::<Bn256>::read(&mut BufReader::new(file)).unwrap()
}

fn main() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let contracts_dir = manifest_dir.join("../../contracts");
    let calldata_path = contracts_dir.join("test/fixtures/calldata.hex");

    let election = demo_election_params();
    let bundle = build_demo_bundle(&election);
    let witness = BallotCastWitness::from(&bundle);

    let (keygen_circuit, config_params) = build_keygen_circuit(K, LOOKUP_BITS, &witness);

    let params = read_params(manifest_dir, K);
    let vk = keygen_vk(&params, &keygen_circuit).unwrap();
    let pk = keygen_pk(&params, vk, &keygen_circuit).unwrap();
    // Must come after keygen_vk/keygen_pk: those are what actually run
    // `synthesize` (via the floor planner) and populate the break points --
    // calling this before them panics with "break points not set".
    let break_points = keygen_circuit.break_points();

    println!("Generating a real proof for the calldata fixture...");
    let prover_circuit = build_prover_circuit(config_params, break_points, &witness);
    let instances = prover_circuit.instances();
    let proof = gen_evm_proof_shplonk(&params, &pk, prover_circuit, instances.clone());

    std::fs::create_dir_all(calldata_path.parent().unwrap()).unwrap();
    write_calldata(&instances, &proof, &calldata_path).unwrap();
    println!("Wrote {}", calldata_path.display());
}
