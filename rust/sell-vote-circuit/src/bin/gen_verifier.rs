//! Generates the verifier's Solidity source (`snark-verifier`'s EVM loader,
//! source only -- no `solc` call) and nothing else. Only needs the fixed
//! demo [`ElectionParams`][sell_vote_circuit::demo_witness::ElectionParams]
//! -- the values `sell_vote_circuit::deploy::populate_circuit` bakes as
//! circuit *constants* -- not a witness: a verifying key depends only on
//! the circuit's structure and those baked constants, never on the
//! (per-proof, private) signature/blob/randomizer data. `bin/gen_calldata`
//! is the separate binary that needs a real witness to produce a real
//! proof; see that file for why it must use these exact same
//! `ElectionParams`.
//!
//! Run with: cargo run --release --bin gen_verifier

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use halo2_ed25519::halo2_base::halo2_proofs::{
    halo2curves::bn256::Bn256,
    plonk::{keygen_pk, keygen_vk},
    poly::{commitment::Params, kzg::commitment::ParamsKZG},
};
use sell_vote_circuit::cast_blob::{BLOB_LEN, V_B_OFFSET};
use sell_vote_circuit::demo_witness::{ElectionParams, demo_election_params};
use sell_vote_circuit::deploy::{BallotCastWitness, build_keygen_circuit};
use snark_verifier_sdk::SHPLONK;
use snark_verifier_sdk::evm::gen_evm_verifier_sol_code;

const K: u32 = 20;
const LOOKUP_BITS: usize = 19;

/// Reads the real bundled SRS directly by path (mirrors
/// `halo2_base::utils::fs::read_params`, which instead resolves relative
/// to `$PARAMS_DIR`/`./params` -- i.e. the *process* cwd. Unlike
/// `cargo test`, `cargo run` does not set the cwd to the package
/// directory, so that env/cwd-based lookup silently misses the real
/// bundled SRS when run from the workspace root and falls back to
/// generating a fresh, insecure one instead. Reading by an explicit path
/// derived from `CARGO_MANIFEST_DIR` sidesteps that regardless of cwd,
/// with no `unsafe` env mutation needed.
fn read_params(manifest_dir: &Path, k: u32) -> ParamsKZG<Bn256> {
    let path = manifest_dir
        .join("params")
        .join(format!("kzg_bn254_{k}.srs"));
    let file = File::open(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    ParamsKZG::<Bn256>::read(&mut BufReader::new(file)).unwrap()
}

/// A `BallotCastWitness` whose baked-*constant* fields (verifying key,
/// message, election key) are the real, shared `ElectionParams` -- these
/// determine the verifying key and so must match `bin/gen_calldata` exactly
/// -- and whose truly-*witnessed* fields (signature, blob, randomizer) are
/// inert filler: keygen only runs the circuit's witness-generation code to
/// learn its shape, it never checks constraint satisfaction (that only
/// happens at proving time, which this binary never does), so these values
/// are irrelevant to the resulting verifying key. They still have to be
/// bytes the circuit's Rust-level decoding won't panic on, though (e.g. a
/// signature's `r` component must decode as a valid curve point) -- reusing
/// already-valid points from `election` sidesteps needing to construct new
/// ones just for this.
fn keygen_only_witness(election: &ElectionParams) -> BallotCastWitness {
    let mut dbb_signature_bytes = [0u8; 64];
    dbb_signature_bytes[..32].copy_from_slice(&election.dbb_verifying_key_bytes());
    dbb_signature_bytes[32] = 1; // s = 1, a trivially valid scalar

    let mut blob = [0u8; BLOB_LEN];
    blob[V_B_OFFSET..V_B_OFFSET + 32].copy_from_slice(&election.election_pubkey_bytes());

    let mut w_bytes = [0u8; 32];
    w_bytes[0] = 1;

    BallotCastWitness {
        dbb_verifying_key_bytes: election.dbb_verifying_key_bytes(),
        dbb_signature_bytes,
        message_bytes: election.message_bytes(),
        election_pubkey_bytes: election.election_pubkey_bytes(),
        blob,
        w_bytes,
    }
}

fn main() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let contracts_dir = manifest_dir.join("../../contracts");
    let sol_path = contracts_dir.join("src/Halo2Verifier.sol");

    let election = demo_election_params();
    println!("ElectionParams (for contracts/script/Deploy.s.sol's BallotPayout constructor args):");
    println!(
        "  dbbVerifyingKey = 0x{}",
        hex::encode(election.dbb_verifying_key_bytes())
    );
    println!(
        "  acceptedMessage = 0x{}",
        hex::encode(election.message_bytes())
    );
    let witness = keygen_only_witness(&election);

    let (keygen_circuit, _config_params) = build_keygen_circuit(K, LOOKUP_BITS, &witness);

    let params = read_params(manifest_dir, K);
    let vk = keygen_vk(&params, &keygen_circuit).unwrap();
    let pk = keygen_pk(&params, vk, &keygen_circuit).unwrap();

    println!("Generating verifier Solidity source...");
    let sol_code = gen_evm_verifier_sol_code::<sell_vote_circuit::deploy::BallotCastCircuit, SHPLONK>(
        &params,
        pk.get_vk(),
        vec![1],
    );
    // snark-verifier hardcodes an exact `pragma solidity 0.8.19;` (see
    // snark-verifier-0.2.6/src/loader/evm/code.rs) -- an exact pin, not a
    // range, which forge/solc enforce as a hard error against any other
    // compiler version. Loosened to a caret range here so `foundry.toml`'s
    // `solc =` stays the actual source of truth for which 0.8.x version
    // this project builds with, rather than every regeneration silently
    // re-pinning to 0.8.19 specifically.
    let sol_code = sol_code.replacen("pragma solidity 0.8.19;", "pragma solidity ^0.8.19;", 1);
    std::fs::create_dir_all(sol_path.parent().unwrap()).unwrap();
    std::fs::write(&sol_path, sol_code).unwrap();
    println!("Wrote {}", sol_path.display());
}
