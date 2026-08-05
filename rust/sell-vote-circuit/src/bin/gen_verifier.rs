//! Generates the verifier's Solidity source (`snark-verifier`'s EVM loader,
//! source only -- no `solc` call) and nothing else. Only needs the fixed
//! demo [`ElectionParams`][sell_vote_circuit::demo_witness::ElectionParams]
//! -- the values `sell_vote_circuit::deploy::populate_circuit` bakes as
//! circuit *constants* -- not a witness: a verifying key depends only on
//! the circuit's structure and those baked constants, never on the
//! (per-proof, private) signature/blob/randomizer data. `bin/prove_cli`
//! and `services`' `/prove` route (both via `crate::prove`) are what need
//! a real witness to produce a real proof; see `demo_witness.rs` for why
//! they must use these exact same `ElectionParams`.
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
use sell_vote_circuit::demo_witness::{demo_election_params, keygen_only_witness};
use sell_vote_circuit::deploy::build_keygen_circuit;
use snark_verifier_sdk::SHPLONK;
use snark_verifier_sdk::evm::gen_evm_verifier_sol_code;
use votesecure::elections::string_to_election_hash;

/// `services/src/main.rs`'s `MANIFEST` constant -- the string its
/// `election_hash` is derived from. Duplicated here (rather than a shared
/// constant) purely to print the same value for
/// `contracts/script/Deploy.s.sol`'s `ELECTION_HASH`; the hash itself is a
/// pure function of this literal, so keeping the two in sync just means
/// keeping this comment in sync with `services`', not any runtime coupling.
const ELECTION_MANIFEST: &str = "general-2026";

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
    // `ElectionHash` is 64 bytes (`CryptographyContext`'s `Hasher` is
    // SHA3-512), not 32 -- doesn't fit `BallotPayout`'s `bytes32
    // electionHash` directly. Printed here as two `bytes32` halves so
    // `Deploy.s.sol` can compute `keccak256(abi.encodePacked(hi, lo))` as
    // an informational fingerprint of the real value instead (see that
    // file's comment on `ELECTION_HASH`).
    let real_election_hash = string_to_election_hash(ELECTION_MANIFEST);
    let (hash_hi, hash_lo) = real_election_hash.split_at(32);
    println!(
        "  electionHash: real value = 0x{} (string_to_election_hash({ELECTION_MANIFEST:?}), 64 bytes)",
        hex::encode(real_election_hash)
    );
    println!("    ELECTION_HASH_HI = 0x{}", hex::encode(hash_hi));
    println!("    ELECTION_HASH_LO = 0x{}", hex::encode(hash_lo));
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
