//! Runs the one real Groth16 `setup` for the fixed demo election params
//! (key `"demo"`, used by `prove_cli` and the Solidity test fixtures) and
//! persists its proving key -- `arkworks_prove::load("demo")` reads it back.
//!
//! Unlike before this crate supported real per-candidate elections,
//! `Groth16Verifier.sol` no longer needs regenerating: its verifying key is
//! now a constructor argument (see that contract's docs), not a hardcoded
//! compile-time constant, so this binary only needs to run setup and print
//! the resulting values -- `contracts/src/DemoVerifyingKey.sol` already has
//! the demo circuit's verifying key hardcoded (it doesn't change unless the
//! circuit itself does). A real candidate's verifying key instead comes
//! from `prover_server`'s `POST /setup`, which runs the same `setup`
//! function against that candidate's real `ElectionParams`
//! (`election_params.rs`).
//!
//! Run with: cargo run --release --bin gen_groth16_verifier

use sell_vote::arkworks_prove::{pk_verifying_key, setup, vk_solidity_constants};
use sell_vote::demo_witness::demo_election_params;
use votesecure::elections::string_to_election_hash;

const ELECTION_MANIFEST: &str = "general-2026";

fn main() {
    let election = demo_election_params();
    println!("ElectionParams (for contracts/script/Deploy.s.sol's BallotPayout constructor args):");
    println!("  dbbVerifyingKey = 0x{}", hex::encode(election.dbb_verifying_key_bytes()));
    println!("  acceptedMessage = 0x{}", hex::encode(election.message_bytes()));
    let real_election_hash = string_to_election_hash(ELECTION_MANIFEST);
    let (hash_hi, hash_lo) = real_election_hash.split_at(32);
    println!(
        "  electionHash: real value = 0x{} (string_to_election_hash({ELECTION_MANIFEST:?}), 64 bytes)",
        hex::encode(real_election_hash)
    );
    println!("    ELECTION_HASH_HI = 0x{}", hex::encode(hash_hi));
    println!("    ELECTION_HASH_LO = 0x{}", hex::encode(hash_lo));

    println!("Running real Groth16 setup (this takes ~2-3 minutes for this circuit)...");
    let ctx = setup(&election, "demo");
    let vk = pk_verifying_key(&ctx);

    println!("Verifying key (should match contracts/src/DemoVerifyingKey.sol exactly):");
    for (name, value) in vk_solidity_constants(vk) {
        println!("  {name} = {value}");
    }
}
