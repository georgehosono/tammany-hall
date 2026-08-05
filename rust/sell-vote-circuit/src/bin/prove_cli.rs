//! Proves the fixed demo ballot-cast bundle entirely locally, no server
//! needed -- demonstrates that server-side proving (the demo's actual
//! setup, see `services`' `/prove` route) is a deployment choice, not a
//! hard requirement: this binary calls the exact same
//! `sell_vote_circuit::prove::{setup, prove}` the server does, just
//! once-and-exit instead of long-lived. Replaces the old `bin/gen_calldata`
//! (same underlying real proof, now via the shared library instead of
//! duplicating its own keygen/proving code).
//!
//! Run with: cargo run --release --bin prove_cli
//! Or: cargo run --release --bin prove_cli -- --output test/fixtures/calldata.hex

use std::path::PathBuf;

use clap::Parser;

use sell_vote_circuit::demo_witness::{build_demo_bundle, demo_election_params};
use sell_vote_circuit::deploy::BallotCastWitness;
use sell_vote_circuit::prove::{prove, setup};

#[derive(Parser)]
#[command(about = "Prove the demo ballot-cast bundle locally and print/write the resulting BallotPayout.claimPayout calldata.")]
struct Args {
    /// Write calldata as raw hex (no `0x` prefix, matching
    /// `contracts/test/fixtures/calldata.hex`'s format) to this file
    /// instead of printing it to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

fn main() {
    let args = Args::parse();

    let election = demo_election_params();

    println!("Running local setup (SRS load + keygen)...");
    let ctx = setup(&election);

    let bundle = build_demo_bundle(&election);
    let witness = BallotCastWitness::from(&bundle);

    println!("Generating a real proof...");
    let (_nullifier, calldata) = prove(&ctx, &witness);
    // `calldata`'s first 32 bytes are exactly the nullifier's big-endian
    // EVM encoding (see `prove()`'s docs: `[nullifier][proof bytes]`), so
    // slicing it prints the same bytes `claimPayout(nullifier, ...)`
    // actually gets -- more useful than `Fr`'s internal Montgomery-form
    // `Debug` output.
    println!("nullifier = 0x{}", hex::encode(&calldata[..32]));

    let hex_calldata = hex::encode(&calldata);
    match args.output {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, &hex_calldata).unwrap();
            println!("Wrote {}", path.display());
        }
        None => {
            println!("calldata = 0x{hex_calldata}");
        }
    }
}
