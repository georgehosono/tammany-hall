//! Proves the fixed demo ballot-cast bundle entirely locally, no server
//! needed -- demonstrates that server-side proving (the demo's actual
//! setup, see `services`' `/prove` route) is a deployment choice, not a
//! hard requirement: this binary calls the exact same
//! `sell_vote::arkworks_prove::{setup, prove_to_output}` the server does,
//! just once-and-exit instead of long-lived.
//!
//! Run with: cargo run --release --bin prove_cli
//! Or: cargo run --release --bin prove_cli -- --output test/fixtures/calldata.json

use std::path::PathBuf;

use clap::Parser;

use sell_vote::arkworks_circuit::BallotCastWitness;
use sell_vote::arkworks_prove::{load, prove_to_output};
use sell_vote::demo_witness::{build_demo_bundle, demo_election_params};

#[derive(Parser)]
#[command(about = "Prove the demo ballot-cast bundle locally and print/write the resulting BallotPayout.claimPayout arguments as JSON.")]
struct Args {
    /// Write `{nullifier, a, b, c}` as JSON (matching
    /// `contracts/test/fixtures/calldata.json`'s format) to this file
    /// instead of printing it to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

fn main() {
    let args = Args::parse();

    let election = demo_election_params();

    println!("Loading the persisted proving key (run bin/gen_groth16_verifier first if this fails)...");
    let ctx = load("demo");

    let bundle = build_demo_bundle(&election);
    let witness = BallotCastWitness::from(&bundle);

    println!("Generating a real proof (~1 minute)...");
    let output = prove_to_output(&ctx, &witness).expect("demo bundle should always satisfy the relation");
    println!("nullifier = {}", output.nullifier);

    let json = serde_json::to_string_pretty(&output).unwrap();
    match args.output {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, &json).unwrap();
            println!("Wrote {}", path.display());
        }
        None => {
            println!("{json}");
        }
    }
}
