#[path = "../election.rs"]
mod election;

use election::Election;
use schemars::schema_for;

fn main() {
    let schema = schema_for!(Election);
    let json = serde_json::to_string_pretty(&schema).unwrap();

    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "schema/election.schema.json".to_string());

    if let Some(parent) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(parent).unwrap();
    }

    std::fs::write(&path, json).unwrap();
    eprintln!("Schema written to {path}");
}
