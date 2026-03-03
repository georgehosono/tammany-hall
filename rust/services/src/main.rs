mod authentication_service;
mod digital_ballot_box;
mod election_authority;

use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use votesecure::{
    cryptography::{Context, CryptographyContext, SigningKey, generate_election_keypair},
    elections::string_to_election_hash,
};

const MANIFEST: &str = "general-2026";

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "services=debug,tower_http=debug".into()),
        ))
        .with(tracing_subscriber::fmt::layer())
        .init();

    // --- Generate shared election keys ---
    let election_hash = string_to_election_hash(MANIFEST);
    let election_keypair = generate_election_keypair(MANIFEST.as_bytes())
        .expect("failed to generate election keypair");
    let election_public_key = election_keypair.pkey;

    let mut rng = CryptographyContext::get_rng();
    let eas_signing_key = SigningKey::generate(&mut rng);
    let eas_verifying_key = eas_signing_key.verifying_key();
    let dbb_signing_key = SigningKey::generate(&mut rng);
    let dbb_verifying_key = dbb_signing_key.verifying_key();

    // --- Service URLs (override via env for multi-host deployments) ---
    let as_url = std::env::var("AS_URL").unwrap_or_else(|_| "http://localhost:3002".into());
    let dbb_url = std::env::var("DBB_URL").unwrap_or_else(|_| "http://localhost:3003".into());

    let eas_port: u16 = std::env::var("EAS_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3001);
    let as_port: u16 = std::env::var("AS_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3002);
    let dbb_port: u16 = std::env::var("DBB_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3003);

    tracing::info!("Starting EAS on :{eas_port}, AS on :{as_port}, DBB on :{dbb_port}");

    let eas = tokio::spawn(election_authority::serve(
        election_hash,
        eas_signing_key,
        eas_verifying_key,
        dbb_verifying_key,
        election_public_key.clone(),
        as_url,
        dbb_url,
        eas_port,
    ));

    let auth_svc = tokio::spawn(authentication_service::serve(as_port));

    let dbb = tokio::spawn(digital_ballot_box::serve(
        election_hash,
        dbb_signing_key,
        dbb_verifying_key,
        eas_verifying_key,
        election_public_key,
        dbb_port,
    ));

    let _ = tokio::join!(eas, auth_svc, dbb);
}
