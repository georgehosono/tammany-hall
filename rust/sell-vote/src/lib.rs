#[cfg(not(target_os = "solana"))]
pub mod prover;
pub mod solana_group;
pub mod solana_scalar;
pub mod solana_verifier;
