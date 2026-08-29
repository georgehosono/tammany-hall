//! Loads the demo's election parameters (including private keys) from a JSON
//! config file. The public keys are derived from these and served at
//! `GET /authority/election`.

use std::path::Path;

use serde::Deserialize;
use votesecure::cryptography::{
    BallotCheckKey, Context, CryptographyContext, ElectionKey, ElectionKeyPair, SigningKey,
    VDeserializable, pk_context,
};
use votesecure::elections::{ElectionHash, string_to_election_hash};
use vs_cryptography::traits::groups::CryptographicGroup;

#[derive(Deserialize)]
struct ConfigFile {
    election_id: String,
    /// 32-byte ed25519 seed, hex-encoded.
    dbb_signing_key_hex: String,
    /// 32-byte ed25519 seed, hex-encoded.
    eas_signing_key_hex: String,
    /// The Naor-Yung secret scalar `sk_b` (`pk_b = g^sk_b`), hex-encoded.
    /// `pk_a` is re-derived from `election_id`. Free to change -- nothing is
    /// pinned to it; `BallotPayout`'s deployer reads whatever's here. Fixed
    /// at `3` for the demo, for reproducibility.
    election_secret_scalar_hex: String,
}

#[derive(Debug, Clone)]
pub struct ElectionConfig {
    pub election_id: String,
    pub election_hash: ElectionHash,
    pub dbb_signing_key: SigningKey,
    pub eas_signing_key: SigningKey,
    pub election_public_key: ElectionKey,
}

fn decode_seed(field: &str, hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).unwrap_or_else(|e| panic!("{field}: invalid hex: {e}"));
    bytes
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("{field}: expected 32 bytes, got {}", v.len()))
}

pub fn load(path: &Path) -> ElectionConfig {
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let file: ConfigFile = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("{}: invalid election config: {e}", path.display()));

    let dbb_signing_key = SigningKey::from_bytes(&decode_seed(
        "dbb_signing_key_hex",
        &file.dbb_signing_key_hex,
    ));
    let eas_signing_key = SigningKey::from_bytes(&decode_seed(
        "eas_signing_key_hex",
        &file.eas_signing_key_hex,
    ));

    let scalar_bytes = hex::decode(&file.election_secret_scalar_hex)
        .unwrap_or_else(|e| panic!("election_secret_scalar_hex: invalid hex: {e}"));
    let sk_b = <CryptographyContext as Context>::Scalar::deser(&scalar_bytes)
        .unwrap_or_else(|e| panic!("election_secret_scalar_hex: {e:?}"));
    let pk_b = <CryptographyContext as Context>::G::g_exp(&sk_b);
    let eg_keypair = BallotCheckKey::new(sk_b, pk_b);

    let election_hash = string_to_election_hash(&file.election_id);
    let election_public_key = ElectionKeyPair::augment(&eg_keypair, &pk_context(&election_hash))
        .unwrap_or_else(|e| panic!("deriving election pk_a: {e:?}"))
        .pkey;

    ElectionConfig {
        election_id: file.election_id,
        election_hash,
        dbb_signing_key,
        eas_signing_key,
        election_public_key,
    }
}
