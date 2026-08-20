//! Loads this deployment's election parameters -- including private signing
//! and encryption keys -- from a JSON config file, rather than generating
//! them randomly at startup or (as before) reaching into `sell-vote`'s
//! `demo_witness` module. `demo_witness` exists to fabricate a
//! self-contained fake ballot bundle for `sell-vote`'s own tests/CLI, not to
//! be a real election authority's source of truth; a real deployment
//! configures its own keys independently. This deployment's *public* keys
//! are exposed over HTTP via `GET /authority/election` (see
//! `election_authority.rs`), derived here from the private ones -- nothing
//! reads this file back out directly.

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
    /// The Naor-Yung secret scalar `sk_b` (`pk_b = g^sk_b`), hex-encoded --
    /// `pk_a` isn't stored: it's re-derived deterministically from
    /// `election_id` via a random oracle (`pk_context`/`KeyPair::augment`),
    /// same as everywhere else in this protocol that builds one.
    ///
    /// Free to change: `election_pubkey` is a `main.nr` public input, not a
    /// circuit constant (see `relation.nr`'s docs), so there's no compiled
    /// circuit/verifying key pinned to any particular value here anymore.
    /// `BallotPayoutHonk`'s deployer picks up whatever `election_pubkey`
    /// this file has at deploy time (via `election_crypto_point_limbs`) and
    /// pins *that* on-chain -- this value only has to be internally
    /// consistent with itself, not match anything baked in elsewhere. (It's
    /// fixed at `3` for this demo purely for reproducibility, a holdover
    /// from when it did have to match a compile-time constant exactly.)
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
