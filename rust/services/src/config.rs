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
    /// **Must be `3`** (matching `noir-prover/src/bin/gen_witness.ts`'s
    /// demo bundle, which reads this same value from this same config file
    /// via `rust/votesecure-js`'s `derive_election_public_key`) until per-election
    /// constant regeneration exists for the base election key -- the Noir
    /// circuit hardcodes `election_pubkey` as a compile-time constant
    /// (unlike `message`, which is a real per-candidate public input, see
    /// `circuits/ballot_cast/src/constants.nr`'s docs), so a real ballot
    /// cast against a different `sk_b` here silently fails to prove (a real
    /// bug once, caught by a live browser proving attempt: `Cannot satisfy
    /// constraint` with no compile-time signal anything was wrong).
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
