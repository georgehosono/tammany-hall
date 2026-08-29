//! Loads the demo's election parameters (including private keys) from a JSON
//! config file. The public keys are derived from these and served at
//! `GET /authority/election`.

use curve25519_dalek::RistrettoPoint;
use ed25519_dalek as ed;
use serde::{Deserialize, Serialize};
use votesecure::{
    cryptography::{ElectionKey, SigningKey},
    elections::{ElectionHash, string_to_election_hash},
};
use vs_cryptography::groups::ristretto255::RistrettoElement;

#[derive(Serialize, Deserialize)]
struct ConfigFile {
    election_id: String,
    dbb_signing_key: ed::SigningKey,
    eas_signing_key: ed::SigningKey,
    election_public_key: (RistrettoPoint, RistrettoPoint),
}

#[derive(Debug, Clone)]
pub struct ElectionConfig {
    pub election_id: String,
    pub election_hash: ElectionHash,
    pub dbb_signing_key: SigningKey,
    pub eas_signing_key: SigningKey,
    pub election_public_key: ElectionKey,
}

pub fn load(path: &str) -> ElectionConfig {
    let raw = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path));
    let conf: ConfigFile = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("{}: invalid election config: {e}", path));
    let election_hash = string_to_election_hash(&conf.election_id);

    ElectionConfig {
        election_id: conf.election_id,
        election_hash,
        dbb_signing_key: conf.dbb_signing_key,
        eas_signing_key: conf.eas_signing_key,
        election_public_key: ElectionKey {
            pk_a: RistrettoElement(conf.election_public_key.0),
            pk_b: RistrettoElement(conf.election_public_key.1),
        },
    }
}

#[cfg(test)]
mod test {
    use ed25519_dalek::SigningKey;
    use vs_cryptography::utils::rng::OsRng;

    use super::*;
    use std::path::Path;

    fn path() -> String {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("config/election.json")
            .into_string()
            .unwrap()
    }

    #[test]
    fn test_store() {
        let p1 = RistrettoPoint::random(&mut OsRng);
        let p2 = RistrettoPoint::random(&mut OsRng);
        let conf = ConfigFile {
            election_id: "general-2026".into(),
            dbb_signing_key: SigningKey::generate(&mut OsRng),
            eas_signing_key: SigningKey::generate(&mut OsRng),
            election_public_key: (p1, p2),
        };

        let writer = std::fs::File::create(&path()).unwrap();
        serde_json::to_writer_pretty(writer, &conf).unwrap();
    }

    #[test]
    fn test_load() {
        let config = load(&path());
        dbg!(config);
    }
}
