use serde::{Deserialize, Deserializer, Serialize, Serializer};
use votesecure::{
    cryptography::{ElectionKey, VDeserializable, VSerializable, VerifyingKey},
    elections::ElectionHash,
};

#[derive(Serialize, Deserialize)]
pub struct Election {
    pub id: String,
    pub title: String,
    pub description: String,
    pub status: ElectionStatus,
    pub candidates: Vec<Candidate>,
    pub election_hash: ElectionHash,
    pub eas_verifying_key: VerifyingKey,
    pub dbb_verifying_key: VerifyingKey,
    #[serde(serialize_with = "naor_yung_serialize")]
    #[serde(deserialize_with = "naor_yung_deserialize")]
    pub election_public_key: ElectionKey,
}

fn naor_yung_serialize<S: Serializer>(key: &ElectionKey, ser: S) -> Result<S::Ok, S::Error> {
    let bytes = key.ser();
    ser.serialize_bytes(&bytes)
}

fn naor_yung_deserialize<'d, D: Deserializer<'d>>(de: D) -> Result<ElectionKey, D::Error> {
    let bytes = Vec::<u8>::deserialize(de)?;
    ElectionKey::deser(&bytes).map_err(serde::de::Error::custom)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ElectionStatus {
    Pending,
    Active,
    Closed,
}

#[derive(Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub name: String,
    pub description: String,
}
