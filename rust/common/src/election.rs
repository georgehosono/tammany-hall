use serde::{Deserialize, Deserializer, Serialize, Serializer};
use votesecure::{
    Ballot,
    cryptography::{ElectionKey, VDeserializable, VSerializable, VerifyingKey},
    elections::ElectionHash,
};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
#[derive(Serialize, Deserialize, Clone)]
pub struct Election {
    #[wasm_bindgen(skip)]
    pub id: String,

    #[wasm_bindgen(skip)]
    pub title: String,

    #[wasm_bindgen(skip)]
    pub description: String,

    pub status: ElectionStatus,

    #[wasm_bindgen(skip)]
    pub candidates: Vec<Candidate>,

    #[wasm_bindgen(skip)]
    pub election_hash: ElectionHash,

    #[wasm_bindgen(skip)]
    pub eas_verifying_key: VerifyingKey,

    #[wasm_bindgen(skip)]
    pub dbb_verifying_key: VerifyingKey,

    #[wasm_bindgen(skip)]
    #[serde(serialize_with = "naor_yung_serialize")]
    #[serde(deserialize_with = "naor_yung_deserialize")]
    pub election_public_key: ElectionKey,
}

#[wasm_bindgen]
impl Election {
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> String {
        self.id.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn title(&self) -> String {
        self.title.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn description(&self) -> String {
        self.description.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn candidates(&self) -> Vec<Candidate> {
        self.candidates.clone()
    }
}

impl Election {
    pub fn candidate_id_to_ballot(&self, candidate: &str) -> Result<Ballot, String> {
        let (idx, _) = self
            .candidates
            .iter()
            .enumerate()
            .find(|&(_, c)| c.id == candidate)
            .ok_or(format!("candidate `{candidate}` not found"))?;
        Ok(Ballot {
            ballot_style: 1,
            rank: idx as u128,
        })
    }

    pub fn ballot_to_candidate(&self, ballot: &Ballot) -> Result<Candidate, String> {
        Ok(self
            .candidates
            .get(ballot.rank as usize)
            .ok_or(format!("no candidate number `{}`", ballot.rank))?
            .clone())
    }
}

fn naor_yung_serialize<S: Serializer>(key: &ElectionKey, ser: S) -> Result<S::Ok, S::Error> {
    let bytes = key.ser();
    ser.serialize_bytes(&bytes)
}

fn naor_yung_deserialize<'d, D: Deserializer<'d>>(de: D) -> Result<ElectionKey, D::Error> {
    let bytes = Vec::<u8>::deserialize(de)?;
    ElectionKey::deser(&bytes).map_err(serde::de::Error::custom)
}

#[wasm_bindgen]
#[derive(Serialize, Deserialize, Copy, Clone)]
#[serde(rename_all = "lowercase")]
pub enum ElectionStatus {
    Pending,
    Active,
    Closed,
}

#[wasm_bindgen]
#[derive(Serialize, Deserialize, Clone)]
pub struct Candidate {
    #[wasm_bindgen(skip)]
    pub id: String,
    #[wasm_bindgen(skip)]
    pub name: String,
    #[wasm_bindgen(skip)]
    pub description: String,
}

#[wasm_bindgen]
impl Candidate {
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> String {
        self.id.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.name.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn description(&self) -> String {
        self.description.clone()
    }
}
