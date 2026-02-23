use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct Election {
    pub id: String,
    pub title: String,
    pub description: String,
    pub status: ElectionStatus,
    pub candidates: Vec<Candidate>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ElectionStatus {
    Pending,
    Active,
    Closed,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct Candidate {
    pub id: String,
    pub name: String,
    pub description: String,
}

