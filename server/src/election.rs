use axum::Json;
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

pub async fn get_election() -> Json<Election> {
    Json(Election {
        id: "general-2026".into(),
        title: "General Election 2026".into(),
        description: "Annual research mock election for testing security protocols.".into(),
        status: ElectionStatus::Active,
        candidates: vec![
            Candidate {
                id: "alpha".into(),
                name: "Candidate Alpha".into(),
                description: "Platform focuses on digital infrastructure.".into(),
            },
            Candidate {
                id: "beta".into(),
                name: "Candidate Beta".into(),
                description: "Platform focuses on privacy and civil liberties.".into(),
            },
            Candidate {
                id: "gamma".into(),
                name: "Candidate Gamma".into(),
                description: "Platform focuses on electoral transparency.".into(),
            },
        ],
    })
}
