//! Provider-independent actor identity admitted by the credential broker.

use serde::{Deserialize, Serialize};

/// Broker-admitted actor kind for a team-scoped credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseActorKind {
    Human,
    Machine,
}

/// The actor admitted for one team-scoped credential.
/// Exactly one id is present, selected by [`kind`](LeaseActorIdentity::kind).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseActorIdentity {
    pub kind: LeaseActorKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
}

impl LeaseActorIdentity {
    pub fn human(website_user_id: String) -> Self {
        Self {
            kind: LeaseActorKind::Human,
            website_user_id: Some(website_user_id),
            machine_id: None,
        }
    }

    pub fn machine(machine_id: String) -> Self {
        Self {
            kind: LeaseActorKind::Machine,
            website_user_id: None,
            machine_id: Some(machine_id),
        }
    }

    pub fn id(&self) -> Option<&str> {
        match self.kind {
            LeaseActorKind::Human => self.website_user_id.as_deref(),
            LeaseActorKind::Machine => self.machine_id.as_deref(),
        }
    }
}
