//! Skills, MCP servers and hooks as `rocket.app/1` shows them (Rocket! plan
//! line 135; PRD RKT-CE-5, RKT-TL-2, RKT-PL-7).
//!
//! These are read-only views. None of them causes inference, a probe or a
//! scan (PRD RKT-CE-7).

use serde::{Deserialize, Serialize};

use super::item::McpCallOutcome;
use crate::ident::{Digest, Generation, Label, Name, ShortText};
use crate::model::wire_enum;

/// One skill.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillEntry {
    /// The skill.
    pub name: Name,
    /// The root it was found under.
    pub root: Label,
    /// The SHA-256 of its definition.
    pub digest: Digest,
    /// Its description.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub description: Option<ShortText>,
    /// Whether its pack is visible to this thread (PRD RKT-CE-5).
    pub visible: bool,
    /// Whether it is enabled.
    pub enabled: bool,
}

wire_enum! {
    /// Why an MCP server lists no tools: the contract value
    /// `mcp.discovery_empty_reason` (PRD RKT-TL-2).
    pub enum DiscoveryEmptyReason {
        /// Still connecting.
        Connecting = "connecting",
        /// Discovery failed.
        Failed = "failed",
        /// Policy blocks the server.
        PolicyBlocked = "policy_blocked",
        /// The server offers no tools.
        Empty = "empty",
    }
}

/// One MCP server's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerStatus {
    /// The server.
    pub server: Name,
    /// Its transport, such as `stdio` or `http`.
    pub transport: Name,
    /// The generation of the connection to it (PRD RKT-TL-2).
    pub generation: Generation,
    /// Whether it is connected.
    pub connected: bool,
    /// How many tools it lists.
    pub tools: u32,
    /// Why it lists none; `Some` exactly when `tools` is 0.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub discovery_empty_reason: Option<DiscoveryEmptyReason>,
    /// Until when its tool list is cached, milliseconds since the Unix
    /// epoch.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub tool_list_cached_until_unix_ms: Option<u64>,
    /// The outcome of its last call (contract value `mcp.call_outcome`).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub last_call_outcome: Option<McpCallOutcome>,
    /// Whether its OAuth authorization holds; `None` when it needs none.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub authorized: Option<bool>,
}

/// One hook, under the Claude JSON hook contract (PRD RKT-PL-7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookEntry {
    /// The hook event.
    pub event: Name,
    /// Where it is configured.
    pub source: Label,
    /// Its matcher, when it has one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub matcher: Option<Label>,
    /// Its kind, such as `command`.
    pub kind: Name,
    /// Whether it can block.
    pub blocking: bool,
    /// Whether it is enabled.
    pub enabled: bool,
}
