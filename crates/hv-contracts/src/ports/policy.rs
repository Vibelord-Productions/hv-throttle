//! The policy port: admit one tool request over a supplied policy snapshot
//! (PRD RKT-SF-1; decision A11).
//!
//! The engine asks this narrow port before every tool call and asks again
//! immediately before it dispatches the call to Work, because governance is
//! central but enforcement stays with the effect owner, which rechecks
//! current scope and preconditions on every dispatch (decision A11). The
//! port decides; it owns no rule store the engine could read around it. The
//! rule grammar, mode ordering and settings import belong to `hv-policy`,
//! which is not in this cut.

use serde::{Deserialize, Serialize};

use crate::model::{RiskFlag, WireEnum};
use crate::ports::capability::{DescriptorRef, EffectClass};

/// A permission mode: the values of the setting `policy.permission_mode`
/// (PRD RKT-SF-1; settings registry at bw-tools `3f5742997d`), spelled
/// exactly as the registry lists them.
///
/// ```
/// use hv_contracts::model::WireEnum;
/// use hv_contracts::ports::policy::PermissionMode;
///
/// for mode in PermissionMode::ALL {
///     let json = serde_json::to_string(mode).unwrap();
///     assert_eq!(json, format!("\"{}\"", mode.wire()));
///     assert_eq!(serde_json::from_str::<PermissionMode>(&json).unwrap(), *mode);
/// }
/// assert_eq!(PermissionMode::AcceptEdits.wire(), "acceptEdits");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PermissionMode {
    /// Ask for anything a rule does not allow.
    #[serde(rename = "default")]
    Default,
    /// Allow file edits without asking.
    #[serde(rename = "acceptEdits")]
    AcceptEdits,
    /// Read and plan only.
    #[serde(rename = "plan")]
    Plan,
    /// A classifier answers prompts.
    #[serde(rename = "auto")]
    Auto,
    /// Turn every prompt into a denial.
    #[serde(rename = "dontAsk")]
    DontAsk,
    /// Allow everything a protected floor does not refuse.
    #[serde(rename = "bypassPermissions")]
    BypassPermissions,
}

impl WireEnum for PermissionMode {
    const ALL: &'static [Self] = &[
        PermissionMode::Default,
        PermissionMode::AcceptEdits,
        PermissionMode::Plan,
        PermissionMode::Auto,
        PermissionMode::DontAsk,
        PermissionMode::BypassPermissions,
    ];

    fn wire(self) -> &'static str {
        match self {
            PermissionMode::Default => "default",
            PermissionMode::AcceptEdits => "acceptEdits",
            PermissionMode::Plan => "plan",
            PermissionMode::Auto => "auto",
            PermissionMode::DontAsk => "dontAsk",
            PermissionMode::BypassPermissions => "bypassPermissions",
        }
    }
}

/// The policy state a decision reads: the effective mode at a revision. The
/// caller supplies it; the port never fetches one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySnapshot {
    /// The effective permission mode.
    pub mode: PermissionMode,
    /// The snapshot's revision.
    pub revision: u64,
}

/// One tool request to admit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    /// The tool.
    pub tool: String,
    /// The rule specifier the request is matched with: the command or the
    /// arguments, as the model gave them.
    pub specifier: String,
    /// The working directory, when the call names one.
    pub cwd: Option<String>,
    /// The risks the request carries (PRD RKT-UX-6).
    pub risk_flags: Vec<RiskFlag>,
    /// The tool's effect class from its descriptor, so policy can tell a
    /// pure read from an effect without a rule store of its own. Absent in
    /// messages written before descriptors existed.
    #[serde(default)]
    pub effect_class: Option<EffectClass>,
    /// The descriptor revision the request is made under.
    #[serde(default)]
    pub descriptor: Option<DescriptorRef>,
}

/// A policy decision. Deny wins everywhere (PRD RKT-SF-1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyDecision {
    /// Run it.
    Allow,
    /// Ask a person first.
    Ask {
        /// Why the request needs an answer.
        reason: String,
    },
    /// Refuse it.
    Deny {
        /// Why.
        reason: String,
    },
}

/// The policy port (PRD RKT-SF-1; decision A11).
pub trait PolicyPort {
    /// Decide `request` under `snapshot`.
    fn decide(&self, snapshot: &PolicySnapshot, request: &ToolRequest) -> PolicyDecision;
}
