//! Typed mention references (PRD-RKT RKT-UX-26, HV-38; decision A36).
//!
//! Rocket! defines the contract. Throttle provides `route`, Lanes provides
//! `address`, and hypervibe-service holds the provider directory. Providers
//! check access at search and again at resolve, using the caller's
//! [`crate::identity::PrincipalRef`]. Clients aggregate provider results.
//!
//! A mention grants no authority and performs no action. An address needs
//! the person's send action; an invocation needs its ActionId, grant,
//! review, and receipt. Routes need Throttle admission and resolve again
//! on send. These types alone activate no provider or composer behavior.

use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};

use crate::ident::{Label, Name, Opaque};
use crate::model::wire_enum;

wire_enum! {
    /// How a provider interprets a mention's opaque id, in contract order.
    pub enum MentionKind {
        /// Context with its source pin and freshness in the context manifest.
        Context = "context",
        /// An address reached through Lanes messaging and its receipt.
        Address = "address",
        /// A model or role route subject to Throttle admission.
        Route = "route",
        /// A reference to a tool's own action.
        Invoke = "invoke",
    }
}

/// A reference resolved at one provider revision. Labels never identify.
/// Equality and hashing use only [`MentionRef::key`], so a display change
/// preserves identity while a revision change does not.
///
/// All strings use the existing contract bounds in [`crate::ident`].
/// Providers interpret `id` by `kind`; a route id has the form
/// `model:<catalog model id>` or `role:<role name>`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "MentionRefWire")]
pub struct MentionRef {
    /// The registered provider's bounded name token.
    pub provider: Name,
    /// The interpretation of `id`.
    pub kind: MentionKind,
    /// The bounded opaque token in the namespace selected by `kind`.
    pub id: Opaque,
    /// The provider revision at resolution, or the catalogue revision for a route.
    pub revision: Opaque,
    /// Bounded display text. A label is never a key.
    pub label: Label,
}

impl MentionRef {
    /// The identity tuple: provider, kind, id, and revision. Labels never
    /// identify a mention and never participate in equality or hashing.
    pub fn key(&self) -> (&Name, MentionKind, &Opaque, &Opaque) {
        (&self.provider, self.kind, &self.id, &self.revision)
    }
}

impl PartialEq for MentionRef {
    fn eq(&self, other: &Self) -> bool {
        self.key() == other.key()
    }
}

impl Eq for MentionRef {}

impl Hash for MentionRef {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key().hash(state);
    }
}

/// The bounded wire fields, decoded before the kind-specific check.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MentionRefWire {
    provider: Name,
    kind: MentionKind,
    id: Opaque,
    revision: Opaque,
    label: Label,
}

impl TryFrom<MentionRefWire> for MentionRef {
    type Error = &'static str;

    fn try_from(wire: MentionRefWire) -> Result<Self, Self::Error> {
        if wire.kind == MentionKind::Route
            && !["model:", "role:"].iter().any(|prefix| {
                wire.id
                    .as_str()
                    .strip_prefix(*prefix)
                    .is_some_and(|id| !id.is_empty())
            })
        {
            return Err("a route id is model:<catalog model id> or role:<role name>");
        }
        Ok(Self {
            provider: wire.provider,
            kind: wire.kind,
            id: wire.id,
            revision: wire.revision,
            label: wire.label,
        })
    }
}

wire_enum! {
    /// Where mention text entered the composer. Only trusted typed or
    /// picked input is live; text from other sources stays inert.
    pub enum MentionOrigin {
        /// Typed by the person in a trusted composer.
        Typed = "typed",
        /// Selected by the person in the trusted picker.
        Picked = "picked",
        /// Pasted text, including text that resembles a mention.
        Pasted = "pasted",
        /// Rendered output.
        Output = "output",
        /// A tool result.
        ToolResult = "tool_result",
        /// Attachment content.
        Attachment = "attachment",
    }
}

impl MentionOrigin {
    /// Whether the origin permits a live mention in a trusted composer.
    /// This check grants no access and performs no action.
    pub fn is_live(self) -> bool {
        matches!(self, Self::Typed | Self::Picked)
    }
}

wire_enum! {
    /// The reserved picker prefixes in the contract value `mention`.
    /// A prefix selects a provider namespace; it grants no authority.
    pub enum ReservedPrefix {
        /// GitHub connector objects.
        Gh = "gh",
        /// Linear connector objects.
        Lin = "lin",
        /// Throttle model routes.
        Model = "model",
        /// Files and context.
        File = "file",
        /// Lanes addresses.
        Lane = "lane",
        /// Resource context or invocation references only.
        Res = "res",
        /// Registered skills.
        Skill = "skill",
        /// Registered tools.
        Tool = "tool",
        /// Design-system packages.
        Ds = "ds",
    }
}

impl ReservedPrefix {
    /// Whether this prefix permits `kind`. The `res` prefix admits only
    /// context and invoke; other prefixes leave kind checks to providers.
    pub fn admits(self, kind: MentionKind) -> bool {
        self != Self::Res || matches!(kind, MentionKind::Context | MentionKind::Invoke)
    }
}

wire_enum! {
    /// Why a mention cannot resolve. No access and not found share one
    /// refusal, so no refusal reveals which condition applied.
    pub enum MentionRefusal {
        /// The reference is unavailable to the caller.
        Unavailable = "unavailable",
        /// The provider revision moved; resolve the reference again.
        Stale = "stale",
        /// Multiple targets match; submit is blocked (RKT-UC-15).
        Ambiguous = "ambiguous",
    }
}
