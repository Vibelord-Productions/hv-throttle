//! The one effect vocabulary and the one exposure vocabulary (decision A47).
//!
//! [`Effect`] is what an action may change, as one of nine classes.
//! [`Exposure`] is where an action is offered, as one of three. Every other
//! effect or exposure word in Hypervibe is a projection of these: a total
//! function from the class, tested here, and never read back into a class.
//!
//! * [`Effect::effect_class`] is the engine's
//!   [`EffectClass`](crate::ports::capability::EffectClass), with the
//!   spellings Rocket!'s settings registry pins;
//! * [`Effect::gateway_word`] is the gateway's effect word, byte-identical to
//!   the gateway's own `EffectClass` until that type moves;
//! * [`Exposure::visibility_class`] is the engine's
//!   [`VisibilityClass`](crate::ports::capability::VisibilityClass).
//!
//! The command registry keeps its effect words as labels, each with one
//! class ([`REGISTRY_EFFECT_WORDS`]). A test holds every word the registry
//! uses to a row there.
//!
//! Some attributes are not effects and never fold into the class:
//! confirmation, authority, duration and retry travel as their own descriptor
//! fields. Whether an action is also offered on the generated MCP edge is a
//! separate `mcp_edge` field, false by default and refused on an
//! [`Exposure::Internal`] action.

use serde::{Deserialize, Serialize};

use crate::ports::capability::{EffectClass, VisibilityClass};

/// What an action may change (A47). Snake case on the wire.
///
/// A package manifest declares one of the eight [`Effect::DECLARABLE`]
/// classes. Only the host sets [`Effect::Unknown`]: on imported
/// `external.mcp` actions, whose descriptors are untrusted input, and on
/// legacy operations nobody has classified. Admission treats `unknown` as an
/// effect that needs a grant and a person's confirmation, never as a read.
///
/// ```
/// use hv_contracts::effect::Effect;
/// use hv_contracts::ports::capability::EffectClass;
///
/// assert_eq!(Effect::default(), Effect::Unknown);
/// assert_eq!(Effect::LocalWrite.as_str(), "local_write");
/// assert_eq!(Effect::LocalWrite.effect_class(), EffectClass::Workspace);
/// assert_eq!(Effect::Execution.gateway_word(), "exec");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Changes nothing.
    Read,
    /// Changes files in the selected workspace or checkout, or a store that
    /// only the acting tool reads.
    LocalWrite,
    /// Changes a record a Hypervibe owner keeps: configuration, an
    /// installation, a reservation or a budget.
    OwnerRecord,
    /// Grants, enrols, signs in or revokes.
    Authority,
    /// Starts, steers, stops or answers running work.
    WorkControl,
    /// Delivers a message or publication that leaves the actor.
    Send,
    /// Changes state in an outside system, such as a tenant, GitHub or
    /// Linear.
    ExternalWrite,
    /// Runs code or long work, and may spend.
    Execution,
    /// Nobody has ruled on it. Needs a grant and a person's confirmation.
    #[default]
    Unknown,
}

impl Effect {
    /// Every class, in the order A47 lists them.
    pub const ALL: [Effect; 9] = [
        Effect::Read,
        Effect::LocalWrite,
        Effect::OwnerRecord,
        Effect::Authority,
        Effect::WorkControl,
        Effect::Send,
        Effect::ExternalWrite,
        Effect::Execution,
        Effect::Unknown,
    ];

    /// The classes a package manifest may declare: every class but
    /// [`Effect::Unknown`], which only the host sets.
    pub const DECLARABLE: [Effect; 8] = [
        Effect::Read,
        Effect::LocalWrite,
        Effect::OwnerRecord,
        Effect::Authority,
        Effect::WorkControl,
        Effect::Send,
        Effect::ExternalWrite,
        Effect::Execution,
    ];

    /// The wire word, as serde spells it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Effect::Read => "read",
            Effect::LocalWrite => "local_write",
            Effect::OwnerRecord => "owner_record",
            Effect::Authority => "authority",
            Effect::WorkControl => "work_control",
            Effect::Send => "send",
            Effect::ExternalWrite => "external_write",
            Effect::Execution => "execution",
            Effect::Unknown => "unknown",
        }
    }

    /// The class whose wire word is `word`, if any.
    pub fn from_wire(word: &str) -> Option<Effect> {
        Effect::ALL.into_iter().find(|e| e.as_str() == word)
    }

    /// Whether a package manifest may declare this class.
    pub const fn is_declarable(self) -> bool {
        !matches!(self, Effect::Unknown)
    }

    /// The engine's [`EffectClass`]: `read` becomes `pure_read`,
    /// `local_write` becomes `workspace`, `unknown` stays `unknown`, and
    /// every other class becomes `external`.
    pub const fn effect_class(self) -> EffectClass {
        match self {
            Effect::Read => EffectClass::PureRead,
            Effect::LocalWrite => EffectClass::Workspace,
            Effect::Unknown => EffectClass::Unknown,
            Effect::OwnerRecord
            | Effect::Authority
            | Effect::WorkControl
            | Effect::Send
            | Effect::ExternalWrite
            | Effect::Execution => EffectClass::External,
        }
    }

    /// The gateway's effect word: `read` stays `read`, `execution` becomes
    /// `exec`, and every other class, `unknown` included, becomes `write`.
    /// It stays byte-identical to the gateway's `EffectClass` until that
    /// type moves into this crate.
    pub const fn gateway_word(self) -> &'static str {
        match self {
            Effect::Read => "read",
            Effect::Execution => "exec",
            Effect::LocalWrite
            | Effect::OwnerRecord
            | Effect::Authority
            | Effect::WorkControl
            | Effect::Send
            | Effect::ExternalWrite
            | Effect::Unknown => "write",
        }
    }

    /// The class of a command registry effect word
    /// (`docs/brand/command-registry.json`), or `None` for a word with no
    /// row in [`REGISTRY_EFFECT_WORDS`].
    pub fn from_registry_word(word: &str) -> Option<Effect> {
        REGISTRY_EFFECT_WORDS
            .iter()
            .find(|(w, _)| *w == word)
            .map(|(_, e)| *e)
    }
}

impl From<Effect> for EffectClass {
    fn from(effect: Effect) -> Self {
        effect.effect_class()
    }
}

/// The command registry's effect words, each with its one class (A47). The
/// registry keeps the words as labels; the registry version after 0.11
/// carries the class on each row.
pub const REGISTRY_EFFECT_WORDS: [(&str, Effect); 17] = [
    ("Inspect", Effect::Read),
    ("View", Effect::Read),
    ("Local write", Effect::LocalWrite),
    ("Configuration", Effect::OwnerRecord),
    ("Install", Effect::OwnerRecord),
    ("Release", Effect::OwnerRecord),
    ("Rollback", Effect::OwnerRecord),
    ("Reserve", Effect::OwnerRecord),
    ("Spend policy", Effect::OwnerRecord),
    ("Authority", Effect::Authority),
    ("Revoke", Effect::Authority),
    ("Control", Effect::WorkControl),
    ("Cancel", Effect::WorkControl),
    ("Decision", Effect::WorkControl),
    ("Send", Effect::Send),
    ("Managed execution", Effect::Execution),
    ("Scheduled work", Effect::Execution),
];

/// Where an action is offered (A47). Snake case on the wire.
///
/// ```
/// use hv_contracts::effect::Exposure;
/// use hv_contracts::ports::capability::VisibilityClass;
///
/// assert_eq!(Exposure::default(), Exposure::Internal);
/// assert_eq!(Exposure::Advanced.visibility_class(), VisibilityClass::Discoverable);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// Enters the default packs and help of the roles allowed to use the
    /// action.
    Common,
    /// Registered and searchable. Enters a pack only by search or explicit
    /// selection.
    Advanced,
    /// An owner protocol method: never a CLI verb, agent tool or MCP tool.
    #[default]
    Internal,
}

impl Exposure {
    /// Every class.
    pub const ALL: [Exposure; 3] = [Exposure::Common, Exposure::Advanced, Exposure::Internal];

    /// The wire word, as serde spells it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Exposure::Common => "common",
            Exposure::Advanced => "advanced",
            Exposure::Internal => "internal",
        }
    }

    /// The class whose wire word is `word`, if any.
    pub fn from_wire(word: &str) -> Option<Exposure> {
        Exposure::ALL.into_iter().find(|e| e.as_str() == word)
    }

    /// The engine's [`VisibilityClass`]: `common` is `core`, `advanced` is
    /// `discoverable` and `internal` is `hidden`.
    pub const fn visibility_class(self) -> VisibilityClass {
        match self {
            Exposure::Common => VisibilityClass::Core,
            Exposure::Advanced => VisibilityClass::Discoverable,
            Exposure::Internal => VisibilityClass::Hidden,
        }
    }

    /// Whether an action of this exposure may set `mcp_edge`. An internal
    /// action never reaches the MCP edge.
    pub const fn allows_mcp_edge(self) -> bool {
        !matches!(self, Exposure::Internal)
    }
}

impl From<Exposure> for VisibilityClass {
    fn from(exposure: Exposure) -> Self {
        exposure.visibility_class()
    }
}
