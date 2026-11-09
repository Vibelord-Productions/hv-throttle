//! The model catalog as `rocket.app/1` shows it (PRD RKT-TH-1; Rocket! plan
//! line 135, `model/*`; hypervibe PR #50, "Model for next turn").
//!
//! These are views of the qualified catalog that `hv-inference` will own
//! (T2). It holds only `admission` today, so the fields here are the ones
//! the PRD names and nothing else. Only a qualified entry may be chosen: a
//! model reference a client sends to `thread/start`, `thread/update`,
//! `turn/start`, `turn/queue`, `review/start` or `agent/spawn` must equal a
//! [`ModelEntry::model`] whose `qualified` is true, and its effort must be
//! one of [`ModelCapabilities::efforts`], or the call is refused
//! (`model_unknown`, `model_unqualified`, `effort_unknown`) before any
//! effect. No price, capacity class or pool state is here: those are
//! Throttle's and Lanes', never Rocket!'s.

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, LIST_MAX, Label, Name, ShortText};
use crate::model::{ModelRef, ReasoningForm};

/// One catalog row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEntry {
    /// The model, with no effort.
    pub model: ModelRef,
    /// Its display name.
    pub display: Label,
    /// Its provider.
    pub provider: Name,
    /// Other names it answers to.
    pub aliases: BoundedVec<Name, LIST_MAX>,
    /// Whether it may be chosen. An unqualified entry is listed disabled,
    /// with `why_not`.
    pub qualified: bool,
    /// The qualification receipt (T8 evidence), opaque; `None` when it is
    /// not qualified.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub qualification: Option<Id>,
    /// Why it may not be chosen, for an unqualified entry.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub why_not: Option<ShortText>,
    /// Throttle's T9 admission of this client's class; `None` when unknown.
    /// A row projected from Throttle's catalogue document carries its
    /// entry's `admitted` (`ports::inference::CatalogModel::admitted`) as
    /// `Some`: the catalogue answers it for every model it lists, so such a
    /// row is never `None`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub admitted: Option<bool>,
    /// The role that pins it, when one does.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub pinned_by: Option<Name>,
}

/// What one model can do, as the catalog reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilities {
    /// The model.
    pub model: ModelRef,
    /// Its context window, in tokens: the external value
    /// `binding.context_window`, read at run time; `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub context_window: Option<u64>,
    /// Its output limit, in tokens; `None` when unknown.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub max_output_tokens: Option<u64>,
    /// The reasoning forms it produces.
    pub reasoning_forms: BoundedVec<ReasoningForm, LIST_MAX>,
    /// The efforts it accepts: the only admissible `effort` values.
    pub efforts: BoundedVec<Name, LIST_MAX>,
    /// Its wire family, such as `anthropic` or `responses` (PRD RKT-MP-3).
    pub wire_family: Name,
    /// Whether it calls tools.
    pub tools: bool,
    /// Whether it reads images.
    pub vision: bool,
    /// When the catalog read it, milliseconds since the Unix epoch.
    pub as_of_unix_ms: u64,
}
