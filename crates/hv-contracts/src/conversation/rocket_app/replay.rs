//! Replay dispositions as a client-rendered fact (architecture lock L11;
//! hyper-swift Q10: "rocket.app/1 exposes `ReplayDisposition` as a fact,
//! and the phone renders it as a quiet note. Rocket! owns the wire").
//!
//! Rocket! journals neutral turns and keeps each provider artefact beside
//! its item. Throttle renders every request and decides, per artefact,
//! whether to replay it. Each decision is reported back, and the engine
//! can publish the call's decisions as one durable `replay_reported` event
//! ([`super::method::EventPayload::ReplayReported`]). A reasoning loss the
//! report records is a fact, never a silent drop: a renderer shows each
//! entry beside the item it names, as a quiet note, and never hides a drop.
//!
//! The payload uses the shared inference contract directly, including its
//! artefact references and substitution evidence.
//! The engine branches on these words, never on a model name; the served
//! model stays visible to people on the items themselves.

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, TurnId};
use crate::ident::{BoundedVec, Id, LIST_MAX};

pub use crate::ports::inference::ReplayDisposition;

/// One artefact's disposition: the item whose artefact it is (a reasoning
/// item, a tool call or an assistant message) and what Throttle did with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayEntry {
    /// The journaled item that carries the artefact.
    pub item: ItemId,
    /// What Throttle did with it.
    pub disposition: ReplayDisposition,
}

/// The replay decisions of one rendered request: the body of the
/// `replay_reported` event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReport {
    /// The turn whose call rendered the request.
    pub turn: TurnId,
    /// Throttle's `request_id` join key of that call, once Throttle reports
    /// it (the same key as [`super::item::ItemUsage::request_id`]).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request_id: Option<Id>,
    /// One entry per journaled artefact the request could have replayed.
    pub entries: BoundedVec<ReplayEntry, LIST_MAX>,
}

impl ReplayReport {
    /// The entries whose artefact did not reach the model as stored
    /// (all dispositions other than `sent`).
    pub fn losses(&self) -> impl Iterator<Item = &ReplayEntry> {
        self.entries
            .iter()
            .filter(|entry| !matches!(entry.disposition, ReplayDisposition::Sent { .. }))
    }
}

impl ReplayEntry {
    /// The exact disposition word from the inference contract, for a quiet client note.
    pub fn word(&self) -> &'static str {
        match self.disposition {
            ReplayDisposition::Sent { .. } => "sent",
            ReplayDisposition::DroppedUnreadable { .. } => "dropped_unreadable",
            ReplayDisposition::DroppedPrefixChanged { .. } => "dropped_prefix_changed",
            ReplayDisposition::DroppedAccountBound { .. } => "dropped_account_bound",
            ReplayDisposition::Substituted { .. } => "substituted",
            ReplayDisposition::RefusedOpenTurn { .. } => "refused_open_turn",
        }
    }
}
