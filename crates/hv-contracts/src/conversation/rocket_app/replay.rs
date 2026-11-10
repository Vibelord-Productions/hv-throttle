//! Replay dispositions as a client-rendered fact (architecture lock L11;
//! hyper-swift Q10: "rocket.app/1 exposes `ReplayDisposition` as a fact,
//! and the phone renders it as a quiet note. Rocket! owns the wire").
//!
//! Rocket! journals neutral turns and keeps each provider artefact beside
//! its item. Throttle renders every request and decides, per artefact,
//! whether to replay it. Each decision is reported back, and the engine
//! publishes the call's decisions as one durable `replay_reported` event
//! ([`super::method::EventPayload::ReplayReported`]). A reasoning loss the
//! report records is a fact, never a silent drop: a renderer shows each
//! entry beside the item it names, as a quiet note, and never hides a drop.
//!
//! The words are the wave-1 inference contract's six, spelled snake_case.
//! The engine branches on these words, never on a model name; the served
//! model stays visible to people on the items themselves.

use serde::{Deserialize, Serialize};

use super::ids::{ItemId, TurnId};
use crate::ident::{BoundedVec, Id, LIST_MAX};
use crate::model::wire_enum;

wire_enum! {
    /// What Throttle did with one journaled provider artefact when it
    /// rendered a request (architecture lock L11: `Sent`,
    /// `DroppedUnreadable`, `DroppedPrefixChanged`, `DroppedAccountBound`,
    /// `Substituted`, `RefusedOpenTurn`).
    pub enum ReplayDisposition {
        /// Replayed as stored, with its provenance.
        Sent = "sent",
        /// Not replayed: the serving model cannot read it.
        DroppedUnreadable = "dropped_unreadable",
        /// Not replayed: the request prefix it was bound to changed.
        DroppedPrefixChanged = "dropped_prefix_changed",
        /// Not replayed: it is bound to an account the request does not use,
        /// for example after a failover on exhaustion.
        DroppedAccountBound = "dropped_account_bound",
        /// Replaced by its neutral form, for example the readable summary.
        Substituted = "substituted",
        /// Refused: replaying it would continue an open turn the serving
        /// model cannot continue, so the turn closes and a fresh one starts
        /// from the journal.
        RefusedOpenTurn = "refused_open_turn",
    }
}

impl ReplayDisposition {
    /// Whether the artefact did not reach the model in its stored form: a
    /// drop, a substitution or a refusal. A renderer shows every such entry;
    /// only `sent` may be folded away.
    pub fn is_loss(self) -> bool {
        self != ReplayDisposition::Sent
    }
}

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
    /// ([`ReplayDisposition::is_loss`]).
    pub fn losses(&self) -> impl Iterator<Item = &ReplayEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.disposition.is_loss())
    }
}
