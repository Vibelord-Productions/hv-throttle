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

use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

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
    #[serde(deserialize_with = "read_disposition")]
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
            ReplayDisposition::DroppedScopeChanged { .. } => "dropped_scope_changed",
            ReplayDisposition::Substituted { .. } => "substituted",
            ReplayDisposition::RefusedOpenTurn { .. } => "refused_open_turn",
        }
    }
}

// The inference port uses externally tagged enums. The body decoder otherwise
// admits only string enums. Read these two explicit map shapes through ordinary
// strict struct/map access, keeping the port type, its bytes and the global
// string-enum guard intact. Unknown and duplicate keys remain typed refusals.
const REPLAY_WORDS: &[&str] = &[
    "sent",
    "dropped_unreadable",
    "dropped_prefix_changed",
    "dropped_account_bound",
    "dropped_scope_changed",
    "substituted",
    "refused_open_turn",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtefactBody {
    artefact: crate::ident::Opaque,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeChangedBody {
    artefact: crate::ident::Opaque,
    artefact_scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubstitutedBody {
    artefact: crate::ident::Opaque,
    #[serde(deserialize_with = "read_substitute")]
    with: crate::ports::inference::ReplaySubstitute,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubstituteArtefactBody {
    kind: crate::ports::inference::ArtefactKind,
    payload: crate::ident::Opaque,
}

fn read_disposition<'de, D: Deserializer<'de>>(de: D) -> Result<ReplayDisposition, D::Error> {
    struct Read;
    impl<'de> Visitor<'de> for Read {
        type Value = ReplayDisposition;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("one inference replay disposition")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let word = map
                .next_key::<String>()?
                .ok_or_else(|| de::Error::missing_field("disposition"))?;
            let disposition = if word == "substituted" {
                let body: SubstitutedBody = map.next_value()?;
                ReplayDisposition::Substituted {
                    artefact: body.artefact,
                    with: body.with,
                }
            } else {
                if !REPLAY_WORDS.contains(&word.as_str()) {
                    return Err(de::Error::unknown_field(&word, REPLAY_WORDS));
                }
                match word.as_str() {
                    "dropped_scope_changed" => {
                        let body: ScopeChangedBody = map.next_value()?;
                        ReplayDisposition::DroppedScopeChanged {
                            artefact: body.artefact,
                            artefact_scope: body.artefact_scope,
                        }
                    }
                    _ => {
                        let body: ArtefactBody = map.next_value()?;
                        match word.as_str() {
                            "sent" => ReplayDisposition::Sent {
                                artefact: body.artefact,
                            },
                            "dropped_unreadable" => ReplayDisposition::DroppedUnreadable {
                                artefact: body.artefact,
                            },
                            "dropped_prefix_changed" => ReplayDisposition::DroppedPrefixChanged {
                                artefact: body.artefact,
                            },
                            "dropped_account_bound" => ReplayDisposition::DroppedAccountBound {
                                artefact: body.artefact,
                            },
                            "refused_open_turn" => ReplayDisposition::RefusedOpenTurn {
                                artefact: body.artefact,
                            },
                            _ => return Err(de::Error::unknown_field(&word, REPLAY_WORDS)),
                        }
                    }
                }
            };
            if let Some(extra) = map.next_key::<String>()? {
                return Err(de::Error::unknown_field(&extra, REPLAY_WORDS));
            }
            Ok(disposition)
        }
    }
    de.deserialize_map(Read)
}

fn read_substitute<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<crate::ports::inference::ReplaySubstitute, D::Error> {
    use crate::ports::inference::ReplaySubstitute;
    struct Read;
    impl<'de> Visitor<'de> for Read {
        type Value = ReplaySubstitute;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("neutral or one substitute artefact")
        }
        fn visit_str<E: de::Error>(self, word: &str) -> Result<Self::Value, E> {
            if word == "neutral" {
                Ok(ReplaySubstitute::Neutral)
            } else {
                Err(de::Error::unknown_variant(word, &["neutral"]))
            }
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let word = map
                .next_key::<String>()?
                .ok_or_else(|| de::Error::missing_field("artefact"))?;
            if word != "artefact" {
                return Err(de::Error::unknown_field(&word, &["artefact"]));
            }
            let body: SubstituteArtefactBody = map.next_value()?;
            if let Some(extra) = map.next_key::<String>()? {
                return Err(de::Error::unknown_field(&extra, &["artefact"]));
            }
            Ok(ReplaySubstitute::Artefact {
                kind: body.kind,
                payload: body.payload,
            })
        }
    }
    de.deserialize_any(Read)
}
