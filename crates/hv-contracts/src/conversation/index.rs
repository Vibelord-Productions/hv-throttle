//! The decisions-index row and its publisher contract (LNS-FR-16, XC-14,
//! HVS-FR-94; owner-decisions plan G3; agreed with Rocket!).
//!
//! An [`IndexRow`] is what a decision authority tells the service's
//! decisions index about one decision item at one revision. hv-agent (engine
//! authority), the Lanes host (host authority) and a service module (service
//! authority) publish the same type, so no publisher needs an edge to
//! another's crate.
//!
//! # What the row carries
//!
//! The published row is the source of everything the owner query returns:
//! the owner's list never fetches the lane. So a row carries every member
//! the query answers with, except the four the index computes itself:
//! `principal_access`, `indexed_at`, the escalation clock's `next_at` and the
//! host's `last_seen` are never in a published row. Member spellings follow
//! pull request 149's decision item (`PromptView`, `PromptOption`,
//! `PromptClosed`): options are `{option_id, label, role}`, the prompt-level
//! `recommended`, `effect` as the item's display text, and the close words of
//! `PromptCloseCause` less `host_gone` (which the platform alone mints), with
//! `answered_via`, `option_id` and `superseded_by` on the close that owns
//! them.
//!
//! The row carries decision text, the first question's text and its option
//! labels, and never terminal content (LNS-NFR-08): no screen bytes, no
//! transcript and no conversation body.
//!
//! A row without a routing block (`routing: null`) is a lane-local item: the
//! index takes its audience to be the lane's owner principal.
//!
//! # The key
//!
//! [`IndexKey`] has one form per authority, tagged by `kind`:
//!
//! - `{"kind": "engine", "session", "request"}`: an engine item, published
//!   by hv-agent and keyed by the native session id and the request id;
//! - `{"kind": "host", "lane", "prompt"}`: a host item, published by the
//!   Lanes host and keyed by the lane's [`LaneIdentity`] and the prompt id;
//! - `{"kind": "service", "module", "item"}`: a service item, published by
//!   the service module that raised it.
//!
//! A key of none of these forms is refused on decode. Every row also carries
//! its `revision`. An engine row carries `lane` when Lanes launched the
//! engine, and `null` for a standalone engine (Just me); a host row's lane is
//! in its key, so its `lane` member is `null`
//! ([`IndexRowInvalid::LaneOutsideKey`]), and it names its publishing
//! installation in `host_id`.
//!
//! The host key needs no native generation. lanes-core keeps one record per
//! (lane, prompt id) across generations: a prompt id seen again in a new
//! generation reopens that record at the next revision
//! (`LaneAttention::open_prompt` in `crates/lanes-core/src/attention/lane.rs`:
//! a record whose generation differs is `reopen`ed, which takes
//! `revision.successor()`), and a record opened after an older one was
//! dropped starts above the dropped revision (`dropped_revision`). So
//! `(lane, prompt, revision)` names one revision of one record for the
//! host's lifetime.
//!
//! # The publisher contract
//!
//! 1. **One row per prompt revision, the closing one included.** A publisher
//!    publishes a row when an item opens or moves to a new revision, and one
//!    more when it closes ([`IndexState`]).
//! 2. **At least once, from an outbox.** A row is written to the publisher's
//!    outbox when the authority's state changes and is offered until the
//!    index acknowledges it; the outbox, not the caller, retries.
//! 3. **Idempotent by a derived operation id.** [`IndexRow::publish_id`] is
//!    a pure function of `(key, revision, phase)`, where the phase is `open`
//!    or `closed`. In the Lanes host a prompt closes at the revision it was
//!    open at (lanes-core's close names "the revision clients saw open"), and
//!    a reopen takes the next revision with phase `open`. A close at the open
//!    revision is therefore legal and supersedes that revision's open phase;
//!    `(key, revision)` alone would make the close row a duplicate of its
//!    open row. A repeat of either row has the same id. The index applies a
//!    row once per id and keeps, per key, the row with the greatest
//!    `(revision, phase)` ([`IndexRow::supersedes`]).
//! 4. **`index_unavailable` retries with backoff from the outbox.** A
//!    publisher treats [`INDEX_UNAVAILABLE`] (and a transport failure) as
//!    retryable: the row stays in the outbox and is offered again after the
//!    publisher's backoff, a registered setting of its owner.
//! 5. **Publishing never blocks or fails the turn or custody.** The decision
//!    stays local and authoritative (the engine's compare-and-set, the
//!    host's custody); the index is derived. An index outage delays rows; it
//!    never delays, refuses or rolls back an answer.
//! 6. **Each authority publishes only its own items** ([`IndexKey::publisher`]):
//!    hv-agent publishes engine rows, the Lanes host host rows and a service
//!    module service rows, so nothing is published twice when several run.
//! 7. **Spelling.** Members are snake_case; timestamps are integer Unix
//!    milliseconds with the `_unix_ms` suffix.
//!
//! hv-agent's outbox and its publish-on-open and publish-on-close are
//! Rocket!'s, built against this type; the Lanes host's publisher is the
//! Lanes runtime's. Integration lists hv-agent and lanes-host as the callers
//! of `action.inbox.publish` (registry 0.14, A51 binary identity); this
//! module holds the row and the contract, and nothing of the registry.
//!
//! The types are pure: no clock read, no I/O and no lookup.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::envelope::{Authority, LaneIdentity, Routing, RoutingInvalid};
use crate::ident::{
    BoundedVec, Digest, Id, Label, Limit, Name, PROMPT_OPTIONS_MAX, PROMPT_QUESTIONS_MAX, ShortText,
};
use crate::model::WireEnum;

/// The index's refusal a publisher retries with backoff from its outbox.
pub const INDEX_UNAVAILABLE: &str = "index_unavailable";

/// The largest encoded row [`decode`] reads, in bytes: a key, a title and
/// three other texts of at most 4096 bytes each, at most
/// [`PROMPT_OPTIONS_MAX`] options and one routing block stay well below it.
pub const INDEX_ROW_MAX_BYTES: usize = 64 * 1024;

/// The key of one decision item: one form per authority (module
/// documentation).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IndexKey {
    /// An engine-authority item, published by hv-agent.
    Engine {
        /// The native session id.
        session: Id,
        /// The engine's request id.
        request: Id,
    },
    /// A host-authority item, published by the Lanes host.
    Host {
        /// The lane.
        lane: LaneIdentity,
        /// The prompt id.
        prompt: Id,
    },
    /// A service-authority item, published by the service module that
    /// raised it.
    Service {
        /// The service module.
        module: Name,
        /// The module's item id.
        item: Id,
    },
}

/// Who publishes a row: the authority its key names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Publisher {
    /// hv-agent, for engine rows.
    Engine,
    /// The Lanes host, for host rows.
    Host,
    /// A service module, for service rows.
    Service,
}

impl IndexKey {
    /// The one publisher of rows with this key (contract rule 6).
    pub fn publisher(&self) -> Publisher {
        match self {
            Self::Engine { .. } => Publisher::Engine,
            Self::Host { .. } => Publisher::Host,
            Self::Service { .. } => Publisher::Service,
        }
    }
}

/// What a decision item asks for: the `prompt_opened` kinds of pull request
/// 149, and a Work result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// A question with options.
    Question,
    /// A permission (approve or reject).
    Permission,
    /// A Work result to accept or reject.
    Result,
}

impl WireEnum for DecisionKind {
    const ALL: &'static [Self] = &[Self::Question, Self::Permission, Self::Result];

    fn wire(self) -> &'static str {
        match self {
            Self::Question => "question",
            Self::Permission => "permission",
            Self::Result => "result",
        }
    }
}

/// Which answer an option is, when the source says (pull request 149's
/// `OptionRole`). A client binds a key to an option by its id, never by its
/// role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionRole {
    /// The option approves.
    Approve,
    /// The option rejects.
    Reject,
    /// The option takes the person's own words.
    Custom,
}

impl WireEnum for OptionRole {
    const ALL: &'static [Self] = &[Self::Approve, Self::Reject, Self::Custom];

    fn wire(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Custom => "custom",
        }
    }
}

/// One option of the item's first question (pull request 149's
/// `PromptOption`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexOption {
    /// The option's id; an answer binds it.
    pub option_id: Id,
    /// Its display label.
    pub label: Label,
    /// Which answer it is; `null` when the source does not say.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub role: Option<OptionRole>,
}

/// Where an answered item was answered (pull request 149's `AnsweredVia`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnsweredVia {
    /// At the desk (a terminal or desktop client).
    Desk,
    /// On the phone.
    Phone,
    /// In the conversation (Rocket!).
    Conversation,
    /// From the lane directory.
    Directory,
}

impl WireEnum for AnsweredVia {
    const ALL: &'static [Self] = &[Self::Desk, Self::Phone, Self::Conversation, Self::Directory];

    fn wire(self) -> &'static str {
        match self {
            Self::Desk => "desk",
            Self::Phone => "phone",
            Self::Conversation => "conversation",
            Self::Directory => "directory",
        }
    }
}

/// Where an item stands at the row's revision: `open`, or closed with one of
/// pull request 149's `PromptCloseCause` words other than `host_gone`, which
/// only the platform mints. An explicit withdrawal closes as `cancelled`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexState {
    /// Waiting for an answer.
    Open,
    /// Answered.
    Answered,
    /// Replaced by a newer item.
    Superseded,
    /// Expired at its deadline.
    Expired,
    /// Cancelled: the agent moved on, policy, or an explicit withdrawal.
    Cancelled,
    /// The native generation ended.
    GenerationEnded,
    /// The lane left the host's inventory.
    LaneGone,
    /// The host could not read the lane's screen, so it cannot verify an
    /// answer for it.
    CaptureUnavailable,
}

impl WireEnum for IndexState {
    const ALL: &'static [Self] = &[
        Self::Open,
        Self::Answered,
        Self::Superseded,
        Self::Expired,
        Self::Cancelled,
        Self::GenerationEnded,
        Self::LaneGone,
        Self::CaptureUnavailable,
    ];

    fn wire(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Answered => "answered",
            Self::Superseded => "superseded",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::GenerationEnded => "generation_ended",
            Self::LaneGone => "lane_gone",
            Self::CaptureUnavailable => "capture_unavailable",
        }
    }
}

impl IndexState {
    /// The row's phase: `open`, or `closed` for every closing state.
    pub fn phase(self) -> Phase {
        match self {
            Self::Open => Phase::Open,
            _ => Phase::Closed,
        }
    }
}

/// The phase that [`IndexRow::publish_id`] folds in beside the key and the
/// revision (contract rule 3). It orders `open` before `closed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The item is open at the revision.
    Open,
    /// The item closed at the revision.
    Closed,
}

/// One decisions-index row (module documentation). Every member is present
/// on the wire; a member that may be empty is `null`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexRow {
    /// The item's key.
    pub key: IndexKey,
    /// The item's revision, at least one.
    pub revision: NonZeroU64,
    /// An engine or service row's lane, when a lane carries the item; `null`
    /// for a standalone engine and for every host row (the key names its
    /// lane).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub lane: Option<LaneIdentity>,
    /// The lane's display name, when the publisher knows it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub lane_label: Option<Label>,
    /// The publishing installation: required on a host row, optional on the
    /// others.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub host_id: Option<Id>,
    /// What the item asks for.
    pub kind: DecisionKind,
    /// The first question's text, at most the item's text bound.
    pub title: ShortText,
    /// How many questions the item asks, one to four; an item with more
    /// than one opens in its lane.
    pub question_count: Limit<PROMPT_QUESTIONS_MAX>,
    /// The first question's options, one to [`PROMPT_OPTIONS_MAX`].
    pub options: BoundedVec<IndexOption, PROMPT_OPTIONS_MAX>,
    /// The agent's pick among `options`, never preselected.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub recommended: Option<Id>,
    /// What waits on the answer.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub blocks: Option<ShortText>,
    /// Whether the approved effect can be undone.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub undoable: Option<bool>,
    /// What an approval does, as display text ("If you approve: main moves
    /// to 4f2a91c"); an A47 class for it is later work.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effect: Option<ShortText>,
    /// When the authority stops waiting, in Unix milliseconds.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub expires_at_unix_ms: Option<NonZeroU64>,
    /// The routing block that applies at this revision (the
    /// `lanes.routing/1` sibling's); `null` is a lane-local item, whose
    /// audience the index takes to be the lane's owner principal.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub routing: Option<Routing>,
    /// Open, or how it closed.
    pub state: IndexState,
    /// Where it was answered (an `answered` row only).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub answered_via: Option<AnsweredVia>,
    /// The option the answer chose (an `answered` row only).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub option_id: Option<Id>,
    /// The item that replaced it (a `superseded` row only).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub superseded_by: Option<Id>,
    /// When the item first opened, in Unix milliseconds.
    pub opened_at_unix_ms: u64,
    /// When this revision was made, in Unix milliseconds.
    pub revision_at_unix_ms: u64,
    /// The publisher's clock when it observed the change, in Unix
    /// milliseconds.
    pub observed_at_unix_ms: u64,
}

/// A rule a decoded row breaks. [`IndexRowInvalid::code`] is the wire word a
/// refusal names and the refused fixture's file name carries.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexRowInvalid {
    /// A host row carries a `lane` member: its key names the lane.
    #[error("a host row names its lane in its key, so its lane member is null")]
    LaneOutsideKey,
    /// A host row does not name its publishing installation.
    #[error("a host row names its host_id")]
    HostIdMissing,
    /// The row offers no option.
    #[error("a row offers at least one option")]
    OptionsEmpty,
    /// `recommended` names no offered option.
    #[error("recommended option {option} is not one of the row's options")]
    RecommendedNotOffered {
        /// The option.
        option: String,
    },
    /// A close member on a row of another state.
    #[error("{member} belongs to a {state} row")]
    ClosedMemberWithoutItsState {
        /// The member.
        member: &'static str,
        /// The state it belongs to.
        state: &'static str,
    },
    /// The routing authority is not the key's: an engine row is decided by
    /// the engine of its own session, a host row by its own host or the
    /// service, a service row by the service.
    #[error("the routing authority disagrees with the {publisher} key")]
    AuthorityDisagrees {
        /// The key's form.
        publisher: &'static str,
    },
    /// The embedded routing block breaks a context-free routing rule.
    #[error("routing: {0}")]
    Routing(#[from] RoutingInvalid),
}

impl IndexRowInvalid {
    /// The refusal's wire word.
    pub fn code(&self) -> &'static str {
        match self {
            Self::LaneOutsideKey => "lane_outside_key",
            Self::HostIdMissing => "host_id_missing",
            Self::OptionsEmpty => "options_empty",
            Self::RecommendedNotOffered { .. } => "recommended_not_offered",
            Self::ClosedMemberWithoutItsState { .. } => "closed_member_without_its_state",
            Self::AuthorityDisagrees { .. } => "authority_disagrees",
            Self::Routing(invalid) => invalid.code(),
        }
    }
}

/// Why [`decode`] or [`encode`] refused a row.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexRowError {
    /// More than [`INDEX_ROW_MAX_BYTES`] bytes.
    #[error("an index row of {len} bytes exceeds {INDEX_ROW_MAX_BYTES}")]
    TooLarge {
        /// The length.
        len: usize,
    },
    /// Not a row's shape.
    #[error("not an index row: {detail}")]
    Decode {
        /// Serde's message.
        detail: String,
    },
    /// A rule the row breaks.
    #[error(transparent)]
    Invalid(#[from] IndexRowInvalid),
}

/// The input [`IndexRow::publish_id`] hashes: compact JSON of the key, the
/// revision and the phase, in that member order. Tokens never need a JSON
/// escape, so the bytes are one spelling.
#[derive(Serialize)]
struct PublishIdInput<'a> {
    key: &'a IndexKey,
    revision: u64,
    phase: Phase,
}

impl IndexRow {
    /// The row's phase.
    pub fn phase(&self) -> Phase {
        self.state.phase()
    }

    /// The row's lane: the key's for a host row, the `lane` member
    /// otherwise (absent for a standalone engine).
    pub fn lane(&self) -> Option<&LaneIdentity> {
        match &self.key {
            IndexKey::Host { lane, .. } => Some(lane),
            IndexKey::Engine { .. } | IndexKey::Service { .. } => self.lane.as_ref(),
        }
    }

    /// The bytes [`IndexRow::publish_id`] hashes.
    pub fn publish_id_input(&self) -> Vec<u8> {
        let input = PublishIdInput {
            key: &self.key,
            revision: self.revision.get(),
            phase: self.phase(),
        };
        // A key of bounded tokens and two scalars always serializes.
        serde_json::to_vec(&input).unwrap_or_default()
    }

    /// The publish operation id (contract rule 3): `sha256:` and the hex
    /// SHA-256 of [`IndexRow::publish_id_input`]. The open row and the close
    /// row of one revision differ; a repeat of either is the same id.
    pub fn publish_id(&self) -> Digest {
        let text = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(self.publish_id_input()))
        );
        Digest::new(&text).expect("a SHA-256 hex digest is a payload digest")
    }

    /// Whether this row replaces `earlier` in the index: the same key at a
    /// greater `(revision, phase)`.
    pub fn supersedes(&self, earlier: &IndexRow) -> bool {
        self.key == earlier.key
            && (self.revision, self.phase()) > (earlier.revision, earlier.phase())
    }

    /// The row's rules, in [`IndexRowInvalid::code`] order: a host row's
    /// `lane` is `null` and its `host_id` present; at least one option, and a
    /// `recommended` that names one; `answered_via` and `option_id` only on
    /// an `answered` row and `superseded_by` only on a `superseded` row; an
    /// embedded routing block keeps the context-free routing rules and an
    /// authority that agrees with the key.
    pub fn check(&self) -> Result<(), IndexRowInvalid> {
        if let IndexKey::Host { .. } = self.key {
            if self.lane.is_some() {
                return Err(IndexRowInvalid::LaneOutsideKey);
            }
            if self.host_id.is_none() {
                return Err(IndexRowInvalid::HostIdMissing);
            }
        }
        if self.options.is_empty() {
            return Err(IndexRowInvalid::OptionsEmpty);
        }
        if let Some(recommended) = &self.recommended
            && !self
                .options
                .iter()
                .any(|option| option.option_id == *recommended)
        {
            return Err(IndexRowInvalid::RecommendedNotOffered {
                option: recommended.as_str().to_owned(),
            });
        }
        let answered = self.state == IndexState::Answered;
        for (member, present, owner, state) in [
            (
                "answered_via",
                self.answered_via.is_some(),
                answered,
                "answered",
            ),
            ("option_id", self.option_id.is_some(), answered, "answered"),
            (
                "superseded_by",
                self.superseded_by.is_some(),
                self.state == IndexState::Superseded,
                "superseded",
            ),
        ] {
            if present && !owner {
                return Err(IndexRowInvalid::ClosedMemberWithoutItsState { member, state });
            }
        }
        if let Some(routing) = &self.routing {
            routing.check_shape()?;
            self.check_authority(&routing.authority)?;
        }
        Ok(())
    }

    fn check_authority(&self, authority: &Authority) -> Result<(), IndexRowInvalid> {
        let agrees = match (&self.key, authority) {
            (IndexKey::Engine { session, .. }, Authority::Engine(engine)) => engine == session,
            (IndexKey::Host { .. }, Authority::Host(host)) => {
                self.host_id.as_ref().is_none_or(|id| id == host)
            }
            (IndexKey::Host { .. } | IndexKey::Service { .. }, Authority::Service) => true,
            _ => false,
        };
        if agrees {
            return Ok(());
        }
        let publisher = match self.key.publisher() {
            Publisher::Engine => "engine",
            Publisher::Host => "host",
            Publisher::Service => "service",
        };
        Err(IndexRowInvalid::AuthorityDisagrees { publisher })
    }
}

/// Decode and check one row of at most [`INDEX_ROW_MAX_BYTES`] bytes.
pub fn decode(bytes: &[u8]) -> Result<IndexRow, IndexRowError> {
    if bytes.len() > INDEX_ROW_MAX_BYTES {
        return Err(IndexRowError::TooLarge { len: bytes.len() });
    }
    let row: IndexRow = serde_json::from_slice(bytes).map_err(|error| IndexRowError::Decode {
        detail: error.to_string(),
    })?;
    row.check()?;
    Ok(row)
}

/// Encode a checked row as compact JSON within [`INDEX_ROW_MAX_BYTES`].
pub fn encode(row: &IndexRow) -> Result<Vec<u8>, IndexRowError> {
    row.check()?;
    let bytes = serde_json::to_vec(row).map_err(|error| IndexRowError::Decode {
        detail: error.to_string(),
    })?;
    if bytes.len() > INDEX_ROW_MAX_BYTES {
        return Err(IndexRowError::TooLarge { len: bytes.len() });
    }
    Ok(bytes)
}
