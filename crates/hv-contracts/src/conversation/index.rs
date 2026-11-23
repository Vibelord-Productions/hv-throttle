//! The decisions-index row and its publisher contract (LNS-FR-16, XC-14,
//! HVS-FR-94; owner-decisions plan G3; agreed with Rocket! and folded into
//! the service's decisions-index contract).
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
//! `recommended`, `effect` as the item's display text, and a closed row's
//! `close_cause` is one of pull request 149's `PromptCloseCause` words
//! (`host_gone` included for the set, never published: the platform alone
//! mints it; there is no `withdrawn`: an explicit withdrawal closes as
//! `cancelled`),
//! with `answered_via`, `option_id` and `superseded_by` on the cause that
//! owns them.
//!
//! A host row and a service row carry decision text, the first question's
//! text and its option labels, and never terminal content (LNS-NFR-08): no
//! screen bytes, no transcript and no conversation body. An engine row
//! carries no request text at all (the coordinator's 5c-1b ruling, 23 Nov
//! 2026): its `title`, every option `label`, `blocks` and `effect` are
//! `null`, because what a request says stays in the engine's own record and
//! a person reads it by opening the conversation
//! ([`IndexRowInvalid::EngineRowCarriesText`],
//! [`IndexRowInvalid::TextMissing`]).
//!
//! A row without a routing block is a lane-local item: the index takes its
//! audience to be the lane's owner principal. `routing` is then omitted from
//! the encoding, and a `"routing": null` member is refused on decode.
//!
//! # Bounds
//!
//! A row is at most [`INDEX_ROW_MAX_BYTES`] (16 KiB, four lanes2 text
//! bounds) encoded. Its texts have their own registered limits inside that
//! bound, each derived from a lanes2 bound: the title
//! ([`INDEX_TITLE_MAX_BYTES`]), each option label
//! ([`INDEX_OPTION_LABEL_MAX_BYTES`]) and `blocks` and `effect`
//! ([`INDEX_NOTE_MAX_BYTES`]). A row with every member at its limit and no
//! character that JSON escapes fits the row bound (a test builds it); a
//! publisher shortens a longer source text with [`clip`], and a row whose
//! escaped encoding still exceeds the bound is refused [`INDEX_ROW_TOO_LARGE`].
//!
//! # The key
//!
//! [`IndexKey`] has one form per authority, tagged by `kind`:
//!
//! - `{"kind": "engine", "session", "request"}`: an engine item, published
//!   by hv-agent and keyed by the native session id and the request id;
//! - `{"kind": "host", "lane", "prompt"}`: a host item, published by the
//!   Lanes host and keyed by the lane's [`LaneIdentity`] and the prompt id;
//! - `{"kind": "service", "module", "item"}`: a service item, written by
//!   the service itself in the unit of work of its decision, never
//!   published through `action.inbox.publish`.
//!
//! A key of none of these forms is refused on decode. Every row also carries
//! its `revision`. An engine row carries `lane` when Lanes launched the
//! engine, and `null` for a standalone engine (Just me); a host row's lane is
//! in its key, so its `lane` member is `null`
//! ([`IndexRowInvalid::LaneOutsideKey`]), and it names its publishing
//! installation in `host_id`, as does an engine row whose lane a Lanes host
//! carries. Only a service row names the `service` authority, and only an
//! engine row is a `result`.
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
//! **The precondition the publisher relies on:** `(lane, prompt, revision,
//! phase)` never repeats for one `host_id`; a host must persist its
//! revision floor across restarts (lanes-runtime follow-up). Today the
//! sequencer keeps the floor in memory only (`LaneSequencer`'s
//! `revision_floor`), so a host restart opens a re-observed prompt at
//! revision 1 again; the follow-up persists the floor in the host store and
//! seeds the sequencer from it at start, with the restart test. Neither a
//! native generation nor a host epoch joins the key.
//!
//! # The publisher contract
//!
//! 1. **One row per prompt revision, the closing one included.** A publisher
//!    publishes a row when an item opens or moves to a new revision, and one
//!    more when it closes (`phase: closed` with its `close_cause`).
//! 2. **At least once, from an outbox.** A row is written to the publisher's
//!    outbox when the authority's state changes and is offered until the
//!    index acknowledges it; the outbox, not the caller, retries.
//! 3. **Idempotent by a derived operation id.** [`IndexRow::publish_id`] is
//!    a pure function of `(key, revision, phase)`. In the Lanes host a prompt
//!    closes at the revision it was open at (lanes-core's close names "the
//!    revision clients saw open"), and a reopen takes the next revision with
//!    phase `open`. A close at the open revision is therefore legal and
//!    supersedes that revision's open phase; `(key, revision)` alone would
//!    make the close row a duplicate of its open row. A repeat of either row
//!    has the same id. The index applies a row once per id and keeps, per
//!    key, the row with the greatest `(revision, phase)`
//!    ([`IndexRow::supersedes`]). The same id with other content (every
//!    member but `observed_at_unix_ms` compared, [`judge_republish`]) is
//!    refused [`REVISION_CONFLICT`]: two rows under one id is a publisher
//!    defect.
//! 4. **`index_unavailable` retries with backoff from the outbox.** A
//!    publisher treats [`INDEX_UNAVAILABLE`] (and a transport failure) as
//!    retryable: the row stays in the outbox and is offered again after the
//!    publisher's backoff, a registered setting of its owner.
//!    [`INDEX_ROW_TOO_LARGE`], [`INDEX_ROW_INVALID`] and
//!    [`REVISION_CONFLICT`] are not retried.
//! 5. **Publishing never blocks or fails the turn or custody.** The decision
//!    stays local and authoritative (the engine's compare-and-set, the
//!    host's custody); the index is derived. An index outage delays rows; it
//!    never delays, refuses or rolls back an answer.
//! 6. **Each authority publishes only its own items** ([`IndexKey::publisher`]):
//!    hv-agent publishes engine rows and the Lanes host host rows; the
//!    service writes service rows itself. Nothing is published twice when
//!    several run.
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

use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};

use super::envelope::{Authority, LaneIdentity, Routing, RoutingInvalid};
use crate::ident::{
    BoundError, BoundedVec, Digest, Id, LABEL_MAX_BYTES, Label, Limit, Name, PROMPT_OPTIONS_MAX,
    PROMPT_QUESTIONS_MAX, TEXT_MAX_BYTES, Text,
};
use crate::model::{WireEnum, wire_enum};

/// The index's refusal a publisher retries with backoff from its outbox.
pub const INDEX_UNAVAILABLE: &str = "index_unavailable";

/// The index's refusal of a row over [`INDEX_ROW_MAX_BYTES`] or a member
/// over its limit; the detail names the bound. Not retried.
pub const INDEX_ROW_TOO_LARGE: &str = "index_row_too_large";

/// The index's refusal of a row that does not decode or breaks a row rule.
/// Not retried.
pub const INDEX_ROW_INVALID: &str = "index_row_invalid";

/// The index's refusal of a row whose publish id it already holds with other
/// content. Not retried.
pub const REVISION_CONFLICT: &str = "revision_conflict";

/// The index's refusal of a publish that would open one more row in an
/// engine session already holding [`INDEX_OPEN_ROWS_PER_SESSION`] open rows.
/// Nothing is written. Not retried until a row of that session closes.
pub const INDEX_SESSION_FULL: &str = "index_session_full";

/// The largest encoded row, in bytes: four lanes2 text bounds, 16 KiB.
pub const INDEX_ROW_MAX_BYTES: usize = 4 * TEXT_MAX_BYTES;

/// The most open rows one engine session holds in the index (contract
/// section 3.8). The publisher's outbox and the index read this one number.
/// A revision or the close of a row the session already holds is never
/// refused by it.
pub const INDEX_OPEN_ROWS_PER_SESSION: u32 = 64;

/// The largest title (the first question's text), in bytes: a quarter of the
/// lanes2 text bound. The list truncates it again for display. A host or
/// service row carries it; an engine row's is `null` (5c-1b).
pub const INDEX_TITLE_MAX_BYTES: usize = TEXT_MAX_BYTES / 4;

/// The largest option label, in bytes: a quarter of the lanes2 label bound,
/// so the [`PROMPT_OPTIONS_MAX`] options of a full row fit the row bound.
pub const INDEX_OPTION_LABEL_MAX_BYTES: usize = LABEL_MAX_BYTES / 4;

/// The largest `blocks` or `effect` text, in bytes: a quarter of the lanes2
/// text bound.
pub const INDEX_NOTE_MAX_BYTES: usize = TEXT_MAX_BYTES / 4;

/// A row's title.
pub type Title = Text<INDEX_TITLE_MAX_BYTES>;

/// An option's label in a row.
pub type OptionLabel = Text<INDEX_OPTION_LABEL_MAX_BYTES>;

/// A row's `blocks` or `effect` text.
pub type Note = Text<INDEX_NOTE_MAX_BYTES>;

/// `text` within `MAX` bytes: unchanged when it fits, else cut at the last
/// character boundary that leaves room for `…` and ended with it. Both
/// publishers shorten a source text this way, so one item clips alike on
/// every surface. Refuses an empty text or one with a control character
/// other than newline and tab, as [`Text`] does.
pub fn clip<const MAX: usize>(text: &str) -> Result<Text<MAX>, BoundError> {
    if text.len() <= MAX {
        return Text::new(text);
    }
    let ellipsis = "\u{2026}";
    let mut end = MAX.saturating_sub(ellipsis.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    Text::new(&format!("{}{ellipsis}", &text[..end]))
}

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
    /// A service-authority item, written by the service for the module that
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
    /// The service itself, which writes service rows (never published).
    Service,
}

impl Publisher {
    /// The key form's wire word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Engine => "engine",
            Self::Host => "host",
            Self::Service => "service",
        }
    }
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

wire_enum! {
    /// What a decision item asks for: the `prompt_opened` kinds of pull request
    /// 149 and a Work result, shared by the index and engine requests.
    pub enum DecisionKind {
        /// A question with options.
        Question = "question",
        /// A permission (approve or reject).
        Permission = "permission",
        /// Free input: the owner's list never answers it inline; it shows
        /// "answer in the lane" and Jump.
        Input = "input",
        /// A Work result to accept or reject (engine rows only).
        Result = "result",
        /// A commission card (S15): commit or revise.
        Commission = "commission",
    }
}

wire_enum! {
    /// Which answer an option is, when the source says (pull request 149's
    /// `OptionRole`), shared by the index and engine requests. A client
    /// binds a key to an option by its id, never by its role.
    pub enum OptionRole {
        /// The option approves.
        Approve = "approve",
        /// The option rejects.
        Reject = "reject",
        /// The option takes the person's own words.
        Custom = "custom",
    }
}

/// One option of the item's first question (pull request 149's
/// `PromptOption`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexOption {
    /// The option's id; an answer binds it.
    pub option_id: Id,
    /// Its display label, at most [`INDEX_OPTION_LABEL_MAX_BYTES`]: present
    /// on a host or service row, `null` on an engine row (the coordinator's
    /// 5c-1b ruling, 23 Nov 2026: what a request says stays in the engine's
    /// own record; a person reads it by opening the conversation).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub label: Option<OptionLabel>,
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

/// Whether the item is open at the row's revision. The publish id keys on
/// it (contract rule 3); it orders `open` before `closed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// The item is open at the revision.
    Open,
    /// The item closed at the revision.
    Closed,
}

impl WireEnum for Phase {
    const ALL: &'static [Self] = &[Self::Open, Self::Closed];

    fn wire(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

/// Why a closed item closed: pull request 149's `PromptCloseCause`, the
/// set the decisions-index contract names. There is no `withdrawn`: an
/// explicit withdrawal is `cancelled`. `host_gone` is in the set because
/// the platform mints it for a host that left; no publisher sends it and
/// the index never mints it, so a published row carrying it is refused
/// ([`IndexRowInvalid::HostGoneNotPublished`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseCause {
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
    /// The host left and did not come back within the platform's grace
    /// (platform-minted; never published).
    HostGone,
    /// The host could not read the lane's screen, so it cannot verify an
    /// answer for it.
    CaptureUnavailable,
}

impl WireEnum for CloseCause {
    const ALL: &'static [Self] = &[
        Self::Answered,
        Self::Superseded,
        Self::Expired,
        Self::Cancelled,
        Self::GenerationEnded,
        Self::LaneGone,
        Self::HostGone,
        Self::CaptureUnavailable,
    ];

    fn wire(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Superseded => "superseded",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::GenerationEnded => "generation_ended",
            Self::LaneGone => "lane_gone",
            Self::HostGone => "host_gone",
            Self::CaptureUnavailable => "capture_unavailable",
        }
    }
}

/// Decode a member that may be omitted but is never `null`: present means
/// a value.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// One decisions-index row (module documentation). Every member is present
/// on the wire, a member that may be empty as `null`, except `routing`,
/// which is omitted for a lane-local item and never `null`.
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
    /// The first question's text, at most [`INDEX_TITLE_MAX_BYTES`]:
    /// present on a host or service row, `null` on an engine row (the
    /// coordinator's 5c-1b ruling, 23 Nov 2026: what a request says stays in
    /// the engine's own record; a person reads it by opening the
    /// conversation).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Title>,
    /// How many questions the item asks, one to four; an item with more
    /// than one opens in its lane.
    pub question_count: Limit<PROMPT_QUESTIONS_MAX>,
    /// The first question's options, one to [`PROMPT_OPTIONS_MAX`].
    pub options: BoundedVec<IndexOption, PROMPT_OPTIONS_MAX>,
    /// The agent's pick among `options`, never preselected.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub recommended: Option<Id>,
    /// What waits on the answer, at most [`INDEX_NOTE_MAX_BYTES`]; `null` on
    /// an engine row (5c-1b).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub blocks: Option<Note>,
    /// Whether the approved effect can be undone.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub undoable: Option<bool>,
    /// What an approval does, as display text ("If you approve: main moves
    /// to 4f2a91c"), at most [`INDEX_NOTE_MAX_BYTES`]; an A47 class for it
    /// is later work; `null` on an engine row (5c-1b).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effect: Option<Note>,
    /// When the authority stops waiting, in Unix milliseconds.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub expires_at_unix_ms: Option<NonZeroU64>,
    /// The routing block that applies at this revision (the
    /// `lanes.routing/1` sibling's). Omitted for a lane-local item, whose
    /// audience the index takes to be the lane's owner principal; never
    /// `null`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub routing: Option<Routing>,
    /// Open or closed at this revision.
    pub phase: Phase,
    /// Why it closed: present exactly when `phase` is `closed`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub close_cause: Option<CloseCause>,
    /// Where it was answered (an `answered` close only).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub answered_via: Option<AnsweredVia>,
    /// The option the answer chose (an `answered` close only).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub option_id: Option<Id>,
    /// The item that replaced it (a `superseded` close only).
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

/// A rule a decoded row breaks. [`IndexRowInvalid::code`] names the rule;
/// the index answers every one [`INDEX_ROW_INVALID`] with that detail.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexRowInvalid {
    /// A host row carries a `lane` member: its key names the lane.
    #[error("a host row names its lane in its key, so its lane member is null")]
    LaneOutsideKey,
    /// A host row, or an engine row with a lane, does not name its
    /// publishing installation.
    #[error("a host row and an engine row with a lane name their host_id")]
    HostIdMissing,
    /// An engine row carries request text: a title, an option label,
    /// `blocks` or `effect` (the coordinator's 5c-1b ruling, 23 Nov 2026).
    /// Names the first such member.
    #[error("an engine row carries no request text, but its {member} is present")]
    EngineRowCarriesText {
        /// The member.
        member: &'static str,
    },
    /// A host or service row whose title or an option label is `null`.
    #[error("a host or service row carries its request text, but its {member} is null")]
    TextMissing {
        /// The member.
        member: &'static str,
    },
    /// A row other than `input` offers no option.
    #[error("a row offers at least one option unless it asks for input")]
    OptionsEmpty,
    /// `recommended` names no offered option.
    #[error("recommended option {option} is not one of the row's options")]
    RecommendedNotOffered {
        /// The option.
        option: String,
    },
    /// A `result` row that is not an engine row.
    #[error("only an engine row is a result")]
    ResultOutsideEngine,
    /// `close_cause` is present on an open row or absent on a closed one.
    #[error("close_cause is present exactly when the phase is closed")]
    CloseCauseMismatch,
    /// A published row closed `host_gone`, which only the platform mints.
    #[error("host_gone is never published")]
    HostGoneNotPublished,
    /// A close member on a row of another close cause.
    #[error("{member} belongs to a {cause} close")]
    ClosedMemberWithoutItsCause {
        /// The member.
        member: &'static str,
        /// The close cause it belongs to.
        cause: &'static str,
    },
    /// The routing authority is not the key's: an engine row is decided by
    /// the engine of its own session, a host row by its own host, a service
    /// row by the service.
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
    /// The rule's word: the detail of an [`INDEX_ROW_INVALID`] refusal and the
    /// refused fixture's file name.
    pub fn code(&self) -> &'static str {
        match self {
            Self::LaneOutsideKey => "lane_outside_key",
            Self::HostIdMissing => "host_id_missing",
            Self::EngineRowCarriesText { .. } => "engine_row_carries_text",
            Self::TextMissing { .. } => "text_missing",
            Self::OptionsEmpty => "options_empty",
            Self::RecommendedNotOffered { .. } => "recommended_not_offered",
            Self::ResultOutsideEngine => "result_outside_engine",
            Self::CloseCauseMismatch => "close_cause_mismatch",
            Self::HostGoneNotPublished => "host_gone_not_published",
            Self::ClosedMemberWithoutItsCause { .. } => "closed_member_without_its_cause",
            Self::AuthorityDisagrees { .. } => "authority_disagrees",
            Self::Routing(invalid) => invalid.code(),
        }
    }
}

/// Why [`decode`] or [`encode`] refused a row.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IndexRowError {
    /// More than [`INDEX_ROW_MAX_BYTES`] bytes.
    #[error("an index row of {len} bytes exceeds the {max}-byte row bound")]
    TooLarge {
        /// The length.
        len: usize,
        /// The bound, [`INDEX_ROW_MAX_BYTES`].
        max: usize,
    },
    /// Not a row's shape, or a member over its limit.
    #[error("not an index row: {detail}")]
    Decode {
        /// Serde's message.
        detail: String,
    },
    /// A rule the row breaks.
    #[error(transparent)]
    Invalid(#[from] IndexRowInvalid),
}

impl IndexRowError {
    /// The index's refusal code: [`INDEX_ROW_TOO_LARGE`] for the row bound or a
    /// member over its limit (the detail names the bound), [`INDEX_ROW_INVALID`]
    /// for any other decode refusal and every rule.
    pub fn refusal(&self) -> &'static str {
        match self {
            Self::TooLarge { .. } => INDEX_ROW_TOO_LARGE,
            Self::Decode { detail } if is_over_limit(detail) => INDEX_ROW_TOO_LARGE,
            Self::Decode { .. } | Self::Invalid(_) => INDEX_ROW_INVALID,
        }
    }
}

/// Whether a serde message is a member over its byte or item limit (the
/// `bound:` text of [`BoundError::TooLong`] or [`BoundError::TooMany`];
/// serde appends the position).
fn is_over_limit(detail: &str) -> bool {
    let Some(from) = detail.find("bound: ") else {
        return false;
    };
    let rest = &detail[from..];
    let text = rest.find(" at line ").map_or(rest, |end| &rest[..end]);
    matches!(
        BoundError::from_message(text),
        Some(BoundError::TooLong { .. } | BoundError::TooMany { .. })
    )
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
            phase: self.phase,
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
        self.key == earlier.key && (self.revision, self.phase) > (earlier.revision, earlier.phase)
    }

    /// The row's rules: a host row's `lane` is `null` and its `host_id`
    /// present, as is an engine row's `host_id` when it has a lane; only an
    /// engine row is a `result`; an engine row carries no request text (no
    /// title, option label, `blocks` or `effect`) and a host or service row
    /// has its title and every option label; at least one option unless the
    /// row asks for `input`, and a `recommended` that names one;
    /// `close_cause` exactly on a closed row and never `host_gone`;
    /// `answered_via` and `option_id`
    /// only on an `answered` close and `superseded_by` only on a
    /// `superseded` one; an embedded routing block keeps the context-free
    /// routing rules and an authority that agrees with the key.
    pub fn check(&self) -> Result<(), IndexRowInvalid> {
        match self.key {
            IndexKey::Host { .. } => {
                if self.lane.is_some() {
                    return Err(IndexRowInvalid::LaneOutsideKey);
                }
                if self.host_id.is_none() {
                    return Err(IndexRowInvalid::HostIdMissing);
                }
            }
            IndexKey::Engine { .. } if self.lane.is_some() && self.host_id.is_none() => {
                return Err(IndexRowInvalid::HostIdMissing);
            }
            _ => {}
        }
        if self.kind == DecisionKind::Result && self.key.publisher() != Publisher::Engine {
            return Err(IndexRowInvalid::ResultOutsideEngine);
        }
        self.check_text()?;
        if self.options.is_empty() && self.kind != DecisionKind::Input {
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
        if (self.phase == Phase::Closed) != self.close_cause.is_some() {
            return Err(IndexRowInvalid::CloseCauseMismatch);
        }
        if self.close_cause == Some(CloseCause::HostGone) {
            return Err(IndexRowInvalid::HostGoneNotPublished);
        }
        let answered = self.close_cause == Some(CloseCause::Answered);
        let superseded = self.close_cause == Some(CloseCause::Superseded);
        for (member, present, owner, cause) in [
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
                superseded,
                "superseded",
            ),
        ] {
            if present && !owner {
                return Err(IndexRowInvalid::ClosedMemberWithoutItsCause { member, cause });
            }
        }
        if let Some(routing) = &self.routing {
            routing.check_shape()?;
            self.check_authority(&routing.authority)?;
        }
        Ok(())
    }

    /// The 5c-1b rules: an engine row has no request text, and a host or
    /// service row has its title and every option label. Names the first
    /// offending member in the order title, label, `blocks`, `effect`.
    fn check_text(&self) -> Result<(), IndexRowInvalid> {
        let labels_present = self.options.iter().any(|option| option.label.is_some());
        let labels_missing = self.options.iter().any(|option| option.label.is_none());
        if self.key.publisher() == Publisher::Engine {
            let carried = [
                ("title", self.title.is_some()),
                ("label", labels_present),
                ("blocks", self.blocks.is_some()),
                ("effect", self.effect.is_some()),
            ];
            if let Some((member, _)) = carried.into_iter().find(|(_, present)| *present) {
                return Err(IndexRowInvalid::EngineRowCarriesText { member });
            }
        } else if self.title.is_none() {
            return Err(IndexRowInvalid::TextMissing { member: "title" });
        } else if labels_missing {
            return Err(IndexRowInvalid::TextMissing { member: "label" });
        }
        Ok(())
    }

    fn check_authority(&self, authority: &Authority) -> Result<(), IndexRowInvalid> {
        let agrees = match (&self.key, authority) {
            (IndexKey::Engine { session, .. }, Authority::Engine(engine)) => engine == session,
            (IndexKey::Host { .. }, Authority::Host(host)) => {
                self.host_id.as_ref().is_none_or(|id| id == host)
            }
            (IndexKey::Service { .. }, Authority::Service) => true,
            _ => false,
        };
        if agrees {
            Ok(())
        } else {
            Err(IndexRowInvalid::AuthorityDisagrees {
                publisher: self.key.publisher().as_str(),
            })
        }
    }
}

/// What the index does with `incoming` when it holds `stored` (contract
/// rule 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Republish {
    /// The publish ids differ: not a republish.
    Distinct,
    /// The same content under the same id: a replay, which changes nothing.
    Replay,
    /// Other content under the same id: refused [`REVISION_CONFLICT`].
    Conflict,
}

/// Judge `incoming` against `stored`: the same publish id with the same
/// content, every member but `observed_at_unix_ms` compared, is a replay;
/// with other content, a conflict.
pub fn judge_republish(stored: &IndexRow, incoming: &IndexRow) -> Republish {
    if stored.publish_id() != incoming.publish_id() {
        return Republish::Distinct;
    }
    let observed = IndexRow {
        observed_at_unix_ms: stored.observed_at_unix_ms,
        ..incoming.clone()
    };
    if observed == *stored {
        Republish::Replay
    } else {
        Republish::Conflict
    }
}

/// Decode and check one row of at most [`INDEX_ROW_MAX_BYTES`] bytes.
pub fn decode(bytes: &[u8]) -> Result<IndexRow, IndexRowError> {
    if bytes.len() > INDEX_ROW_MAX_BYTES {
        return Err(IndexRowError::TooLarge {
            len: bytes.len(),
            max: INDEX_ROW_MAX_BYTES,
        });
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
        return Err(IndexRowError::TooLarge {
            len: bytes.len(),
            max: INDEX_ROW_MAX_BYTES,
        });
    }
    Ok(bytes)
}
