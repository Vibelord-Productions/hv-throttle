//! The conformance kit's expectation document (PRD section 5B.22 rule 6;
//! harness model HC-10).
//!
//! Web and Swift renderers prove parity semantically, by golden item
//! streams with expected semantics, not by pixels. A stream lives in
//! `crates/hv-contracts/conformance/rocket.app/<stream>/` as two files that
//! Rust writes (`tests/conformance_fixtures.rs`): `events.jsonl`, one
//! `rpc_notification` frame per line, and `expect.json`, one
//! [`Expectation`]. A renderer folds the events, renders them, and checks
//! every [`ItemExpectation`] with substring and set checks over the
//! rendered text and the role of each span, never width, glyph or colour.
//! Every leg is judged by events, never by elapsed time; a leg a renderer
//! does not claim is not claimed, never passed.

use serde::{Deserialize, Serialize};

use super::ids::ItemId;
use super::item::{ActionId, ItemKind, ItemStatus};
use super::thread::TurnState;
use crate::ident::{BoundedVec, LIST_MAX, Label, Name, PAGE_MAX_ITEMS};
use crate::model::{RiskFlag, wire_enum};

wire_enum! {
    /// A conformance leg (Rocket! interface spec, part A, section 3.2).
    /// Each leg has a sabotage leg in the renderer's harness.
    pub enum ConformanceLeg {
        /// Messages, tools, file changes and errors: compact forms and
        /// statuses.
        C1 = "C1",
        /// Deltas, a checkpoint, a resume from a cursor and a lost delta.
        C2 = "C2",
        /// Two answers and a withdrawal: one committed decision.
        C3 = "C3",
        /// Readable, summary and opaque reasoning, and an omission.
        C4 = "C4",
        /// An inline terminal block: running, in the background, exited.
        C5 = "C5",
        /// Agent cards, workflow stages and a plan card.
        C6 = "C6",
        /// The context tree: checkpoint, compaction, context edit, label and
        /// branch summary.
        C7 = "C7",
        /// Artifact states and item usage, where unknown is never zero.
        C8 = "C8",
        /// Input ownership and dispositions.
        C9 = "C9",
        /// Result cards: verdict words, an undecided pass awaiting
        /// acceptance, a not-checked verdict with its blocking reason, and
        /// answers from another client.
        C10 = "C10",
    }
}

wire_enum! {
    /// A role token of the shared terminal renderer: the values of
    /// `hv_client::conversation::render::Role::token()`, copied so that an
    /// expectation needs no client type (design system `terminal.md`; the
    /// tokens of `tokens/tokens.json`). A test in `hv-client` asserts the two
    /// lists are equal.
    pub enum Role {
        /// Unstyled text.
        Plain = "plain",
        /// Body text.
        Fg = "fg",
        /// Secondary text.
        Muted = "muted",
        /// The faintest text.
        Faint = "faint",
        /// The accent.
        Accent = "accent",
        /// Information.
        Info = "info",
        /// Success.
        Success = "success",
        /// Attention.
        Warning = "warning",
        /// Danger.
        Danger = "danger",
        /// Model reasoning.
        Reasoning = "reasoning",
        /// Added diff lines and counts.
        DiffAdd = "diff-add",
        /// Removed diff lines and counts.
        DiffRemove = "diff-remove",
        /// The selection fill.
        Selection = "selection",
        /// Text on the selection fill.
        SelectionFg = "selection-fg",
        /// Rules and borders.
        Rule = "rule",
        /// Status: needs approval.
        StatusApproval = "status-approval",
        /// Status: needs input.
        StatusInput = "status-input",
        /// Status: working.
        StatusWorking = "status-working",
        /// Status: done.
        StatusDone = "status-done",
        /// Status: errored.
        StatusError = "status-error",
        /// Status: shell.
        StatusShell = "status-shell",
        /// Status: idle.
        StatusIdle = "status-idle",
    }
}

/// What every renderer of one stream must show, semantically.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    /// The stream: its directory name.
    pub stream: Name,
    /// The legs this stream exercises.
    pub claims: BoundedVec<ConformanceLeg, LIST_MAX>,
    /// Handoff cases whose client presentation this stream checks. These tags
    /// claim rendering only; runtime fault acceptance stays with each owner.
    pub client_render_cases: BoundedVec<Name, LIST_MAX>,
    /// The items, in the order a renderer must show them after folding.
    pub items: BoundedVec<ItemExpectation, PAGE_MAX_ITEMS>,
    /// Strings that must appear in no rendered line, such as a
    /// Throttle-internal token.
    pub hidden_text: BoundedVec<Label, LIST_MAX>,
    /// The items the fold must mark as having a gap (a lost delta).
    pub gaps: BoundedVec<ItemId, LIST_MAX>,
    /// The state of the stream's last turn.
    pub final_turn_state: TurnState,
    /// What the session's status row must say once the stream is read;
    /// `None` when the stream states nothing about it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub status_row: Option<StatusRowExpectation>,
}

/// What the session's status row must say once a stream is read: its state
/// words and the role its motion is painted in. A request that waits for a
/// person reads as such only when it is an approval: a Result awaiting
/// acceptance is not one, so a stream whose only open requests are Results
/// names "needs approval" and `status-approval` as absent (integration's kit
/// member of 21 November 2026, the coordinator's placement; Lanes' repair).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRowExpectation {
    /// Substrings the status row's state words must carry.
    pub must_show: BoundedVec<Label, LIST_MAX>,
    /// Substrings the status row's state words must not carry.
    pub must_hide: BoundedVec<Label, LIST_MAX>,
    /// The role the status row's motion is painted in when the colour tier
    /// is not plain; `None` when any role will do.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub role: Option<Role>,
    /// A role the status row's motion is never painted in when the colour
    /// tier is not plain; `None` when no role is excluded.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub role_absent: Option<Role>,
}

/// What a renderer must show for one item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemExpectation {
    /// The item.
    pub item: ItemId,
    /// Its kind.
    pub kind: ItemKind,
    /// Its status after folding, whose word the compact line carries
    /// whatever the glyph mode.
    pub status: ItemStatus,
    /// The role the status span carries when the colour tier is not plain;
    /// `None` when any role will do.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub status_role: Option<Role>,
    /// A role no span of the item's row carries when the colour tier is not
    /// plain; `None` when no role is excluded. A Result awaiting acceptance
    /// names `status-approval` here: it is not an approval, so neither its
    /// words nor its style may say so (member 14, 21 November 2026).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub status_role_absent: Option<Role>,
    /// Substrings that must appear in the item's compact line or expanded
    /// body.
    pub must_show: BoundedVec<Label, LIST_MAX>,
    /// Substrings that must not appear while the item is collapsed under
    /// the registry's display defaults.
    pub must_hide: BoundedVec<Label, LIST_MAX>,
    /// Whether the item is collapsed under the registry's display defaults.
    pub collapsed_by_default: bool,
    /// The action ids it offers, exactly.
    pub actions: BoundedVec<ActionId, LIST_MAX>,
    /// The risk flags that must be visible as words.
    pub risk_flags: BoundedVec<RiskFlag, LIST_MAX>,
}
