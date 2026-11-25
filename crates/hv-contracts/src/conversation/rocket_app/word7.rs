//! What the conversation record's word 7 admits: the one record word of
//! VIBE-3724 (Hyper's tool permission: the first-call offer) and VIBE-3726
//! (Hyper's conversation in 0.7), integration's form
//! `lanes/integration/hyper-tool-permission-answer-words-form-20261123.md`
//! with its Amendments 1 to 6. One contract member, readers first: every
//! reader changes once. The number is PROVISIONAL: the record word is
//! numbered by landing order (the next free word when it folds; word 6 is
//! record-format's readers member).
//!
//! The lists keep word 4's shape ([`super::word4`]) and its rules: each
//! member is absent when there is no fact, never written as `null`, and a
//! record without it encodes byte for byte as before. The record step raises
//! a session to this word by compare-and-set immediately before the first
//! append that carries a listed member, value or kind; an append that
//! carries none leaves the word as it is. A later addition is a later word.

use super::word4::{AbsentOnlyMember, ListedKind, ListedValue};

/// The record word these lists admit (provisional; see the module text).
pub const WORD: u32 = 7;

const fn member(type_name: &'static str, member: &'static str) -> AbsentOnlyMember {
    AbsentOnlyMember {
        document: "rocket.app/1",
        type_name,
        member,
        pointer: "",
        word: WORD,
    }
}

/// The members this word adds as absent-only.
pub const WORD7_MEMBERS: &[AbsentOnlyMember] = &[
    // VIBE-3724: the offered set and the all-built-in-tools ceiling.
    member("ServerRequest", "offered"),
    member("ApprovalBody", "all_tools"),
    // VIBE-3726 A1: what a call touched, what admitted it, why a floor refused it.
    member("ToolBody", "target"),
    member("ToolBody", "admitted_by"),
    member("ToolBody", "refusal"),
    // VIBE-3726 A6: the work stretch's summary, on the item envelope.
    member("Item", "stretch_summary"),
    // VIBE-3726 A1: which part of a reply an assistant message is.
    member("MessageBody", "part"),
    // VIBE-3724 (Amendment 1, point 6): the grant's scope word, on the
    // engine journal's PolicyGrant record. The policy port exports no
    // schema, so its row is read by its decoder only (as word 4's
    // inference rows are); absent reads as today's meaning.
    AbsentOnlyMember {
        document: "rocket.engine-journal",
        type_name: "SessionGrant",
        member: "scope",
        pointer: "",
        word: WORD,
    },
];

const fn value(type_name: &'static str, value: &'static str) -> ListedValue {
    ListedValue {
        type_name,
        value,
        word: WORD,
    }
}

/// The new values of required enums this word admits; an older reader
/// refuses the value itself.
pub const WORD7_VALUES: &[ListedValue] = &[
    // VIBE-3724: the two standing answers, on the answer and in the Work record.
    value("ApprovalDecision", "allow_tool"),
    value("ApprovalDecision", "allow_all_tools"),
    value("ApprovalDecisionWord", "allow_tool"),
    value("ApprovalDecisionWord", "allow_all_tools"),
    // VIBE-3726 A1: the call's kind word (Amendment 6).
    value("ToolOperation", "edit"),
    value("ToolOperation", "command"),
    value("ToolOperation", "fetch"),
    value("ToolOperation", "agent"),
    // VIBE-3726 A5: the inline explainer, a new item kind.
    value("ItemKind", "explainer"),
];

/// This word admits no new engine record kind (the engine's journal keeps
/// its kinds; a standing grant is today's PolicyGrant record).
pub const WORD7_KINDS: &[ListedKind] = &[];
