//! What the conversation record's word 12 admits (VIBE-4048, integration's
//! ruling of 29 November 2026, agreed by Rocket!): the count `unread` on the
//! typed head of a walk's result.
//!
//! The lists keep word 4's shape ([`super::word4`]). A later addition needs a
//! later record word and its own decision row.

use super::word4::{AbsentOnlyMember, ListedKind, ListedValue};

/// The record word these lists admit. The number is provisional: numbered
/// by landing order, the next free word when it folds.
pub const WORD: u32 = 12;

/// Word 12's absent-only members.
pub const WORD12_MEMBERS: &[AbsentOnlyMember] = &[
    // VIBE-4048: `unread` on the Grep, Glob and Ls heads of a walk's result,
    // journalled in an attempt's completed status. The tool result has no
    // exported schema, so the row is read by its decoder only (as word 7's
    // journal row is).
    AbsentOnlyMember {
        document: "rocket.engine-journal",
        type_name: "StructuredResult",
        member: "unread",
        pointer: "",
        word: WORD,
    },
];

/// Word 12 adds no closed values.
pub const WORD12_VALUES: &[ListedValue] = &[];

/// Word 12 adds no engine record kind.
pub const WORD12_KINDS: &[ListedKind] = &[];
