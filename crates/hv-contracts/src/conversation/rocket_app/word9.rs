//! What the conversation record's word 9 admits: the execution reason
//! `throttle_call_failed`, the end at once of a model call (VIBE-3832). The
//! reader lands with the writer in one member, so older readers refuse this
//! closed value by record word before decoding it.
//!
//! The lists keep word 4's shape ([`super::word4`]). A later addition needs a
//! later record word and its own decision row.

use super::word4::{AbsentOnlyMember, ListedKind, ListedValue};

/// The record word these lists admit. The number is provisional: numbered
/// by landing order, the next free word when it folds.
pub const WORD: u32 = 9;

/// Word 9 adds no optional members.
pub const WORD9_MEMBERS: &[AbsentOnlyMember] = &[];

/// The new closed execution reason word 9 admits.
pub const WORD9_VALUES: &[ListedValue] = &[
    // VIBE-3832: the end at once of a model call (the coordinator's ruling of 27 November 2026).
    ListedValue {
        type_name: "ExitReason",
        value: "throttle_call_failed",
        word: WORD,
    },
];

/// Word 9 adds no engine record kind.
pub const WORD9_KINDS: &[ListedKind] = &[];
