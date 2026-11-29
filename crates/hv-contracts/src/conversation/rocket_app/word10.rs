//! What the conversation record's word 10 admits: `AdmittedBy` `lfg`, a call
//! the session's standing /lfg allowed without asking, under the same floors
//! (VIBE-3724; CAD-3873 FINAL). The reader lands before the writer, so an
//! older reader refuses this closed value by record word before decoding it;
//! the record step raises a session to this word immediately before the first
//! append that carries it (rocket-update's writer).
//!
//! The lists keep word 4's shape ([`super::word4`]). A later addition needs a
//! later record word and its own decision row.

use super::word4::{AbsentOnlyMember, ListedKind, ListedValue};

/// The record word these lists admit. The number is provisional: numbered
/// by landing order, the next free word when it folds (agreed with
/// record-format, 29 November 2026).
pub const WORD: u32 = 10;

/// Word 10 adds no optional members.
pub const WORD10_MEMBERS: &[AbsentOnlyMember] = &[];

/// The new closed admission kind word 10 admits.
pub const WORD10_VALUES: &[ListedValue] = &[
    // The coordinator's placement of 29 November 2026; integration's form admitted-by-lfg-word-20261128.md.
    ListedValue {
        type_name: "AdmittedBy",
        value: "lfg",
        word: WORD,
    },
];

/// Word 10 adds no engine record kind.
pub const WORD10_KINDS: &[ListedKind] = &[];
