//! What the conversation record's word 8 admits: the journalled
//! `model_declined` execution result. The reader lands before the writer, so
//! older readers refuse this closed value by record word before decoding it.
//!
//! The lists keep word 4's shape ([`super::word4`]). A later addition needs a
//! later record word and its own decision row.

use super::word4::{AbsentOnlyMember, ListedKind, ListedValue};

/// The record word these lists admit. The number is provisional until the
/// chain-27 landing names the next free word.
pub const WORD: u32 = 8;

/// Word 8 adds no optional members.
pub const WORD8_MEMBERS: &[AbsentOnlyMember] = &[];

/// The new closed execution reason word 8 admits.
pub const WORD8_VALUES: &[ListedValue] = &[ListedValue {
    type_name: "ExitReason",
    value: "model_declined",
    word: WORD,
}];

/// Word 8 adds no engine record kind.
pub const WORD8_KINDS: &[ListedKind] = &[];
