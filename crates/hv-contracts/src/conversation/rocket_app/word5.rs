//! What the conversation record's word 5 admits: the one member of the
//! VIBE-3682 unit "a declined model call says so" (the coordinator's ruling
//! of 23 November 2026: the unit lands first, so it takes word 5; the
//! readers member once called word 5 is word 6).
//!
//! The lists keep word 4's shape ([`super::word4`]) and its rules: the
//! member is absent when there is no fact, never written as `null`, and a
//! record without it encodes byte for byte as before. The record step raises
//! a session to word 5 by compare-and-set immediately before the first
//! append that carries the member; an append that carries none leaves the
//! word as it is. A later addition is a later word.

use super::word4::{AbsentOnlyMember, ListedKind, ListedValue};

/// The record word these lists admit.
pub const WORD: u32 = 5;

/// The member word 5 adds as absent-only: the provider's refusal on the
/// error that ends a declined turn ([`super::item::ErrorBody::declined`]).
pub const WORD5_MEMBERS: &[AbsentOnlyMember] = &[AbsentOnlyMember {
    document: "rocket.app/1",
    type_name: "ErrorBody",
    member: "declined",
    pointer: "",
    word: WORD,
}];

/// Word 5 admits no new value of a required enum: the turn reason
/// [`super::outcome::MODEL_DECLINED`] is a word in an open name.
pub const WORD5_VALUES: &[ListedValue] = &[];

/// Word 5 admits no new engine record kind.
pub const WORD5_KINDS: &[ListedKind] = &[];
