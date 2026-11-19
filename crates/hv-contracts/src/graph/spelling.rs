//! Canonical subject spellings: how a typed identity is written as the
//! owner-issued id of the record it names (C4; the "edge endpoint
//! spellings" gap the projector found).
//!
//! An edge often reaches its target through an identity the fact carries
//! ([`crate::graph::vocab::Endpoint::Id`]), and the target's node is the
//! subject of its owner's own facts. The two meet only when the projector
//! spells the identity exactly as the owner spells its subject id. This
//! module is that one spelling, for both sides:
//!
//! - a producer writes the subject id of a record keyed by an identity with
//!   [`CanonicalSubject::canonical_subject`];
//! - the projector spells an edge endpoint with
//!   [`FactIds::canonical_subject`], never with its own formatting.
//!
//! [`crate::graph::fact::GraphFact::validate`] holds producers to it. A
//! family is keyed by at most one identity
//! ([`crate::graph::vocab::RecordFamily::keyed_by`]). When a fact's
//! subject family is keyed by an identity, its subject id must be that
//! identity's spelling: equal to the identity the fact carries, or, when
//! the fact does not carry it, in the identity's canonical form
//! ([`is_canonical_spelling`]). A ref target in a keyed family must be in
//! the canonical form too. Anything else is quarantined with
//! [`crate::graph::fact::QuarantineReason::NotCanonicalId`].
//!
//! **The spellings.**
//!
//! | Identity | Family it keys | Spelling |
//! |---|---|---|
//! | `OperationId` | `operation` | its wire text: the lowercase hyphenated UUIDv7, 36 bytes |
//! | `RunAttemptId` | `work.run_attempt` | `<run>#<number>`, its wire text, for example `run-1#2` |
//! | `AttemptId` | `work.attempt` | as Work names it |
//! | `PrincipalRef` | `principal` | `<kind>:<id>@<org>`, with `%` and `@` in `org` escaped (below) |
//! | `NativeSessionId` | `rocket.session` | as is: `rk_` and 26 uppercase Crockford base32 |
//! | the turn `Id` | `rocket.turn` | as is: the engine's bounded turn id |
//! | `JobId` | `build.job` | as is: the BuildCTL identifier |
//! | CommissionId (pending home) | `work.commission` | as is: the service's commission id |
//! | ManifestDigest (pending home) | `ctx.snapshot` | as is: `sha256:` and 64 lowercase hex digits |
//! | `context_item_revision` | `ctx.item_revision` | `ctxi:<item id>@<revision>` |
//! | `context_span` | `ctx.span` | `ctxs:<item id>@<revision>#<range kind>:<start>-<end>` |
//! | `context_view` | `ctx.view` | `ctxv:<view id>` |
//! | `recall_receipt` | `ctx.recall` | `ctxr:<receipt id>` |
//! | `access_scope` | CTX facts | `ctxa:<scope class>` |
//! | ProfileRef (pending home) | `profile` | as is: the registry's profile id |
//! | LaneIdentity (pending home) | `lanes.lane` | as is: the Lanes lane id |
//! | workspace, host (pending homes) | `lanes.workspace`, `lanes.host` | as is: as Lanes names them |
//! | ExecutorId (pending home) | `build.executor` | as is: as Reactor names it |
//! | request id (pending home) | `inference.call` | as is: Throttle's request id |
//! | platform session (pending home) | `platform.session` | as is: as throttle-platform names it |
//! | `CatalogRevision` | none | none: it keys no record, so it is never a subject or an endpoint |
//!
//! "As is" means the owner's own text, unchanged: a pending home's
//! [`crate::graph::fact::PendingId::id`] is already the owner's spelling.
//! When an owner lands a type for a pending home, its spelling becomes that
//! type's wire text, in a new vocabulary revision.
//!
//! **The principal spelling.** A [`PrincipalRef`] is `(kind, id, org)`, and
//! its spelling carries all three. The organization is needed because a
//! reference is scoped to it: one person in two organizations has two
//! references ([`crate::identity`]), and grants and memberships are kept per
//! organization. The kind is needed because an id is unique only within its
//! kind: a person, a device connection and a machine are rows of different
//! tables, and a lane agent is named by its address. A spelling that left
//! either out could give two principals one node. The text is
//! `<kind>:<id>@<org>`: the kind is a closed snake-case word with no `:`, so
//! the first `:` ends it; in `org`, `%` is written `%25` and `@` is written
//! `%40`, so the last `@` starts it; `id` sits between, unchanged, and may
//! hold `:` or `@` (a lane agent's address starts with `@`). Two different
//! references therefore never share a spelling, and
//! [`parse_principal_spelling`] reads one back. When `org` holds neither `%`
//! nor `@`, the spelling is the reference's `Display` text.
//!
//! **Bounds.** A spelling is an [`Id`], at most
//! [`crate::ident::ID_MAX_BYTES`] bytes. A run attempt or a principal whose
//! spelling is longer cannot be a graph subject:
//! [`CanonicalSubject::canonical_subject`] answers
//! [`BoundError::TooLong`], a fact keyed by it is quarantined, and the
//! projector treats an edge to it as an unresolvable endpoint. It never
//! shortens or hashes the text.

use crate::build::job::JobId;
use crate::graph::fact::FactIds;
use crate::graph::vocab::RequiredId;
use crate::ident::{BoundError, Id, OperationId};
use crate::identity::{PrincipalKind, PrincipalRef};
use crate::ports::identity::NativeSessionId;
use crate::ports::work::{AttemptId, RunAttemptId};

/// A typed identity's canonical spelling as the owner-issued id of the
/// record it keys (the module's table).
pub trait CanonicalSubject {
    /// The spelling, or [`BoundError::TooLong`] when it is longer than an
    /// [`Id`] (it can then not be a graph subject).
    fn canonical_subject(&self) -> Result<Id, BoundError>;
}

impl CanonicalSubject for OperationId {
    /// The wire text.
    fn canonical_subject(&self) -> Result<Id, BoundError> {
        Id::new(self.as_str())
    }
}

impl CanonicalSubject for RunAttemptId {
    /// `<run>#<number>`, the wire text.
    fn canonical_subject(&self) -> Result<Id, BoundError> {
        Id::new(&self.to_string())
    }
}

impl CanonicalSubject for AttemptId {
    /// As Work names it.
    fn canonical_subject(&self) -> Result<Id, BoundError> {
        Id::new(&self.0)
    }
}

impl CanonicalSubject for PrincipalRef {
    /// [`principal_spelling`].
    fn canonical_subject(&self) -> Result<Id, BoundError> {
        Id::new(&principal_spelling(self))
    }
}

impl CanonicalSubject for NativeSessionId {
    /// As is.
    fn canonical_subject(&self) -> Result<Id, BoundError> {
        Id::new(self.as_str())
    }
}

impl CanonicalSubject for JobId {
    /// As is.
    fn canonical_subject(&self) -> Result<Id, BoundError> {
        Id::new(self.as_str())
    }
}

impl CanonicalSubject for Id {
    /// As is: the turn id, and every pending home's owner spelling.
    fn canonical_subject(&self) -> Result<Id, BoundError> {
        Ok(self.clone())
    }
}

/// `<kind>:<id>@<org>`, with `%` in `org` written `%25` and `@` written
/// `%40` (the module's "principal spelling"). It may be longer than an
/// [`Id`]; [`CanonicalSubject::canonical_subject`] bounds it.
pub fn principal_spelling(principal: &PrincipalRef) -> String {
    let mut text = format!("{}:{}@", principal.kind, principal.id.as_str());
    for c in principal.org.as_str().chars() {
        match c {
            '%' => text.push_str("%25"),
            '@' => text.push_str("%40"),
            c => text.push(c),
        }
    }
    text
}

/// Read a [`principal_spelling`] back, or `None` when `text` is not one: an
/// unknown kind, no `:` or `@`, an escape other than `%25` and `%40`, or an
/// id or org outside the [`Id`] bound. A text that reads back spells the
/// same reference again, byte for byte.
pub fn parse_principal_spelling(text: &str) -> Option<PrincipalRef> {
    let (kind, rest) = text.split_once(':')?;
    let kind = PrincipalKind::ALL
        .iter()
        .copied()
        .find(|known| known.as_str() == kind)?;
    let (id, org) = rest.rsplit_once('@')?;
    let org = unescape_org(org)?;
    PrincipalRef::new(kind, id, &org).ok()
}

fn unescape_org(escaped: &str) -> Option<String> {
    let mut org = String::with_capacity(escaped.len());
    let mut rest = escaped;
    while let Some(at) = rest.find('%') {
        org.push_str(&rest[..at]);
        let escape = rest.get(at..at + 3)?;
        org.push(match escape {
            "%25" => '%',
            "%40" => '@',
            _ => return None,
        });
        rest = &rest[at + 3..];
    }
    org.push_str(rest);
    Some(org)
}

/// Whether `text` is in the canonical spelling of identity `id`: a text
/// that reads back as the identity's type and spells it again unchanged.
/// An identity spelled "as is" (the tool attempt, the turn and every
/// pending home) admits any [`Id`]. The catalogue revision keys no record,
/// so no text is its spelling.
pub fn is_canonical_spelling(id: RequiredId, text: &str) -> bool {
    match id {
        RequiredId::OperationId => {
            OperationId::new(text).is_ok_and(|operation| operation.as_str() == text)
        }
        RequiredId::RunAttempt => {
            RunAttemptId::parse(text).is_ok_and(|attempt| attempt.to_string() == text)
        }
        RequiredId::Principal => parse_principal_spelling(text)
            .is_some_and(|principal| principal_spelling(&principal) == text),
        RequiredId::Session => {
            NativeSessionId::parse(text).is_ok_and(|session| session.as_str() == text)
        }
        RequiredId::Job => JobId::new(text).is_ok_and(|job| job.as_str() == text),
        RequiredId::CatalogRevision => false,
        RequiredId::ContextItemRevision => context_item_revision_spelling(text),
        RequiredId::ContextSpan => context_span_spelling(text),
        RequiredId::ContextView => prefixed_id_spelling(text, "ctxv:"),
        RequiredId::RecallReceipt => prefixed_id_spelling(text, "ctxr:"),
        RequiredId::AccessScope => prefixed_id_spelling(text, "ctxa:"),
        _ => Id::new(text).is_ok(),
    }
}

fn prefixed_id_spelling(text: &str, prefix: &str) -> bool {
    text.strip_prefix(prefix)
        .is_some_and(|rest| Id::new(rest).is_ok())
}

fn canonical_number(text: &str) -> bool {
    !text.is_empty()
        && (text == "0" || !text.starts_with('0'))
        && text.chars().all(|c| c.is_ascii_digit())
        && text.parse::<u64>().is_ok()
}

fn context_item_revision_spelling(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("ctxi:") else {
        return false;
    };
    let Some((item, revision)) = rest.rsplit_once('@') else {
        return false;
    };
    Id::new(item).is_ok() && canonical_number(revision)
}

fn context_span_spelling(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("ctxs:") else {
        return false;
    };
    let Some((item_revision, range)) = rest.split_once('#') else {
        return false;
    };
    if !context_item_revision_spelling(&format!("ctxi:{item_revision}")) {
        return false;
    }
    let Some((kind, coordinates)) = range.split_once(':') else {
        return false;
    };
    if !matches!(kind, "byte" | "page" | "time" | "code") {
        return false;
    }
    let Some((start, end)) = coordinates.split_once('-') else {
        return false;
    };
    canonical_number(start) && canonical_number(end)
}

impl FactIds {
    /// The canonical spelling of the identity `id` this fact carries:
    /// `None` when the fact does not carry it, and always `None` for the
    /// catalogue revision, which keys no record. The projector spells every
    /// edge endpoint taken from an identity with this, and a producer's
    /// subject keyed by the identity is the same text.
    pub fn canonical_subject(&self, id: RequiredId) -> Option<Result<Id, BoundError>> {
        match id {
            RequiredId::OperationId => self
                .operation_id
                .as_ref()
                .map(CanonicalSubject::canonical_subject),
            RequiredId::RunAttempt => self
                .run_attempt
                .as_ref()
                .map(CanonicalSubject::canonical_subject),
            RequiredId::Attempt => self
                .attempt
                .as_ref()
                .map(CanonicalSubject::canonical_subject),
            RequiredId::Principal => self
                .principal
                .as_ref()
                .map(CanonicalSubject::canonical_subject),
            RequiredId::Session => self
                .session
                .as_ref()
                .map(CanonicalSubject::canonical_subject),
            RequiredId::Turn => self.turn.as_ref().map(CanonicalSubject::canonical_subject),
            RequiredId::Job => self.job.as_ref().map(CanonicalSubject::canonical_subject),
            RequiredId::CatalogRevision => None,
            home => self.pending(home).map(CanonicalSubject::canonical_subject),
        }
    }
}
