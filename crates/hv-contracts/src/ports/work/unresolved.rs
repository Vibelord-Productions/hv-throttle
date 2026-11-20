//! `hv.work-unresolved/1`: what a person owes for a Work outcome that is not
//! confirmed. It is the body that `hyper work reconcile`
//! (`command.work.reconcile`) answers in the `data` of its `hyper.cli`
//! envelope under `--json`, and the body every other surface reads for the
//! same outcome.
//!
//! The body rides on two outcomes. A reconcile that could not settle the
//! outcome is refused, and the envelope's `error.kind` is the body's
//! [`UnresolvedReason`] word. A reconcile that settled the outcome as lost
//! succeeds, and the body's reason is `reconcile_lost`: the effect may
//! stand, so a person still owes a check.
//!
//! # Members
//!
//! * `schema`: always [`SCHEMA_ID`], first in the encoded order, so that a
//!   reader outside the envelope knows the body by itself.
//! * `reference`: the typed reference of the outcome ([`WorkReference`]).
//! * `kind`: what is unresolved ([`UnresolvedKind`]).
//! * `reason`: the reconcile word ([`UnresolvedReason`]).
//! * `cause`: why, as one closed word ([`UnresolvedCause`]). Each cause
//!   belongs to exactly one reason.
//! * `act_owed`: the act a person owes ([`ActOwed`]). The body carries the
//!   id, and a surface shows its own words for it.
//! * `inspect`: where to look ([`Inspect`]): a registry ActionId and a
//!   reference of its own, never a command line and never a path. Its
//!   reference names the session of `reference`, and a target that the
//!   cause's row allows ([`TargetKind`]).
//! * `retry_helps`: whether running the reconcile again, with no other act,
//!   can settle the outcome.
//! * `served_act`: the registry ActionId of a command that records a
//!   settlement made by hand. It is optional: absent when the body names
//!   none, and a present `null` is refused. [`WorkUnresolved::new`] leaves
//!   it absent.
//!
//! # The table
//!
//! [`UnresolvedCause::row`] is the one table from a cause to its reason, its
//! kind, its `retry_helps`, its act and the targets its inspect reference
//! may have ([`CauseRow`]). [`WorkUnresolved::new`] takes the reference, the
//! cause, the inspect action and the inspect reference, and reads every
//! other member from the table, so a built body cannot disagree with it. A
//! decoded body that disagrees with the table in any member is refused
//! ([`WorkUnresolvedError::Disagrees`]). The four members stay in the body
//! so that a reader needs no table.
//!
//! # Rules the types carry
//!
//! * **Everything is bounded.** The reference by [`REFERENCE_MAX_BYTES`], an
//!   ActionId by [`ACTION_ID_MAX_BYTES`], the whole encoded body by
//!   [`BODY_MAX_BYTES`]. A value over its bound is refused, never cut.
//! * **Every word is closed.** A word outside its set is refused
//!   ([`WorkUnresolvedError::UnknownWord`]).
//! * **The body is one object with these members only.** A member this
//!   version does not define, a member given twice and a missing member are
//!   each refused by name. A body written as an array is refused.
//! * **Inspect stays in the session and on a target of the row.** An
//!   inspect reference of another session is refused
//!   ([`WorkUnresolvedError::InspectOtherSession`]), and so is one whose
//!   target the cause's row does not allow
//!   ([`WorkUnresolvedError::InspectTargetNotAllowed`]). Building and
//!   decoding apply both rules.
//! * **A decoded body equals a built one.** [`WorkUnresolved::decode`] and
//!   the serde decoder accept exactly the bodies that
//!   [`WorkUnresolved::new`] and [`WorkUnresolved::with_served_act`] build,
//!   with one difference: a decoded ActionId is checked for its shape and
//!   need not be in this build's registry ([`Inspect::is_registered`]), as
//!   the envelope's own `command` is.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::AttemptId;
use crate::command;
use crate::ident::{BoundError, ID_MAX_BYTES, NAME_MAX_BYTES, Name, OperationId, Token};
use crate::model::{WireEnum, wire_enum};
use crate::ports::identity::NativeSessionId;
use crate::web_module::is_action_id;

pub mod schema;

/// The schema id of the body.
pub const SCHEMA_ID: &str = "hv.work-unresolved/1";

/// What a typed reference opens with, before the native session id.
const SESSION_PREFIX: &str = "session:";

/// What the operation part opens with.
const OPERATION_PREFIX: &str = "operation:";

/// What the attempt part opens with.
const ATTEMPT_PREFIX: &str = "attempt:";

/// What stands between the session and the part after it.
const PART_SEPARATOR: char = '/';

/// The length of a native session id, in bytes: `rk_` and 26 characters,
/// the registered grammar of [`NativeSessionId`].
const SESSION_ID_BYTES: usize = 29;

/// Largest attempt id a reference names, in bytes: the shared identifier
/// bound, 128.
pub const ATTEMPT_ID_MAX_BYTES: usize = ID_MAX_BYTES;

/// Shortest typed reference, in bytes: `session:` and a native session id,
/// 37.
pub const REFERENCE_MIN_BYTES: usize = SESSION_PREFIX.len() + SESSION_ID_BYTES;

/// Largest typed reference, in bytes: a session, `/attempt:` and an attempt
/// id at its bound, 174. The operation form is shorter.
pub const REFERENCE_MAX_BYTES: usize =
    REFERENCE_MIN_BYTES + 1 + ATTEMPT_PREFIX.len() + ATTEMPT_ID_MAX_BYTES;

/// Largest ActionId the body carries, in bytes: the short name bound, 64.
pub const ACTION_ID_MAX_BYTES: usize = NAME_MAX_BYTES;

/// Largest encoded body, in bytes: 4,096. The largest legal body, with
/// every string at its bound, encodes to 727 bytes, less than a quarter of
/// it; `tests/work_unresolved.rs` builds that body and measures it.
pub const BODY_MAX_BYTES: usize = 4096;

wire_enum! {
    /// What is unresolved.
    pub enum UnresolvedKind {
        /// An effect whose outcome is not confirmed: whether the command
        /// ran is not known.
        EffectUnconfirmed = "effect_unconfirmed",
        /// Something the work left behind is still to be cleaned up.
        /// Specified, and built by no cause of this version.
        CleanupStuck = "cleanup_stuck",
        /// An obligation of the work that has no place yet. Specified, and
        /// built by no cause of this version.
        ObligationUnplaced = "obligation_unplaced",
    }
}

impl UnresolvedKind {
    /// Whether a cause of the table builds this kind. A kind that none
    /// builds is specified only: no body of this version carries it.
    pub fn is_producible(self) -> bool {
        cause_rows().any(|row| row.kind == self)
    }
}

wire_enum! {
    /// The reconcile word of the outcome. For the four refusal words it
    /// equals the `error.kind` of the envelope the body rides in.
    pub enum UnresolvedReason {
        /// Not settled yet: a later run of the reconcile may settle it.
        Pending = "reconcile_pending",
        /// Two records of the outcome do not agree.
        Conflict = "reconcile_conflict",
        /// What the reconcile must read or ask could not be read or asked.
        Unavailable = "reconcile_unavailable",
        /// What was read cannot say whether the command ran.
        Indeterminate = "reconcile_indeterminate",
        /// Settled as lost: the reconcile succeeded, nothing runs again,
        /// and the effect may stand.
        Lost = "reconcile_lost",
    }
}

impl UnresolvedReason {
    /// Whether the reconcile was refused with this word. `reconcile_lost`
    /// is no refusal: it rides on a successful outcome.
    pub fn is_refusal(self) -> bool {
        self != Self::Lost
    }

    /// The causes of this reason, in table order.
    pub fn causes(self) -> impl Iterator<Item = UnresolvedCause> {
        cause_rows()
            .filter(move |row| row.reason == self)
            .map(|row| row.cause)
    }
}

wire_enum! {
    /// Why the outcome is unresolved. Each cause belongs to exactly one
    /// reason and has one row in the table ([`UnresolvedCause::row`]).
    pub enum UnresolvedCause {
        /// Work holds the operation and has decided neither to admit nor to
        /// refuse it.
        WorkUndecided = "work_undecided",
        /// The attempt is still queued or running.
        AttemptRunning = "attempt_running",
        /// The executor that took the attempt may still settle it.
        ExecutorMaySettle = "executor_may_settle",
        /// Work holds requests under the operation that do not agree on one
        /// payload.
        WorkPayloadsDisagree = "work_payloads_disagree",
        /// The owner's record names another effect than the one the session
        /// intended.
        OwnerNamesAnotherEffect = "owner_names_another_effect",
        /// The session's effect journal cannot be read.
        EffectJournalUnreadable = "effect_journal_unreadable",
        /// Work could not be asked about the operation.
        WorkUnreachable = "work_unreachable",
        /// The session's ledger folder cannot be read.
        LedgerFolderUnreadable = "ledger_folder_unreadable",
        /// The attempt ledger, or the attempt's record in it, cannot be
        /// read.
        OwnerRecordUnreadable = "owner_record_unreadable",
        /// Work cannot say whether the operation was admitted.
        WorkCannotSay = "work_cannot_say",
        /// The reference names one attempt and Work holds another for the
        /// operation.
        ReferenceNamesAnotherAttempt = "reference_names_another_attempt",
        /// The attempt's record belongs to another attempt or another
        /// schema, or does not read to an outcome.
        OwnerRecordNotAnOutcome = "owner_record_not_an_outcome",
        /// The record to settle does not read as this attempt's record, and
        /// nothing was written.
        LostRecordUnreadable = "lost_record_unreadable",
        /// The attempt was dispatched and its executor is gone, so the
        /// outcome is settled as lost.
        ExecutorGone = "executor_gone",
        /// An executor took the attempt and its record is no longer kept,
        /// so the outcome is settled as lost.
        OwnerRecordGone = "owner_record_gone",
    }
}

wire_enum! {
    /// The act a person owes. The body carries this id; the words a person
    /// reads for it belong to the surface that shows them.
    pub enum ActOwed {
        /// Run the reconcile again for the same reference.
        ReconcileAgain = "reconcile_again",
        /// Look at what the command would have changed, to see whether it
        /// ran.
        CheckByHand = "check_by_hand",
        /// Run the reconcile with the reference that names the interrupted
        /// attempt.
        NameAttempt = "name_attempt",
    }
}

/// One row of the table: what a cause fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CauseRow {
    /// The cause.
    pub cause: UnresolvedCause,
    /// The one reason the cause belongs to.
    pub reason: UnresolvedReason,
    /// What is unresolved.
    pub kind: UnresolvedKind,
    /// Whether running the reconcile again, with no other act, can settle
    /// the outcome.
    pub retry_helps: bool,
    /// The act a person owes.
    pub act_owed: ActOwed,
    /// The targets the reference of `inspect` may have: at least one.
    pub inspect_targets: &'static [TargetKind],
}

impl UnresolvedCause {
    /// The cause's row: the one table of the body. Every cause has exactly
    /// one row, because the match is total.
    pub fn row(self) -> CauseRow {
        use self::ActOwed::{CheckByHand, NameAttempt, ReconcileAgain};
        use self::UnresolvedKind::EffectUnconfirmed as Effect;
        use self::UnresolvedReason::{Conflict, Indeterminate, Lost, Pending, Unavailable};
        // What the reference of `inspect` may name: the session alone, the
        // operation, the attempt, or either of the last two.
        const SESSION: &[TargetKind] = &[TargetKind::Session];
        const OPERATION: &[TargetKind] = &[TargetKind::Operation];
        const ATTEMPT: &[TargetKind] = &[TargetKind::Attempt];
        const EITHER: &[TargetKind] = &[TargetKind::Operation, TargetKind::Attempt];
        let (reason, kind, retry_helps, act_owed, inspect_targets) = match self {
            Self::WorkUndecided => (Pending, Effect, true, ReconcileAgain, OPERATION),
            Self::AttemptRunning => (Pending, Effect, true, ReconcileAgain, ATTEMPT),
            Self::ExecutorMaySettle => (Pending, Effect, true, ReconcileAgain, ATTEMPT),
            Self::WorkPayloadsDisagree => (Conflict, Effect, false, CheckByHand, OPERATION),
            Self::OwnerNamesAnotherEffect => (Conflict, Effect, false, CheckByHand, ATTEMPT),
            Self::EffectJournalUnreadable => (Unavailable, Effect, false, CheckByHand, SESSION),
            Self::WorkUnreachable => (Unavailable, Effect, true, ReconcileAgain, EITHER),
            Self::LedgerFolderUnreadable => (Unavailable, Effect, false, CheckByHand, OPERATION),
            Self::OwnerRecordUnreadable => (Unavailable, Effect, false, CheckByHand, ATTEMPT),
            Self::WorkCannotSay => (Indeterminate, Effect, false, CheckByHand, OPERATION),
            Self::ReferenceNamesAnotherAttempt => {
                (Indeterminate, Effect, false, NameAttempt, OPERATION)
            }
            Self::OwnerRecordNotAnOutcome => (Indeterminate, Effect, false, CheckByHand, ATTEMPT),
            Self::LostRecordUnreadable => (Indeterminate, Effect, false, CheckByHand, ATTEMPT),
            Self::ExecutorGone => (Lost, Effect, false, CheckByHand, ATTEMPT),
            Self::OwnerRecordGone => (Lost, Effect, false, CheckByHand, OPERATION),
        };
        CauseRow {
            cause: self,
            reason,
            kind,
            retry_helps,
            act_owed,
            inspect_targets,
        }
    }
}

/// Every row of the table, in the order of [`UnresolvedCause`].
pub fn cause_rows() -> impl Iterator<Item = CauseRow> {
    UnresolvedCause::ALL.iter().map(|cause| cause.row())
}

wire_enum! {
    /// What kind of thing a typed reference names: the form of the
    /// reference. The words are those of the reference's own parts.
    pub enum TargetKind {
        /// The session alone, with no part after it.
        Session = "session",
        /// One operation of the session.
        Operation = "operation",
        /// One attempt of the session.
        Attempt = "attempt",
    }
}

/// What a typed reference names inside its session.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceTarget {
    /// One operation of the session.
    Operation(OperationId),
    /// One attempt, as Work names it: at most [`ATTEMPT_ID_MAX_BYTES`]
    /// bytes of the token alphabet, without `/`.
    Attempt(AttemptId),
}

/// The typed reference of an outcome, as `hyper work reconcile` takes it:
/// `session:<native session id>`, then nothing, `/operation:<operation id>`
/// or `/attempt:<attempt id>`. On the wire it is that one string, of at
/// most [`REFERENCE_MAX_BYTES`] bytes.
///
/// ```
/// use hv_contracts::ports::work::unresolved::WorkReference;
///
/// let text = "session:rk_01JC3X9V8Q7M5N4P2R1T0W6YZA/attempt:attempt-7";
/// let reference = WorkReference::parse(text).expect("a typed reference");
/// assert_eq!(reference.to_string(), text);
/// assert!(WorkReference::parse("hyper work show attempt-7").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WorkReference {
    session: NativeSessionId,
    target: Option<ReferenceTarget>,
}

impl WorkReference {
    /// The reference of a session, naming nothing inside it.
    pub fn for_session(session: NativeSessionId) -> Self {
        Self {
            session,
            target: None,
        }
    }

    /// The reference of one operation of a session.
    pub fn for_operation(session: NativeSessionId, operation: OperationId) -> Self {
        Self {
            session,
            target: Some(ReferenceTarget::Operation(operation)),
        }
    }

    /// The reference of one attempt of a session. An attempt id that is
    /// empty, over [`ATTEMPT_ID_MAX_BYTES`], outside the token alphabet or
    /// holding `/` is refused.
    pub fn for_attempt(
        session: NativeSessionId,
        attempt: &AttemptId,
    ) -> Result<Self, ReferenceError> {
        let attempt = attempt_part(&attempt.0)?;
        Ok(Self {
            session,
            target: Some(ReferenceTarget::Attempt(attempt)),
        })
    }

    /// Read a typed reference. More than [`REFERENCE_MAX_BYTES`] bytes are
    /// refused before anything else is read.
    pub fn parse(text: &str) -> Result<Self, ReferenceError> {
        if text.len() > REFERENCE_MAX_BYTES {
            return Err(ReferenceError::TooLong {
                max: REFERENCE_MAX_BYTES,
                len: text.len(),
            });
        }
        let (head, part) = match text.split_once(PART_SEPARATOR) {
            Some((head, part)) => (head, Some(part)),
            None => (text, None),
        };
        let session = head
            .strip_prefix(SESSION_PREFIX)
            .and_then(|id| NativeSessionId::parse(id).ok())
            .ok_or(ReferenceError::Session)?;
        let target = part.map(parse_target).transpose()?;
        Ok(Self { session, target })
    }

    /// The session.
    pub fn session(&self) -> &NativeSessionId {
        &self.session
    }

    /// What the reference names inside the session, when it names
    /// something.
    pub fn target(&self) -> Option<&ReferenceTarget> {
        self.target.as_ref()
    }

    /// The kind of thing the reference names.
    pub fn target_kind(&self) -> TargetKind {
        match &self.target {
            None => TargetKind::Session,
            Some(ReferenceTarget::Operation(_)) => TargetKind::Operation,
            Some(ReferenceTarget::Attempt(_)) => TargetKind::Attempt,
        }
    }
}

/// The part after the session: `operation:<id>` or `attempt:<id>`.
fn parse_target(part: &str) -> Result<ReferenceTarget, ReferenceError> {
    if let Some(id) = part.strip_prefix(OPERATION_PREFIX) {
        OperationId::new(id)
            .map(ReferenceTarget::Operation)
            .map_err(|_| ReferenceError::Operation)
    } else if let Some(id) = part.strip_prefix(ATTEMPT_PREFIX) {
        attempt_part(id).map(ReferenceTarget::Attempt)
    } else {
        Err(ReferenceError::Part)
    }
}

/// An attempt id a reference may name.
fn attempt_part(id: &str) -> Result<AttemptId, ReferenceError> {
    if id.contains(PART_SEPARATOR) {
        return Err(ReferenceError::Part);
    }
    Token::<ATTEMPT_ID_MAX_BYTES>::new(id).map_err(ReferenceError::Attempt)?;
    Ok(AttemptId(id.to_owned()))
}

impl fmt::Display for WorkReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SESSION_PREFIX}{}", self.session)?;
        match &self.target {
            None => Ok(()),
            Some(ReferenceTarget::Operation(operation)) => {
                write!(f, "{PART_SEPARATOR}{OPERATION_PREFIX}{operation}")
            }
            Some(ReferenceTarget::Attempt(attempt)) => {
                write!(f, "{PART_SEPARATOR}{ATTEMPT_PREFIX}{}", attempt.0)
            }
        }
    }
}

impl Serialize for WorkReference {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for WorkReference {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ReferenceWire::deserialize(deserializer)?
            .0
            .map_err(de::Error::custom)
    }
}

/// Why a text is not a typed reference.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReferenceError {
    /// Longer than [`REFERENCE_MAX_BYTES`]; checked before anything else.
    #[error("typed reference: {len} bytes exceed the {max}-byte bound")]
    TooLong {
        /// The bound.
        max: usize,
        /// The refused length.
        len: usize,
    },
    /// It does not open with `session:` and a native session id.
    #[error("typed reference: it does not open with `session:` and a native session id")]
    Session,
    /// What follows the session is not exactly one part, `operation:<id>`
    /// or `attempt:<id>`: another word, a second part, or an id that holds
    /// `/`.
    #[error("typed reference: after the session it takes one `operation:<id>` or `attempt:<id>`")]
    Part,
    /// The operation is not an operation id.
    #[error("typed reference: the operation is not an operation id")]
    Operation,
    /// The attempt id is empty, over its bound or outside the token
    /// alphabet.
    #[error("typed reference: the attempt id: {0}")]
    Attempt(BoundError),
}

/// Where to look: a registry ActionId and the reference it takes. The
/// reference is the inspect's own: it names the session of the body's
/// reference, and the operation, the attempt or the session alone, as the
/// cause's row allows. A reader holds one target and never puts a command
/// line together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Inspect<'a> {
    action: &'a str,
    reference: &'a WorkReference,
}

impl<'a> Inspect<'a> {
    /// The ActionId of the command that shows the outcome.
    pub fn action(&self) -> &'a str {
        self.action
    }

    /// The reference the command takes.
    pub fn reference(&self) -> &'a WorkReference {
        self.reference
    }

    /// Whether this build's registry has the command. A decoded body from
    /// a newer build can name a command this build does not know.
    pub fn is_registered(&self) -> bool {
        command::by_id(self.action).is_some()
    }
}

/// The body `hv.work-unresolved/1`. Its fields are private: a value is
/// built by [`WorkUnresolved::new`] or decoded, and both keep it in
/// agreement with the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkUnresolved {
    reference: WorkReference,
    cause: UnresolvedCause,
    inspect_action: Name,
    inspect_reference: WorkReference,
    served_act: Option<Name>,
}

impl WorkUnresolved {
    /// The body for `cause` at `reference`. The reason, the kind,
    /// `retry_helps` and the act owed are read from the table
    /// ([`UnresolvedCause::row`]); `inspect` is `inspect_action` with
    /// `inspect_reference`; `served_act` is absent. Three things are
    /// refused: an `inspect_action` that is not an ActionId of this build's
    /// registry, an `inspect_reference` of another session than
    /// `reference`, and an `inspect_reference` whose target the cause's row
    /// does not allow.
    pub fn new(
        reference: WorkReference,
        cause: UnresolvedCause,
        inspect_action: &str,
        inspect_reference: WorkReference,
    ) -> Result<Self, WorkUnresolvedError> {
        let inspect_action = registered(inspect_action, BodyMember::InspectAction)?;
        check_inspect(&reference, cause, &inspect_reference)?;
        Ok(Self {
            reference,
            cause,
            inspect_action,
            inspect_reference,
            served_act: None,
        })
    }

    /// The same body naming `action` as the command that records a
    /// settlement made by hand. An `action` that is not an ActionId of
    /// this build's registry is refused.
    pub fn with_served_act(mut self, action: &str) -> Result<Self, WorkUnresolvedError> {
        self.served_act = Some(registered(action, BodyMember::ServedAct)?);
        Ok(self)
    }

    /// The schema id the body names: always [`SCHEMA_ID`].
    pub fn schema_id(&self) -> &'static str {
        SCHEMA_ID
    }

    /// The typed reference of the outcome.
    pub fn reference(&self) -> &WorkReference {
        &self.reference
    }

    /// Why the outcome is unresolved.
    pub fn cause(&self) -> UnresolvedCause {
        self.cause
    }

    /// The cause's row of the table: the source of the four members below.
    pub fn row(&self) -> CauseRow {
        self.cause.row()
    }

    /// What is unresolved.
    pub fn kind(&self) -> UnresolvedKind {
        self.row().kind
    }

    /// The reconcile word.
    pub fn reason(&self) -> UnresolvedReason {
        self.row().reason
    }

    /// The act a person owes.
    pub fn act_owed(&self) -> ActOwed {
        self.row().act_owed
    }

    /// Whether running the reconcile again, with no other act, can settle
    /// the outcome.
    pub fn retry_helps(&self) -> bool {
        self.row().retry_helps
    }

    /// Where to look.
    pub fn inspect(&self) -> Inspect<'_> {
        Inspect {
            action: self.inspect_action.as_str(),
            reference: &self.inspect_reference,
        }
    }

    /// The ActionId of the command that records a settlement made by hand,
    /// when the body names one.
    pub fn served_act(&self) -> Option<&str> {
        self.served_act.as_ref().map(Name::as_str)
    }

    /// Decode one body. More than [`BODY_MAX_BYTES`] bytes are refused
    /// before anything is parsed; then the object and its members are
    /// read; then every rule of the body is applied, each with its own
    /// refusal ([`WorkUnresolvedError`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, WorkUnresolvedError> {
        if bytes.len() > BODY_MAX_BYTES {
            return Err(WorkUnresolvedError::TooLarge {
                max: BODY_MAX_BYTES,
                len: bytes.len(),
            });
        }
        let wire: BodyWire =
            serde_json::from_slice(bytes).map_err(|error| WorkUnresolvedError::Decode {
                line: error.line(),
                column: error.column(),
                message: error.to_string(),
            })?;
        Self::try_from(wire)
    }

    /// Encode the body, compact, with members in the order of the module
    /// documentation. A body that encodes to more than [`BODY_MAX_BYTES`]
    /// bytes is refused.
    pub fn encode(&self) -> Result<Vec<u8>, WorkUnresolvedError> {
        let bytes = serde_json::to_vec(self).map_err(|error| WorkUnresolvedError::Encode {
            message: error.to_string(),
        })?;
        if bytes.len() > BODY_MAX_BYTES {
            return Err(WorkUnresolvedError::TooLarge {
                max: BODY_MAX_BYTES,
                len: bytes.len(),
            });
        }
        Ok(bytes)
    }
}

/// The two rules of the inspect reference, for a body that is built and
/// for one that is decoded: the session of the body's reference, and a
/// target the cause's row allows.
fn check_inspect(
    reference: &WorkReference,
    cause: UnresolvedCause,
    inspect_reference: &WorkReference,
) -> Result<(), WorkUnresolvedError> {
    if inspect_reference.session() != reference.session() {
        return Err(WorkUnresolvedError::InspectOtherSession);
    }
    let target = inspect_reference.target_kind();
    if !cause.row().inspect_targets.contains(&target) {
        return Err(WorkUnresolvedError::InspectTargetNotAllowed { cause, target });
    }
    Ok(())
}

/// An ActionId of this build's registry, for a body that is built.
fn registered(action: &str, member: BodyMember) -> Result<Name, WorkUnresolvedError> {
    if well_formed_action(action).is_none() {
        return Err(WorkUnresolvedError::NotAnActionId { member });
    }
    let descriptor =
        command::by_id(action).ok_or(WorkUnresolvedError::ActionNotRegistered { member })?;
    Name::new(descriptor.id).map_err(|_| WorkUnresolvedError::NotAnActionId { member })
}

/// `text` as an ActionId, when it has the registry's ActionId shape and
/// fits [`ACTION_ID_MAX_BYTES`]. A command line or a path has neither.
fn well_formed_action(text: &str) -> Option<Name> {
    if text.len() > ACTION_ID_MAX_BYTES || !is_action_id(text) {
        return None;
    }
    Name::new(text).ok()
}

/// The members as the body writes them, in order.
#[derive(Serialize)]
struct BodyOut<'a> {
    schema: &'static str,
    reference: &'a WorkReference,
    kind: UnresolvedKind,
    reason: UnresolvedReason,
    cause: UnresolvedCause,
    act_owed: ActOwed,
    inspect: Inspect<'a>,
    retry_helps: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    served_act: Option<&'a str>,
}

impl Serialize for WorkUnresolved {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let row = self.row();
        BodyOut {
            schema: SCHEMA_ID,
            reference: &self.reference,
            kind: row.kind,
            reason: row.reason,
            cause: row.cause,
            act_owed: row.act_owed,
            inspect: self.inspect(),
            retry_helps: row.retry_helps,
            served_act: self.served_act(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for WorkUnresolved {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = BodyWire::deserialize(deserializer)?;
        Self::try_from(wire).map_err(de::Error::custom)
    }
}

wire_enum! {
    /// A member of the body, as a refusal names it.
    pub enum BodyMember {
        /// `schema`.
        Schema = "schema",
        /// `reference`.
        Reference = "reference",
        /// `kind`.
        Kind = "kind",
        /// `reason`.
        Reason = "reason",
        /// `cause`.
        Cause = "cause",
        /// `act_owed`.
        ActOwed = "act_owed",
        /// `inspect`.
        Inspect = "inspect",
        /// `action` of `inspect`.
        InspectAction = "inspect.action",
        /// `reference` of `inspect`.
        InspectReference = "inspect.reference",
        /// `retry_helps`.
        RetryHelps = "retry_helps",
        /// `served_act`.
        ServedAct = "served_act",
    }
}

/// Why a body was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WorkUnresolvedError {
    /// Longer than [`BODY_MAX_BYTES`]; checked before anything else.
    #[error("work unresolved: {len} bytes exceed the {max}-byte body bound")]
    TooLarge {
        /// The bound.
        max: usize,
        /// The refused length.
        len: usize,
    },
    /// Not a body at all: not JSON, not one object, or a member of the
    /// wrong JSON type (a `null` among them). The message is the decoder's.
    #[error("work unresolved: {message}")]
    Decode {
        /// Line of the refusal, from 1.
        line: usize,
        /// Column of the refusal, in bytes.
        column: usize,
        /// The decoder's message.
        message: String,
    },
    /// A member this version does not define. `name` is the member's name
    /// when it fits the short name bound.
    #[error("work unresolved: this version defines no member {}", shown(.name))]
    UnknownMember {
        /// The refused name, when it is a short name.
        name: Option<Name>,
    },
    /// A member given twice.
    #[error("work unresolved: {member} is given twice")]
    DuplicateMember {
        /// The member.
        member: BodyMember,
    },
    /// A required member is absent.
    #[error("work unresolved: {member} is missing")]
    MissingMember {
        /// The member.
        member: BodyMember,
    },
    /// `schema` is not [`SCHEMA_ID`]: another word, another version, or a
    /// value that is no string (a `null` among them). `found` is the
    /// refused word when it is a short name.
    #[error("work unresolved: schema {}is not {}", quoted(.found), SCHEMA_ID)]
    WrongSchema {
        /// The refused word, when it is a short name.
        found: Option<Name>,
    },
    /// A word outside the member's closed set.
    #[error("work unresolved: {member} holds a word outside its closed set")]
    UnknownWord {
        /// The member.
        member: BodyMember,
    },
    /// A reference that is not a typed reference, or is over its bound.
    #[error("work unresolved: {member}: {error}")]
    Reference {
        /// The member.
        member: BodyMember,
        /// Why.
        error: ReferenceError,
    },
    /// Not an ActionId: a command line, a path, or a word over
    /// [`ACTION_ID_MAX_BYTES`].
    #[error("work unresolved: {member} is not a registry ActionId")]
    NotAnActionId {
        /// The member.
        member: BodyMember,
    },
    /// A well-formed ActionId that this build's registry does not hold.
    /// Only building a body refuses it.
    #[error("work unresolved: {member} names an ActionId this build's registry does not hold")]
    ActionNotRegistered {
        /// The member.
        member: BodyMember,
    },
    /// `served_act` is present and `null`. A body that names no such
    /// command leaves the member out.
    #[error("work unresolved: served_act is null; a body that names none leaves it out")]
    NullServedAct,
    /// `reconcile_lost` beside `reconcile_again`: a lost outcome is never
    /// settled by running the reconcile again.
    #[error("work unresolved: reconcile_lost never owes reconcile_again")]
    LostWithReconcileAgain,
    /// A member disagrees with the row of the body's cause.
    #[error("work unresolved: {member} disagrees with the row of cause {cause}")]
    Disagrees {
        /// The member that disagrees.
        member: BodyMember,
        /// The cause whose row it disagrees with.
        cause: UnresolvedCause,
    },
    /// `inspect.reference` names another session than `reference`.
    #[error("work unresolved: inspect.reference names another session than reference")]
    InspectOtherSession,
    /// `inspect.reference` names a kind of target that the row of the
    /// body's cause does not allow.
    #[error(
        "work unresolved: the row of cause {cause} allows no inspect.reference of the {target} form"
    )]
    InspectTargetNotAllowed {
        /// The cause whose row does not allow it.
        cause: UnresolvedCause,
        /// The kind of target the inspect reference names.
        target: TargetKind,
    },
    /// The body did not encode.
    #[error("work unresolved: the body does not encode: {message}")]
    Encode {
        /// The encoder's message.
        message: String,
    },
}

/// The refused member name, for the refusal's text.
fn shown(name: &Option<Name>) -> &str {
    name.as_ref()
        .map_or("of that name (it is over the name bound)", Name::as_str)
}

/// The refused schema word in backticks and a space, or nothing, for the
/// refusal's text.
fn quoted(found: &Option<Name>) -> String {
    found
        .as_ref()
        .map_or_else(String::new, |word| format!("`{word}` "))
}

/// The `schema` member as it was read. Any JSON value is read, so that a
/// value that is not [`SCHEMA_ID`] has one refusal, whatever its type.
enum SchemaWire {
    /// [`SCHEMA_ID`].
    This,
    /// Anything else; a string is kept when it fits the short name bound.
    Other(Option<Name>),
}

struct SchemaVisitor;

impl<'de> Visitor<'de> for SchemaVisitor {
    type Value = SchemaWire;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the schema id {SCHEMA_ID}")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<SchemaWire, E> {
        Ok(if value == SCHEMA_ID {
            SchemaWire::This
        } else {
            SchemaWire::Other(Name::new(value).ok())
        })
    }

    fn visit_bool<E: de::Error>(self, _value: bool) -> Result<SchemaWire, E> {
        Ok(SchemaWire::Other(None))
    }

    fn visit_i64<E: de::Error>(self, _value: i64) -> Result<SchemaWire, E> {
        Ok(SchemaWire::Other(None))
    }

    fn visit_u64<E: de::Error>(self, _value: u64) -> Result<SchemaWire, E> {
        Ok(SchemaWire::Other(None))
    }

    fn visit_f64<E: de::Error>(self, _value: f64) -> Result<SchemaWire, E> {
        Ok(SchemaWire::Other(None))
    }

    fn visit_unit<E: de::Error>(self) -> Result<SchemaWire, E> {
        Ok(SchemaWire::Other(None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<SchemaWire, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(SchemaWire::Other(None))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<SchemaWire, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(SchemaWire::Other(None))
    }
}

impl<'de> Deserialize<'de> for SchemaWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(SchemaVisitor)
    }
}

/// A closed word as it was read: `None` for a word outside the set.
struct Word<E>(Option<E>);

struct WordVisitor<E>(PhantomData<E>);

impl<E: WireEnum> Visitor<'_> for WordVisitor<E> {
    type Value = Word<E>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a word")
    }

    fn visit_str<Er: de::Error>(self, value: &str) -> Result<Word<E>, Er> {
        Ok(Word(E::from_wire(value)))
    }
}

impl<'de, E: WireEnum> Deserialize<'de> for Word<E> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(WordVisitor::<E>(PhantomData))
    }
}

/// A reference as it was read, from the borrowed text: an over-long or
/// malformed one is refused before it is copied.
struct ReferenceWire(Result<WorkReference, ReferenceError>);

struct ReferenceVisitor;

impl Visitor<'_> for ReferenceVisitor {
    type Value = ReferenceWire;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a typed reference")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<ReferenceWire, E> {
        Ok(ReferenceWire(WorkReference::parse(value)))
    }
}

impl<'de> Deserialize<'de> for ReferenceWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(ReferenceVisitor)
    }
}

/// An ActionId as it was read: `None` for a text that is not one.
struct ActionWire(Option<Name>);

struct ActionVisitor;

impl Visitor<'_> for ActionVisitor {
    type Value = ActionWire;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a registry ActionId")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<ActionWire, E> {
        Ok(ActionWire(well_formed_action(value)))
    }
}

impl<'de> Deserialize<'de> for ActionWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(ActionVisitor)
    }
}

/// An optional member as it was read when present: `null`, or its value.
enum Given<T> {
    Null,
    Present(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Given<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<T>::deserialize(deserializer).map(|value| value.map_or(Self::Null, Self::Present))
    }
}

/// A member name as it was read.
enum Key {
    /// A member the object defines.
    Known(BodyMember),
    /// Any other name, kept when it fits the short name bound.
    Unknown(Option<Name>),
}

/// Reads a member name of one object; the function says which names the
/// object defines.
#[derive(Clone, Copy)]
struct KeySeed(fn(&str) -> Option<BodyMember>);

impl<'de> DeserializeSeed<'de> for KeySeed {
    type Value = Key;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Key, D::Error> {
        deserializer.deserialize_identifier(self)
    }
}

impl Visitor<'_> for KeySeed {
    type Value = Key;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a member name")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Key, E> {
        Ok(match (self.0)(value) {
            Some(member) => Key::Known(member),
            None => Key::Unknown(Name::new(value).ok()),
        })
    }
}

/// The members of the body object.
fn body_key(name: &str) -> Option<BodyMember> {
    match name {
        "schema" => Some(BodyMember::Schema),
        "reference" => Some(BodyMember::Reference),
        "kind" => Some(BodyMember::Kind),
        "reason" => Some(BodyMember::Reason),
        "cause" => Some(BodyMember::Cause),
        "act_owed" => Some(BodyMember::ActOwed),
        "inspect" => Some(BodyMember::Inspect),
        "retry_helps" => Some(BodyMember::RetryHelps),
        "served_act" => Some(BodyMember::ServedAct),
        _ => None,
    }
}

/// The members of the `inspect` object.
fn inspect_key(name: &str) -> Option<BodyMember> {
    match name {
        "action" => Some(BodyMember::InspectAction),
        "reference" => Some(BodyMember::InspectReference),
        _ => None,
    }
}

/// What an object held beyond its members: the first such thing found.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ObjectFault {
    Unknown(Option<Name>),
    Duplicate(BodyMember),
}

impl From<ObjectFault> for WorkUnresolvedError {
    fn from(fault: ObjectFault) -> Self {
        match fault {
            ObjectFault::Unknown(name) => Self::UnknownMember { name },
            ObjectFault::Duplicate(member) => Self::DuplicateMember { member },
        }
    }
}

/// Keep the first fault of an object.
fn note(fault: &mut Option<ObjectFault>, found: ObjectFault) {
    if fault.is_none() {
        *fault = Some(found);
    }
}

/// Put a member's value in its place; a second value is a fault.
fn put<T>(slot: &mut Option<T>, value: T, member: BodyMember, fault: &mut Option<ObjectFault>) {
    if slot.is_some() {
        note(fault, ObjectFault::Duplicate(member));
    } else {
        *slot = Some(value);
    }
}

/// The `inspect` object as it was read.
#[derive(Default)]
struct InspectWire {
    action: Option<ActionWire>,
    reference: Option<ReferenceWire>,
    fault: Option<ObjectFault>,
}

struct InspectVisitor;

impl<'de> Visitor<'de> for InspectVisitor {
    type Value = InspectWire;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the inspect object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<InspectWire, A::Error> {
        let mut wire = InspectWire::default();
        while let Some(key) = map.next_key_seed(KeySeed(inspect_key))? {
            match key {
                Key::Known(BodyMember::InspectAction) => put(
                    &mut wire.action,
                    map.next_value()?,
                    BodyMember::InspectAction,
                    &mut wire.fault,
                ),
                Key::Known(BodyMember::InspectReference) => put(
                    &mut wire.reference,
                    map.next_value()?,
                    BodyMember::InspectReference,
                    &mut wire.fault,
                ),
                Key::Known(_) => {
                    map.next_value::<IgnoredAny>()?;
                    note(&mut wire.fault, ObjectFault::Unknown(None));
                }
                Key::Unknown(name) => {
                    map.next_value::<IgnoredAny>()?;
                    note(&mut wire.fault, ObjectFault::Unknown(name));
                }
            }
        }
        Ok(wire)
    }
}

impl<'de> Deserialize<'de> for InspectWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(InspectVisitor)
    }
}

/// The body object as it was read: every member in its place or absent,
/// and the first fault of the object. Nothing is judged here;
/// `WorkUnresolved::try_from` applies the rules.
#[derive(Default)]
struct BodyWire {
    schema: Option<SchemaWire>,
    reference: Option<ReferenceWire>,
    kind: Option<Word<UnresolvedKind>>,
    reason: Option<Word<UnresolvedReason>>,
    cause: Option<Word<UnresolvedCause>>,
    act_owed: Option<Word<ActOwed>>,
    inspect: Option<InspectWire>,
    retry_helps: Option<bool>,
    served_act: Option<Given<ActionWire>>,
    fault: Option<ObjectFault>,
}

struct BodyVisitor;

impl<'de> Visitor<'de> for BodyVisitor {
    type Value = BodyWire;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the {SCHEMA_ID} body object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<BodyWire, A::Error> {
        let mut wire = BodyWire::default();
        while let Some(key) = map.next_key_seed(KeySeed(body_key))? {
            let fault = &mut wire.fault;
            match key {
                Key::Known(member @ BodyMember::Schema) => {
                    put(&mut wire.schema, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::Reference) => {
                    put(&mut wire.reference, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::Kind) => {
                    put(&mut wire.kind, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::Reason) => {
                    put(&mut wire.reason, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::Cause) => {
                    put(&mut wire.cause, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::ActOwed) => {
                    put(&mut wire.act_owed, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::Inspect) => {
                    put(&mut wire.inspect, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::RetryHelps) => {
                    put(&mut wire.retry_helps, map.next_value()?, member, fault);
                }
                Key::Known(member @ BodyMember::ServedAct) => {
                    put(&mut wire.served_act, map.next_value()?, member, fault);
                }
                Key::Known(BodyMember::InspectAction | BodyMember::InspectReference) => {
                    map.next_value::<IgnoredAny>()?;
                    note(fault, ObjectFault::Unknown(None));
                }
                Key::Unknown(name) => {
                    map.next_value::<IgnoredAny>()?;
                    note(fault, ObjectFault::Unknown(name));
                }
            }
        }
        Ok(wire)
    }
}

impl<'de> Deserialize<'de> for BodyWire {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(BodyVisitor)
    }
}

/// A required member, or the refusal that names it.
fn required<T>(value: Option<T>, member: BodyMember) -> Result<T, WorkUnresolvedError> {
    value.ok_or(WorkUnresolvedError::MissingMember { member })
}

/// A closed word, or the refusal that names its member.
fn word<E>(read: Word<E>, member: BodyMember) -> Result<E, WorkUnresolvedError> {
    read.0.ok_or(WorkUnresolvedError::UnknownWord { member })
}

/// A typed reference, or the refusal that names its member.
fn reference(
    read: ReferenceWire,
    member: BodyMember,
) -> Result<WorkReference, WorkUnresolvedError> {
    read.0
        .map_err(|error| WorkUnresolvedError::Reference { member, error })
}

/// An ActionId, or the refusal that names its member.
fn action(read: ActionWire, member: BodyMember) -> Result<Name, WorkUnresolvedError> {
    read.0.ok_or(WorkUnresolvedError::NotAnActionId { member })
}

impl TryFrom<BodyWire> for WorkUnresolved {
    type Error = WorkUnresolvedError;

    /// The rules of the body, in this order: no unknown and no doubled
    /// member; every required member; `schema` equal to [`SCHEMA_ID`];
    /// every word in its set; the references; the ActionIds; `served_act`
    /// not `null`; never `reconcile_lost` with `reconcile_again`; the
    /// table, member by member; `inspect.reference` in the session of
    /// `reference`; its target one that the cause's row allows.
    fn try_from(wire: BodyWire) -> Result<Self, WorkUnresolvedError> {
        if let Some(fault) = wire.fault {
            return Err(fault.into());
        }
        let schema = required(wire.schema, BodyMember::Schema)?;
        let read_reference = required(wire.reference, BodyMember::Reference)?;
        let kind = required(wire.kind, BodyMember::Kind)?;
        let reason = required(wire.reason, BodyMember::Reason)?;
        let cause = required(wire.cause, BodyMember::Cause)?;
        let act_owed = required(wire.act_owed, BodyMember::ActOwed)?;
        let inspect = required(wire.inspect, BodyMember::Inspect)?;
        let retry_helps = required(wire.retry_helps, BodyMember::RetryHelps)?;
        if let Some(fault) = inspect.fault {
            return Err(fault.into());
        }
        let inspect_action = required(inspect.action, BodyMember::InspectAction)?;
        let inspect_reference = required(inspect.reference, BodyMember::InspectReference)?;

        if let SchemaWire::Other(found) = schema {
            return Err(WorkUnresolvedError::WrongSchema { found });
        }
        let kind = word(kind, BodyMember::Kind)?;
        let reason = word(reason, BodyMember::Reason)?;
        let cause = word(cause, BodyMember::Cause)?;
        let act_owed = word(act_owed, BodyMember::ActOwed)?;

        let body_reference = reference(read_reference, BodyMember::Reference)?;
        let inspect_reference = reference(inspect_reference, BodyMember::InspectReference)?;

        let inspect_action = action(inspect_action, BodyMember::InspectAction)?;
        let served_act = match wire.served_act {
            None => None,
            Some(Given::Null) => return Err(WorkUnresolvedError::NullServedAct),
            Some(Given::Present(read)) => Some(action(read, BodyMember::ServedAct)?),
        };

        if reason == UnresolvedReason::Lost && act_owed == ActOwed::ReconcileAgain {
            return Err(WorkUnresolvedError::LostWithReconcileAgain);
        }
        let row = cause.row();
        let agreement = [
            (BodyMember::Reason, row.reason == reason),
            (BodyMember::Kind, row.kind == kind),
            (BodyMember::RetryHelps, row.retry_helps == retry_helps),
            (BodyMember::ActOwed, row.act_owed == act_owed),
        ];
        for (member, agrees) in agreement {
            if !agrees {
                return Err(WorkUnresolvedError::Disagrees { member, cause });
            }
        }
        check_inspect(&body_reference, cause, &inspect_reference)?;
        Ok(Self {
            reference: body_reference,
            cause,
            inspect_action,
            inspect_reference,
            served_act,
        })
    }
}
