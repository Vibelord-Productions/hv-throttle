//! The execution port: the executor under Work (decision A21; the one-bus
//! design accepted on 8 November 2026, agreed between hypervibe-service and
//! Reactor).
//!
//! The engine calls [`WorkPort`](super::work::WorkPort); Work calls this port.
//! The types are re-exported from [`super::work`], so the trait is also
//! `hv_contracts::ports::work::ExecutionPort`.
//! Work owns admission, the attempt record, idempotent submit by operation
//! id and the lookup by operation id. The executor owns running the attempt:
//! containment, capture and its own receipts. In v1 there is one Work
//! implementation (`hv-control::work`) and one executor (Reactor's node
//! executor, `hv-node-runtime`), joined in process inside `hv-agent`.
//!
//! # The executor's guarantees
//!
//! - **Ok means recorded.** [`ExecutionPort::dispatch`] answers `Ok` only
//!   after the executor has durably recorded the attempt, before any effect
//!   runs.
//! - **Idempotent by attempt id, durably.** A repeated `dispatch` with the
//!   same [`AttemptId`] and the same spec (in particular the same arguments
//!   digest, once the spec carries one) answers `Ok(Taken)` again and runs
//!   nothing new, across executor restarts. The same id with another spec is
//!   [`DispatchError::Conflicting`] and runs nothing. The guarantee holds
//!   per executor ledger. After [`DispatchError::Indeterminate`], Work may
//!   observe the attempt and, on [`Observation::NotHeld`], hand it over again
//!   under the same id to the same executor (the same ledger) without running
//!   it twice. A re-dispatch to another executor could run the effect twice,
//!   so Work never does it. A wiped ledger answers `NotHeld` for an attempt
//!   that may have run; that case is outside the guarantee, so Work bounds its
//!   re-dispatches.
//! - **One kind of attempt may be entered again.** "Runs nothing new" has one
//!   exception, and it is the executor's own. A verification attempt whose
//!   record an earlier start of the executor took and never settled is the
//!   only kind a repeated `dispatch` may enter again: the executor enters it
//!   when this start can run the check, and otherwise answers `Ok(Taken)` as
//!   for every held record and runs nothing. So a later start can finish the
//!   check. An executor may enter again only an effect that is safe to enter
//!   twice; the build verifier is, because its job's name is derived from the
//!   attempt's id and it reads its own journal before it submits anything.
//!   Every other unsettled record of an earlier start stays unknown and is
//!   never run again. Work hands such a verification over once more at a
//!   start of the session whose executor has it, a bounded number of times
//!   and never because of a read; for a routed attempt the hand-over's
//!   contract says when ([`handoff`]).
//! - **Nothing is made up after a restart.** An attempt the executor took
//!   but never settled observes as `Status(AttemptStatus::Unknown)`, never as
//!   a completion and never as [`Observation::NotHeld`]. `NotHeld` means the
//!   executor's ledger has no record of the attempt at all.
//! - **The scope comes from the spec.** The executor reads the principal and
//!   session the attempt acts for from the spec, for its own guard and its
//!   receipts. The trait takes no second scope that could disagree.
//!
//! An executor ledger is named by an [`ExecutorId`]. Work records it with
//! the hand-off intent, before it calls the executor, and hands an attempt
//! over again only to the ledger it recorded.
//!
//! Implementations are internally synchronized (`&self`, `Send + Sync`), so
//! `hv-agent` can share one executor behind an `Arc`.

pub mod handoff;

use serde::{Deserialize, Serialize};

use super::work::{AttemptControl, AttemptId, AttemptSpec, AttemptStatus};
use crate::ident::{BoundError, Generation, Name, OperationId};
use crate::model::wire_enum;
use crate::tools::effect::IsolationMechanism;

wire_enum! {
    /// A closed execution fact kind for the L20 cancellation lifecycle.
    pub enum ExecutionFactKind {
        /// The engine issued a cancellation request.
        CancellationRequested = "cancellation_requested",
        /// The executor reported interruption after a cancellation request.
        InterruptionReported = "interruption_reported",
        /// The executor reported that execution stopped.
        ExecutionStopped = "execution_stopped",
        /// The executor reported that its resources were released.
        ResourcesReleased = "resources_released",
    }
}

/// One execution fact for a tool attempt and its dispatch generation.
///
/// Each kind occurs at most once per `(attempt_id, generation, kind)`. An
/// identical repeat is idempotent. The order is `cancellation_requested` <=
/// `interruption_reported` <= `execution_stopped` <= `resources_released`.
/// Execution stopped and resources released also occur at a natural end,
/// without cancellation. Interruption reported only follows a request.
///
/// Cancellation requested is the engine's own fact. The engine journals it
/// when it issues the cancel, with the requesting principal. An executor's
/// report of that kind is an audit echo, never the source. The executor
/// supplies the other three kinds. The engine stamps facts with the time it
/// is given, so this contract carries no wall clock field.
///
/// These are contract rules for producers and consumers. The type does not
/// enforce order, deduplication or provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionFact {
    /// The logical operation, preserved across retries.
    pub operation_id: OperationId,
    /// The tool attempt handed to the executor, not a numbered run attempt.
    pub attempt_id: AttemptId,
    /// The generation in the dispatched [`AttemptSpec`].
    pub generation: Generation,
    /// What the producer observed or requested.
    pub kind: ExecutionFactKind,
}

/// The id of the executor ledger a Work owner hands attempts to, for
/// example the node executor's `Executor::ledger_id()`: a random 128-bit
/// hex id written once when the ledger root is created, so a wiped ledger
/// has a new one. The executor's idempotency by attempt id holds per
/// ledger, so Work hands an attempt over again only to the ledger it
/// recorded for the attempt.
///
/// A short token: 1 to [`NAME_MAX_BYTES`](crate::ident::NAME_MAX_BYTES)
/// (64) bytes of printable ASCII with no space, `"` or `\`. The 32 hex
/// characters of a ledger id fit.
///
/// This is the one executor ledger id (AR-3). Work (`hv-control::work`)
/// defined it first; it moved here unchanged in meaning.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExecutorId(Name);

impl ExecutorId {
    /// The id `text`, refusing an empty, over-long or non-token one.
    ///
    /// # Errors
    ///
    /// A [`BoundError`].
    pub fn new(text: &str) -> Result<Self, BoundError> {
        Name::new(text).map(Self)
    }

    /// The id.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// The executor's answer to a successful hand-off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Taken {
    /// The isolation the executor runs this attempt under, which Work
    /// records in the attempt's receipt (`AttemptReceipt::isolation`). Only
    /// the executor knows it, and it can differ per attempt. It is the
    /// typed word the declared context and the receipt use, so the
    /// executor, Work and the engine's resolver spell it one way: `none` on
    /// v1 "Just me"; a container when policy asks for one and the node's
    /// containment on a team node join [`IsolationMechanism`] as new words
    /// when they land.
    pub isolation: IsolationMechanism,
}

/// Why a hand-off did not end with the executor holding the attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DispatchError {
    /// The executor refused the attempt before running anything. Definitive:
    /// the attempt fails.
    Refused {
        /// Why, for a person. Executor admission refusals without a failure
        /// code (for example `arguments_digest_mismatch`, `descriptor_stale`,
        /// `footprint_missing`, `tool_unsupported`) are named here.
        reason: String,
        /// A failure-code word of the Work port, when the refusal is one;
        /// `None` otherwise.
        code: Option<String>,
    },
    /// The same attempt id was dispatched before with another spec. Nothing
    /// ran.
    Conflicting,
    /// The executor definitely did not take the attempt (it was not
    /// reached). Work may hand it over again.
    NotTaken,
    /// The hand-off's outcome is unknown: the executor may hold the attempt.
    /// Work reads it as unknown, and may hand it over again because dispatch
    /// is idempotent by attempt id.
    Indeterminate,
}

/// What the executor says about an attempt.
///
/// A status can carry a whole result, so that variant is the largest.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observation {
    /// The executor's ledger holds the attempt, with this status. A taken
    /// attempt that never settled before a restart is
    /// `Status(AttemptStatus::Unknown)`.
    Status(AttemptStatus),
    /// The executor's ledger has no record of the attempt.
    NotHeld,
}

/// Why the executor did not answer a control or an observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionError {
    /// The executor refused the control.
    Refused {
        /// Why, for a person.
        reason: String,
    },
    /// The executor cannot be reached now.
    Unavailable,
}

/// The executor Work hands admitted attempts to.
pub trait ExecutionPort
where
    Self: Send + Sync,
{
    /// Hand one admitted attempt to the executor. See the module docs for
    /// what `Ok` guarantees.
    ///
    /// # Errors
    ///
    /// A [`DispatchError`]; each variant says what Work may do next.
    fn dispatch(&self, attempt: &AttemptId, spec: &AttemptSpec) -> Result<Taken, DispatchError>;

    /// Send a control to an attempt the executor took. An acknowledgement
    /// does not prove the effect stopped; [`ExecutionPort::observe`] says.
    ///
    /// # Errors
    ///
    /// An [`ExecutionError`].
    fn control(&self, attempt: &AttemptId, control: &AttemptControl) -> Result<(), ExecutionError>;

    /// Read what the executor's ledger holds for an attempt.
    ///
    /// # Errors
    ///
    /// [`ExecutionError::Unavailable`] when the executor cannot be reached.
    fn observe(&self, attempt: &AttemptId) -> Result<Observation, ExecutionError>;

    /// Read execution facts for an attempt. Executors that do not expose
    /// facts yet return an empty list by default. Empty means no facts were
    /// reported, and proves neither that execution stopped nor that resources
    /// were released. A cancellation request reported here is only an audit
    /// echo of the engine's journaled request.
    ///
    /// # Errors
    ///
    /// [`ExecutionError::Unavailable`] when the executor cannot be reached.
    fn facts(&self, _attempt: &AttemptId) -> Result<Vec<ExecutionFact>, ExecutionError> {
        Ok(Vec::new())
    }
}
