//! Row 4, the task-wide show (work-ctx's design of 22 Nov 2026; integration's
//! contract review afc41dacac764c75, and its bounds of 29 Nov 2026):
//! `command.work.show` answers one task's whole record from one served read,
//! a [`TaskView`], asked by exactly one of a task or a commission
//! ([`WorkShowRequest`]).
//!
//! The rules the view keeps:
//! - **Bounded everywhere.** Each list has a named bound. Each free text is
//!   bounded by its ENCODED length ([`EncodedText`]), so the maximal view
//!   inside a `WorkReply` stays under the frame bound whatever characters
//!   the texts hold (the contract test holds the whole document).
//! - **One order:** newest first, everywhere.
//! - **Never a silent cut.** A list over its bound serves its newest items,
//!   and its `*_complete` flag reads false. The command is the one free text
//!   that is cut ([`ToolAttemptView::command_complete`]): a long command must
//!   not hide the task. Every other stored member over its bound refuses the
//!   show by [`TASK_RECORD_UNFIT`](super::TASK_RECORD_UNFIT).
//! - **Unknown is kept.** [`TaskView::unknown`] names every effect Work
//!   cannot name an end for, across the whole record, served or not, the
//!   first [`UNKNOWN_MAX`] in order; [`TaskView::unknown_more`] counts the
//!   rest, so a reader says the list is not whole. Never a silent cut.
//! - **Absent, never null.** Every optional member is left out when Work
//!   holds nothing for it, and an explicit `null` is refused.

use serde::{Deserialize, Serialize};

use super::{
    AttemptStatus, CommissionBudget, CommissionDeadline, CommissionId, CommissionState,
    RunAttemptEnding, TaskStageKey,
};
use crate::eval::{DispositionWord, Outcome, RejectCategory};
use crate::ident::{BoundedVec, Digest, EncodedText, Id, OperationId};
use crate::identity::PrincipalRef;
use crate::model::wire_enum;
use crate::ports::checkout::GitObjectId;
use crate::ports::identity::NativeSessionId;
use crate::run_receipt::AttemptState;

/// The most commissions one view serves, newest first.
pub const COMMISSIONS_SHOWN_MAX: usize = 8;
/// The most candidates one commission serves, newest first.
pub const CANDIDATES_SHOWN_MAX: usize = 8;
/// The most run attempts the newest commission serves, newest first.
pub const RUNS_SHOWN_MAX: usize = 16;
/// The most tool attempts the newest commission serves, newest first. The
/// design's 128 did not fit the frame once every id, principal and key is
/// counted at its worst; 96 does (the whole-document test holds it).
pub const TOOL_ATTEMPTS_SHOWN_MAX: usize = 96;
/// The most unknown effects one view names. The list is never cut: above
/// it the show is refused by name.
pub const UNKNOWN_MAX: usize = 64;
/// The most acceptance criteria a view serves (Work's admission bound).
pub const CRITERIA_SHOWN_MAX: usize = 64;
/// The most changed files a tool attempt names by path.
pub const CHANGED_FILES_SHOWN_MAX: usize = 4;

/// The encoded bytes of an outcome or a criterion.
pub const OUTCOME_SHOWN_MAX_BYTES: usize = 4096;
/// The encoded bytes of a tool attempt's command, cut there and declared.
pub const COMMAND_SHOWN_MAX_BYTES: usize = 1024;
/// The encoded bytes of a working directory.
pub const CWD_SHOWN_MAX_BYTES: usize = 1024;
/// The encoded bytes of a tool's name.
pub const TOOL_SHOWN_MAX_BYTES: usize = 128;
/// The encoded bytes of a model call id.
pub const CALL_ID_SHOWN_MAX_BYTES: usize = 256;
/// The encoded bytes of a changed file's path.
pub const PATH_SHOWN_MAX_BYTES: usize = 256;
/// The encoded bytes of a blocker's reason.
pub const BLOCKED_REASON_SHOWN_MAX_BYTES: usize = 1024;
/// The encoded bytes of a rejection's reason text, cut there and declared.
pub const REJECT_TEXT_SHOWN_MAX_BYTES: usize = 512;

/// `command.work.show`'s request: exactly one of a task or a commission.
/// The wire is `{"task": …}` or `{"commission": …}`; both, neither or any
/// other member is refused at decode. A commission is resolved to its task
/// at the same cut, under the same scope rule: another scope's commission
/// reads `not_found`, as an unknown one does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkShowRequest {
    /// The task, by its id.
    Task(Id),
    /// The task of this commission.
    Commission(CommissionId),
}

/// One task's whole record, read at one cut of Work's store
/// ([`super::WorkPort::task`]). Only the newest commission (the first)
/// carries run attempts and tool attempts; a view in which an earlier one
/// does is refused at decode ([`TaskView::check`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TaskViewWire")]
pub struct TaskView {
    /// The task itself.
    pub task: TaskPart,
    /// Its commissions, newest first.
    pub commissions: BoundedVec<TaskCommission, COMMISSIONS_SHOWN_MAX>,
    /// Whether `commissions` is the whole chain: false when more are stored
    /// than served, or when Work's index of the task's commissions is not
    /// yet whole.
    pub complete: bool,
    /// Every effect Work cannot name an end for, across the whole record,
    /// served or not, the first [`UNKNOWN_MAX`] in order. Unknown is not
    /// proof that nothing happened.
    pub unknown: BoundedVec<UnknownEffect, UNKNOWN_MAX>,
    /// How many more unknown effects the record holds beyond `unknown`,
    /// counted over every commission: 0 when `unknown` names them all. A
    /// reader says the list is not whole and names this count (the
    /// coordinator's ruling of 30 Nov 2026), never a silent cut.
    pub unknown_more: u32,
}

/// The refusal of a view that breaks the newest-only rule.
pub const EARLIER_COMMISSION_CARRIES_RUNS: &str =
    "an earlier commission carries run or tool attempts; only the newest does";

/// The refusal of a view that counts more unknown effects beside an
/// `unknown` list with room: a writer that could have shown them all would
/// read as a cut (integration's rule, 30 Nov 2026).
pub const UNKNOWN_MORE_BESIDE_ROOM: &str =
    "unknown_more counts effects only beside a full unknown list";

impl TaskView {
    /// Check the newest-only rule: every commission after the first has no
    /// run attempts and no tool attempts served.
    ///
    /// # Errors
    ///
    /// [`EARLIER_COMMISSION_CARRIES_RUNS`] when one does.
    pub fn check(&self) -> Result<(), &'static str> {
        let earlier = self.commissions.as_slice().iter().skip(1);
        for commission in earlier {
            if !commission.runs.as_slice().is_empty()
                || !commission.tool_attempts.as_slice().is_empty()
            {
                return Err(EARLIER_COMMISSION_CARRIES_RUNS);
            }
        }
        if self.unknown_more > 0 && self.unknown.as_slice().len() < UNKNOWN_MAX {
            return Err(UNKNOWN_MORE_BESIDE_ROOM);
        }
        Ok(())
    }
}

/// The decoder's form of [`TaskView`], checked before it becomes one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskViewWire {
    task: TaskPart,
    commissions: BoundedVec<TaskCommission, COMMISSIONS_SHOWN_MAX>,
    complete: bool,
    unknown: BoundedVec<UnknownEffect, UNKNOWN_MAX>,
    unknown_more: u32,
}

impl TryFrom<TaskViewWire> for TaskView {
    type Error = &'static str;

    fn try_from(wire: TaskViewWire) -> Result<Self, Self::Error> {
        let view = TaskView {
            task: wire.task,
            commissions: wire.commissions,
            complete: wire.complete,
            unknown: wire.unknown,
            unknown_more: wire.unknown_more,
        };
        view.check()?;
        Ok(view)
    }
}

/// The task's own members.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskPart {
    /// The task id.
    pub task: Id,
    /// Its record scope.
    pub scope: Id,
    /// Its TaskSpec revision.
    pub revision: u64,
    /// Its stage; absent when it cannot be read. No stage is guessed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub stage: Option<TaskStageKey>,
    /// Its outcome, as its TaskSpec states it.
    pub outcome: EncodedText<OUTCOME_SHOWN_MAX_BYTES>,
    /// Its acceptance criteria, in the TaskSpec's order.
    pub criteria: BoundedVec<EncodedText<OUTCOME_SHOWN_MAX_BYTES>, CRITERIA_SHOWN_MAX>,
    /// Who accepts or rejects its result.
    pub receiver: PrincipalRef,
    /// Who verifies its candidates.
    pub verifier: PrincipalRef,
    /// Who created it.
    pub created_by: PrincipalRef,
    /// Its budget, when its TaskSpec names one. A budget is never a cost.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub budget: Option<CommissionBudget>,
    /// Its deadline, when its TaskSpec names one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub deadline: Option<CommissionDeadline>,
}

/// One commission of the task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCommission {
    /// The commission id.
    pub commission: CommissionId,
    /// Its state, Work's word.
    pub state: CommissionState,
    /// The commission it revises, when it is a revision.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub revision_of: Option<CommissionId>,
    /// The TaskSpec revision it sealed.
    pub spec_revision: u64,
    /// Who opened it.
    pub opened_by: PrincipalRef,
    /// The outcome sealed for this revision.
    pub outcome: EncodedText<OUTCOME_SHOWN_MAX_BYTES>,
    /// The repository it works in, when it names one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub repository: Option<Id>,
    /// When Work admitted it, in Unix milliseconds, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub admitted_at_unix_ms: Option<u64>,
    /// Work's recorded blocker, while it is blocked.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub blocked: Option<BlockedView>,
    /// Its candidates, newest first.
    pub candidates: BoundedVec<CandidateView, CANDIDATES_SHOWN_MAX>,
    /// Whether `candidates` holds every candidate.
    pub candidates_complete: bool,
    /// Its run attempts, newest first: served for the newest commission
    /// only, empty for an earlier one.
    pub runs: BoundedVec<RunView, RUNS_SHOWN_MAX>,
    /// How many run attempts it has, served or not.
    pub runs_total: u32,
    /// Whether `runs` holds every run attempt: false for an earlier
    /// commission that has any.
    pub runs_complete: bool,
    /// Its tool attempts, newest first: served for the newest commission
    /// only, empty for an earlier one.
    pub tool_attempts: BoundedVec<ToolAttemptView, TOOL_ATTEMPTS_SHOWN_MAX>,
    /// Whether `tool_attempts` holds every tool attempt.
    pub tool_attempts_complete: bool,
}

/// Work's recorded blocker of a commission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedView {
    /// Who recorded it.
    pub by: PrincipalRef,
    /// Why, as recorded.
    pub reason: EncodedText<BLOCKED_REASON_SHOWN_MAX_BYTES>,
}

wire_enum! {
    /// Where a candidate's verification stands when no verdict is recorded:
    /// the word Work records (`VERIFICATION_ENDS` and
    /// `VERIFICATION_PENDING` in `ports::work`), as a closed word.
    pub enum VerificationWord {
        /// The verification failed.
        Failed = "verification_failed",
        /// The verification was cancelled.
        Cancelled = "verification_cancelled",
        /// The verification ended without a verdict.
        WithoutVerdict = "verification_without_verdict",
        /// The verdict was refused.
        VerdictRefused = "verification_verdict_refused",
        /// The verification is recorded and waits to be handed over.
        Recorded = "verification_recorded",
        /// The verification is handed over to a verifier.
        HandedOver = "verification_handed_over",
    }
}

/// One candidate of a commission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateView {
    /// The attempt that proposed it.
    pub attempt: Id,
    /// Its commit digest.
    pub digest: GitObjectId,
    /// Who proposed it.
    pub proposed_by: PrincipalRef,
    /// When it was proposed, in Unix milliseconds, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub proposed_at_unix_ms: Option<u64>,
    /// Its independent verdict, when one is recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub verdict: Option<VerdictView>,
    /// Where its verification stands when no verdict is recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub verification: Option<VerificationWord>,
    /// Its receiver's disposition, when one is recorded. A disposition
    /// carries no time of its own.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub disposition: Option<DispositionView>,
}

/// A candidate's independent verdict, as the view serves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictView {
    /// The case the verdict answers.
    pub case: Id,
    /// The technical result.
    pub outcome: Outcome,
    /// The base revision it binds.
    pub base: GitObjectId,
    /// Who issued it.
    pub verifier: PrincipalRef,
}

/// A receiver's disposition of a candidate, as the view serves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispositionView {
    /// Accepted or rejected.
    pub kind: DispositionWord,
    /// The receiver who decided.
    pub receiver: PrincipalRef,
    /// Why it was rejected; absent for an acceptance.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub reason: Option<RejectView>,
}

/// A rejection's reason, as the view serves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectView {
    /// The reject category.
    pub category: RejectCategory,
    /// The receiver's text, when one is recorded, cut at
    /// [`REJECT_TEXT_SHOWN_MAX_BYTES`] encoded bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub text: Option<EncodedText<REJECT_TEXT_SHOWN_MAX_BYTES>>,
    /// Whether `text` is the whole recorded text (true when none is
    /// recorded).
    pub text_complete: bool,
}

/// One run attempt of the newest commission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunView {
    /// Its number within the run, from 1.
    pub number: u32,
    /// Its state, in the run receipt's words.
    pub state: AttemptState,
    /// The session that ran it, when one is recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub session: Option<NativeSessionId>,
    /// The operation that started it.
    pub started_by: OperationId,
    /// The principal of that operation's caller: who works, never a lane
    /// name.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub started_by_principal: Option<PrincipalRef>,
    /// When it started, in Unix milliseconds, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub started_at_unix_ms: Option<u64>,
    /// When it ended, in Unix milliseconds, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub ended_unix_ms: Option<u64>,
    /// How it ended, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub ending: Option<RunAttemptEnding>,
}

wire_enum! {
    /// A tool attempt's state as the view serves it (row 4's J1): a closed
    /// word, never `AttemptStatus` whole, whose output and file digests are
    /// unbounded. [`ToolAttemptState::of`] maps every status with no
    /// wildcard arm, so a new status does not compile until it has a word.
    pub enum ToolAttemptState {
        /// Waiting for placement.
        Queued = "queued",
        /// Executing.
        Running = "running",
        /// Finished with a known result.
        Completed = "completed",
        /// Failed before producing a result.
        Failed = "failed",
        /// Stopped by a cancel.
        Cancelled = "cancelled",
        /// The executor cannot say what happened.
        Unknown = "unknown",
        /// The call's connector needs input.
        AwaitingInput = "awaiting_input",
    }
}

impl ToolAttemptState {
    /// The view's word for `status`. Every variant is matched and there is
    /// no wildcard arm (integration's condition 1).
    pub fn of(status: &AttemptStatus) -> Self {
        match status {
            AttemptStatus::Queued => Self::Queued,
            AttemptStatus::Running => Self::Running,
            AttemptStatus::Completed { .. } => Self::Completed,
            AttemptStatus::Failed { .. } => Self::Failed,
            AttemptStatus::Cancelled => Self::Cancelled,
            AttemptStatus::Unknown => Self::Unknown,
            AttemptStatus::AwaitingInput(_) => Self::AwaitingInput,
        }
    }
}

/// One file a tool attempt wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangedFile {
    /// The file, as the call named it.
    pub path: EncodedText<PATH_SHOWN_MAX_BYTES>,
    /// Its digest before the call; absent when it did not exist.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub before: Option<Digest>,
    /// Its digest after the call; absent when it does not exist.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub after: Option<Digest>,
}

/// One tool attempt of the newest commission: the receipt line's what,
/// when and by whom.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolAttemptView {
    /// The attempt id.
    pub attempt: Id,
    /// The attempt's operation id.
    pub operation: OperationId,
    /// The run attempt it was made in.
    pub run: u32,
    /// The tool that ran it.
    pub tool: EncodedText<TOOL_SHOWN_MAX_BYTES>,
    /// The call's one-line form in its REDACTED form: every
    /// credential-shaped value (a secret variable's value, an Authorization
    /// header or Bearer token, a URL password, a password, token or secret
    /// flag's value, `-u user:pass`) replaced before it is served, never the
    /// stored text. Then it is cut at [`COMMAND_SHOWN_MAX_BYTES`] encoded
    /// bytes (row 4's J2).
    pub command: EncodedText<COMMAND_SHOWN_MAX_BYTES>,
    /// Whether `command` is the whole command: false when it was cut or a
    /// character outside the text alphabet was replaced. The whole command
    /// stays on the attempt's own read.
    pub command_complete: bool,
    /// The working directory, when the call names one, in its REDACTED
    /// form (as `command`), never the stored text.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub cwd: Option<EncodedText<CWD_SHOWN_MAX_BYTES>>,
    /// The `rocket.app/1` thread id.
    pub thread: Id,
    /// The `rocket.app/1` turn id.
    pub turn: Id,
    /// The model's call id.
    pub call_id: EncodedText<CALL_ID_SHOWN_MAX_BYTES>,
    /// Its state.
    pub state: ToolAttemptState,
    /// The process exit code, when it completed.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub exit_code: Option<i64>,
    /// One of `FAILURE_CODES`, when it failed with a named code.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub failure_code: Option<Id>,
    /// The files it wrote, by path, at most [`CHANGED_FILES_SHOWN_MAX`].
    pub changed_files: BoundedVec<ChangedFile, CHANGED_FILES_SHOWN_MAX>,
    /// How many files it wrote, named or not.
    pub changed_total: u32,
    /// When it was submitted, in Unix milliseconds, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub submitted_at_unix_ms: Option<u64>,
    /// When an executor took it, in Unix milliseconds, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub taken_at_unix_ms: Option<u64>,
    /// When it settled, in Unix milliseconds, when recorded.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub settled_at_unix_ms: Option<u64>,
    /// Who submitted it.
    pub caller: PrincipalRef,
    /// Whether a cancel was asked for.
    pub cancel_requested: bool,
}

wire_enum! {
    /// What kind of effect an [`UnknownEffect`] names.
    pub enum UnknownKind {
        /// A tool attempt whose status is unknown or not settled.
        ToolAttempt = "tool_attempt",
        /// A run attempt whose ending is unknown.
        RunAttempt = "run_attempt",
    }
}

/// One effect Work cannot name an end for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnknownEffect {
    /// What kind of effect.
    pub kind: UnknownKind,
    /// The commission it belongs to.
    pub commission: CommissionId,
    /// The attempt: a tool attempt's id, or a run attempt's text form.
    pub attempt: Id,
    /// The operation that made it.
    pub operation: OperationId,
}
