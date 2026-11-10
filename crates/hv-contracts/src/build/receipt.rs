//! The owner's cancel and priority receipts and the worker's pre-execution
//! admission refusal (`events.py` and `admission.py` at bw-tools
//! `e39a0c18`).

use serde::{Deserialize, Serialize};

use super::job::{
    AttemptId, BuildValueError, JobId, JobIdentity, JobState, LeaseGeneration, QueueLane,
    SnapshotId, WorkerName, nullable,
};

/// The lowest queue priority (`events.PRIORITY_MIN`).
pub const PRIORITY_MIN: i64 = -10;
/// The highest queue priority (`events.PRIORITY_MAX`).
pub const PRIORITY_MAX: i64 = 10;
/// The longest policy text, in characters (`events.TEXT_LIMIT`).
pub const POLICY_TEXT_MAX_CHARS: usize = 200;

/// A queue priority from -10 to 10 (`events.check_priority`). It orders only
/// undispatched jobs and never preempts a running allocation.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "i64", into = "i64")]
pub struct Priority(i8);

impl Priority {
    /// The priority of a job without a queue-policy row.
    pub const ZERO: Priority = Priority(0);

    /// Validate `value` against the contract range.
    pub fn new(value: i64) -> Result<Self, BuildValueError> {
        Self::try_from(value)
    }

    /// The priority level.
    pub fn get(self) -> i64 {
        i64::from(self.0)
    }
}

impl TryFrom<i64> for Priority {
    type Error = BuildValueError;

    fn try_from(value: i64) -> Result<Self, BuildValueError> {
        if (PRIORITY_MIN..=PRIORITY_MAX).contains(&value) {
            // The range check above keeps the value inside i8.
            Ok(Self(
                i8::try_from(value).map_err(|_| BuildValueError::Priority(value))?,
            ))
        } else {
            Err(BuildValueError::Priority(value))
        }
    }
}

impl From<Priority> for i64 {
    fn from(value: Priority) -> i64 {
        value.get()
    }
}

/// Free policy text: the `actor` and `reason` of a priority change
/// (`events.policy_text`): not blank, at most 200 characters, printable.
///
/// Python's `str.isprintable` is approximated: control characters and
/// whitespace other than the space are refused; format and unassigned
/// characters, which Python also refuses, are not.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PolicyText(String);

impl PolicyText {
    /// Validate `value` as policy text.
    pub fn new(value: &str) -> Result<Self, BuildValueError> {
        Self::try_from(value.to_owned())
    }

    /// The validated text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PolicyText {
    type Error = BuildValueError;

    fn try_from(value: String) -> Result<Self, BuildValueError> {
        let printable = value
            .chars()
            .all(|c| c == ' ' || !(c.is_control() || c.is_whitespace()));
        if value.trim().is_empty() || value.chars().count() > POLICY_TEXT_MAX_CHARS || !printable {
            Err(BuildValueError::PolicyText)
        } else {
            Ok(Self(value))
        }
    }
}

impl From<PolicyText> for String {
    fn from(value: PolicyText) -> String {
        value.0
    }
}

/// The schema of a cancel receipt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancelReceiptSchema {
    /// `buildctl.cancel-receipt/1`.
    #[default]
    #[serde(rename = "buildctl.cancel-receipt/1")]
    V1,
}

/// What a cancellation has achieved, as far as the owner has witnessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CancelOutcome {
    /// The owner witnessed the stop; [`CancelReceipt::witness`] says how.
    Stopped,
    /// The job reached another terminal state.
    Finished,
    /// Requested; no stop witnessed. `lost` and `integrity-error` stay here.
    Uncertain,
}

/// The evidence behind a stopped or finished cancel outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StopWitness {
    /// The owner cancelled before any worker held the job.
    CoordinatorBeforeDispatch,
    /// The worker's durable admission fence refused the attempt before it
    /// started.
    WorkerAdmissionFence,
    /// The worker's receipt names the state. It can be the echoed
    /// cancellation tombstone of a worker that lost its job directory (N12).
    WorkerReceipt,
    /// The owner's row names a terminal state that no matching worker
    /// receipt confirms.
    CoordinatorState,
}

/// `buildctl.cancel-receipt/1` (`events.cancel_receipt`): only what the owner
/// has durably witnessed; a stop is never inferred.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelReceipt {
    /// The schema literal.
    pub schema: CancelReceiptSchema,
    /// The job.
    pub id: JobId,
    /// The captured source.
    pub snapshot: SnapshotId,
    /// The queue lane.
    pub lane: QueueLane,
    /// The worker that holds or held the job.
    #[serde(deserialize_with = "nullable")]
    pub worker: Option<WorkerName>,
    /// The attempt, when pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<AttemptId>,
    /// The lease generation, when pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_generation: Option<LeaseGeneration>,
    /// The row's state after the request.
    pub state: JobState,
    /// What the owner witnessed.
    pub outcome: CancelOutcome,
    /// How a stopped or finished outcome was witnessed.
    #[serde(deserialize_with = "nullable")]
    pub witness: Option<StopWitness>,
    /// Why the outcome is uncertain, when it is.
    #[serde(deserialize_with = "nullable")]
    pub reason: Option<String>,
    /// When cancellation was first requested (seconds since the epoch).
    #[serde(deserialize_with = "nullable")]
    pub requested_at: Option<f64>,
    /// The worker receipt's exit status, when it has one.
    #[serde(deserialize_with = "nullable")]
    pub exit_code: Option<i64>,
}

impl CancelReceipt {
    /// The custody identity the receipt names.
    pub fn identity(&self) -> JobIdentity {
        JobIdentity {
            id: self.id.clone(),
            snapshot: self.snapshot.clone(),
            lane: self.lane.clone(),
            worker: self.worker.clone(),
            attempt_id: self.attempt_id.clone(),
            lease_generation: self.lease_generation,
        }
    }
}

/// The schema of a priority receipt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PriorityReceiptSchema {
    /// `buildctl.priority-receipt/1`.
    #[default]
    #[serde(rename = "buildctl.priority-receipt/1")]
    V1,
}

/// Whether a priority request changed the queue policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PriorityOutcome {
    /// The revision-checked change was written.
    Applied,
    /// A lost-response retry by the same principal: a lookup only.
    AlreadyApplied,
}

/// `buildctl.priority-receipt/1` (`Coordinator.set_priority`): a
/// revision-checked queue-policy change. The job row and its custody stay
/// untouched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorityReceipt {
    /// The schema literal.
    pub schema: PriorityReceiptSchema,
    /// The job.
    pub id: JobId,
    /// The captured source.
    pub snapshot: SnapshotId,
    /// The queue lane.
    pub lane: QueueLane,
    /// The worker that holds the job; `None` while undispatched.
    #[serde(deserialize_with = "nullable")]
    pub worker: Option<WorkerName>,
    /// The attempt, when pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<AttemptId>,
    /// The lease generation, when pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_generation: Option<LeaseGeneration>,
    /// The job's state.
    pub state: JobState,
    /// The priority now in force.
    pub priority: Priority,
    /// The priority before this change; equal to `priority` on a replay.
    pub previous_priority: Priority,
    /// The queue-policy revision after the request.
    pub revision: u64,
    /// Applied, or a replay of an applied change.
    pub outcome: PriorityOutcome,
    /// The free-text actor label.
    pub actor: PolicyText,
    /// The kernel-attested control-socket peer, or `None` for an in-process
    /// owner call.
    #[serde(deserialize_with = "nullable")]
    pub principal: Option<PolicyText>,
    /// Why the priority may not change the next admission.
    pub explanation: Vec<String>,
}

/// The schema of an admission refusal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionRefusalSchema {
    /// `buildctl.admission-refusal.v1`.
    #[default]
    #[serde(rename = "buildctl.admission-refusal.v1")]
    V1,
}

/// Why a worker refused an attempt before execution (`admission.REASONS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionRefusalReason {
    /// Worker reservations exhausted.
    WorkerCapacity,
    /// An unmeasured profile requires an exclusive slot.
    ExclusiveCapacity,
    /// The host admission guard is active.
    HostPressure,
    /// The scratch reserve is exhausted.
    ScratchCapacity,
    /// Shared host reservations are exhausted.
    SharedHostCapacity,
}

/// `execution_started`, which a refusal always states as `false`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "bool", into = "bool")]
pub struct NotStarted;

impl TryFrom<bool> for NotStarted {
    type Error = BuildValueError;

    fn try_from(value: bool) -> Result<Self, BuildValueError> {
        if value {
            Err(BuildValueError::Literal(
                "an admission refusal states execution_started false",
            ))
        } else {
            Ok(NotStarted)
        }
    }
}

impl From<NotStarted> for bool {
    fn from(_: NotStarted) -> bool {
        false
    }
}

/// `fenced`, which a refusal always states as `true`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "bool", into = "bool")]
pub struct Fenced;

impl TryFrom<bool> for Fenced {
    type Error = BuildValueError;

    fn try_from(value: bool) -> Result<Self, BuildValueError> {
        if value {
            Ok(Fenced)
        } else {
            Err(BuildValueError::Literal(
                "an admission refusal states fenced true",
            ))
        }
    }
}

impl From<Fenced> for bool {
    fn from(_: Fenced) -> bool {
        true
    }
}

/// `buildctl.admission-refusal.v1`: a worker's durable pre-execution refusal
/// of one bound protocol-3 attempt. It is not a job receipt.
///
/// The oracle's `admission.validate` ignores keys beyond the ones it reads;
/// this contract refuses them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionRefusal {
    /// The schema literal.
    pub schema: AdmissionRefusalSchema,
    /// The job.
    pub id: JobId,
    /// The captured source.
    pub snapshot: SnapshotId,
    /// The queue lane.
    pub lane: QueueLane,
    /// The refusing worker.
    pub worker: WorkerName,
    /// The refused attempt.
    pub attempt_id: AttemptId,
    /// The refused lease generation.
    pub lease_generation: LeaseGeneration,
    /// Why the worker refused.
    pub reason: AdmissionRefusalReason,
    /// Always `false`.
    pub execution_started: NotStarted,
    /// Always `true`.
    pub fenced: Fenced,
}

impl AdmissionRefusal {
    /// The custody identity the refusal names.
    pub fn identity(&self) -> JobIdentity {
        JobIdentity {
            id: self.id.clone(),
            snapshot: self.snapshot.clone(),
            lane: self.lane.clone(),
            worker: Some(self.worker.clone()),
            attempt_id: Some(self.attempt_id.clone()),
            lease_generation: Some(self.lease_generation),
        }
    }
}

/// A spec fingerprint: 64 lowercase hex digits of SHA-256 over the spec's
/// immutable keys (`admission.fingerprint`). The caller computes it; the
/// contract only carries it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpecFingerprint(String);

impl SpecFingerprint {
    /// Validate `value`.
    pub fn new(value: &str) -> Result<Self, BuildValueError> {
        Self::try_from(value.to_owned())
    }

    /// The hex digits.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SpecFingerprint {
    type Error = BuildValueError;

    fn try_from(value: String) -> Result<Self, BuildValueError> {
        if value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(value))
        } else {
            Err(BuildValueError::Sha256)
        }
    }
}

impl From<SpecFingerprint> for String {
    fn from(value: SpecFingerprint) -> String {
        value.0
    }
}

/// The worker's saved fence (`admission-refusals/<id>.json`): the refusal and
/// the fingerprint of the immutable spec it refused. It must survive source
/// and job garbage collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedFence {
    /// The refused spec's fingerprint.
    pub spec_sha256: SpecFingerprint,
    /// The refusal.
    pub refusal: AdmissionRefusal,
}
