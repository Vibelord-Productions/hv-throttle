//! Build job identifiers, the job state union, the custody identity and the
//! worker's execution receipt (`common.py` and `protocol.py` at bw-tools
//! `e39a0c18`).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::Deserializer;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

/// The longest BuildCTL identifier, in bytes: `common.identifier` admits one
/// ASCII letter or digit followed by at most 95 of `[A-Za-z0-9_.-]`.
pub const IDENTIFIER_MAX_BYTES: usize = 96;

/// The longest queue lane, in bytes. The oracle does not bound a lane, and
/// the client's default lane is the checkout path, so the contract bound is
/// the platform path limit.
pub const LANE_MAX_BYTES: usize = 4096;

/// A build value that its contract refuses.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildValueError {
    /// Not a BuildCTL identifier (`[A-Za-z0-9][A-Za-z0-9_.-]{0,95}`).
    #[error("build: {0} is not an identifier ([A-Za-z0-9][A-Za-z0-9_.-]{{0,95}})")]
    Identifier(&'static str),
    /// An empty, over-long or control-character lane.
    #[error("build: a queue lane is 1 to {LANE_MAX_BYTES} bytes without control characters")]
    Lane,
    /// A lease generation below 1.
    #[error("build: a lease generation is at least 1")]
    LeaseGeneration,
    /// A protocol other than 2 or 3.
    #[error("build: unsupported buildctl protocol {0}")]
    Protocol(u64),
    /// A priority outside the contract range.
    #[error("build: priority {0} is outside -10..=10")]
    Priority(i64),
    /// Policy text that is blank, over-long or not printable.
    #[error("build: policy text is printable, not blank and at most 200 characters")]
    PolicyText,
    /// A malformed store token.
    #[error("build: a store token is <store_id>:<epoch>, printable and at most 200 characters")]
    StoreToken,
    /// A nonzero event cursor without the store token it was read under.
    #[error("build: store_required: a nonzero cursor carries its store token")]
    StoreRequired,
    /// A SHA-256 that is not 64 lowercase hex digits.
    #[error("build: a spec fingerprint is 64 lowercase hex digits")]
    Sha256,
    /// A wire literal with the wrong value.
    #[error("build: {0}")]
    Literal(&'static str),
    /// A derived `terminal` flag that disagrees with the state beside it.
    #[error("build: the terminal flag {terminal} disagrees with state {state}")]
    TerminalFlag {
        /// The flag on the wire.
        terminal: bool,
        /// The state the flag disagrees with.
        state: JobState,
    },
    /// An event whose `detail` does not match its kind.
    #[error("build: a state event has no detail and a priority event has a priority change")]
    EventDetail,
}

/// `common.identifier`: one ASCII letter or digit, then at most 95 of
/// `[A-Za-z0-9_.-]`.
pub fn is_identifier(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= IDENTIFIER_MAX_BYTES
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

macro_rules! identifier {
    ($(#[$meta:meta])* $name:ident, $label:literal) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Validate `value` against the BuildCTL identifier rule.
            pub fn new(value: &str) -> Result<Self, BuildValueError> {
                Self::try_from(value.to_owned())
            }

            /// The validated text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = BuildValueError;

            fn try_from(value: String) -> Result<Self, BuildValueError> {
                if is_identifier(&value) {
                    Ok(Self(value))
                } else {
                    Err(BuildValueError::Identifier($label))
                }
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

identifier!(
    /// A job id: the submission's idempotency key.
    JobId,
    "a job id"
);
identifier!(
    /// A source snapshot id: the captured source, distinct from a Git HEAD.
    /// The owner writes the manifest's SHA-256 hex digest.
    SnapshotId,
    "a snapshot id"
);
identifier!(
    /// A worker's configured name.
    WorkerName,
    "a worker name"
);
identifier!(
    /// One dispatch attempt. The owner mints a 32-digit hex id per lease;
    /// the oracle's refusal check asks only for a non-empty string, and the
    /// contract narrows that to the identifier alphabet.
    AttemptId,
    "an attempt id"
);
identifier!(
    /// A build profile name (`profiles.<name>` in the owner's policy).
    ProfileName,
    "a profile name"
);

/// BuildCTL's job `lane`: a fairness and cache identity, not a Lanes lane.
/// The wire key stays `lane`. Non-empty, at most [`LANE_MAX_BYTES`] bytes,
/// no control characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct QueueLane(String);

impl QueueLane {
    /// Validate `value` as a queue lane.
    pub fn new(value: &str) -> Result<Self, BuildValueError> {
        Self::try_from(value.to_owned())
    }

    /// The validated text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for QueueLane {
    type Error = BuildValueError;

    fn try_from(value: String) -> Result<Self, BuildValueError> {
        if value.is_empty() || value.len() > LANE_MAX_BYTES || value.chars().any(char::is_control) {
            Err(BuildValueError::Lane)
        } else {
            Ok(Self(value))
        }
    }
}

impl From<QueueLane> for String {
    fn from(value: QueueLane) -> String {
        value.0
    }
}

impl fmt::Display for QueueLane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A lease generation: 1 at the first dispatch, one more at each later
/// dispatch of the same job. A bound protocol-3 attempt names one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct LeaseGeneration(u64);

impl LeaseGeneration {
    /// The first generation.
    pub const FIRST: LeaseGeneration = LeaseGeneration(1);

    /// Validate `value` (at least 1).
    pub fn new(value: u64) -> Result<Self, BuildValueError> {
        Self::try_from(value)
    }

    /// The generation number.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for LeaseGeneration {
    type Error = BuildValueError;

    fn try_from(value: u64) -> Result<Self, BuildValueError> {
        if value >= 1 {
            Ok(Self(value))
        } else {
            Err(BuildValueError::LeaseGeneration)
        }
    }
}

impl From<LeaseGeneration> for u64 {
    fn from(value: LeaseGeneration) -> u64 {
        value.0
    }
}

/// The BuildCTL job protocol (`Coordinator._protocol`). A spec without the
/// key is protocol 2, the original pinned protocol; protocol 3 adds the
/// attempt id and lease generation, and stages source before a worker lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub enum BuildProtocol {
    /// Protocol 2: the worker is pinned at staging.
    V2,
    /// Protocol 3: staging is coordinator-owned; dispatch binds an attempt.
    V3,
}

impl BuildProtocol {
    /// The protocol a spec without a `protocol` key runs.
    pub const UNSTATED: BuildProtocol = BuildProtocol::V2;
}

impl TryFrom<u64> for BuildProtocol {
    type Error = BuildValueError;

    fn try_from(value: u64) -> Result<Self, BuildValueError> {
        match value {
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            other => Err(BuildValueError::Protocol(other)),
        }
    }
}

impl From<BuildProtocol> for u64 {
    fn from(value: BuildProtocol) -> u64 {
        match value {
            BuildProtocol::V2 => 2,
            BuildProtocol::V3 => 3,
        }
    }
}

/// The shared job states, using the BuildCTL wire spellings.
///
/// Each state is its own variant; none collapses into a generic finished
/// flag. The worker writes `starting`, `preparing`, `running` and the
/// terminal states in its receipt, and the owner copies them onto the row;
/// the owner alone writes `queued`, `staging`, `ready`, `dispatching`,
/// `cancelling`, `draining` and `integrity-error`. `rejected` is in the
/// oracle's terminal set though no writer at the pin produces it. An
/// unknown state is refused: the M1 adapter in `hv-node-runtime` keeps its
/// own tolerant wrapper for a newer owner. `pending` preserves coarse older
/// receipts; `reconciling` preserves the held outcome added after the pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    /// An older receipt has no more precise state before completion.
    Pending,
    /// Held while the executor reconciles an unresolved outcome.
    Reconciling,
    /// Admitted; no source transfer yet.
    Queued,
    /// The owner is transferring source to a worker.
    Staging,
    /// Source is staged; waiting for placement.
    Ready,
    /// Placed on a worker; the submit may be retried idempotently.
    Dispatching,
    /// The worker accepted the job and wrote its first receipt.
    Starting,
    /// The worker is preparing the container.
    Preparing,
    /// The command is running.
    Running,
    /// Cancellation is durable; the worker has not confirmed it.
    Cancelling,
    /// The worker finished but output remains to be read.
    Draining,
    /// The command exited 0.
    Passed,
    /// The command exited nonzero, or the worker failed it.
    Failed,
    /// Cancelled, before dispatch or on the worker's confirmation.
    Cancelled,
    /// The deadline expired.
    Timeout,
    /// The worker has no receipt: effects are unknown and automatic replay
    /// is prohibited.
    Lost,
    /// In the oracle's terminal set; no writer at the pin produces it.
    Rejected,
    /// An interactive browser session ended normally. Not a test pass.
    Inspected,
    /// Quarantine: an untrusted worker answer. Not terminal; the reservation
    /// is retained until the worker reconciles.
    IntegrityError,
}

impl JobState {
    /// Every state, in declaration order.
    pub const ALL: [JobState; 19] = [
        JobState::Pending,
        JobState::Reconciling,
        JobState::Queued,
        JobState::Staging,
        JobState::Ready,
        JobState::Dispatching,
        JobState::Starting,
        JobState::Preparing,
        JobState::Running,
        JobState::Cancelling,
        JobState::Draining,
        JobState::Passed,
        JobState::Failed,
        JobState::Cancelled,
        JobState::Timeout,
        JobState::Lost,
        JobState::Rejected,
        JobState::Inspected,
        JobState::IntegrityError,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Reconciling => "reconciling",
            Self::Queued => "queued",
            Self::Staging => "staging",
            Self::Ready => "ready",
            Self::Dispatching => "dispatching",
            Self::Starting => "starting",
            Self::Preparing => "preparing",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Draining => "draining",
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Lost => "lost",
            Self::Rejected => "rejected",
            Self::Inspected => "inspected",
            Self::IntegrityError => "integrity-error",
        }
    }

    /// `common.TERMINAL`: passed, failed, cancelled, timeout, lost, rejected
    /// and inspected. `integrity-error` is not terminal.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Passed
                | Self::Failed
                | Self::Cancelled
                | Self::Timeout
                | Self::Lost
                | Self::Rejected
                | Self::Inspected
        )
    }

    /// `events.UNDISPATCHED`: queued, staging and ready. Priority orders only
    /// these, and the owner cancels them without a worker.
    pub fn is_undispatched(self) -> bool {
        matches!(self, Self::Queued | Self::Staging | Self::Ready)
    }

    /// Whether a job in this state counts against its worker's capacity: the
    /// owner's `active` set, every state that is neither terminal nor
    /// undispatched. `integrity-error` and `cancelling` keep their
    /// reservation.
    pub fn holds_allocation(self) -> bool {
        !self.is_terminal() && !self.is_undispatched()
    }

    /// Only `passed` is a pass. `inspected` is a completed browser session.
    pub fn is_pass(self) -> bool {
        matches!(self, Self::Passed)
    }
}

impl crate::model::WireEnum for JobState {
    const ALL: &'static [Self] = &JobState::ALL;

    fn wire(self) -> &'static str {
        self.as_str()
    }
}

impl fmt::Display for JobState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A key that may be absent, present as `null`, or present with a value.
/// Used with `#[serde(default, skip_serializing_if = "Field::is_absent")]`,
/// it round-trips all three spellings of an additive key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Field<T> {
    /// The key is absent.
    #[default]
    Absent,
    /// The key is present and `null`.
    Null,
    /// The key is present with a value.
    Value(T),
}

impl<T> Field<T> {
    /// Whether the key is absent.
    pub fn is_absent(&self) -> bool {
        matches!(self, Field::Absent)
    }

    /// The value, when present and not null.
    pub fn value(&self) -> Option<&T> {
        match self {
            Field::Value(value) => Some(value),
            _ => None,
        }
    }
}

impl<T: Serialize> Serialize for Field<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Field::Absent | Field::Null => serializer.serialize_none(),
            Field::Value(value) => value.serialize(serializer),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Field<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<T>::deserialize(deserializer).map(|found| found.map_or(Field::Null, Field::Value))
    }
}

/// Decode a key that is always present but may be `null`. Unlike a bare
/// `Option` field, a missing key is refused.
pub(crate) fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// The custody identity of one job (`protocol.identity`).
///
/// `id`, `snapshot`, `lane` and `worker` are always present; `worker` is
/// `null` before a worker holds the job. Protocol-3 rows add `attempt_id` and
/// `lease_generation` once they are set; an absent key means "not pinned",
/// never a pinned `null`, so the protocol-2 four-key shape is preserved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobIdentity {
    /// The job.
    pub id: JobId,
    /// The captured source.
    pub snapshot: SnapshotId,
    /// The queue lane.
    pub lane: QueueLane,
    /// The worker that holds the job, or `None` before dispatch.
    #[serde(deserialize_with = "nullable")]
    pub worker: Option<WorkerName>,
    /// The protocol-3 attempt, once dispatched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<AttemptId>,
    /// The protocol-3 lease generation, once dispatched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_generation: Option<LeaseGeneration>,
}

/// A worker's execution receipt (`receipt.json`, and the `receipt` of a job
/// row or observation).
///
/// Workers and the owner add keys over time (timings, phase, cgroup
/// readings, image, tenant, GPU devices, `staging_seconds`,
/// `queue_seconds`), and older receipts predate the identity keys. So the
/// receipt types only its id, state, identity and exit status, and keeps
/// every other key in [`JobReceipt::extra`] unchanged.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JobReceipt {
    /// The job.
    pub id: JobId,
    /// The worker-reported state.
    pub state: JobState,
    /// The worker, when the receipt names one.
    #[serde(default, skip_serializing_if = "Field::is_absent")]
    pub worker: Field<WorkerName>,
    /// The source snapshot, when the receipt names one.
    #[serde(default, skip_serializing_if = "Field::is_absent")]
    pub snapshot: Field<SnapshotId>,
    /// The queue lane, when the receipt names one.
    #[serde(default, skip_serializing_if = "Field::is_absent")]
    pub lane: Field<QueueLane>,
    /// The attempt, when the receipt names one.
    #[serde(default, skip_serializing_if = "Field::is_absent")]
    pub attempt_id: Field<AttemptId>,
    /// The lease generation, when the receipt names one.
    #[serde(default, skip_serializing_if = "Field::is_absent")]
    pub lease_generation: Field<LeaseGeneration>,
    /// The exit status; `null` while the job runs.
    #[serde(default, skip_serializing_if = "Field::is_absent")]
    pub exit_code: Field<i64>,
    /// Every other key, preserved semantically unchanged.
    ///
    /// No decision may branch on a key in extra. Promote a key needed by a
    /// decision to a typed field first. Extra never enters the engine
    /// journal, rocket.app/1 or a GraphLake fact as an input; it may at most
    /// be carried as evidence. Unchanged means semantically equal:
    /// re-encoding sorts nested members and normalizes number text. A
    /// digest or attestation must use the worker's original bytes.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
