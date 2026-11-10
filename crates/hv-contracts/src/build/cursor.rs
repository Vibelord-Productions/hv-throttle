//! The store/epoch/sequence cursor and the `buildctl.events/1` event page
//! (`events.py` at bw-tools `e39a0c18`).
//!
//! The owner appends one event per state, worker or attempt change in the
//! same transaction as the change, from an AUTOINCREMENT sequence that never
//! reuses a number. Every cursor carries a store token `<store_id>:<epoch>`:
//! the store id names the queue store file and survives a backup, and each
//! owner start opens a new epoch. A cursor read under an earlier epoch is
//! valid only up to the head at which that epoch ended, so a restored store
//! refuses a cursor that had read past its restored head instead of
//! reissuing those numbers. Those checks need the store, so they belong to
//! the owner; this module carries the values.

use serde::{Deserialize, Serialize};

use super::job::{
    AttemptId, BuildValueError, JobId, JobReceipt, JobState, LeaseGeneration, QueueLane,
    SnapshotId, WorkerName, nullable,
};
use super::receipt::{PolicyText, Priority};

/// The longest store token, in characters (`events.epoch_end`).
pub const STORE_TOKEN_MAX_CHARS: usize = 200;

/// A store token, `<store_id>:<epoch>`: the queue store and the owner epoch a
/// cursor or event was read under. The split is at the first `:`; both parts
/// are non-empty. Printable is approximated as no control characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StoreToken {
    text: String,
    split: usize,
}

impl StoreToken {
    /// Validate `value` as a store token.
    pub fn new(value: &str) -> Result<Self, BuildValueError> {
        Self::try_from(value.to_owned())
    }

    /// The whole token.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The queue store id, before the first `:`.
    pub fn store_id(&self) -> &str {
        &self.text[..self.split]
    }

    /// The owner epoch, after the first `:`.
    pub fn epoch(&self) -> &str {
        &self.text[self.split + 1..]
    }
}

impl TryFrom<String> for StoreToken {
    type Error = BuildValueError;

    fn try_from(value: String) -> Result<Self, BuildValueError> {
        let split = value.find(':').ok_or(BuildValueError::StoreToken)?;
        if split == 0
            || split + 1 == value.len()
            || value.chars().count() > STORE_TOKEN_MAX_CHARS
            || value.chars().any(char::is_control)
        {
            return Err(BuildValueError::StoreToken);
        }
        Ok(Self { text: value, split })
    }
}

impl From<StoreToken> for String {
    fn from(value: StoreToken) -> String {
        value.text
    }
}

/// An event cursor: read events with `seq > after` from the store and epoch
/// the token names (`events.check_cursor`, `ContinuationStore.resume`).
///
/// A nonzero cursor without its store token is refused (`store_required`):
/// a restored store could otherwise skip events silently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "EventCursorWire", into = "EventCursorWire")]
pub struct EventCursor {
    after: u64,
    store: Option<StoreToken>,
}

impl EventCursor {
    /// The start of a stream: before the first event, no store yet.
    pub const START: EventCursor = EventCursor {
        after: 0,
        store: None,
    };

    /// A cursor at `after` read under `store`.
    pub fn new(after: u64, store: Option<StoreToken>) -> Result<Self, BuildValueError> {
        if after != 0 && store.is_none() {
            Err(BuildValueError::StoreRequired)
        } else {
            Ok(Self { after, store })
        }
    }

    /// The last sequence read.
    pub fn after(&self) -> u64 {
        self.after
    }

    /// The store token the cursor was read under.
    pub fn store(&self) -> Option<&StoreToken> {
        self.store.as_ref()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventCursorWire {
    after: u64,
    #[serde(deserialize_with = "nullable")]
    store: Option<StoreToken>,
}

impl TryFrom<EventCursorWire> for EventCursor {
    type Error = BuildValueError;

    fn try_from(wire: EventCursorWire) -> Result<Self, BuildValueError> {
        EventCursor::new(wire.after, wire.store)
    }
}

impl From<EventCursor> for EventCursorWire {
    fn from(cursor: EventCursor) -> Self {
        EventCursorWire {
            after: cursor.after,
            store: cursor.store,
        }
    }
}

/// The kind of a stored event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    /// A state, worker or attempt change, appended by the job triggers.
    State,
    /// A queue-policy change; the job row is untouched.
    Priority,
}

/// The detail of a priority event: one queue-policy revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorityChange {
    /// The priority now in force.
    pub priority: Priority,
    /// The priority before the change.
    pub previous_priority: Priority,
    /// The queue-policy revision the change wrote.
    pub policy_revision: u64,
    /// The free-text actor label.
    pub actor: PolicyText,
    /// The free-text reason.
    pub reason: PolicyText,
    /// The kernel-attested control-socket peer, when there was one.
    #[serde(deserialize_with = "nullable")]
    pub principal: Option<PolicyText>,
}

/// One event of a `buildctl.events/1` page (`events.decode_event`).
///
/// `snapshot` and `lane` are `None` only for a job admitted before the
/// identity table existed whose identity the owner has not backfilled. The
/// wire's `terminal` flag is derived from `state`; a flag that disagrees is
/// refused, so the state is never replaced by the flag.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "JobEventWire", into = "JobEventWire")]
pub struct JobEvent {
    /// The event sequence number.
    pub seq: u64,
    /// The store and epoch the event was read under.
    pub store: StoreToken,
    /// State or priority.
    pub kind: EventKind,
    /// The job.
    pub id: JobId,
    /// The captured source, once known.
    pub snapshot: Option<SnapshotId>,
    /// The queue lane, once known.
    pub lane: Option<QueueLane>,
    /// The worker after the change.
    pub worker: Option<WorkerName>,
    /// The attempt after the change.
    pub attempt_id: Option<AttemptId>,
    /// The lease generation after the change.
    pub lease_generation: Option<LeaseGeneration>,
    /// The job's event revision: its count of events so far.
    pub revision: u64,
    /// The state after the change (a priority event repeats the state).
    pub state: JobState,
    /// The state before the change; `None` for the admission event.
    pub previous_state: Option<JobState>,
    /// When the change was written (seconds since the epoch).
    pub at: f64,
    /// The policy change of a priority event; `None` for a state event.
    pub detail: Option<PriorityChange>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JobEventWire {
    seq: u64,
    store: StoreToken,
    kind: EventKind,
    id: JobId,
    #[serde(deserialize_with = "nullable")]
    snapshot: Option<SnapshotId>,
    #[serde(deserialize_with = "nullable")]
    lane: Option<QueueLane>,
    #[serde(deserialize_with = "nullable")]
    worker: Option<WorkerName>,
    #[serde(deserialize_with = "nullable")]
    attempt_id: Option<AttemptId>,
    #[serde(deserialize_with = "nullable")]
    lease_generation: Option<LeaseGeneration>,
    revision: u64,
    state: JobState,
    #[serde(deserialize_with = "nullable")]
    previous_state: Option<JobState>,
    terminal: bool,
    at: f64,
    #[serde(deserialize_with = "nullable")]
    detail: Option<PriorityChange>,
}

fn check_terminal(terminal: bool, state: JobState) -> Result<(), BuildValueError> {
    if terminal == state.is_terminal() {
        Ok(())
    } else {
        Err(BuildValueError::TerminalFlag { terminal, state })
    }
}

impl TryFrom<JobEventWire> for JobEvent {
    type Error = BuildValueError;

    fn try_from(wire: JobEventWire) -> Result<Self, BuildValueError> {
        check_terminal(wire.terminal, wire.state)?;
        if (wire.kind == EventKind::Priority) != wire.detail.is_some() {
            return Err(BuildValueError::EventDetail);
        }
        Ok(JobEvent {
            seq: wire.seq,
            store: wire.store,
            kind: wire.kind,
            id: wire.id,
            snapshot: wire.snapshot,
            lane: wire.lane,
            worker: wire.worker,
            attempt_id: wire.attempt_id,
            lease_generation: wire.lease_generation,
            revision: wire.revision,
            state: wire.state,
            previous_state: wire.previous_state,
            at: wire.at,
            detail: wire.detail,
        })
    }
}

impl From<JobEvent> for JobEventWire {
    fn from(event: JobEvent) -> Self {
        JobEventWire {
            terminal: event.state.is_terminal(),
            seq: event.seq,
            store: event.store,
            kind: event.kind,
            id: event.id,
            snapshot: event.snapshot,
            lane: event.lane,
            worker: event.worker,
            attempt_id: event.attempt_id,
            lease_generation: event.lease_generation,
            revision: event.revision,
            state: event.state,
            previous_state: event.previous_state,
            at: event.at,
            detail: event.detail,
        }
    }
}

/// The schema of an event page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventsSchema {
    /// `buildctl.events/1`.
    #[default]
    #[serde(rename = "buildctl.events/1")]
    V1,
}

/// One bounded page of events with `seq > after` (`events.read_events`, as
/// the owner answers it). A short page proves no matching event exists up to
/// `head`, so `next` may advance past events of other jobs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventPage {
    /// The schema literal.
    pub schema: EventsSchema,
    /// The store and epoch the page was read under.
    pub store: StoreToken,
    /// The cursor the page was read after.
    pub after: u64,
    /// The events, in sequence order.
    pub events: Vec<JobEvent>,
    /// The cursor to resume from.
    pub next: u64,
    /// The highest sequence the owner has issued.
    pub head: u64,
    /// Whether the page was full, so more events may follow.
    pub more: bool,
}

/// The kind literal of a subscribe-time observation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReconcileKind {
    /// `reconcile`.
    #[default]
    Reconcile,
}

/// The subscribe-time read of one job, shaped like an event for reducers
/// (`events.observation`). Read under the same lock as the event head, so a
/// build that finished before the subscription is still observed.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ObservationWire", into = "ObservationWire")]
pub struct ReconcileObservation {
    /// The job's latest event sequence.
    pub seq: u64,
    /// The store and epoch the read was made under.
    pub store: StoreToken,
    /// The job.
    pub id: JobId,
    /// The captured source.
    pub snapshot: SnapshotId,
    /// The queue lane.
    pub lane: QueueLane,
    /// The worker that holds or held the job.
    pub worker: Option<WorkerName>,
    /// The attempt, when pinned.
    pub attempt_id: Option<AttemptId>,
    /// The lease generation, when pinned.
    pub lease_generation: Option<LeaseGeneration>,
    /// The job's state.
    pub state: JobState,
    /// The worker's receipt, once the owner has one.
    pub receipt: Option<JobReceipt>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationWire {
    seq: u64,
    store: StoreToken,
    kind: ReconcileKind,
    id: JobId,
    snapshot: SnapshotId,
    lane: QueueLane,
    #[serde(deserialize_with = "nullable")]
    worker: Option<WorkerName>,
    #[serde(deserialize_with = "nullable")]
    attempt_id: Option<AttemptId>,
    #[serde(deserialize_with = "nullable")]
    lease_generation: Option<LeaseGeneration>,
    state: JobState,
    terminal: bool,
    #[serde(deserialize_with = "nullable")]
    receipt: Option<JobReceipt>,
}

impl TryFrom<ObservationWire> for ReconcileObservation {
    type Error = BuildValueError;

    fn try_from(wire: ObservationWire) -> Result<Self, BuildValueError> {
        check_terminal(wire.terminal, wire.state)?;
        Ok(ReconcileObservation {
            seq: wire.seq,
            store: wire.store,
            id: wire.id,
            snapshot: wire.snapshot,
            lane: wire.lane,
            worker: wire.worker,
            attempt_id: wire.attempt_id,
            lease_generation: wire.lease_generation,
            state: wire.state,
            receipt: wire.receipt,
        })
    }
}

impl From<ReconcileObservation> for ObservationWire {
    fn from(observation: ReconcileObservation) -> Self {
        ObservationWire {
            seq: observation.seq,
            store: observation.store,
            kind: ReconcileKind::Reconcile,
            id: observation.id,
            snapshot: observation.snapshot,
            lane: observation.lane,
            worker: observation.worker,
            attempt_id: observation.attempt_id,
            lease_generation: observation.lease_generation,
            terminal: observation.state.is_terminal(),
            state: observation.state,
            receipt: observation.receipt,
        }
    }
}
