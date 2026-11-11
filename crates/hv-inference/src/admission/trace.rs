//! Content-free admission evidence and deterministic replay (INV-10).
//!
//! Trace identities, including model families, are numeric aliases assigned by
//! the adapter. The alias dictionary is external; no user-supplied text enters
//! this format. Ticks share a caller-selected monotonic epoch. Replay performs
//! no I/O and reads no clock. Installing a sink is explicit and local to a
//! recording session; the production path remains inert until HV-TRR-15.

use crate::admission::owner::core::WaitCause;

/// Actual duration for one limiting cause; overlapping causes may overlap in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitDuration {
    /// The limit that prevented a feasible grant.
    pub cause: WaitCause,
    /// Monotonic elapsed milliseconds, never a wall-clock timestamp.
    pub duration_ms: u64,
}

/// Wait evidence only; no account secret, request body, or response body is retained.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitTrace {
    /// Observed causes; an empty list means no observed wait.
    pub causes: Vec<WaitDuration>,
}

use crate::admission::owner::core::Tick;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Closed wire version; unknown versions fail deserialization before replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceVersion {
    /// The six admission event kinds and numeric alias vocabulary.
    V1,
}

/// Provider evidence is a closed cause, never a header or body.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Observation {
    /// A completed attempt succeeded.
    Success,
    /// The provider reported a capacity limit.
    RateLimited,
    /// The adapter observed that the account recovered.
    Recovered,
}

/// Only identities, families, and closed causes enter an admission trace.
///
/// Ticket and lease aliases remain unique within a trace. Account and family
/// aliases refer to the same configured entities throughout recording and replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TraceAction {
    /// Submit one turn; the adapter supplies its fixed scenario configuration.
    Acquire {
        /// Unique acquisition identity.
        ticket: u64,
        /// Round-robin identity; no attribution or priority text is retained.
        fairness: u64,
        /// Registered family alias, not a model string from a request.
        family: u64,
    },
    /// Record one actual capacity assignment, in observed order.
    Grant {
        /// Acquisition that received the lease.
        ticket: u64,
        /// Unique lease identity, consumed by release.
        lease: u64,
        /// Selected account alias, never an account credential.
        account: u64,
        /// Selected family alias.
        family: u64,
    },
    /// Record a turn that retained its queue position without capacity.
    Park {
        /// Waiting acquisition identity.
        ticket: u64,
        /// Actual limiting cause, with no free-form diagnostic.
        #[serde(with = "CauseWire")]
        cause: WaitCause,
    },
    /// Return the named lease exactly once in a valid scenario.
    Release {
        /// Previously granted lease identity.
        lease: u64,
    },
    /// Apply content-free provider evidence to a configured lane.
    Observe {
        /// Account alias to which the evidence applies.
        account: u64,
        /// Family alias to which the evidence applies.
        family: u64,
        /// Closed provider cause.
        signal: Observation,
    },
    /// Cancel the named waiting acquisition.
    Cancel {
        /// Acquisition identity whose queue position is removed.
        ticket: u64,
    },
}

impl TraceAction {
    fn is_output(self) -> bool {
        matches!(self, Self::Grant { .. } | Self::Park { .. })
    }
}

// Remote derives preserve the existing seam types without changing their files.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Tick")]
struct TickWire(u64);

#[derive(Serialize, Deserialize)]
#[serde(remote = "WaitCause")]
enum CauseWire {
    PoolFull,
    LaneFull,
    LaneRpm,
    AccountBurst,
    Governor,
    Cooldown,
    AffinityYield,
    PaidBankFull,
    PersonCap,
    TeamBudget,
}

/// One event at a caller-supplied tick; equal ticks preserve vector order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceEvent {
    /// Monotonic milliseconds in this trace's single epoch.
    #[serde(with = "TickWire")]
    pub at: Tick,
    /// Metadata only; no payload-bearing extension field exists.
    pub action: TraceAction,
}

/// An ordered, versioned recording; storage and retention belong to the caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionTrace {
    /// Closed format version, checked by deserialization.
    pub version: TraceVersion,
    /// Events in observed order, never sorted by identity during replay.
    pub events: Vec<TraceEvent>,
}

impl Default for AdmissionTrace {
    fn default() -> Self {
        Self {
            version: TraceVersion::V1,
            events: Vec::new(),
        }
    }
}

/// An explicit test or benchmark receiver; implementations retain metadata only.
pub trait TraceSink {
    /// Receive exactly one event without changing admission decisions.
    fn record(&mut self, event: TraceEvent);
}

impl TraceSink for AdmissionTrace {
    fn record(&mut self, event: TraceEvent) {
        self.events.push(event);
    }
}

/// Session-local opt-in recording; default construction retains nothing.
#[derive(Default)]
pub struct TraceRecorder<'a> {
    sink: Option<&'a mut dyn TraceSink>,
}

impl<'a> TraceRecorder<'a> {
    /// Install one receiver explicitly; no process-global sink is changed.
    pub fn with_sink(sink: &'a mut dyn TraceSink) -> Self {
        Self { sink: Some(sink) }
    }

    /// Construct metadata only when a sink is installed; otherwise do nothing.
    pub fn record(&mut self, event: impl FnOnce() -> TraceEvent) {
        if let Some(sink) = self.sink.as_mut() {
            sink.record(event());
        }
    }
}

/// Adapter for any admission implementation under a fixed scenario.
///
/// The replayer passes only acquire, release, observe, and cancel events.
/// The adapter returns actual grants and parks in observed order, including
/// all hand-offs caused by the input. It must never consult expected outputs.
pub trait ReplayAdmission {
    /// Apply this input at its supplied tick, returning outputs or a typed error.
    fn apply(&mut self, input: TraceEvent) -> Result<Vec<TraceEvent>, ReplayError>;
}

/// Content-free replay failure; no formatted adapter error or payload is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayError {
    /// The event at this position precedes the previous monotonic tick.
    TimeReversed {
        /// Zero-based event position.
        index: usize,
    },
    /// The adapter rejected the scenario without retaining its diagnostic text.
    InvalidInput,
    /// The ordered observation differs, including missing or extra outputs.
    Mismatch {
        /// Zero-based trace position, or its end for an extra output.
        index: usize,
        /// Recorded output, absent when the adapter emitted an extra event.
        expected: Option<TraceEvent>,
        /// Actual output, absent when the adapter failed to emit it.
        actual: Option<TraceEvent>,
    },
}

/// Replay commands and compare every park and grant, including order and time.
///
/// A timestamp regression is rejected before the adapter receives any input.
/// Outputs must follow their triggering input before the next command. Replay
/// stops at the first divergence; it never sorts grants or drives dispatch.
pub fn replay(
    trace: &AdmissionTrace,
    admission: &mut impl ReplayAdmission,
) -> Result<(), ReplayError> {
    for (index, pair) in trace.events.windows(2).enumerate() {
        if pair[1].at < pair[0].at {
            return Err(ReplayError::TimeReversed { index: index + 1 });
        }
    }
    let mut actual = VecDeque::new();
    for (index, event) in trace.events.iter().copied().enumerate() {
        if event.action.is_output() {
            let observed = actual.pop_front();
            if observed != Some(event) {
                return Err(ReplayError::Mismatch {
                    index,
                    expected: Some(event),
                    actual: observed,
                });
            }
        } else {
            if let Some(extra) = actual.pop_front() {
                return Err(ReplayError::Mismatch {
                    index,
                    expected: None,
                    actual: Some(extra),
                });
            }
            actual.extend(admission.apply(event)?);
        }
    }
    if let Some(extra) = actual.pop_front() {
        return Err(ReplayError::Mismatch {
            index: trace.events.len(),
            expected: None,
            actual: Some(extra),
        });
    }
    Ok(())
}
