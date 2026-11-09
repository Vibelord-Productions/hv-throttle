//! The Work port: submit, control and status of one attempt (decision A21;
//! `docs/architecture/cargo-and-reuse.md`, "Work port and the attempt
//! executor").
//!
//! The engine hands a tool call that policy admitted to Work as an attempt
//! and polls its status. Work owns the queue, placement, reservations and
//! receipts; the executor owns containment and capture. The port carries
//! only control and status. An attempt whose result the executor cannot
//! state is [`AttemptStatus::Unknown`], and the engine then records an
//! unresolved effect, never a result (PRD section 5B.20, "Outcome unknown").

use std::fmt;
use std::num::NonZeroU32;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ident::{BoundError, Generation, Id, OperationId};
use crate::ports::capability::DescriptorRef;

/// The executor port under Work, re-exported here (the one-bus design: one
/// trait in `hv-contracts::ports::work`).
pub use super::execution::{DispatchError, ExecutionError, ExecutionPort, Observation, Taken};

/// What the engine asks Work to run: one tool call of one turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptSpec {
    /// The attempt's operation id, stable across retries of the same
    /// submission (harness model HC-3 item 7).
    pub operation_id: OperationId,
    /// The engine generation that submitted it (PRD section 5B.4).
    pub generation: Generation,
    /// The `rocket.app/1` thread id, as text.
    pub thread: String,
    /// The `rocket.app/1` turn id, as text.
    pub turn: String,
    /// The model's call id for the tool call.
    pub call_id: String,
    /// The tool that runs the command.
    pub tool: String,
    /// The command, as the model gave it.
    pub command: String,
    /// The working directory, when the call names one.
    pub cwd: Option<String>,
    /// The tool descriptor revision that admitted the call, so the effect
    /// owner rechecks against it (decision A11). Absent in messages written
    /// before descriptors existed.
    #[serde(default)]
    pub descriptor: Option<DescriptorRef>,
}

/// An attempt, as Work names it. Opaque to the engine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttemptId(pub String);

/// A run attempt, as Work names it: one numbered try of a commission's run,
/// the grain a rework or retry renumbers. It lists the run's model-call
/// operation ids (reported through `WorkPort::record_inference`), the tool
/// attempts it made (each an [`AttemptId`]) and its jobs. It is a different
/// grain from [`AttemptId`], which names one tool call's attempt (E1), so it
/// has its own type (coordinator ruling, 9 November 2026). The run receipt
/// (`run_receipt::join::AttemptRecord`) is keyed by it. Opaque to the engine.
///
/// It is the one run-attempt type (AR-3): the run, as Work names it, and the
/// attempt's number within the run, from 1. Work stores these two parts.
/// There is no separate attempt-number type: [`RunAttemptId::number`] is the
/// number. The text form `<run>#<number>`, such as `run-1#2`, exists only on
/// the wire and in display: serde writes it, [`RunAttemptId::parse`] reads it
/// back, and `Display` prints it. Since a run holds no `#`, the text names
/// exactly one run and number, so one run attempt has exactly one text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunAttemptId {
    run: Id,
    number: NonZeroU32,
}

/// The separator between the run and the number in a [`RunAttemptId`]'s
/// text form.
const SEPARATOR: char = '#';

/// Why a run and a number, or a text, are not a [`RunAttemptId`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RunAttemptIdError {
    /// The run holds `#`, the separator of the text form.
    #[error("run attempt id: the run holds '#', the separator")]
    RunHoldsSeparator,
    /// The text has no `#` between a run and a number.
    #[error("run attempt id: no '#' between the run and the number")]
    MissingSeparator,
    /// The number is 0. Run attempts are numbered from 1.
    #[error("run attempt id: the number is 0; run attempts are numbered from 1")]
    ZeroNumber,
    /// The number is not plain decimal: empty, a sign such as `+`, a
    /// character other than a digit, or a leading zero.
    #[error("run attempt id: the number is not plain decimal digits without a leading zero")]
    NotDecimal,
    /// The number is larger than `u32::MAX`.
    #[error("run attempt id: the number exceeds {}", u32::MAX)]
    NumberTooLarge,
    /// The run is not a valid [`Id`].
    #[error("run attempt id: the run is not an id: {error}")]
    Run {
        /// The bound the run broke.
        error: BoundError,
    },
}

impl RunAttemptId {
    /// Run attempt `number` of `run`. A run that holds `#` is refused
    /// ([`RunAttemptIdError::RunHoldsSeparator`]): its text form would not
    /// read back as the same run and number.
    pub fn new(run: Id, number: NonZeroU32) -> Result<Self, RunAttemptIdError> {
        if run.as_str().contains(SEPARATOR) {
            return Err(RunAttemptIdError::RunHoldsSeparator);
        }
        Ok(Self { run, number })
    }

    /// Read the text form `<run>#<number>`. It splits at the last `#` and
    /// refuses a text with no `#`, a number of 0, a number that is not plain
    /// decimal (a sign, another character or a leading zero), a number
    /// above `u32::MAX`, a run that is not a valid [`Id`] and a run that
    /// holds `#`.
    pub fn parse(text: &str) -> Result<Self, RunAttemptIdError> {
        let (run, number) = text
            .rsplit_once(SEPARATOR)
            .ok_or(RunAttemptIdError::MissingSeparator)?;
        let number = parse_number(number)?;
        let run = Id::new(run).map_err(|error| RunAttemptIdError::Run { error })?;
        Self::new(run, number)
    }

    /// The run, as Work names it.
    pub fn run(&self) -> &Id {
        &self.run
    }

    /// The attempt's number within the run, from 1.
    pub fn number(&self) -> NonZeroU32 {
        self.number
    }
}

/// A run attempt number in plain decimal: digits only, no sign, no leading
/// zero, from 1 to `u32::MAX`.
fn parse_number(text: &str) -> Result<NonZeroU32, RunAttemptIdError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RunAttemptIdError::NotDecimal);
    }
    if text == "0" {
        return Err(RunAttemptIdError::ZeroNumber);
    }
    if text.starts_with('0') {
        return Err(RunAttemptIdError::NotDecimal);
    }
    let number: u32 = text
        .parse()
        .map_err(|_| RunAttemptIdError::NumberTooLarge)?;
    NonZeroU32::new(number).ok_or(RunAttemptIdError::ZeroNumber)
}

impl fmt::Display for RunAttemptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{SEPARATOR}{}", self.run, self.number)
    }
}

impl Serialize for RunAttemptId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RunAttemptId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A control the engine may send to a submitted attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptControl {
    /// Stop the attempt. An acknowledgement does not prove the effect
    /// stopped (PRD section 5B.17, "Cancel"); the status says.
    Cancel,
}

/// Where an attempt is, as Work reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AttemptStatus {
    /// Waiting for placement.
    Queued,
    /// Executing.
    Running,
    /// Finished with a known result.
    Completed {
        /// The process exit code.
        exit_code: i64,
        /// The captured output.
        output: String,
        /// Whether the executor cut the output.
        truncated: bool,
        /// How long it ran, in milliseconds.
        duration_ms: u64,
    },
    /// Failed before producing a result.
    Failed {
        /// Why, for a person.
        reason: String,
    },
    /// Stopped by a cancel.
    Cancelled,
    /// The executor cannot say what happened (PRD section 5B.20, "Outcome
    /// unknown"). The engine records the effect as unresolved, never as a
    /// result.
    Unknown,
}

impl AttemptStatus {
    /// Whether the attempt has a settled result: completed, failed or
    /// cancelled. Queued, running and unknown attempts are not settled.
    pub fn is_settled(&self) -> bool {
        matches!(
            self,
            AttemptStatus::Completed { .. }
                | AttemptStatus::Failed { .. }
                | AttemptStatus::Cancelled
        )
    }
}

/// Why Work refused a call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkError {
    /// Work refused the submission or control.
    #[error("refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
    },
    /// Work cannot be reached now.
    #[error("work unavailable")]
    Unavailable,
    /// Work knows no such attempt.
    #[error("attempt not found")]
    NotFound,
}

/// The Work port (decision A21). Every call is synchronous and returns at
/// once; the engine polls [`WorkPort::status`] instead of waiting.
pub trait WorkPort {
    /// Submit one attempt.
    fn submit(&mut self, spec: AttemptSpec) -> Result<AttemptId, WorkError>;

    /// Send a control to a submitted attempt.
    fn control(&mut self, attempt: &AttemptId, control: AttemptControl) -> Result<(), WorkError>;

    /// Read an attempt's status.
    fn status(&mut self, attempt: &AttemptId) -> Result<AttemptStatus, WorkError>;
}
