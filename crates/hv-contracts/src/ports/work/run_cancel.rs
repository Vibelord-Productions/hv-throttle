//! The cancel of one run (`hyper work cancel <run>`; the cancel row, C2a,
//! work-ctx-state/row-cancel-design-20261130.md; integration's review
//! a5dc8c6009cefe59, every change taken).
//!
//! A person of a commission's scope asks Work to cancel one of its runs
//! ([`WorkCancelRequest`]). Work asks a Cancel of each tool attempt of the
//! run that is not settled, ends the run Cancelled, and answers a
//! [`RunCancelReceipt`]: the run, its ending, each attempt as it stands, and
//! how many are not settled yet, the remaining effects. A run that had
//! already ended answers its ending with `already: true` and nothing is
//! written. A call that would continue a cancelled run is refused
//! [`super::RUN_CANCELLED`]; a request that names no run of a commission
//! with none running is refused [`NO_RUNNING_RUN`].

use serde::{Deserialize, Serialize};

use super::task_view::{TOOL_ATTEMPTS_SHOWN_MAX, ToolAttemptState};
use super::{CommissionId, RunAttemptEnding};
use crate::ident::{BoundedVec, Id};

/// The refusal word of a request that names no run of a commission with no
/// run running. Its detail names the commission's runs, at most
/// [`NO_RUNNING_RUN_RUNS_MAX`], each as `‹commission›#‹n› ‹ending›`, so a
/// person reads the form to type.
pub const NO_RUNNING_RUN: &str = "no_running_run";

/// The most runs a [`NO_RUNNING_RUN`] refusal's detail names, newest first.
pub const NO_RUNNING_RUN_RUNS_MAX: usize = 16;

/// The refusal of a receipt that counts more attempts beside an `attempts`
/// list with room (integration's rule, as for the task view's unknown
/// effects).
pub const ATTEMPTS_MORE_BESIDE_ROOM: &str =
    "attempts_more counts attempts only beside a full attempts list";

/// `hyper work cancel <run>`'s request: a commission, and the number of the
/// run to cancel. With no number, the commission's one running run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkCancelRequest {
    /// The commission whose run is cancelled.
    pub commission: CommissionId,
    /// The run's number; absent for the commission's one running run.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub run: Option<u32>,
}

/// One tool attempt of a cancelled run, as it stands after the cancel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCancelAttempt {
    /// The attempt.
    pub attempt: Id,
    /// Its state, in the task view's words.
    pub state: ToolAttemptState,
}

/// What a run's cancel answers.
///
/// `already: true` pins a run that had ended before this request: nothing
/// was written, `ending` is the ending it had, `attempts` are as they stand,
/// and `remaining` still counts every attempt that is not settled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RunCancelReceiptWire")]
pub struct RunCancelReceipt {
    /// The commission.
    pub commission: CommissionId,
    /// The run's number.
    pub run: u32,
    /// The run's ending: Cancelled for a run this request ended.
    pub ending: RunAttemptEnding,
    /// Whether the run had ended before this request; nothing was written.
    pub already: bool,
    /// The run's tool attempts in the order they were submitted, the first
    /// [`TOOL_ATTEMPTS_SHOWN_MAX`].
    pub attempts: BoundedVec<RunCancelAttempt, TOOL_ATTEMPTS_SHOWN_MAX>,
    /// How many more attempts the run holds beyond `attempts`: 0 when the
    /// list names them all. Refused above 0 beside a list with room.
    pub attempts_more: u32,
    /// How many of the run's attempts, over the whole run, are not settled
    /// after the cancel: the remaining effects a person reads.
    pub remaining: u32,
}

impl RunCancelReceipt {
    /// The receipt's rule beyond its members' bounds.
    ///
    /// # Errors
    ///
    /// [`ATTEMPTS_MORE_BESIDE_ROOM`].
    pub fn check(&self) -> Result<(), &'static str> {
        if self.attempts_more > 0 && self.attempts.as_slice().len() < TOOL_ATTEMPTS_SHOWN_MAX {
            return Err(ATTEMPTS_MORE_BESIDE_ROOM);
        }
        Ok(())
    }
}

/// The decoder's form of [`RunCancelReceipt`], checked before it becomes one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunCancelReceiptWire {
    commission: CommissionId,
    run: u32,
    ending: RunAttemptEnding,
    already: bool,
    attempts: BoundedVec<RunCancelAttempt, TOOL_ATTEMPTS_SHOWN_MAX>,
    attempts_more: u32,
    remaining: u32,
}

impl TryFrom<RunCancelReceiptWire> for RunCancelReceipt {
    type Error = &'static str;

    fn try_from(wire: RunCancelReceiptWire) -> Result<Self, Self::Error> {
        let receipt = RunCancelReceipt {
            commission: wire.commission,
            run: wire.run,
            ending: wire.ending,
            already: wire.already,
            attempts: wire.attempts,
            attempts_more: wire.attempts_more,
            remaining: wire.remaining,
        };
        receipt.check()?;
        Ok(receipt)
    }
}
