//! The pure join: typed records from the service store, hv-inference's usage
//! store and Reactor's job receipts in; one [`RunReceipt`] or a typed
//! [`ReceiptError`] out.
//!
//! The join keys are identities the owners already issue. A usage fact joins
//! the attempt it names: the Work attempt id that the attempt carrier header
//! carried when Throttle admitted the dispatch. A job receipt joins the
//! attempt whose Work record names its job id. Records are sorted before
//! they are joined, so the receipt and any error do not depend on the order
//! the stores returned them in.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    AttemptCost, AttemptState, CostLine, CostTotals, Disposition, ErrorCause, ErrorClass,
    EstimateBasis, JobOutcome, JobPurpose, JobState, LineCost, MemoryEvents, RUN_RECEIPT_LINES_MAX,
    RUN_RECEIPT_SCHEMA, ReceiptError, RunIdentity, RunReceipt, UnknownReason, UnverifiedReason,
};
use crate::eval::Outcome;
use crate::ident::{BoundedVec, Id, Name, OperationId};
use crate::model::RequestClass;
use crate::money::MicroDollars;
use crate::ports::inference::Usage;
use crate::ports::work::AttemptId;

/// The run as the service store (`hv-control::work`) records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRecord {
    /// The Work task.
    pub task: Id,
    /// The run of the task.
    pub run: Id,
    /// The commission's operation id (the `task.create` invocation).
    pub operation_id: OperationId,
    /// The source revision the run started from, when it has one.
    pub base_revision: Option<Name>,
    /// The candidate's revision, when the run produced one.
    pub candidate_revision: Option<Name>,
    /// The verifier's verdict; `None` when no verifier checked the candidate.
    pub verdict: Option<Outcome>,
    /// The receiver's decision on the candidate; `None` when not decided.
    pub disposition: Option<Disposition>,
    /// Every attempt of the run.
    pub attempts: Vec<AttemptRecord>,
}

/// One attempt as the service store records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptRecord {
    /// The attempt, as Work names it.
    pub attempt: AttemptId,
    /// The attempt's operation id.
    pub operation_id: OperationId,
    /// The attempt's number within the run, from 1.
    pub number: u32,
    /// Where the attempt is: `AttemptState::from` Work's
    /// [`AttemptStatus`](crate::ports::work::AttemptStatus).
    pub state: AttemptState,
    /// The build and verification jobs Work admitted for the attempt.
    pub jobs: Vec<JobRef>,
}

/// A job Work admitted for an attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobRef {
    /// The job, as Reactor names it.
    pub job: Id,
    /// What Work admitted it for.
    pub purpose: JobPurpose,
}

/// One usage fact as hv-inference's usage store holds it (Throttle's
/// `UsageFact`, A34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageRecord {
    /// The fact's id (Throttle's `event_id`, the ingest dedup key).
    pub fact: Id,
    /// The Work attempt the dispatch was admitted under; `None` for a call
    /// made under no attempt.
    pub attempt: Option<AttemptId>,
    /// Why the call was made, when the store records it.
    pub request_class: Option<RequestClass>,
    /// The served model, when known.
    pub model: Option<Name>,
    /// The tokens the call used; unknown counts stay `None`.
    pub tokens: Usage,
    /// The money engine's settlement (`settled_cost_micros`); `None` when
    /// it did not settle, which is not zero.
    pub settled_micros: Option<MicroDollars>,
    /// The list-price equivalent of the observed tokens
    /// (`list_cost_micros`); `None` when the price table does not know the
    /// model or no token was observed.
    pub list_micros: Option<MicroDollars>,
}

impl UsageRecord {
    /// The line cost: the settlement when there is one, else the list-price
    /// estimate, else unknown (`not_priced`).
    pub fn cost(&self) -> LineCost {
        match (self.settled_micros, self.list_micros) {
            (Some(micros), _) => LineCost::Settled { micros },
            (None, Some(micros)) => LineCost::Estimated {
                micros,
                basis: EstimateBasis::ListPrice,
            },
            (None, None) => LineCost::Unknown {
                reason: UnknownReason::NotPriced,
            },
        }
    }
}

/// One job receipt as Reactor's store holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobRecord {
    /// The job.
    pub job: Id,
    /// Its state.
    pub state: JobState,
    /// The receipt's `exit_code`.
    pub exit_code: Option<i64>,
    /// The receipt's `oom_killed`.
    pub oom_killed: Option<bool>,
    /// The receipt's `memory.events`, read by [`MemoryEvents::parse`].
    pub memory_events: Option<MemoryEvents>,
    /// The receipt's `error_class`, when it carries one.
    pub error_class: Option<ErrorClass>,
    /// The receipt's `error_cause`, when it carries one the reader knows.
    pub error_cause: Option<ErrorCause>,
    /// What a billing owner settled for the job's resources, when one did.
    pub settled_micros: Option<MicroDollars>,
    /// The job's measured resource use at the economics owner's machine
    /// rate: an estimate.
    pub rated_micros: Option<MicroDollars>,
}

impl JobRecord {
    /// The line cost: the settlement when there is one, else the rated
    /// estimate, else unknown (`pending` before the job ends, `not_rated`
    /// after).
    pub fn cost(&self) -> LineCost {
        match (self.settled_micros, self.rated_micros) {
            (Some(micros), _) => LineCost::Settled { micros },
            (None, Some(micros)) => LineCost::Estimated {
                micros,
                basis: EstimateBasis::ResourceRate,
            },
            (None, None) if self.state == JobState::Pending => LineCost::Unknown {
                reason: UnknownReason::Pending,
            },
            (None, None) => LineCost::Unknown {
                reason: UnknownReason::NotRated,
            },
        }
    }

    /// The outcome: the receipt's own class and cause when it reports them
    /// (checked against the cause map), else the ones [`derive_error`] reads
    /// from the state, `exit_code`, `oom_killed` and `memory.events`.
    pub fn outcome(&self) -> Result<JobOutcome, ReceiptError> {
        let (error_class, error_cause) = match (self.error_class, self.error_cause) {
            (None, None) => derive_error(
                self.state,
                self.exit_code,
                self.oom_killed,
                self.memory_events.as_ref(),
            ),
            reported => reported,
        };
        let outcome = JobOutcome {
            state: self.state,
            exit_code: self.exit_code,
            oom_killed: self.oom_killed,
            memory_events: self.memory_events.clone(),
            error_class,
            error_cause,
        };
        outcome.check()?;
        Ok(outcome)
    }
}

/// The error class and cause a job's own fields prove, for a receipt that
/// reports none (one written before `error_cause` existed). Conservative: it
/// names only what the fields show.
///
/// - Pending, passed, cancelled and rejected jobs have no error (a
///   cancellation is not an error).
/// - A timeout is class `timeout` and a lost job class `lost`; these fields
///   cannot tell a prepare timeout from an execution timeout.
/// - A failed job with an OOM kill (`oom_killed`, or an `oom_kill` or
///   `oom_group_kill` count above zero) is `exit` caused by `oom`.
/// - Any other failed job with a non-zero exit code is `exit` with no cause.
/// - A failed job with no exit code, or exit code 0, is not classified.
pub fn derive_error(
    state: JobState,
    exit_code: Option<i64>,
    oom_killed: Option<bool>,
    memory_events: Option<&MemoryEvents>,
) -> (Option<ErrorClass>, Option<ErrorCause>) {
    let oom = oom_killed == Some(true) || memory_events.is_some_and(MemoryEvents::shows_oom_kill);
    match state {
        JobState::Pending | JobState::Passed | JobState::Cancelled | JobState::Rejected => {
            (None, None)
        }
        JobState::Timeout => (Some(ErrorClass::Timeout), None),
        JobState::Lost => (Some(ErrorClass::Lost), None),
        JobState::Failed if oom => (Some(ErrorClass::Exit), Some(ErrorCause::Oom)),
        JobState::Failed => match exit_code {
            Some(code) if code != 0 => (Some(ErrorClass::Exit), None),
            _ => (None, None),
        },
    }
}

fn attempt_id(attempt: &AttemptId) -> Result<Id, ReceiptError> {
    Id::new(&attempt.0).map_err(|error| ReceiptError::Bound {
        field: "attempt",
        error,
    })
}

/// One attempt while its lines are collected.
struct Slot {
    attempt: Id,
    operation_id: OperationId,
    number: u32,
    state: AttemptState,
    lines: Vec<CostLine>,
}

/// Join the run, its usage facts and its job receipts into one receipt.
///
/// Every attempt appears, by ascending number. A usage fact joins the
/// attempt it names; one that names no attempt of the run is an orphan. A
/// job receipt joins the attempt that admitted its job; one that no attempt
/// names is an orphan. An attempt that no usage fact names gets an
/// inference line of unknown cost (`no_usage_fact`), and a job with no
/// receipt gets a job line of unknown cost (`no_job_receipt`). Lines are
/// sorted, totals computed with checked sums, and the result passes
/// [`RunReceipt::check`].
///
/// Refused, never repaired: a repeated attempt id, attempt number, fact id
/// or job id; a job named by two attempts; a reported error cause that does
/// not refine its class; an out-of-bound attempt id; more than
/// [`RUN_RECEIPT_LINES_MAX`] lines; a total outside the microdollar range;
/// a verdict without a candidate; a disposition on another candidate. With no
/// verdict, the receipt's [`UnverifiedReason`] says whether there was a
/// candidate to check.
pub fn assemble(
    run: RunRecord,
    mut usage: Vec<UsageRecord>,
    mut jobs: Vec<JobRecord>,
) -> Result<RunReceipt, ReceiptError> {
    let RunRecord {
        task,
        run,
        operation_id,
        base_revision,
        candidate_revision,
        verdict,
        disposition,
        mut attempts,
    } = run;

    attempts.sort_by(|a, b| {
        a.number
            .cmp(&b.number)
            .then_with(|| a.attempt.cmp(&b.attempt))
    });
    let mut slots = Vec::with_capacity(attempts.len());
    let mut by_attempt: BTreeMap<String, usize> = BTreeMap::new();
    let mut admitted: BTreeMap<Id, (usize, JobPurpose)> = BTreeMap::new();
    for record in attempts {
        if slots
            .last()
            .is_some_and(|slot: &Slot| slot.number == record.number)
        {
            return Err(ReceiptError::DuplicateAttemptNumber {
                number: record.number,
            });
        }
        let index = slots.len();
        if by_attempt.insert(record.attempt.0.clone(), index).is_some() {
            return Err(ReceiptError::DuplicateAttempt {
                attempt: record.attempt.0,
            });
        }
        let mut refs = record.jobs;
        refs.sort_by(|a, b| a.job.as_str().cmp(b.job.as_str()));
        for job_ref in refs {
            if admitted
                .insert(job_ref.job.clone(), (index, job_ref.purpose))
                .is_some()
            {
                return Err(ReceiptError::DuplicateJob {
                    job: job_ref.job.into_string(),
                });
            }
        }
        slots.push(Slot {
            attempt: attempt_id(&record.attempt)?,
            operation_id: record.operation_id,
            number: record.number,
            state: record.state,
            lines: Vec::new(),
        });
    }

    let mut orphans = Vec::new();
    usage.sort_by(|a, b| a.fact.as_str().cmp(b.fact.as_str()));
    if let Some(pair) = usage.windows(2).find(|pair| pair[0].fact == pair[1].fact) {
        return Err(ReceiptError::DuplicateFact {
            fact: pair[0].fact.to_string(),
        });
    }
    for record in usage {
        let cost = record.cost();
        let joined = record
            .attempt
            .as_ref()
            .and_then(|attempt| by_attempt.get(&attempt.0).copied());
        let attempt = match joined {
            Some(index) => Some(slots[index].attempt.clone()),
            None => record.attempt.as_ref().map(attempt_id).transpose()?,
        };
        let line = CostLine::Inference {
            fact: Some(record.fact),
            attempt,
            request_class: record.request_class,
            model: record.model,
            tokens: record.tokens,
            cost,
        };
        match joined {
            Some(index) => slots[index].lines.push(line),
            None => orphans.push(line),
        }
    }

    jobs.sort_by(|a, b| a.job.as_str().cmp(b.job.as_str()));
    if let Some(pair) = jobs.windows(2).find(|pair| pair[0].job == pair[1].job) {
        return Err(ReceiptError::DuplicateJob {
            job: pair[0].job.to_string(),
        });
    }
    let mut received = BTreeSet::new();
    for record in jobs {
        let outcome = record.outcome()?;
        let cost = record.cost();
        match admitted.get(&record.job) {
            Some(&(index, purpose)) => {
                received.insert(record.job.clone());
                slots[index].lines.push(CostLine::Job {
                    job: record.job,
                    purpose: Some(purpose),
                    outcome: Some(outcome),
                    cost,
                });
            }
            None => orphans.push(CostLine::Job {
                job: record.job,
                purpose: None,
                outcome: Some(outcome),
                cost,
            }),
        }
    }

    for (job, (index, purpose)) in admitted {
        if !received.contains(&job) {
            slots[index].lines.push(CostLine::Job {
                job,
                purpose: Some(purpose),
                outcome: None,
                cost: LineCost::Unknown {
                    reason: UnknownReason::NoJobReceipt,
                },
            });
        }
    }
    for slot in &mut slots {
        let has_inference = slot
            .lines
            .iter()
            .any(|line| matches!(line, CostLine::Inference { .. }));
        if !has_inference {
            slot.lines.push(CostLine::Inference {
                fact: None,
                attempt: Some(slot.attempt.clone()),
                request_class: None,
                model: None,
                tokens: Usage::default(),
                cost: LineCost::Unknown {
                    reason: UnknownReason::NoUsageFact,
                },
            });
        }
    }

    let lines = slots.iter().map(|slot| slot.lines.len()).sum::<usize>() + orphans.len();
    if lines > RUN_RECEIPT_LINES_MAX {
        return Err(ReceiptError::TooManyLines { lines });
    }

    let mut costs = Vec::with_capacity(slots.len());
    for mut slot in slots {
        slot.lines.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
        let totals = CostTotals::of(slot.lines.iter())?;
        costs.push(AttemptCost {
            attempt: slot.attempt,
            operation_id: slot.operation_id,
            number: slot.number,
            state: slot.state,
            lines: bounded("attempt lines", slot.lines)?,
            totals,
        });
    }
    orphans.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
    let totals = CostTotals::of(
        costs
            .iter()
            .flat_map(|attempt| attempt.lines.iter())
            .chain(orphans.iter()),
    )?;

    let receipt = RunReceipt {
        schema: RUN_RECEIPT_SCHEMA.to_owned(),
        run: RunIdentity {
            task,
            run,
            operation_id,
        },
        base_revision,
        unverified_reason: match verdict {
            Some(_) => None,
            None => Some(UnverifiedReason::for_candidate(candidate_revision.as_ref())),
        },
        candidate_revision,
        verdict,
        disposition,
        attempts: bounded("attempts", costs)?,
        orphans: bounded("orphans", orphans)?,
        totals,
    };
    receipt.check()?;
    Ok(receipt)
}

fn bounded<T, const MAX: usize>(
    field: &'static str,
    items: Vec<T>,
) -> Result<BoundedVec<T, MAX>, ReceiptError> {
    BoundedVec::new(items).map_err(|error| ReceiptError::Bound { field, error })
}
