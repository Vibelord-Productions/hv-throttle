//! The pure join: typed records from the service store, hv-inference's usage
//! store and Reactor's job receipts in; one [`RunReceipt`] or a typed
//! [`ReceiptError`] out.
//!
//! The join keys are identities the owners already issue (throttle-runtime's
//! team spec, `docs/implementation/inference/team-prs-5-8.md` section 4, and
//! the coordinator's ruling on it). A usage fact joins its model call on the
//! call's own `operation_id` (`InferenceRequest.operation_id`, which a retry
//! of that call keeps), refined by `request_id`
//! (`InferenceOutcome.request_id`) once the outcome echoed it. Facts group to
//! run attempts because Work's record lists each run attempt's model-call
//! operation ids. A run attempt's own `operation_id` is another operation:
//! the one that started the run attempt (the commission's admission for
//! attempt 1, `begin_run_attempt` for each later one), never a join key for
//! facts. What was sent comes from hv-inferenced's client journal on the
//! commissioning machine. A job receipt joins the attempt whose Work record
//! names its job id. Records are sorted before they are joined, so the
//! receipt and any error do not depend on the order the stores returned
//! them in.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{
    AttemptCost, AttemptState, CostLine, CostTotals, ErrorCause, ErrorClass, EstimateBasis,
    JobOutcome, JobPurpose, JobState, LineCost, MemoryEvents, NotSentCause, RUN_RECEIPT_LINES_MAX,
    RUN_RECEIPT_SCHEMA, ReceiptError, RunIdentity, RunReceipt, SentOutcome, UnknownReason,
    UnverifiedReason, invalid,
};
use crate::eval::{Disposition, Outcome};
use crate::ident::{BoundedVec, Id, Name, OperationId};
use crate::model::RequestClass;
use crate::money::MicroDollars;
use crate::ports::inference::Usage;
use crate::ports::work::RunAttemptId;

/// The run as the service store (`hv-control::work`) records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRecord {
    /// The Work task.
    pub task: Id,
    /// The run of the task: the run every [`AttemptRecord::attempt`] names.
    pub run: Id,
    /// The commission's operation id: the operation that admitted the
    /// commission.
    pub operation_id: OperationId,
    /// The source revision the run started from. `None` until Work records
    /// one.
    pub base_revision: Option<Name>,
    /// The candidate's revision, when the run produced one: the text of the
    /// candidate's [`GitObjectId`](crate::ports::checkout::GitObjectId), the
    /// one a disposition names.
    pub candidate_revision: Option<Name>,
    /// The verifier's verdict; `None` when no verifier checked the candidate.
    pub verdict: Option<Outcome>,
    /// The receiver's decision on the candidate, the one [`Disposition`];
    /// `None` when not decided.
    pub disposition: Option<Disposition>,
    /// The consistent Work-store cut used for this read.
    pub work_cut: super::WorkCut,
    /// Every attempt of the run.
    pub attempts: Vec<AttemptRecord>,
}

/// One run attempt as the service store records it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptRecord {
    /// The run attempt: the run and its number within the run, from 1.
    /// The receipt's attempt `number` is [`RunAttemptId::number`], and its
    /// attempt id is the text form `<run>#<number>`.
    pub attempt: RunAttemptId,
    /// The operation that started this run attempt: the commission's
    /// admission for attempt 1, `begin_run_attempt` for each later one.
    pub operation_id: OperationId,
    /// Where the run attempt is, in the receipt's words; Work's run attempt
    /// states take no new ones (`docs/architecture/run-receipt.md`: Work's
    /// running is `running`, closed is `completed` and ended is `unknown`).
    pub state: AttemptState,
    /// The operation ids of the model calls Work records for the attempt
    /// (`InferenceRequest.operation_id`). Usage facts and journal rows
    /// group to the attempt through them.
    pub operations: Vec<OperationId>,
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

/// The usage read a receipt is assembled from: hv-inference's usage facts for
/// the run's operations, and the watermark the reader states it read up to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageRead {
    /// The usage owner's store generation; a restore starts a new generation.
    pub usage_generation: crate::ident::Generation,
    /// The `fact_seq` the read reached; every fact is at or below it.
    pub facts_through: u64,
    /// The owner's counting scope the sequence belongs to: `local` on a
    /// personal store, else the organization id (the owner document's
    /// `facts_scope`); the receipt carries it in `facts_through.scope`.
    pub facts_scope: Name,
    /// The facts read.
    pub facts: Vec<UsageRecord>,
}

/// One usage fact as hv-inference's usage store holds it
/// (DM-HVI-USAGE-FACT, `hv_inference.usage_facts`, A34).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageRecord {
    /// The fact's place in its organization's monotonic `fact_seq`: its
    /// identity, and what the watermark counts.
    pub fact_seq: u64,
    /// The call's operation id: the join key.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub operation_id: Option<OperationId>,
    /// Throttle's request id.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request_id: Option<Id>,
    /// Why the call was made, when the store records it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request_class: Option<RequestClass>,
    /// The served model, when known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<Name>,
    /// The tokens the call used; unknown counts stay `None`.
    pub tokens: Usage,
    /// The money engine's settlement (`settled_cost_micros`); `None` when
    /// it did not settle, which is not zero.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub settled_micros: Option<MicroDollars>,
    /// The list-price equivalent of the observed tokens
    /// (`list_cost_micros`); `None` when the price table does not know the
    /// model or no token was observed.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub list_micros: Option<MicroDollars>,
    /// Economic valuation provenance.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub valuation: Option<super::Valuation>,
    /// Settlement provenance.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub settlement: Option<super::Settlement>,
    /// Price catalog revision, or `pre-catalog`.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub catalog_revision: Option<Name>,
    /// Capacity basis provenance.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub capacity_basis: Option<super::CapacityBasis>,
    /// Pool holder provenance.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub holder: Option<Id>,
}

/// Shared usage-cost mapping used by the receipt join and Throttle producers.
pub fn line_cost(record: &UsageRecord) -> LineCost {
    match (record.settled_micros, record.list_micros) {
        (Some(micros), _) => LineCost::Settled { micros },
        (None, Some(micros)) if record.valuation != Some(super::Valuation::AllocatedFee) => {
            LineCost::Estimated {
                micros,
                basis: EstimateBasis::ListPrice,
            }
        }
        _ => LineCost::Unknown {
            reason: if record.settlement == Some(super::Settlement::Pending) {
                UnknownReason::PendingSettlement
            } else {
                UnknownReason::NotPriced
            },
        },
    }
}

impl UsageRecord {
    /// The line cost: the settlement when there is one, else the list-price
    /// estimate, else unknown (`not_priced`).
    pub fn cost(&self) -> LineCost {
        line_cost(self)
    }
}

/// One row of hv-inferenced's client journal on the commissioning machine: a
/// request it sent, which is what makes a missing fact `pending_fact`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRecord {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// Throttle's request id, once the outcome echoed it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub request_id: Option<Id>,
    /// The send identity's timestamp component.
    pub started_at_us: i64,
    /// What the journal says about the request.
    pub outcome: SentOutcome,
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
    /// The receipt's `error_cause`, verbatim, when it carries a word the
    /// reader does not know ([`ErrorCause::read`]); the class then stands
    /// alone.
    pub error_cause_raw: Option<Name>,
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
            (None, None) if !self.state.is_terminal() => LineCost::Unknown {
                reason: UnknownReason::Pending,
            },
            (None, None) => LineCost::Unknown {
                reason: UnknownReason::NotRated,
            },
        }
    }

    /// The outcome: the receipt's own class and cause when it reports them
    /// (checked against the cause map; a raw word needs a class and is kept
    /// beside it), else the ones [`derive_error`] reads from the state,
    /// `exit_code`, `oom_killed` and `memory.events`.
    pub fn outcome(&self) -> Result<JobOutcome, ReceiptError> {
        let reported = (self.error_class, self.error_cause, &self.error_cause_raw);
        let (error_class, error_cause, error_cause_raw) = match reported {
            (None, None, None) => {
                let (class, cause) = derive_error(
                    self.state,
                    self.exit_code,
                    self.oom_killed,
                    self.memory_events.as_ref(),
                );
                (class, cause, None)
            }
            (class, cause, raw) => (class, cause, raw.clone()),
        };
        let outcome = JobOutcome {
            state: self.state,
            exit_code: self.exit_code,
            oom_killed: self.oom_killed,
            memory_events: self.memory_events.clone(),
            error_class,
            error_cause,
            error_cause_raw,
        };
        outcome.check()?;
        Ok(outcome)
    }
}

/// The error class and cause a job's own fields prove, for a receipt that
/// reports none (one written before `error_cause` existed). Conservative: it
/// names only what the fields show.
///
/// - Nonterminal, passed, inspected, cancelled and rejected jobs have no error (a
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
        JobState::Pending
        | JobState::Reconciling
        | JobState::Queued
        | JobState::Staging
        | JobState::Ready
        | JobState::Dispatching
        | JobState::Starting
        | JobState::Preparing
        | JobState::Running
        | JobState::Cancelling
        | JobState::Draining
        | JobState::IntegrityError
        | JobState::Inspected
        | JobState::Passed
        | JobState::Cancelled
        | JobState::Rejected => (None, None),
        JobState::Timeout => (Some(ErrorClass::Timeout), None),
        JobState::Lost => (Some(ErrorClass::Lost), None),
        JobState::Failed if oom => (Some(ErrorClass::Exit), Some(ErrorCause::Oom)),
        JobState::Failed => match exit_code {
            Some(code) if code != 0 => (Some(ErrorClass::Exit), None),
            _ => (None, None),
        },
    }
}

/// The receipt's attempt id: the run attempt's text form, within the bound
/// of an [`Id`].
fn attempt_id(attempt: &RunAttemptId) -> Result<Id, ReceiptError> {
    Id::new(&attempt.to_string()).map_err(|error| ReceiptError::Bound {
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
    operations: Vec<OperationId>,
    lines: Vec<CostLine>,
}

/// An inference line with no usage fact: `pending_fact` for a sent request,
/// `no_usage_fact` for a call nothing was seen of.
fn factless(
    operation_id: Option<OperationId>,
    request_id: Option<Id>,
    sent: Option<SentOutcome>,
    sent_at_us: Option<i64>,
    reason: UnknownReason,
) -> CostLine {
    CostLine::Inference {
        operation_id,
        request_id,
        fact_seq: None,
        sent,
        sent_at_us,
        request_class: None,
        model: None,
        valuation: None,
        settlement: None,
        catalog_revision: None,
        capacity_basis: None,
        holder: None,
        tokens: Usage::default(),
        cost: LineCost::Unknown { reason },
    }
}

/// The line of a listed model call the engine's own stored record says was
/// refused before any byte of it reached the provider: it names its
/// operation, no request and no outcome, and costs a known zero.
fn not_sent(operation_id: OperationId, cause: NotSentCause) -> CostLine {
    CostLine::Inference {
        operation_id: Some(operation_id),
        request_id: None,
        fact_seq: None,
        sent: None,
        sent_at_us: None,
        request_class: None,
        model: None,
        valuation: None,
        settlement: None,
        catalog_revision: None,
        capacity_basis: None,
        holder: None,
        tokens: Usage::default(),
        cost: LineCost::NotSent { cause },
    }
}

/// [`assemble_with_not_sent`] with no stored before-send refusal: every
/// listed operation with neither a fact nor a journal row is a
/// `no_usage_fact` line.
pub fn assemble(
    run: RunRecord,
    usage: UsageRead,
    journal: Vec<JournalRecord>,
    jobs: Vec<JobRecord>,
) -> Result<RunReceipt, ReceiptError> {
    assemble_with_not_sent(run, usage, journal, jobs, &BTreeMap::new())
}

/// Join the run, the usage read, the client journal and the job receipts
/// into one receipt.
///
/// Every attempt appears, by ascending number. A usage fact joins the
/// attempt that lists its operation; one whose operation no attempt lists is
/// an orphan. A journal row with no fact for its request (by `request_id`
/// once echoed, else by `operation_id`) is a `pending_fact` line. A listed
/// operation with neither a fact nor a journal row is a `not_sent` line when
/// `not_sent` names it (VIBE-3656), else a `no_usage_fact` line, and an
/// attempt that lists no operation and that no fact names gets one stand-in
/// `no_usage_fact` line. A job receipt joins the attempt that
/// admitted its job; one that no attempt names is an orphan, and a job with
/// no receipt gets a `no_job_receipt` line. Lines are sorted, totals
/// computed with checked sums, and the result passes [`RunReceipt::check`].
///
/// Refused, never repaired: an attempt of another run; a repeated attempt
/// (the same run and number, [`ReceiptError::DuplicateAttemptNumber`]),
/// operation, `fact_seq`, journal row or job id; a fact above the read's
/// watermark; a journal row and a fact that share a request id but not an
/// operation; a reported error cause that does not refine its class; an
/// attempt id whose text is over the bound of an [`Id`]; more than
/// [`RUN_RECEIPT_LINES_MAX`] lines; a money total outside the microdollar
/// range or a token total outside `u64`; a verdict without a candidate; a
/// disposition on another candidate. With no verdict, the receipt's
/// [`UnverifiedReason`] says whether there was a candidate to check.
///
/// `not_sent` holds the engine's own stored before-send refusals of model
/// calls, by operation: the ONE source of a [`LineCost::NotSent`] line
/// ([`LineCost::NotSent`]'s rule). It is read only for a listed operation
/// with neither a fact nor a journal row, so a call the owner saw is never
/// not sent, and a refusal of an operation no attempt lists adds no line.
pub fn assemble_with_not_sent(
    run: RunRecord,
    usage: UsageRead,
    mut journal: Vec<JournalRecord>,
    mut jobs: Vec<JobRecord>,
    not_sent: &BTreeMap<OperationId, NotSentCause>,
) -> Result<RunReceipt, ReceiptError> {
    let RunRecord {
        task,
        run,
        operation_id,
        base_revision,
        candidate_revision,
        verdict,
        disposition,
        work_cut,
        mut attempts,
    } = run;
    let UsageRead {
        usage_generation,
        facts_through,
        facts_scope,
        mut facts,
    } = usage;

    attempts.sort_by(|a, b| a.attempt.cmp(&b.attempt));
    if let Some(record) = attempts.iter().find(|record| *record.attempt.run() != run) {
        return Err(invalid(format!(
            "attempt {} is not an attempt of run {run}",
            record.attempt
        )));
    }
    let mut slots = Vec::with_capacity(attempts.len());
    let mut owner: BTreeMap<OperationId, usize> = BTreeMap::new();
    let mut admitted: BTreeMap<Id, (usize, JobPurpose)> = BTreeMap::new();
    for record in attempts {
        let number = record.attempt.number().get();
        if slots
            .last()
            .is_some_and(|slot: &Slot| slot.number == number)
        {
            return Err(ReceiptError::DuplicateAttemptNumber { number });
        }
        let index = slots.len();
        let mut operations = record.operations;
        operations.sort();
        for operation in &operations {
            if owner.insert(operation.clone(), index).is_some() {
                return Err(ReceiptError::DuplicateOperation {
                    operation: operation.to_string(),
                });
            }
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
            number,
            state: record.state,
            operations,
            lines: Vec::new(),
        });
    }

    facts.sort_by_key(|fact| fact.fact_seq);
    if let Some(pair) = facts
        .windows(2)
        .find(|pair| pair[0].fact_seq == pair[1].fact_seq)
    {
        return Err(ReceiptError::DuplicateFact {
            fact_seq: pair[0].fact_seq,
        });
    }
    if let Some(fact) = facts.iter().find(|fact| fact.fact_seq > facts_through) {
        return Err(ReceiptError::FactAboveWatermark {
            fact_seq: fact.fact_seq,
            facts_through,
        });
    }
    let fact_operations: BTreeSet<OperationId> = facts
        .iter()
        .filter(|fact| fact.request_id.is_some())
        .filter_map(|fact| fact.operation_id.clone())
        .collect();
    let fact_requests: BTreeMap<String, (OperationId, u64)> = facts
        .iter()
        .filter_map(|fact| match (&fact.request_id, &fact.operation_id) {
            (Some(request), Some(operation)) => {
                Some((request.to_string(), (operation.clone(), fact.fact_seq)))
            }
            _ => None,
        })
        .collect();
    let partial_attribution = facts
        .iter()
        .any(|fact| fact.operation_id.is_none() || fact.request_id.is_none());
    let journal_present = !journal.is_empty();
    let mut claimed_facts = BTreeSet::new();

    let mut orphans = Vec::new();
    let mut seen_operations: BTreeSet<OperationId> = fact_operations.clone();
    journal.sort_by(|a, b| {
        a.operation_id
            .cmp(&b.operation_id)
            .then_with(|| a.started_at_us.cmp(&b.started_at_us))
            .then_with(|| {
                a.request_id
                    .as_ref()
                    .map(Id::as_str)
                    .cmp(&b.request_id.as_ref().map(Id::as_str))
            })
    });
    if let Some(pair) = journal.windows(2).find(|pair| {
        pair[0].operation_id == pair[1].operation_id
            && pair[0].started_at_us == pair[1].started_at_us
    }) {
        return Err(ReceiptError::DuplicateJournalEntry {
            operation: pair[0].operation_id.to_string(),
        });
    }
    for row in journal {
        let has_fact = match &row.request_id {
            Some(request) => match fact_requests.get(request.as_str()) {
                Some((found, fact_seq)) if *found == row.operation_id => {
                    claimed_facts.insert(*fact_seq)
                }
                Some(_) => {
                    return Err(ReceiptError::JournalFactMismatch {
                        request_id: request.to_string(),
                    });
                }
                None => false,
            },
            None => facts.iter().any(|fact| {
                fact.operation_id.as_ref() == Some(&row.operation_id)
                    && fact.request_id.is_some()
                    && claimed_facts.insert(fact.fact_seq)
            }),
        };
        seen_operations.insert(row.operation_id.clone());
        if has_fact {
            continue;
        }
        let index = owner.get(&row.operation_id).copied();
        let line = factless(
            Some(row.operation_id),
            row.request_id,
            Some(row.outcome),
            Some(row.started_at_us),
            UnknownReason::PendingFact,
        );
        match index {
            Some(index) => slots[index].lines.push(line),
            None => orphans.push(line),
        }
    }
    for fact in facts {
        let cost = fact.cost();
        let index = if fact.request_id.is_some() {
            fact.operation_id
                .as_ref()
                .and_then(|operation| owner.get(operation).copied())
        } else {
            None
        };
        let line = CostLine::Inference {
            operation_id: fact.operation_id,
            request_id: fact.request_id,
            fact_seq: Some(fact.fact_seq),
            sent: None,
            sent_at_us: None,
            request_class: fact.request_class,
            model: fact.model,
            valuation: fact.valuation,
            settlement: fact.settlement,
            catalog_revision: fact.catalog_revision,
            capacity_basis: fact.capacity_basis,
            holder: fact.holder,
            tokens: fact.tokens,
            cost,
        };
        match index {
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
        let unseen: Vec<OperationId> = slot
            .operations
            .iter()
            .filter(|operation| !seen_operations.contains(*operation))
            .cloned()
            .collect();
        for operation in unseen {
            let line = match not_sent.get(&operation) {
                Some(cause) => self::not_sent(operation, *cause),
                None => factless(
                    Some(operation),
                    None,
                    None,
                    None,
                    UnknownReason::NoUsageFact,
                ),
            };
            slot.lines.push(line);
        }
        let has_inference = slot
            .lines
            .iter()
            .any(|line| matches!(line, CostLine::Inference { .. }));
        if !has_inference {
            slot.lines
                .push(factless(None, None, None, None, UnknownReason::NoUsageFact));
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
            operations: bounded("attempt operations", slot.operations)?,
            lines: bounded("attempt lines", slot.lines)?,
            totals,
        });
    }
    orphans.sort_by(|a, b| a.order_key().cmp(&b.order_key()));
    let mut totals = CostTotals::of(
        costs
            .iter()
            .flat_map(|attempt| attempt.lines.iter())
            .chain(orphans.iter()),
    )?;

    if partial_attribution {
        totals.complete = false;
    }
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
        work_cut,
        usage_generation,
        facts_through: super::FactsThrough {
            scope: facts_scope,
            seq: facts_through,
        },
        coverage: super::ReceiptCoverage {
            attribution: if partial_attribution {
                super::AttributionCoverage::Partial
            } else {
                super::AttributionCoverage::Complete
            },
            hidden_operations: 0,
            journal: if !journal_present {
                super::JournalState::Absent
            } else {
                super::JournalState::Present
            },
        },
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
