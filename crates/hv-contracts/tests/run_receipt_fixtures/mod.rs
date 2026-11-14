//! Records for the run receipt tests (`tests/run_receipt.rs`,
//! `tests/run_receipt_export.rs`). The ids, revisions and amounts are
//! illustrative fixture values, not defaults of anything.
#![allow(dead_code)]

use std::num::NonZeroU32;

use hv_contracts::eval::{Disposition, Outcome, RejectCategory, RejectReason};
use hv_contracts::ident::{Generation, Id, Name, OperationId, Revision, ShortText};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::RequestClass;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::checkout::GitObjectId;
use hv_contracts::ports::inference::Usage;
use hv_contracts::ports::work::RunAttemptId;
use hv_contracts::run_receipt::*;

/// A cgroup with no memory event, as a passing buildctl receipt records it.
pub const QUIET: &str = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0";
/// A cgroup whose job the OOM killer stopped.
pub const OOM_KILLED: &str = "low 0\nhigh 12\nmax 40\noom 1\noom_kill 1\noom_group_kill 0";
/// The candidate every fixture run produces.
pub const CANDIDATE: &str = "9f3e5a1b2c4d6e8f0a1b2c3d4e5f60718293a4b5";
/// The run every fixture records, and every fixture attempt names.
pub const RUN: &str = "run-1";

pub fn op(n: u32) -> OperationId {
    OperationId::new(&format!("018f6b1e-7c3a-7d4e-9f00-{n:012x}")).expect("fixture operation id")
}

/// The operation id of model call `k`, distinct from every attempt's and
/// the commission's.
pub fn call(k: u32) -> OperationId {
    op(0x1000 + k)
}

pub fn id(text: &str) -> Id {
    Id::new(text).expect("fixture id")
}

pub fn name(text: &str) -> Name {
    Name::new(text).expect("fixture name")
}

pub fn git(text: &str) -> GitObjectId {
    GitObjectId::parse(text).expect("fixture git object id")
}

/// Run attempt `n` of `run`.
pub fn run_attempt(run: &str, n: u32) -> RunAttemptId {
    let number = NonZeroU32::new(n).expect("fixture attempt numbers start at 1");
    RunAttemptId::new(id(run), number).expect("fixture run attempt")
}

/// Run attempt `n` of [`RUN`].
pub fn attempt_id(n: u32) -> RunAttemptId {
    run_attempt(RUN, n)
}

pub fn events(text: &str) -> MemoryEvents {
    MemoryEvents::parse(text).expect("fixture memory.events")
}

/// Attempt `n` with the jobs Work admitted for it and no model call.
pub fn attempt(n: u32, jobs: &[(&str, JobPurpose)]) -> AttemptRecord {
    AttemptRecord {
        attempt: attempt_id(n),
        operation_id: op(n),
        state: AttemptState::Completed,
        operations: Vec::new(),
        jobs: jobs
            .iter()
            .map(|(job, purpose)| JobRef {
                job: id(job),
                purpose: *purpose,
            })
            .collect(),
    }
}

/// `record`, listing model calls `ks`.
pub fn calls(mut record: AttemptRecord, ks: impl IntoIterator<Item = u32>) -> AttemptRecord {
    record.operations = ks.into_iter().map(call).collect();
    record
}

/// The named receiver of the fixture runs.
pub fn receiver() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::Person, "p-7611", "org-1").expect("fixture receiver")
}

/// The receiver's acceptance of [`CANDIDATE`].
pub fn accepted() -> Disposition {
    Disposition::Accepted {
        receiver: receiver(),
        candidate: git(CANDIDATE),
        answered_via: None,
    }
}

/// The receiver's rejection of [`CANDIDATE`] in `category`.
pub fn rejected(category: RejectCategory, text: Option<&str>) -> Disposition {
    Disposition::Rejected {
        receiver: receiver(),
        candidate: git(CANDIDATE),
        reason: RejectReason {
            category,
            text: text.map(|text| ShortText::new(text).expect("fixture text")),
        },
        answered_via: None,
    }
}

/// A run with `attempts`, a base and a candidate, passed and accepted.
pub fn run(attempts: Vec<AttemptRecord>) -> RunRecord {
    RunRecord {
        task: id("task-7611"),
        run: id(RUN),
        operation_id: op(0x100),
        base_revision: Some(name("277102c8a1f0e3b4c5d6e7f8091a2b3c4d5e6f70")),
        candidate_revision: Some(name(CANDIDATE)),
        verdict: Some(Outcome::Pass),
        disposition: Some(accepted()),
        work_cut: WorkCut {
            generation: Generation(1),
            commit: Revision(1),
        },
        attempts,
    }
}

pub fn tokens() -> Usage {
    Usage {
        input_tokens: Some(1_200),
        output_tokens: Some(340),
        cache_read_tokens: Some(48_000),
        cache_write_tokens: Some(2_100),
        reasoning_tokens: None,
    }
}

/// Usage fact `fact_seq` for model call `k`, request `req-<k>`, with a
/// settlement and a list price when given.
pub fn fact(fact_seq: u64, k: u32, settled: Option<u64>, list: Option<u64>) -> UsageRecord {
    UsageRecord {
        fact_seq,
        operation_id: Some(call(k)),
        request_id: Some(id(&format!("req-{k:04}"))),
        request_class: Some(RequestClass::Main),
        model: Some(name("fable-5.1")),
        tokens: tokens(),
        settled_micros: settled.map(MicroDollars),
        list_micros: list.map(MicroDollars),
        valuation: Some(Valuation::ListPrice),
        settlement: Some(if settled.is_some() {
            Settlement::Known
        } else if list.is_some() {
            Settlement::Pending
        } else {
            Settlement::Unknown
        }),
        catalog_revision: Some(name("pre-catalog")),
        capacity_basis: Some(CapacityBasis::Subscription),
        holder: Some(id("holder")),
    }
}

/// A usage read of `facts`, through the highest `fact_seq` among them.
pub fn read(facts: Vec<UsageRecord>) -> UsageRead {
    UsageRead {
        usage_generation: hv_contracts::ident::Generation(0),
        facts_through: facts.iter().map(|fact| fact.fact_seq).max().unwrap_or(0),
        facts_scope: name("local"),
        facts,
    }
}

/// A client journal row: model call `k` was sent, with its request id once
/// echoed.
pub fn sent(k: u32, request: Option<&str>, outcome: SentOutcome) -> JournalRecord {
    JournalRecord {
        operation_id: call(k),
        request_id: request.map(id),
        started_at_us: i64::from(k),
        outcome,
    }
}

/// Job receipt `job` with a quiet cgroup.
pub fn job(
    job: &str,
    state: JobState,
    exit_code: Option<i64>,
    settled: Option<u64>,
    rated: Option<u64>,
) -> JobRecord {
    JobRecord {
        job: id(job),
        state,
        exit_code,
        oom_killed: Some(false),
        memory_events: Some(events(QUIET)),
        error_class: None,
        error_cause: None,
        error_cause_raw: None,
        settled_micros: settled.map(MicroDollars),
        rated_micros: rated.map(MicroDollars),
    }
}

/// Join with no journal, the facts read through their highest `fact_seq`.
pub fn join(
    run: RunRecord,
    facts: Vec<UsageRecord>,
    jobs: Vec<JobRecord>,
) -> Result<RunReceipt, ReceiptError> {
    assemble(run, read(facts), Vec::new(), jobs)
}

/// Every input of one receipt.
#[derive(Clone, Debug)]
pub struct Records {
    pub run: RunRecord,
    pub usage: UsageRead,
    pub journal: Vec<JournalRecord>,
    pub jobs: Vec<JobRecord>,
}

impl Records {
    /// [`assemble`] these records.
    pub fn assemble(self) -> Result<RunReceipt, ReceiptError> {
        assemble(self.run, self.usage, self.journal, self.jobs)
    }
}

/// A finished run whose every line is known: one attempt with a settled
/// paid-lane call and a subscription call at its list price, both in the
/// journal and both with facts, and a build and a verification job at the
/// machine rate. Passed and accepted.
pub fn complete_run() -> Records {
    let run = run(vec![calls(
        attempt(
            1,
            &[
                ("job-build-1", JobPurpose::Build),
                ("job-verify-1", JobPurpose::Verification),
            ],
        ),
        [1, 2],
    )]);
    let mut subscription = fact(2, 2, None, Some(41_250));
    subscription.request_class = Some(RequestClass::Subagent);
    let usage = read(vec![fact(1, 1, Some(182_400), Some(182_400)), subscription]);
    let journal = vec![
        sent(1, Some("req-0001"), SentOutcome::Completed),
        sent(2, Some("req-0002"), SentOutcome::Completed),
    ];
    let jobs = vec![
        job("job-build-1", JobState::Passed, Some(0), None, Some(9_600)),
        job("job-verify-1", JobState::Passed, Some(0), None, Some(4_800)),
    ];
    Records {
        run,
        usage,
        journal,
        jobs,
    }
}

/// The complete run, passed and then rejected: the receiver wants a test
/// for the retry budget before accepting.
pub fn rejected_run() -> Records {
    let mut records = complete_run();
    records.run.disposition = Some(rejected(
        RejectCategory::NeedsRevision,
        Some("Add a test for the retry budget, then resubmit."),
    ));
    records
}

/// A run still in progress whose cost is not all known, with every reason
/// for an unknown line, read through `fact_seq` 40:
///
/// - attempt 1 failed: a settled call 11, a call 12 with no price
///   (`not_priced`) and a build the OOM killer stopped;
/// - attempt 2 retried: it lists no call and no fact names it
///   (`no_usage_fact`), its build passed with no rate (`not_rated`) and its
///   verification job has no receipt (`no_job_receipt`);
/// - attempt 3 is running: call 31 at its list price; call 32 sent and
///   completed with no fact yet (`pending_fact`); call 33 listed, never
///   sent and with no fact (`no_usage_fact`); a verification job that has
///   not ended (`pending`);
/// - a planning call 1 that no attempt lists is an orphan.
///
/// Not verified and not decided.
pub fn incomplete_run() -> Records {
    let mut first = calls(attempt(1, &[("job-build-1", JobPurpose::Build)]), [11, 12]);
    first.state = AttemptState::Failed;
    let second = attempt(
        2,
        &[
            ("job-build-2", JobPurpose::Build),
            ("job-verify-2", JobPurpose::Verification),
        ],
    );
    let mut third = calls(
        attempt(3, &[("job-verify-3", JobPurpose::Verification)]),
        [31, 32, 33],
    );
    third.state = AttemptState::Running;
    let mut run = run(vec![first, second, third]);
    run.candidate_revision = None;
    run.verdict = None;
    run.disposition = None;

    let mut unpriced = fact(12, 12, None, None);
    unpriced.model = None;
    unpriced.tokens = Usage::default();
    let mut planning = fact(1, 1, Some(12_000), Some(12_000));
    planning.request_class = Some(RequestClass::Workflow);
    let usage = UsageRead {
        usage_generation: hv_contracts::ident::Generation(0),
        facts_through: 40,
        facts_scope: name("local"),
        facts: vec![
            fact(11, 11, Some(96_000), Some(96_000)),
            unpriced,
            fact(31, 31, None, Some(20_500)),
            planning,
        ],
    };
    let journal = vec![
        sent(11, Some("req-0011"), SentOutcome::Completed),
        sent(12, Some("req-0012"), SentOutcome::Failed),
        sent(31, Some("req-0031"), SentOutcome::Completed),
        sent(32, Some("req-0032"), SentOutcome::Completed),
    ];

    let mut oom = job(
        "job-build-1",
        JobState::Failed,
        Some(137),
        None,
        Some(7_200),
    );
    oom.oom_killed = Some(true);
    oom.memory_events = Some(events(OOM_KILLED));
    let mut pending = job("job-verify-3", JobState::Pending, None, None, None);
    pending.oom_killed = None;
    pending.memory_events = None;
    let jobs = vec![
        oom,
        job("job-build-2", JobState::Passed, Some(0), None, None),
        pending,
    ];
    Records {
        run,
        usage,
        journal,
        jobs,
    }
}

/// An unresolved verification job held for reconciliation, with no price.
pub fn reconciling_run() -> Records {
    let mut records = incomplete_run();
    let held = records
        .jobs
        .iter_mut()
        .find(|job| job.job.as_str() == "job-verify-3")
        .expect("verification job");
    held.state = JobState::Reconciling;
    records
}
