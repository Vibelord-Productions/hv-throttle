//! Records for the run receipt tests (`tests/run_receipt.rs`,
//! `tests/run_receipt_export.rs`). The ids, revisions and amounts are
//! illustrative fixture values, not defaults of anything.
#![allow(dead_code)]

use hv_contracts::eval::Outcome;
use hv_contracts::ident::{Id, Name, OperationId, ShortText};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::RequestClass;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::Usage;
use hv_contracts::ports::work::AttemptId;
use hv_contracts::run_receipt::*;

/// A cgroup with no memory event, as a passing buildctl receipt records it.
pub const QUIET: &str = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0";
/// A cgroup whose job the OOM killer stopped.
pub const OOM_KILLED: &str = "low 0\nhigh 12\nmax 40\noom 1\noom_kill 1\noom_group_kill 0";

pub fn op(n: u32) -> OperationId {
    OperationId::new(&format!("018f6b1e-7c3a-7d4e-9f00-{n:012x}")).expect("fixture operation id")
}

pub fn id(text: &str) -> Id {
    Id::new(text).expect("fixture id")
}

pub fn name(text: &str) -> Name {
    Name::new(text).expect("fixture name")
}

pub fn attempt_id(n: u32) -> AttemptId {
    AttemptId(format!("att-{n}"))
}

pub fn events(text: &str) -> MemoryEvents {
    MemoryEvents::parse(text).expect("fixture memory.events")
}

/// Attempt `n` with the jobs Work admitted for it.
pub fn attempt(n: u32, jobs: &[(&str, JobPurpose)]) -> AttemptRecord {
    AttemptRecord {
        attempt: attempt_id(n),
        operation_id: op(n),
        number: n,
        state: AttemptState::Completed,
        jobs: jobs
            .iter()
            .map(|(job, purpose)| JobRef {
                job: id(job),
                purpose: *purpose,
            })
            .collect(),
    }
}

/// The candidate every fixture run produces.
pub const CANDIDATE: &str = "9f3e5a1b2c4d6e8f0a1b2c3d4e5f60718293a4b5";

/// The named receiver of the fixture runs.
pub fn receiver() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::Person, "p-7611", "org-1").expect("fixture receiver")
}

/// The receiver's acceptance of [`CANDIDATE`].
pub fn accepted() -> Disposition {
    Disposition::Accepted {
        receiver: receiver(),
        candidate: name(CANDIDATE),
    }
}

/// The receiver's rejection of [`CANDIDATE`] for `reason`.
pub fn rejected(reason: RejectionReason, text: Option<&str>) -> Disposition {
    Disposition::Rejected {
        receiver: receiver(),
        candidate: name(CANDIDATE),
        reason,
        text: text.map(|text| ShortText::new(text).expect("fixture text")),
    }
}

/// A run with `attempts`, a base and a candidate, passed and accepted.
pub fn run(attempts: Vec<AttemptRecord>) -> RunRecord {
    RunRecord {
        task: id("task-7611"),
        run: id("run-1"),
        operation_id: op(0x100),
        base_revision: Some(name("277102c8a1f0e3b4c5d6e7f8091a2b3c4d5e6f70")),
        candidate_revision: Some(name(CANDIDATE)),
        verdict: Some(Outcome::Pass),
        disposition: Some(accepted()),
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

/// Usage fact `fact`, naming `attempt` (or none), with a settlement and a
/// list price when given.
pub fn fact(
    fact: &str,
    attempt: Option<u32>,
    settled: Option<u64>,
    list: Option<u64>,
) -> UsageRecord {
    UsageRecord {
        fact: id(fact),
        attempt: attempt.map(attempt_id),
        request_class: Some(RequestClass::Main),
        model: Some(name("fable-5.1")),
        tokens: tokens(),
        settled_micros: settled.map(MicroDollars),
        list_micros: list.map(MicroDollars),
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
        settled_micros: settled.map(MicroDollars),
        rated_micros: rated.map(MicroDollars),
    }
}

/// A finished run whose every line is known: one attempt with a settled
/// paid-lane call, a subscription call at its list price, and a build and a
/// verification job at the machine rate. Passed and accepted.
pub fn complete_run() -> (RunRecord, Vec<UsageRecord>, Vec<JobRecord>) {
    let run = run(vec![attempt(
        1,
        &[
            ("job-build-1", JobPurpose::Build),
            ("job-verify-1", JobPurpose::Verification),
        ],
    )]);
    let mut subscription = fact("req-0002", Some(1), None, Some(41_250));
    subscription.request_class = Some(RequestClass::Subagent);
    let usage = vec![
        fact("req-0001", Some(1), Some(182_400), Some(182_400)),
        subscription,
    ];
    let jobs = vec![
        job("job-build-1", JobState::Passed, Some(0), None, Some(9_600)),
        job("job-verify-1", JobState::Passed, Some(0), None, Some(4_800)),
    ];
    (run, usage, jobs)
}

/// The complete run, passed and then rejected: the receiver wants a test
/// for the retry budget before accepting.
pub fn rejected_run() -> (RunRecord, Vec<UsageRecord>, Vec<JobRecord>) {
    let (mut run, usage, jobs) = complete_run();
    run.disposition = Some(rejected(
        RejectionReason::NeedsRevision,
        Some("Add a test for the retry budget, then resubmit."),
    ));
    (run, usage, jobs)
}

/// A run still in progress whose cost is not all known, with every reason
/// for an unknown line:
///
/// - attempt 1 failed: a settled call, a call with no price (`not_priced`)
///   and a build the OOM killer stopped;
/// - attempt 2 retried: no usage fact names it (`no_usage_fact`), its build
///   passed with no rate (`not_rated`) and its verification job has no
///   receipt (`no_job_receipt`);
/// - attempt 3 is running: a call at its list price and a verification job
///   that has not ended (`pending`);
/// - a planning call under no attempt is an orphan.
///
/// Not verified and not decided.
pub fn incomplete_run() -> (RunRecord, Vec<UsageRecord>, Vec<JobRecord>) {
    let mut first = attempt(1, &[("job-build-1", JobPurpose::Build)]);
    first.state = AttemptState::Failed;
    let second = attempt(
        2,
        &[
            ("job-build-2", JobPurpose::Build),
            ("job-verify-2", JobPurpose::Verification),
        ],
    );
    let mut third = attempt(3, &[("job-verify-3", JobPurpose::Verification)]);
    third.state = AttemptState::Running;
    let mut run = run(vec![first, second, third]);
    run.candidate_revision = None;
    run.verdict = None;
    run.disposition = None;

    let mut unpriced = fact("req-0012", Some(1), None, None);
    unpriced.model = None;
    unpriced.tokens = Usage::default();
    let mut planning = fact("req-0001", None, Some(12_000), Some(12_000));
    planning.request_class = Some(RequestClass::Workflow);
    let usage = vec![
        fact("req-0011", Some(1), Some(96_000), Some(96_000)),
        unpriced,
        fact("req-0031", Some(3), None, Some(20_500)),
        planning,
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
    (run, usage, jobs)
}
