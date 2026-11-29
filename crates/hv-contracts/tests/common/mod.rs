//! Fixtures for the `rocket.app/1` tests: one value per message kind.
//!
//! The pool and model names (`claude`, `fable`) are illustrative fixture
//! values (PRD section 10.1, class 5), not defaults of anything.
#![allow(dead_code)]

use hv_contracts::conversation::rocket_app::*;
use hv_contracts::eval::{Disposition, Outcome, RejectCategory, RejectReason};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::ports::checkout::GitObjectId;
use hv_contracts::ports::execution::ExecutorId;
use hv_contracts::ports::execution::handoff::{
    ClaimRequest, ClaimWait, ExecutionFence, Report, ReportObservation,
};
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::store::OwnerEpoch;
use hv_contracts::ports::work::wire::{
    AttemptSpecRequest, WorkAdmitRequest, WorkBeginRunAttemptRequest, WorkCommissionViewRequest,
    WorkControlRequest, WorkExecutionClaimRequest, WorkExecutionReportRequest, WorkLookupRequest,
    WorkOfferVerificationRequest, WorkProposeRequest, WorkRecordDispositionRequest,
    WorkRecordInferenceRequest, WorkScopeRequest, WorkStatusRequest, WorkSubmitRequest,
    WorkVerdictRequest, WorkspaceEnrollRequest,
};
use hv_contracts::ports::work::{
    AcceptanceContract, AttemptControl, AttemptId, CandidateRef, CommissionAdmission, CommissionId,
    TaskSpec,
};
use hv_contracts::workspace::WorkspaceEnrollment;

/// CONVERSATION_BODY_MAX_BYTES fixture, HC-3 item 4.
pub const BODY_MAX: usize = 1_032_192; // CONVERSATION_BODY_MAX_BYTES fixture, HC-3 item 4
/// A small bound for fast boundary tests.
pub const SMALL_MAX: usize = 4096;

/// A fixed start time: 8 November 2026, 14:01 UTC.
pub const T0: u64 = 1_762_610_460_000;

pub fn name(text: &str) -> Name {
    Name::new(text).expect("fixture name")
}

pub fn id(text: &str) -> Id {
    Id::new(text).expect("fixture id")
}

pub fn label(text: &str) -> Label {
    Label::new(text).expect("fixture label")
}

pub fn short(text: &str) -> ShortText {
    ShortText::new(text).expect("fixture text")
}

pub fn content(text: &str) -> Content {
    Content::new(text).expect("fixture content")
}

pub fn names(texts: &[&str]) -> BoundedVec<Name, LIST_MAX> {
    BoundedVec::new(texts.iter().map(|text| name(text)).collect()).expect("fixture names")
}

pub fn op(n: u8) -> OperationId {
    OperationId::new(&format!("018f6b1e-7c3a-7d4e-9f00-0000000000{n:02x}"))
        .expect("fixture operation id")
}

pub fn thread_id() -> ThreadId {
    ThreadId(id("t-1"))
}

pub fn turn_id() -> TurnId {
    TurnId(id("turn-1"))
}

pub fn item_id(n: u32) -> ItemId {
    ItemId(id(&format!("i-{n}")))
}

pub fn request_id(n: u32) -> RequestId {
    RequestId(id(&format!("req-{n}")))
}

pub fn cursor(n: u32) -> Cursor {
    Cursor(Opaque::new(&format!("c-{n}")).expect("fixture cursor"))
}

pub fn model() -> ModelRef {
    ModelRef {
        pool: name("claude"),
        model: name("fable"),
        effort: Some(name("high")),
    }
}

pub fn thread() -> Thread {
    Thread {
        id: thread_id(),
        revision: Revision(2),
        generation: Generation(1),
        title: Some(label("Rocket start")),
        model: Some(model()),
        effort: Some(name("high")),
        role: None,
        created_at_unix_ms: T0,
        head: Some(item_id(8)),
        active_turn: None,
        archived_at_unix_ms: None,
        custom_name: Some(label("pool selector")),
        lineage: None,
    }
}

pub fn bare_thread() -> Thread {
    Thread {
        id: ThreadId(id("t-2")),
        revision: Revision(1),
        generation: Generation(1),
        title: None,
        model: None,
        effort: None,
        role: None,
        created_at_unix_ms: T0,
        head: None,
        active_turn: None,
        archived_at_unix_ms: None,
        custom_name: None,
        lineage: None,
    }
}

/// A thread forked from [`thread`] at item 6, then archived.
pub fn forked_thread() -> Thread {
    Thread {
        id: ThreadId(id("t-3")),
        revision: Revision(3),
        title: Some(label("Rocket start, fork")),
        head: Some(item_id(6)),
        archived_at_unix_ms: Some(T0 + 9_000),
        custom_name: None,
        lineage: Some(Lineage {
            parent: thread_id(),
            fork_item: item_id(6),
            parent_writer_epoch: 4,
        }),
        ..thread()
    }
}

pub fn success() -> TurnOutcome {
    TurnOutcome {
        execution: Execution::Completed,
        validation: Validation::NotRequired,
        durability: Durability::Durable,
        delivery: Delivery::Complete,
        effects: Effects::Settled,
        reason: None,
    }
}

pub fn turn_running() -> Turn {
    Turn {
        id: turn_id(),
        thread: thread_id(),
        generation: Generation(1),
        state: TurnState::Running,
        started_at_unix_ms: T0,
        completed_at_unix_ms: None,
        outcome: None,
    }
}

pub fn turn_completed() -> Turn {
    Turn {
        state: TurnState::Completed,
        completed_at_unix_ms: Some(T0 + 4_200),
        outcome: Some(success()),
        ..turn_running()
    }
}

pub fn turn_interrupted() -> Turn {
    Turn {
        state: TurnState::Interrupted,
        completed_at_unix_ms: Some(T0 + 900),
        outcome: Some(TurnOutcome {
            execution: Execution::Interrupted,
            validation: Validation::NotRequired,
            durability: Durability::Durable,
            delivery: Delivery::Partial,
            effects: Effects::Unresolved,
            reason: Some(name("stream_interrupted")),
        }),
        ..turn_running()
    }
}

/// Usage reported for a model-produced item: the cache-write count is
/// unknown, never zero.
pub fn usage() -> ItemUsage {
    ItemUsage {
        tokens: TokenUsage {
            input_tokens: Some(1_200),
            output_tokens: Some(340),
            cache_read_tokens: Some(9_800),
            cache_write_tokens: None,
            reasoning_tokens: Some(120),
        },
        request_id: Some(id("req_0193")),
        turn_key: Some(id("tk-1")),
    }
}

/// The action ids the presentation declaration offers for `kind`: every
/// fixture item offers exactly those.
pub fn actions(kind: ItemKind) -> BoundedVec<ActionId, LIST_MAX> {
    presentation()
        .declaration(kind)
        .expect("every kind is declared")
        .actions
        .clone()
}

/// The request class of the call that produced an item of this body; `None`
/// for items no model produced.
fn produced_by(body: &ItemBody) -> Option<RequestClass> {
    match body {
        ItemBody::Reasoning(_)
        | ItemBody::Tool(_)
        | ItemBody::FileChange(_)
        | ItemBody::Message(MessageBody {
            role: MessageRole::Assistant,
            ..
        }) => Some(RequestClass::Main),
        ItemBody::Agent(_) => Some(RequestClass::Subagent),
        ItemBody::Compaction(_) => Some(RequestClass::Compaction),
        ItemBody::Plan(_) => Some(RequestClass::Workflow),
        _ => None,
    }
}

pub fn item(n: u32, status: ItemStatus, body: ItemBody) -> Item {
    let request_class = produced_by(&body);
    let produced_by_model = request_class.is_some();
    Item {
        id: item_id(n),
        thread: thread_id(),
        turn: turn_id(),
        parent: if n == 1 { None } else { Some(item_id(n - 1)) },
        engine: Engine::Native,
        requested_model: produced_by_model.then(model),
        served_model: (produced_by_model && status.is_terminal()).then(model),
        request_class,
        usage: (produced_by_model && status.is_terminal()).then(usage),
        started_at_unix_ms: T0 + u64::from(n) * 100,
        completed_at_unix_ms: status.is_terminal().then_some(T0 + u64::from(n) * 100 + 50),
        status,
        actions: actions(body.kind()),
        body,
        stretch_summary: None,
    }
}

pub fn message(role: MessageRole, text: Option<&str>) -> ItemBody {
    ItemBody::Message(MessageBody {
        controls: None,
        role,
        text: text.map(content),
        truncated: false,
        attachments: Default::default(),
        part: None,
    })
}

pub fn reasoning(form: ReasoningForm) -> ItemBody {
    let opaque = form == ReasoningForm::Opaque;
    ItemBody::Reasoning(ReasoningBody {
        form,
        origin: ReasoningOrigin {
            provider: name("anthropic"),
            model: name("fable"),
            engine: Engine::Native,
        },
        text: if opaque {
            None
        } else {
            Some(content("Read select.rs first.\nThen the tests."))
        },
        opaque_bytes: opaque.then_some(3100),
        reasoning_scope: opaque.then(|| name("scope-1")),
    })
}

pub fn labels<const MAX: usize>(texts: &[&str]) -> BoundedVec<Label, MAX> {
    BoundedVec::new(texts.iter().map(|text| label(text)).collect()).expect("fixture labels")
}

/// Content of `bytes` bytes held by reference, with `inline` as its first
/// chunk.
pub fn content_ref(kind: BodyKind, part: PagePart, bytes: u64, inline: Option<&str>) -> ContentRef {
    ContentRef::new(kind, part, bytes, None, inline.map(content)).expect("fixture content ref")
}

/// The test summary as a two-row table whose third row is paged.
pub fn test_table() -> TableBody {
    TableBody::new(
        labels(&["suite", "passed", "failed"]),
        BoundedVec::new(vec![
            labels(&["select", "14", "0"]),
            labels(&["window", "6", "0"]),
        ])
        .expect("rows"),
        Some(content_ref(
            BodyKind::Table,
            PagePart::Structured,
            48,
            Some("monitor\t3\t0"),
        )),
    )
    .expect("fixture table")
}

pub fn tool() -> ItemBody {
    ItemBody::Tool(ToolBody {
        tool: name("shell"),
        summary: label("cargo test -p pool select::"),
        call_id: id("call-1"),
        output: Some(content("14 passed, 0 failed")),
        exit_code: Some(0),
        duration_ms: Some(4_200),
        truncated: false,
        attempt: Some(id("attempt-1")),
        mcp_outcome: None,
        structured: Some(test_table()),
        attempt_owner: Some(AttemptOwner::Throttle),
        origin: None,
        operation: None,
        admitted_by: None,
        refusal: None,
        target: None,
        refused_by: None,
        mention: None,
    })
}

pub fn failed_tool() -> ItemBody {
    ItemBody::Tool(ToolBody {
        tool: name("linear.search"),
        summary: label("search team:Platform"),
        call_id: id("call-2"),
        output: None,
        exit_code: Some(-1),
        duration_ms: None,
        truncated: true,
        attempt: None,
        mcp_outcome: Some(McpCallOutcome::ToolError),
        structured: None,
        attempt_owner: None,
        origin: None,
        operation: None,
        admitted_by: None,
        refusal: None,
        target: None,
        refused_by: None,
        mention: None,
    })
}

pub fn file_change() -> ItemBody {
    ItemBody::FileChange(FileChangeBody {
        path: label("src/pool/select.rs"),
        added: 14,
        removed: 3,
        diff: Some(content("@@ -1,3 +1,14 @@\n-old\n+new")),
        truncated: false,
    })
}

/// The operation server request `n` decides.
pub fn request_op(n: u32) -> OperationId {
    op(0x20 + n as u8)
}

/// The approval item of server request `n` is item `7 + n`.
pub fn approval_item_id(n: u32) -> ItemId {
    item_id(7 + n)
}

/// The approval item body of server request `n` of kind `kind`.
pub fn approval_of(n: u32, kind: ApprovalKind, decision: Option<ApprovalDecision>) -> ItemBody {
    ItemBody::Approval(ApprovalBody {
        cwd: None,
        worktree: None,
        sandbox: None,
        withdrawn: None,
        policy: None,
        effect_digest: None,
        always: None,
        request: request_id(n),
        operation_id: request_op(n),
        revision: Revision(1),
        generation: Generation(1),
        kind,
        summary: label("cargo test -p pool select::"),
        risk_flags: BoundedVec::new(vec![RiskFlag::Network]).expect("flags"),
        decision,
        all_tools: None,
        summary_cut: None,
        answered_via: None,
    })
}

pub fn approval(decision: Option<ApprovalDecision>) -> ItemBody {
    approval_of(1, ApprovalKind::Command, decision)
}

pub fn error_item() -> ItemBody {
    ItemBody::Error(ErrorBody {
        unresolved: None,
        inference_refusal: None,
        effect_change: None,
        declined: None,
        code: name("pool_refused"),
        message: short("codex refused: 5h window full until 16:00 UTC"),
        detail: None,
    })
}

/// A git object id fixture: 40 hex digits of `nibble`.
pub fn commit(nibble: char) -> GitObjectId {
    GitObjectId::parse(&nibble.to_string().repeat(40)).expect("fixture commit")
}

/// The producer every fixture card names: the agent's principal, a lane
/// agent of the fixture organization (illustrative fixture values).
pub fn producer() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::LaneAgent, "@desk.rocket", "org-hyper").expect("producer")
}

/// The receiver every fixture card names unless a test says otherwise: a
/// person of the same organization.
pub fn receiver() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::Person, "usr-host", "org-hyper").expect("receiver")
}

/// The Result card of Work operation 0x40 with `verdict`: a candidate ref,
/// two evidence lines, one limitation, a known cost, a paged diff, the
/// producer and the receiver.
pub fn result_request(verdict: VerdictSummary) -> ResultRequest {
    ResultRequest {
        work_operation_id: op(0x40),
        candidate: Candidate {
            reference: label("refs/hyper/select-window"),
            digest: commit('c'),
            base: commit('b'),
        },
        verdict,
        evidence: BoundedVec::new(vec![
            EvidenceLine {
                label: label("cargo test -p pool: 14 passed, 0 failed"),
                digest: Some(digest('e')),
            },
            EvidenceLine {
                label: label("verifier: an evaluator other than the producer"),
                digest: None,
            },
        ])
        .expect("evidence"),
        limitations: labels(&["The 7-day window is checked on fixtures only."]),
        cost: ResultCost::Known {
            line: label("$0.42 over 2 attempts"),
        },
        diff: Some(content_ref(
            BodyKind::DiffRef,
            PagePart::Content,
            2048,
            Some("@@ fn choose(pool: &Pool, role: Role) -> Engine"),
        )),
        producer: producer(),
        receiver: Some(receiver()),
        commission: None,
        task: None,
        instructions: None,
        elapsed_ms: None,
    }
}

/// A passing verdict with its record.
pub fn pass() -> VerdictSummary {
    VerdictSummary::verified(Outcome::Pass, Some(digest('f')))
}

/// A reject answer with `category` and no text.
pub fn reject(category: RejectCategory) -> ResultAnswer {
    ResultAnswer::Reject {
        reason: RejectReason {
            category,
            text: None,
        },
    }
}

/// The Result card item body of server request `n`.
pub fn result_card(n: u32, decision: Option<ResultAnswer>) -> ItemBody {
    ItemBody::Result(ResultCard {
        request: request_id(n),
        operation_id: request_op(n),
        revision: Revision(1),
        generation: Generation(1),
        result: Box::new(result_request(pass())),
        decision,
        recorded: None,
    })
}

/// The draft terms of a `/hypercode` commission (S15): the recipe pinned at
/// settings revision 17, the workspace not checked, no instant yet.
pub fn commission_terms() -> CommissionTerms {
    CommissionTerms {
        objective: short("Fix the anchor parser so select:: keeps nested anchors."),
        source: CommissionSource {
            repository: None,
            base: Some(commit('3')),
            dirty: None,
        },
        recipe: CommissionRecipe::pinned(
            name("rust-node"),
            BoundedVec::new(vec![short("scripts/check.sh"), short("--fast")]).expect("argv"),
            Some(17),
        ),
        deadline: hv_contracts::ports::work::CommissionDeadline {
            minutes: std::num::NonZeroU32::new(2880).expect("minutes"),
        },
        deadline_at_unix_ms: None,
    }
}

/// A commission id fixture.
pub fn commission_id(text: &str) -> hv_contracts::ports::work::CommissionId {
    hv_contracts::ports::work::CommissionId::new(text).expect("a commission id")
}

/// The commission card item body of server request `n` in `state`.
pub fn commission_card(n: u32, state: CommissionState) -> ItemBody {
    let mut commission = commission_terms();
    if !matches!(state, CommissionState::Draft {}) {
        commission.deadline_at_unix_ms = Some(T0 + 2880 * 60_000);
    }
    ItemBody::Commission(CommissionCard {
        request: request_id(n),
        operation_id: request_op(n),
        revision: Revision(1),
        generation: Generation(1),
        commission: Box::new(commission),
        state,
    })
}

/// A digest fixture: `sha256:` and 64 hex digits of `nibble`.
pub fn digest(nibble: char) -> Digest {
    Digest::new(&format!("sha256:{}", nibble.to_string().repeat(64))).expect("fixture digest")
}

pub fn agent_id() -> AgentId {
    AgentId(id("agent-1"))
}

pub fn run_id() -> RunId {
    RunId(id("run-1"))
}

/// An inline terminal block that exited 0, its ANSI output by reference.
pub fn pty_block() -> ItemBody {
    ItemBody::PtyBlock(PtyBlockBody {
        command: label("cargo build -p pool"),
        cwd: Some(label("/workspace/pool")),
        shell_session: id("shell-1"),
        owner_state: BackgroundOwnerState::Completed,
        exit_code: Some(0),
        duration_ms: Some(31_000),
        cols: Some(120),
        rows: Some(40),
        background: false,
        monitor: None,
        ansi: Some(content_ref(
            BodyKind::AnsiRef,
            PagePart::Ansi,
            9_000,
            Some("   Compiling pool v0.1.0"),
        )),
        to_context: name("summary"),
    })
}

/// A delegated reviewer's card in owner state `state`.
pub fn agent_card(state: BackgroundOwnerState) -> AgentCard {
    let settled = state != BackgroundOwnerState::Running;
    AgentCard {
        agent: agent_id(),
        parent_thread: thread_id(),
        thread: Some(ThreadId(id("t-child-1"))),
        role: name("review"),
        consequence: ConsequenceClass::V,
        task_class: Some(name("review.diff")),
        engine: Engine::Native,
        requested_model: Some(model()),
        served_model: settled.then(model),
        isolation: Isolation::Worktree,
        budget_tokens: Some(200_000),
        owner_state: state,
        started_at_unix_ms: T0 + 1_000,
        completed_at_unix_ms: settled.then_some(T0 + 61_000),
        completion: (state == BackgroundOwnerState::Completed).then(|| item_id(24)),
        rationale: Some(short("Independent review of the select diff.")),
        attempts: 1,
    }
}

/// Stage 2 of run 1, running under its verifier.
pub fn workflow_stage_body() -> WorkflowStageBody {
    WorkflowStageBody {
        run: run_id(),
        ordinal: 2,
        name: label("Implement the window selector"),
        consequence: ConsequenceClass::D3,
        task_class: Some(name("implement.rust")),
        role: Some(name("implement")),
        candidate: Some(model()),
        state: StageState::Verifying,
        prerequisites: BoundedVec::new(vec![1]).expect("prerequisites"),
        verifier: Some(label("cargo test -p pool")),
        receipt: Some(id("receipt-2")),
        reasoning_digest: Some(short("The 7-day window needs no new index.")),
        agent: Some(agent_id()),
    }
}

/// A proposed plan of two stages.
pub fn plan_body() -> PlanBody {
    PlanBody {
        run: None,
        revision: Revision(1),
        goal: short("Make pool selection use the 7-day window"),
        estimate_low_turns: Some(4),
        estimate_high_turns: Some(9),
        confidence: Some(name("medium")),
        stages: BoundedVec::new(vec![
            PlanStage {
                ordinal: 1,
                name: label("Map the selector"),
                consequence: ConsequenceClass::D1,
                candidate: Some(model()),
                receipt_reason: Some(short("Read-only survey.")),
                rejected: BoundedVec::empty(),
            },
            PlanStage {
                ordinal: 2,
                name: label("Implement the window selector"),
                consequence: ConsequenceClass::D3,
                candidate: Some(model()),
                receipt_reason: None,
                rejected: BoundedVec::new(vec![ModelRef {
                    pool: name("codex"),
                    model: name("gpt-6"),
                    effort: None,
                }])
                .expect("rejected"),
            },
        ])
        .expect("stages"),
        alternatives: labels(&["leaner: one stage", "thorough: add a benchmark stage"]),
        risks: BoundedVec::new(vec![short("The window boundary is untested.")]).expect("risks"),
        script_path: None,
    }
}

pub fn checkpoint() -> ItemBody {
    ItemBody::Checkpoint(CheckpointBody {
        reason: CheckpointReason::TurnStart,
        snapshot: Some(digest('a')),
        head: item_id(1),
    })
}

pub fn compaction() -> ItemBody {
    ItemBody::Compaction(CompactionBody {
        reason: CompactionReason::Threshold,
        supersedes_from: item_id(2),
        supersedes_to: item_id(7),
        summary: content_ref(
            BodyKind::Markdown,
            PagePart::Summary,
            24,
            Some("Select now reads 7 days."),
        ),
        ledger: BoundedVec::new(vec![item_id(2)]).expect("ledger"),
        tokens_before: Some(48_000),
        tokens_after: Some(1_900),
        served_model: Some(model()),
    })
}

pub fn context_edit() -> ItemBody {
    ItemBody::ContextEdit(ContextEditBody {
        target: item_id(6),
        op: ContextEditOp::Replace,
        proposed_by: ContextEditor::You,
        approval: None,
        replacement: Some(content_ref(
            BodyKind::Markdown,
            PagePart::Replacement,
            31,
            Some("linear.search failed; skipped."),
        )),
        cache_cost_tokens: None,
        saving_tokens: Some(2_400),
    })
}

pub fn label_body() -> ItemBody {
    ItemBody::Label(LabelBody {
        target: item_id(7),
        label: label("first green build"),
    })
}

pub fn branch_summary() -> ItemBody {
    ItemBody::BranchSummary(BranchSummaryBody {
        left_head: item_id(11),
        entered_head: item_id(7),
        summary: content_ref(
            BodyKind::Markdown,
            PagePart::Summary,
            40,
            Some("Tried a cache; reverted it as too slow."),
        ),
        files_read: labels(&["src/pool/select.rs"]),
        files_changed: labels(&["src/pool/cache.rs"]),
    })
}

pub fn omission() -> ItemBody {
    ItemBody::Omission(OmissionBody {
        omitted: BoundedVec::new(vec![item_id(4)]).expect("omitted"),
        reason: OmissionReason::ModelChanged,
        from_model: Some(model()),
        to_model: Some(ModelRef {
            pool: name("codex"),
            model: name("gpt-6"),
            effort: Some(name("high")),
        }),
        lowered_to: name("summary"),
    })
}

/// An artifact whose save failed: `unsaved` keeps the tool's exit status.
pub fn artifact() -> ItemBody {
    ItemBody::Artifact(ArtifactBody {
        handle: id("artifact-1"),
        state: ArtifactState::Unsaved,
        path: None,
        mime_class: Some(name("text")),
        bytes: Some(52_000),
        digest: None,
        source: Some(item_id(6)),
        exit_code: Some(-1),
        content: None,
        title: None,
        mention: None,
    })
}

/// One item of every kind, form and role.
pub fn items_every_kind() -> Vec<Item> {
    vec![
        item(
            1,
            ItemStatus::Completed,
            message(MessageRole::You, Some("Make select faster")),
        ),
        item(2, ItemStatus::Completed, reasoning(ReasoningForm::Readable)),
        item(3, ItemStatus::Completed, reasoning(ReasoningForm::Summary)),
        item(4, ItemStatus::Completed, reasoning(ReasoningForm::Opaque)),
        item(5, ItemStatus::Completed, tool()),
        item(6, ItemStatus::Failed, failed_tool()),
        item(7, ItemStatus::Completed, file_change()),
        item(8, ItemStatus::AwaitingApproval, approval(None)),
        item(
            9,
            ItemStatus::Completed,
            approval_of(
                2,
                ApprovalKind::FileChange,
                Some(ApprovalDecision::AllowOnce),
            ),
        ),
        item(10, ItemStatus::Failed, error_item()),
        item(
            11,
            ItemStatus::Running,
            message(MessageRole::Assistant, None),
        ),
        item(
            12,
            ItemStatus::Completed,
            message(MessageRole::System, Some("input requested")),
        ),
        item(13, ItemStatus::Completed, pty_block()),
        item(
            14,
            ItemStatus::Running,
            ItemBody::Agent(agent_card(BackgroundOwnerState::Running)),
        ),
        item(
            15,
            ItemStatus::Running,
            ItemBody::WorkflowStage(workflow_stage_body()),
        ),
        item(16, ItemStatus::AwaitingInput, ItemBody::Plan(plan_body())),
        item(17, ItemStatus::Completed, checkpoint()),
        item(18, ItemStatus::Completed, compaction()),
        item(19, ItemStatus::Completed, context_edit()),
        item(20, ItemStatus::Completed, label_body()),
        item(21, ItemStatus::Completed, branch_summary()),
        item(22, ItemStatus::Completed, omission()),
        item(23, ItemStatus::Failed, artifact()),
        item(24, ItemStatus::AwaitingApproval, result_card(6, None)),
        // The commission card (S15) in its three states; the draft is the
        // `work/commission` server request's item.
        item(
            25,
            ItemStatus::AwaitingApproval,
            commission_card(7, CommissionState::Draft {}),
        ),
        item(
            26,
            ItemStatus::Completed,
            commission_card(
                7,
                CommissionState::Commissioned {
                    commission: commission_id("c-7f3a2"),
                },
            ),
        ),
        item(
            27,
            ItemStatus::Completed,
            commission_card(
                7,
                CommissionState::Superseded {
                    commission: commission_id("c-7f3a2"),
                    by: commission_id("c-8b1d4"),
                },
            ),
        ),
        // The inline explainer (VIBE-3726, record word 7).
        item(
            28,
            ItemStatus::Completed,
            ItemBody::Explainer(ExplainerBody {
                title: label("How the cache works"),
                markup: content("<p>The <b>cache</b> keeps the last read.</p>"),
                text_fallback: content("The cache keeps the last read."),
                height_max: 400,
            }),
        ),
    ]
}

fn server_request(n: u32, payload: ServerRequestPayload) -> ServerRequest {
    let decision = match n {
        // A command with every decision field: it expires to `deny`.
        1 => DecisionFields {
            recommended: Some(name("allow_once")),
            effect: Some(label("runs a command · network")),
            blocks: Some(label("turn turn-1")),
            undoable: Some(false),
            expires_at_unix_ms: Some(T0 + 600_000),
            fallback: Some(name("deny")),
        },
        // A question whose recommended choice is the second.
        4 => DecisionFields {
            recommended: Some(name("1")),
            ..DecisionFields::default()
        },
        _ => DecisionFields::default(),
    };
    ServerRequest {
        request: request_id(n),
        operation_id: request_op(n),
        revision: Revision(1),
        thread: thread_id(),
        turn: turn_id(),
        item: approval_item_id(n),
        generation: Generation(1),
        opened_at_unix_ms: T0 + 800,
        decision,
        payload,
        offered: None,
    }
}

/// One server request of every kind.
pub fn server_requests() -> Vec<ServerRequest> {
    vec![
        server_request(
            1,
            ServerRequestPayload::ApprovalCommand(ApprovalCommand {
                command: label("cargo test -p pool select::"),
                cwd: Some(label("/workspace/pool")),
                risk_flags: BoundedVec::new(vec![RiskFlag::Network]).expect("flags"),
                tool: name("shell"),
            }),
        ),
        server_request(
            2,
            ServerRequestPayload::ApprovalFileChange(ApprovalFileChange {
                path: label("src/pool/select.rs"),
                paths: BoundedVec::new(vec![label("src/pool/select.rs")]).expect("paths"),
                preview: true,
                added: 14,
                removed: 3,
                risk_flags: BoundedVec::empty(),
            }),
        ),
        server_request(
            3,
            ServerRequestPayload::ApprovalPermissions(ApprovalPermissions {
                tool: name("web_fetch"),
                specifier: None,
                reason: short("The plan reads the crate docs."),
            }),
        ),
        server_request(
            4,
            ServerRequestPayload::InputRequest(InputRequest {
                question: short("Which pool?"),
                options: BoundedVec::new(vec![label("claude"), label("codex")]).expect("options"),
                free_text: true,
            }),
        ),
        server_request(
            5,
            ServerRequestPayload::McpElicitation(McpElicitation {
                server: name("linear"),
                message: short("Pick a team"),
                fields: BoundedVec::new(vec![ElicitationField {
                    name: name("team"),
                    label: label("Team"),
                    required: true,
                    secret: false,
                }])
                .expect("fields"),
            }),
        ),
        {
            // The result's card is the last item of `items_every_kind`.
            let card = Box::new(result_request(pass()));
            let mut result = server_request(6, ServerRequestPayload::Result(card));
            result.item = item_id(24);
            result
        },
        {
            // The commission's draft card is item 25 of `items_every_kind`.
            let mut draft = server_request(
                7,
                ServerRequestPayload::Commission(Box::new(commission_terms())),
            );
            draft.item = item_id(25);
            draft
        },
    ]
}

pub fn answer(n: u32, body: AnswerBody) -> Answer {
    Answer {
        answered_via: None,
        request: request_id(n),
        revision: Revision(1),
        operation_id: op(10 + n as u8),
        expected_generation: Generation(1),
        body,
    }
}

/// The disposition of `turn/queue` operation 6.
pub fn queued_view() -> InputDispositionView {
    InputDispositionView {
        operation_id: op(6),
        method: MethodName::TurnQueue,
        disposition: InboxDisposition::Queued,
        cancel_reason: None,
        item: None,
        committed_at_unix_ms: None,
    }
}

/// The disposition of a steer that was absorbed into the running turn.
pub fn absorbed_view() -> InputDispositionView {
    InputDispositionView {
        operation_id: op(3),
        method: MethodName::TurnSteer,
        disposition: InboxDisposition::Absorbed,
        cancel_reason: None,
        item: Some(item_id(12)),
        committed_at_unix_ms: Some(T0 + 2_400),
    }
}

/// One real request for every Work method, used by the wire and bridge tests.
pub fn work_requests() -> Vec<Params> {
    let session = NativeSessionId::parse("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA").expect("session");
    let scope = || WorkScopeRequest {
        session: session.clone(),
    };
    let commission = || CommissionId::new("commission-fixture").expect("commission");
    let attempt = || AttemptId("attempt-fixture".to_owned());
    let operation = |n: u8| op(30 + n);
    let principal =
        PrincipalRef::new(PrincipalKind::Person, "fixture-user", "fixture-org").expect("principal");
    let admission = CommissionAdmission {
        operation_id: operation(1),
        spec: TaskSpec {
            repository: Some(id("repo-fixture")),
            base: Some(GitObjectId::parse(&"b".repeat(40)).expect("base")),
            outcome: "verify Work routing".to_owned(),
            description: "verify Work routing".to_owned(),
            allowed_effects: vec!["read".to_owned()],
            acceptance: AcceptanceContract {
                check: None,
                criteria: vec!["the Work grant is explicit".to_owned()],
                verifier: principal.clone(),
                receiver: principal.clone(),
                decision_timeout_ms: None,
            },
            plan: None,
            budget: None,
            deadline: None,
            recipe_pin: None,
            deadline_at_unix_ms: None,
            project: None,
        },
        revision_of: None,
    };
    let candidate = CandidateRef {
        attempt: attempt(),
        digest: GitObjectId::parse(&"a".repeat(40)).expect("candidate digest"),
        candidate_ref: hv_contracts::eval::CandidateRef::parse("refs/heads/candidate")
            .expect("candidate ref"),
    };
    let submit = AttemptSpecRequest {
        operation_id: operation(2),
        session: session.clone(),
        generation: Generation(1),
        thread: id("thread-fixture"),
        turn: id("turn-fixture"),
        call_id: "call-fixture".to_owned(),
        tool: "read".to_owned(),
        command: "cat README.md".to_owned(),
        cwd: Some("/workspace".to_owned()),
        descriptor: None,
        payload: None,
        footprint: None,
        arguments_digest: None,
        context: None,
        env_refs: Vec::new(),
        credential_refs: Vec::new(),
        effect_digest: None,
        approval: None,
        policy_revision: None,
        inline_output_max_bytes: Some(1024),
    };
    let enrollment: WorkspaceEnrollment =
        serde_json::from_str(include_str!("../fixtures/workspace/enrollment.json"))
            .expect("workspace enrollment fixture");
    vec![
        Params::WorkLookup(WorkLookupRequest {
            scope: scope(),
            operation: operation(3),
        }),
        Params::WorkCommissionView(WorkCommissionViewRequest {
            scope: scope(),
            commission: commission(),
        }),
        Params::WorkStatus(WorkStatusRequest { attempt: attempt() }),
        Params::WorkVerdict(WorkVerdictRequest {
            scope: scope(),
            commission: commission(),
        }),
        Params::WorkOfferVerification(WorkOfferVerificationRequest {
            scope: scope(),
            commission: commission(),
            candidate: candidate.digest.clone(),
        }),
        Params::WorkPropose(WorkProposeRequest {
            scope: scope(),
            commission: commission(),
            candidate,
        }),
        Params::WorkAdmit(Box::new(WorkAdmitRequest {
            scope: scope(),
            admission,
        })),
        Params::WorkSubmit(Box::new(WorkSubmitRequest { spec: submit })),
        Params::WorkControl(WorkControlRequest {
            attempt: attempt(),
            control: AttemptControl::Cancel,
        }),
        Params::WorkRecordDisposition(WorkRecordDispositionRequest {
            scope: scope(),
            commission: commission(),
            operation: operation(4),
            disposition: Disposition::Accepted {
                receiver: principal,
                candidate: GitObjectId::parse(&"c".repeat(40)).expect("candidate"),
                answered_via: None,
            },
        }),
        Params::WorkRecordInference(WorkRecordInferenceRequest {
            scope: scope(),
            commission: commission(),
            operation: operation(5),
        }),
        Params::WorkBeginRunAttempt(WorkBeginRunAttemptRequest {
            scope: scope(),
            commission: commission(),
            operation: operation(6),
        }),
        Params::WorkExecutionClaim(WorkExecutionClaimRequest {
            request: ClaimRequest {
                executor_id: executor(),
                owner_epoch: OwnerEpoch::FIRST,
                cursor: None,
                max_attempts: hv_contracts::ident::Limit::new(8).unwrap(),
                wait_ms: ClaimWait::new(0).unwrap(),
            },
        }),
        Params::WorkExecutionReport(Box::new(WorkExecutionReportRequest {
            report: Report {
                attempt_id: AttemptId("attempt-1".to_owned()),
                fence: ExecutionFence {
                    owner_epoch: OwnerEpoch::FIRST,
                    executor_id: executor(),
                    dispatch_generation: hv_contracts::ident::Generation(1),
                },
                seq: 1,
                observation: ReportObservation::NotHeld {},
            },
        })),
        Params::WorkspaceEnroll(WorkspaceEnrollRequest { enrollment }),
    ]
}

/// The executor ledger id the execution hand-over fixtures name.
fn executor() -> ExecutorId {
    ExecutorId::new("session-ledger-1").unwrap()
}

/// The client methods added after the first cut, one request each.
pub fn added_requests() -> Vec<Params> {
    let requests = vec![
        Params::ThreadFork(ThreadForkParams {
            operation_id: op(5),
            thread: thread_id(),
            at: item_id(7),
            expected_revision: Revision(2),
            expected_generation: Generation(1),
            title: Some(label("Rocket start, fork")),
            custom_name: None,
        }),
        Params::ThreadList(ThreadListParams {
            after: None,
            limit: PageLimit::new(50).expect("limit"),
            include_archived: true,
        }),
        Params::ThreadArchive(ThreadArchiveParams {
            operation_id: op(7),
            thread: ThreadId(id("t-3")),
            expected_revision: Revision(2),
            archive: true,
        }),
        Params::ThreadPageFrom(ThreadPageFromParams {
            thread: thread_id(),
            item: item_id(6),
            direction: PageDirection::Backward,
            scope: BranchScope::ActivePath,
            limit: PageLimit::new(20).expect("limit"),
        }),
        Params::ThreadUpdate(ThreadUpdateParams {
            operation_id: op(8),
            thread: thread_id(),
            expected_revision: Revision(2),
            model: Some(model()),
            effort: None,
            title: None,
            custom_name: None,
            clear_model: false,
            clear_effort: true,
        }),
        Params::TurnQueue(TurnStartParams {
            operation_id: op(6),
            thread: thread_id(),
            expected_revision: Revision(2),
            expected_generation: Generation(1),
            text: content("Then update the monitor golden"),
            model: None,
            effort: None,
        }),
        Params::InputStatus(InputStatusParams {
            operation_id: op(6),
        }),
        Params::ConnectionClose(ConnectionCloseParams {
            operation_id: op(12),
            mode: CloseMode::Drain,
        }),
        review_start(ReviewScope::Range {
            base: id("8a5dde1"),
            head: id("91ed149"),
        }),
        Params::AgentSpawn(AgentSpawnParams {
            operation_id: op(13),
            thread: thread_id(),
            expected_generation: Generation(1),
            role: name("review"),
            task: content("Review the select diff against its tests."),
            consequence: Some(ConsequenceClass::V),
            task_class: Some(name("review.diff")),
            model: Some(model()),
            engine: Some(Engine::Native),
            effort: Some(name("high")),
            isolation: Isolation::Worktree,
            budget_tokens: Some(200_000),
        }),
        Params::AgentSend(AgentSendParams {
            operation_id: op(14),
            agent: agent_id(),
            expected_generation: Generation(1),
            text: content("Check the window boundary too."),
        }),
        Params::AgentWait(AgentWaitParams {
            agent: agent_id(),
            bound_ms: 30_000,
        }),
        Params::AgentInterrupt(AgentInterruptParams {
            operation_id: op(15),
            agent: agent_id(),
            expected_generation: Generation(1),
        }),
        Params::AgentList(AgentListParams {
            thread: thread_id(),
            include_finished: true,
        }),
        workflow_start(WorkflowSource::Goal {
            text: short("Make pool selection use the 7-day window"),
            preset: Some(name("lean")),
        }),
        Params::WorkflowStatus(WorkflowStatusParams { run: run_id() }),
        Params::WorkflowResume(WorkflowResumeParams {
            operation_id: op(17),
            run: run_id(),
            expected_generation: Generation(1),
        }),
        Params::WorkflowCancel(WorkflowResumeParams {
            operation_id: op(18),
            run: run_id(),
            expected_generation: Generation(1),
        }),
        Params::WorkflowList(WorkflowListParams {
            thread: Some(thread_id()),
            after: None,
            limit: PageLimit::new(20).expect("limit"),
            include_finished: false,
        }),
        Params::WorkflowSave(WorkflowSaveParams {
            operation_id: op(19),
            run: run_id(),
            path: label("window-selector.ts"),
        }),
        Params::ModelList(ModelListParams {
            pool: None,
            include_unqualified: true,
        }),
        Params::ModelCapabilities(ModelCapabilitiesParams {
            model: ModelRef {
                effort: None,
                ..model()
            },
        }),
        Params::UsageRead(UsageReadParams {
            thread: thread_id(),
            view: UsageView::Turn,
            turn: Some(turn_id()),
        }),
        Params::SkillsList(ThreadScopeParams {
            thread: thread_id(),
        }),
        Params::McpStatus(ThreadScopeParams {
            thread: thread_id(),
        }),
        Params::HooksList(ThreadScopeParams {
            thread: thread_id(),
        }),
        Params::WorkspaceFiles(WorkspaceFilesParams {
            query_id: id("q-7"),
            query: Some(Text::new("note").expect("a query")),
            limit: PageLimit::new(20).expect("limit"),
            cursor: Some(Cursor::new("files:20").expect("a cursor")),
        }),
    ];
    requests
}

/// A `review/start` of `scope`.
pub fn review_start(scope: ReviewScope) -> Params {
    Params::ReviewStart(ReviewStartParams {
        operation_id: op(20),
        thread: thread_id(),
        expected_revision: Revision(2),
        expected_generation: Generation(1),
        scope,
        instructions: Some(short("Focus on the window boundary.")),
        model: None,
        effort: None,
    })
}

/// A `workflow/start` from `source`.
pub fn workflow_start(source: WorkflowSource) -> Params {
    Params::WorkflowStart(WorkflowStartParams {
        operation_id: op(16),
        thread: thread_id(),
        expected_generation: Generation(1),
        source,
        args: BoundedVec::empty(),
        plan_only: true,
    })
}

/// Requests for the review scopes and workflow sources the one request per
/// method does not take, so every tagged variant has a fixture.
pub fn variant_requests() -> Vec<Params> {
    vec![
        review_start(ReviewScope::Uncommitted {}),
        review_start(ReviewScope::Commit { sha: id("91ed149") }),
        review_start(ReviewScope::Paths {
            paths: labels(&["src/pool/select.rs"]),
        }),
        workflow_start(WorkflowSource::Script {
            path: label("window-selector.ts"),
        }),
        workflow_start(WorkflowSource::Template {
            name: name("fix-and-verify"),
        }),
        // C-23's `edit ‹words›` on an approval and S15's revise on a card.
        Params::RequestAnswer(answer(
            1,
            AnswerBody::Edit {
                instruction: short("use the fast suite"),
            },
        )),
        Params::RequestAnswer(answer(
            7,
            AnswerBody::Commission(CommissionAnswer::Revise {}),
        )),
    ]
}

/// Run 1 as Work reports it: running stage 2 of a two-stage plan.
pub fn workflow_run_view() -> WorkflowRunView {
    let mut first = workflow_stage_body();
    first.ordinal = 1;
    first.name = label("Map the selector");
    first.consequence = ConsequenceClass::D1;
    first.state = StageState::Completed;
    first.prerequisites = BoundedVec::empty();
    first.agent = None;
    WorkflowRunView {
        run: run_id(),
        thread: thread_id(),
        state: WorkflowRunState::Running,
        plan: Some(item_id(16)),
        plan_revision: Revision(1),
        stages: BoundedVec::new(vec![first, workflow_stage_body()]).expect("stages"),
        started_at_unix_ms: Some(T0 + 2_000),
        completed_at_unix_ms: None,
        outcome: None,
        lineage: None,
    }
}

/// A qualified catalog entry and an unqualified one.
pub fn model_entries() -> Vec<ModelEntry> {
    vec![
        ModelEntry {
            model: ModelRef {
                effort: None,
                ..model()
            },
            display: label("Fable"),
            provider: name("anthropic"),
            aliases: names(&["fable-latest"]),
            qualified: true,
            qualification: Some(id("qual-fable-1")),
            why_not: None,
            admitted: Some(true),
            pinned_by: Some(name("control")),
        },
        ModelEntry {
            model: ModelRef {
                pool: name("codex"),
                model: name("gpt-6"),
                effort: None,
            },
            display: label("GPT-6"),
            provider: name("openai"),
            aliases: BoundedVec::empty(),
            qualified: false,
            qualification: None,
            why_not: Some(short("no qualified model adapter")),
            admitted: None,
            pinned_by: None,
        },
    ]
}

pub fn model_capabilities() -> ModelCapabilities {
    ModelCapabilities {
        model: ModelRef {
            effort: None,
            ..model()
        },
        context_window: Some(1_000_000),
        max_output_tokens: None,
        reasoning_forms: BoundedVec::new(vec![ReasoningForm::Summary, ReasoningForm::Opaque])
            .expect("forms"),
        efforts: names(&["low", "medium", "high"]),
        wire_family: name("anthropic"),
        tools: true,
        vision: true,
        as_of_unix_ms: T0,
    }
}

/// A turn's usage with one unknown count: coverage is partial, and the
/// unknown cache-write count stays unknown, never zero.
/// A `turn_waiting` body: a team's concurrency limit refused the call, the
/// engine tries again in four seconds and gives up in 280 seconds. The
/// figures are illustrative fixture values, not defaults of anything.
pub fn turn_waiting() -> TurnWaiting {
    TurnWaiting {
        turn: turn_id(),
        cause: name("concurrency"),
        scope: name("team"),
        retry_in_ms: 4_000,
        gives_up_in_ms: 280_000,
    }
}

pub fn usage_report() -> UsageReport {
    UsageReport {
        thread: thread_id(),
        view: UsageView::Turn,
        coverage: Coverage::Partial,
        tokens: usage().tokens,
        by_class: BoundedVec::new(vec![
            ClassUsage {
                request_class: RequestClass::Main,
                calls: 3,
                tokens: usage().tokens,
            },
            ClassUsage {
                request_class: RequestClass::Title,
                calls: 1,
                tokens: TokenUsage {
                    input_tokens: Some(220),
                    output_tokens: Some(9),
                    cache_read_tokens: Some(0),
                    cache_write_tokens: Some(0),
                    reasoning_tokens: Some(0),
                },
            },
        ])
        .expect("classes"),
        context_used_tokens: Some(41_000),
        context_window: Some(1_000_000),
        cache_read_share_permille: None,
        as_of_unix_ms: T0 + 4_200,
        stale: false,
    }
}

/// The results of the client methods added after the first cut.
pub fn added_results() -> Vec<ResultBody> {
    vec![
        ResultBody::ThreadFork(ThreadForkResult {
            thread: forked_thread(),
            snapped_from: Some(item_id(7)),
        }),
        ResultBody::ThreadList(ThreadListResult {
            threads: BoundedVec::new(vec![
                ThreadSummary {
                    thread: thread(),
                    item_count: 12,
                    last_activity_unix_ms: T0 + 4_200,
                    open_requests: 1,
                    attention: ThreadAttention::NeedsApproval,
                    owner_state: None,
                },
                ThreadSummary {
                    thread: forked_thread(),
                    item_count: 6,
                    last_activity_unix_ms: T0 + 9_000,
                    open_requests: 0,
                    attention: ThreadAttention::None,
                    owner_state: Some(BackgroundOwnerState::Completed),
                },
            ])
            .expect("threads"),
            next: None,
        }),
        ResultBody::ThreadArchive(ThreadResult {
            thread: forked_thread(),
        }),
        ResultBody::ThreadPageFrom(ThreadReadResult {
            thread: thread(),
            items: BoundedVec::new(items_every_kind().into_iter().take(6).rev().collect())
                .expect("items"),
            next: None,
            turns: None,
        }),
        ResultBody::ThreadUpdate(ThreadResult {
            thread: Thread {
                revision: Revision(3),
                effort: None,
                ..thread()
            },
        }),
        ResultBody::TurnQueue(TurnQueueResult {
            view: queued_view(),
        }),
        ResultBody::InputStatus(absorbed_view()),
        ResultBody::ConnectionClose(ConnectionCloseResult {
            connection: ConnectionId(id("conn-a")),
            mode: CloseMode::Drain,
            queued: 1,
        }),
        ResultBody::ReviewStart(TurnResult {
            turn: turn_running(),
        }),
        ResultBody::AgentSpawn(AgentResult {
            agent: agent_card(BackgroundOwnerState::Running),
        }),
        ResultBody::AgentSend(AgentSendResult {
            agent: agent_id(),
            disposition: InboxDisposition::Delivered,
            item: Some(ItemId(id("i-child-4"))),
        }),
        ResultBody::AgentWait(AgentWaitResult {
            agent: agent_card(BackgroundOwnerState::Completed),
            settled: true,
        }),
        ResultBody::AgentInterrupt(AgentResult {
            agent: agent_card(BackgroundOwnerState::Stopped),
        }),
        ResultBody::AgentList(AgentListResult {
            agents: BoundedVec::new(vec![
                agent_card(BackgroundOwnerState::Running),
                agent_card(BackgroundOwnerState::Abandoned),
            ])
            .expect("agents"),
        }),
        ResultBody::WorkflowStart(WorkflowResult {
            run: WorkflowRunView {
                state: WorkflowRunState::Planned,
                stages: BoundedVec::empty(),
                started_at_unix_ms: None,
                ..workflow_run_view()
            },
        }),
        ResultBody::WorkflowStatus(WorkflowResult {
            run: workflow_run_view(),
        }),
        ResultBody::WorkflowResume(WorkflowResult {
            run: workflow_run_view(),
        }),
        ResultBody::WorkflowCancel(WorkflowResult {
            run: WorkflowRunView {
                state: WorkflowRunState::Cancelling,
                ..workflow_run_view()
            },
        }),
        ResultBody::WorkflowList(WorkflowListResult {
            runs: BoundedVec::new(vec![workflow_run_view()]).expect("runs"),
            next: None,
        }),
        ResultBody::WorkflowSave(WorkflowSaveResult {
            run: run_id(),
            path: label("window-selector.ts"),
            plan_revision: Revision(1),
            digest: digest('b'),
        }),
        ResultBody::ModelList(ModelListResult {
            models: BoundedVec::new(model_entries()).expect("models"),
            as_of_unix_ms: T0,
            source: name("throttle"),
        }),
        ResultBody::ModelCapabilities(model_capabilities()),
        ResultBody::UsageRead(usage_report()),
        ResultBody::WorkspaceFiles(WorkspaceFilesResult {
            query_id: id("q-7"),
            rows: BoundedVec::new(vec![
                WorkspacePath::new("note.txt").expect("a path"),
                WorkspacePath::new("docs/notes/old-note.txt").expect("a path"),
            ])
            .expect("rows"),
            next: None,
            partial: false,
        }),
        ResultBody::SkillsList(SkillsListResult {
            skills: BoundedVec::new(vec![SkillEntry {
                name: name("rust-review"),
                root: label(".rocket/skills"),
                digest: digest('c'),
                description: Some(short("Review Rust diffs.")),
                visible: true,
                enabled: true,
            }])
            .expect("skills"),
        }),
        ResultBody::McpStatus(McpStatusResult {
            servers: BoundedVec::new(vec![
                McpServerStatus {
                    server: name("linear"),
                    transport: name("http"),
                    generation: Generation(2),
                    connected: true,
                    tools: 14,
                    discovery_empty_reason: None,
                    tool_list_cached_until_unix_ms: Some(T0 + 300_000),
                    last_call_outcome: Some(McpCallOutcome::ToolError),
                    authorized: Some(true),
                },
                McpServerStatus {
                    server: name("docs"),
                    transport: name("stdio"),
                    generation: Generation(1),
                    connected: false,
                    tools: 0,
                    discovery_empty_reason: Some(DiscoveryEmptyReason::Connecting),
                    tool_list_cached_until_unix_ms: None,
                    last_call_outcome: None,
                    authorized: None,
                },
            ])
            .expect("servers"),
        }),
        ResultBody::HooksList(HooksListResult {
            hooks: BoundedVec::new(vec![HookEntry {
                event: name("Stop"),
                source: label(".rocket/settings.json"),
                matcher: None,
                kind: name("command"),
                blocking: true,
                enabled: true,
            }])
            .expect("hooks"),
            stop_limit: Some(3),
        }),
    ]
}

/// A whole `rocket exec` stream: started, one durable event, a request the
/// policy decided, the output and the one result.
pub fn exec_lines() -> Vec<ExecLine> {
    let mut stream = ExecStream::new();
    let request = server_requests().remove(0);
    let done = item(
        11,
        ItemStatus::Completed,
        message(MessageRole::Assistant, Some("Select now reads 7 days.")),
    );
    let payloads = [
        ExecPayload::Started {
            thread: thread_id(),
            turn: turn_id(),
            generation: Generation(1),
            requested_model: Some(model()),
            wait_bound_s: 600,
            run: None,
        },
        ExecPayload::Event {
            event: Box::new(Event {
                cursor: Some(cursor(5)),
                generation: Generation(1),
                thread: thread_id(),
                payload: EventPayload::ItemCompleted { item: done },
            }),
        },
        ExecPayload::Request {
            request,
            handling: HeadlessHandling::Policy,
        },
        ExecPayload::Output {
            text: content("Select now reads 7 days."),
            truncated: false,
            item: item_id(11),
        },
        ExecPayload::Result {
            result: exec_result(),
        },
    ];
    payloads
        .into_iter()
        .enumerate()
        .map(|(index, payload)| {
            stream
                .line(T0 + index as u64 * 1_000, payload)
                .expect("a well-formed stream")
        })
        .collect()
}

/// A successful exec result with usage.
pub fn exec_result() -> ExecResult {
    ExecResult {
        final_item: Some(item_id(11)),
        usage: Some(usage_report()),
        ..ExecResult::new(success(), None, thread_id(), 1).expect("a consistent result")
    }
    .checked()
    .expect("still consistent")
}

/// One request per method: the client methods and the seven server
/// requests.
pub fn requests() -> Vec<(String, Request)> {
    let mut requests = vec![
        Params::Initialize(InitializeParams {
            protocol: name(PROTOCOL_ID),
            version: PROTOCOL_VERSION,
            client: name("lanes-terminal"),
            capabilities: names(&["pages"]),
        }),
        Params::ThreadStart(ThreadStartParams {
            operation_id: op(1),
            title: Some(label("Rocket start")),
            model: Some(model()),
            effort: Some(name("high")),
        }),
        Params::ThreadResume(ThreadResumeParams {
            thread: thread_id(),
            cursor: Some(cursor(3)),
        }),
        Params::ThreadRead(ThreadReadParams {
            thread: thread_id(),
            from: None,
            limit: PageLimit::new(100).expect("limit"),
        }),
        Params::ItemPage(ItemPageParams {
            item: item_id(5),
            part: Some(PagePart::Structured),
            offset: 0,
            limit: ByteLimit::new(4096).expect("limit"),
        }),
        Params::TurnStart(TurnStartParams {
            operation_id: op(2),
            thread: thread_id(),
            expected_revision: Revision(2),
            expected_generation: Generation(1),
            text: content("Make select faster"),
            model: None,
            effort: Some(name("high")),
        }),
        Params::TurnSteer(TurnSteerParams {
            operation_id: op(3),
            thread: thread_id(),
            turn: turn_id(),
            expected_generation: Generation(1),
            text: content("Use the 7-day window"),
        }),
        Params::TurnInterrupt(TurnInterruptParams {
            operation_id: op(4),
            thread: thread_id(),
            turn: turn_id(),
            expected_generation: Generation(1),
        }),
        Params::RequestAnswer(answer(
            1,
            AnswerBody::Approval(ApprovalDecision::AllowAlways),
        )),
        Params::EventsSubscribe(SubscribeParams {
            thread: thread_id(),
            after: None,
        }),
    ];
    requests.extend(added_requests());
    requests.extend(variant_requests());
    requests.extend(
        server_requests()
            .into_iter()
            .map(Params::for_server_request),
    );
    requests
        .into_iter()
        .enumerate()
        .map(|(index, params)| {
            let request = Request::new(index as u64 + 1, params);
            (format!("request {}", request.method), request)
        })
        .collect()
}

/// One response per method, plus every answer outcome.
pub fn responses() -> Vec<(String, Response)> {
    let answers = [
        AnswerBody::Approval(ApprovalDecision::AllowOnce),
        AnswerBody::Approval(ApprovalDecision::Deny),
        AnswerBody::Approval(ApprovalDecision::Edit),
        AnswerBody::Input {
            choice: Some(1),
            text: None,
        },
        AnswerBody::Elicitation {
            values: BoundedVec::new(vec![ElicitationValue {
                name: name("team"),
                value: short("Platform"),
            }])
            .expect("values"),
        },
        AnswerBody::Result(ResultAnswer::Accept {}),
        AnswerBody::Commission(CommissionAnswer::Commit {}),
    ];
    let mut results = vec![
        ResultBody::Initialize(InitializeResult {
            protocol: name(PROTOCOL_ID),
            version: PROTOCOL_VERSION,
            engine_generation: Generation(1),
            capabilities: names(&["threads", "turns", "requests", "events", "pages"]),
            max_body_bytes: BODY_MAX as u64,
            pages: true,
            schema: None,
        }),
        ResultBody::ThreadStart(ThreadResult {
            thread: bare_thread(),
        }),
        ResultBody::ThreadResume(ThreadResult { thread: thread() }),
        ResultBody::ThreadRead(ThreadReadResult {
            thread: thread(),
            items: BoundedVec::new(items_every_kind()).expect("items"),
            next: Some(item_id(13)),
            turns: None,
        }),
        ResultBody::ItemPage(ItemPageResult {
            item: item_id(5),
            offset: 0,
            text: content("14 passed"),
            next_offset: Some(9),
        }),
        ResultBody::TurnStart(TurnResult {
            turn: turn_running(),
        }),
        ResultBody::TurnSteer(TurnResult {
            turn: Turn {
                state: TurnState::Steering,
                ..turn_running()
            },
        }),
        ResultBody::TurnInterrupt(TurnResult {
            turn: turn_interrupted(),
        }),
        ResultBody::RequestAnswer(AnswerResult {
            request: request_id(1),
            operation_id: request_op(1),
            revision: Revision(1),
            outcome: AnswerOutcome::Committed {},
        }),
        ResultBody::EventsSubscribe(SubscribeResult {
            thread: thread_id(),
            cursor: cursor(9),
            replayed: 9,
        }),
    ];
    results.extend(added_results());
    for (request, body) in server_requests().iter().zip(answers) {
        let n = match request.request.as_str() {
            "req-1" => 1,
            "req-2" => 2,
            "req-3" => 3,
            "req-4" => 4,
            "req-5" => 5,
            "req-6" => 6,
            _ => 7,
        };
        let reply = answer(n, body);
        results.push(match request.payload {
            ServerRequestPayload::ApprovalCommand(_) => ResultBody::ApprovalCommand(reply),
            ServerRequestPayload::ApprovalFileChange(_) => ResultBody::ApprovalFileChange(reply),
            ServerRequestPayload::ApprovalPermissions(_) => ResultBody::ApprovalPermissions(reply),
            ServerRequestPayload::InputRequest(_) => ResultBody::InputRequest(reply),
            ServerRequestPayload::McpElicitation(_) => ResultBody::McpElicitation(reply),
            ServerRequestPayload::Result(_) => ResultBody::WorkResult(reply),
            ServerRequestPayload::Commission(_) => ResultBody::WorkCommission(reply),
        });
    }
    for outcome in [
        AnswerOutcome::Superseded {
            revision: Revision(2),
        },
        AnswerOutcome::Withdrawn {},
        AnswerOutcome::StaleGeneration {},
    ] {
        results.push(ResultBody::RequestAnswer(AnswerResult {
            request: request_id(1),
            operation_id: request_op(1),
            revision: Revision(1),
            outcome,
        }));
    }
    results
        .into_iter()
        .enumerate()
        .map(|(index, result)| {
            let response = Response::new(index as u64 + 1, result);
            (
                format!("response {} #{index}", response.result.method()),
                response,
            )
        })
        .collect()
}

/// Error responses: a Rocket! refusal and a parse error with no id.
pub fn errors() -> Vec<(String, ErrorResponse)> {
    vec![
        (
            "error generation_stale".to_owned(),
            ErrorResponse::new(
                Some(7),
                RpcError {
                    code: ROCKET_ERROR,
                    message: short("the engine restarted"),
                    data: Some(ErrorData {
                        reason: name("generation_stale"),
                        generation: Some(Generation(2)),
                        revision: None,
                        operation_id: Some(op(2)),
                    }),
                },
            ),
        ),
        (
            "error parse".to_owned(),
            ErrorResponse::new(
                None,
                RpcError {
                    code: PARSE_ERROR,
                    message: short("not JSON"),
                    data: None,
                },
            ),
        ),
    ]
}

/// Events of every payload kind.
pub fn events() -> Vec<Event> {
    let durable = |n: u32, payload: EventPayload| Event {
        cursor: Some(cursor(n)),
        generation: Generation(1),
        thread: thread_id(),
        payload,
    };
    let running = item(
        11,
        ItemStatus::Running,
        message(MessageRole::Assistant, None),
    );
    let mut checkpoint = running.clone();
    checkpoint.body = message(MessageRole::Assistant, Some("Implement now "));
    let mut done = checkpoint.clone();
    done.status = ItemStatus::Completed;
    done.completed_at_unix_ms = Some(T0 + 4_200);
    done.served_model = Some(model());
    done.body = message(
        MessageRole::Assistant,
        Some("Implement now routes to codex."),
    );
    let request = server_requests().remove(0);
    let request_copy = request.clone();
    vec![
        durable(1, EventPayload::ThreadUpdated { thread: thread() }),
        durable(
            2,
            EventPayload::TurnStarted {
                turn: turn_running(),
            },
        ),
        durable(3, EventPayload::ItemStarted { item: running }),
        Event {
            cursor: None,
            generation: Generation(1),
            thread: thread_id(),
            payload: EventPayload::ItemDelta {
                item: item_id(11),
                seq: 0,
                text: content("Implement now "),
            },
        },
        durable(
            4,
            EventPayload::ItemCheckpoint {
                item: checkpoint,
                covered_through: Some(0),
            },
        ),
        durable(5, EventPayload::ItemCompleted { item: done }),
        durable(6, EventPayload::RequestOpened { request }),
        durable(
            7,
            EventPayload::RequestClosed {
                withdrawal: Withdrawal::new(
                    &DecisionIdentity::of_request(&request_copy),
                    WithdrawalReason::Answered,
                )
                .expect("withdrawal"),
            },
        ),
        durable(
            8,
            EventPayload::TurnCompleted {
                turn: turn_completed(),
            },
        ),
        durable(
            9,
            EventPayload::Resync {
                reason: name("lagged"),
            },
        ),
        durable(
            10,
            EventPayload::InputDisposition {
                view: absorbed_view(),
            },
        ),
        durable(
            11,
            EventPayload::InputOwnership {
                connection: ConnectionId(id("conn-a")),
                ownership: InputOwnership::ReadOnly,
                transition: OwnershipTransition::Revoke,
                cancel_reason: Some(CancelReason::Revoked),
            },
        ),
        durable(
            12,
            EventPayload::AgentUpdated {
                agent: agent_card(BackgroundOwnerState::Completed),
            },
        ),
        durable(
            13,
            EventPayload::WorkflowUpdated {
                run: workflow_run_view(),
            },
        ),
        durable(
            14,
            EventPayload::ReplayReported {
                report: ReplayReport {
                    turn: turn_id(),
                    request_id: Some(id("replay-request")),
                    entries: BoundedVec::new(vec![ReplayEntry {
                        item: item_id(11),
                        disposition: ReplayDisposition::DroppedUnreadable {
                            artefact: Opaque::new("art-fixture").expect("reference"),
                        },
                    }])
                    .expect("entries"),
                },
            },
        ),
        Event {
            cursor: None,
            generation: Generation(1),
            thread: thread_id(),
            payload: EventPayload::UsageUpdated {
                report: UsageReport {
                    view: UsageView::Cumulative,
                    ..usage_report()
                },
            },
        },
        // Live-only, like the usage snapshot above. It stays the last
        // entry: the fixture names carry each event's place in this list.
        Event {
            cursor: None,
            generation: Generation(1),
            thread: thread_id(),
            payload: EventPayload::TurnWaiting(turn_waiting()),
        },
    ]
}

pub fn notifications() -> Vec<(String, Notification)> {
    events()
        .into_iter()
        .enumerate()
        .map(|(index, event)| {
            let kind = serde_json::to_value(&event.payload).expect("payload")["kind"]
                .as_str()
                .expect("kind")
                .to_owned();
            (
                format!("notification {kind} #{index}"),
                Notification::new(event),
            )
        })
        .collect()
}

/// Every fixture message, named.
pub fn fixtures() -> Vec<(String, Message)> {
    let mut all = Vec::new();
    all.extend(
        requests()
            .into_iter()
            .map(|(n, m)| (n, Message::Request(m))),
    );
    all.extend(
        responses()
            .into_iter()
            .map(|(n, m)| (n, Message::Response(m))),
    );
    all.extend(errors().into_iter().map(|(n, m)| (n, Message::Error(m))));
    all.extend(
        notifications()
            .into_iter()
            .map(|(n, m)| (n, Message::notification(m))),
    );
    all
}

/// The compact encoding of the fixture named `name`, as text.
pub fn fixture_json(name: &str) -> String {
    let (_, message) = fixtures()
        .into_iter()
        .find(|(fixture, _)| fixture == name)
        .unwrap_or_else(|| panic!("no fixture {name}"));
    String::from_utf8(codec::encode(&message, BODY_MAX).expect("encode")).expect("UTF-8")
}

/// `json` with the first `from` replaced by `to`; fails when `from` is absent,
/// so a mutation test can never pass vacuously.
pub fn mutate(json: &str, from: &str, to: &str) -> Vec<u8> {
    assert!(json.contains(from), "fixture lacks {from:?}: {json}");
    json.replacen(from, to, 1).into_bytes()
}
