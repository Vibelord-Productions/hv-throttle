//! The conformance kit's streams (PRD section 5B.22 rule 6; harness model
//! HC-10; Rocket! interface spec, part A, section 3.1).
//!
//! The builders in this file are the one source of
//! `conformance/rocket.app/<stream>/{events.jsonl,expect.json}`: the files
//! are evidence, regenerated with `HV_CONFORMANCE_BLESS=1` (and copied to
//! `HV_CONFORMANCE_OUT=<dir>` for a buildctl job, which cannot write the
//! source tree back), and a missing, differing or stale file fails. Every
//! stream decodes under the conversation body fixture, starts with a
//! `thread_updated` event and ends with a `turn_completed` or `resync`
//! event, or after its last turn's completion with result cards started and
//! their requests open, carries cursors on its durable events in order and
//! none on its live ones, and its expectation names only items the stream
//! holds, with the kind, status and actions the folded stream gives them.
//!
//! Streams C1 to C4 hold only the first cut's item kinds, so the existing
//! renderer can claim them unchanged; C5 to C9 need the renderer extension
//! for the new kinds. C10 holds Result cards, whose form the renderer has.
#![cfg(feature = "conv-rocket-app")]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use common::{
    BODY_MAX, T0, cursor, item, item_id, labels, message, name, server_requests, short, thread,
    thread_id, turn_completed, turn_running,
};
use hv_contracts::conversation::rocket_app::codec::{
    decode, decode_document, decode_notification, encode,
};
use hv_contracts::conversation::rocket_app::*;
use hv_contracts::eval::{Outcome, RejectCategory};

/// A stream's events and its expectation.
type Built = (Vec<Event>, Expectation);

fn conformance_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/rocket.app")
}

/// One stream under construction: its events, with cursors numbered from 1.
struct Stream {
    events: Vec<Event>,
    next_cursor: u32,
}

impl Stream {
    /// A stream that starts with the thread and its running turn.
    fn new() -> Stream {
        let mut stream = Stream {
            events: Vec::new(),
            next_cursor: 1,
        };
        stream.durable(EventPayload::ThreadUpdated { thread: thread() });
        stream.durable(EventPayload::TurnStarted {
            turn: turn_running(),
        });
        stream
    }

    fn durable(&mut self, payload: EventPayload) {
        let at = self.next_cursor;
        self.next_cursor += 1;
        self.events.push(Event {
            cursor: Some(cursor(at)),
            generation: Generation(1),
            thread: thread_id(),
            payload,
        });
    }

    fn live(&mut self, payload: EventPayload) {
        self.events.push(Event {
            cursor: None,
            generation: Generation(1),
            thread: thread_id(),
            payload,
        });
    }

    /// `item` started as `started`, then completed as itself.
    fn started_then_completed(&mut self, started: Item, done: Item) {
        self.durable(EventPayload::ItemStarted { item: started });
        self.durable(EventPayload::ItemCompleted { item: done });
    }

    /// `done`, started while running and then completed.
    fn run(&mut self, done: Item) {
        let started = running(&done);
        self.started_then_completed(started, done);
    }

    fn completed(self) -> Vec<Event> {
        self.ended(turn_completed())
    }

    /// The stream closed by its turn's completion, then each result card
    /// that hangs from that ended turn: its item started, its request opened.
    fn completed_then_cards(mut self, cards: &[(Item, ServerRequest)]) -> Vec<Event> {
        self.durable(EventPayload::TurnCompleted {
            turn: turn_completed(),
        });
        for (card, request) in cards {
            self.durable(EventPayload::ItemStarted { item: card.clone() });
            self.durable(EventPayload::RequestOpened {
                request: request.clone(),
            });
        }
        self.events
    }

    /// The stream closed by `turn` as the turn ended.
    fn ended(mut self, turn: Turn) -> Vec<Event> {
        self.durable(EventPayload::TurnCompleted { turn });
        self.events
    }
}

/// `done` as it was while it ran: running, with no end time, no served
/// model and no usage yet.
fn running(done: &Item) -> Item {
    Item {
        status: ItemStatus::Running,
        completed_at_unix_ms: None,
        served_model: None,
        usage: None,
        ..done.clone()
    }
}

/// The role of an item's status span when the colour tier is not plain. A
/// completed item shows no status span, and a pending one is muted, so any
/// role will do for them. An error item whose effect is unresolved
/// (`effect_unknown`, `unresolved_effects`) reads "not confirmed yet" as a
/// warning and is never painted as not done (design system `vocabulary.md`,
/// "Status sets" and the refusal table), whatever its wire status.
fn status_role(item: &Item) -> Option<Role> {
    if let ItemBody::Error(error) = &item.body
        && matches!(error.code.as_str(), "effect_unknown" | "unresolved_effects")
    {
        return Some(Role::Warning);
    }
    match item.status {
        ItemStatus::Running => Some(Role::StatusWorking),
        ItemStatus::Failed | ItemStatus::Refused => Some(Role::StatusError),
        // A Result awaiting acceptance is not an approval: no role is
        // required, and status-approval is excluded (status_role_absent).
        ItemStatus::AwaitingApproval if matches!(item.body, ItemBody::Result(_)) => None,
        ItemStatus::AwaitingApproval => Some(Role::StatusApproval),
        ItemStatus::AwaitingInput => Some(Role::StatusInput),
        ItemStatus::Substituted | ItemStatus::Interrupted => Some(Role::Warning),
        ItemStatus::Cancelled | ItemStatus::Denied => Some(Role::Muted),
        ItemStatus::Completed | ItemStatus::Pending => None,
    }
}

/// The role no span of `item`'s row may carry: status-approval for a Result
/// awaiting acceptance (member 14), none for every other item.
fn status_role_absent(item: &Item) -> Option<Role> {
    (matches!(item.body, ItemBody::Result(_)) && item.status == ItemStatus::AwaitingApproval)
        .then_some(Role::StatusApproval)
}

/// The expectation for `item` as the stream leaves it.
fn expect_item(
    item: &Item,
    must_show: &[&str],
    must_hide: &[&str],
    collapsed: bool,
) -> ItemExpectation {
    let risk_flags = match &item.body {
        ItemBody::Approval(approval) => approval.risk_flags.clone(),
        _ => BoundedVec::empty(),
    };
    ItemExpectation {
        item: item.id.clone(),
        kind: item.body.kind(),
        status: item.status,
        status_role: status_role(item),
        status_role_absent: status_role_absent(item),
        must_show: labels(must_show),
        must_hide: labels(must_hide),
        collapsed_by_default: collapsed,
        actions: item.actions.clone(),
        risk_flags,
    }
}

fn expectation(
    stream: &str,
    claims: &[ConformanceLeg],
    items: Vec<ItemExpectation>,
    hidden_text: &[&str],
    gaps: Vec<ItemId>,
    final_turn_state: TurnState,
) -> Expectation {
    Expectation {
        stream: name(stream),
        client_render_cases: BoundedVec::empty(),
        claims: BoundedVec::new(claims.to_vec()).expect("claims"),
        items: BoundedVec::new(items).expect("items"),
        hidden_text: labels(hidden_text),
        gaps: BoundedVec::new(gaps).expect("gaps"),
        final_turn_state,
        status_row: None,
    }
}

/// The status row a stream leaves when the requests open at its end are the
/// session's: an approval reads "needs approval" in status-approval, a
/// Result awaiting acceptance reads neither (the coordinator's placement of
/// 21 November 2026; Lanes' repair makes the terminal hold it).
fn status_row(needs_approval: bool) -> StatusRowExpectation {
    if needs_approval {
        StatusRowExpectation {
            must_show: labels(&["needs approval"]),
            must_hide: BoundedVec::empty(),
            role: Some(Role::StatusApproval),
            role_absent: None,
        }
    } else {
        StatusRowExpectation {
            must_show: BoundedVec::empty(),
            must_hide: labels(&["needs approval"]),
            role: None,
            role_absent: Some(Role::StatusApproval),
        }
    }
}

/// C3, the status row's positive half: a running turn whose one approval
/// waits for its answer. The session's status row reads "needs approval",
/// painted in status-approval.
fn approval_waiting() -> Built {
    // Its own item id (i-90): every reader that folds the kit's streams
    // together by item id (hv-client's all_kinds goldens) keeps
    // approvals_race's i-8 as that stream leaves it.
    let waiting = item(
        90,
        ItemStatus::AwaitingApproval,
        common::approval_of(1, ApprovalKind::Command, None),
    );
    let request = ServerRequest {
        item: waiting.id.clone(),
        ..server_requests()[0].clone()
    };
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: waiting.clone(),
    });
    stream.durable(EventPayload::RequestOpened { request });
    // The stream is read while the approval waits: it ends on a lagged
    // resync, as checkpoint_watermark does, which keeps what the client
    // holds (no reread), so the turn still runs and the request is open.
    stream.durable(EventPayload::Resync {
        reason: name("lagged"),
    });
    let mut expected = expectation(
        "approval_waiting",
        &[ConformanceLeg::C3],
        vec![expect_item(&waiting, &["cargo test"], &[], false)],
        &[],
        Vec::new(),
        TurnState::Running,
    );
    expected.status_row = Some(status_row(true));
    (stream.events, expected)
}

/// C1: messages, tools, file changes and errors, with their compact forms
/// and statuses.
fn transcript() -> Built {
    let you = item(
        1,
        ItemStatus::Completed,
        message(MessageRole::You, Some("Make select faster")),
    );
    let text = item(
        2,
        ItemStatus::Completed,
        message(
            MessageRole::Assistant,
            Some("Select now reads the 7-day window."),
        ),
    );
    let tool = item(3, ItemStatus::Completed, common::tool());
    let failed = item(4, ItemStatus::Failed, common::failed_tool());
    let edit = item(5, ItemStatus::Completed, common::file_change());
    let error = item(
        6,
        ItemStatus::Failed,
        ItemBody::Error(ErrorBody {
            unresolved: None,
            inference_refusal: None,
            effect_change: None,
            declined: None,
            code: name("stream_interrupted"),
            message: short("The stream was cut mid-response; the partial item is kept."),
            detail: None,
        }),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted { item: you.clone() });
    for done in [&text, &tool, &failed, &edit] {
        stream.run(done.clone());
    }
    stream.durable(EventPayload::ItemStarted {
        item: error.clone(),
    });
    let expected = expectation(
        "transcript",
        &[ConformanceLeg::C1],
        vec![
            expect_item(&you, &["Make select faster"], &[], false),
            expect_item(&text, &["Select now reads"], &[], false),
            expect_item(&tool, &["cargo test"], &[], false),
            expect_item(&failed, &["linear.search"], &[], false),
            expect_item(&edit, &["select.rs", "+14"], &[], false),
            expect_item(&error, &["The stream was cut"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// C2: deltas, a checkpoint, a lost delta and a resync. The partial item
/// shows its durable prefix and a gap.
fn streaming_resume() -> Built {
    let started = item(
        11,
        ItemStatus::Running,
        message(MessageRole::Assistant, None),
    );
    let mut checkpoint = started.clone();
    checkpoint.body = message(MessageRole::Assistant, Some("Implement now "));
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: started.clone(),
    });
    stream.live(EventPayload::ItemDelta {
        item: item_id(11),
        seq: 0,
        text: common::content("Implement now "),
    });
    stream.durable(EventPayload::ItemCheckpoint {
        item: checkpoint.clone(),
        covered_through: Some(0),
    });
    // Delta 1 is lost: delta 2 arrives next, and the fold marks a gap.
    stream.live(EventPayload::ItemDelta {
        item: item_id(11),
        seq: 2,
        text: common::content("then verify."),
    });
    stream.durable(EventPayload::Resync {
        reason: name("lagged"),
    });
    let expected = expectation(
        "streaming_resume",
        &[ConformanceLeg::C2],
        vec![expect_item(
            &checkpoint,
            &["Implement now"],
            &["then verify."],
            false,
        )],
        &[],
        vec![item_id(11)],
        TurnState::Running,
    );
    (stream.events, expected)
}

/// C3: one committed answer from another client and its withdrawal here,
/// this client's own answer, and a request a person's interrupt withdraws,
/// in the order the engine writes each.
fn approvals_race() -> Built {
    let requests = server_requests();
    let (command, change, permissions) = (&requests[0], &requests[1], &requests[2]);
    let open = |n: u32, kind: ApprovalKind| {
        item(
            7 + n,
            ItemStatus::AwaitingApproval,
            common::approval_of(n, kind, None),
        )
    };
    let committed = item(
        8,
        ItemStatus::Completed,
        common::approval_of(1, ApprovalKind::Command, Some(ApprovalDecision::AllowOnce)),
    );
    // A denied approval ends `denied`, with the decision on its body: what
    // the engine has written since 10 November 2026. This stream held it as
    // `completed` until 20 November 2026.
    let denied = item(
        9,
        ItemStatus::Denied,
        common::approval_of(2, ApprovalKind::FileChange, Some(ApprovalDecision::Deny)),
    );
    let cancelled = item(
        10,
        ItemStatus::Cancelled,
        common::approval_of(3, ApprovalKind::Permissions, None),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: open(1, ApprovalKind::Command),
    });
    stream.durable(EventPayload::RequestOpened {
        request: command.clone(),
    });
    // Another client's answer committed first: this client's request closes
    // as answered, then the item shows its decision (the engine closes a tool
    // approval before it ends the item).
    stream.durable(EventPayload::RequestClosed {
        withdrawal: Withdrawal::new(
            &DecisionIdentity::of_request(command),
            WithdrawalReason::Answered,
        )
        .expect("withdrawal"),
    });
    stream.durable(EventPayload::ItemCompleted {
        item: committed.clone(),
    });
    // This client's own answer: the answering client is sent no close.
    stream.durable(EventPayload::ItemStarted {
        item: open(2, ApprovalKind::FileChange),
    });
    stream.durable(EventPayload::RequestOpened {
        request: change.clone(),
    });
    stream.durable(EventPayload::ItemCompleted {
        item: denied.clone(),
    });
    // A person interrupts the turn while the permissions approval waits: the
    // request closes as cancelled, then the approval item ends cancelled,
    // then the turn ends interrupted (hv-engine's `end_interrupted`).
    stream.durable(EventPayload::ItemStarted {
        item: open(3, ApprovalKind::Permissions),
    });
    stream.durable(EventPayload::RequestOpened {
        request: permissions.clone(),
    });
    stream.durable(EventPayload::RequestClosed {
        withdrawal: Withdrawal::new(
            &DecisionIdentity::of_request(permissions),
            WithdrawalReason::Cancelled,
        )
        .expect("withdrawal"),
    });
    stream.durable(EventPayload::ItemCompleted {
        item: cancelled.clone(),
    });
    let expected = expectation(
        "approvals_race",
        &[ConformanceLeg::C3],
        vec![
            expect_item(&committed, &["cargo test"], &[], false),
            expect_item(&denied, &["cargo test"], &[], false),
            expect_item(&cancelled, &["cargo test"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Interrupted,
    );
    (stream.ended(common::turn_interrupted()), expected)
}

/// C4: readable, summary and opaque reasoning. The opaque block never
/// crosses, and Throttle's reasoning scope token is never shown.
fn reasoning_forms() -> Built {
    let readable = item(
        2,
        ItemStatus::Completed,
        common::reasoning(ReasoningForm::Readable),
    );
    let summary = item(
        3,
        ItemStatus::Completed,
        common::reasoning(ReasoningForm::Summary),
    );
    let opaque = item(
        4,
        ItemStatus::Completed,
        common::reasoning(ReasoningForm::Opaque),
    );
    let mut stream = Stream::new();
    for done in [&readable, &summary, &opaque] {
        stream.run(done.clone());
    }
    let expected = expectation(
        "reasoning_forms",
        &[ConformanceLeg::C4],
        vec![
            expect_item(
                &readable,
                &["Read select.rs first."],
                &["Then the tests."],
                true,
            ),
            expect_item(&summary, &["summary"], &["Then the tests."], true),
            expect_item(&opaque, &["opaque reasoning", "3100 bytes"], &[], true),
        ],
        &["scope-1"],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// C5: an inline terminal block that runs, goes to the background and
/// exits; its ANSI output stays by reference.
fn pty_block() -> Built {
    let done = item(13, ItemStatus::Completed, common::pty_block());
    let ItemBody::PtyBlock(body) = &done.body else {
        unreachable!("a pty block")
    };
    let mut started_body = body.clone();
    started_body.owner_state = BackgroundOwnerState::Running;
    started_body.exit_code = None;
    started_body.duration_ms = None;
    let mut background_body = started_body.clone();
    background_body.background = true;
    background_body.monitor = Some(common::id("monitor-1"));
    let started = Item {
        body: ItemBody::PtyBlock(started_body),
        ..running(&done)
    };
    let background = Item {
        body: ItemBody::PtyBlock(background_body),
        ..running(&done)
    };
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted { item: started });
    stream.durable(EventPayload::ItemCheckpoint {
        item: background,
        covered_through: None,
    });
    stream.durable(EventPayload::ItemCompleted { item: done.clone() });
    let expected = expectation(
        "pty_block",
        &[ConformanceLeg::C5],
        vec![expect_item(&done, &["cargo build"], &[], false)],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// C6: an agent that completes once, an agent that was abandoned with no
/// completion, a workflow stage and a plan card.
fn agents_workflow() -> Built {
    let finished = common::agent_card(BackgroundOwnerState::Completed);
    let abandoned = AgentCard {
        agent: AgentId(common::id("agent-2")),
        thread: Some(ThreadId(common::id("t-child-2"))),
        ..common::agent_card(BackgroundOwnerState::Abandoned)
    };
    let reviewer = item(14, ItemStatus::Completed, ItemBody::Agent(finished.clone()));
    let lost = item(15, ItemStatus::Failed, ItemBody::Agent(abandoned.clone()));
    let stage = item(
        16,
        ItemStatus::Running,
        ItemBody::WorkflowStage(common::workflow_stage_body()),
    );
    let plan = item(
        17,
        ItemStatus::AwaitingInput,
        ItemBody::Plan(common::plan_body()),
    );
    let mut stream = Stream::new();
    // Items start in the order of their ids, each after its parent, as the
    // engine mints them: the two agents run and end, then the stage starts,
    // then the plan waits for input (the order since 20 November 2026; the
    // stream started the plan and the stage first until then).
    for (done, card) in [(&reviewer, &finished), (&lost, &abandoned)] {
        let started = Item {
            body: ItemBody::Agent(AgentCard {
                owner_state: BackgroundOwnerState::Running,
                served_model: None,
                completed_at_unix_ms: None,
                completion: None,
                ..card.clone()
            }),
            ..running(done)
        };
        stream.started_then_completed(started, done.clone());
        stream.durable(EventPayload::AgentUpdated {
            agent: card.clone(),
        });
    }
    stream.durable(EventPayload::WorkflowUpdated {
        run: common::workflow_run_view(),
    });
    stream.durable(EventPayload::ItemStarted {
        item: stage.clone(),
    });
    stream.durable(EventPayload::ItemStarted { item: plan.clone() });
    let expected = expectation(
        "agents_workflow",
        &[ConformanceLeg::C6],
        vec![
            expect_item(&reviewer, &["review"], &[], false),
            expect_item(&lost, &["abandoned"], &[], false),
            expect_item(&stage, &["Implement"], &[], false),
            expect_item(&plan, &["Make pool selection"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// C7: the context tree. The original item stays beside its replacement,
/// and opaque reasoning left out is named, not shown.
fn context_tree() -> Built {
    let original = item(6, ItemStatus::Failed, common::failed_tool());
    let checkpoint = item(17, ItemStatus::Completed, common::checkpoint());
    let compaction = item(18, ItemStatus::Completed, common::compaction());
    let edit = item(19, ItemStatus::Completed, common::context_edit());
    let label_item = item(20, ItemStatus::Completed, common::label_body());
    let branch = item(21, ItemStatus::Completed, common::branch_summary());
    let omission = item(22, ItemStatus::Completed, common::omission());
    let mut stream = Stream::new();
    stream.run(original.clone());
    stream.durable(EventPayload::ItemStarted {
        item: checkpoint.clone(),
    });
    stream.run(compaction.clone());
    for done in [&edit, &label_item, &branch, &omission] {
        stream.durable(EventPayload::ItemStarted { item: done.clone() });
    }
    let expected = expectation(
        "context_tree",
        &[ConformanceLeg::C7],
        vec![
            expect_item(&original, &["linear.search"], &[], false),
            expect_item(&checkpoint, &["turn_start"], &[], false),
            expect_item(&compaction, &["Select now reads 7 days."], &[], false),
            expect_item(&edit, &["replace"], &[], false),
            expect_item(&label_item, &["first green build"], &[], false),
            expect_item(&branch, &["Tried a cache"], &[], false),
            expect_item(&omission, &["model_changed"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// C8: an artifact whose save failed keeps its exit status, and usage whose
/// cache-write count is unknown shows as unknown, never as zero. The stream
/// also holds the kit's one `turn_waiting` event, live-only like the usage
/// snapshot before it: it adds no item, and the turn's next event ends what
/// a view shows of it.
fn artifacts_usage() -> Built {
    let tool = item(5, ItemStatus::Completed, common::tool());
    let artifact = item(23, ItemStatus::Failed, common::artifact());
    let mut stream = Stream::new();
    stream.run(tool.clone());
    stream.durable(EventPayload::ItemStarted {
        item: artifact.clone(),
    });
    stream.live(EventPayload::UsageUpdated {
        report: UsageReport {
            view: UsageView::Cumulative,
            ..common::usage_report()
        },
    });
    stream.live(EventPayload::TurnWaiting(common::turn_waiting()));
    let expected = expectation(
        "artifacts_usage",
        &[ConformanceLeg::C8],
        vec![
            expect_item(&tool, &["cargo test"], &[], false),
            expect_item(&artifact, &["unsaved", "-1"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// C9: input ownership and dispositions. A queued follow-up is delivered
/// once; a second is cancelled when its connection closes; the connection
/// that handed input on reads `read_only`.
fn ownership() -> Built {
    let follow_up = item(
        1,
        ItemStatus::Completed,
        message(MessageRole::You, Some("Then update the monitor golden")),
    );
    let view = |n: u8, disposition: InboxDisposition| InputDispositionView {
        operation_id: common::op(n),
        method: MethodName::TurnQueue,
        disposition,
        cancel_reason: (disposition == InboxDisposition::Cancelled).then_some(CancelReason::Closed),
        item: (disposition == InboxDisposition::Delivered).then(|| item_id(1)),
        committed_at_unix_ms: (disposition == InboxDisposition::Delivered).then_some(T0 + 900),
    };
    let owner_change =
        |state: InputOwnership, transition: OwnershipTransition| EventPayload::InputOwnership {
            connection: ConnectionId(common::id("conn-a")),
            ownership: state,
            transition,
            cancel_reason: (transition == OwnershipTransition::Close)
                .then_some(CancelReason::Closed),
        };
    let mut stream = Stream::new();
    stream.durable(owner_change(
        InputOwnership::Input,
        OwnershipTransition::Acquire,
    ));
    stream.durable(EventPayload::InputDisposition {
        view: view(6, InboxDisposition::Queued),
    });
    stream.durable(EventPayload::InputDisposition {
        view: view(7, InboxDisposition::Queued),
    });
    stream.durable(EventPayload::ItemStarted {
        item: follow_up.clone(),
    });
    stream.durable(EventPayload::InputDisposition {
        view: view(6, InboxDisposition::Delivered),
    });
    stream.durable(owner_change(
        InputOwnership::ReadOnly,
        OwnershipTransition::Transfer,
    ));
    stream.durable(owner_change(
        InputOwnership::ReadOnly,
        OwnershipTransition::Close,
    ));
    stream.durable(EventPayload::InputDisposition {
        view: view(7, InboxDisposition::Cancelled),
    });
    let expected = expectation(
        "ownership",
        &[ConformanceLeg::C9],
        vec![expect_item(
            &follow_up,
            &["Then update the monitor golden"],
            &[],
            false,
        )],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// Server request `n` (item `7 + n`) asking to accept or reject a result
/// with `verdict` and `cost`.
fn result_request_of(n: u32, verdict: VerdictSummary, cost: ResultCost) -> ServerRequest {
    let mut request = server_requests().remove(5);
    request.request = common::request_id(n);
    request.operation_id = common::request_op(n);
    request.item = common::approval_item_id(n);
    let mut result = common::result_request(verdict);
    result.cost = cost;
    // The engine opens a result request with the card's own Work operation
    // as its operation id (hv-engine's `open_result`).
    result.work_operation_id = request.operation_id.clone();
    request.payload = ServerRequestPayload::Result(Box::new(result));
    request
}

/// The Result card item `n` that shows `request`, with `status` and the
/// committed `decision`.
fn card_of(
    n: u32,
    request: &ServerRequest,
    status: ItemStatus,
    decision: Option<ResultAnswer>,
) -> Item {
    let ServerRequestPayload::Result(result) = &request.payload else {
        panic!("{}: not a result request", request.request);
    };
    item(
        n,
        status,
        ItemBody::Result(ResultCard {
            request: request.request.clone(),
            operation_id: request.operation_id.clone(),
            revision: request.revision,
            generation: request.generation,
            result: result.clone(),
            decision,
            recorded: None,
        }),
    )
}

/// C10: Result cards (J8). A pass still waits and reads "awaiting
/// acceptance"; a result with no verdict reads not checked and says what
/// blocked it, its cost is still pending, and another client's reject, with
/// its reason, commits first; an inconclusive result whose cost nobody knows
/// is opened for the turn after it ended and still awaits acceptance when
/// the stream ends, with its receiver (the engine always names one). Every
/// card names its producer.
/// Neither a pending nor an unknown cost reads as zero, and neither card
/// without a passing verdict reads as a pass.
/// The commission card (S15): a `/hypercode` draft awaiting the person
/// with its `work/commission` request, then the same card committed and
/// the request closed by the answer.
fn commission_terms() -> CommissionTerms {
    CommissionTerms {
        objective: short("Fix the anchor parser so select:: keeps nested anchors."),
        source: CommissionSource {
            repository: None,
            base: Some(
                hv_contracts::ports::checkout::GitObjectId::parse(
                    "3f574290aa1b2c3d4e5f60718293a4b5c6d7e8f9",
                )
                .expect("a git object id"),
            ),
            dirty: None,
        },
        // Pinned at settings revision 17, as a session composes it.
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

fn commission_request_of(n: u32) -> ServerRequest {
    let mut request = server_requests().remove(5);
    request.request = common::request_id(n);
    request.operation_id = common::request_op(n);
    request.item = common::approval_item_id(n);
    request.payload = ServerRequestPayload::Commission(Box::new(commission_terms()));
    request
}

fn commission_card_of(
    n: u32,
    request: &ServerRequest,
    status: ItemStatus,
    state: CommissionState,
) -> Item {
    let ServerRequestPayload::Commission(terms) = &request.payload else {
        panic!("{}: not a commission request", request.request);
    };
    item(
        n,
        status,
        ItemBody::Commission(CommissionCard {
            request: request.request.clone(),
            operation_id: request.operation_id.clone(),
            revision: request.revision,
            generation: request.generation,
            commission: terms.clone(),
            state,
        }),
    )
}

fn commission_cards() -> Built {
    let request = commission_request_of(9);
    let draft = commission_card_of(
        16,
        &request,
        ItemStatus::AwaitingApproval,
        CommissionState::Draft {},
    );
    let committed = commission_card_of(
        16,
        &request,
        ItemStatus::Completed,
        CommissionState::Commissioned {
            commission: hv_contracts::ports::work::CommissionId::new("c-7f3a2")
                .expect("a commission id"),
        },
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: draft.clone(),
    });
    stream.durable(EventPayload::RequestOpened {
        request: request.clone(),
    });
    // The engine completes an answered card first, then closes its request.
    stream.durable(EventPayload::ItemCompleted {
        item: committed.clone(),
    });
    stream.durable(EventPayload::RequestClosed {
        withdrawal: Withdrawal::new(
            &DecisionIdentity::of_request(&request),
            WithdrawalReason::Answered,
        )
        .expect("withdrawal"),
    });
    let expected = expectation(
        "commission_cards",
        &[ConformanceLeg::C10],
        // One item, i-16: the fold shows it in its final state, committed.
        vec![expect_item(
            &committed,
            &["Fix the anchor parser", "rust-node", "c-7f3a2"],
            &[],
            false,
        )],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

fn result_cards() -> Built {
    let cost = || ResultCost::Known {
        line: common::label("$0.42 over 2 attempts"),
    };
    let waiting = result_request_of(6, common::pass(), cost());
    let not_checked = result_request_of(
        7,
        VerdictSummary::unverified(short("no worker")),
        ResultCost::Pending {},
    );
    let open = card_of(13, &waiting, ItemStatus::AwaitingApproval, None);
    let rejected = card_of(
        14,
        &not_checked,
        ItemStatus::Completed,
        Some(common::reject(RejectCategory::InsufficientEvidence)),
    );
    // A card whose cost nobody knows, opened for the turn after it ended and
    // still awaiting acceptance when the stream ends: hv-engine's
    // `open_result` hangs a card from a completed turn, starts its item and
    // opens its request, and writes nothing more until an answer or a newer
    // card (Rocket!'s read of 20 November 2026). Unknown is never zero. The
    // engine always names the receiver, so the card does.
    let unknown_cost = result_request_of(
        8,
        VerdictSummary::verified(Outcome::Inconclusive, Some(common::digest('a'))),
        ResultCost::Unknown { reason: None },
    );
    let late = card_of(15, &unknown_cost, ItemStatus::AwaitingApproval, None);
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted { item: open.clone() });
    stream.durable(EventPayload::RequestOpened {
        request: waiting.clone(),
    });
    stream.durable(EventPayload::ItemStarted {
        item: card_of(14, &not_checked, ItemStatus::AwaitingApproval, None),
    });
    stream.durable(EventPayload::RequestOpened {
        request: not_checked.clone(),
    });
    // Another client's reject committed first: the card shows it, and this
    // client's request closes as answered.
    stream.durable(EventPayload::ItemCompleted {
        item: rejected.clone(),
    });
    stream.durable(EventPayload::RequestClosed {
        withdrawal: Withdrawal::new(
            &DecisionIdentity::of_request(&not_checked),
            WithdrawalReason::Answered,
        )
        .expect("withdrawal"),
    });
    let mut expected = expectation(
        "result_cards",
        &[ConformanceLeg::C10],
        vec![
            expect_item(
                &open,
                &[
                    "awaiting acceptance",
                    "refs/hyper/select-window",
                    "cost $0.42",
                    "producer @desk.rocket",
                    "receiver usr-host",
                ],
                &["evidence"],
                false,
            ),
            expect_item(
                &rejected,
                &[
                    "not checked",
                    "blocked: no worker",
                    "decided: rejected",
                    "reason: insufficient evidence",
                    "cost pending",
                ],
                &["pass"],
                false,
            ),
            expect_item(
                &late,
                &[
                    "inconclusive",
                    "cost unknown",
                    "receiver usr-host",
                    "no decision yet",
                ],
                &["pass"],
                false,
            ),
        ],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    // Two Results wait for acceptance, no turn runs, nothing else is open:
    // the status row reads no approval (the coordinator's placement of 21
    // November 2026).
    expected.status_row = Some(status_row(false));
    (
        stream.completed_then_cards(&[(late.clone(), unknown_cost.clone())]),
        expected,
    )
}

/// HV-CT-16: the watermark heals a missing chunk on a live or fresh client.
fn checkpoint_watermark() -> Built {
    let mut partial = item(
        60,
        ItemStatus::Running,
        message(MessageRole::Assistant, None),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: partial.clone(),
    });
    stream.live(EventPayload::ItemDelta {
        item: partial.id.clone(),
        seq: 0,
        text: common::content("one "),
    });
    stream.live(EventPayload::ItemDelta {
        item: partial.id.clone(),
        seq: 2,
        text: common::content("three "),
    });
    partial.body = message(MessageRole::Assistant, Some("one two three "));
    stream.durable(EventPayload::ItemCheckpoint {
        item: partial.clone(),
        covered_through: Some(2),
    });
    // A late chunk and a stale checkpoint must neither duplicate nor roll back.
    stream.live(EventPayload::ItemDelta {
        item: partial.id.clone(),
        seq: 1,
        text: common::content("two "),
    });
    stream.live(EventPayload::ItemDelta {
        item: partial.id.clone(),
        seq: 3,
        text: common::content("four"),
    });
    stream.durable(EventPayload::Resync {
        reason: name("lagged"),
    });
    let mut expected = expectation(
        "checkpoint_watermark",
        &[ConformanceLeg::C2],
        vec![expect_item(&partial, &["one two three four"], &[], false)],
        &[],
        Vec::new(),
        TurnState::Running,
    );
    expected.client_render_cases = BoundedVec::new(vec![name("HV-CT-16")]).expect("tags");
    (stream.events, expected)
}

/// Render-only portions of the runtime handoffs: silence is still running,
/// interruption does not settle effects, replay loss is visible, store failure
/// retains obligations, and a paused turn stays paused. Runtime owners prove
/// dispatch, fencing, cessation and storage guarantees in their own packages.
fn runtime_facts() -> Built {
    let mut stream = Stream::new();
    let interrupted = item(
        61,
        ItemStatus::Interrupted,
        message(
            MessageRole::Assistant,
            Some("Interruption reported\nExecution stop unconfirmed\nResources retained"),
        ),
    );
    stream.run(interrupted.clone());
    let unresolved = item(
        62,
        ItemStatus::Failed,
        ItemBody::Error(ErrorBody {
            code: name("effect_unknown"),
            message: short("Effect unresolved after storage loss"),
            unresolved: Some(UnresolvedState {
                owner: name("work"),
                obligations: BoundedVec::new(vec![RetainedObligation {
                    operation_id: common::op(62),
                    attempt: Some(common::id("attempt-62")),
                    summary: common::label("Retain the original effect"),
                }])
                .expect("obligations"),
                recovery: RecoveryAction::Reconcile,
            }),
            inference_refusal: None,
            effect_change: None,
            declined: None,
            detail: None,
        }),
    );
    stream.run(unresolved.clone());
    let store = item(
        63,
        ItemStatus::Failed,
        ItemBody::Error(ErrorBody {
            code: name("store_unavailable"),
            message: short("Journal unavailable; no new effects"),
            unresolved: None,
            inference_refusal: None,
            effect_change: None,
            declined: None,
            detail: None,
        }),
    );
    stream.run(store.clone());
    let dispositions = [
        ReplayDisposition::Sent {
            artefact: Opaque::new("art-sent").expect("reference"),
        },
        ReplayDisposition::DroppedUnreadable {
            artefact: Opaque::new("art-unreadable").expect("reference"),
        },
        ReplayDisposition::DroppedPrefixChanged {
            artefact: Opaque::new("art-prefix").expect("reference"),
        },
        ReplayDisposition::DroppedAccountBound {
            artefact: Opaque::new("art-account").expect("reference"),
        },
        ReplayDisposition::DroppedScopeChanged {
            artefact: Opaque::new("art-scope-changed").expect("reference"),
            artefact_scope: None,
        },
        ReplayDisposition::DroppedScopeChanged {
            artefact: Opaque::new("art-scope-changed-old").expect("reference"),
            artefact_scope: Some("scope-old".to_owned()),
        },
        ReplayDisposition::Substituted {
            artefact: Opaque::new("art-substituted").expect("reference"),
            with: hv_contracts::ports::inference::ReplaySubstitute::Neutral,
        },
        ReplayDisposition::Substituted {
            artefact: Opaque::new("art-substituted-provider").expect("reference"),
            with: hv_contracts::ports::inference::ReplaySubstitute::Artefact {
                kind: hv_contracts::ports::inference::ArtefactKind::AnthropicThinkingSignature,
                payload: Opaque::new("art-provider-replacement").expect("reference"),
            },
        },
        ReplayDisposition::RefusedOpenTurn {
            artefact: Opaque::new("art-open").expect("reference"),
        },
    ];
    stream.durable(EventPayload::ReplayReported {
        report: ReplayReport {
            turn: common::turn_id(),
            request_id: Some(common::id("request-replay")),
            entries: BoundedVec::new(
                dispositions
                    .into_iter()
                    .map(|disposition| ReplayEntry {
                        item: interrupted.id.clone(),
                        disposition,
                    })
                    .collect(),
            )
            .expect("entries"),
        },
    });
    let mut paused = turn_running();
    paused.state = TurnState::Paused;
    stream.durable(EventPayload::TurnStarted { turn: paused });
    stream.durable(EventPayload::Resync {
        reason: name("lagged"),
    });
    let mut expected = expectation(
        "runtime_facts",
        &[ConformanceLeg::C1],
        vec![
            expect_item(
                &interrupted,
                &[
                    "Interruption reported",
                    "Resources retained",
                    "Reasoning left out: fable can't read it.",
                    "Reasoning left out: the history before it changed.",
                    "Reasoning left out: it's tied to another account.",
                    "Reasoning replaced: sent as readable text.",
                    "Reasoning replaced: sent as another provider artefact.",
                    "Reasoning not sent: the open turn can't continue without it.",
                ],
                &[],
                false,
            ),
            expect_item(
                &unresolved,
                &[
                    "not confirmed yet",
                    "Work can confirm this outcome.",
                    "Retain the original effect",
                    "Look up outcome before running it again.",
                ],
                &[],
                false,
            ),
            expect_item(&store, &["Journal unavailable"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Paused,
    );
    expected.client_render_cases = BoundedVec::new(
        ["HV-RB-04", "HV-RB-15", "HV-CT-10", "HV-CT-20", "HV-CT-23"]
            .map(name)
            .to_vec(),
    )
    .expect("tags");
    (stream.events, expected)
}

/// Every stream, by directory name.
/// A tool call as the engine announces it: pending, with a summary and
/// nothing else (no output, no exit, no duration, no attempt).
fn announced(tool: &str, summary: &str, call: &str) -> ToolBody {
    ToolBody {
        tool: name(tool),
        summary: common::label(summary),
        call_id: common::id(call),
        output: None,
        exit_code: None,
        duration_ms: None,
        truncated: false,
        attempt: None,
        mcp_outcome: None,
        structured: None,
        attempt_owner: None,
        origin: None,
        operation: None,
        admitted_by: None,
        refusal: None,
        target: None,
        refused_by: None,
        mention: None,
    }
}

/// `done`, a tool item, as it stood earlier in `status`: not ended, and with
/// the body of a call that has shown nothing yet.
fn earlier(done: &Item, status: ItemStatus) -> Item {
    let ItemBody::Tool(body) = &done.body else {
        unreachable!("a tool item")
    };
    Item {
        status,
        body: ItemBody::Tool(ToolBody {
            output: None,
            exit_code: None,
            duration_ms: None,
            truncated: false,
            attempt: None,
            mcp_outcome: None,
            structured: None,
            attempt_owner: None,
            ..body.clone()
        }),
        ..running(done)
    }
}

/// S1 (the scenes of 20 November 2026): a call that waits behind a running
/// one. Every call is announced pending; the second stays pending until the
/// first has ended, then runs and completes.
fn tool_pending() -> Built {
    let first = item(
        80,
        ItemStatus::Completed,
        ItemBody::Tool(ToolBody {
            output: Some(common::content("Finished `dev` profile in 2.10s")),
            exit_code: Some(0),
            duration_ms: Some(2_100),
            ..announced("shell", "cargo check -p pool", "call-80")
        }),
    );
    let second = item(
        81,
        ItemStatus::Completed,
        ItemBody::Tool(ToolBody {
            output: Some(common::content("Finished `dev` profile in 12.40s")),
            exit_code: Some(0),
            duration_ms: Some(12_400),
            ..announced("shell", "cargo build -p pool", "call-81")
        }),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: earlier(&first, ItemStatus::Pending),
    });
    stream.durable(EventPayload::ItemCheckpoint {
        item: earlier(&first, ItemStatus::Running),
        covered_through: None,
    });
    stream.durable(EventPayload::ItemStarted {
        item: earlier(&second, ItemStatus::Pending),
    });
    stream.durable(EventPayload::ItemCompleted {
        item: first.clone(),
    });
    stream.durable(EventPayload::ItemCheckpoint {
        item: earlier(&second, ItemStatus::Running),
        covered_through: None,
    });
    stream.durable(EventPayload::ItemCompleted {
        item: second.clone(),
    });
    let expected = expectation(
        "tool_pending",
        &[ConformanceLeg::C1],
        vec![
            expect_item(&first, &["cargo check -p pool"], &[], false),
            expect_item(&second, &["cargo build -p pool"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// S2: a call that a person stops. What it wrote is kept; it has a duration
/// and no exit code.
fn tool_cancelled() -> Built {
    let stopped = item(
        82,
        ItemStatus::Cancelled,
        ItemBody::Tool(ToolBody {
            output: Some(common::content(
                "bench select/1k ... 412 ns/iter\nbench select/10k ... 4,090 ns/iter\nbench select/100k ...",
            )),
            duration_ms: Some(8_300),
            ..announced("shell", "cargo bench -p pool", "call-82")
        }),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: earlier(&stopped, ItemStatus::Pending),
    });
    stream.durable(EventPayload::ItemCheckpoint {
        item: earlier(&stopped, ItemStatus::Running),
        covered_through: None,
    });
    stream.durable(EventPayload::ItemCompleted {
        item: stopped.clone(),
    });
    let expected = expectation(
        "tool_cancelled",
        &[ConformanceLeg::C1],
        vec![expect_item(&stopped, &["cargo bench"], &[], false)],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// S3: a call that asks and is denied. The call is announced, its approval
/// opens, the call waits for it, the person denies, the request closes as
/// answered, the approval item ends `denied`, and the call ends denied
/// without running: its output is the word the model was told. The events
/// stand in the order the engine writes them.
fn tool_denied() -> Built {
    let requests = server_requests();
    let command = &requests[0];
    let call = item(
        7,
        ItemStatus::Denied,
        ItemBody::Tool(ToolBody {
            output: Some(common::content("denied by you")),
            ..announced("shell", "cargo test -p pool select::", "call-7")
        }),
    );
    let asked = item(
        8,
        ItemStatus::AwaitingApproval,
        common::approval_of(1, ApprovalKind::Command, None),
    );
    let denied = item(
        8,
        ItemStatus::Denied,
        common::approval_of(1, ApprovalKind::Command, Some(ApprovalDecision::Deny)),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: earlier(&call, ItemStatus::Pending),
    });
    stream.durable(EventPayload::ItemStarted { item: asked });
    stream.durable(EventPayload::ItemCheckpoint {
        item: earlier(&call, ItemStatus::AwaitingApproval),
        covered_through: None,
    });
    stream.durable(EventPayload::RequestOpened {
        request: command.clone(),
    });
    // The engine's order: the answer closes the request first, then
    // completes the approval item, then resolves the call
    // (hv-engine's `request_answer`).
    stream.durable(EventPayload::RequestClosed {
        withdrawal: Withdrawal::new(
            &DecisionIdentity::of_request(command),
            WithdrawalReason::Answered,
        )
        .expect("withdrawal"),
    });
    stream.durable(EventPayload::ItemCompleted {
        item: denied.clone(),
    });
    stream.durable(EventPayload::ItemCompleted { item: call.clone() });
    let expected = expectation(
        "tool_denied",
        &[ConformanceLeg::C3],
        vec![
            expect_item(&call, &["cargo test"], &[], false),
            expect_item(&denied, &["cargo test"], &[], false),
        ],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// S4: a call that policy refuses before it runs. Nobody is asked. The
/// refusal is the call's output; it has no exit code and no duration.
fn tool_refused() -> Built {
    let refused = item(
        84,
        ItemStatus::Refused,
        ItemBody::Tool(ToolBody {
            output: Some(common::content(
                "refused: ../shared/cache is outside the workspace",
            )),
            ..announced("shell", "rm -rf ../shared/cache", "call-84")
        }),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: earlier(&refused, ItemStatus::Pending),
    });
    stream.durable(EventPayload::ItemCompleted {
        item: refused.clone(),
    });
    let expected = expectation(
        "tool_refused",
        &[ConformanceLeg::C1],
        vec![expect_item(&refused, &["rm -rf"], &[], false)],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// S5: a message that another model served than the one the session pins.
/// The item names both models and ends substituted. This scene is built from
/// the contract alone: `substituted` is a word of the contract that no engine
/// source writes on 20 November 2026 (Rocket!'s read; the engine writes the
/// two models on an item, and not the status word).
fn model_substituted() -> Built {
    let pinned = item(
        85,
        ItemStatus::Substituted,
        message(
            MessageRole::Assistant,
            Some("Select reads the 7-day window."),
        ),
    );
    let mut served = pinned.requested_model.clone().expect("a model item");
    served.model = name("sonnet");
    let substituted = Item {
        served_model: Some(served),
        ..pinned
    };
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: running(&substituted),
    });
    stream.durable(EventPayload::ItemCompleted {
        item: substituted.clone(),
    });
    let expected = expectation(
        "model_substituted",
        &[ConformanceLeg::C1],
        vec![expect_item(
            &substituted,
            &["Select reads the 7-day window."],
            &[],
            false,
        )],
        &[],
        Vec::new(),
        TurnState::Completed,
    );
    (stream.completed(), expected)
}

/// S6: a call that the engine interrupts with its turn. The two lines it
/// wrote are kept; it has no exit code. The turn ends interrupted.
fn tool_interrupted() -> Built {
    let cut = item(
        86,
        ItemStatus::Interrupted,
        ItemBody::Tool(ToolBody {
            output: Some(common::content(
                "running 14 tests\ntest select::window ... ok",
            )),
            ..announced("shell", "cargo test -p pool -- --nocapture", "call-86")
        }),
    );
    let mut stream = Stream::new();
    stream.durable(EventPayload::ItemStarted {
        item: earlier(&cut, ItemStatus::Pending),
    });
    stream.durable(EventPayload::ItemCheckpoint {
        item: earlier(&cut, ItemStatus::Running),
        covered_through: None,
    });
    stream.durable(EventPayload::ItemCompleted { item: cut.clone() });
    let expected = expectation(
        "tool_interrupted",
        &[ConformanceLeg::C1],
        vec![expect_item(&cut, &["cargo test"], &[], false)],
        &[],
        Vec::new(),
        TurnState::Interrupted,
    );
    (stream.ended(common::turn_interrupted()), expected)
}

fn streams() -> Vec<(&'static str, Vec<Event>, Expectation)> {
    let built = [
        ("transcript", transcript()),
        ("streaming_resume", streaming_resume()),
        ("approvals_race", approvals_race()),
        ("approval_waiting", approval_waiting()),
        ("reasoning_forms", reasoning_forms()),
        ("pty_block", pty_block()),
        ("agents_workflow", agents_workflow()),
        ("context_tree", context_tree()),
        ("artifacts_usage", artifacts_usage()),
        ("ownership", ownership()),
        ("result_cards", result_cards()),
        ("commission_cards", commission_cards()),
        ("checkpoint_watermark", checkpoint_watermark()),
        ("runtime_facts", runtime_facts()),
        ("tool_pending", tool_pending()),
        ("tool_cancelled", tool_cancelled()),
        ("tool_denied", tool_denied()),
        ("tool_refused", tool_refused()),
        ("model_substituted", model_substituted()),
        ("tool_interrupted", tool_interrupted()),
    ];
    built
        .into_iter()
        .map(|(name, (events, expected))| (name, events, expected))
        .collect()
}

/// The exact bytes of a stream's two files.
fn files_of(events: &[Event], expected: &Expectation) -> [(&'static str, String); 2] {
    let mut lines = String::new();
    for event in events {
        let message = Message::notification(Notification::new(event.clone()));
        // CONVERSATION_BODY_MAX_BYTES fixture, HC-3 item 4
        let bytes = encode(&message, BODY_MAX).expect("an event encodes");
        lines.push_str(&String::from_utf8(bytes).expect("UTF-8"));
        lines.push('\n');
    }
    let value = serde_json::to_value(expected).expect("expectation");
    [
        ("events.jsonl", lines),
        ("expect.json", schema::render(&value)),
    ]
}

fn write_stream(dir: &Path, files: &[(&'static str, String); 2]) {
    fs::create_dir_all(dir).expect("create a stream directory");
    for (name, text) in files {
        fs::write(dir.join(name), text).expect("write a stream file");
    }
}

#[test]
fn the_checked_in_streams_match_the_builders() {
    let root = conformance_dir();
    let built: BTreeMap<&str, [(&str, String); 2]> = streams()
        .into_iter()
        .map(|(name, events, expected)| (name, files_of(&events, &expected)))
        .collect();
    assert_eq!(
        built.len(),
        20,
        "twelve streams, S15's commission_cards, the six scenes of 20 November 2026 and \
         approval_waiting (the kit's status row, 21 November 2026)"
    );
    if std::env::var_os("HV_CONFORMANCE_BLESS").is_some() {
        if root.exists() {
            for entry in fs::read_dir(&root).expect("read the kit") {
                let path = entry.expect("entry").path();
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                if !built.contains_key(name) {
                    fs::remove_dir_all(&path).expect("remove a stale stream");
                }
            }
        }
        for (name, files) in &built {
            write_stream(&root.join(name), files);
        }
    }
    if let Some(out) = std::env::var_os("HV_CONFORMANCE_OUT") {
        for (name, files) in &built {
            write_stream(&Path::new(&out).join(name), files);
        }
    }
    let mut problems = Vec::new();
    for (name, files) in &built {
        for (file, text) in files {
            match fs::read_to_string(root.join(name).join(file)) {
                Ok(found) if found == *text => {}
                Ok(_) => problems.push(format!("{name}/{file}: differs from its builder")),
                Err(_) => problems.push(format!("{name}/{file}: missing")),
            }
        }
    }
    let entries = fs::read_dir(&root).map(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>()
    });
    for name in entries.unwrap_or_default() {
        if !built.contains_key(name.as_str()) {
            problems.push(format!("{name}: stale extra stream"));
        }
    }
    assert!(
        problems.is_empty(),
        "conformance kit drift (bless with HV_CONFORMANCE_BLESS=1):\n{}",
        problems.join("\n")
    );
}

/// Whether events of this kind are live-only, with no cursor.
fn live_only(payload: &EventPayload) -> bool {
    matches!(
        payload,
        EventPayload::ItemDelta { .. }
            | EventPayload::UsageUpdated { .. }
            | EventPayload::TurnWaiting(_)
    )
}

/// The items of `events` after folding, in the order they first appeared.
fn fold(events: &[Event]) -> Vec<Item> {
    let mut order: Vec<ItemId> = Vec::new();
    let mut latest: BTreeMap<ItemId, Item> = BTreeMap::new();
    for event in events {
        if let EventPayload::ItemStarted { item }
        | EventPayload::ItemCheckpoint { item, .. }
        | EventPayload::ItemCompleted { item } = &event.payload
        {
            if !latest.contains_key(&item.id) {
                order.push(item.id.clone());
            }
            latest.insert(item.id.clone(), item.clone());
        }
    }
    order
        .iter()
        .filter_map(|id| latest.get(id).cloned())
        .collect()
}

/// How a stream may end: with `turn_completed` or `resync`; or, after its
/// last turn's completion, with result cards that hang from that ended turn,
/// each card's item started awaiting acceptance and then its request opened,
/// and nothing else. hv-engine's `open_result` makes a result card only for
/// a turn that has completed, and no turn event follows it (Rocket!'s read
/// of 20 November 2026).
fn end_problem(name: &str, events: &[Event]) -> Option<String> {
    if let Some(EventPayload::TurnCompleted { .. } | EventPayload::Resync { .. }) =
        events.last().map(|event| &event.payload)
    {
        return None;
    }
    let Some(ended) = events
        .iter()
        .rposition(|event| matches!(event.payload, EventPayload::TurnCompleted { .. }))
    else {
        return Some(format!(
            "{name}: the last event is not turn_completed or resync"
        ));
    };
    let after = &events[ended + 1..];
    let cards_only = after.len().is_multiple_of(2)
        && after
            .chunks(2)
            .all(|pair| match (&pair[0].payload, &pair[1].payload) {
                (EventPayload::ItemStarted { item }, EventPayload::RequestOpened { request }) => {
                    item.status == ItemStatus::AwaitingApproval
                        && matches!(item.body, ItemBody::Result(_))
                        && matches!(request.payload, ServerRequestPayload::Result(_))
                        && request.item == item.id
                }
                _ => false,
            });
    (!cards_only).then(|| {
        format!(
            "{name}: after its last turn_completed the stream holds more than result cards started and opened"
        )
    })
}

/// Every rule a stream and its expectation break.
fn stream_problems(name: &str, events: &[Event], expected: &Expectation) -> Vec<String> {
    let mut problems = Vec::new();
    match events.first().map(|event| &event.payload) {
        Some(EventPayload::ThreadUpdated { .. }) => {}
        _ => problems.push(format!("{name}: the first event is not thread_updated")),
    }
    problems.extend(end_problem(name, events));
    let mut last_cursor = 0u32;
    for (index, event) in events.iter().enumerate() {
        match (&event.cursor, live_only(&event.payload)) {
            (Some(_), true) => problems.push(format!("{name}: live event {index} has a cursor")),
            (None, false) => problems.push(format!("{name}: durable event {index} has no cursor")),
            (Some(cursor), false) => {
                let number: u32 = cursor
                    .as_str()
                    .trim_start_matches("c-")
                    .parse()
                    .unwrap_or_default();
                if number <= last_cursor {
                    problems.push(format!("{name}: cursor {cursor} is out of order"));
                }
                last_cursor = number;
            }
            (None, true) => {}
        }
    }
    if expected.stream.as_str() != name {
        problems.push(format!("{name}: the expectation names {}", expected.stream));
    }
    if expected.claims.is_empty() {
        problems.push(format!("{name}: claims no leg"));
    }
    let folded = fold(events);
    let ids: Vec<&ItemId> = folded.iter().map(|item| &item.id).collect();
    let expected_ids: Vec<&ItemId> = expected.items.iter().map(|item| &item.item).collect();
    if ids != expected_ids {
        problems.push(format!(
            "{name}: expected items {expected_ids:?}, the fold shows {ids:?}"
        ));
    }
    let declaration = presentation();
    for want in &expected.items {
        let Some(found) = folded.iter().find(|item| item.id == want.item) else {
            continue;
        };
        if found.body.kind() != want.kind || found.status != want.status {
            problems.push(format!("{name}: {} kind or status differs", want.item));
        }
        if found.actions != want.actions {
            problems.push(format!("{name}: {} actions differ", want.item));
        }
        let declared = declaration.declaration(want.kind).expect("declared");
        if !declared.statuses.contains(&want.status) {
            problems.push(format!("{name}: {} status is not declared", want.item));
        }
        if want.must_show.is_empty() {
            problems.push(format!("{name}: {} has nothing to show", want.item));
        }
    }
    for gap in &expected.gaps {
        if !ids.contains(&gap) {
            problems.push(format!("{name}: gap {gap} names no item"));
        }
    }
    // Hidden text is in the stream, so its check is never vacuous.
    let bytes: String = events
        .iter()
        .map(|event| serde_json::to_string(event).expect("event"))
        .collect();
    for hidden in &expected.hidden_text {
        if !bytes.contains(hidden.as_str()) {
            problems.push(format!("{name}: hidden text {hidden} is not in the stream"));
        }
    }
    problems
}

#[test]
fn every_stream_keeps_the_kit_rules() {
    let mut problems = Vec::new();
    let mut claimed = BTreeSet::new();
    for (name, events, expected) in streams() {
        problems.extend(stream_problems(name, &events, &expected));
        claimed.extend(expected.claims.iter().copied());
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let all: BTreeSet<ConformanceLeg> = ConformanceLeg::ALL.iter().copied().collect();
    assert_eq!(claimed, all, "every leg has a stream");
}

/// The rules catch a planted stream: a missing first event, a cursor on a
/// delta, an expectation naming an absent item and a status flipped.
#[test]
fn the_kit_rules_catch_a_planted_stream() {
    let (mut events, mut expected) = streaming_resume();
    events.remove(0);
    if let Some(delta) = events
        .iter_mut()
        .find(|event| matches!(event.payload, EventPayload::ItemDelta { .. }))
    {
        delta.cursor = Some(cursor(99));
    }
    let mut items = expected.items.clone().into_inner();
    items[0].status = ItemStatus::Completed;
    items.push(ItemExpectation {
        item: item_id(99),
        ..items[0].clone()
    });
    expected.items = BoundedVec::new(items).expect("items");
    let problems = stream_problems("streaming_resume", &events, &expected);
    for wanted in [
        "streaming_resume: the first event is not thread_updated",
        "streaming_resume: live event 2 has a cursor",
        "streaming_resume: i-11 kind or status differs",
    ] {
        assert!(
            problems.iter().any(|problem| problem == wanted),
            "missed {wanted}: {problems:?}"
        );
    }
    assert!(
        problems
            .iter()
            .any(|problem| problem.starts_with("streaming_resume: expected items")),
        "{problems:?}"
    );
}

/// `turn_waiting` is in the hand list of live-only kinds, the kit holds one
/// such event with no cursor, and the kit's rules refuse it with a cursor.
#[test]
fn turn_waiting_is_live_only_in_the_kit() {
    assert!(live_only(
        &EventPayload::TurnWaiting(common::turn_waiting())
    ));
    let (mut events, expected) = artifacts_usage();
    let places: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| matches!(event.payload, EventPayload::TurnWaiting(_)))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        places.len(),
        1,
        "one turn_waiting event in the kit's stream"
    );
    let at = places[0];
    assert_eq!(events[at].cursor, None, "a live-only event has no cursor");
    assert!(
        stream_problems("artifacts_usage", &events, &expected).is_empty(),
        "the stream keeps the kit's rules as built"
    );
    // The same line in every other stream: none carries the kind.
    let elsewhere = streams()
        .into_iter()
        .filter(|(name, _, _)| *name != "artifacts_usage")
        .flat_map(|(_, events, _)| events)
        .filter(|event| matches!(event.payload, EventPayload::TurnWaiting(_)))
        .count();
    assert_eq!(elsewhere, 0, "the kit holds the kind in one stream only");
    // A journalled turn_waiting (a cursor minted for it) is caught.
    events[at].cursor = Some(cursor(99));
    let problems = stream_problems("artifacts_usage", &events, &expected);
    let wanted = format!("artifacts_usage: live event {at} has a cursor");
    assert!(problems.contains(&wanted), "missed {wanted}: {problems:?}");
}

/// The notification-only road gives, for every line of every recorded stream, exactly the value the full
/// decode gives (the browser's conversation module decodes events by that road only).
#[test]
fn every_recorded_line_decodes_on_the_notification_only_road_as_the_full_decode_does() {
    let mut lines_read = 0;
    for (name, events, expected) in streams() {
        let [(_, lines), _] = files_of(&events, &expected);
        for (index, line) in lines.lines().enumerate() {
            let full = match decode(line.as_bytes(), BODY_MAX) {
                Ok(Message::Notification(notification)) => *notification,
                other => panic!("{name} line {index}: the full decode gives {other:?}"),
            };
            let only = decode_notification(line.as_bytes(), BODY_MAX)
                .unwrap_or_else(|error| panic!("{name} line {index}: {error}"));
            assert_eq!(only, full, "{name} line {index}");
            lines_read += 1;
        }
    }
    assert!(lines_read > 0, "the recorded set holds lines");
}

#[test]
fn every_line_and_expectation_decodes_strictly() {
    for (name, events, expected) in streams() {
        let [(_, lines), (_, expect_json)] = files_of(&events, &expected);
        let mut decoded = Vec::new();
        for line in lines.lines() {
            // CONVERSATION_BODY_MAX_BYTES fixture, HC-3 item 4
            let notification = decode_notification(line.as_bytes(), BODY_MAX)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            decoded.push(notification.params);
        }
        assert_eq!(decoded, events, "{name}");
        let back: Expectation = decode_document(expect_json.as_bytes(), BODY_MAX)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(back, expected, "{name}");
    }
}

/// What a request is, for the engine's order of its close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestSort {
    /// A tool approval: command, file change or permissions.
    ToolApproval,
    /// A result card.
    ResultCard,
    /// A commission card.
    CommissionCard,
    /// Another kind of request.
    Other,
}

fn request_sort(payload: &ServerRequestPayload) -> RequestSort {
    match payload {
        ServerRequestPayload::ApprovalCommand(_)
        | ServerRequestPayload::ApprovalFileChange(_)
        | ServerRequestPayload::ApprovalPermissions(_) => RequestSort::ToolApproval,
        ServerRequestPayload::Result(_) => RequestSort::ResultCard,
        ServerRequestPayload::Commission(_) => RequestSort::CommissionCard,
        _ => RequestSort::Other,
    }
}

/// Every close in `events` that the engine cannot write, by the close's
/// reason (hv-engine, read on 20 November 2026). `answered`: a tool approval
/// closes before its item ends, a card completes before it closes.
/// `cancelled`: only a tool approval of an interrupted turn, closed before
/// its item ends. `generation_ended`: either order (live, the close comes
/// first; the recovery after a restart ends the item first). `superseded`:
/// only a result card, completed before it closes.
fn close_order_problems(name: &str, events: &[Event]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut sorts = BTreeMap::new();
    let mut ends = BTreeMap::new();
    for (at, event) in events.iter().enumerate() {
        if let EventPayload::ItemCompleted { item } = &event.payload {
            ends.entry(item.id.clone()).or_insert(at);
        }
    }
    for (at, event) in events.iter().enumerate() {
        match &event.payload {
            EventPayload::RequestOpened { request } => {
                sorts.insert(request.request.clone(), request_sort(&request.payload));
            }
            EventPayload::RequestClosed { withdrawal } => {
                let Some(&sort) = sorts.get(&withdrawal.request) else {
                    problems.push(format!(
                        "{name}: {} closes and was never opened",
                        withdrawal.request
                    ));
                    continue;
                };
                let (request, item) = (&withdrawal.request, &withdrawal.item);
                let ended_before = ends.get(item).is_some_and(|end| *end < at);
                let card = matches!(sort, RequestSort::ResultCard | RequestSort::CommissionCard);
                match withdrawal.reason {
                    WithdrawalReason::Answered if sort == RequestSort::ToolApproval && ended_before => {
                        problems.push(format!(
                            "{name}: {request} is an answered tool approval and closes after its item {item} ends; the engine closes it first"
                        ));
                    }
                    WithdrawalReason::Answered if card && !ended_before => {
                        problems.push(format!(
                            "{name}: {request} is an answered card and closes before its item {item} completes; the engine completes the card first"
                        ));
                    }
                    WithdrawalReason::Cancelled if sort != RequestSort::ToolApproval => {
                        problems.push(format!(
                            "{name}: {request} closes as cancelled, and only a tool approval of an interrupted turn is cancelled"
                        ));
                    }
                    WithdrawalReason::Cancelled if ended_before => problems.push(format!(
                        "{name}: {request} closes as cancelled after its item {item} ends; the engine closes it first"
                    )),
                    WithdrawalReason::Superseded if sort != RequestSort::ResultCard => {
                        problems.push(format!(
                            "{name}: {request} closes as superseded, and only a result card is superseded"
                        ));
                    }
                    WithdrawalReason::Superseded if !ended_before => problems.push(format!(
                        "{name}: {request} is a superseded result card and closes before its item {item} completes; the engine completes the old card first"
                    )),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    problems
}

/// Every stream of the kit closes each request as hv-engine can write it,
/// by the close's reason (read on 20 November 2026; see
/// `close_order_problems`). A scene the engine cannot write is a fault of the
/// kit.
#[test]
fn every_request_closes_in_the_engines_order_for_its_kind() {
    let mut problems = Vec::new();
    for (name, events, _) in streams() {
        problems.extend(close_order_problems(name, &events));
        problems.extend(start_order_problems(name, &events));
        problems.extend(result_operation_problems(name, &events));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Every result request in `events` whose operation id is not its card's
/// Work operation: hv-engine opens a result request with the card's own
/// `work_operation_id` as its operation id (`open_result`, read on
/// 20 November 2026).
fn result_operation_problems(name: &str, events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match &event.payload {
            EventPayload::RequestOpened { request } => match &request.payload {
                ServerRequestPayload::Result(result)
                    if request.operation_id != result.work_operation_id =>
                {
                    Some(format!(
                        "{name}: {} opens with operation {:?} and its card names the Work operation {:?}; the engine opens it with the card's own",
                        request.request, request.operation_id, result.work_operation_id
                    ))
                }
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// The item an event carries whole, if any.
fn carried_item(payload: &EventPayload) -> Option<&Item> {
    match payload {
        EventPayload::ItemStarted { item }
        | EventPayload::ItemCheckpoint { item, .. }
        | EventPayload::ItemCompleted { item } => Some(item),
        _ => None,
    }
}

/// Every start in `events` that the engine cannot write. hv-engine mints an
/// item, its parent and its start time when it writes the item's first
/// event (Rocket!'s read of 20 November 2026), so an item whose parent the
/// stream holds starts after that parent has started, and start times never
/// decrease along the stream. A parent the stream does not hold is an item
/// from before the scene.
fn start_order_problems(name: &str, events: &[Event]) -> Vec<String> {
    let held: BTreeSet<&ItemId> = events
        .iter()
        .filter_map(|event| carried_item(&event.payload))
        .map(|item| &item.id)
        .collect();
    let mut problems = Vec::new();
    let mut started: BTreeSet<&ItemId> = BTreeSet::new();
    let mut latest: Option<(&ItemId, u64)> = None;
    for event in events {
        let EventPayload::ItemStarted { item } = &event.payload else {
            continue;
        };
        if let Some(parent) = &item.parent
            && held.contains(parent)
            && !started.contains(parent)
        {
            problems.push(format!(
                "{name}: {} starts before its parent {parent} has started",
                item.id
            ));
        }
        if let Some((before, at)) = latest
            && item.started_at_unix_ms < at
        {
            problems.push(format!(
                "{name}: {} starts at {} after {before}, which started later at {at}",
                item.id, item.started_at_unix_ms
            ));
        }
        latest = Some((&item.id, item.started_at_unix_ms));
        started.insert(&item.id);
    }
    problems
}

/// Member 14's kit statement (integration's form of 21 November 2026, Rocket!'s
/// (a)): a Result awaiting acceptance is not an approval, so its expectation
/// requires no status role and names `status-approval` as a role no span of its
/// row may carry; every other item excludes none. Read from the committed kit,
/// so the statement is the kit's, not the leg's.
#[test]
fn a_waiting_result_states_that_its_row_carries_no_approval_role() {
    let path = conformance_dir().join("result_cards").join("expect.json");
    let text = fs::read_to_string(&path).expect("result_cards/expect.json");
    let expect: serde_json::Value = serde_json::from_str(&text).expect("JSON");
    let items = expect["items"].as_array().expect("items");
    for item in items {
        let id = item["item"].as_str().expect("item id");
        let waiting_result = item["kind"] == "result" && item["status"] == "awaiting_approval";
        let (role, absent) = (&item["status_role"], item.get("status_role_absent"));
        if waiting_result {
            assert!(
                role.is_null(),
                "{id}: a waiting Result requires no status role"
            );
            assert_eq!(
                absent.and_then(|value| value.as_str()),
                Some("status-approval"),
                "{id}: a waiting Result names status-approval as absent"
            );
        } else {
            assert!(
                absent.is_some_and(|value| value.is_null()),
                "{id}: no role is excluded, written null"
            );
        }
    }
}

/// The kit's status row (rocket-review's finding on member 14, class C; the
/// coordinator's placement of 21 November 2026): `result_cards`, whose only
/// open requests at its end are Results awaiting acceptance, states a row
/// that reads no "needs approval" and never status-approval;
/// `approval_waiting`, with one approval waiting, states a row that reads
/// "needs approval" in status-approval; every other stream states none,
/// written null. Read from the committed kit, so the statement is the kit's.
#[test]
fn the_kit_states_the_status_row_of_a_waiting_result_and_of_a_waiting_approval() {
    let mut stated = Vec::new();
    for entry in fs::read_dir(conformance_dir()).expect("the kit") {
        let dir = entry.expect("an entry").path();
        let Ok(text) = fs::read_to_string(dir.join("expect.json")) else {
            continue;
        };
        let expect: serde_json::Value = serde_json::from_str(&text).expect("JSON");
        let stream = expect["stream"].as_str().expect("stream").to_owned();
        let row = expect.get("status_row").expect("status_row is written");
        if row.is_null() {
            continue;
        }
        let (show, hide) = (&row["must_show"], &row["must_hide"]);
        let needs = serde_json::json!(["needs approval"]);
        match stream.as_str() {
            "result_cards" => {
                assert_eq!(hide, &needs, "{stream}: hides the approval words");
                assert_eq!(show, &serde_json::json!([]), "{stream}");
                assert!(row["role"].is_null(), "{stream}: any role will do");
                assert_eq!(row["role_absent"], "status-approval", "{stream}");
            }
            "approval_waiting" => {
                assert_eq!(show, &needs, "{stream}: shows the approval words");
                assert_eq!(hide, &serde_json::json!([]), "{stream}");
                assert_eq!(row["role"], "status-approval", "{stream}");
                assert!(row["role_absent"].is_null(), "{stream}");
            }
            other => panic!("{other}: a status row the kit does not name"),
        }
        stated.push(stream);
    }
    stated.sort();
    assert_eq!(stated, ["approval_waiting", "result_cards"]);
}
