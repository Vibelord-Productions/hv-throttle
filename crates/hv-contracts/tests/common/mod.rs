//! Fixtures for the `rocket.app/1` tests: one value per message kind.
//!
//! The pool and model names (`claude`, `fable`) are illustrative fixture
//! values (PRD section 10.1, class 5), not defaults of anything.
#![allow(dead_code)]

use hv_contracts::conversation::rocket_app::*;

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
        created_at_unix_ms: T0,
        head: Some(item_id(8)),
        active_turn: None,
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
        created_at_unix_ms: T0,
        head: None,
        active_turn: None,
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

fn actions(kind: ItemKind) -> BoundedVec<ActionId, LIST_MAX> {
    if kind == ItemKind::Approval {
        names(&[ACTION_ITEM_EXPAND, ACTION_ITEM_COPY, ACTION_APPROVAL_ANSWER])
    } else {
        names(&[ACTION_ITEM_EXPAND, ACTION_ITEM_COPY])
    }
}

pub fn item(n: u32, status: ItemStatus, body: ItemBody) -> Item {
    let produced_by_model = matches!(
        &body,
        ItemBody::Reasoning(_)
            | ItemBody::Tool(_)
            | ItemBody::FileChange(_)
            | ItemBody::Message(MessageBody {
                role: MessageRole::Assistant,
                ..
            })
    );
    Item {
        id: item_id(n),
        thread: thread_id(),
        turn: turn_id(),
        parent: if n == 1 { None } else { Some(item_id(n - 1)) },
        engine: Engine::Native,
        requested_model: produced_by_model.then(model),
        served_model: (produced_by_model && status.is_terminal()).then(model),
        started_at_unix_ms: T0 + u64::from(n) * 100,
        completed_at_unix_ms: status.is_terminal().then_some(T0 + u64::from(n) * 100 + 50),
        status,
        actions: actions(body.kind()),
        body,
    }
}

pub fn message(role: MessageRole, text: Option<&str>) -> ItemBody {
    ItemBody::Message(MessageBody {
        role,
        text: text.map(content),
        truncated: false,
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
    })
}

pub fn failed_tool() -> ItemBody {
    ItemBody::Tool(ToolBody {
        tool: name("shell"),
        summary: label("false"),
        call_id: id("call-2"),
        output: None,
        exit_code: Some(-1),
        duration_ms: None,
        truncated: true,
        attempt: None,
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

pub fn approval(decision: Option<ApprovalDecision>) -> ItemBody {
    ItemBody::Approval(ApprovalBody {
        request: request_id(1),
        revision: Revision(1),
        kind: ApprovalKind::Command,
        summary: label("cargo test -p pool select::"),
        risk_flags: BoundedVec::new(vec![RiskFlag::Network]).expect("flags"),
        decision,
    })
}

pub fn error_item() -> ItemBody {
    ItemBody::Error(ErrorBody {
        code: name("pool_refused"),
        message: short("codex refused: 5h window full until 16:00 UTC"),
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
            approval(Some(ApprovalDecision::AllowOnce)),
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
    ]
}

fn server_request(n: u32, payload: ServerRequestPayload) -> ServerRequest {
    ServerRequest {
        request: request_id(n),
        revision: Revision(1),
        thread: thread_id(),
        turn: turn_id(),
        item: if n == 1 { Some(item_id(8)) } else { None },
        generation: Generation(1),
        opened_at_unix_ms: T0 + 800,
        payload,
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
    ]
}

pub fn answer(n: u32, body: AnswerBody) -> Answer {
    Answer {
        request: request_id(n),
        revision: Revision(1),
        operation_id: op(10 + n as u8),
        expected_generation: Generation(1),
        body,
    }
}

/// One request per method: the ten client methods and the five server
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
        AnswerBody::Cancel {},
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
    ];
    let mut results = vec![
        ResultBody::Initialize(InitializeResult {
            protocol: name(PROTOCOL_ID),
            version: PROTOCOL_VERSION,
            engine_generation: Generation(1),
            capabilities: names(&["threads", "turns", "requests", "events", "pages"]),
            max_body_bytes: BODY_MAX as u64,
            pages: true,
        }),
        ResultBody::ThreadStart(ThreadResult {
            thread: bare_thread(),
        }),
        ResultBody::ThreadResume(ThreadResult { thread: thread() }),
        ResultBody::ThreadRead(ThreadReadResult {
            thread: thread(),
            items: BoundedVec::new(items_every_kind()).expect("items"),
            next: Some(item_id(13)),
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
            revision: Revision(1),
            outcome: AnswerOutcome::Committed {},
        }),
        ResultBody::EventsSubscribe(SubscribeResult {
            thread: thread_id(),
            cursor: cursor(9),
            replayed: 9,
        }),
    ];
    for (request, body) in server_requests().iter().zip(answers) {
        let n = match request.request.as_str() {
            "req-1" => 1,
            "req-2" => 2,
            "req-3" => 3,
            "req-4" => 4,
            _ => 5,
        };
        let reply = answer(n, body);
        results.push(match request.payload {
            ServerRequestPayload::ApprovalCommand(_) => ResultBody::ApprovalCommand(reply),
            ServerRequestPayload::ApprovalFileChange(_) => ResultBody::ApprovalFileChange(reply),
            ServerRequestPayload::ApprovalPermissions(_) => ResultBody::ApprovalPermissions(reply),
            ServerRequestPayload::InputRequest(_) => ResultBody::InputRequest(reply),
            ServerRequestPayload::McpElicitation(_) => ResultBody::McpElicitation(reply),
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
        durable(4, EventPayload::ItemCheckpoint { item: checkpoint }),
        durable(5, EventPayload::ItemCompleted { item: done }),
        durable(6, EventPayload::RequestOpened { request }),
        durable(
            7,
            EventPayload::RequestClosed {
                withdrawal: Withdrawal {
                    request: request_id(1),
                    revision: Revision(1),
                    reason: WithdrawalReason::Answered,
                },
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
            .map(|(n, m)| (n, Message::Notification(m))),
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
