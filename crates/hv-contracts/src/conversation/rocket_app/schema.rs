//! The `rocket.app/1` schema export inside the lanes2 schema subset (PRD
//! section 5B.12, "Transports and schema"; harness model HC-3 item 3).
//!
//! Hand-written, mirroring `lanes-protocol` `src/schema/mod.rs` at bw-tools
//! `3f5742997d` so a later merge is mechanical. The subset is JSON Schema
//! draft 2020-12 restricted to `$schema`, `$id`, `title`, `description`,
//! `type`, `properties`, `required`, `additionalProperties`, `enum`,
//! `const`, `minLength`, `maxLength`, `minimum`, `maximum`, `maxItems`,
//! `items`, `oneOf`, `x-lanes-max-bytes` and `x-lanes-alphabet`. Every
//! document is self-contained (no `$ref`), so a generated decoder needs no
//! registry. Every object is strict, every string has an alphabet and a byte
//! bound, every array has `maxItems`, and every member is required: a member
//! that may be empty is `oneOf [<schema>, {"type": "null"}]` and present as
//! `null` (lanes2 FC-T1).
//!
//! The export is checked in under `crates/hv-contracts/schema/conversation/
//! rocket.app/` and `tests/schema_drift.rs` regenerates and compares it.

use serde_json::{Value, json};

use super::JSONRPC;
use super::agent::{AgentCard, ConsequenceClass, Isolation};
use super::catalog::{ModelCapabilities, ModelEntry};
use super::commission::{
    CommissionAnswer, CommissionCard, CommissionDecision, CommissionRecipe, CommissionSource,
    CommissionState, CommissionTerms,
};
use super::conformance::{
    ConformanceLeg, Expectation, ItemExpectation, Role, StatusRowExpectation,
};
use super::exec::{ExecLine, ExecResult, ExitReason, HeadlessHandling};
use super::extensions::{DiscoveryEmptyReason, HookEntry, McpServerStatus, SkillEntry};
use super::ids::{AgentId, ConnectionId, Cursor, ItemId, RequestId, RunId, ThreadId, TurnId};
use super::input::{
    BackgroundOwnerState, CancelReason, CloseMode, InboxDisposition, InputOwnership,
    OwnershipTransition,
};
use super::item::{
    ActionId, ApprovalBody, ArtifactBody, ArtifactState, AttemptOwner, BodyKind, BranchSummaryBody,
    CheckpointBody, CheckpointReason, CompactionBody, CompactionReason, ContentRef,
    ContextEditBody, ContextEditOp, ContextEditor, ErrorBody, FileChangeBody, Item, ItemBody,
    ItemKind, ItemUsage, LabelBody, McpCallOutcome, MessageBody, OmissionBody, OmissionReason,
    PagePart, PtyBlockBody, ReasoningBody, ReasoningOrigin, TableBody, TableRow, ToolBody,
};
use super::item::{RecoveryAction, RetainedObligation, UnresolvedState};
use super::method::{
    AgentInterruptParams, AgentListParams, AgentListResult, AgentResult, AgentSendParams,
    AgentSendResult, AgentSpawnParams, AgentWaitParams, AgentWaitResult, BranchScope,
    ConnectionCloseParams, ConnectionCloseResult, Event, EventPayload, HooksListResult,
    InitializeParams, InitializeResult, InputDispositionView, InputStatusParams, ItemPageParams,
    ItemPageResult, McpStatusResult, MethodName, ModelCapabilitiesParams, ModelListParams,
    ModelListResult, PageDirection, Params, REGISTERED_WORD_PATTERN, ResultBody, ReviewScope,
    ReviewStartParams, SchemaDigests, SkillsListResult, SubscribeParams, SubscribeResult,
    TURN_WAITING_CAUSES, TURN_WAITING_SCOPES, ThreadArchiveParams, ThreadForkParams,
    ThreadForkResult, ThreadListParams, ThreadListResult, ThreadPageFromParams, ThreadReadParams,
    ThreadReadResult, ThreadResult, ThreadResumeParams, ThreadScopeParams, ThreadStartParams,
    ThreadSummary, ThreadUpdateParams, TurnInterruptParams, TurnQueueResult, TurnResult,
    TurnStartParams, TurnSteerParams, TurnWaiting, UsageReadParams, WORKSPACE_PATH_MAX_BYTES,
    WorkflowListParams, WorkflowListResult, WorkflowResult, WorkflowResumeParams,
    WorkflowSaveParams, WorkflowSaveResult, WorkflowStartParams, WorkflowStatusParams,
    WorkspaceFilesParams, WorkspaceFilesResult, WorkspacePath,
};
use super::outcome::TurnOutcome;
use super::presentation::{KindDeclaration, Presentation, presentation};
use super::replay::{ReplayDisposition, ReplayEntry, ReplayReport};
use super::request::AnswerSurface;
use super::request::{
    Answer, AnswerBody, AnswerOutcome, AnswerResult, ApprovalCommand, ApprovalFileChange,
    ApprovalPermissions, DecisionFields, DecisionIdentity, DecisionKind, ElicitationField,
    ElicitationValue, InputRequest, McpElicitation, OptionRole, ServerRequest,
    ServerRequestPayload, Withdrawal,
};
use super::result::{
    Candidate, EvidenceLine, ResultAnswer, ResultCard, ResultCost, ResultDecision, ResultRequest,
    VerdictSummary,
};
use super::rpc::{ErrorData, ErrorResponse, JsonRpcTag, Notification, Request, Response, RpcError};
use super::telemetry::{ClassUsage, Coverage, TokenUsage, UsageReport, UsageView};
use super::thread::{Lineage, Thread, Turn};
use super::workflow::{
    PlanBody, PlanStage, StageState, WorkflowRunState, WorkflowRunView, WorkflowSource,
    WorkflowStageBody,
};
use crate::eval::{Outcome, RejectCategory, RejectReason};
use crate::ident::{
    BoundedVec, Content, Digest, Generation, Id, LIST_MAX, Label, Limit, NAME_MAX_BYTES, Name,
    Opaque, OperationId, PAGE_MAX_ITEMS, PROMPT_OPTIONS_MAX, Revision, ShortText,
    TABLE_COLUMNS_MAX, Text,
};
use crate::identity::{PrincipalKind, PrincipalRef};
use crate::model::{ModelRef, ReasoningForm, RequestClass, WireEnum};
use crate::ports::identity::NativeSessionId;

use crate::ports::checkout::GitObjectId;
use crate::ports::inference::{ArtefactKind, ReplaySubstitute};

pub use crate::schema::*;

fn empty() -> Value {
    object(Vec::new())
}

/// Every exported document as `(file name, schema)`, in export order: the
/// four frames, then the event, item, thread, turn, turn outcome, server
/// request, answer and withdrawal documents, then the input disposition and
/// decision identity documents, then the agent card, workflow stage, plan
/// and presentation documents, then the workflow run, model entry, model
/// capabilities and usage report documents, then the `rocket exec` line and
/// result documents and the conformance expectation document. The frame
/// documents embed every method's parameters and results, so a decoder
/// generated from `rpc_request` decodes every method.
pub fn documents() -> Vec<(String, Value)> {
    vec![
        document::<Request>(),
        document::<Response>(),
        document::<ErrorResponse>(),
        document::<Notification>(),
        document::<Event>(),
        document::<Item>(),
        document::<Thread>(),
        document::<Turn>(),
        document::<TurnOutcome>(),
        document::<ServerRequest>(),
        document::<Answer>(),
        document::<Withdrawal>(),
        document::<InputDispositionView>(),
        document::<DecisionIdentity>(),
        document::<AgentCard>(),
        document::<WorkflowStageBody>(),
        document::<PlanBody>(),
        document::<Presentation>(),
        document::<WorkflowRunView>(),
        document::<ModelEntry>(),
        document::<ModelCapabilities>(),
        document::<UsageReport>(),
        document::<ExecLine>(),
        document::<ExecResult>(),
        document::<Expectation>(),
    ]
}

/// The file name of an exported value: `<name>.json`.
pub fn value_file_name(name: &str) -> String {
    format!("{name}.json")
}

/// Every exported value as `(file name, value)`: the presentation
/// declaration (PRD section 5B.22 rule 2), written beside its schema as
/// `presentation.json`. The drift test and the export digest cover it.
pub fn values() -> Vec<(String, Value)> {
    let presentation = match serde_json::to_value(presentation()) {
        Ok(value) => value,
        Err(error) => unreachable!("the presentation declaration has no map keys: {error}"),
    };
    vec![(value_file_name(Presentation::NAME), presentation)]
}

/// The schema of the document named `name` (a file stem or a file name).
pub fn schema_by_name(name: &str) -> Option<Value> {
    let wanted = if name.ends_with(".schema.json") {
        name.to_owned()
    } else {
        file_name(name)
    };
    documents()
        .into_iter()
        .find(|(file, _)| *file == wanted)
        .map(|(_, schema)| schema)
}

/// The `rocket.app/1` method names: every method the export binds except
/// the Work port methods, which are bound on the session socket but belong
/// to the hv-node Work contract and export with it (coordinator's P3
/// ruling, 14 November 2026). `work/result` stays.
impl WireSchema for MethodName {
    fn schema() -> Value {
        let names: Vec<Value> = MethodName::ALL
            .iter()
            .filter(|method| !method.is_work_port_method())
            .map(|method| Value::from(method.wire()))
            .collect();
        json!({ "type": "string", "enum": names })
    }
}

impl WireSchema for JsonRpcTag {
    fn schema() -> Value {
        json!({ "const": JSONRPC })
    }
}

macro_rules! transparent {
    ($($name:ty => $inner:ty),* $(,)?) => {
        $(
            impl WireSchema for $name {
                fn schema() -> Value {
                    <$inner>::schema()
                }
            }
        )*
    };
}

transparent!(
    Generation => u64,
    Revision => u64,
    ThreadId => Id,
    TurnId => Id,
    ItemId => Id,
    RequestId => Id,
    ConnectionId => Id,
    AgentId => Id,
    RunId => Id,
    Cursor => Opaque,
);

macro_rules! wire_enum_schemas {
    ($($name:ty),* $(,)?) => {
        $(
            impl WireSchema for $name {
                fn schema() -> Value {
                    enum_schema::<$name>()
                }
            }
        )*
    };
}

wire_enum_schemas!(
    crate::ports::policy::RuleEffect,
    crate::ports::policy::PermissionMode,
    crate::ports::policy::WorkspaceTrust,
    crate::ports::hooks::HookClass,
    crate::conversation::index::AnsweredVia,
    crate::model::Engine,
    crate::model::RequestClass,
    crate::model::ReasoningForm,
    crate::model::RiskFlag,
    super::item::ItemStatus,
    super::item::ItemKind,
    super::item::MessageRole,
    super::item::ApprovalKind,
    super::item::ApprovalDecision,
    super::request::WithdrawnCode,
    super::thread::TurnState,
    super::item::ToolOperation,
    super::item::MessagePart,
    super::item::ToolRefusalKind,
    super::item::LeftOutReach,
    crate::mention::MentionKind,
    crate::model::GrantScope,
    super::turn_instructions::InstructionSource,
    super::turn_instructions::NotAppliedReason,
    crate::ports::work::DispositionRefusal,
    crate::run_receipt::UnknownReason,
    super::outcome::Execution,
    super::outcome::Validation,
    super::outcome::Durability,
    super::outcome::Delivery,
    super::outcome::Effects,
    super::request::WithdrawalReason,
    McpCallOutcome,
    AttemptOwner,
    BodyKind,
    PagePart,
    InputOwnership,
    OwnershipTransition,
    InboxDisposition,
    CancelReason,
    CloseMode,
    BackgroundOwnerState,
    super::method::ThreadAttention,
    DecisionKind,
    OptionRole,
    ResultDecision,
    CommissionDecision,
    PageDirection,
    BranchScope,
    ConsequenceClass,
    Isolation,
    StageState,
    CheckpointReason,
    CompactionReason,
    ContextEditOp,
    ContextEditor,
    OmissionReason,
    crate::ports::inference::InferenceRefusal,
    crate::ports::inference::RefusalCategory,
    crate::ports::inference::Control,
    crate::ports::inference::StripReason,
    crate::tools::effect::IsolationMechanism,
    ArtifactState,
    WorkflowRunState,
    UsageView,
    Coverage,
    DiscoveryEmptyReason,
    ExitReason,
    HeadlessHandling,
    Role,
    ConformanceLeg,
    RecoveryAction,
    AnswerSurface,
    ArtefactKind,
);

macro_rules! document {
    ($($name:ty => $file:literal, $title:literal;)*) => {
        $(
            impl WireDocument for $name {
                const NAME: &'static str = $file;
                const TITLE: &'static str = concat!($title, " rocket.app/1 (PRD 5B.12)");
            }
        )*
    };
}

document!(
    Request => "rpc_request", "JSON-RPC request";
    Response => "rpc_response", "JSON-RPC response";
    ErrorResponse => "rpc_error", "JSON-RPC error response";
    Notification => "rpc_notification", "JSON-RPC notification";
    Event => "event", "Event";
    Item => "item", "Item";
    Thread => "thread", "Thread";
    Turn => "turn", "Turn";
    TurnOutcome => "turn_outcome", "Turn outcome";
    ServerRequest => "server_request", "Server request";
    Answer => "answer", "Answer";
    Withdrawal => "withdrawal", "Withdrawal";
    InputDispositionView => "input_disposition", "Input disposition";
    DecisionIdentity => "decision_identity", "Decision identity";
    AgentCard => "agent_card", "Agent card";
    WorkflowStageBody => "workflow_stage", "Workflow stage";
    PlanBody => "plan", "Plan card";
    Presentation => "presentation", "Presentation declaration";
    WorkflowRunView => "workflow_run", "Workflow run";
    ModelEntry => "model_entry", "Model entry";
    ModelCapabilities => "model_capabilities", "Model capabilities";
    UsageReport => "usage_report", "Usage report";
    ExecLine => "exec_line", "rocket exec line";
    ExecResult => "exec_result", "rocket exec result";
    Expectation => "conformance_expectation", "Conformance expectation";
);

// Model.

impl WireSchema for ModelRef {
    fn schema() -> Value {
        object(vec![
            required::<Name>("pool"),
            required::<Name>("model"),
            required_nullable::<Name>("effort"),
        ])
    }
}

// Items.

impl WireSchema for Item {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("id"),
            required::<ThreadId>("thread"),
            required::<TurnId>("turn"),
            required_nullable::<ItemId>("parent"),
            required::<crate::model::Engine>("engine"),
            required_nullable::<ModelRef>("requested_model"),
            required_nullable::<ModelRef>("served_model"),
            required_nullable::<RequestClass>("request_class"),
            required_nullable::<ItemUsage>("usage"),
            required::<u64>("started_at_unix_ms"),
            required_nullable::<u64>("completed_at_unix_ms"),
            required::<super::item::ItemStatus>("status"),
            required::<BoundedVec<ActionId, LIST_MAX>>("actions"),
            required::<ItemBody>("body"),
            optional::<super::item::StretchSummary>("stretch_summary"),
        ])
    }
}

impl WireSchema for ItemBody {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                (ItemKind::Message.wire(), MessageBody::schema()),
                (ItemKind::Reasoning.wire(), ReasoningBody::schema()),
                (ItemKind::Tool.wire(), ToolBody::schema()),
                (ItemKind::FileChange.wire(), FileChangeBody::schema()),
                (ItemKind::Approval.wire(), ApprovalBody::schema()),
                (ItemKind::Error.wire(), ErrorBody::schema()),
                (ItemKind::PtyBlock.wire(), PtyBlockBody::schema()),
                (ItemKind::Agent.wire(), AgentCard::schema()),
                (ItemKind::WorkflowStage.wire(), WorkflowStageBody::schema()),
                (ItemKind::Plan.wire(), PlanBody::schema()),
                (ItemKind::Checkpoint.wire(), CheckpointBody::schema()),
                (ItemKind::Compaction.wire(), CompactionBody::schema()),
                (ItemKind::ContextEdit.wire(), ContextEditBody::schema()),
                (ItemKind::Label.wire(), LabelBody::schema()),
                (ItemKind::BranchSummary.wire(), BranchSummaryBody::schema()),
                (ItemKind::Omission.wire(), OmissionBody::schema()),
                (ItemKind::Artifact.wire(), ArtifactBody::schema()),
                (ItemKind::Result.wire(), ResultCard::schema()),
                (ItemKind::Commission.wire(), CommissionCard::schema()),
                (
                    ItemKind::Explainer.wire(),
                    super::item::ExplainerBody::schema(),
                ),
            ],
        )
    }
}

impl WireSchema for MessageBody {
    fn schema() -> Value {
        object(vec![
            required::<super::item::MessageRole>("role"),
            required_nullable::<super::item::ReplyControls>("controls"),
            required_nullable::<Content>("text"),
            required::<bool>("truncated"),
            optional::<
                BoundedVec<crate::upload::UploadRef, { super::item::MESSAGE_ATTACHMENTS_MAX }>,
            >("attachments"),
            optional::<super::item::MessagePart>("part"),
        ])
    }
}

/// A stored copy in the uploads place (`crate::upload::UploadRef`), as a
/// message attaches it (record word 4, R11).
impl WireSchema for crate::upload::UploadRef {
    fn schema() -> Value {
        object(vec![
            required::<Id>("id"),
            required::<Name>("name"),
            required::<Name>("media_type"),
            required_schema("bytes", json!({ "type": "integer", "minimum": 1 })),
            required::<Name>("sha256"),
        ])
    }
}

impl WireSchema for super::item::ReplyControls {
    fn schema() -> Value {
        use crate::ports::inference::{CONTROLS_MAX, Control, RefusedControl, StrippedControl};
        object(vec![
            required::<BoundedVec<Control, CONTROLS_MAX>>("forwarded"),
            required::<BoundedVec<RefusedControl, CONTROLS_MAX>>("refused"),
            required::<BoundedVec<StrippedControl, CONTROLS_MAX>>("stripped"),
            required::<BoundedVec<Control, CONTROLS_MAX>>("unknown"),
        ])
    }
}

impl WireSchema for crate::ports::inference::RefusedControl {
    fn schema() -> Value {
        object(vec![
            required::<crate::ports::inference::Control>("control"),
            required_nullable::<Name>("item"),
            required::<crate::ports::inference::InferenceRefusal>("reason"),
        ])
    }
}

impl WireSchema for crate::ports::inference::StrippedControl {
    fn schema() -> Value {
        object(vec![
            required::<crate::ports::inference::Control>("control"),
            required_nullable::<Name>("item"),
            required::<crate::ports::inference::StripReason>("reason"),
            required::<Name>("policy"),
        ])
    }
}

impl WireSchema for ReasoningOrigin {
    fn schema() -> Value {
        object(vec![
            required::<Name>("provider"),
            required::<Name>("model"),
            required::<crate::model::Engine>("engine"),
        ])
    }
}

impl WireSchema for ReasoningBody {
    fn schema() -> Value {
        object(vec![
            required::<crate::model::ReasoningForm>("form"),
            required::<ReasoningOrigin>("origin"),
            required_nullable::<Content>("text"),
            required_nullable::<u64>("opaque_bytes"),
            required_nullable::<Name>("reasoning_scope"),
        ])
    }
}

impl WireSchema for ToolBody {
    fn schema() -> Value {
        object(vec![
            required::<Name>("tool"),
            required::<Label>("summary"),
            required::<Id>("call_id"),
            required_nullable::<Content>("output"),
            required_nullable::<i64>("exit_code"),
            required_nullable::<u64>("duration_ms"),
            required::<bool>("truncated"),
            required_nullable::<Id>("attempt"),
            required_nullable::<McpCallOutcome>("mcp_outcome"),
            required_nullable::<TableBody>("structured"),
            required_nullable::<AttemptOwner>("attempt_owner"),
            optional::<super::item::ToolOrigin>("origin"),
            optional::<super::item::ToolOperation>("operation"),
            optional::<super::item::ToolTarget>("target"),
            optional::<super::item::AdmittedBy>("admitted_by"),
            optional::<super::item::ToolRefusal>("refusal"),
            optional::<super::item::ToolDecisionSource>("refused_by"),
            optional::<crate::mention::MentionRef>("mention"),
        ])
    }
}

impl WireSchema for super::item::ToolTarget {
    fn schema() -> Value {
        object(vec![
            required_nullable::<Label>("path"),
            required_nullable::<Label>("host"),
        ])
    }
}

impl WireSchema for super::item::AdmittedBy {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("asked", empty()),
                ("rule", object(vec![required::<Name>("rule")])),
                (
                    "grant",
                    object(vec![required::<crate::model::GrantScope>("scope")]),
                ),
                ("lfg", empty()),
            ],
        )
    }
}

impl WireSchema for super::item::ToolRefusal {
    fn schema() -> Value {
        object(vec![
            required::<super::item::ToolRefusalKind>("kind"),
            required::<Content>("pattern"),
        ])
    }
}

impl WireSchema for super::item::AllToolsCeiling {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<super::item::LeftOutReach, 5>>("except"),
            required::<u64>("expires_at_unix_ms"),
        ])
    }
}

impl WireSchema for super::item::StretchSummary {
    fn schema() -> Value {
        object(vec![
            required::<Label>("text"),
            required::<ItemId>("first_item"),
            required::<OperationId>("summary_call"),
        ])
    }
}

impl WireSchema for super::item::ExplainerBody {
    fn schema() -> Value {
        object(vec![
            required::<Label>("title"),
            required::<Content>("markup"),
            required::<Content>("text_fallback"),
            required::<u32>("height_max"),
        ])
    }
}

impl WireSchema for super::item::ToolOrigin {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("built_in", empty()),
                (
                    "package",
                    object(vec![
                        // An id's schema, not `PackageId`'s pattern: the Swift
                        // generator reads no `pattern` on a plain string. The Rust
                        // decoder still refuses an id that is not reverse-domain.
                        required_schema("package", crate::ident::Id::schema()),
                        required::<Digest>("generation"),
                    ]),
                ),
            ],
        )
    }
}

impl WireSchema for super::turn_instructions::InstructionsDigest {
    fn schema() -> Value {
        Digest::schema()
    }
}

impl WireSchema for super::turn_instructions::TurnInstructions {
    fn schema() -> Value {
        object(vec![
            required::<super::turn_instructions::InstructionsDigest>("composed"),
            required::<
                BoundedVec<
                    super::turn_instructions::InstructionSourceRecord,
                    { super::turn_instructions::INSTRUCTION_SOURCES_MAX },
                >,
            >("sources"),
        ])
    }
}

impl WireSchema for super::turn_instructions::InstructionSourceRecord {
    fn schema() -> Value {
        object(vec![
            required::<super::turn_instructions::InstructionSource>("source"),
            required::<Label>("name"),
            required::<super::turn_instructions::InstructionState>("state"),
        ])
    }
}

impl WireSchema for super::turn_instructions::InstructionState {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                (
                    "applied",
                    object(vec![
                        required::<Digest>("digest"),
                        required_nullable::<Revision>("revision"),
                    ]),
                ),
                ("off", empty()),
                ("none", empty()),
                (
                    "not_applied",
                    object(vec![
                        required::<super::turn_instructions::NotAppliedReason>("reason"),
                    ]),
                ),
            ],
        )
    }
}

impl WireSchema for ItemUsage {
    fn schema() -> Value {
        object(vec![
            required::<TokenUsage>("tokens"),
            required_nullable::<Id>("request_id"),
            required_nullable::<Id>("turn_key"),
        ])
    }
}

impl WireSchema for TokenUsage {
    fn schema() -> Value {
        object(vec![
            required_nullable::<u64>("input_tokens"),
            required_nullable::<u64>("output_tokens"),
            required_nullable::<u64>("cache_read_tokens"),
            required_nullable::<u64>("cache_write_tokens"),
            required_nullable::<u64>("reasoning_tokens"),
        ])
    }
}

impl WireSchema for ContentRef {
    fn schema() -> Value {
        object(vec![
            required::<BodyKind>("kind"),
            required::<PagePart>("part"),
            required::<u64>("bytes"),
            required_nullable::<Digest>("digest"),
            required_nullable::<Content>("inline"),
            required::<bool>("truncated"),
        ])
    }
}

impl WireSchema for TableBody {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<Label, TABLE_COLUMNS_MAX>>("columns"),
            required::<BoundedVec<TableRow, LIST_MAX>>("rows"),
            required::<bool>("truncated"),
            required_nullable::<ContentRef>("rest"),
        ])
    }
}

impl WireSchema for FileChangeBody {
    fn schema() -> Value {
        object(vec![
            required::<Label>("path"),
            required::<u64>("added"),
            required::<u64>("removed"),
            required_nullable::<Content>("diff"),
            required::<bool>("truncated"),
        ])
    }
}

impl WireSchema for ApprovalBody {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<OperationId>("operation_id"),
            required::<Revision>("revision"),
            required::<Generation>("generation"),
            required::<super::item::ApprovalKind>("kind"),
            required::<Label>("summary"),
            required_nullable::<Label>("cwd"),
            required_nullable::<Label>("worktree"),
            required_nullable::<crate::tools::effect::IsolationMechanism>("sandbox"),
            optional::<super::request::WithdrawnCode>("withdrawn"),
            required_nullable::<super::item::ApprovalPolicy>("policy"),
            required_nullable::<Digest>("effect_digest"),
            required_nullable::<super::item::GrantCeiling>("always"),
            required::<BoundedVec<crate::model::RiskFlag, LIST_MAX>>("risk_flags"),
            required_nullable::<super::item::ApprovalDecision>("decision"),
            optional::<super::item::AllToolsCeiling>("all_tools"),
            optional::<bool>("summary_cut"),
            optional::<crate::conversation::index::AnsweredVia>("answered_via"),
        ])
    }
}

impl WireSchema for ResultCard {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<OperationId>("operation_id"),
            required::<Revision>("revision"),
            required::<Generation>("generation"),
            required::<ResultRequest>("result"),
            required_nullable::<ResultAnswer>("decision"),
            optional::<super::result::RecordedOutcome>("recorded"),
        ])
    }
}

impl WireSchema for super::result::RecordedOutcome {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("accepted", empty()),
                (
                    "rejected",
                    object(vec![required::<RejectCategory>("category")]),
                ),
                (
                    "rejected_with_revision",
                    object(vec![
                        required::<RejectCategory>("category"),
                        required::<crate::ports::work::CommissionId>("revision"),
                    ]),
                ),
                (
                    "refused",
                    object(vec![required::<crate::ports::work::DispositionRefusal>(
                        "code",
                    )]),
                ),
                ("no_decision", empty()),
            ],
        )
    }
}

impl WireSchema for crate::ports::work::CommissionDeadline {
    fn schema() -> Value {
        object(vec![required_schema(
            "minutes",
            json!({ "type": "integer", "minimum": 1, "maximum": u32::MAX }),
        )])
    }
}

impl WireSchema for CommissionSource {
    fn schema() -> Value {
        object(vec![
            required_nullable::<Name>("repository"),
            required_nullable::<crate::ports::checkout::GitObjectId>("base"),
            required_nullable::<crate::workspace::DirtyInputs>("dirty"),
        ])
    }
}

impl WireSchema for crate::ports::work::RecipePin {
    fn schema() -> Value {
        object(vec![
            required::<crate::ident::Digest>("digest"),
            required_nullable::<u64>("settings_revision"),
        ])
    }
}

impl WireSchema for CommissionRecipe {
    fn schema() -> Value {
        object(vec![
            required::<Name>("profile"),
            required::<BoundedVec<ShortText, LIST_MAX>>("argv"),
            required::<crate::ports::work::RecipePin>("pin"),
        ])
    }
}

impl WireSchema for CommissionTerms {
    fn schema() -> Value {
        object(vec![
            required::<ShortText>("objective"),
            required::<CommissionSource>("source"),
            required::<CommissionRecipe>("recipe"),
            required::<crate::ports::work::CommissionDeadline>("deadline"),
            // Fixed at commit; null on a draft (S15 r8, EXP-FR-40).
            required_nullable::<u64>("deadline_at_unix_ms"),
        ])
    }
}

impl WireSchema for CommissionState {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("draft", empty()),
                (
                    "commissioned",
                    object(vec![required::<crate::ports::work::CommissionId>(
                        "commission",
                    )]),
                ),
                (
                    "superseded",
                    object(vec![
                        required::<crate::ports::work::CommissionId>("commission"),
                        required::<crate::ports::work::CommissionId>("by"),
                    ]),
                ),
            ],
        )
    }
}

impl WireSchema for CommissionCard {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<OperationId>("operation_id"),
            required::<Revision>("revision"),
            required::<Generation>("generation"),
            required::<CommissionTerms>("commission"),
            required::<CommissionState>("state"),
        ])
    }
}

impl WireSchema for CommissionAnswer {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![("commit", empty()), ("revise", empty())],
        )
    }
}

impl WireSchema for super::item::ApprovalPolicy {
    fn schema() -> Value {
        object(vec![
            required::<Name>("rule"),
            required::<ShortText>("words"),
            required::<Revision>("revision"),
        ])
    }
}

impl WireSchema for super::item::GrantCeiling {
    fn schema() -> Value {
        object(vec![
            required::<Name>("tool"),
            required_nullable::<Content>("specifier"),
            required::<u64>("expires_at_unix_ms"),
        ])
    }
}

impl WireSchema for super::item::InferenceRefusalDetail {
    fn schema() -> Value {
        object(vec![
            required::<crate::ports::inference::InferenceRefusal>("refusal"),
            required_nullable::<crate::ports::inference::Control>("control"),
            required_nullable::<u32>("part_index"),
        ])
    }
}

impl WireSchema for super::item::EffectChange {
    fn schema() -> Value {
        object(vec![
            required::<Digest>("allowed"),
            required::<Digest>("current"),
        ])
    }
}

impl WireSchema for ErrorBody {
    fn schema() -> Value {
        object(vec![
            required::<Name>("code"),
            required::<ShortText>("message"),
            required_nullable::<UnresolvedState>("unresolved"),
            required_nullable::<super::item::InferenceRefusalDetail>("inference_refusal"),
            required_nullable::<super::item::EffectChange>("effect_change"),
            optional::<crate::ports::inference::ProviderRefusal>("declined"),
            optional_schema("detail", error_detail_schema()),
        ])
    }
}

impl WireSchema for crate::ports::inference::ProviderRefusal {
    fn schema() -> Value {
        object(vec![
            required::<crate::ports::inference::RefusalCategory>("category"),
            required_nullable::<ShortText>("explanation"),
        ])
    }
}

impl WireSchema for PtyBlockBody {
    fn schema() -> Value {
        object(vec![
            required::<Label>("command"),
            required_nullable::<Label>("cwd"),
            required::<Id>("shell_session"),
            required::<BackgroundOwnerState>("owner_state"),
            required_nullable::<i64>("exit_code"),
            required_nullable::<u64>("duration_ms"),
            required_nullable::<u32>("cols"),
            required_nullable::<u32>("rows"),
            required::<bool>("background"),
            required_nullable::<Id>("monitor"),
            required_nullable::<ContentRef>("ansi"),
            required::<Name>("to_context"),
        ])
    }
}

impl WireSchema for AgentCard {
    fn schema() -> Value {
        object(vec![
            required::<AgentId>("agent"),
            required::<ThreadId>("parent_thread"),
            required_nullable::<ThreadId>("thread"),
            required::<Name>("role"),
            required::<ConsequenceClass>("consequence"),
            required_nullable::<Name>("task_class"),
            required::<crate::model::Engine>("engine"),
            required_nullable::<ModelRef>("requested_model"),
            required_nullable::<ModelRef>("served_model"),
            required::<Isolation>("isolation"),
            required_nullable::<u64>("budget_tokens"),
            required::<BackgroundOwnerState>("owner_state"),
            required::<u64>("started_at_unix_ms"),
            required_nullable::<u64>("completed_at_unix_ms"),
            required_nullable::<ItemId>("completion"),
            required_nullable::<ShortText>("rationale"),
            required::<u32>("attempts"),
        ])
    }
}

impl WireSchema for WorkflowStageBody {
    fn schema() -> Value {
        object(vec![
            required::<RunId>("run"),
            required::<u64>("ordinal"),
            required::<Label>("name"),
            required::<ConsequenceClass>("consequence"),
            required_nullable::<Name>("task_class"),
            required_nullable::<Name>("role"),
            required_nullable::<ModelRef>("candidate"),
            required::<StageState>("state"),
            required::<BoundedVec<u64, LIST_MAX>>("prerequisites"),
            required_nullable::<Label>("verifier"),
            required_nullable::<Id>("receipt"),
            required_nullable::<ShortText>("reasoning_digest"),
            required_nullable::<AgentId>("agent"),
        ])
    }
}

impl WireSchema for PlanBody {
    fn schema() -> Value {
        object(vec![
            required_nullable::<RunId>("run"),
            required::<Revision>("revision"),
            required::<ShortText>("goal"),
            required_nullable::<u64>("estimate_low_turns"),
            required_nullable::<u64>("estimate_high_turns"),
            required_nullable::<Name>("confidence"),
            required::<BoundedVec<PlanStage, PAGE_MAX_ITEMS>>("stages"),
            required::<BoundedVec<Label, LIST_MAX>>("alternatives"),
            required::<BoundedVec<ShortText, LIST_MAX>>("risks"),
            required_nullable::<Label>("script_path"),
        ])
    }
}

impl WireSchema for PlanStage {
    fn schema() -> Value {
        object(vec![
            required::<u64>("ordinal"),
            required::<Label>("name"),
            required::<ConsequenceClass>("consequence"),
            required_nullable::<ModelRef>("candidate"),
            required_nullable::<ShortText>("receipt_reason"),
            required::<BoundedVec<ModelRef, LIST_MAX>>("rejected"),
        ])
    }
}

impl WireSchema for CheckpointBody {
    fn schema() -> Value {
        object(vec![
            required::<CheckpointReason>("reason"),
            required_nullable::<Digest>("snapshot"),
            required::<ItemId>("head"),
        ])
    }
}

impl WireSchema for CompactionBody {
    fn schema() -> Value {
        object(vec![
            required::<CompactionReason>("reason"),
            required::<ItemId>("supersedes_from"),
            required::<ItemId>("supersedes_to"),
            required::<ContentRef>("summary"),
            required::<BoundedVec<ItemId, LIST_MAX>>("ledger"),
            required_nullable::<u64>("tokens_before"),
            required_nullable::<u64>("tokens_after"),
            required_nullable::<ModelRef>("served_model"),
        ])
    }
}

impl WireSchema for ContextEditBody {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("target"),
            required::<ContextEditOp>("op"),
            required::<ContextEditor>("proposed_by"),
            required_nullable::<RequestId>("approval"),
            required_nullable::<ContentRef>("replacement"),
            required_nullable::<u64>("cache_cost_tokens"),
            required_nullable::<u64>("saving_tokens"),
        ])
    }
}

impl WireSchema for LabelBody {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("target"),
            required::<Label>("label"),
        ])
    }
}

impl WireSchema for BranchSummaryBody {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("left_head"),
            required::<ItemId>("entered_head"),
            required::<ContentRef>("summary"),
            required::<BoundedVec<Label, LIST_MAX>>("files_read"),
            required::<BoundedVec<Label, LIST_MAX>>("files_changed"),
        ])
    }
}

impl WireSchema for OmissionBody {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<ItemId, LIST_MAX>>("omitted"),
            required::<OmissionReason>("reason"),
            required_nullable::<ModelRef>("from_model"),
            required_nullable::<ModelRef>("to_model"),
            required::<Name>("lowered_to"),
        ])
    }
}

impl WireSchema for ArtifactBody {
    fn schema() -> Value {
        object(vec![
            required::<Id>("handle"),
            required::<ArtifactState>("state"),
            required_nullable::<Label>("path"),
            required_nullable::<Name>("mime_class"),
            required_nullable::<u64>("bytes"),
            required_nullable::<Digest>("digest"),
            required_nullable::<ItemId>("source"),
            required_nullable::<i64>("exit_code"),
            required_nullable::<ContentRef>("content"),
            optional::<Label>("title"),
            optional::<crate::mention::MentionRef>("mention"),
        ])
    }
}

/// `ErrorBody.detail`: every word of [`super::item::ERROR_DETAILS`].
fn error_detail_schema() -> Value {
    let words: Vec<Value> = super::item::ERROR_DETAILS
        .iter()
        .flat_map(|row| row.details.iter().map(|word| Value::from(*word)))
        .collect();
    json!({ "type": "string", "enum": words })
}

impl WireSchema for super::item::ToolDecisionSource {
    fn schema() -> Value {
        use crate::ports::policy::{PermissionMode, RuleEffect, WorkspaceTrust};
        tagged(
            "kind",
            "body",
            vec![
                (
                    "protected_floor",
                    object(vec![required::<Label>("pattern")]),
                ),
                (
                    "rule",
                    object(vec![required::<Id>("id"), required::<RuleEffect>("effect")]),
                ),
                ("grant", object(vec![required::<Id>("request")])),
                (
                    "grant_expired",
                    object(vec![
                        required::<Id>("request"),
                        required::<u64>("expires_at_unix_ms"),
                    ]),
                ),
                ("mode", object(vec![required::<PermissionMode>("mode")])),
                ("trust", object(vec![required::<WorkspaceTrust>("trust")])),
                (
                    "hook",
                    object(vec![
                        required::<Id>("id"),
                        required::<crate::ports::hooks::HookClass>("class"),
                    ]),
                ),
                ("sandbox", empty()),
                ("opaque", empty()),
                (
                    "approval",
                    object(vec![
                        required::<Id>("request"),
                        required_nullable::<Name>("answered_via"),
                    ]),
                ),
                ("expiry", object(vec![required::<Id>("request")])),
            ],
        )
    }
}

impl WireSchema for crate::mention::MentionRef {
    fn schema() -> Value {
        object(vec![
            required::<Name>("provider"),
            required::<crate::mention::MentionKind>("kind"),
            required::<Opaque>("id"),
            required::<Opaque>("revision"),
            required::<Label>("label"),
        ])
    }
}

// The presentation declaration.

impl WireSchema for Presentation {
    fn schema() -> Value {
        object(vec![
            required::<Name>("protocol"),
            required::<u32>("version"),
            required::<BoundedVec<KindDeclaration, LIST_MAX>>("kinds"),
        ])
    }
}

impl WireSchema for KindDeclaration {
    fn schema() -> Value {
        object(vec![
            required::<ItemKind>("kind"),
            required::<Name>("compact"),
            required::<BoundedVec<BodyKind, LIST_MAX>>("body_kinds"),
            required::<BoundedVec<super::item::ItemStatus, LIST_MAX>>("statuses"),
            required::<bool>("risk_flags"),
            required::<BoundedVec<ActionId, LIST_MAX>>("actions"),
            required::<BoundedVec<PagePart, LIST_MAX>>("pageable"),
        ])
    }
}

// Threads, turns and outcomes.

impl WireSchema for Thread {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("id"),
            required::<Revision>("revision"),
            required::<Generation>("generation"),
            required_nullable::<Label>("title"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
            required_nullable::<Name>("role"),
            required::<u64>("created_at_unix_ms"),
            required_nullable::<ItemId>("head"),
            required_nullable::<TurnId>("active_turn"),
            required_nullable::<u64>("archived_at_unix_ms"),
            required_nullable::<Label>("custom_name"),
            required_nullable::<Lineage>("lineage"),
        ])
    }
}

impl WireSchema for Lineage {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("parent"),
            required::<ItemId>("fork_item"),
            required::<u64>("parent_writer_epoch"),
        ])
    }
}

impl WireSchema for Turn {
    fn schema() -> Value {
        object(vec![
            required::<TurnId>("id"),
            required::<ThreadId>("thread"),
            required::<Generation>("generation"),
            required::<super::thread::TurnState>("state"),
            required::<u64>("started_at_unix_ms"),
            required_nullable::<u64>("completed_at_unix_ms"),
            required_nullable::<TurnOutcome>("outcome"),
        ])
    }
}

impl WireSchema for TurnOutcome {
    fn schema() -> Value {
        use super::outcome::{Delivery, Durability, Effects, Execution, Validation};
        object(vec![
            required::<Execution>("execution"),
            required::<Validation>("validation"),
            required::<Durability>("durability"),
            required::<Delivery>("delivery"),
            required::<Effects>("effects"),
            required_nullable::<Name>("reason"),
        ])
    }
}

// Server requests and answers.

/// A server request whose payload is restricted to the kinds in `only`
/// (all six when `only` is empty).
fn server_request_schema(only: &[&str]) -> Value {
    object(vec![
        required::<RequestId>("request"),
        required::<OperationId>("operation_id"),
        required::<Revision>("revision"),
        required::<ThreadId>("thread"),
        required::<TurnId>("turn"),
        required::<ItemId>("item"),
        required::<Generation>("generation"),
        required::<u64>("opened_at_unix_ms"),
        required::<DecisionFields>("decision"),
        required_schema("payload", server_request_payload_schema(only)),
        optional::<BoundedVec<super::item::ApprovalDecision, { super::request::OFFERED_MAX }>>(
            "offered",
        ),
    ])
}

impl WireSchema for DecisionFields {
    fn schema() -> Value {
        object(vec![
            required_nullable::<Name>("recommended"),
            required_nullable::<Label>("effect"),
            required_nullable::<Label>("blocks"),
            required_nullable::<bool>("undoable"),
            required_nullable::<u64>("expires_at_unix_ms"),
            required_nullable::<Name>("fallback"),
        ])
    }
}

impl WireSchema for DecisionIdentity {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<OperationId>("operation_id"),
            required::<Revision>("revision"),
            required::<TurnId>("turn"),
            required::<Generation>("generation"),
            required::<ItemId>("item"),
            required::<ThreadId>("thread"),
        ])
    }
}

fn server_request_payload_schema(only: &[&str]) -> Value {
    let variants: Vec<(&str, Value)> = [
        (MethodName::ApprovalCommand, ApprovalCommand::schema()),
        (MethodName::ApprovalFileChange, ApprovalFileChange::schema()),
        (
            MethodName::ApprovalPermissions,
            ApprovalPermissions::schema(),
        ),
        (MethodName::InputRequest, InputRequest::schema()),
        (MethodName::McpElicitation, McpElicitation::schema()),
        (MethodName::WorkResult, ResultRequest::schema()),
        (MethodName::WorkCommission, CommissionTerms::schema()),
    ]
    .into_iter()
    .map(|(method, schema)| (method.wire(), schema))
    .filter(|(kind, _)| only.is_empty() || only.contains(kind))
    .collect();
    tagged("kind", "body", variants)
}

impl WireSchema for ServerRequest {
    fn schema() -> Value {
        server_request_schema(&[])
    }
}

impl WireSchema for ServerRequestPayload {
    fn schema() -> Value {
        server_request_payload_schema(&[])
    }
}

impl WireSchema for ApprovalCommand {
    fn schema() -> Value {
        object(vec![
            required::<Label>("command"),
            required_nullable::<Label>("cwd"),
            required::<BoundedVec<crate::model::RiskFlag, LIST_MAX>>("risk_flags"),
            required::<Name>("tool"),
        ])
    }
}

impl WireSchema for ApprovalFileChange {
    fn schema() -> Value {
        object(vec![
            required::<Label>("path"),
            required::<BoundedVec<Label, LIST_MAX>>("paths"),
            required::<bool>("preview"),
            required::<u64>("added"),
            required::<u64>("removed"),
            required::<BoundedVec<crate::model::RiskFlag, LIST_MAX>>("risk_flags"),
        ])
    }
}

impl WireSchema for ApprovalPermissions {
    fn schema() -> Value {
        object(vec![
            required::<Name>("tool"),
            required_nullable::<Label>("specifier"),
            required::<ShortText>("reason"),
        ])
    }
}

impl WireSchema for InputRequest {
    fn schema() -> Value {
        object(vec![
            required::<ShortText>("question"),
            required::<BoundedVec<Label, PROMPT_OPTIONS_MAX>>("options"),
            required::<bool>("free_text"),
        ])
    }
}

impl WireSchema for McpElicitation {
    fn schema() -> Value {
        object(vec![
            required::<Name>("server"),
            required::<ShortText>("message"),
            required::<BoundedVec<ElicitationField, LIST_MAX>>("fields"),
        ])
    }
}

impl WireSchema for ResultRequest {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("work_operation_id"),
            required::<Candidate>("candidate"),
            required::<VerdictSummary>("verdict"),
            required::<BoundedVec<EvidenceLine, LIST_MAX>>("evidence"),
            required::<BoundedVec<Label, LIST_MAX>>("limitations"),
            required::<ResultCost>("cost"),
            required_nullable::<ContentRef>("diff"),
            required::<PrincipalRef>("producer"),
            required_nullable::<PrincipalRef>("receiver"),
            optional::<crate::ports::work::CommissionId>("commission"),
            optional::<Id>("task"),
            optional::<super::turn_instructions::TurnInstructions>("instructions"),
            optional::<u64>("elapsed_ms"),
        ])
    }
}

/// A principal reference (`hv_contracts::identity::PrincipalRef`), as the
/// Result card names its producer and its receiver.
impl WireSchema for PrincipalRef {
    fn schema() -> Value {
        object(vec![
            required::<PrincipalKind>("kind"),
            required::<Id>("id"),
            required::<Id>("org"),
        ])
    }
}

/// The kind of a principal (`hv_contracts::identity::PrincipalKind`), in
/// its wire order.
impl WireSchema for PrincipalKind {
    fn schema() -> Value {
        let names: Vec<Value> = PrincipalKind::ALL
            .iter()
            .map(|kind| Value::from(kind.as_str()))
            .collect();
        json!({ "type": "string", "enum": names })
    }
}

impl WireSchema for Candidate {
    fn schema() -> Value {
        object(vec![
            required::<Label>("reference"),
            required::<GitObjectId>("digest"),
            required::<GitObjectId>("base"),
        ])
    }
}

impl WireSchema for VerdictSummary {
    fn schema() -> Value {
        object(vec![
            required_nullable::<Outcome>("outcome"),
            required_nullable::<ShortText>("unverified_reason"),
            required_nullable::<Digest>("verdict_ref"),
        ])
    }
}

/// Reactor's verdict outcome (`hv_contracts::eval::Outcome`), in its wire
/// order.
impl WireSchema for Outcome {
    fn schema() -> Value {
        let names: Vec<Value> = Outcome::ALL
            .iter()
            .map(|outcome| Value::from(outcome.as_str()))
            .collect();
        json!({ "type": "string", "enum": names })
    }
}

/// The C-10 reject category (`hv_contracts::eval::RejectCategory`), in its
/// wire order.
impl WireSchema for RejectCategory {
    fn schema() -> Value {
        let names: Vec<Value> = RejectCategory::ALL
            .iter()
            .map(|category| Value::from(category.as_str()))
            .collect();
        json!({ "type": "string", "enum": names })
    }
}

impl WireSchema for RejectReason {
    fn schema() -> Value {
        object(vec![
            required::<RejectCategory>("category"),
            required_nullable::<ShortText>("text"),
        ])
    }
}

impl WireSchema for ResultAnswer {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("accept", empty()),
                ("reject", object(vec![required::<RejectReason>("reason")])),
            ],
        )
    }
}

impl WireSchema for EvidenceLine {
    fn schema() -> Value {
        object(vec![
            required::<Label>("label"),
            required_nullable::<Digest>("digest"),
        ])
    }
}

impl WireSchema for ResultCost {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("known", object(vec![required::<Label>("line")])),
                ("pending", empty()),
                (
                    "unknown",
                    object(vec![optional::<crate::run_receipt::UnknownReason>(
                        "reason",
                    )]),
                ),
            ],
        )
    }
}

impl WireSchema for ElicitationField {
    fn schema() -> Value {
        object(vec![
            required::<Name>("name"),
            required::<Label>("label"),
            required::<bool>("required"),
            required::<bool>("secret"),
        ])
    }
}

impl WireSchema for Answer {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<Revision>("revision"),
            required::<OperationId>("operation_id"),
            required::<Generation>("expected_generation"),
            required::<AnswerBody>("body"),
            required_nullable::<AnswerSurface>("answered_via"),
        ])
    }
}

impl WireSchema for AnswerBody {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("approval", super::item::ApprovalDecision::schema()),
                (
                    "input",
                    object(vec![
                        required_nullable::<u32>("choice"),
                        required_nullable::<ShortText>("text"),
                    ]),
                ),
                (
                    "elicitation",
                    object(vec![required::<BoundedVec<ElicitationValue, LIST_MAX>>(
                        "values",
                    )]),
                ),
                ("result", ResultAnswer::schema()),
                ("commission", CommissionAnswer::schema()),
                ("edit", object(vec![required::<ShortText>("instruction")])),
            ],
        )
    }
}

impl WireSchema for ElicitationValue {
    fn schema() -> Value {
        object(vec![
            required::<Name>("name"),
            required::<ShortText>("value"),
        ])
    }
}

impl WireSchema for AnswerResult {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<OperationId>("operation_id"),
            required::<Revision>("revision"),
            required::<AnswerOutcome>("outcome"),
        ])
    }
}

impl WireSchema for AnswerOutcome {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("committed", empty()),
                ("superseded", object(vec![required::<Revision>("revision")])),
                ("withdrawn", empty()),
                ("stale_generation", empty()),
            ],
        )
    }
}

impl WireSchema for Withdrawal {
    fn schema() -> Value {
        object(vec![
            required::<RequestId>("request"),
            required::<Revision>("revision"),
            required::<super::request::WithdrawalReason>("reason"),
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<TurnId>("turn"),
            required::<ItemId>("item"),
            required::<Generation>("generation"),
            required_nullable::<OperationId>("superseded_by"),
        ])
    }
}

// Methods.

/// The schema of the parameters of `method`, or `None` for `event`.
fn params_schema(method: MethodName) -> Option<Value> {
    let server_request = |method: MethodName| server_request_schema(&[method.wire()]);
    Some(match method {
        MethodName::Initialize => InitializeParams::schema(),
        MethodName::ThreadStart => ThreadStartParams::schema(),
        MethodName::ThreadResume => ThreadResumeParams::schema(),
        MethodName::ThreadRead => ThreadReadParams::schema(),
        MethodName::ItemPage => ItemPageParams::schema(),
        MethodName::TurnStart => TurnStartParams::schema(),
        MethodName::TurnSteer => TurnSteerParams::schema(),
        MethodName::TurnInterrupt => TurnInterruptParams::schema(),
        MethodName::RequestAnswer => Answer::schema(),
        MethodName::EventsSubscribe => SubscribeParams::schema(),
        MethodName::ThreadFork => ThreadForkParams::schema(),
        MethodName::ThreadList => ThreadListParams::schema(),
        MethodName::ThreadArchive => ThreadArchiveParams::schema(),
        MethodName::ThreadPageFrom => ThreadPageFromParams::schema(),
        MethodName::ThreadUpdate => ThreadUpdateParams::schema(),
        MethodName::TurnQueue => TurnStartParams::schema(),
        MethodName::InputStatus => InputStatusParams::schema(),
        MethodName::ConnectionClose => ConnectionCloseParams::schema(),
        MethodName::ReviewStart => ReviewStartParams::schema(),
        MethodName::AgentSpawn => AgentSpawnParams::schema(),
        MethodName::AgentSend => AgentSendParams::schema(),
        MethodName::AgentWait => AgentWaitParams::schema(),
        MethodName::AgentInterrupt => AgentInterruptParams::schema(),
        MethodName::AgentList => AgentListParams::schema(),
        MethodName::WorkflowStart => WorkflowStartParams::schema(),
        MethodName::WorkflowStatus => WorkflowStatusParams::schema(),
        MethodName::WorkflowResume | MethodName::WorkflowCancel => WorkflowResumeParams::schema(),
        MethodName::WorkflowList => WorkflowListParams::schema(),
        MethodName::WorkflowSave => WorkflowSaveParams::schema(),
        MethodName::ModelList => ModelListParams::schema(),
        MethodName::ModelCapabilities => ModelCapabilitiesParams::schema(),
        MethodName::UsageRead => UsageReadParams::schema(),
        MethodName::WorkspaceFiles => WorkspaceFilesParams::schema(),
        MethodName::WorkPropose
        | MethodName::WorkAdmit
        | MethodName::WorkSubmit
        | MethodName::WorkLookup
        | MethodName::WorkCommissionView
        | MethodName::WorkControl
        | MethodName::WorkStatus
        | MethodName::WorkVerdict
        | MethodName::WorkOfferVerification
        | MethodName::WorkRecordDisposition
        | MethodName::WorkRecordInference
        | MethodName::WorkBeginRunAttempt
        | MethodName::WorkExecutionClaim
        | MethodName::WorkExecutionReport
        | MethodName::WorkspaceEnroll => return None,
        MethodName::SkillsList | MethodName::McpStatus | MethodName::HooksList => {
            ThreadScopeParams::schema()
        }
        MethodName::ApprovalCommand
        | MethodName::ApprovalFileChange
        | MethodName::ApprovalPermissions
        | MethodName::InputRequest
        | MethodName::McpElicitation
        | MethodName::WorkResult
        | MethodName::WorkCommission => server_request(method),
        MethodName::Event => return None,
    })
}

/// The schema of the result of `method`, or `None` for `event`.
fn result_schema(method: MethodName) -> Option<Value> {
    Some(match method {
        MethodName::Initialize => InitializeResult::schema(),
        MethodName::ThreadStart | MethodName::ThreadResume => ThreadResult::schema(),
        MethodName::ThreadRead => ThreadReadResult::schema(),
        MethodName::ItemPage => ItemPageResult::schema(),
        MethodName::TurnStart | MethodName::TurnSteer | MethodName::TurnInterrupt => {
            TurnResult::schema()
        }
        MethodName::RequestAnswer => AnswerResult::schema(),
        MethodName::EventsSubscribe => SubscribeResult::schema(),
        MethodName::ThreadFork => ThreadForkResult::schema(),
        MethodName::ThreadList => ThreadListResult::schema(),
        MethodName::ThreadArchive | MethodName::ThreadUpdate => ThreadResult::schema(),
        MethodName::ThreadPageFrom => ThreadReadResult::schema(),
        MethodName::TurnQueue => TurnQueueResult::schema(),
        MethodName::InputStatus => InputDispositionView::schema(),
        MethodName::ConnectionClose => ConnectionCloseResult::schema(),
        MethodName::ReviewStart => TurnResult::schema(),
        MethodName::AgentSpawn | MethodName::AgentInterrupt => AgentResult::schema(),
        MethodName::AgentSend => AgentSendResult::schema(),
        MethodName::AgentWait => AgentWaitResult::schema(),
        MethodName::AgentList => AgentListResult::schema(),
        MethodName::WorkflowStart
        | MethodName::WorkflowStatus
        | MethodName::WorkflowResume
        | MethodName::WorkflowCancel => WorkflowResult::schema(),
        MethodName::WorkflowList => WorkflowListResult::schema(),
        MethodName::WorkflowSave => WorkflowSaveResult::schema(),
        MethodName::ModelList => ModelListResult::schema(),
        MethodName::ModelCapabilities => ModelCapabilities::schema(),
        MethodName::UsageRead => UsageReport::schema(),
        MethodName::WorkspaceFiles => WorkspaceFilesResult::schema(),
        MethodName::WorkPropose
        | MethodName::WorkAdmit
        | MethodName::WorkSubmit
        | MethodName::WorkLookup
        | MethodName::WorkCommissionView
        | MethodName::WorkControl
        | MethodName::WorkStatus
        | MethodName::WorkVerdict
        | MethodName::WorkOfferVerification
        | MethodName::WorkRecordDisposition
        | MethodName::WorkRecordInference
        | MethodName::WorkBeginRunAttempt
        | MethodName::WorkExecutionClaim
        | MethodName::WorkExecutionReport
        | MethodName::WorkspaceEnroll => return None,
        MethodName::SkillsList => SkillsListResult::schema(),
        MethodName::McpStatus => McpStatusResult::schema(),
        MethodName::HooksList => HooksListResult::schema(),
        MethodName::ApprovalCommand
        | MethodName::ApprovalFileChange
        | MethodName::ApprovalPermissions
        | MethodName::InputRequest
        | MethodName::McpElicitation
        | MethodName::WorkResult
        | MethodName::WorkCommission => Answer::schema(),
        MethodName::Event => return None,
    })
}

impl WireSchema for Params {
    fn schema() -> Value {
        let variants = MethodName::ALL
            .iter()
            .filter_map(|method| params_schema(*method).map(|schema| (method.wire(), schema)))
            .collect();
        tagged("method", "body", variants)
    }
}

impl WireSchema for ResultBody {
    fn schema() -> Value {
        let variants = MethodName::ALL
            .iter()
            .filter_map(|method| result_schema(*method).map(|schema| (method.wire(), schema)))
            .collect();
        tagged("method", "body", variants)
    }
}

impl WireSchema for InitializeParams {
    fn schema() -> Value {
        object(vec![
            required::<Name>("protocol"),
            required::<u32>("version"),
            required::<Name>("client"),
            required::<BoundedVec<Name, LIST_MAX>>("capabilities"),
        ])
    }
}

impl WireSchema for InitializeResult {
    fn schema() -> Value {
        let mut negotiated_schema = SchemaDigests::schema();
        negotiated_schema["description"] =
            Value::from("present only when schema/digests is granted");
        object(vec![
            required::<Name>("protocol"),
            required::<u32>("version"),
            required::<Generation>("engine_generation"),
            required::<BoundedVec<Name, LIST_MAX>>("capabilities"),
            required::<u64>("max_body_bytes"),
            required::<bool>("pages"),
            optional_schema("schema", negotiated_schema),
        ])
    }
}

impl WireSchema for SchemaDigests {
    fn schema() -> Value {
        object(vec![
            required::<Digest>("current"),
            required::<BoundedVec<Digest, { super::method::SCHEMA_DIGESTS_MAX }>>("accepted"),
        ])
    }
}

impl WireSchema for ThreadStartParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required_nullable::<Label>("title"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
        ])
    }
}

impl WireSchema for ThreadResult {
    fn schema() -> Value {
        object(vec![required::<Thread>("thread")])
    }
}

impl WireSchema for ThreadResumeParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required_nullable::<Cursor>("cursor"),
        ])
    }
}

impl WireSchema for ThreadReadParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required_nullable::<ItemId>("from"),
            required::<Limit<PAGE_MAX_ITEMS>>("limit"),
        ])
    }
}

impl WireSchema for ThreadReadResult {
    fn schema() -> Value {
        object(vec![
            required::<Thread>("thread"),
            required::<BoundedVec<Item, PAGE_MAX_ITEMS>>("items"),
            required_nullable::<ItemId>("next"),
            optional::<BoundedVec<Turn, PAGE_MAX_ITEMS>>("turns"),
        ])
    }
}

impl WireSchema for ItemPageParams {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("item"),
            required_nullable::<PagePart>("part"),
            required::<u64>("offset"),
            required::<super::method::ByteLimit>("limit"),
        ])
    }
}

impl WireSchema for ItemPageResult {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("item"),
            required::<u64>("offset"),
            required::<Content>("text"),
            required_nullable::<u64>("next_offset"),
        ])
    }
}

impl WireSchema for TurnStartParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<Revision>("expected_revision"),
            required::<Generation>("expected_generation"),
            required::<Content>("text"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
        ])
    }
}

impl WireSchema for TurnResult {
    fn schema() -> Value {
        object(vec![required::<Turn>("turn")])
    }
}

impl WireSchema for TurnSteerParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<TurnId>("turn"),
            required::<Generation>("expected_generation"),
            required::<Content>("text"),
        ])
    }
}

impl WireSchema for TurnInterruptParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<TurnId>("turn"),
            required::<Generation>("expected_generation"),
        ])
    }
}

impl WireSchema for SubscribeParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required_nullable::<Cursor>("after"),
        ])
    }
}

impl WireSchema for SubscribeResult {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required::<Cursor>("cursor"),
            required::<u32>("replayed"),
        ])
    }
}

impl WireSchema for Event {
    fn schema() -> Value {
        object(vec![
            required_nullable::<Cursor>("cursor"),
            required::<Generation>("generation"),
            required::<ThreadId>("thread"),
            required::<EventPayload>("payload"),
        ])
    }
}

impl WireSchema for EventPayload {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("thread_updated", object(vec![required::<Thread>("thread")])),
                ("turn_started", object(vec![required::<Turn>("turn")])),
                ("item_started", object(vec![required::<Item>("item")])),
                (
                    "item_delta",
                    object(vec![
                        required::<ItemId>("item"),
                        required::<u64>("seq"),
                        required::<Content>("text"),
                    ]),
                ),
                (
                    "item_checkpoint",
                    object(vec![
                        required::<Item>("item"),
                        required_nullable::<u64>("covered_through"),
                    ]),
                ),
                ("item_completed", object(vec![required::<Item>("item")])),
                (
                    "request_opened",
                    object(vec![required::<ServerRequest>("request")]),
                ),
                (
                    "request_closed",
                    object(vec![required::<Withdrawal>("withdrawal")]),
                ),
                ("turn_completed", object(vec![required::<Turn>("turn")])),
                ("resync", object(vec![required::<Name>("reason")])),
                (
                    "input_disposition",
                    object(vec![required::<InputDispositionView>("view")]),
                ),
                (
                    "input_ownership",
                    object(vec![
                        required::<ConnectionId>("connection"),
                        required::<InputOwnership>("ownership"),
                        required::<OwnershipTransition>("transition"),
                        required_nullable::<CancelReason>("cancel_reason"),
                    ]),
                ),
                (
                    "agent_updated",
                    object(vec![required::<AgentCard>("agent")]),
                ),
                (
                    "workflow_updated",
                    object(vec![required::<WorkflowRunView>("run")]),
                ),
                (
                    "usage_updated",
                    object(vec![required::<UsageReport>("report")]),
                ),
                (
                    "replay_reported",
                    object(vec![required::<ReplayReport>("report")]),
                ),
                ("turn_waiting", TurnWaiting::schema()),
            ],
        )
    }
}

/// A registered word: a string of [`REGISTERED_WORD_PATTERN`], 1 to
/// [`NAME_MAX_BYTES`] characters, with the registered `words` as an
/// annotation and no `enum`. A strict writer sends only `words`; a reader
/// generated from this schema accepts any word of the pattern, so a word
/// registered later does not break it (the form of [`ErrorData`]'s `reason`,
/// with the lengths the Swift generator reads).
fn registered_words(words: &[&str]) -> Value {
    json!({
        "type": "string",
        "pattern": REGISTERED_WORD_PATTERN,
        "minLength": 1,
        "maxLength": NAME_MAX_BYTES,
        "x-hv-registered": words,
    })
}

/// The body of a `turn_waiting` event. Every member is required and none
/// admits null. `scope` registers exactly [`TURN_WAITING_SCOPES`] (the
/// inference port's `CapacityScope` words and `service`); the two durations
/// are integers of 0 to `u32::MAX` milliseconds.
impl WireSchema for TurnWaiting {
    fn schema() -> Value {
        object(vec![
            required::<TurnId>("turn"),
            required_schema("cause", registered_words(TURN_WAITING_CAUSES)),
            required_schema("scope", registered_words(TURN_WAITING_SCOPES)),
            required::<u32>("retry_in_ms"),
            required::<u32>("gives_up_in_ms"),
        ])
    }
}

// Frames.

/// A request is one strict object per method, so the schema, like the
/// decoder, refuses a `method` that differs from its parameters' method and
/// a server request whose payload is of another kind.
impl WireSchema for Request {
    fn schema() -> Value {
        let options: Vec<Value> = MethodName::ALL
            .iter()
            .filter_map(|method| {
                let params = params_schema(*method)?;
                Some(object(vec![
                    required::<JsonRpcTag>("jsonrpc"),
                    required::<u64>("id"),
                    required_schema("method", json!({ "const": method.wire() })),
                    required_schema(
                        "params",
                        tagged("method", "body", vec![(method.wire(), params)]),
                    ),
                ]))
            })
            .collect();
        json!({ "oneOf": options })
    }
}

impl WireSchema for Response {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required::<u64>("id"),
            required::<ResultBody>("result"),
        ])
    }
}

impl WireSchema for ErrorResponse {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required_nullable::<u64>("id"),
            required::<RpcError>("error"),
        ])
    }
}

impl WireSchema for RpcError {
    fn schema() -> Value {
        object(vec![
            required::<i64>("code"),
            required::<ShortText>("message"),
            required_nullable::<ErrorData>("data"),
        ])
    }
}

impl WireSchema for ErrorData {
    fn schema() -> Value {
        object(vec![
            required_schema(
                "reason",
                json!({
                    "type": "string",
                    "pattern": "^[a-z][a-z0-9_]*$",
                    "x-hv-registered": super::rpc::ERROR_REASONS,
                }),
            ),
            required_nullable::<Generation>("generation"),
            required_nullable::<Revision>("revision"),
            required_nullable::<OperationId>("operation_id"),
        ])
    }
}

/// A notification's method is always `event`.
impl WireSchema for Notification {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required_schema("method", json!({ "const": MethodName::Event.wire() })),
            required::<Event>("params"),
        ])
    }
}

// Methods added after the first cut: threads, queue, input ownership.

impl WireSchema for ThreadForkParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<ItemId>("at"),
            required::<Revision>("expected_revision"),
            required::<Generation>("expected_generation"),
            required_nullable::<Label>("title"),
            required_nullable::<Label>("custom_name"),
        ])
    }
}

impl WireSchema for ThreadForkResult {
    fn schema() -> Value {
        object(vec![
            required::<Thread>("thread"),
            required_nullable::<ItemId>("snapped_from"),
        ])
    }
}

impl WireSchema for ThreadListParams {
    fn schema() -> Value {
        object(vec![
            required_nullable::<ThreadId>("after"),
            required::<Limit<PAGE_MAX_ITEMS>>("limit"),
            required::<bool>("include_archived"),
        ])
    }
}

impl WireSchema for ThreadSummary {
    fn schema() -> Value {
        object(vec![
            required::<Thread>("thread"),
            required::<u64>("item_count"),
            required::<u64>("last_activity_unix_ms"),
            required::<u32>("open_requests"),
            required::<super::method::ThreadAttention>("attention"),
            required_nullable::<BackgroundOwnerState>("owner_state"),
        ])
    }
}

impl WireSchema for ThreadListResult {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<ThreadSummary, PAGE_MAX_ITEMS>>("threads"),
            required_nullable::<ThreadId>("next"),
        ])
    }
}

impl WireSchema for WorkspacePath {
    fn schema() -> Value {
        Text::<WORKSPACE_PATH_MAX_BYTES>::schema()
    }
}

impl WireSchema for WorkspaceFilesParams {
    fn schema() -> Value {
        object(vec![
            required::<Id>("query_id"),
            required_nullable::<Text<256>>("query"),
            required::<Limit<PAGE_MAX_ITEMS>>("limit"),
            required_nullable::<Cursor>("cursor"),
        ])
    }
}

impl WireSchema for WorkspaceFilesResult {
    fn schema() -> Value {
        object(vec![
            required::<Id>("query_id"),
            required::<BoundedVec<WorkspacePath, PAGE_MAX_ITEMS>>("rows"),
            required_nullable::<Cursor>("next"),
            required::<bool>("partial"),
        ])
    }
}

impl WireSchema for ThreadArchiveParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<Revision>("expected_revision"),
            required::<bool>("archive"),
        ])
    }
}

impl WireSchema for ThreadPageFromParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required::<ItemId>("item"),
            required::<PageDirection>("direction"),
            required::<BranchScope>("scope"),
            required::<Limit<PAGE_MAX_ITEMS>>("limit"),
        ])
    }
}

impl WireSchema for ThreadUpdateParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<Revision>("expected_revision"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
            required_nullable::<Label>("title"),
            required_nullable::<Label>("custom_name"),
            required::<bool>("clear_model"),
            required::<bool>("clear_effort"),
        ])
    }
}

impl WireSchema for TurnQueueResult {
    fn schema() -> Value {
        object(vec![required::<InputDispositionView>("view")])
    }
}

impl WireSchema for InputStatusParams {
    fn schema() -> Value {
        object(vec![required::<OperationId>("operation_id")])
    }
}

impl WireSchema for InputDispositionView {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<MethodName>("method"),
            required::<InboxDisposition>("disposition"),
            required_nullable::<CancelReason>("cancel_reason"),
            required_nullable::<ItemId>("item"),
            required_nullable::<u64>("committed_at_unix_ms"),
        ])
    }
}

impl WireSchema for ConnectionCloseParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<CloseMode>("mode"),
        ])
    }
}

impl WireSchema for ConnectionCloseResult {
    fn schema() -> Value {
        object(vec![
            required::<ConnectionId>("connection"),
            required::<CloseMode>("mode"),
            required::<u32>("queued"),
        ])
    }
}

// Review, agents and workflows.

impl WireSchema for ReviewScope {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("uncommitted", empty()),
                ("commit", object(vec![required::<Id>("sha")])),
                (
                    "range",
                    object(vec![required::<Id>("base"), required::<Id>("head")]),
                ),
                (
                    "paths",
                    object(vec![required::<BoundedVec<Label, LIST_MAX>>("paths")]),
                ),
            ],
        )
    }
}

impl WireSchema for ReviewStartParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<Revision>("expected_revision"),
            required::<Generation>("expected_generation"),
            required::<ReviewScope>("scope"),
            required_nullable::<ShortText>("instructions"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<Name>("effort"),
        ])
    }
}

impl WireSchema for AgentSpawnParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<Generation>("expected_generation"),
            required::<Name>("role"),
            required::<Content>("task"),
            required_nullable::<ConsequenceClass>("consequence"),
            required_nullable::<Name>("task_class"),
            required_nullable::<ModelRef>("model"),
            required_nullable::<crate::model::Engine>("engine"),
            required_nullable::<Name>("effort"),
            required::<Isolation>("isolation"),
            required_nullable::<u64>("budget_tokens"),
        ])
    }
}

impl WireSchema for AgentResult {
    fn schema() -> Value {
        object(vec![required::<AgentCard>("agent")])
    }
}

impl WireSchema for AgentSendParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<AgentId>("agent"),
            required::<Generation>("expected_generation"),
            required::<Content>("text"),
        ])
    }
}

impl WireSchema for AgentSendResult {
    fn schema() -> Value {
        object(vec![
            required::<AgentId>("agent"),
            required::<InboxDisposition>("disposition"),
            required_nullable::<ItemId>("item"),
        ])
    }
}

impl WireSchema for AgentWaitParams {
    fn schema() -> Value {
        object(vec![
            required::<AgentId>("agent"),
            required::<u64>("bound_ms"),
        ])
    }
}

impl WireSchema for AgentWaitResult {
    fn schema() -> Value {
        object(vec![
            required::<AgentCard>("agent"),
            required::<bool>("settled"),
        ])
    }
}

impl WireSchema for AgentInterruptParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<AgentId>("agent"),
            required::<Generation>("expected_generation"),
        ])
    }
}

impl WireSchema for AgentListParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required::<bool>("include_finished"),
        ])
    }
}

impl WireSchema for AgentListResult {
    fn schema() -> Value {
        object(vec![required::<BoundedVec<AgentCard, PAGE_MAX_ITEMS>>(
            "agents",
        )])
    }
}

impl WireSchema for WorkflowSource {
    fn schema() -> Value {
        tagged(
            "kind",
            "body",
            vec![
                ("script", object(vec![required::<Label>("path")])),
                ("template", object(vec![required::<Name>("name")])),
                (
                    "goal",
                    object(vec![
                        required::<ShortText>("text"),
                        required_nullable::<Name>("preset"),
                    ]),
                ),
            ],
        )
    }
}

impl WireSchema for WorkflowRunView {
    fn schema() -> Value {
        object(vec![
            required::<RunId>("run"),
            required::<ThreadId>("thread"),
            required::<WorkflowRunState>("state"),
            required_nullable::<ItemId>("plan"),
            required::<Revision>("plan_revision"),
            required::<BoundedVec<WorkflowStageBody, PAGE_MAX_ITEMS>>("stages"),
            required_nullable::<u64>("started_at_unix_ms"),
            required_nullable::<u64>("completed_at_unix_ms"),
            required_nullable::<TurnOutcome>("outcome"),
            required_nullable::<RunId>("lineage"),
        ])
    }
}

impl WireSchema for WorkflowStartParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<ThreadId>("thread"),
            required::<Generation>("expected_generation"),
            required::<WorkflowSource>("source"),
            required::<BoundedVec<Label, LIST_MAX>>("args"),
            required::<bool>("plan_only"),
        ])
    }
}

impl WireSchema for WorkflowResult {
    fn schema() -> Value {
        object(vec![required::<WorkflowRunView>("run")])
    }
}

impl WireSchema for WorkflowStatusParams {
    fn schema() -> Value {
        object(vec![required::<RunId>("run")])
    }
}

impl WireSchema for WorkflowResumeParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<RunId>("run"),
            required::<Generation>("expected_generation"),
        ])
    }
}

impl WireSchema for WorkflowListParams {
    fn schema() -> Value {
        object(vec![
            required_nullable::<ThreadId>("thread"),
            required_nullable::<RunId>("after"),
            required::<Limit<PAGE_MAX_ITEMS>>("limit"),
            required::<bool>("include_finished"),
        ])
    }
}

impl WireSchema for WorkflowListResult {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<WorkflowRunView, PAGE_MAX_ITEMS>>("runs"),
            required_nullable::<RunId>("next"),
        ])
    }
}

impl WireSchema for WorkflowSaveParams {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required::<RunId>("run"),
            required::<Label>("path"),
        ])
    }
}

impl WireSchema for WorkflowSaveResult {
    fn schema() -> Value {
        object(vec![
            required::<RunId>("run"),
            required::<Label>("path"),
            required::<Revision>("plan_revision"),
            required::<Digest>("digest"),
        ])
    }
}

// The catalog, usage and extension views.

impl WireSchema for ModelEntry {
    fn schema() -> Value {
        object(vec![
            required::<ModelRef>("model"),
            required::<Label>("display"),
            required::<Name>("provider"),
            required::<BoundedVec<Name, LIST_MAX>>("aliases"),
            required::<bool>("qualified"),
            required_nullable::<Id>("qualification"),
            required_nullable::<ShortText>("why_not"),
            required_nullable::<bool>("admitted"),
            required_nullable::<Name>("pinned_by"),
        ])
    }
}

impl WireSchema for ModelCapabilities {
    fn schema() -> Value {
        object(vec![
            required::<ModelRef>("model"),
            required_nullable::<u64>("context_window"),
            required_nullable::<u64>("max_output_tokens"),
            required::<BoundedVec<ReasoningForm, LIST_MAX>>("reasoning_forms"),
            required::<BoundedVec<Name, LIST_MAX>>("efforts"),
            required::<Name>("wire_family"),
            required::<bool>("tools"),
            required::<bool>("vision"),
            required::<u64>("as_of_unix_ms"),
        ])
    }
}

impl WireSchema for ModelListParams {
    fn schema() -> Value {
        object(vec![
            required_nullable::<Name>("pool"),
            required::<bool>("include_unqualified"),
        ])
    }
}

impl WireSchema for ModelListResult {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<ModelEntry, PAGE_MAX_ITEMS>>("models"),
            required::<u64>("as_of_unix_ms"),
            required::<Name>("source"),
        ])
    }
}

impl WireSchema for ModelCapabilitiesParams {
    fn schema() -> Value {
        object(vec![required::<ModelRef>("model")])
    }
}

impl WireSchema for UsageReadParams {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required::<UsageView>("view"),
            required_nullable::<TurnId>("turn"),
        ])
    }
}

impl WireSchema for ClassUsage {
    fn schema() -> Value {
        object(vec![
            required::<RequestClass>("request_class"),
            required::<u64>("calls"),
            required::<TokenUsage>("tokens"),
        ])
    }
}

impl WireSchema for UsageReport {
    fn schema() -> Value {
        object(vec![
            required::<ThreadId>("thread"),
            required::<UsageView>("view"),
            required::<Coverage>("coverage"),
            required::<TokenUsage>("tokens"),
            required::<BoundedVec<ClassUsage, LIST_MAX>>("by_class"),
            required_nullable::<u64>("context_used_tokens"),
            required_nullable::<u64>("context_window"),
            required_nullable::<u32>("cache_read_share_permille"),
            required::<u64>("as_of_unix_ms"),
            required::<bool>("stale"),
        ])
    }
}

impl WireSchema for ThreadScopeParams {
    fn schema() -> Value {
        object(vec![required::<ThreadId>("thread")])
    }
}

impl WireSchema for SkillEntry {
    fn schema() -> Value {
        object(vec![
            required::<Name>("name"),
            required::<Label>("root"),
            required::<Digest>("digest"),
            required_nullable::<ShortText>("description"),
            required::<bool>("visible"),
            required::<bool>("enabled"),
        ])
    }
}

impl WireSchema for SkillsListResult {
    fn schema() -> Value {
        object(vec![required::<BoundedVec<SkillEntry, PAGE_MAX_ITEMS>>(
            "skills",
        )])
    }
}

impl WireSchema for McpServerStatus {
    fn schema() -> Value {
        object(vec![
            required::<Name>("server"),
            required::<Name>("transport"),
            required::<Generation>("generation"),
            required::<bool>("connected"),
            required::<u32>("tools"),
            required_nullable::<DiscoveryEmptyReason>("discovery_empty_reason"),
            required_nullable::<u64>("tool_list_cached_until_unix_ms"),
            required_nullable::<McpCallOutcome>("last_call_outcome"),
            required_nullable::<bool>("authorized"),
        ])
    }
}

impl WireSchema for McpStatusResult {
    fn schema() -> Value {
        object(vec![required::<BoundedVec<McpServerStatus, LIST_MAX>>(
            "servers",
        )])
    }
}

impl WireSchema for HookEntry {
    fn schema() -> Value {
        object(vec![
            required::<Name>("event"),
            required::<Label>("source"),
            required_nullable::<Label>("matcher"),
            required::<Name>("kind"),
            required::<bool>("blocking"),
            required::<bool>("enabled"),
        ])
    }
}

impl WireSchema for HooksListResult {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<HookEntry, PAGE_MAX_ITEMS>>("hooks"),
            required_nullable::<u64>("stop_limit"),
        ])
    }
}

// The Work port methods (`MethodName::is_work_port_method`) are bound on
// the session socket but their documents are the hv-node Work contract in
// `ports::work::wire`: they are not part of this export, so no schema is
// derived for them here (coordinator's P3 ruling, 14 November 2026). The
// `work/result` server request stays: its answer is a `rocket.app/1`
// document the client renders.

impl WireSchema for NativeSessionId {
    fn schema() -> Value {
        <Opaque as WireSchema>::schema()
    }
}

impl WireSchema for () {
    fn schema() -> Value {
        object(Vec::new())
    }
}

impl<T: WireSchema> WireSchema for Option<T> {
    fn schema() -> Value {
        nullable::<T>()
    }
}

// `rocket exec`.

/// An exec line's `v` is always the stream version.
impl WireSchema for ExecLine {
    fn schema() -> Value {
        object(vec![
            required_schema("v", json!({ "const": super::exec::EXEC_STREAM_VERSION })),
            required::<u64>("seq"),
            required::<u64>("at_unix_ms"),
            required_schema("payload", exec_payload_schema()),
        ])
    }
}

fn exec_payload_schema() -> Value {
    tagged(
        "kind",
        "body",
        vec![
            (
                "started",
                object(vec![
                    required::<ThreadId>("thread"),
                    required::<TurnId>("turn"),
                    required::<Generation>("generation"),
                    required_nullable::<ModelRef>("requested_model"),
                    required::<u64>("wait_bound_s"),
                    required_nullable::<crate::ports::work::CommissionId>("run"),
                ]),
            ),
            ("event", object(vec![required::<Event>("event")])),
            (
                "request",
                object(vec![
                    required::<ServerRequest>("request"),
                    required::<HeadlessHandling>("handling"),
                ]),
            ),
            (
                "output",
                object(vec![
                    required::<Content>("text"),
                    required::<bool>("truncated"),
                    required::<ItemId>("item"),
                ]),
            ),
            ("result", object(vec![required::<ExecResult>("result")])),
        ],
    )
}

impl WireSchema for ExecResult {
    fn schema() -> Value {
        object(vec![
            required::<TurnOutcome>("outcome"),
            required_nullable::<super::item::InferenceRefusalDetail>("inference_refusal"),
            required_schema(
                "exit_code",
                json!({ "type": "integer", "minimum": 0, "maximum": 255 }),
            ),
            required_nullable::<ExitReason>("reason"),
            required::<ThreadId>("thread"),
            required::<u32>("turns"),
            required_nullable::<ItemId>("final_item"),
            required_nullable::<bool>("structured_output_valid"),
            required_nullable::<u32>("output_schema_attempts"),
            required_nullable::<UsageReport>("usage"),
            required::<BoundedVec<OperationId, LIST_MAX>>("unresolved_effects"),
            required_nullable::<ItemId>("partial_item"),
        ])
    }
}

// The conformance kit.

impl WireSchema for Expectation {
    fn schema() -> Value {
        object(vec![
            required::<Name>("stream"),
            required::<BoundedVec<ConformanceLeg, LIST_MAX>>("claims"),
            required::<BoundedVec<Name, LIST_MAX>>("client_render_cases"),
            required::<BoundedVec<ItemExpectation, PAGE_MAX_ITEMS>>("items"),
            required::<BoundedVec<Label, LIST_MAX>>("hidden_text"),
            required::<BoundedVec<ItemId, LIST_MAX>>("gaps"),
            required::<super::thread::TurnState>("final_turn_state"),
            required_nullable::<StatusRowExpectation>("status_row"),
        ])
    }
}

impl WireSchema for StatusRowExpectation {
    fn schema() -> Value {
        object(vec![
            required::<BoundedVec<Label, LIST_MAX>>("must_show"),
            required::<BoundedVec<Label, LIST_MAX>>("must_hide"),
            required_nullable::<Role>("role"),
            required_nullable::<Role>("role_absent"),
        ])
    }
}

impl WireSchema for ItemExpectation {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("item"),
            required::<ItemKind>("kind"),
            required::<super::item::ItemStatus>("status"),
            required_nullable::<Role>("status_role"),
            required_nullable::<Role>("status_role_absent"),
            required::<BoundedVec<Label, LIST_MAX>>("must_show"),
            required::<BoundedVec<Label, LIST_MAX>>("must_hide"),
            required::<bool>("collapsed_by_default"),
            required::<BoundedVec<ActionId, LIST_MAX>>("actions"),
            required::<BoundedVec<crate::model::RiskFlag, LIST_MAX>>("risk_flags"),
        ])
    }
}

impl WireSchema for RetainedObligation {
    fn schema() -> Value {
        object(vec![
            required::<OperationId>("operation_id"),
            required_nullable::<Id>("attempt"),
            required::<Label>("summary"),
        ])
    }
}
impl WireSchema for UnresolvedState {
    fn schema() -> Value {
        object(vec![
            required::<Name>("owner"),
            required::<BoundedVec<RetainedObligation, LIST_MAX>>("obligations"),
            required::<RecoveryAction>("recovery"),
        ])
    }
}
impl WireSchema for ReplaySubstitute {
    fn schema() -> Value {
        json!({"oneOf": [
            {"const": "neutral"},
            object(vec![required_schema("artefact", object(vec![required::<ArtefactKind>("kind"), required::<Opaque>("payload")]))])
        ]})
    }
}
impl WireSchema for ReplayDisposition {
    fn schema() -> Value {
        let mut choices = Vec::new();
        for word in [
            "sent",
            "dropped_unreadable",
            "dropped_prefix_changed",
            "dropped_account_bound",
            "dropped_scope_changed",
            "substituted",
            "refused_open_turn",
        ] {
            let mut fields = vec![required::<Opaque>("artefact")];
            if word == "dropped_scope_changed" {
                fields.push(required_nullable::<Name>("artefact_scope"));
            }
            if word == "substituted" {
                fields.push(required::<ReplaySubstitute>("with"));
            }
            choices.push(object(vec![required_schema(word, object(fields))]));
        }
        json!({"oneOf": choices})
    }
}
impl WireSchema for ReplayEntry {
    fn schema() -> Value {
        object(vec![
            required::<ItemId>("item"),
            required::<ReplayDisposition>("disposition"),
        ])
    }
}
impl WireSchema for ReplayReport {
    fn schema() -> Value {
        object(vec![
            required::<TurnId>("turn"),
            required_nullable::<Id>("request_id"),
            required::<BoundedVec<ReplayEntry, LIST_MAX>>("entries"),
        ])
    }
}
