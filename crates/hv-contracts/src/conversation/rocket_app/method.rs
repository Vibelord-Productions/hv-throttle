//! Methods, their parameters and results, and the event stream (PRD section
//! 5B.12; Rocket! plan section 5, "Protocol `rocket.app/1`").
//!
//! [`Params`] and [`ResultBody`] are adjacently tagged by `method` and
//! `body`, so a parameter object can never be read as another method's.
//!
//! The protocol grows by addition (one major, `rocket.app/1`). The one
//! retirement is the architecture lock's: `input/acquire`, `input/release`
//! and `input/transfer` are gone, because input ownership lives on the
//! bridge's `input_owner` (Rocket! Q3); no engine served them. The ten
//! client methods of the first cut are the base set. Every method added
//! after it needs a capability word ([`MethodName::capability`]): a client
//! that did not ask for it, or was not granted it at `initialize`, gets
//! `METHOD_NOT_FOUND` for it; an event kind added after the first cut is
//! sent only on a connection that was granted its word
//! ([`EventPayload::capability`]).

use serde::{Deserialize, Serialize};

use super::agent::{AgentCard, ConsequenceClass, Isolation};
use super::catalog::{ModelCapabilities, ModelEntry};
use super::extensions::{HookEntry, McpServerStatus, SkillEntry};
use super::ids::{AgentId, ConnectionId, Cursor, ItemId, RunId, ThreadId, TurnId};
use super::input::{
    BackgroundOwnerState, CancelReason, CloseMode, InboxDisposition, InputOwnership,
    OwnershipTransition,
};
use super::item::{Item, PagePart};
use super::replay::ReplayReport;
use super::request::{Answer, AnswerResult, ServerRequest, Withdrawal};
use super::telemetry::{UsageReport, UsageView};
use super::thread::{Thread, Turn};
use super::workflow::{WorkflowRunView, WorkflowSource};
use crate::ident::{
    BoundedVec, CONTENT_MAX_BYTES, Content, Digest, Generation, Id, LIST_MAX, Label, Limit, Name,
    OperationId, OwnerCode, PAGE_MAX_ITEMS, Revision, ShortText,
};
use crate::model::{Engine, ModelRef, WireEnum, wire_enum};

/// The capability word that grants every `agent/*` method (Rocket!
/// interface spec, part A, section 1.7).
pub const CAPABILITY_AGENTS: &str = "agent/*";
/// The capability word that grants every `workflow/*` method.
pub const CAPABILITY_WORKFLOWS: &str = "workflow/*";
/// The capability word that grants every `model/*` method.
pub const CAPABILITY_MODELS: &str = "model/*";
/// The capability word that grants `skills/list`, `mcp/status` and
/// `hooks/list`.
pub const CAPABILITY_EXTENSIONS: &str = "extensions/*";
/// The capability word that grants every `work/*` method.
pub const CAPABILITY_WORK: &str = "work/*";
/// The capability word of the two execution hand-over methods,
/// `work/execution_claim` and `work/execution_report`. It is a word of its
/// own: a caller that reports can state that an attempt was taken or
/// completed, and a caller that claims receives whole attempt specs, which
/// submitting and controlling work under `work/*` does not include.
pub const CAPABILITY_WORK_EXECUTION: &str = "work/execution";
/// The capability word that grants the current and accepted schema digests.
pub const CAPABILITY_SCHEMA_DIGESTS: &str = "schema/digests";
/// The capability word of the event kind `turn_waiting`
/// ([`EventPayload::TurnWaiting`], [`EventPayload::capability`]). It grants
/// no method.
pub const CAPABILITY_TURN_WAITING: &str = "turn/waiting";
/// The capability word of [`ThreadReadResult::turns`] (the read-turn row, TURN-END-READ-TURN): the host fills a
/// `thread/read` page's turns only on a connection whose `initialize` answer granted it, since `ThreadReadResult` is
/// `deny_unknown_fields` and an older reader would refuse the member.
pub const CAPABILITY_THREAD_READ_TURNS: &str = "thread/read_turns";

/// The maximum number of schema-set digests a host accepts.
pub const SCHEMA_DIGESTS_MAX: usize = 8;

/// The `limit` of `thread/read`: 1 to [`PAGE_MAX_ITEMS`] items.
pub type PageLimit = Limit<PAGE_MAX_ITEMS>;
/// The `limit` of `item/page`: 1 to [`CONTENT_MAX_BYTES`] bytes (the
/// `build_log` page precedent, harness model HC-3 item 4).
pub type ByteLimit = Limit<CONTENT_MAX_BYTES>;

wire_enum! {
    /// A method of `rocket.app/1`.
    pub enum MethodName {
        /// Negotiate the version and capabilities (client).
        Initialize = "initialize",
        /// Start a thread (client).
        ThreadStart = "thread/start",
        /// Resume a thread (client).
        ThreadResume = "thread/resume",
        /// Read a page of a thread's items (client).
        ThreadRead = "thread/read",
        /// Read a page of one item's content (client).
        ItemPage = "item/page",
        /// Start a turn (client).
        TurnStart = "turn/start",
        /// Steer the running turn (client).
        TurnSteer = "turn/steer",
        /// Interrupt the running turn (client).
        TurnInterrupt = "turn/interrupt",
        /// Answer a server request (client).
        RequestAnswer = "request/answer",
        /// Subscribe to a thread's events, replaying from a cursor (client).
        EventsSubscribe = "events/subscribe",
        /// Fork a thread at a committed boundary (client; capability
        /// `thread/fork`).
        ThreadFork = "thread/fork",
        /// List this engine's threads (client; capability `thread/list`).
        ThreadList = "thread/list",
        /// Archive or unarchive a thread (client; capability
        /// `thread/archive`).
        ThreadArchive = "thread/archive",
        /// Read a page of items from any item (client; capability
        /// `thread/page_from`).
        ThreadPageFrom = "thread/page_from",
        /// Set the next turn's model, effort, title or custom name (client;
        /// capability `thread/update`).
        ThreadUpdate = "thread/update",
        /// Queue a follow-up after the active turn (client; capability
        /// `turn/queue`).
        TurnQueue = "turn/queue",
        /// Read an input-bearing call's disposition by operation id
        /// (client; capability `input/status`).
        InputStatus = "input/status",
        /// End this connection, optionally draining its queued inputs
        /// (client; capability `connection/close`).
        ConnectionClose = "connection/close",
        /// Start a review turn (client; capability `review/start`).
        ReviewStart = "review/start",
        /// Spawn a delegated agent (client; capability `agent/*`).
        AgentSpawn = "agent/spawn",
        /// Send a delegated agent a message (client; capability `agent/*`).
        AgentSend = "agent/send",
        /// Wait, within a bound, for a delegated agent to settle (client;
        /// capability `agent/*`).
        AgentWait = "agent/wait",
        /// Interrupt a delegated agent (client; capability `agent/*`).
        AgentInterrupt = "agent/interrupt",
        /// List a thread's delegated agents (client; capability `agent/*`).
        AgentList = "agent/list",
        /// Submit a workflow run to Work (client; capability `workflow/*`).
        WorkflowStart = "workflow/start",
        /// Read a run's view (client; capability `workflow/*`).
        WorkflowStatus = "workflow/status",
        /// Submit a run's resume to Work (client; capability `workflow/*`).
        WorkflowResume = "workflow/resume",
        /// Submit a run's cancel to Work (client; capability `workflow/*`).
        WorkflowCancel = "workflow/cancel",
        /// List runs (client; capability `workflow/*`).
        WorkflowList = "workflow/list",
        /// Save a run's script (client; capability `workflow/*`).
        WorkflowSave = "workflow/save",
        /// List the qualified catalog (client; capability `model/*`).
        ModelList = "model/list",
        /// Read one model's capabilities (client; capability `model/*`).
        ModelCapabilities = "model/capabilities",
        /// Read run usage (client; capability `usage/read`).
        UsageRead = "usage/read",
        /// Record a candidate for a commissioned Work item.
        WorkPropose = "work/propose",
        /// Admit a commission to Work.
        WorkAdmit = "work/admit",
        /// Submit a tool attempt to Work.
        WorkSubmit = "work/submit",
        /// Look up a Work operation by id.
        WorkLookup = "work/lookup",
        /// Read a commission from Work.
        WorkCommissionView = "work/commission_view",
        /// Control a submitted Work attempt.
        WorkControl = "work/control",
        /// Read a Work attempt status.
        WorkStatus = "work/status",
        /// Read a commission's current candidate verdict.
        WorkVerdict = "work/verdict",
        /// Offer a commission's verification attempt to the calling session's executor.
        WorkOfferVerification = "work/offer_verification",
        /// Record a receiver disposition.
        WorkRecordDisposition = "work/record_disposition",
        /// Record a model operation on the current run attempt.
        WorkRecordInference = "work/record_inference",
        /// Begin the next commission run attempt.
        WorkBeginRunAttempt = "work/begin_run_attempt",
        /// A session's executor claims its attempts from the holder (the
        /// hop's claim, `ports::execution::handoff`).
        WorkExecutionClaim = "work/execution_claim",
        /// A session's executor reports on an attempt to the holder (the
        /// hop's report).
        WorkExecutionReport = "work/execution_report",
        /// Enroll a workspace record through the holder's workspace store.
        WorkspaceEnroll = "workspace/enroll",
        /// List skills (client; capability `extensions/*`).
        SkillsList = "skills/list",
        /// Read MCP server states (client; capability `extensions/*`).
        McpStatus = "mcp/status",
        /// List hooks (client; capability `extensions/*`).
        HooksList = "hooks/list",
        /// Ask to approve a command (server request).
        ApprovalCommand = "approval/command",
        /// Ask to approve a file change (server request).
        ApprovalFileChange = "approval/fileChange",
        /// Ask to grant a tool permission (server request).
        ApprovalPermissions = "approval/permissions",
        /// Ask a question (server request).
        InputRequest = "input/request",
        /// Relay an MCP server's form (server request).
        McpElicitation = "mcp/elicitation",
        /// Ask to accept or reject a Work result (server request).
        WorkResult = "work/result",
        /// Commit or revise a commission draft (S15): the server request
        /// `work/commission`.
        WorkCommission = "work/commission",
        /// List workspace files for a local-file mention (client; capability
        /// `workspace/files`): a read answered by the root, never recorded
        /// ([`UNRECORDED_METHODS`]).
        WorkspaceFiles = "workspace/files",
        /// An event of the item stream (notification).
        Event = "event",
    }
}

impl MethodName {
    /// Whether a client sends this method to the engine: every method but
    /// the seven server requests and the `event` notification.
    pub fn is_client_method(self) -> bool {
        !self.is_server_request() && self != MethodName::Event
    }

    /// The capability word that grants this method, or `None` for the base
    /// set (the ten client methods of the first cut, the server requests and
    /// the notification), which needs none. A method's word is its own name,
    /// except that one word grants a whole family: `agent/*`, `workflow/*`,
    /// `model/*`, `work/*` for the Work socket methods (J11, option B), and
    /// `extensions/*` for skills, MCP status and hooks. `workspace/enroll`
    /// is its own word: one method, no family. The two execution hand-over
    /// methods share `work/execution` and are not granted by `work/*`.
    pub fn capability(self) -> Option<&'static str> {
        match self {
            MethodName::Initialize
            | MethodName::ThreadStart
            | MethodName::ThreadResume
            | MethodName::ThreadRead
            | MethodName::ItemPage
            | MethodName::TurnStart
            | MethodName::TurnSteer
            | MethodName::TurnInterrupt
            | MethodName::RequestAnswer
            | MethodName::EventsSubscribe
            | MethodName::ApprovalCommand
            | MethodName::ApprovalFileChange
            | MethodName::ApprovalPermissions
            | MethodName::InputRequest
            | MethodName::McpElicitation
            | MethodName::WorkResult
            | MethodName::WorkCommission
            | MethodName::Event => None,
            MethodName::ThreadFork
            | MethodName::ThreadList
            | MethodName::ThreadArchive
            | MethodName::ThreadPageFrom
            | MethodName::ThreadUpdate
            | MethodName::TurnQueue
            | MethodName::InputStatus
            | MethodName::ConnectionClose
            | MethodName::ReviewStart
            | MethodName::UsageRead
            | MethodName::WorkspaceFiles => Some(self.wire()),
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
            | MethodName::WorkBeginRunAttempt => Some(CAPABILITY_WORK),
            MethodName::WorkExecutionClaim | MethodName::WorkExecutionReport => {
                Some(CAPABILITY_WORK_EXECUTION)
            }
            MethodName::WorkspaceEnroll => Some(self.wire()),
            MethodName::AgentSpawn
            | MethodName::AgentSend
            | MethodName::AgentWait
            | MethodName::AgentInterrupt
            | MethodName::AgentList => Some(CAPABILITY_AGENTS),
            MethodName::WorkflowStart
            | MethodName::WorkflowStatus
            | MethodName::WorkflowResume
            | MethodName::WorkflowCancel
            | MethodName::WorkflowList
            | MethodName::WorkflowSave => Some(CAPABILITY_WORKFLOWS),
            MethodName::ModelList | MethodName::ModelCapabilities => Some(CAPABILITY_MODELS),
            MethodName::SkillsList | MethodName::McpStatus | MethodName::HooksList => {
                Some(CAPABILITY_EXTENSIONS)
            }
        }
    }

    /// Whether this method is one of P3's Work port methods (J11, option B):
    /// the `work/*` family plus `workspace/enroll`, whose documents live in
    /// `ports::work::wire` as the hv-node Work contract and are bound on the
    /// session socket by `rocket.app/1` without being part of its schema
    /// export (coordinator's P3 ruling, 14 November 2026). `work/result`
    /// is NOT one: it is a server request whose answer the client renders,
    /// so it stays a `rocket.app/1` document.
    pub fn is_work_port_method(self) -> bool {
        matches!(
            self,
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
                | MethodName::WorkspaceEnroll
        )
    }

    /// Whether a call of this method carries input, so a `read_only`
    /// connection is refused `not_input_owner` before any effect and the
    /// call ends with exactly one terminal disposition (PRD RKT-RT-2;
    /// section 5B.22 rule 3). Every method that carries an operation id and
    /// changes a thread, an agent or a run is input-bearing. The Work port
    /// methods ([`MethodName::is_work_port_method`]) are not: they are
    /// peer-authenticated port calls, not conversation input, and the
    /// read-only grant keys on `Params::is_work_method` instead
    /// (coordinator's P3 ruling, 14 November 2026).
    pub fn is_input_bearing(self) -> bool {
        matches!(
            self,
            MethodName::TurnStart
                | MethodName::TurnQueue
                | MethodName::TurnSteer
                | MethodName::TurnInterrupt
                | MethodName::RequestAnswer
                | MethodName::ThreadFork
                | MethodName::ThreadArchive
                | MethodName::ThreadUpdate
                | MethodName::ReviewStart
                | MethodName::AgentSpawn
                | MethodName::AgentSend
                | MethodName::AgentInterrupt
                | MethodName::WorkflowStart
                | MethodName::WorkflowResume
                | MethodName::WorkflowCancel
                | MethodName::WorkflowSave
        )
    }

    /// Whether the engine sends this method to a client as a request.
    pub fn is_server_request(self) -> bool {
        matches!(
            self,
            MethodName::ApprovalCommand
                | MethodName::ApprovalFileChange
                | MethodName::ApprovalPermissions
                | MethodName::InputRequest
                | MethodName::McpElicitation
                | MethodName::WorkResult
                | MethodName::WorkCommission
        )
    }
}

/// A request's parameters, adjacently tagged (`method`, `body`). The six
/// server-request variants each require a payload of their own kind; the
/// codec refuses any other (`DecodeError::MethodMismatch`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "body", deny_unknown_fields)]
pub enum Params {
    /// `initialize`.
    #[serde(rename = "initialize")]
    Initialize(InitializeParams),
    /// `thread/start`.
    #[serde(rename = "thread/start")]
    ThreadStart(ThreadStartParams),
    /// `thread/resume`.
    #[serde(rename = "thread/resume")]
    ThreadResume(ThreadResumeParams),
    /// `thread/read`.
    #[serde(rename = "thread/read")]
    ThreadRead(ThreadReadParams),
    /// `item/page`.
    #[serde(rename = "item/page")]
    ItemPage(ItemPageParams),
    /// `turn/start`.
    #[serde(rename = "turn/start")]
    TurnStart(TurnStartParams),
    /// `turn/steer`.
    #[serde(rename = "turn/steer")]
    TurnSteer(TurnSteerParams),
    /// `turn/interrupt`.
    #[serde(rename = "turn/interrupt")]
    TurnInterrupt(TurnInterruptParams),
    /// `request/answer`.
    #[serde(rename = "request/answer")]
    RequestAnswer(Answer),
    /// `events/subscribe`.
    #[serde(rename = "events/subscribe")]
    EventsSubscribe(SubscribeParams),
    /// `thread/fork`.
    #[serde(rename = "thread/fork")]
    ThreadFork(ThreadForkParams),
    /// `thread/list`.
    #[serde(rename = "thread/list")]
    ThreadList(ThreadListParams),
    /// `thread/archive`.
    #[serde(rename = "thread/archive")]
    ThreadArchive(ThreadArchiveParams),
    /// `thread/page_from`.
    #[serde(rename = "thread/page_from")]
    ThreadPageFrom(ThreadPageFromParams),
    /// `thread/update`.
    #[serde(rename = "thread/update")]
    ThreadUpdate(ThreadUpdateParams),
    /// `turn/queue`.
    #[serde(rename = "turn/queue")]
    TurnQueue(TurnQueueParams),
    /// `input/status`.
    #[serde(rename = "input/status")]
    InputStatus(InputStatusParams),
    /// `connection/close`.
    #[serde(rename = "connection/close")]
    ConnectionClose(ConnectionCloseParams),
    /// `review/start`.
    #[serde(rename = "review/start")]
    ReviewStart(ReviewStartParams),
    /// `agent/spawn`.
    #[serde(rename = "agent/spawn")]
    AgentSpawn(AgentSpawnParams),
    /// `agent/send`.
    #[serde(rename = "agent/send")]
    AgentSend(AgentSendParams),
    /// `agent/wait`.
    #[serde(rename = "agent/wait")]
    AgentWait(AgentWaitParams),
    /// `agent/interrupt`.
    #[serde(rename = "agent/interrupt")]
    AgentInterrupt(AgentInterruptParams),
    /// `agent/list`.
    #[serde(rename = "agent/list")]
    AgentList(AgentListParams),
    /// `workflow/start`.
    #[serde(rename = "workflow/start")]
    WorkflowStart(WorkflowStartParams),
    /// `workflow/status`.
    #[serde(rename = "workflow/status")]
    WorkflowStatus(WorkflowStatusParams),
    /// `workflow/resume`.
    #[serde(rename = "workflow/resume")]
    WorkflowResume(WorkflowResumeParams),
    /// `workflow/cancel`.
    #[serde(rename = "workflow/cancel")]
    WorkflowCancel(WorkflowCancelParams),
    /// `workflow/list`.
    #[serde(rename = "workflow/list")]
    WorkflowList(WorkflowListParams),
    /// `workflow/save`.
    #[serde(rename = "workflow/save")]
    WorkflowSave(WorkflowSaveParams),
    /// `model/list`.
    #[serde(rename = "model/list")]
    ModelList(ModelListParams),
    /// `model/capabilities`.
    #[serde(rename = "model/capabilities")]
    ModelCapabilities(ModelCapabilitiesParams),
    /// `usage/read`.
    #[serde(rename = "usage/read")]
    UsageRead(UsageReadParams),
    /// `work/propose`.
    #[serde(rename = "work/propose")]
    WorkPropose(crate::ports::work::wire::WorkProposeRequest),
    /// `work/admit`.
    #[serde(rename = "work/admit")]
    WorkAdmit(Box<crate::ports::work::wire::WorkAdmitRequest>),
    /// `work/submit`.
    #[serde(rename = "work/submit")]
    WorkSubmit(Box<crate::ports::work::wire::WorkSubmitRequest>),
    /// `work/lookup`.
    #[serde(rename = "work/lookup")]
    WorkLookup(crate::ports::work::wire::WorkLookupRequest),
    /// `work/commission`.
    #[serde(rename = "work/commission_view")]
    WorkCommissionView(crate::ports::work::wire::WorkCommissionViewRequest),
    /// `work/control`.
    #[serde(rename = "work/control")]
    WorkControl(crate::ports::work::wire::WorkControlRequest),
    /// `work/status`.
    #[serde(rename = "work/status")]
    WorkStatus(crate::ports::work::wire::WorkStatusRequest),
    /// `work/verdict`.
    #[serde(rename = "work/verdict")]
    WorkVerdict(crate::ports::work::wire::WorkVerdictRequest),
    /// `work/offer_verification`.
    #[serde(rename = "work/offer_verification")]
    WorkOfferVerification(crate::ports::work::wire::WorkOfferVerificationRequest),
    /// `work/record_disposition`.
    #[serde(rename = "work/record_disposition")]
    WorkRecordDisposition(crate::ports::work::wire::WorkRecordDispositionRequest),
    /// `work/record_inference`.
    #[serde(rename = "work/record_inference")]
    WorkRecordInference(crate::ports::work::wire::WorkRecordInferenceRequest),
    /// `work/begin_run_attempt`.
    #[serde(rename = "work/begin_run_attempt")]
    WorkBeginRunAttempt(crate::ports::work::wire::WorkBeginRunAttemptRequest),
    /// `work/execution_claim`.
    #[serde(rename = "work/execution_claim")]
    WorkExecutionClaim(crate::ports::work::wire::WorkExecutionClaimRequest),
    /// `work/execution_report`.
    #[serde(rename = "work/execution_report")]
    WorkExecutionReport(Box<crate::ports::work::wire::WorkExecutionReportRequest>),
    /// `workspace/enroll`.
    #[serde(rename = "workspace/enroll")]
    WorkspaceEnroll(crate::ports::work::wire::WorkspaceEnrollRequest),
    /// `skills/list`.
    #[serde(rename = "skills/list")]
    SkillsList(ThreadScopeParams),
    /// `mcp/status`.
    #[serde(rename = "mcp/status")]
    McpStatus(ThreadScopeParams),
    /// `hooks/list`.
    #[serde(rename = "hooks/list")]
    HooksList(ThreadScopeParams),
    /// `approval/command`, sent by the engine.
    #[serde(rename = "approval/command")]
    ApprovalCommand(ServerRequest),
    /// `approval/fileChange`, sent by the engine.
    #[serde(rename = "approval/fileChange")]
    ApprovalFileChange(ServerRequest),
    /// `approval/permissions`, sent by the engine.
    #[serde(rename = "approval/permissions")]
    ApprovalPermissions(ServerRequest),
    /// `input/request`, sent by the engine.
    #[serde(rename = "input/request")]
    InputRequest(ServerRequest),
    /// `mcp/elicitation`, sent by the engine.
    #[serde(rename = "mcp/elicitation")]
    McpElicitation(ServerRequest),
    /// `work/result`, sent by the engine.
    #[serde(rename = "work/result")]
    WorkResult(ServerRequest),
    /// Commit or revise a commission draft (S15).
    #[serde(rename = "work/commission")]
    WorkCommission(ServerRequest),
    /// `workspace/files`.
    #[serde(rename = "workspace/files")]
    WorkspaceFiles(WorkspaceFilesParams),
}

impl Params {
    /// Whether this is one of the holder-dispatched `work/*` methods.
    pub fn is_work_method(&self) -> bool {
        matches!(
            self,
            Self::WorkPropose(_)
                | Self::WorkAdmit(_)
                | Self::WorkSubmit(_)
                | Self::WorkLookup(_)
                | Self::WorkCommissionView(_)
                | Self::WorkControl(_)
                | Self::WorkStatus(_)
                | Self::WorkVerdict(_)
                | Self::WorkOfferVerification(_)
                | Self::WorkRecordDisposition(_)
                | Self::WorkRecordInference(_)
                | Self::WorkBeginRunAttempt(_)
                | Self::WorkExecutionClaim(_)
                | Self::WorkExecutionReport(_)
                | Self::WorkspaceEnroll(_)
        )
    }

    /// The method these parameters belong to.
    pub fn method(&self) -> MethodName {
        match self {
            Params::Initialize(_) => MethodName::Initialize,
            Params::ThreadStart(_) => MethodName::ThreadStart,
            Params::ThreadResume(_) => MethodName::ThreadResume,
            Params::ThreadRead(_) => MethodName::ThreadRead,
            Params::ItemPage(_) => MethodName::ItemPage,
            Params::TurnStart(_) => MethodName::TurnStart,
            Params::TurnSteer(_) => MethodName::TurnSteer,
            Params::TurnInterrupt(_) => MethodName::TurnInterrupt,
            Params::RequestAnswer(_) => MethodName::RequestAnswer,
            Params::EventsSubscribe(_) => MethodName::EventsSubscribe,
            Params::ThreadFork(_) => MethodName::ThreadFork,
            Params::ThreadList(_) => MethodName::ThreadList,
            Params::ThreadArchive(_) => MethodName::ThreadArchive,
            Params::ThreadPageFrom(_) => MethodName::ThreadPageFrom,
            Params::ThreadUpdate(_) => MethodName::ThreadUpdate,
            Params::TurnQueue(_) => MethodName::TurnQueue,
            Params::InputStatus(_) => MethodName::InputStatus,
            Params::ConnectionClose(_) => MethodName::ConnectionClose,
            Params::ReviewStart(_) => MethodName::ReviewStart,
            Params::AgentSpawn(_) => MethodName::AgentSpawn,
            Params::AgentSend(_) => MethodName::AgentSend,
            Params::AgentWait(_) => MethodName::AgentWait,
            Params::AgentInterrupt(_) => MethodName::AgentInterrupt,
            Params::AgentList(_) => MethodName::AgentList,
            Params::WorkflowStart(_) => MethodName::WorkflowStart,
            Params::WorkflowStatus(_) => MethodName::WorkflowStatus,
            Params::WorkflowResume(_) => MethodName::WorkflowResume,
            Params::WorkflowCancel(_) => MethodName::WorkflowCancel,
            Params::WorkflowList(_) => MethodName::WorkflowList,
            Params::WorkflowSave(_) => MethodName::WorkflowSave,
            Params::ModelList(_) => MethodName::ModelList,
            Params::ModelCapabilities(_) => MethodName::ModelCapabilities,
            Params::UsageRead(_) => MethodName::UsageRead,
            Params::WorkPropose(_) => MethodName::WorkPropose,
            Params::WorkAdmit(_) => MethodName::WorkAdmit,
            Params::WorkSubmit(_) => MethodName::WorkSubmit,
            Params::WorkLookup(_) => MethodName::WorkLookup,
            Params::WorkCommissionView(_) => MethodName::WorkCommissionView,
            Params::WorkControl(_) => MethodName::WorkControl,
            Params::WorkStatus(_) => MethodName::WorkStatus,
            Params::WorkVerdict(_) => MethodName::WorkVerdict,
            Params::WorkOfferVerification(_) => MethodName::WorkOfferVerification,
            Params::WorkRecordDisposition(_) => MethodName::WorkRecordDisposition,
            Params::WorkRecordInference(_) => MethodName::WorkRecordInference,
            Params::WorkBeginRunAttempt(_) => MethodName::WorkBeginRunAttempt,
            Params::WorkExecutionClaim(_) => MethodName::WorkExecutionClaim,
            Params::WorkExecutionReport(_) => MethodName::WorkExecutionReport,
            Params::WorkspaceEnroll(_) => MethodName::WorkspaceEnroll,
            Params::SkillsList(_) => MethodName::SkillsList,
            Params::McpStatus(_) => MethodName::McpStatus,
            Params::HooksList(_) => MethodName::HooksList,
            Params::ApprovalCommand(_) => MethodName::ApprovalCommand,
            Params::ApprovalFileChange(_) => MethodName::ApprovalFileChange,
            Params::ApprovalPermissions(_) => MethodName::ApprovalPermissions,
            Params::InputRequest(_) => MethodName::InputRequest,
            Params::McpElicitation(_) => MethodName::McpElicitation,
            Params::WorkResult(_) => MethodName::WorkResult,
            Params::WorkCommission(_) => MethodName::WorkCommission,
            Params::WorkspaceFiles(_) => MethodName::WorkspaceFiles,
        }
    }

    /// The server request these parameters carry, for the seven
    /// server-request methods.
    pub fn server_request(&self) -> Option<&ServerRequest> {
        match self {
            Params::ApprovalCommand(request)
            | Params::ApprovalFileChange(request)
            | Params::ApprovalPermissions(request)
            | Params::InputRequest(request)
            | Params::McpElicitation(request)
            | Params::WorkResult(request)
            | Params::WorkCommission(request) => Some(request),
            _ => None,
        }
    }

    /// Server-request parameters for `request`, under the method its payload
    /// names.
    pub fn for_server_request(request: ServerRequest) -> Params {
        use super::request::ServerRequestPayload as Payload;
        let variant: fn(ServerRequest) -> Params = match &request.payload {
            Payload::ApprovalCommand(_) => Params::ApprovalCommand,
            Payload::ApprovalFileChange(_) => Params::ApprovalFileChange,
            Payload::ApprovalPermissions(_) => Params::ApprovalPermissions,
            Payload::InputRequest(_) => Params::InputRequest,
            Payload::McpElicitation(_) => Params::McpElicitation,
            Payload::Result(_) => Params::WorkResult,
            Payload::Commission(_) => Params::WorkCommission,
        };
        variant(request)
    }
}

/// A response's result, adjacently tagged (`method`, `body`) by the method
/// it answers. A client answers a server request with that request's method
/// and an [`Answer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "body", deny_unknown_fields)]
pub enum ResultBody {
    /// `initialize`.
    #[serde(rename = "initialize")]
    Initialize(InitializeResult),
    /// `thread/start`.
    #[serde(rename = "thread/start")]
    ThreadStart(ThreadResult),
    /// `thread/resume`.
    #[serde(rename = "thread/resume")]
    ThreadResume(ThreadResult),
    /// `thread/read`.
    #[serde(rename = "thread/read")]
    ThreadRead(ThreadReadResult),
    /// `item/page`.
    #[serde(rename = "item/page")]
    ItemPage(ItemPageResult),
    /// `turn/start`.
    #[serde(rename = "turn/start")]
    TurnStart(TurnResult),
    /// `turn/steer`.
    #[serde(rename = "turn/steer")]
    TurnSteer(TurnResult),
    /// `turn/interrupt`.
    #[serde(rename = "turn/interrupt")]
    TurnInterrupt(TurnResult),
    /// `request/answer`.
    #[serde(rename = "request/answer")]
    RequestAnswer(AnswerResult),
    /// `events/subscribe`.
    #[serde(rename = "events/subscribe")]
    EventsSubscribe(SubscribeResult),
    /// `thread/fork`.
    #[serde(rename = "thread/fork")]
    ThreadFork(ThreadForkResult),
    /// `thread/list`.
    #[serde(rename = "thread/list")]
    ThreadList(ThreadListResult),
    /// `thread/archive`: the thread with its new revision.
    #[serde(rename = "thread/archive")]
    ThreadArchive(ThreadResult),
    /// `thread/page_from`.
    #[serde(rename = "thread/page_from")]
    ThreadPageFrom(ThreadReadResult),
    /// `thread/update`: the thread with its new revision.
    #[serde(rename = "thread/update")]
    ThreadUpdate(ThreadResult),
    /// `turn/queue`.
    #[serde(rename = "turn/queue")]
    TurnQueue(TurnQueueResult),
    /// `input/status`.
    #[serde(rename = "input/status")]
    InputStatus(InputDispositionView),
    /// `connection/close`.
    #[serde(rename = "connection/close")]
    ConnectionClose(ConnectionCloseResult),
    /// `review/start`: the review turn.
    #[serde(rename = "review/start")]
    ReviewStart(TurnResult),
    /// `agent/spawn`: the new agent's card.
    #[serde(rename = "agent/spawn")]
    AgentSpawn(AgentResult),
    /// `agent/send`.
    #[serde(rename = "agent/send")]
    AgentSend(AgentSendResult),
    /// `agent/wait`.
    #[serde(rename = "agent/wait")]
    AgentWait(AgentWaitResult),
    /// `agent/interrupt`: the agent's card.
    #[serde(rename = "agent/interrupt")]
    AgentInterrupt(AgentResult),
    /// `agent/list`.
    #[serde(rename = "agent/list")]
    AgentList(AgentListResult),
    /// `workflow/start`: the run as Work reports it.
    #[serde(rename = "workflow/start")]
    WorkflowStart(WorkflowResult),
    /// `workflow/status`.
    #[serde(rename = "workflow/status")]
    WorkflowStatus(WorkflowResult),
    /// `workflow/resume`.
    #[serde(rename = "workflow/resume")]
    WorkflowResume(WorkflowResult),
    /// `workflow/cancel`.
    #[serde(rename = "workflow/cancel")]
    WorkflowCancel(WorkflowResult),
    /// `workflow/list`.
    #[serde(rename = "workflow/list")]
    WorkflowList(WorkflowListResult),
    /// `workflow/save`.
    #[serde(rename = "workflow/save")]
    WorkflowSave(WorkflowSaveResult),
    /// `model/list`.
    #[serde(rename = "model/list")]
    ModelList(ModelListResult),
    /// `model/capabilities`.
    #[serde(rename = "model/capabilities")]
    ModelCapabilities(ModelCapabilities),
    /// `usage/read`.
    #[serde(rename = "usage/read")]
    UsageRead(UsageReport),
    /// `work/propose`.
    #[serde(rename = "work/propose")]
    WorkPropose(crate::ports::work::wire::WorkProposeReply),
    /// `work/admit`.
    #[serde(rename = "work/admit")]
    WorkAdmit(crate::ports::work::wire::WorkAdmitReply),
    /// `work/submit`.
    #[serde(rename = "work/submit")]
    WorkSubmit(crate::ports::work::wire::WorkSubmitReply),
    /// `work/lookup`.
    #[serde(rename = "work/lookup")]
    WorkLookup(crate::ports::work::wire::WorkLookupReply),
    /// `work/commission`.
    #[serde(rename = "work/commission_view")]
    WorkCommissionView(crate::ports::work::wire::WorkCommissionViewReply),
    /// `work/control`.
    #[serde(rename = "work/control")]
    WorkControl(crate::ports::work::wire::WorkControlReply),
    /// `work/status`.
    #[serde(rename = "work/status")]
    WorkStatus(crate::ports::work::wire::WorkStatusReply),
    /// `work/verdict`.
    #[serde(rename = "work/verdict")]
    WorkVerdict(crate::ports::work::wire::WorkVerdictReply),
    /// `work/offer_verification`.
    #[serde(rename = "work/offer_verification")]
    WorkOfferVerification(crate::ports::work::wire::WorkOfferVerificationReply),
    /// `work/record_disposition`.
    #[serde(rename = "work/record_disposition")]
    WorkRecordDisposition(crate::ports::work::wire::WorkRecordDispositionReply),
    /// `work/record_inference`.
    #[serde(rename = "work/record_inference")]
    WorkRecordInference(crate::ports::work::wire::WorkRecordInferenceReply),
    /// `work/begin_run_attempt`.
    #[serde(rename = "work/begin_run_attempt")]
    WorkBeginRunAttempt(crate::ports::work::wire::WorkBeginRunAttemptReply),
    /// `work/execution_claim`.
    #[serde(rename = "work/execution_claim")]
    WorkExecutionClaim(crate::ports::work::wire::WorkExecutionClaimReply),
    /// `work/execution_report`.
    #[serde(rename = "work/execution_report")]
    WorkExecutionReport(crate::ports::work::wire::WorkExecutionReportReply),
    /// `workspace/enroll`.
    #[serde(rename = "workspace/enroll")]
    WorkspaceEnroll(crate::ports::work::wire::WorkspaceEnrollReply),
    /// `skills/list`.
    #[serde(rename = "skills/list")]
    SkillsList(SkillsListResult),
    /// `mcp/status`.
    #[serde(rename = "mcp/status")]
    McpStatus(McpStatusResult),
    /// `hooks/list`.
    #[serde(rename = "hooks/list")]
    HooksList(HooksListResult),
    /// A client's answer to `approval/command`.
    #[serde(rename = "approval/command")]
    ApprovalCommand(Answer),
    /// A client's answer to `approval/fileChange`.
    #[serde(rename = "approval/fileChange")]
    ApprovalFileChange(Answer),
    /// A client's answer to `approval/permissions`.
    #[serde(rename = "approval/permissions")]
    ApprovalPermissions(Answer),
    /// A client's answer to `input/request`.
    #[serde(rename = "input/request")]
    InputRequest(Answer),
    /// A client's answer to `mcp/elicitation`.
    #[serde(rename = "mcp/elicitation")]
    McpElicitation(Answer),
    /// A client's answer to `work/result`.
    #[serde(rename = "work/result")]
    WorkResult(Answer),
    /// The answer to a commission card (S15).
    #[serde(rename = "work/commission")]
    WorkCommission(Answer),
    /// `workspace/files`.
    #[serde(rename = "workspace/files")]
    WorkspaceFiles(WorkspaceFilesResult),
}

impl ResultBody {
    /// The method this result answers.
    pub fn method(&self) -> MethodName {
        match self {
            ResultBody::Initialize(_) => MethodName::Initialize,
            ResultBody::ThreadStart(_) => MethodName::ThreadStart,
            ResultBody::ThreadResume(_) => MethodName::ThreadResume,
            ResultBody::ThreadRead(_) => MethodName::ThreadRead,
            ResultBody::ItemPage(_) => MethodName::ItemPage,
            ResultBody::TurnStart(_) => MethodName::TurnStart,
            ResultBody::TurnSteer(_) => MethodName::TurnSteer,
            ResultBody::TurnInterrupt(_) => MethodName::TurnInterrupt,
            ResultBody::RequestAnswer(_) => MethodName::RequestAnswer,
            ResultBody::EventsSubscribe(_) => MethodName::EventsSubscribe,
            ResultBody::ThreadFork(_) => MethodName::ThreadFork,
            ResultBody::ThreadList(_) => MethodName::ThreadList,
            ResultBody::ThreadArchive(_) => MethodName::ThreadArchive,
            ResultBody::ThreadPageFrom(_) => MethodName::ThreadPageFrom,
            ResultBody::ThreadUpdate(_) => MethodName::ThreadUpdate,
            ResultBody::TurnQueue(_) => MethodName::TurnQueue,
            ResultBody::InputStatus(_) => MethodName::InputStatus,
            ResultBody::ConnectionClose(_) => MethodName::ConnectionClose,
            ResultBody::ReviewStart(_) => MethodName::ReviewStart,
            ResultBody::AgentSpawn(_) => MethodName::AgentSpawn,
            ResultBody::AgentSend(_) => MethodName::AgentSend,
            ResultBody::AgentWait(_) => MethodName::AgentWait,
            ResultBody::AgentInterrupt(_) => MethodName::AgentInterrupt,
            ResultBody::AgentList(_) => MethodName::AgentList,
            ResultBody::WorkflowStart(_) => MethodName::WorkflowStart,
            ResultBody::WorkflowStatus(_) => MethodName::WorkflowStatus,
            ResultBody::WorkflowResume(_) => MethodName::WorkflowResume,
            ResultBody::WorkflowCancel(_) => MethodName::WorkflowCancel,
            ResultBody::WorkflowList(_) => MethodName::WorkflowList,
            ResultBody::WorkflowSave(_) => MethodName::WorkflowSave,
            ResultBody::ModelList(_) => MethodName::ModelList,
            ResultBody::ModelCapabilities(_) => MethodName::ModelCapabilities,
            ResultBody::UsageRead(_) => MethodName::UsageRead,
            ResultBody::WorkPropose(_) => MethodName::WorkPropose,
            ResultBody::WorkAdmit(_) => MethodName::WorkAdmit,
            ResultBody::WorkSubmit(_) => MethodName::WorkSubmit,
            ResultBody::WorkLookup(_) => MethodName::WorkLookup,
            ResultBody::WorkCommissionView(_) => MethodName::WorkCommissionView,
            ResultBody::WorkControl(_) => MethodName::WorkControl,
            ResultBody::WorkStatus(_) => MethodName::WorkStatus,
            ResultBody::WorkVerdict(_) => MethodName::WorkVerdict,
            ResultBody::WorkOfferVerification(_) => MethodName::WorkOfferVerification,
            ResultBody::WorkRecordDisposition(_) => MethodName::WorkRecordDisposition,
            ResultBody::WorkRecordInference(_) => MethodName::WorkRecordInference,
            ResultBody::WorkBeginRunAttempt(_) => MethodName::WorkBeginRunAttempt,
            ResultBody::WorkExecutionClaim(_) => MethodName::WorkExecutionClaim,
            ResultBody::WorkExecutionReport(_) => MethodName::WorkExecutionReport,
            ResultBody::WorkspaceEnroll(_) => MethodName::WorkspaceEnroll,
            ResultBody::SkillsList(_) => MethodName::SkillsList,
            ResultBody::McpStatus(_) => MethodName::McpStatus,
            ResultBody::HooksList(_) => MethodName::HooksList,
            ResultBody::ApprovalCommand(_) => MethodName::ApprovalCommand,
            ResultBody::ApprovalFileChange(_) => MethodName::ApprovalFileChange,
            ResultBody::ApprovalPermissions(_) => MethodName::ApprovalPermissions,
            ResultBody::InputRequest(_) => MethodName::InputRequest,
            ResultBody::McpElicitation(_) => MethodName::McpElicitation,
            ResultBody::WorkResult(_) => MethodName::WorkResult,
            ResultBody::WorkCommission(_) => MethodName::WorkCommission,
            ResultBody::WorkspaceFiles(_) => MethodName::WorkspaceFiles,
        }
    }
}

/// `initialize` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeParams {
    /// The protocol the client speaks: `rocket.app`.
    pub protocol: Name,
    /// The major version it speaks.
    pub version: u32,
    /// The client's name.
    pub client: Name,
    /// The capabilities it asks for.
    pub capabilities: BoundedVec<Name, LIST_MAX>,
}

/// The schema-set digests a host can decode for `rocket.app/1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaDigests {
    /// The schema set the host currently emits.
    pub current: Digest,
    /// Schema sets the host accepts, including `current`.
    pub accepted: BoundedVec<Digest, SCHEMA_DIGESTS_MAX>,
}

/// `initialize` result. On the bridge the version negotiated at conversation
/// `open` is the one authority, and this answer agrees with it (PRD section
/// 5B.12, "Versioning").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeResult {
    /// The protocol the engine speaks.
    pub protocol: Name,
    /// The negotiated major version.
    pub version: u32,
    /// The engine's generation.
    pub engine_generation: Generation,
    /// The capabilities granted.
    pub capabilities: BoundedVec<Name, LIST_MAX>,
    /// The negotiated body bound, echoed (harness model HC-3 item 4).
    pub max_body_bytes: u64,
    /// Whether the engine serves `item/page`.
    pub pages: bool,
    /// The schema sets the host can emit and decode, when negotiated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<SchemaDigests>,
}

/// `thread/start` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadStartParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// A title.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Label>,
    /// The thread's model.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// The thread's effort.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
}

/// The result of `thread/start` and `thread/resume`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadResult {
    /// The thread.
    pub thread: Thread,
}

/// `thread/resume` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadResumeParams {
    /// The thread.
    pub thread: ThreadId,
    /// Where the client's durable view ends, if it has one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cursor: Option<Cursor>,
}

/// `thread/read` parameters: a page of items.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadReadParams {
    /// The thread.
    pub thread: ThreadId,
    /// The first item of the page; `None` for the thread's first item.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub from: Option<ItemId>,
    /// How many items, 1 to [`PAGE_MAX_ITEMS`].
    pub limit: PageLimit,
}

/// `thread/read` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadReadResult {
    /// The thread.
    pub thread: Thread,
    /// The page.
    pub items: BoundedVec<Item, PAGE_MAX_ITEMS>,
    /// The first item of the next page, when more remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<ItemId>,
    /// The `Turn` record of each turn whose items this page holds, at most [`PAGE_MAX_ITEMS`], so a reader that
    /// opens a turn from a page knows how it ended (the read-turn row, TURN-END-READ-TURN). Present only on a
    /// connection whose `initialize` answer granted [`CAPABILITY_THREAD_READ_TURNS`]; omitted when absent, and a
    /// present `null` is refused. A reader built before the member never asks for the word and never meets it.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub turns: Option<BoundedVec<Turn, PAGE_MAX_ITEMS>>,
}

/// `item/page` parameters: a byte range of one item's content (harness model
/// HC-3 item 4; the `build_log` precedent). A `part` the item does not have
/// is refused `page_part_missing`, an `offset` at or past the content's end
/// `page_out_of_range`, and an item with no pageable content at all
/// `item_not_pageable`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPageParams {
    /// The item.
    pub item: ItemId,
    /// Which content of the item; `None` is its primary content (PRD
    /// section 5B.22 rule 4).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub part: Option<PagePart>,
    /// The first byte.
    pub offset: u64,
    /// How many bytes, 1 to [`CONTENT_MAX_BYTES`].
    pub limit: ByteLimit,
}

/// `item/page` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPageResult {
    /// The item.
    pub item: ItemId,
    /// The first byte of `text`.
    pub offset: u64,
    /// The page.
    pub text: Content,
    /// The offset of the next page, when more remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next_offset: Option<u64>,
}

/// `turn/start` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnStartParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The thread revision the client saw.
    pub expected_revision: Revision,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The prompt.
    pub text: Content,
    /// A model for this turn.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// An effort for this turn.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
}

/// The result of `turn/start`, `turn/steer` and `turn/interrupt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnResult {
    /// The turn.
    pub turn: Turn,
}

/// `turn/steer` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnSteerParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The running turn.
    pub turn: TurnId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The steer.
    pub text: Content,
}

/// `turn/interrupt` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnInterruptParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The running turn.
    pub turn: TurnId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
}

/// `events/subscribe` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeParams {
    /// The thread.
    pub thread: ThreadId,
    /// Replay the durable events after this cursor, at most one page per
    /// call; `None` replays from the thread's first event. When the engine
    /// cannot continue exactly from the cursor, as when its replay window
    /// has moved past it, or, for `None`, no longer keeps the thread's first
    /// event, nothing is replayed and a `resync` event tells the reader to
    /// read the thread again. A cursor of another thread is refused.
    ///
    /// One kind of event is left out of a replay: an item's checkpoint that
    /// a later checkpoint or the completion of the same item has superseded.
    /// Cursors are not renumbered, so a replay can step over a cursor, and a
    /// reader that last saw a superseded checkpoint still continues from its
    /// cursor.
    ///
    /// One member of a replayed event is not the record's: the `thread` of a
    /// replayed `thread_updated` names the generation that serves the thread
    /// now (`Thread.generation`). Its `head` and `active_turn` are the
    /// record's, as they stood when it was written. The event's own
    /// `generation` stays the one that emitted it.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub after: Option<Cursor>,
}

/// `events/subscribe` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscribeResult {
    /// The thread.
    pub thread: ThreadId,
    /// The cursor of the last event replayed, or of the thread's last
    /// durable event when none was. A reader continues from it: one whose
    /// replay was cut at the page bound subscribes again after it.
    pub cursor: Cursor,
    /// How many events were replayed: the events handed over, not the
    /// cursors stepped over.
    pub replayed: u32,
}

/// One event of a thread's stream: the `params` of an `event` notification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// The event's durable-log position; `None` for live-only deltas, which
    /// are never replayed (PRD section 5B.12).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cursor: Option<Cursor>,
    /// The engine generation that emitted it.
    pub generation: Generation,
    /// The thread.
    pub thread: ThreadId,
    /// What happened.
    pub payload: EventPayload,
}

/// What an event reports, adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum EventPayload {
    /// The thread's metadata changed. Durable.
    ThreadUpdated {
        /// The thread.
        thread: Thread,
    },
    /// A turn started. Durable.
    TurnStarted {
        /// The turn.
        turn: Turn,
    },
    /// An item started. Durable.
    ItemStarted {
        /// The item.
        item: Item,
    },
    /// A chunk of an item's text. Live-only: its event has no cursor.
    /// `seq` is the per-item delta ordinal (architecture lock L19): it
    /// restarts at 0 for every item and rises by one per chunk, so a client
    /// recognizes a duplicate or an older chunk by its number.
    ItemDelta {
        /// The item.
        item: ItemId,
        /// The chunk's per-item ordinal.
        seq: u64,
        /// The chunk.
        text: Content,
    },
    /// A durable partial-item checkpoint, so a client resuming mid-stream
    /// sees the partial item (PRD section 5B.12, "Events and resume"). The
    /// item's content includes every chunk up to `covered_through`
    /// (architecture lock L19): a client replaces its text with the
    /// checkpoint's, continues at chunk `covered_through + 1`, and drops any
    /// chunk numbered at or below it. A checkpoint that covers less than
    /// the client already holds is stale and never rolls text back
    /// (HV-CT-16).
    ItemCheckpoint {
        /// The item so far.
        item: Item,
        /// The ordinal of the last chunk the item's content includes;
        /// `None` when it includes no chunk (a tool item, or a checkpoint
        /// taken before the first chunk).
        #[serde(deserialize_with = "crate::ident::nullable")]
        covered_through: Option<u64>,
    },
    /// An item finished; its status is terminal. Durable.
    ItemCompleted {
        /// The item.
        item: Item,
    },
    /// A server request opened. Durable.
    RequestOpened {
        /// The request.
        request: ServerRequest,
    },
    /// A server request closed for this client. Durable.
    RequestClosed {
        /// The withdrawal.
        withdrawal: Withdrawal,
    },
    /// A turn ended; its outcome is set. Durable.
    TurnCompleted {
        /// The turn.
        turn: Turn,
    },
    /// An input-bearing call's disposition changed. Durable; the terminal
    /// one is the call's last (PRD RKT-RT-2).
    InputDisposition {
        /// The disposition.
        view: InputDispositionView,
    },
    /// A connection's input ownership changed. Durable.
    InputOwnership {
        /// The connection.
        connection: ConnectionId,
        /// What it may do now.
        ownership: InputOwnership,
        /// How it changed.
        transition: OwnershipTransition,
        /// For `expire`, `revoke` and `close`, the reason its queued inputs
        /// were cancelled with.
        #[serde(deserialize_with = "crate::ident::nullable")]
        cancel_reason: Option<CancelReason>,
    },
    /// The client fell behind the durable log's horizon and must read the
    /// thread again (harness model HC-3 item 6). Reason `lagged` or
    /// `horizon`.
    Resync {
        /// Why.
        reason: Name,
    },
    /// A delegated agent's card changed: its owner state, served model or
    /// completion. Durable; a client resuming by cursor rebuilds its agents
    /// from these.
    AgentUpdated {
        /// The card now.
        agent: AgentCard,
    },
    /// Work's journal advanced for a run. Durable.
    WorkflowUpdated {
        /// The run now.
        run: WorkflowRunView,
    },
    /// The thread's cumulative usage after a completed call. Live-only: its
    /// event has no cursor, it may be coalesced under pressure, and a
    /// resuming client reads `usage/read` instead.
    UsageUpdated {
        /// The report.
        report: UsageReport,
    },
    /// What Throttle did with each journaled provider artefact when it
    /// rendered one request (architecture lock L11; hyper-swift Q10).
    /// Durable; a client shows each entry beside its item as a quiet note.
    ReplayReported {
        /// The report.
        report: ReplayReport,
    },
    /// A turn's model call was refused for capacity and the turn waits to
    /// send it again. Live-only: its event has no cursor, it is not
    /// journalled and not replayed, and it may be dropped under pressure.
    /// Sent at each refusal that starts or continues a capacity wait. A
    /// view clears what it shows of it at the turn's next event, and a
    /// client that attaches during a wait is not sent the last one.
    TurnWaiting(TurnWaiting),
}

impl EventPayload {
    /// The capability word a connection must have been granted at
    /// `initialize` to be sent this kind, or `None` for a kind that is sent
    /// on every connection. The list of kinds is closed, so a reader built
    /// before a kind refuses its frame: an event kind added after the first
    /// cut is sent only on a connection that was granted its word. The match
    /// names every kind and has no wildcard arm, so a kind added later must
    /// choose.
    pub fn capability(&self) -> Option<&'static str> {
        match self {
            EventPayload::ThreadUpdated { .. }
            | EventPayload::TurnStarted { .. }
            | EventPayload::ItemStarted { .. }
            | EventPayload::ItemDelta { .. }
            | EventPayload::ItemCheckpoint { .. }
            | EventPayload::ItemCompleted { .. }
            | EventPayload::RequestOpened { .. }
            | EventPayload::RequestClosed { .. }
            | EventPayload::TurnCompleted { .. }
            | EventPayload::InputDisposition { .. }
            | EventPayload::InputOwnership { .. }
            | EventPayload::Resync { .. }
            | EventPayload::AgentUpdated { .. }
            | EventPayload::WorkflowUpdated { .. }
            | EventPayload::UsageUpdated { .. }
            | EventPayload::ReplayReported { .. } => None,
            EventPayload::TurnWaiting(_) => Some(CAPABILITY_TURN_WAITING),
        }
    }
}

/// The pattern of a registered word on the wire, the schema's
/// `x-hv-registered` form (as [`super::rpc::ErrorData::reason`] has it): a
/// lowercase ASCII letter, then lowercase ASCII letters, digits and
/// underscores. A writer sends only registered words; a reader accepts any
/// word of this pattern, so a word registered later does not break it.
pub const REGISTERED_WORD_PATTERN: &str = "^[a-z][a-z0-9_]*$";

/// The registered words of [`TurnWaiting::cause`]: the causes of a capacity
/// refusal a turn waits through, by their words on the inference port
/// (`CapacityCause` in `ports::inference`), and [`TURN_WAITING_UNREACHABLE`]:
/// the model service was not reached before any event, and nothing of the
/// call was sent; the engine waits within the same bound and sends the same
/// request again. A call refused for a budget does not wait, so the budget
/// causes are not words of this member. The word `unknown` is never
/// registered here.
pub const TURN_WAITING_CAUSES: &[&str] = &["pool", "concurrency", TURN_WAITING_UNREACHABLE];

/// The cause of a turn that waits for a model service it did not reach
/// before any event ([`TURN_WAITING_CAUSES`]). It is always sent with the
/// scope [`TURN_WAITING_SCOPE_SERVICE`].
pub const TURN_WAITING_UNREACHABLE: &str = "unreachable";

/// The scope of [`TURN_WAITING_UNREACHABLE`]: the model service itself, which
/// is nobody's limit. It is never sent with a capacity cause.
pub const TURN_WAITING_SCOPE_SERVICE: &str = "service";

/// The registered words of [`TurnWaiting::scope`]: the inference port's
/// `CapacityScope` words (`team`, `person`) and
/// [`TURN_WAITING_SCOPE_SERVICE`].
pub const TURN_WAITING_SCOPES: &[&str] = &["team", "person", TURN_WAITING_SCOPE_SERVICE];

/// The body of a `turn_waiting` event ([`EventPayload::TurnWaiting`]): which
/// turn waits, why, on whose limit, and how long from the moment the event
/// was made until the engine's next try and until the wait's bound. Every
/// member is on the wire and none is null. The two times are durations,
/// never clock times: a view counts down from what was left when the event
/// arrived, since its clock is not the engine's. The body carries no count
/// of tries, and no member says the wait is over: the turn's next event
/// says so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnWaiting {
    /// The turn that waits.
    pub turn: TurnId,
    /// Why the call was not admitted: from this writer one of
    /// [`TURN_WAITING_CAUSES`]. A reader accepts any word of
    /// [`REGISTERED_WORD_PATTERN`] of at most 64 bytes.
    #[serde(deserialize_with = "registered_word")]
    pub cause: Name,
    /// Whose limit refused it: from this writer one of
    /// [`TURN_WAITING_SCOPES`]: a word of the inference port's
    /// `CapacityScope` (`team` or `person`) with a capacity cause, and
    /// `service` with the cause `unreachable`. A reader accepts any word of
    /// [`REGISTERED_WORD_PATTERN`] of at most 64 bytes.
    #[serde(deserialize_with = "registered_word")]
    pub scope: Name,
    /// Milliseconds from the moment the event was made until the engine
    /// sends the call again; 0 when the try is already due.
    pub retry_in_ms: u32,
    /// Milliseconds from the moment the event was made until the wait's
    /// bound, where the engine stops waiting; 0 when it has passed.
    pub gives_up_in_ms: u32,
}

/// Decode a registered word: a string of [`REGISTERED_WORD_PATTERN`] of at
/// most 64 bytes, registered or not. The form is the one [`OwnerCode`]
/// checks, so a word outside it is refused as that bound, at the member.
fn registered_word<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Name, D::Error> {
    let word = OwnerCode::deserialize(deserializer)?;
    Name::new(word.as_str()).map_err(serde::de::Error::custom)
}

/// `thread/fork` parameters: a new thread from a committed boundary (PRD
/// section 5B.19, "Forks"). The fork takes no writer lock on the parent and
/// never copies a partial item, a pending request or a pending effect. It
/// shares the parent's items up to the boundary by reference: `thread/read`
/// on the fork returns them with their original ids and their parent's
/// thread id. Refused `turn_active` when the parent's active turn holds
/// `at`, and `item_not_found`, `revision_conflict` or `generation_stale`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadForkParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread to fork.
    pub thread: ThreadId,
    /// The requested point. The engine snaps back to the latest coherent
    /// boundary at or before it.
    pub at: ItemId,
    /// The parent revision the client saw.
    pub expected_revision: Revision,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// A title for the fork.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Label>,
    /// A custom name for the fork; refused `session_name_taken` when taken.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub custom_name: Option<Label>,
}

/// `thread/fork` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadForkResult {
    /// The new thread; its `lineage` is set.
    pub thread: Thread,
    /// `Some(at)` when the fork point moved, so the client shows the point
    /// it snapped to (PRD section 5B.19).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub snapped_from: Option<ItemId>,
}

/// The methods no record ever holds (integration's list, 23 November 2026;
/// VIBE-3720 v2, journey 4). Each is a read the root answers before the
/// host: it is never written to the engine's journal, an event, an exec line
/// or an input disposition, so its name never reaches an older reader of a
/// record and needs no record word. A later entry is an integration
/// admission, and each entry has a test that a call leaves the session's
/// journal byte for byte as it was.
pub const UNRECORDED_METHODS: &[MethodName] = &[MethodName::WorkspaceFiles];

/// The alphabet word a refused [`WorkspacePath`] names.
pub const WORKSPACE_PATH_ALPHABET: &str = "workspace-path";

/// The most bytes of a [`WorkspacePath`].
pub const WORKSPACE_PATH_MAX_BYTES: usize = crate::ident::LABEL_MAX_BYTES * 4;

/// A path relative to the session's workspace root, as `workspace/files`
/// lists it: text with no control character, at most
/// [`WORKSPACE_PATH_MAX_BYTES`], `/` between its parts, no leading `/`, and
/// no empty, `.` or `..` part. It is checked at decode, so a client is never
/// handed an absolute path or one that climbs out of the root.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspacePath(String);

impl WorkspacePath {
    /// Validate and wrap `value`.
    pub fn new(value: &str) -> Result<Self, crate::ident::BoundError> {
        let text = crate::ident::Text::<WORKSPACE_PATH_MAX_BYTES>::new(value)?.into_string();
        if let Some(c) = text.chars().find(|c| c.is_control()) {
            return Err(crate::ident::BoundError::Alphabet {
                alphabet: WORKSPACE_PATH_ALPHABET,
                byte_or_char: format!("U+{:04X}", u32::from(c)),
            });
        }
        if let Some(part) = text
            .split('/')
            .find(|part| part.is_empty() || *part == "." || *part == "..")
        {
            return Err(crate::ident::BoundError::Alphabet {
                alphabet: WORKSPACE_PATH_ALPHABET,
                byte_or_char: format!("the path part {part:?}"),
            });
        }
        Ok(Self(text))
    }

    /// The path, workspace-relative.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for WorkspacePath {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for WorkspacePath {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::new(&value).map_err(serde::de::Error::custom)
    }
}

/// `workspace/files` parameters: a page of the workspace's files whose path
/// holds `query`, for a local-file mention. Ranked: the exact path first,
/// then a path whose file name starts with the query, then any path that
/// holds it; within a tier the shorter path first, then byte order, so the
/// pages of one query never reorder. A client drops an answer whose
/// `query_id` is not its newest; the engine echoes it and never cancels a
/// walk on the client's word.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFilesParams {
    /// The client's id of this query, echoed in the result.
    pub query_id: Id,
    /// The text a path must hold; `None` lists from the top.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub query: Option<crate::ident::Text<256>>,
    /// How many rows, 1 to the engine's `rocket.workspace_files.page_max`
    /// (refused above it, never clamped).
    pub limit: PageLimit,
    /// The `next` of the previous page of the same query.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cursor: Option<Cursor>,
}

/// `workspace/files` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceFilesResult {
    /// The query's id, as sent.
    pub query_id: Id,
    /// The page: at most `limit` workspace-relative paths.
    pub rows: BoundedVec<WorkspacePath, PAGE_MAX_ITEMS>,
    /// The cursor of the next page, when more rows remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<Cursor>,
    /// Whether the walk stopped at its bound, so a file of the workspace may
    /// be missing from every page.
    pub partial: bool,
}

/// `thread/list` parameters: a page of this engine's own threads, newest
/// activity first. It never lists another engine's threads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadListParams {
    /// The last thread of the previous page.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub after: Option<ThreadId>,
    /// How many threads, 1 to [`PAGE_MAX_ITEMS`].
    pub limit: PageLimit,
    /// Whether archived threads are listed.
    pub include_archived: bool,
}

wire_enum! {
    /// The engine's attention classification for one `thread/list` row.
    /// Approval takes precedence over input when both await an answer.
    /// Clients use this fact instead of inferring attention from a count.
    pub enum ThreadAttention {
        /// An approval request awaits an answer.
        NeedsApproval = "needs_approval",
        /// An input request awaits an answer, with no approval waiting.
        NeedsInput = "needs_input",
        /// No approval or input request awaits an answer.
        None = "none",
    }
}

/// One thread of a `thread/list` page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadSummary {
    /// The thread.
    pub thread: Thread,
    /// How many items it holds.
    pub item_count: u64,
    /// Its last activity, milliseconds since the Unix epoch.
    pub last_activity_unix_ms: u64,
    /// Server requests awaiting an answer.
    pub open_requests: u32,
    /// The engine's attention classification, independent of the request count.
    pub attention: ThreadAttention,
    /// For a thread served by a background owner, that owner's state (PRD
    /// RKT-RT-14); `None` for the foreground thread.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub owner_state: Option<BackgroundOwnerState>,
}

/// `thread/list` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadListResult {
    /// The page.
    pub threads: BoundedVec<ThreadSummary, PAGE_MAX_ITEMS>,
    /// The last thread of this page, when more remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<ThreadId>,
}

/// `thread/archive` parameters: set or clear `archived_at_unix_ms`. Refused
/// `turn_active` while a turn runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadArchiveParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The thread revision the client saw.
    pub expected_revision: Revision,
    /// `true` archives, `false` unarchives.
    pub archive: bool,
}

wire_enum! {
    /// Which way a page walks.
    pub enum PageDirection {
        /// Toward newer items.
        Forward = "forward",
        /// Toward older items.
        Backward = "backward",
    }
}

wire_enum! {
    /// Which items a page walks.
    pub enum BranchScope {
        /// The active path: parent links from the head.
        ActivePath = "active_path",
        /// The whole log, in append order.
        All = "all",
    }
}

/// `thread/page_from` parameters: a page of items starting at any item (PRD
/// RKT-RT-2: other front ends attach and page from any item). The result is
/// a `thread/read` result whose `next` is the next item in `direction`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadPageFromParams {
    /// The thread.
    pub thread: ThreadId,
    /// The first item of the page, included.
    pub item: ItemId,
    /// Which way to walk.
    pub direction: PageDirection,
    /// Which items to walk.
    pub scope: BranchScope,
    /// How many items, 1 to [`PAGE_MAX_ITEMS`].
    pub limit: PageLimit,
}

/// `thread/update` parameters: the next turn's model or effort, the title or
/// the custom name. The running turn is unchanged (hypervibe PR #50, "Model
/// for next turn"). A model must be a qualified catalog entry
/// (`model_unqualified` or `model_unknown` otherwise) and an effort one of
/// that model's efforts (`effort_unknown`), checked before anything is
/// written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadUpdateParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The thread revision the client saw.
    pub expected_revision: Revision,
    /// A new model; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// A new effort; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
    /// A new title; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub title: Option<Label>,
    /// A new custom name; `None` leaves it as it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub custom_name: Option<Label>,
    /// Clear the thread's model, since `None` means "leave as is".
    pub clear_model: bool,
    /// Clear the thread's effort.
    pub clear_effort: bool,
}

/// `turn/queue` parameters: the same as `turn/start`. A follow-up accepted
/// while a turn is active starts after it, in queue order; it is distinct
/// from a steer. With no turn active it behaves as `turn/start`.
pub type TurnQueueParams = TurnStartParams;

/// `turn/queue` result: the follow-up's disposition, `queued` unless no turn
/// was active. The `turn_started` event names its turn later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnQueueResult {
    /// The disposition.
    pub view: InputDispositionView,
}

/// `input/status` parameters: the disposition of an earlier input-bearing
/// call, by operation id (PRD RKT-RT-2: query, never resend). It has no
/// effect. A resend of a known operation id to its original method returns
/// the original result instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputStatusParams {
    /// The call asked about.
    pub operation_id: OperationId,
}

/// Where an input-bearing call is: the result of `input/status` and the body
/// of the `input_disposition` event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputDispositionView {
    /// The call.
    pub operation_id: OperationId,
    /// The input-bearing method it was.
    pub method: MethodName,
    /// Its disposition (contract value `inbox.disposition`).
    pub disposition: InboxDisposition,
    /// Why it was cancelled, when it was.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cancel_reason: Option<CancelReason>,
    /// The committed item, once absorbed or delivered.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub item: Option<ItemId>,
    /// When it committed, milliseconds since the Unix epoch.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub committed_at_unix_ms: Option<u64>,
}

/// `connection/close` parameters: end this connection. `drain` delivers its
/// queued inputs in order first and closes after the last terminal
/// disposition; an input-bearing call on a draining connection is refused
/// `input_draining`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionCloseParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// Close now or drain first.
    pub mode: CloseMode,
}

/// `connection/close` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionCloseResult {
    /// The closed connection.
    pub connection: ConnectionId,
    /// How it closes.
    pub mode: CloseMode,
    /// Inputs still queued at the time of the call.
    pub queued: u32,
}

/// What a review looks at, adjacently tagged (`kind`, `body`). Variants
/// without data carry an empty object as their body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ReviewScope {
    /// The working tree against `HEAD`.
    Uncommitted {},
    /// One commit.
    Commit {
        /// The commit.
        sha: Id,
    },
    /// A range of commits.
    Range {
        /// The base, excluded.
        base: Id,
        /// The head, included.
        head: Id,
    },
    /// Some paths.
    Paths {
        /// The paths.
        paths: BoundedVec<Label, LIST_MAX>,
    },
}

/// `review/start` parameters. A review is a turn: its findings are
/// `message` items with markdown bodies and `file_change` items with diffs,
/// and its result is a `turn/start` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewStartParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The thread revision the client saw.
    pub expected_revision: Revision,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// What to review.
    pub scope: ReviewScope,
    /// Extra instructions.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub instructions: Option<ShortText>,
    /// A model for the review: a qualified catalog entry.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// An effort for the review: one of the model's efforts.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
}

/// `agent/spawn` parameters (PRD RKT-UC-9). Spawning commits an `agent`
/// item on the parent thread whose body is the card. Refused
/// `policy_refused` when the role or class is not admitted, and
/// `not_admitted` when no pool admits the child's class (T9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSpawnParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The parent thread.
    pub thread: ThreadId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The child's role (contract value `roles`).
    pub role: Name,
    /// The task. For a D2 child it is the typed contract text, never the
    /// parent's history (PRD RKT-UC-9).
    pub task: Content,
    /// The consequence class; `None` takes the role's default (PRD
    /// RKT-UC-1).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub consequence: Option<ConsequenceClass>,
    /// The task class.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub task_class: Option<Name>,
    /// A model: a qualified catalog entry.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub model: Option<ModelRef>,
    /// An engine.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub engine: Option<Engine>,
    /// An effort: one of the model's efforts.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
    /// Where the child works.
    pub isolation: Isolation,
    /// The child's token budget.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub budget_tokens: Option<u64>,
}

/// The result of `agent/spawn` and `agent/interrupt`: the agent's card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentResult {
    /// The card.
    pub agent: AgentCard,
}

/// `agent/send` parameters. Refused `agent_not_found` for an unknown agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSendParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The agent.
    pub agent: AgentId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// The message.
    pub text: Content,
}

/// `agent/send` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSendResult {
    /// The agent.
    pub agent: AgentId,
    /// The message's disposition (contract value `inbox.disposition`).
    pub disposition: InboxDisposition,
    /// The committed item on the child's thread, once delivered.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub item: Option<ItemId>,
}

/// `agent/wait` parameters. The engine answers when the agent reaches a
/// settled owner state or when `bound_ms` passes, whichever is first; the
/// wait never blocks another client or the engine's step loop. The bound
/// is a parameter of the call, not a setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWaitParams {
    /// The agent.
    pub agent: AgentId,
    /// The longest wait, in milliseconds.
    pub bound_ms: u64,
}

/// `agent/wait` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWaitResult {
    /// The card now.
    pub agent: AgentCard,
    /// Whether the owner state is no longer `running`.
    pub settled: bool,
}

/// `agent/interrupt` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInterruptParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The agent.
    pub agent: AgentId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
}

/// `agent/list` parameters: the task-owned child agents of one thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentListParams {
    /// The parent thread.
    pub thread: ThreadId,
    /// Whether settled agents are listed.
    pub include_finished: bool,
}

/// `agent/list` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentListResult {
    /// The cards.
    pub agents: BoundedVec<AgentCard, PAGE_MAX_ITEMS>,
}

/// `workflow/start` parameters: a submission to Work, which owns every
/// transition (decision A21). The engine forwards it and returns the view
/// Work reports; it holds no run queue and computes no placement.
/// Refused `work_refused` with Work's reason, and `work_unavailable` when
/// the Work port is unreachable (no local fallback, N15).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStartParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The thread.
    pub thread: ThreadId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
    /// What starts the run.
    pub source: WorkflowSource,
    /// The script's arguments.
    pub args: BoundedVec<Label, LIST_MAX>,
    /// Stop at the plan card (a `plan` item) and do not run.
    pub plan_only: bool,
}

/// The result of `workflow/start`, `workflow/status`, `workflow/resume` and
/// `workflow/cancel`: the run as Work reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowResult {
    /// The run.
    pub run: WorkflowRunView,
}

/// `workflow/status` parameters. Refused `run_not_found` for an unknown run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowStatusParams {
    /// The run.
    pub run: RunId,
}

/// `workflow/resume` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowResumeParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The run.
    pub run: RunId,
    /// The engine generation the client expects.
    pub expected_generation: Generation,
}

/// `workflow/cancel` parameters: the same as `workflow/resume`. A cancel
/// of a run already `cancelling` returns its view.
pub type WorkflowCancelParams = WorkflowResumeParams;

/// `workflow/list` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowListParams {
    /// Only this thread's runs, when set.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub thread: Option<ThreadId>,
    /// The last run of the previous page.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub after: Option<RunId>,
    /// How many runs, 1 to [`PAGE_MAX_ITEMS`].
    pub limit: PageLimit,
    /// Whether ended runs are listed.
    pub include_finished: bool,
}

/// `workflow/list` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowListResult {
    /// The page.
    pub runs: BoundedVec<WorkflowRunView, PAGE_MAX_ITEMS>,
    /// The last run of this page, when more remain.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<RunId>,
}

/// `workflow/save` parameters: save a run's script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSaveParams {
    /// The call's operation id.
    pub operation_id: OperationId,
    /// The run.
    pub run: RunId,
    /// Where to save it, relative to `.rocket/workflows/`.
    pub path: Label,
}

/// `workflow/save` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowSaveResult {
    /// The run.
    pub run: RunId,
    /// Where it was saved.
    pub path: Label,
    /// The plan revision saved.
    pub plan_revision: Revision,
    /// The SHA-256 of the saved script.
    pub digest: Digest,
}

/// `model/list` parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelListParams {
    /// Only this Throttle pool's models, when set. A pool names a route
    /// (PRD RKT-RT-6), never a capacity view.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub pool: Option<Name>,
    /// Whether unqualified entries are listed, disabled.
    pub include_unqualified: bool,
}

/// `model/list` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelListResult {
    /// The catalog rows.
    pub models: BoundedVec<ModelEntry, PAGE_MAX_ITEMS>,
    /// When the catalog was read, milliseconds since the Unix epoch.
    pub as_of_unix_ms: u64,
    /// Where it came from, such as `throttle`.
    pub source: Name,
}

/// `model/capabilities` parameters. Refused `model_unknown` for a model the
/// catalog does not hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilitiesParams {
    /// The model.
    pub model: ModelRef,
}

/// `usage/read` parameters. `turn` is required for the `turn` and `delta`
/// views and refused `INVALID_PARAMS` otherwise. The read causes no
/// inference, probe or warehouse scan (PRD RKT-CE-7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageReadParams {
    /// The thread.
    pub thread: ThreadId,
    /// Which usage to sum.
    pub view: UsageView,
    /// The turn of a `turn` or `delta` view.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub turn: Option<TurnId>,
}

/// The parameters of `skills/list`, `mcp/status` and `hooks/list`: the
/// thread whose view to read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadScopeParams {
    /// The thread.
    pub thread: ThreadId,
}

/// `skills/list` parameters.
pub type SkillsListParams = ThreadScopeParams;
/// `mcp/status` parameters.
pub type McpStatusParams = ThreadScopeParams;
/// `hooks/list` parameters.
pub type HooksListParams = ThreadScopeParams;

/// `skills/list` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillsListResult {
    /// The skills.
    pub skills: BoundedVec<SkillEntry, PAGE_MAX_ITEMS>,
}

/// `mcp/status` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpStatusResult {
    /// The servers.
    pub servers: BoundedVec<McpServerStatus, LIST_MAX>,
}

/// `hooks/list` result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HooksListResult {
    /// The hooks.
    pub hooks: BoundedVec<HookEntry, PAGE_MAX_ITEMS>,
    /// The effective value of the setting `hooks.stop_limit`, read at run
    /// time; `None` when unset.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub stop_limit: Option<u64>,
}
