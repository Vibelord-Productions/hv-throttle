//! The Work port: submit, control and status of one attempt (decision A21;
//! `docs/architecture/cargo-and-reuse.md`, "Work port and the attempt
//! executor"; SPEC-TOOLS sections 4.3 and 4.4).
//!
//! The engine hands a tool call that policy admitted to Work as an attempt
//! and polls its status. Work owns the queue, placement, reservations and
//! receipts; the executor owns containment and capture. An attempt carries
//! the call's typed arguments as an [`AttemptPayload`] with the digest the
//! engine admitted, and the executor recomputes the digest and refuses a
//! mismatch ([`AttemptSpec::verified_payload`]). An attempt whose result
//! the executor cannot state is [`AttemptStatus::Unknown`], and the engine
//! then records an unresolved effect, never a result (PRD section 5B.20,
//! "Outcome unknown"). No payload carries a credential, a base URL or a
//! header block (PRD RKT-SF-2).

use serde::{Deserialize, Serialize};

use crate::ident::{Generation, OperationId};
use crate::model::wire_enum;
use crate::ports::capability::DescriptorRef;
use crate::tools::footprint::RequestFootprint;
use crate::tools::native::{
    ApplyPatchArgs, EditArgs, ShellArgs, ShellInputArgs, ShellPollArgs, ShellStopArgs,
    ToolArguments, WebFetchArgs, WriteArgs, text_digest,
};
use crate::tools::result::{
    ArtifactRef, ElicitationAnswer, McpElicitationRequest, PathDigests, StructuredResult,
};

/// What the engine asks Work to run: one tool call of one turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptSpec {
    /// The attempt's operation id, stable across retries of the same
    /// submission (harness model HC-3 item 7).
    pub operation_id: OperationId,
    /// The engine generation that submitted it (PRD section 5B.4).
    pub generation: Generation,
    /// The `rocket.app/1` thread id, as text.
    pub thread: String,
    /// The `rocket.app/1` turn id, as text.
    pub turn: String,
    /// The model's call id for the tool call.
    pub call_id: String,
    /// The tool that runs the command.
    pub tool: String,
    /// The call's one-line form, for people and for records written before
    /// `payload`.
    pub command: String,
    /// The working directory, when the call names one.
    pub cwd: Option<String>,
    /// The tool descriptor revision that admitted the call, so the effect
    /// owner rechecks against it (decision A11). Absent in messages written
    /// before descriptors existed.
    #[serde(default)]
    pub descriptor: Option<DescriptorRef>,
    /// What to run (SPEC-TOOLS decision D-T5). `None` only in records
    /// written before this field; the executor refuses it then.
    #[serde(default)]
    pub payload: Option<AttemptPayload>,
    /// The footprint the engine admitted. The executor touches nothing
    /// outside it.
    #[serde(default)]
    pub footprint: Option<RequestFootprint>,
    /// `sha256:<hex>` of the canonical arguments the engine admitted
    /// ([`AttemptPayload::arguments_digest`]).
    #[serde(default)]
    pub arguments_digest: Option<String>,
    /// The approval that admitted the call, when policy asked.
    #[serde(default)]
    pub approval: Option<ApprovalRef>,
    /// The policy snapshot revision the recheck before dispatch used.
    #[serde(default)]
    pub policy_revision: Option<u64>,
    /// The output the engine wants inline, in bytes; the rest spills to an
    /// artifact.
    #[serde(default)]
    pub inline_output_max_bytes: Option<u64>,
}

/// Why an executor refuses an attempt's payload before it runs anything
/// (SPEC-TOOLS section 4.4 item 1). The executor puts
/// [`PayloadRefusal::reason`] in [`WorkError::Refused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PayloadRefusal {
    /// The attempt has no payload (a record written before payloads).
    #[error("payload_missing")]
    Missing,
    /// The attempt names no digest, or a digest the payload does not have.
    #[error("arguments_digest_mismatch")]
    DigestMismatch,
}

impl PayloadRefusal {
    /// The refusal word.
    pub fn reason(self) -> &'static str {
        match self {
            PayloadRefusal::Missing => "payload_missing",
            PayloadRefusal::DigestMismatch => "arguments_digest_mismatch",
        }
    }
}

impl AttemptSpec {
    /// The payload, when its recomputed digest is the one the engine
    /// admitted. The executor calls this before it runs anything.
    pub fn verified_payload(&self) -> Result<&AttemptPayload, PayloadRefusal> {
        let payload = self.payload.as_ref().ok_or(PayloadRefusal::Missing)?;
        match &self.arguments_digest {
            Some(admitted) if *admitted == payload.arguments_digest() => Ok(payload),
            _ => Err(PayloadRefusal::DigestMismatch),
        }
    }
}

/// What an attempt runs, one variant per native tool with an effect or a
/// live stream, plus MCP and opaque calls; adjacently tagged (`kind`,
/// `body`). Pure reads go through the capability port and engine-internal
/// tools reach no port, so neither has a variant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum AttemptPayload {
    /// `write`.
    Write(WriteArgs),
    /// `edit`.
    Edit(EditArgs),
    /// `apply_patch`.
    ApplyPatch(ApplyPatchArgs),
    /// `shell`.
    Shell(ShellArgs),
    /// `shell_poll`: a read of a live stream, which goes through Work.
    ShellPoll(ShellPollArgs),
    /// `shell_input`.
    ShellInput(ShellInputArgs),
    /// `shell_stop`.
    ShellStop(ShellStopArgs),
    /// `web_fetch`: a network read, which goes through Work.
    WebFetch(WebFetchArgs),
    /// An MCP call with an effect or an unknown effect class.
    Mcp {
        /// The MCP server.
        server: String,
        /// The tool, as the server names it.
        tool: String,
        /// The arguments, as the model gave them.
        arguments: String,
        /// The server connection generation the call was admitted under.
        generation: u32,
    },
    /// A tool with a conservative descriptor and no typed arguments.
    Opaque {
        /// The tool.
        tool: String,
        /// The arguments, as the model gave them.
        arguments: String,
    },
}

impl AttemptPayload {
    /// The payload of typed native arguments: total for the tools with an
    /// effect or a live stream, `None` for pure reads and engine-internal
    /// tools.
    pub fn from_arguments(arguments: &ToolArguments) -> Option<AttemptPayload> {
        match arguments {
            ToolArguments::Write(args) => Some(AttemptPayload::Write(args.clone())),
            ToolArguments::Edit(args) => Some(AttemptPayload::Edit(args.clone())),
            ToolArguments::ApplyPatch(args) => Some(AttemptPayload::ApplyPatch(args.clone())),
            ToolArguments::Shell(args) => Some(AttemptPayload::Shell(args.clone())),
            ToolArguments::ShellPoll(args) => Some(AttemptPayload::ShellPoll(args.clone())),
            ToolArguments::ShellInput(args) => Some(AttemptPayload::ShellInput(args.clone())),
            ToolArguments::ShellStop(args) => Some(AttemptPayload::ShellStop(args.clone())),
            ToolArguments::WebFetch(args) => Some(AttemptPayload::WebFetch(args.clone())),
            ToolArguments::Read(_)
            | ToolArguments::Ls(_)
            | ToolArguments::Glob(_)
            | ToolArguments::Grep(_)
            | ToolArguments::AskUser(_)
            | ToolArguments::Todo(_)
            | ToolArguments::ContextEdit(_)
            | ToolArguments::MemoryWrite(_)
            | ToolArguments::SpawnAgent(_)
            | ToolArguments::SendMessage(_)
            | ToolArguments::WaitAgent(_)
            | ToolArguments::InterruptAgent(_)
            | ToolArguments::ListAgents(_) => None,
        }
    }

    /// The canonical arguments digest: of the typed arguments for a native
    /// tool ([`ToolArguments::digest`]), of the raw argument text for an MCP
    /// or an opaque call.
    pub fn arguments_digest(&self) -> String {
        let typed = match self {
            AttemptPayload::Write(args) => ToolArguments::Write(args.clone()),
            AttemptPayload::Edit(args) => ToolArguments::Edit(args.clone()),
            AttemptPayload::ApplyPatch(args) => ToolArguments::ApplyPatch(args.clone()),
            AttemptPayload::Shell(args) => ToolArguments::Shell(args.clone()),
            AttemptPayload::ShellPoll(args) => ToolArguments::ShellPoll(args.clone()),
            AttemptPayload::ShellInput(args) => ToolArguments::ShellInput(args.clone()),
            AttemptPayload::ShellStop(args) => ToolArguments::ShellStop(args.clone()),
            AttemptPayload::WebFetch(args) => ToolArguments::WebFetch(args.clone()),
            AttemptPayload::Mcp { arguments, .. } | AttemptPayload::Opaque { arguments, .. } => {
                return text_digest(arguments);
            }
        };
        typed.digest()
    }
}

wire_enum! {
    /// Which approval answer admitted a call (the `rocket.app/1` approval
    /// decisions that allow).
    pub enum ApprovalDecisionWord {
        /// Allowed this once.
        AllowOnce = "allow_once",
        /// Allowed for the session.
        AllowAlways = "allow_always",
    }
}

/// The approval that admitted a call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRef {
    /// The request, as text.
    pub request: String,
    /// The revision answered.
    pub revision: u64,
    /// The answer.
    pub decision: ApprovalDecisionWord,
    /// The surface that answered, as the host asserted it.
    #[serde(default)]
    pub answered_via: Option<String>,
    /// The person, as the host asserted it.
    #[serde(default)]
    pub principal: Option<String>,
}

/// An attempt, as Work names it. Opaque to the engine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AttemptId(pub String);

/// A control the engine may send to a submitted attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptControl {
    /// Stop the attempt. An acknowledgement does not prove the effect
    /// stopped (PRD section 5B.17, "Cancel"); the status says.
    Cancel,
    /// Answer the elicitation the attempt waits on
    /// ([`AttemptStatus::AwaitingInput`]); the executor continues the same
    /// call.
    Answer(ElicitationAnswer),
}

/// The failure codes an executor puts in [`AttemptStatus::Failed`]: the
/// proposed contract value `tools.failure_codes` (SPEC-TOOLS section 4.4
/// item 10), a closed list the engine maps to error items.
pub const FAILURE_CODES: &[&str] = &[
    "edit_no_match",
    "edit_ambiguous",
    "patch_failed",
    "path_not_found",
    "path_is_directory",
    "permission_denied",
    "footprint_escape",
    "protected_path",
    "sandbox_unavailable",
    "timeout",
    "session_unknown",
    "fetch_refused_loopback",
    "fetch_too_large",
    "fetch_failed",
    "mcp_stale_schema",
    "mcp_server_unavailable",
    "artifact_unsaved",
];

/// Where an attempt is, as Work reports it.
///
/// A completed attempt carries its typed result, its artifact and its file
/// digests beside the output, so it is the largest variant; the engine
/// reads one status at a time.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AttemptStatus {
    /// Waiting for placement.
    Queued,
    /// Executing.
    Running,
    /// Finished with a known result.
    Completed {
        /// The process exit code.
        exit_code: i64,
        /// The captured output.
        output: String,
        /// Whether the executor cut the output.
        truncated: bool,
        /// How long it ran, in milliseconds.
        duration_ms: u64,
        /// The result's typed head.
        #[serde(default)]
        structured: Option<StructuredResult>,
        /// The whole output or file, by reference.
        #[serde(default)]
        artifact: Option<ArtifactRef>,
        /// The written files' digests before the call.
        #[serde(default)]
        preimage: Option<PathDigests>,
        /// The written files' digests after the call.
        #[serde(default)]
        postimage: Option<PathDigests>,
    },
    /// Failed before producing a result.
    Failed {
        /// Why, for a person.
        reason: String,
        /// One of [`FAILURE_CODES`], when the executor names one.
        #[serde(default)]
        code: Option<String>,
    },
    /// Stopped by a cancel.
    Cancelled,
    /// The executor cannot say what happened (PRD section 5B.20, "Outcome
    /// unknown"). The engine records the effect as unresolved, never as a
    /// result.
    Unknown,
    /// The call's connector needs input (an MCP elicitation, SPEC-TOOLS
    /// decision D-T12). The attempt stays open; the answer goes back as
    /// [`AttemptControl::Answer`].
    AwaitingInput(McpElicitationRequest),
}

impl AttemptStatus {
    /// Whether the attempt has a settled result: completed, failed or
    /// cancelled. Queued, running, unknown and input-awaiting attempts are
    /// not settled.
    pub fn is_settled(&self) -> bool {
        matches!(
            self,
            AttemptStatus::Completed { .. }
                | AttemptStatus::Failed { .. }
                | AttemptStatus::Cancelled
        )
    }
}

/// Why Work refused a call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkError {
    /// Work refused the submission or control.
    #[error("refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
    },
    /// Work cannot be reached now.
    #[error("work unavailable")]
    Unavailable,
    /// Work knows no such attempt.
    #[error("attempt not found")]
    NotFound,
}

/// The Work port (decision A21). Every call is synchronous and returns at
/// once; the engine polls [`WorkPort::status`] instead of waiting.
pub trait WorkPort {
    /// Submit one attempt.
    fn submit(&mut self, spec: AttemptSpec) -> Result<AttemptId, WorkError>;

    /// Send a control to a submitted attempt.
    fn control(&mut self, attempt: &AttemptId, control: AttemptControl) -> Result<(), WorkError>;

    /// Read an attempt's status.
    fn status(&mut self, attempt: &AttemptId) -> Result<AttemptStatus, WorkError>;
}
