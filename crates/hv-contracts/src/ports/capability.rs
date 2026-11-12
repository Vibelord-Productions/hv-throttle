//! The capability port: versioned tool descriptors and bounded invocation of
//! pure reads (PRD RKT-TL-1, section 5B.20 "Tools and delegation").
//!
//! Every tool the engine may expose to a model has a versioned
//! [`ToolDescriptor`]. A descriptor reaches the engine through this port;
//! there is no `hv-engine` to `hv-capabilities` Cargo edge
//! (`docs/implementation/closure/rocket.md`), and a generic invocation
//! supplies neither a descriptor nor execution authority.
//!
//! The port runs only pure reads, which need no durable Work record
//! (`docs/architecture/authority-and-commands.md`: "Local navigation and pure
//! reads need no synthetic durable work record"). A call with any effect is
//! refused here ([`CapabilityError::NotPureRead`]); it goes through policy
//! and then to Work as an attempt (decision A21). A pure read may also go to
//! Work, so one executor serves reads and effects until a capability adapter
//! serves reads ([`crate::ports::work::AttemptPayload`]). The one
//! implementation this port anticipates is `hv-capabilities`, which is not
//! in this cut.
//!
//! A pack has a generation (an MCP server connection's; 1 for the native
//! pack) and a state, so the engine refuses a call admitted under a stale
//! descriptor and can say why a pack is empty (PRD RKT-TL-2; SPEC-TOOLS
//! section 8.2). A running read may ask for input ([`Poll::NeedsInput`], an
//! MCP elicitation); the answer goes back through [`CapabilityPort::answer`]
//! and the connector continues the same call (SPEC-TOOLS decision D-T12).

use serde::{Deserialize, Serialize};

use crate::ident::{CONTENT_MAX_BYTES, Generation, Id, OperationId};
use crate::model::wire_enum;
use crate::ports::inference::ToolSpec;
use crate::ports::policy::Layer;
use crate::ports::work::{ApprovalRef, WorkScope};
use crate::tools::effect::ExecutionContext;
use crate::tools::footprint::RequestFootprint;
use crate::tools::result::{
    ArtifactRef, ElicitationAnswer, McpElicitationRequest, StructuredResult,
};

/// One tool's versioned descriptor. The field names after `description` are
/// the contract value `tool_descriptor_fields` of the Rocket! settings
/// registry (bw-tools `3f5742997d`), spelled exactly as listed there; `name`,
/// `version` and `description` are the identity fields that list does not
/// repeat. The three members after those ten (`input_schema`, `source_layer`
/// and `max_concurrent`) are SPEC-TOOLS additions proposed to the registry;
/// they are written only when set, so a descriptor without them has
/// exactly the registry's fields.
///
/// ```
/// use hv_contracts::ports::capability::{EffectClass, ToolDescriptor};
///
/// let tool = ToolDescriptor::conservative("mcp.search", "Search the index.");
/// assert_eq!(tool.effect_class, EffectClass::Unknown);
/// assert!(!tool.is_pure_read());
/// assert_eq!(tool.to_tool_spec().unwrap().name.as_str(), "mcp.search");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDescriptor {
    /// The tool the model calls, for example `read` or `shell`.
    pub name: String,
    /// The descriptor's revision. A change re-enters policy (decision A11).
    /// Revision 0 marks the conservative default of
    /// [`ToolDescriptor::conservative`].
    pub version: u32,
    /// What the tool does, for the model.
    pub description: String,
    /// The tool pack this descriptor belongs to (PRD RKT-CE-5). Empty for a
    /// conservative descriptor, which belongs to no pack.
    pub pack: String,
    /// Whether the model sees the tool's schema. Registry availability,
    /// model visibility and permission are distinct: hiding a schema saves
    /// tokens and never revokes a permission (PRD RKT-CE-5).
    pub visibility_class: VisibilityClass,
    /// What the tool may change.
    pub effect_class: EffectClass,
    /// What the tool touches while it runs.
    pub resource_footprint: ResourceFootprint,
    /// Whether a repeat of the same call has the same effect.
    pub idempotency: Idempotency,
    /// How a running call stops.
    pub cancellation_policy: CancellationPolicy,
    /// A capability name the host must advertise before the tool is
    /// offered; `None` when it needs none.
    pub required_capability: Option<String>,
    /// The bound and the shape of the tool's output.
    pub output_contract: OutputContract,
    /// How an effect of unknown outcome is reconciled (PRD section 5B.20,
    /// the exactly-once classes).
    pub reconciliation_method: ReconciliationMethod,
    /// The argument fields that key verified-artifact reuse (cache contract,
    /// meaning 3). Empty means no reuse.
    pub exact_reuse_key_fields: Vec<String>,
    /// The JSON Schema text of the tool's arguments, which the model sees
    /// ([`ToolSpec::input_schema`]): generated for a native tool, the
    /// connector's for an MCP tool. `None` when the tool brings none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<String>,
    /// The settings layer that declared the tool's server; `None` is the
    /// shipped layer. An untrusted workspace excludes repository-declared
    /// servers (SPEC-TOOLS section 6.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_layer: Option<Layer>,
    /// The most calls of this tool that may run at once, as its server
    /// reports it; `None` when it reports none (SPEC-TOOLS section 7.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent: Option<u32>,
}

/// Whether the model sees a tool (PRD RKT-CE-5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityClass {
    /// Always in the model's tool list.
    Core,
    /// Offered when the model asks for it.
    Discoverable,
    /// Never in the model's tool list.
    Hidden,
}

/// What a tool may change. The conservative default is [`EffectClass::Unknown`]
/// (the registry's `tool_descriptor_fields.conservative_default`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectClass {
    /// Reads only; changes nothing.
    PureRead,
    /// Changes the workspace.
    Workspace,
    /// Changes something outside the workspace.
    External,
    /// Not known: treated as an effect.
    Unknown,
}

/// Whether a repeat of the same call has the same effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Idempotency {
    /// A repeat has the same effect.
    Idempotent,
    /// A repeat may have another effect. The conservative default.
    NonIdempotent,
}

/// How a running call stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancellationPolicy {
    /// The tool stops at its next safe point when asked.
    Cooperative,
    /// The executor kills the call.
    Kill,
    /// The call cannot be stopped once it runs. The conservative default.
    NotCancellable,
}

/// How an effect of unknown outcome is reconciled (PRD section 5B.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationMethod {
    /// It cannot be reconciled; the effect stays unresolved.
    None,
    /// A read of the target says whether it happened.
    Query,
    /// The call carried an idempotency key the target honours.
    IdempotencyKey,
    /// A pre-image and post-image comparison says whether it happened.
    PreimagePostimage,
}

/// The bound and the shape of a tool's output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputContract {
    /// The largest output the tool returns, in bytes.
    pub max_bytes: u64,
    /// Whether the tool supports the output ladder (PRD RKT-CE-6; contract
    /// value `tool_output_ladder`).
    pub ladder: bool,
}

/// What a tool touches while it runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceFootprint {
    /// It reads the workspace.
    pub reads_workspace: bool,
    /// It writes the workspace.
    pub writes_workspace: bool,
    /// It reaches the network.
    pub network: bool,
    /// It needs a terminal.
    pub pty: bool,
    /// It may run beside other calls. The conservative default is `false`.
    pub parallel: bool,
}

impl ToolDescriptor {
    /// The conservative descriptor for an MCP or plugin tool that brings
    /// none (PRD RKT-TL-1; the registry's
    /// `tool_descriptor_fields.conservative_default`): effect unknown,
    /// non-idempotent, not cancellable, no reuse, never parallel, revision
    /// 0, no pack. Its output bound is one content chunk
    /// ([`CONTENT_MAX_BYTES`], the wire's structural bound), without the
    /// ladder.
    pub fn conservative(name: &str, description: &str) -> ToolDescriptor {
        ToolDescriptor {
            name: name.to_owned(),
            version: 0,
            description: description.to_owned(),
            pack: String::new(),
            visibility_class: VisibilityClass::Discoverable,
            effect_class: EffectClass::Unknown,
            resource_footprint: ResourceFootprint::default(),
            idempotency: Idempotency::NonIdempotent,
            cancellation_policy: CancellationPolicy::NotCancellable,
            required_capability: None,
            output_contract: OutputContract {
                max_bytes: u64::try_from(CONTENT_MAX_BYTES).unwrap_or(u64::MAX),
                ladder: false,
            },
            reconciliation_method: ReconciliationMethod::None,
            exact_reuse_key_fields: Vec::new(),
            input_schema: None,
            source_layer: None,
            max_concurrent: None,
        }
    }

    /// The model-facing shape the inference port carries, with the
    /// descriptor's argument schema. Refuse a descriptor outside the port bounds.
    pub fn to_tool_spec(&self) -> Result<ToolSpec, crate::ident::BoundError> {
        ToolSpec::new(&self.name, &self.description, self.input_schema.clone())
    }

    /// The reference an attempt or a decision records: which descriptor
    /// revision admitted the call.
    pub fn reference(&self) -> DescriptorRef {
        DescriptorRef {
            name: self.name.clone(),
            version: self.version,
        }
    }

    /// Whether a call may run through [`CapabilityPort::invoke`] instead of
    /// Work: a pure read that writes nothing, reaches no network and needs no
    /// terminal.
    pub fn is_pure_read(&self) -> bool {
        self.effect_class == EffectClass::PureRead
            && !self.resource_footprint.writes_workspace
            && !self.resource_footprint.network
            && !self.resource_footprint.pty
    }
}

/// Which descriptor revision admitted a call. The engine puts it on an
/// attempt and on a policy request.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescriptorRef {
    /// The tool.
    pub name: String,
    /// The descriptor's revision.
    pub version: u32,
}

/// What the engine asks a pure-read capability to run. The engine fills the
/// footprint and the arguments digest for every call it invokes: from the
/// typed arguments for a native tool, pure reads included, and as an opaque
/// footprint over the raw text otherwise. They are the footprint and the
/// digest policy admitted the call on (`ToolRequest::footprint` and
/// `ToolRequest::arguments_digest`, at the first admission and at the
/// recheck), so an adapter refuses an invocation without a footprint:
/// nothing was admitted without one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invocation {
    /// The invocation's operation id, stable across retries (harness model
    /// HC-3 item 7).
    pub operation_id: OperationId,
    /// The scope the operation id lives in, as in
    /// [`crate::ports::work::AttemptSpec::scope`]. Required so Work can
    /// look it up and tell it apart from another caller's.
    pub scope: WorkScope,
    /// The engine generation that submitted it, as in
    /// [`crate::ports::work::AttemptSpec::generation`]. It is not part of
    /// the scope.
    pub generation: Generation,
    /// The bounded `rocket.app/1` thread id, as in
    /// [`crate::ports::work::AttemptSpec::thread`].
    pub thread: Id,
    /// The bounded `rocket.app/1` turn id, as in
    /// [`crate::ports::work::AttemptSpec::turn`].
    pub turn: Id,
    /// The descriptor revision that admitted the call.
    pub descriptor: DescriptorRef,
    /// The model's call id.
    pub call_id: String,
    /// The arguments, as the model gave them.
    pub arguments: String,
    /// The working directory, when the call names one.
    pub cwd: Option<String>,
    /// The footprint the engine admitted
    /// ([`RequestFootprint::of`] for a native tool). `None` only in records
    /// written before the engine filled it; an adapter refuses it then.
    #[serde(default)]
    pub footprint: Option<RequestFootprint>,
    /// `sha256:<hex>` of the canonical arguments the engine admitted: the
    /// one canonical arguments digest
    /// ([`crate::tools::native::ToolArguments::digest`] for a native tool,
    /// the digest of the raw text otherwise), which the adapter recomputes.
    #[serde(default)]
    pub arguments_digest: Option<String>,
    /// The execution context the effect declared, as in
    /// [`crate::ports::work::AttemptSpec::context`]. None when the policy
    /// snapshot names no workspace root; Work then refuses the read as
    /// `execution_context_missing`, as it does an attempt. Absence means
    /// `None`; an explicit `null` is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub context: Option<ExecutionContext>,
    /// The approval that admitted the call, when policy asked: the same
    /// shape as [`crate::ports::work::AttemptSpec::approval`]. With one, a
    /// read outside the workspace root may run when policy allows it;
    /// without one it stays refused.
    #[serde(default)]
    pub approval: Option<ApprovalRef>,
    /// The output the engine wants inline, in bytes; the rest goes to an
    /// artifact.
    #[serde(default)]
    pub inline_output_max_bytes: Option<u64>,
}

/// A running pure-read invocation, as the capability owner names it. Opaque
/// to the engine.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InvocationHandle(pub String);

/// How a pure-read invocation ended. The first five variants are the
/// contract value `mcp.call_outcome`, in its order (PRD RKT-TL-2).
/// [`InvocationOutcome::Cancelled`] is the port's own: a call stopped by a
/// cancel says so, and is never a tool error with a prefix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InvocationOutcome {
    /// The tool returned a result. Truncated output is paged by the engine
    /// like any tool output.
    Result {
        /// The output.
        output: String,
        /// Whether the owner cut the output.
        truncated: bool,
        /// How long it ran, in milliseconds.
        duration_ms: u64,
        /// The result's typed head.
        #[serde(default)]
        structured: Option<StructuredResult>,
        /// The whole output, by reference.
        #[serde(default)]
        artifact: Option<ArtifactRef>,
    },
    /// The tool reported an error.
    ToolError {
        /// The error, for a person.
        message: String,
    },
    /// The tool's result did not match its schema.
    SchemaFailure {
        /// What did not match.
        message: String,
    },
    /// The tool's error payload itself did not parse. Its bytes stay by
    /// reference and are never interpreted.
    ToolErrorMalformed {
        /// The raw payload.
        raw: ArtifactRef,
    },
    /// The owner cannot say what happened. The engine records the effect
    /// as unresolved, as for Work's unknown outcome (PRD section 5B.20).
    Unknown,
    /// The call stopped on [`CapabilityPort::cancel`] before it ended. A
    /// pure read changes nothing, so a cancelled read is settled; its
    /// partial output, if any, is dropped.
    Cancelled,
}

/// Where a started invocation is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Poll {
    /// It still runs.
    Running,
    /// Its connector needs input (an MCP elicitation). The invocation stays
    /// open until [`CapabilityPort::answer`] or a cancel.
    NeedsInput(McpElicitationRequest),
    /// It ended.
    Done(InvocationOutcome),
}

wire_enum! {
    /// Why a pack is empty: the contract value `mcp.discovery_empty_reason`
    /// (PRD RKT-TL-2).
    pub enum DiscoveryEmptyReason {
        /// The server is still connecting.
        Connecting = "connecting",
        /// The connection failed.
        Failed = "failed",
        /// Policy blocks the server.
        PolicyBlocked = "policy_blocked",
        /// The server offers no tools.
        Empty = "empty",
    }
}

/// Where a pack is (SPEC-TOOLS section 8.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PackState {
    /// Its descriptors are current.
    Ready,
    /// It has no descriptors, and why.
    Empty {
        /// Why.
        reason: DiscoveryEmptyReason,
    },
    /// Its owner cannot be reached now.
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
}

/// Why the capability port refused a call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CapabilityError {
    /// The call has an effect; Work owns it.
    #[error("not a pure read: {name}")]
    NotPureRead {
        /// The tool.
        name: String,
    },
    /// No such tool.
    #[error("unknown tool: {name}")]
    UnknownTool {
        /// The tool.
        name: String,
    },
    /// The owner knows no invocation by this handle: it never started
    /// here, or its outcome was already delivered or lost. It is not a
    /// refusal of a call, so the caller cannot tell from it whether a read
    /// ran.
    #[error("unknown invocation handle: {handle}")]
    UnknownHandle {
        /// The handle, as the caller gave it.
        handle: String,
    },
    /// The capability owner cannot be reached now.
    #[error("capability unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
    /// The owner refused the call.
    #[error("refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
    },
}

/// The capability port (PRD RKT-TL-1, RKT-TL-2). Every call is synchronous
/// and returns at once; the engine polls [`CapabilityPort::poll`] instead of
/// waiting.
pub trait CapabilityPort {
    /// The descriptors of the pack `pack`, in a stable order. A reorder is a
    /// prefix change for the prompt cache (cache contract, meaning 1).
    fn descriptors(&self, pack: &str) -> Vec<ToolDescriptor>;

    /// The pack's current generation: the server connection's for an MCP
    /// pack, 1 for the native pack. A descriptor whose `version` differs is
    /// stale and its call is refused before dispatch.
    fn generation(&self, pack: &str) -> u32;

    /// Where the pack is, so an empty pack says why.
    fn pack_state(&self, pack: &str) -> PackState;

    /// Start one pure read. Anything with an effect is refused with
    /// [`CapabilityError::NotPureRead`].
    fn invoke(&mut self, invocation: Invocation) -> Result<InvocationHandle, CapabilityError>;

    /// Read a started invocation. A handle the owner does not know is
    /// [`CapabilityError::UnknownHandle`].
    fn poll(&mut self, handle: &InvocationHandle) -> Result<Poll, CapabilityError>;

    /// Answer the input a started invocation needs ([`Poll::NeedsInput`]).
    /// The connector continues the same call; nothing is sent again.
    fn answer(
        &mut self,
        handle: &InvocationHandle,
        answer: ElicitationAnswer,
    ) -> Result<(), CapabilityError>;

    /// Stop a started invocation. An acknowledgement does not prove it
    /// stopped; the next poll says, with [`InvocationOutcome::Cancelled`]
    /// when the cancel stopped it.
    fn cancel(&mut self, handle: &InvocationHandle) -> Result<(), CapabilityError>;
}
