//! The inference port: one model call and its event stream (PRD RKT-TH-0,
//! RKT-TH-2; Rocket! plan section 4).
//!
//! Inference goes through Throttle only (operator ruling RKT-TH-0, settings
//! invariant `inference.throttle_only = true`). The port therefore names no
//! endpoint, key, account or URL: a request names a pool and a model
//! ([`ModelRef`]) and a request class, and only Throttle picks the account
//! and the route. The one implementation this port anticipates is the
//! Throttle adapter in `hv-inference`, which is not in this cut.
//!
//! A started call is an [`InferenceStream`] the engine pulls one event at a
//! time, so the engine stays sans-IO: it never waits on a socket.
//!
//! This module is also Rocket!'s side of the Throttle-facing contract (PRD
//! RKT-CE-1, RKT-CE-4, RKT-CE-7, RKT-CE-8; T1, T2, T3, T12): the unsigned
//! attribution members a request carries, the cache intent, the
//! no-substitution marker, and the served route, cache decision receipt,
//! attempt facts and settlement Throttle reports. The port carries intent
//! only. It names no TTL, breakpoint, cache key, cache beta to send,
//! endpoint, key or account: Throttle realizes all of them from its own
//! profile, and reports the betas it applied or stripped, which the engine
//! records and never acts on. It carries no provider window, paid overflow
//! budget or other subscription economics either: those stay in Lanes, and
//! the usage here is the run's owner telemetry.
//!
//! The qualified model catalog that `hv-inference` serves is read through
//! [`CatalogReadPort`]: the engine resolves a requested model and effort
//! there before every model call and holds no model list, effort ladder or
//! alias table of its own (PRD RKT-UC-15).

use serde::{Deserialize, Serialize};

use crate::ident::OperationId;
use crate::model::{ModelRef, ReasoningForm, RequestClass};

/// One model call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceRequest {
    /// The call's operation id, stable across retries (harness model HC-3
    /// item 7).
    pub operation_id: OperationId,
    /// Why the call is made (contract value `request_class`, PRD RKT-CE-1).
    pub request_class: RequestClass,
    /// The pool, model and effort asked for. Throttle may serve another
    /// model; it reports the one it served.
    pub model: ModelRef,
    /// The conversation so far, oldest first.
    pub messages: Vec<PromptMessage>,
    /// The tools the model may call.
    pub tools: Vec<ToolSpec>,
    /// T1's unsigned attribution members.
    #[serde(default)]
    pub attribution: Attribution,
    /// What the request's cacheable shape is (PRD RKT-CE-4). Every native
    /// `main` call carries one.
    #[serde(default)]
    pub cache_intent: Option<CacheIntent>,
    /// Whether Throttle may serve another model (T2, PRD RKT-UC-18).
    #[serde(default)]
    pub substitution: Substitution,
    /// The opaque scope token of the thread's last opaque reasoning (T12),
    /// so Throttle keeps affinity or answers `reasoning_scope_changed`.
    #[serde(default)]
    pub reasoning_scope: Option<String>,
    /// The caller's deadline, as the caller's time in milliseconds. Throttle
    /// may use it for placement; it is never a licence to retry.
    #[serde(default)]
    pub deadline_unix_ms: Option<u64>,
}

/// T1's unsigned attribution members. They feed fairness keys, request logs
/// and usage facts, and they grant nothing. The authority members (the Lanes
/// grant, the runtime binding) are the adapter's and never cross this port.
///
/// ```
/// use hv_contracts::ports::inference::Attribution;
///
/// assert_eq!(Attribution::default().session, None);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribution {
    /// The native session id, as text.
    pub session: Option<String>,
    /// The agent incarnation making the call.
    pub agent: Option<String>,
    /// The agent that delegated to it.
    pub parent_agent: Option<String>,
    /// The workflow run, when a workflow makes the call.
    pub workflow_run: Option<String>,
    /// The workflow step.
    pub step: Option<String>,
    /// The engine's turn id, as text. Throttle echoes it for the join (PRD
    /// section 5B.6).
    pub turn_key: Option<String>,
}

/// Whether Throttle may serve a model other than the one asked for (T2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Substitution {
    /// The no-substitution marker of PRD RKT-UC-18: Throttle refuses, typed
    /// and not retryable, rather than serve another model.
    #[default]
    None,
    /// Throttle may serve another model and reports the one it served.
    Permitted,
}

/// One message of a model call's conversation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptMessage {
    /// Who wrote it.
    pub role: PromptRole,
    /// Its text.
    pub text: String,
    /// Where the text came from (PRD RKT-SF-4). The model sees untrusted
    /// text as data; provenance travels here, never in prose.
    #[serde(default)]
    pub provenance: Provenance,
}

/// Where a message's text came from: PRD RKT-SF-4's list, plus
/// `child_report` (PRD section 5B.7: a subagent's result is an untrusted
/// item) and `model` (the model's own words). Untrusted text is never
/// consent, and only `human` passes a gate that needs a person (RKT-SF-4:
/// budget and permission escalation, `/hypercode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// The person driving the thread.
    #[default]
    Human,
    /// A script.
    Script,
    /// A tool's output.
    Tool,
    /// A webhook.
    Webhook,
    /// A message from another lane (PRD RKT-LN-3).
    LaneMessage,
    /// A child agent's report.
    ChildReport,
    /// The model's own words: an assistant message that joins the
    /// conversation after a call. Never human, so the model cannot pass a
    /// gate that needs a person by writing the words a person would.
    Model,
}

/// What Rocket! tells Throttle about a request's cacheable shape (PRD
/// RKT-CE-4; tokenomics section 7; the cache contract's "Minimal additions").
/// The field names are the contract value `cache_intent_fields`, spelled
/// exactly as listed. Intent only: Throttle applies its T2 profile and
/// realizes any lifetime, block boundary or key. Nothing here selects a
/// profile, an account or a route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheIntent {
    /// The segments, in the order the body renders them. Parallel to
    /// `segment_revisions` and `stability_class`.
    pub segment_ids: Vec<String>,
    /// One revision per segment. A changed revision is the first change the
    /// cache contract asks Rocket! to explain.
    pub segment_revisions: Vec<u64>,
    /// Indices into `segment_ids` after which a provider block boundary may
    /// fall, ascending.
    pub block_boundaries: Vec<u32>,
    /// One stability class per segment.
    pub stability_class: Vec<StabilityClass>,
    /// How long the prefix is expected to be reused, from the setting
    /// `cache.intent.reuse_horizon.<class>`.
    pub reuse_horizon: ReuseHorizon,
    /// How many further calls are expected to reuse the prefix; `None` when
    /// unknown, never 0.
    pub remaining_reuse: Option<u32>,
    /// The cohort the prefix may be shared within. Never across tenants
    /// (settings invariant `cache.cross_tenant_reuse = false`).
    pub scope: CacheScope,
    /// The strictest retention the request allows, from the setting
    /// `cache.retention_ceiling`.
    pub retention_ceiling: RetentionCeiling,
    /// The caller's deadline, as the caller's time in milliseconds; the same
    /// value as [`InferenceRequest::deadline_unix_ms`] when set.
    pub deadline: Option<u64>,
    /// A T2 profile id the policy permits; `None` lets Throttle use any
    /// qualified profile.
    pub permitted_profile: Option<String>,
}

/// How stable a segment is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StabilityClass {
    /// The tool pack and invariant instructions.
    Frozen,
    /// The project scope.
    Stable,
    /// The session's history.
    Session,
    /// The turn's changing tail.
    Turn,
    /// Never cached (quotas, timestamps).
    Volatile,
}

/// How long a prefix is expected to be reused: the values of the setting
/// `cache.intent.reuse_horizon.<class>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReuseHorizon {
    /// Not reused.
    None,
    /// Within the turn.
    Turn,
    /// Within the task.
    Task,
    /// Within the session.
    Session,
}

/// The cohort a prefix may be shared within.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheScope {
    /// One session.
    Session,
    /// One workspace.
    Workspace,
    /// One principal.
    Principal,
}

/// The strictest retention a request allows: the values of the setting
/// `cache.retention_ceiling`. The registry names only the default,
/// `inherit_strictest`; the other values are this contract's proposal until
/// the registry owner confirms them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionCeiling {
    /// The strictest ceiling of every scope that applies.
    InheritStrictest,
    /// At most the session.
    Session,
    /// At most the task.
    Task,
    /// At most the turn.
    Turn,
    /// No retention.
    None,
}

/// Why a [`CacheIntent`] is malformed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CacheIntentError {
    /// The three per-segment lists differ in length.
    #[error("segment lists differ in length")]
    LengthMismatch,
    /// The block boundaries are not strictly ascending.
    #[error("block boundaries are not ascending")]
    BoundaryOrder,
    /// A block boundary names no segment.
    #[error("block boundary {0} names no segment")]
    BoundaryOutOfRange(u32),
    /// A volatile segment comes before a frozen or stable one (the cache
    /// contract's ordering rule, meaning 1).
    #[error("segment {0} is volatile and comes before a frozen or stable segment")]
    VolatileBeforeStable(usize),
}

impl CacheIntent {
    /// Check the intent's structure: the three per-segment lists have one
    /// length, the boundaries ascend and name segments, and no volatile
    /// segment comes before a frozen or stable one.
    pub fn check(&self) -> Result<(), CacheIntentError> {
        let segments = self.segment_ids.len();
        if self.segment_revisions.len() != segments || self.stability_class.len() != segments {
            return Err(CacheIntentError::LengthMismatch);
        }
        if self
            .block_boundaries
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(CacheIntentError::BoundaryOrder);
        }
        if let Some(boundary) = self.block_boundaries.iter().find(|boundary| {
            usize::try_from(**boundary)
                .ok()
                .is_none_or(|index| index >= segments)
        }) {
            return Err(CacheIntentError::BoundaryOutOfRange(*boundary));
        }
        let first_volatile = self
            .stability_class
            .iter()
            .position(|class| *class == StabilityClass::Volatile);
        if let Some(volatile) = first_volatile {
            let later_stable = self.stability_class[volatile..]
                .iter()
                .any(|class| matches!(class, StabilityClass::Frozen | StabilityClass::Stable));
            if later_stable {
                return Err(CacheIntentError::VolatileBeforeStable(volatile));
            }
        }
        Ok(())
    }
}

/// Who wrote a [`PromptMessage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PromptRole {
    /// System instructions.
    System,
    /// The person driving the thread.
    User,
    /// The model.
    Assistant,
    /// The result of the tool call `call_id`.
    Tool {
        /// The model's call id the result answers.
        call_id: String,
    },
}

/// A tool the model may call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    /// The tool's name.
    pub name: String,
    /// What it does, for the model.
    pub description: String,
    /// The JSON Schema text of the tool's arguments, from its descriptor
    /// (SPEC-TOOLS section 3.4). `None` when the descriptor has none, and in
    /// messages written before this field.
    #[serde(default)]
    pub input_schema: Option<String>,
}

/// One event of a model call.
///
/// The engine pulls one event at a time and moves it into the turn, so the
/// size of the completion outcome is not worth an allocation per event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InferenceEvent {
    /// A chunk of the answer's text.
    TextDelta(String),
    /// A chunk of readable or summary reasoning (PRD section 5B.19).
    ReasoningDelta {
        /// Readable or summary.
        form: ReasoningForm,
        /// The chunk.
        text: String,
    },
    /// An opaque reasoning block. Only its size and scope cross this port;
    /// the block stays with Throttle (PRD RKT-CM-6).
    OpaqueReasoning {
        /// The stored block's size, in bytes.
        bytes: u64,
        /// Throttle's reasoning scope token (T12), when it gives one.
        reasoning_scope: Option<String>,
    },
    /// The model calls a tool.
    ToolCall {
        /// The model's call id.
        call_id: String,
        /// The tool.
        tool: String,
        /// The arguments, as the model gave them.
        arguments: String,
        /// A one-line form of the call, for a person.
        summary: String,
    },
    /// The model Throttle serves this call with (PRD section 5B.19: the
    /// served model is reported, never copied from the requested one).
    ServedModel(ModelRef),
    /// The call finished.
    Completed(InferenceOutcome),
    /// The call failed.
    Failed {
        /// A snake_case reason (contract value `exec.exit_reasons` where one
        /// applies).
        reason: String,
        /// Whether the same call may be retried.
        retryable: bool,
    },
    /// The stream was cut before the call finished (PRD section 5B.17,
    /// "Stream cut mid-response").
    Interrupted,
    /// Throttle reports an attempt as it ends: a retry it made, or the
    /// serving attempt. The engine records it and never retries on its own
    /// (settings invariant `retry.pool_exhaustion_429 =
    /// honour_never_resend`, PRD RKT-CE-8).
    Attempt(AttemptFact),
    /// The served route, when Throttle reports it before the call completes
    /// (T3).
    ServedRoute(ServedRoute),
}

/// How a call finished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceOutcome {
    /// The model Throttle served.
    pub served_model: ModelRef,
    /// The tokens the call used, as far as they are known.
    pub usage: Usage,
    /// Throttle's request id, the join key for its accounting (PRD section
    /// 5B.6).
    pub request_id: Option<String>,
    /// What actually served the call (T3).
    #[serde(default)]
    pub route: Option<ServedRoute>,
    /// Throttle's cache decision. `None` means the receipt is unknown and is
    /// recorded as such (PRD RKT-CE-4).
    #[serde(default)]
    pub cache: Option<CacheDecisionReceipt>,
    /// Every attempt Throttle made for the call (T1, T3).
    #[serde(default)]
    pub attempts: Vec<AttemptFact>,
    /// The call's settlement, when Throttle reports one (T3).
    #[serde(default)]
    pub settlement: Option<Settlement>,
    /// The echoed `turn_key` attribution: the second join key.
    #[serde(default)]
    pub turn_key: Option<String>,
}

/// What actually served a call (T3). It names a pool and a capacity class,
/// never an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServedRoute {
    /// The Throttle pool.
    pub pool: String,
    /// Throttle's lane label within the pool, opaque here.
    pub lane: Option<String>,
    /// The capacity class that served it.
    pub capacity_class: Option<CapacityClass>,
    /// How many attempts Throttle made.
    pub attempts: u32,
    /// The beta headers the served route stripped or the client withdrew
    /// (T1, T3), as Throttle reports them.
    pub stripped_betas: Vec<String>,
    /// The opaque reasoning scope token echoed for this response (T12).
    pub reasoning_scope: Option<String>,
    /// The T2 capability epoch the route was served under.
    pub capability_epoch: Option<u64>,
}

/// The kind of capacity that served a call: exactly harness model HC-5
/// item 5's four. A new pool kind takes one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityClass {
    /// A subscription pool.
    Subscription,
    /// An API key pool.
    ApiKey,
    /// Paid overflow capacity, as Throttle labels the route. The engine
    /// records the label; it reads no window or budget.
    Overflow,
    /// Reserved capacity.
    Reserved,
}

/// Throttle's cache decision for one call (owner Throttle). The field names
/// are the contract value `cache_decision_receipt_fields`, spelled exactly as
/// listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheDecisionReceipt {
    /// The T2 profile Throttle applied.
    pub applied_profile: Option<String>,
    /// A snake_case reason word, in Throttle's vocabulary. Opaque here; the
    /// engine bounds it when it shows it.
    pub reason: String,
    /// The adapter transformation version.
    pub adapter_transformation_version: Option<String>,
    /// The tokens eligible for caching.
    pub eligible_tokens: Option<u64>,
    /// The provider's raw counters.
    pub native_counters: NativeCounters,
    /// Which counters are complete, in Throttle's vocabulary.
    pub completeness_flags: Vec<String>,
    /// Which facts are unknown. Unknown is never reported as zero.
    pub unknowns: Vec<String>,
    /// The cache betas Throttle applied.
    pub applied_cache_betas: Vec<String>,
    /// The betas Throttle stripped.
    pub stripped_betas: Vec<String>,
}

/// A provider's raw counters as reported, without normalization; `None` when
/// not reported (the cache contract, "Token economics").
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NativeCounters {
    /// Input tokens.
    pub input: Option<u64>,
    /// Tokens read from the cache.
    pub cache_read: Option<u64>,
    /// Tokens written to the cache, by billed lifetime.
    pub cache_write: Vec<CacheWriteBucket>,
    /// Output tokens.
    pub output: Option<u64>,
    /// Reasoning tokens.
    pub reasoning: Option<u64>,
    /// A total input that includes cache reads and writes, as some
    /// providers report it.
    pub reported_total_input: Option<u64>,
}

/// Cache writes of one billed lifetime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheWriteBucket {
    /// The billed lifetime in seconds, as the provider reported it; `None`
    /// when it reported none.
    pub lifetime_s: Option<u64>,
    /// The tokens written.
    pub tokens: u64,
}

/// One attempt of a request (T1, T3; the cache contract's attempt facts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptFact {
    /// The attempt's number, from 1.
    pub attempt: u32,
    /// Who made it. A missing owner reads `unattributed`.
    #[serde(default)]
    pub owner: AttemptOwner,
    /// The model it was served by, when it was.
    pub served_model: Option<ModelRef>,
    /// The capacity class it used.
    pub capacity_class: Option<CapacityClass>,
    /// Why it ended, when it was not the serving attempt: a terminal reason
    /// in Throttle's vocabulary.
    pub terminal_reason: Option<String>,
    /// When it started, as Throttle's time in milliseconds.
    pub started_unix_ms: Option<u64>,
    /// How long it took, in milliseconds.
    pub duration_ms: Option<u64>,
    /// Its own counters; the outcome's usage is the normalized whole.
    #[serde(default)]
    pub counters: NativeCounters,
    /// Its settled cost in micros, when known. Each billable attempt
    /// settles once.
    pub settled_micros: Option<i64>,
}

/// Who made an attempt: the contract value `attempt.owner`, plus its
/// `missing` spelling `unattributed`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOwner {
    /// Throttle.
    Throttle,
    /// A compatibility client.
    CompatClient,
    /// The Rocket! engine.
    RocketEngine,
    /// Nobody said.
    #[default]
    Unattributed,
}

/// A call's settlement (T3). A local figure is never shown as settled (PRD
/// RKT-CE-7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settlement {
    /// The settled cost in micros, when known.
    pub micros: Option<i64>,
    /// Where settlement stands.
    pub status: SettlementStatus,
    /// When Throttle stated it, as Throttle's time in milliseconds.
    pub as_of_unix_ms: Option<u64>,
}

/// Where a settlement stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettlementStatus {
    /// Settled.
    Settled,
    /// Not settled yet.
    Pending,
    /// Throttle cannot state it.
    Unavailable,
}

/// Token counts of one call. `None` means unknown, never zero (settings
/// invariant `usage.unknown_as_zero = false`).
///
/// ```
/// use hv_contracts::ports::inference::Usage;
///
/// let usage = Usage::default();
/// assert_eq!(usage.input_tokens, None);
/// assert_eq!(usage.reasoning_tokens, None);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// Input tokens.
    pub input_tokens: Option<u64>,
    /// Output tokens.
    pub output_tokens: Option<u64>,
    /// Tokens read from the prompt cache.
    pub cache_read_tokens: Option<u64>,
    /// Tokens written to the prompt cache.
    pub cache_write_tokens: Option<u64>,
    /// Reasoning tokens.
    pub reasoning_tokens: Option<u64>,
}

/// Why a call could not start (PRD section 5B.17). The first three map to a
/// reason of the contract value `exec.exit_reasons`: `throttle_unreachable`,
/// `pool_refused` and `client_not_admitted`. The last three each map to an
/// error item code of their own snake_case name; `rocket exec` reports them
/// as `composition_refused` or `pinned_route_unavailable`.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InferenceError {
    /// Throttle cannot be reached. There is no fallback route.
    #[error("throttle unreachable")]
    Unreachable,
    /// The pool refused the call.
    #[error("pool refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
        /// When to retry, in milliseconds, when Throttle says.
        retry_after_ms: Option<u64>,
    },
    /// Throttle does not admit this client for the call's class (T9).
    #[error("client not admitted: {reason}")]
    NotAdmitted {
        /// Why, for a person.
        reason: String,
    },
    /// The requested model is not in the qualified catalog.
    #[error("model not in catalog")]
    ModelNotInCatalog,
    /// The reasoning scope the request named is no longer valid (T12): a
    /// typed refusal instead of the upstream invalid-content error. The
    /// thread's reasoning continuity is broken.
    #[error("reasoning scope changed")]
    ReasoningScopeChanged {
        /// The scope Throttle now has, when it has one.
        reasoning_scope: Option<String>,
    },
    /// The request carried the no-substitution marker and the requested
    /// model cannot be served (T2, PRD RKT-UC-18).
    #[error("substitution refused")]
    SubstitutionRefused {
        /// The model asked for.
        requested: ModelRef,
    },
}

/// A started model call. The engine pulls one event per step.
pub trait InferenceStream {
    /// The next event, or `None` when the stream ended. A stream that ends
    /// without [`InferenceEvent::Completed`] was cut (PRD section 5B.17).
    fn next_event(&mut self) -> Option<InferenceEvent>;

    /// Close the call upstream. The engine pulls no event after this.
    fn cancel(&mut self);
}

/// The inference port (PRD RKT-TH-0): start one model call through
/// Throttle.
pub trait InferencePort {
    /// Start `request`. A refusal to start is an [`InferenceError`]; a
    /// failure after the start arrives as an event.
    fn start(
        &mut self,
        request: InferenceRequest,
    ) -> Result<Box<dyn InferenceStream>, InferenceError>;
}

/// One qualified catalog entry, as `hv-inference` serves it (PRD section
/// 5B.8, "Profile"; T2). Rocket! reads it to resolve a requested model and to
/// preview one, and never selects a capacity class from it (T9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntry {
    /// The exact catalog identity; its `effort` is `None`.
    pub model: ModelRef,
    /// The served family's effort ladder, ordered from low to high; may be
    /// empty. The engine compares by membership only.
    pub efforts: Vec<String>,
    /// The context window in tokens (external value
    /// `binding.context_window`); `None` when unknown.
    pub context_window: Option<u64>,
    /// The output reserve in tokens (external value
    /// `binding.model_output_reserve`).
    pub output_reserve: Option<u64>,
    /// The T2 capability epoch.
    pub capability_epoch: u64,
    /// T9's answer for this client class; `false` means
    /// `client_not_admitted`.
    pub admitted: bool,
}

/// Why the catalog could not resolve a model.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CatalogError {
    /// The model is not in the qualified catalog (contract value
    /// `composition_refusal`, `model_not_in_catalog`).
    #[error("not in catalog")]
    NotInCatalog,
    /// The catalog cannot be read now.
    #[error("unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
}

/// The catalog read port. `hv-inference` owns the qualified catalog; Rocket!
/// ships no model list, effort ladder or alias table (PRD RKT-UC-15).
pub trait CatalogReadPort {
    /// Resolve a requested model, an exact id or a Throttle-published
    /// request alias, to one entry.
    fn resolve(&self, requested: &ModelRef) -> Result<CatalogEntry, CatalogError>;

    /// The current T2 capability epoch.
    fn capability_epoch(&self) -> u64;
}
